#include <peelf/analysis/graphs/image_facts.hpp>

#include <peelf/foundation/parse_budget.hpp>
#include <peelf/images/common/image_layout.hpp>

#include <algorithm>
#include <array>
#include <bit>
#include <charconv>
#include <exception>
#include <iterator>
#include <limits>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace peelf::index {
namespace {

using U64 = std::uint64_t;
using Maybe = std::optional<U64>;
using Bytes = std::span<const std::uint8_t>;
using Family = ImageFamily;
using Status = ImageStatus;
using Root = ImageRootKind;
using Use = ImageUseKind;
using detail::checked_add_u64;
using detail::checked_mul_u64;
using detail::fits_range;
constexpr auto max64 = std::numeric_limits<U64>::max();
constexpr auto none = std::nullopt;

struct SinkFailure {
    Error error;
};

void accept(Result<void> result) {
    if (!result)
        throw SinkFailure{std::move(result.error())};
}

struct Region {
    U64 begin, end, offset, backed;
    bool executable;
};

struct Window {
    U64 offset{}, size{};
};

struct SymbolTable {
    Window entries, strings;
    U64 stride{};
    Maybe start{};
    Maybe stringsRva{};
};

struct Symbol {
    U64 value{};
    std::uint32_t name{};
    std::uint16_t section{};
    std::uint8_t info{}, visibility{};

    bool external() const { return (info >> 4) == 1 || (info >> 4) == 2; }
    bool defined() const { return section != 0 && section < 0xff00; }
};

struct RelTable {
    Window data;
    U64 stride{};
    std::uint32_t kind{};
    SymbolTable symbols{};
    Maybe start{};
};

struct Initializers {
    U64 end, offset;
};

struct Visitor {
    const IBinaryImage& image;
    Bytes bytes;
    ImageFactSink& sink;
    std::optional<std::span<const U64>> functionSlots;
    std::function<bool(U64)> functionEntry;
    std::set<U64> handlers;
    const U64 base = image.image_base();
    const bool wide = image.is_64bit();
    const bool big = image.endianness() == Endianness::Big;
    const U64 width = wide ? 8 : 4;
    const bool pe = image.format() == Format::PE;
    std::vector<Region> regions;
    std::array<ImageCoverage, static_cast<unsigned>(Family::Dependencies) + 1> counts{};

    // Bound repeated walks through aliased descriptors, strings and sections,
    // not the number of functions or the size of a legitimate single table.
    const U64 workLimit = detail::scaled_parse_limit(bytes.size(), 65536, 16, max64);
    std::vector<detail::ParseBudget> budgets{counts.size(), detail::ParseBudget(workLimit)};
    std::map<U64, Initializers> arrays;
    std::vector<Window> metadata;
    std::set<U64> overridden;
    static constexpr U64 overrideLimit = 1u << 20;
    bool skipArrays{}, skipData{};

    Visitor(const IBinaryImage& img, Bytes file, ImageFactSink& out,
            std::optional<std::span<const U64>> selected, std::function<bool(U64)> entry)
        : image(img), bytes(file), sink(out), functionSlots(selected),
          functionEntry(std::move(entry)) {}

    bool requested(Family f) const {
        return !functionSlots || pe ||
               (f != Family::GuardCf && f != Family::DelayImports && f != Family::TlsCallbacks);
    }

    std::uint16_t u16(U64 off) const { return detail::rd16(bytes, off, big); }
    std::uint32_t u32(U64 off) const { return detail::rd32(bytes, off, big); }
    U64 word(U64 off) const { return wide ? detail::rd64(bytes, off, big) : u32(off); }
    Maybe rva(U64 va) const { return va < base ? Maybe{} : Maybe{va - base}; }

    ImageCoverage& count(Family f) { return counts[static_cast<unsigned>(f)]; }
    detail::ParseBudget& budget(Family f) { return budgets[static_cast<unsigned>(f)]; }
    void table(Family f, Maybe total) {
        auto& c = count(f);
        if (c.status == Status::Missing) {
            c.status = Status::Empty;
            c.expected_records = 0;
        }
        c.expected_records =
            c.expected_records && total ? checked_add_u64(*c.expected_records, *total) : none;
    }
    void raw(Family f) {
        auto& c = count(f);
        ++c.raw_records;
        c.status = std::max(c.status, Status::Complete);
    }
    void emit(ImageSource src, Result<void> result) {
        accept(std::move(result));
        ++count(src.family).emitted;
    }
    void loss(ImageSource src, std::string_view reason, std::string_view needed, Maybe begin = none,
              Maybe size = none, Maybe affected = none, Status status = Status::Malformed,
              Maybe limit = none, Maybe observed = none, std::string_view unit = {}) {
        if (!requested(src.family))
            return;
        auto& c = count(src.family);
        c.status = std::max(c.status, status);
        ++c.losses;
        c.affected_records =
            c.affected_records && affected ? checked_add_u64(*c.affected_records, *affected) : none;
        accept(sink.loss({src, status, reason, needed, begin,
                          begin && size ? checked_add_u64(*begin, *size) : none, affected, limit,
                          observed, unit}));
    }
    bool charge(ImageSource src, U64 n, Maybe site, U64 size, Maybe affected = none) {
        auto& work = budget(src.family);
        if (work.exhausted()) {
            count(src.family).affected_records.reset();
            return false;
        }
        if (work.charge(n))
            return true;
        loss(src, "repeated input work limit", "independent table extents or more work budget",
             site, size, affected, Status::Budget, workLimit, checked_add_u64(work.used(), n),
             "bytes");
        return false;
    }
    std::string_view text(ImageSource src, Window w, Maybe site) {
        auto& work = budget(src.family);
        if (!w.size || work.exhausted())
            return {};
        const auto limit = std::min(w.size, workLimit - work.used());
        const std::string_view s(reinterpret_cast<const char*>(bytes.data() + w.offset), limit);
        const auto end = s.find('\0');
        if (end == s.npos) {
            charge(src, w.size, site, w.size);
            return {};
        }
        return charge(src, end + 1, site, w.size) ? s.substr(0, end) : std::string_view{};
    }

    const Region* region(U64 site) const {
        const auto it = std::ranges::upper_bound(regions, site, {}, &Region::begin);
        return it != regions.begin() && site < it[-1].end ? &it[-1] : nullptr;
    }
    Window window(U64 site) const {
        const auto* r = region(site);
        if (!r || site - r->begin >= r->backed)
            return {};
        const U64 delta = site - r->begin;
        return {r->offset + delta, r->backed - delta};
    }
    bool executable(U64 site) const {
        const auto* r = region(site);
        return r && r->executable && site - r->begin < r->backed;
    }
    void mappings() {
        auto add = [&](U64 va, U64 size, U64 off, U64 fileSize, bool exec) {
            if (!size)
                return;
            if (va < base || !checked_add_u64(va, size)) {
                loss({Family::DataSlots, off}, "invalid mapping", "representable mapped range");
                return;
            }
            const U64 available = off < bytes.size() ? bytes.size() - off : 0;
            regions.push_back(
                {va - base, va - base + size, off, std::min({fileSize, size, available}), exec});
        };
        if (!pe) {
            for (const auto& s : image.elf_program_headers())
                if (s.type == 1)
                    add(s.virtual_address, s.memory_size, s.offset, s.file_size,
                        (s.flags & 1) != 0);
        }
        if (regions.empty()) {
            if (pe && image.pe_header()) {
                const auto n = image.pe_header()->size_of_headers;
                add(base, n, 0, n, false);
            }
            for (const auto& s : image.sections())
                if (pe || s.readable)
                    add(s.virtual_address, s.virtual_size ? s.virtual_size : s.file_size,
                        s.file_offset, s.file_size, s.executable);
        }
        std::ranges::sort(regions, {}, &Region::begin);
        for (std::size_t i = 1; i < regions.size(); ++i) {
            auto& prev = regions[i - 1];
            auto& next = regions[i];
            if (prev.end > next.begin) {
                loss({Family::DataSlots, next.offset}, "overlapping mappings",
                     "unambiguous image layout", next.begin, prev.end - next.begin);
                prev.backed = std::min(prev.backed, next.begin - prev.begin);
                next.backed = 0;
                next.end = std::max(prev.end, next.end);
            }
        }
    }

    void root(ImageSource src, Root kind, U64 target, Maybe site = none, std::string_view name = {},
              std::optional<std::uint32_t> ordinal = none) {
        if (functionSlots && kind == Root::ExceptionHandler && !handlers.insert(target).second)
            return;
        if (!executable(target)) {
            loss(src, "root is not mapped code", "file-backed executable target", site, width, 1);
            return;
        }
        emit(src, sink.root({src, kind, target, name, ordinal}));
        if (site) {
            const auto how = kind == Root::Export             ? Use::Export
                             : kind == Root::ExceptionHandler ? Use::ExceptionTable
                                                              : Use::DataSlot;
            emit(src, sink.address_use({src, how, *site, target}));
        }
    }
    void entry() {
        constexpr auto f = Family::Entry;
        table(f, 1);
        const U64 offset = pe && bytes.size() >= 64 ? U64{u32(60)} + 40 : 24;
        const U64 size = pe ? 4 : width;
        if ((pe && bytes.size() < 64) || !fits_range(offset, size, bytes.size()))
            return loss({f, offset}, "truncated entry", "image header", none, none, 1);
        raw(f);
        U64 value = pe ? u32(offset) : word(offset);
        if (!value)
            return;
        if (!pe && value < base)
            return loss({f, offset}, "entry below base", "mapped entry VA", none, none, 1);
        root({f, offset}, Root::Entry, pe ? value : value - base);
    }

    const PeDataDirectory* directory(unsigned index) const {
        for (const auto& d : image.pe_data_directories())
            if (d.index == index && (d.rva || d.size))
                return &d;
        return nullptr;
    }
    void layoutLosses();
    void loadConfig();
    void peExports();
    void peImports(bool delay);
    void peTls();
    void peHandlers();
    void peRelocations();
    void peInitializers();
    void dataSlots();
    void elfFacts();
    Maybe dynamicCount(Window hash, Window gnu) const;
    void elfFrames(const ElfSectionHeader& section);
    void elfSymbols(SymbolTable syms);
    void elfRelocations(const RelTable& table);
    void relocated(ImageRelocation rec);
    void addArray(U64 va, U64 size, U64 off);
    void initializers();
    std::optional<Symbol> symbol(SymbolTable syms, U64 index) const;
    std::string_view symbolName(ImageSource src, const SymbolTable& syms, const Symbol& sym);
    void run();
};

void Visitor::loadConfig() {
    constexpr auto f = Family::GuardCf;
    const auto* d = directory(10);
    if (!d) {
        const auto known = count(f).status == Status::Missing ? std::optional{false} : none;
        return accept(sink.guard_table({{f}, known}));
    }
    const auto w = window(d->rva);
    const ImageSource src{f, w.offset};
    const U64 cap = std::min<U64>(w.size, d->size);
    const U64 size = cap >= 4 ? u32(w.offset) : 0;
    if (!d->rva || size < 4) {
        accept(sink.guard_table({src}));
        loss(src, "invalid load configuration", "complete load configuration", d->rva, d->size);
        if (image.architecture() == Architecture::X86)
            loss({Family::ExceptionHandlers, w.offset}, "unreadable SafeSEH fields",
                 "complete load configuration", d->rva, d->size);
        return;
    }
    const auto readable = std::min(cap, size);
    if (!functionSlots && image.architecture() == Architecture::X86 && !wide && readable >= 0x48) {
        constexpr auto h = Family::ExceptionHandlers;
        const U64 va = u32(w.offset + 0x40), n = u32(w.offset + 0x44);
        if (va || n) {
            table(h, n);
            const auto start = rva(va);
            const auto records = start && va ? window(*start) : Window{};
            const U64 available = std::min(n, records.size / 4);
            for (U64 i = 0; i < available; ++i) {
                raw(h);
                const U64 off = records.offset + i * 4;
                root({h, off}, Root::ExceptionHandler, u32(off), *start + 4 * i);
            }
            if (available < n)
                loss({h, w.offset + 0x40}, "truncated SafeSEH table", "handler RVAs", start, n * 4,
                     n - available);
        }
    }
    const U64 field = wide ? 0x80 : 0x50;
    if (size <= field)
        return accept(sink.guard_table({src, false}));
    if (readable < field + 2 * width + 4) {
        const Maybe va = readable >= field + width ? Maybe{word(w.offset + field)} : none;
        const Maybe n =
            readable >= field + 2 * width ? Maybe{word(w.offset + field + width)} : none;
        const auto start = va && *va ? rva(*va) : none;
        table(f, n);
        accept(sink.guard_table({src, va && *va ? std::optional{true} : none, start, n}));
        return loss(src, "partial Guard CF fields", "table, count and flags", d->rva, size, n);
    }
    const U64 va = word(w.offset + field), n = word(w.offset + field + width);
    const auto flags = u32(w.offset + field + 2 * width);
    const U64 stride = 4 + (flags >> 28);
    const auto start = va ? rva(va) : none;
    const bool present = va || (flags & 0x400) != 0;
    const bool conflict = functionSlots && va && !(flags & 0x400);
    accept(sink.guard_table(
        {src, (!present && n) || conflict ? none : std::optional{present}, start, n, flags}));
    if (conflict)
        loss(src, "conflicting Guard CF declarations", "consistent GuardFlags and function table",
             d->rva + field, 2 * width + 4);
    if (!present && !n)
        return;
    table(f, n);
    if (!start && (va || n))
        return loss(src, "invalid Guard CF pointer", "table VA", d->rva + field, width, n);
    if (!n)
        return;
    const auto records = window(*start);
    const auto available = std::min(n, records.size / stride);
    metadata.push_back({records.offset, available * stride});
    for (U64 i = 0; i < available; ++i) {
        raw(f);
        const U64 off = records.offset + i * stride;
        const ImageSource entrySrc{f, off};
        emit(entrySrc, sink.guard_target({entrySrc, *start + i * stride, u32(off),
                                          bytes.subspan(off + 4, stride - 4)}));
    }
    if (available < n)
        loss(src, "truncated Guard CF entries", "declared table including flag bytes",
             *start + available * stride, checked_mul_u64(n - available, stride), n - available);
}

void Visitor::peImports(bool delay) {
    const auto f = delay ? Family::DelayImports : Family::Imports;
    const auto* d = directory(delay ? 13 : 1);
    if (!d)
        return;
    const U64 stride = delay ? 32 : 20;
    const auto w = window(d->rva);
    const U64 length = d->rva ? std::min<U64>(w.size, d->size) : 0;
    table(f, 0);
    auto& total = count(f).expected_records;
    for (U64 pos = 0; pos + stride <= length; pos += stride) {
        const U64 off = w.offset + pos;
        if (std::ranges::all_of(bytes.subspan(off, stride), [](auto b) { return b == 0; }))
            return;
        const bool absolute = delay && !(u32(off) & 1);
        auto convert = [&](U64 value) -> Maybe {
            if (!value)
                return none;
            auto result = absolute ? rva(value) : Maybe{value};
            return result && *result <= UINT32_MAX ? result : none;
        };
        const auto name = convert(u32(off + (delay ? 4 : 12)));
        const auto iat = convert(u32(off + (delay ? 12 : 16)));
        const auto lookup = !delay && !u32(off) ? iat : convert(u32(off + (delay ? 16 : 0)));
        const ImageSource dep{Family::Dependencies, off};
        table(dep.family, 1);
        raw(dep.family);
        const auto library = name ? text(dep, window(*name), name) : std::string_view{};
        if (budget(dep.family).exhausted()) {
            count(dep.family).expected_records.reset();
            total.reset();
            return loss({f, off}, "incomplete import libraries", "bounded descriptor names",
                        d->rva + pos, stride);
        }
        const bool valid = !library.empty() && !(delay && (u32(off) & ~1u));
        if (valid)
            emit(dep, sink.dependency({dep, library, delay ? "delay_import" : "import"}));
        else
            loss(dep, "invalid import library", "descriptor flags and bounded name", d->rva + pos,
                 stride, 1);
        // A thunk budget stop need not lose the remaining loader requests.
        if (budget(f).exhausted())
            continue;
        if (!lookup || !iat || !valid) {
            total.reset();
            loss({f, off}, "invalid import descriptor", "library, lookup and address tables",
                 d->rva + pos, stride);
            continue;
        }
        const auto t = window(*lookup);
        const auto* slots = region(*iat);
        bool terminated = false;
        for (U64 delta = 0; delta + width <= t.size; delta += width) {
            const ImageSource src{f, t.offset + delta, off};
            const auto value = word(src.file_offset);
            if (!value) {
                terminated = true;
                break;
            }
            if (!charge(src, width + library.size(), *lookup + delta, t.size - delta)) {
                total.reset();
                break;
            }
            raw(f);
            if (total)
                ++*total;
            const U64 slot = *iat + delta;
            if (!slots || !fits_range(slot, width, slots->end)) {
                loss(src, "unmapped import slot", "mapped IAT", slot, width, 1);
                continue;
            }
            ImageImport imp{src, slot, library, {}, none, delay};
            const U64 mask = U64{1} << (width * 8 - 1);
            if ((value & mask) && !(value & ~(mask | 0xffff)))
                imp.ordinal = static_cast<std::uint16_t>(value);
            else if (!(value & mask)) {
                if (const auto hint = convert(value); hint && window(*hint).size >= 3)
                    imp.name = text(src, window(*hint + 2), *hint + 2);
            }
            if (!imp.ordinal && imp.name.empty()) {
                if (budget(f).exhausted()) {
                    total.reset();
                    break;
                }
                loss(src, "invalid import thunk", "name or ordinal", *lookup + delta, width, 1);
                continue;
            }
            emit(src, sink.import(imp));
        }
        if (!terminated && !budget(f).exhausted()) {
            total.reset();
            loss({f, off}, "unterminated lookup table", "null thunk", lookup, t.size);
        }
    }
    total.reset();
    count(Family::Dependencies).expected_records.reset();
    loss({Family::Dependencies, w.offset}, "unterminated import directory", "null descriptor",
         d->rva, d->size);
    loss({f, w.offset}, "unterminated import directory", "null descriptor", d->rva, d->size);
}

void Visitor::peExports() {
    constexpr auto f = Family::Exports;
    const auto* d = directory(0);
    if (!d)
        return;
    const auto dir = window(d->rva);
    const U64 off = dir.offset;
    if (!d->rva || d->size < 40 || dir.size < 40)
        return loss({f, off}, "truncated export directory", "export header", d->rva, d->size);
    const U64 first = u32(off + 16), n = u32(off + 20), names = u32(off + 24);
    const U64 eat = u32(off + 28), ptrs = u32(off + 32), ords = u32(off + 36);
    const auto entries = eat ? window(eat) : Window{};
    const auto strings = ptrs ? window(ptrs) : Window{};
    const auto indices = ords ? window(ords) : Window{};
    const U64 available = std::min(n, entries.size / 4);
    const U64 named = std::min({names, strings.size / 4, indices.size / 2});
    table(f, n);
    if (available < n)
        loss({f, off}, "truncated export table", "export address slots", eat + available * 4,
             (n - available) * 4, n - available);
    if (named < names)
        loss({f, off}, "truncated export names", "name and ordinal tables", ptrs, names * 4);
    // Name ordinals are 16-bit. Keep only a bounded membership bitmap, not all names.
    std::vector<bool> hasName(std::min<U64>(available, 65536));
    // The loader splits at the last dot and adds ".dll" to a bare module name.
    auto forward = [&](const ImageSource& src, U64 at, U64 cell, std::string_view name,
                       U64 ordinal) {
        const auto request = text(src, window(at), at);
        if (budget(f).exhausted())
            return;
        const auto dot = request.rfind('.');
        const auto target = dot == request.npos ? std::string_view{} : request.substr(dot + 1);
        ImageForward row{src, name, static_cast<std::uint32_t>(ordinal), {}, target, none};
        bool valid = dot != request.npos && dot != 0 && !target.empty() && ordinal <= UINT32_MAX;
        if (valid && target.front() == '#') {
            std::uint32_t number = 0;
            const auto* last = target.data() + target.size();
            const auto parsed = std::from_chars(target.data() + 1, last, number);
            valid = parsed.ec == std::errc{} && parsed.ptr == last && number <= UINT16_MAX;
            row.target_name = {};
            row.target_ordinal = number;
        }
        if (!valid)
            return loss(src, "invalid export forwarder", "module.name or module.#ordinal", cell, 4,
                        1);
        std::string library(request.substr(0, dot));
        if (!library.contains('.'))
            library += ".dll";
        row.library = library;
        emit(src, sink.export_forward(row));
    };
    auto emitExport = [&](U64 index, U64 detail, std::string_view name) {
        const ImageSource src{f, entries.offset + index * 4, detail};
        const U64 value = u32(src.file_offset);
        if (!value)
            return; // hole
        if (value >= d->rva && value - d->rva < d->size)
            return forward(src, value, eat + index * 4, name, first + index);
        if (!region(value) || first + index > UINT32_MAX)
            return loss(src, "invalid export", "mapped RVA and ordinal", eat + index * 4, 4, 1);
        if (region(value)->executable && !executable(value))
            return loss(src, "truncated code export", "file-backed target", eat + index * 4, 4, 1);
        if (executable(value))
            root(src, Root::Export, value, eat + index * 4, name,
                 static_cast<std::uint32_t>(first + index));
    };
    for (U64 i = 0; i < named; ++i) {
        const U64 nameOff = strings.offset + i * 4;
        const auto index = u16(indices.offset + i * 2);
        const U64 address = u32(nameOff);
        const auto name =
            address ? text({f, nameOff}, window(address), address) : std::string_view{};
        if (budget(f).exhausted())
            break;
        if (index >= available || name.empty()) {
            loss({f, nameOff}, "invalid export name", "name and ordinal", ptrs + i * 4, 4);
            continue;
        }
        hasName[index] = true;
        emitExport(index, nameOff, name);
    }
    for (U64 i = 0; i < available; ++i) {
        raw(f);
        if (i >= hasName.size() || !hasName[i])
            emitExport(i, 0, {});
    }
}

void Visitor::peTls() {
    constexpr auto f = Family::TlsCallbacks;
    const auto* d = directory(9);
    if (!d)
        return;
    const auto dir = window(d->rva);
    if (!d->rva || std::min<U64>(dir.size, d->size) < 4 * width + 8)
        return loss({f, dir.offset}, "truncated TLS directory", "TLS header", d->rva, d->size);
    const U64 va = word(dir.offset + width * 3);
    if (!va)
        return table(f, 0);
    const auto start = rva(va);
    const auto w = start ? window(*start) : Window{};
    table(f, none);
    for (U64 i = 0; i + width <= w.size; i += width) {
        const U64 value = word(w.offset + i);
        if (!value) {
            count(f).expected_records = i / width;
            metadata.push_back({w.offset, i});
            return;
        }
        raw(f);
        if (value < base)
            loss({f, w.offset + i}, "TLS callback below base", "callback VA", *start + i, width, 1);
        else
            root({f, w.offset + i}, Root::TlsCallback, value - base, *start + i);
    }
    loss({f, dir.offset}, "unterminated TLS callbacks", "null-terminated VA array", start, w.size);
}

void Visitor::peHandlers() {
    constexpr auto f = Family::ExceptionHandlers;
    const auto* d = directory(3);
    if (!d)
        return;
    const auto w = window(d->rva);
    const bool arm = image.architecture() == Architecture::ARM64;
    if (!arm && image.architecture() != Architecture::X86_64)
        return loss({f, w.offset}, "unsupported runtime function format",
                    "architecture unwind layout", d->rva, d->size, none, Status::Unsupported);
    const U64 stride = arm ? 8 : 12;
    const U64 n = d->size / stride;
    const U64 available = d->rva ? std::min(n, w.size / stride) : 0;
    table(f, n);
    if (available < n || d->size % stride)
        loss({f, w.offset}, "truncated runtime functions", "complete exception directory",
             d->rva + available * stride, d->size - available * stride, n - available);
    for (U64 i = 0; i < available; ++i) {
        raw(f);
        const U64 off = w.offset + stride * i;
        const ImageSource src{f, off};
        const U64 unwind = u32(off + stride - 4);
        if (!unwind || (arm && (unwind & 3)))
            continue;
        if (!arm && (unwind & 1)) {
            loss(src, "indirect runtime function", "chained unwind target", unwind - 1, 12, 1,
                 Status::Unsupported);
            continue;
        }
        const auto info = window(unwind);
        if (info.size < 4) {
            loss(src, "truncated unwind header", "unwind metadata", unwind, 4, 1);
            continue;
        }
        const auto header = u32(info.offset);
        U64 field = 4;
        if (arm) {
            if (!(header & (1u << 20)))
                continue;
            U64 scopes = (header >> 22) & 31, words = header >> 27;
            if (!scopes && !words) {
                if (info.size < 8) {
                    loss(src, "truncated extended unwind header", "extended counts", unwind, 8, 1);
                    continue;
                }
                const auto extra = u32(info.offset + 4);
                scopes = extra & 0xffff;
                words = (extra >> 16) & 255;
                field += 4;
            }
            field += 4 * (words + ((header & (1u << 21)) ? 0 : scopes));
        } else {
            if ((header & 7) != 1 && (header & 7) != 2) {
                loss(src, "unknown unwind version", "x64 UNWIND_INFO v1 or v2", unwind, 4, 1,
                     Status::Unsupported);
                continue;
            }
            if (!(header & 0x18) || (header & 0x20))
                continue;
            field += detail::align4(((header >> 16) & 255) * 2);
        }
        if (!fits_range(field, 4, info.size))
            loss(src, "truncated handler", "handler RVA", unwind + field, 4, 1);
        else
            root({f, info.offset + field, off}, Root::ExceptionHandler, u32(info.offset + field),
                 unwind + field);
    }
}

void Visitor::peRelocations() {
    constexpr auto f = Family::Relocations;
    const auto* d = directory(5);
    if (!d)
        return;
    const auto w = window(d->rva);
    const U64 size = d->rva ? std::min<U64>(w.size, d->size) : 0;
    table(f, 0);
    for (U64 pos = 0; pos < d->size;) {
        const U64 off = w.offset + pos;
        const U64 block = fits_range(pos, 8, size) ? u32(off + 4) : 0;
        if (block < 8 || (block & 1) || !fits_range(pos, block, d->size)) {
            count(f).expected_records.reset();
            return loss({f, off}, "invalid relocation block", "complete block header and size",
                        d->rva + pos, d->size - pos);
        }
        const U64 page = u32(off);
        table(f, (block - 8) / 2);
        for (U64 delta = 8; delta < block; delta += 2) {
            const ImageSource src{f, off + delta};
            if (!fits_range(pos + delta, 2, size)) {
                if (pos + block != d->size)
                    count(f).expected_records.reset();
                return loss(src, "truncated relocation block", "relocation words",
                            d->rva + pos + delta, d->size - pos - delta,
                            pos + block == d->size ? Maybe{(block - delta) / 2} : none);
            }
            raw(f);
            const auto item = u16(off + delta);
            const unsigned type = item >> 12;
            if (!type)
                continue; // ABSOLUTE padding
            const U64 site = page + (item & 4095);
            ImageRelocation rec{src, site, type};
            const auto slot = window(site);
            if (type == 3 || type == 10) {
                const U64 length = type == 3 ? 4 : 8;
                if (slot.size < length)
                    loss(src, "truncated relocation site", "preferred-base pointer", site, length,
                         1);
                else {
                    const U64 va =
                        type == 3 ? u32(slot.offset) : detail::rd64(bytes, slot.offset, false);
                    if (va >= base && region(va - base)) {
                        rec.target_rva = va - base;
                        // Count candidates independently of the RTTI reader, including
                        // headers for which it could not recover a class or a slot.
                        if (type == 10 && width == 8 && !functionSlots) {
                            const auto target = window(*rec.target_rva);
                            rec.locator_candidate = target.size >= 24 && u32(target.offset) == 1 &&
                                                    u32(target.offset + 20) == *rec.target_rva;
                        }
                    }
                }
            } else if (type == 4) {
                // HIGHADJ consumes a second raw word, never another relocation site.
                if (delta + 4 <= block && fits_range(pos + delta, 4, size)) {
                    delta += 2;
                    raw(f);
                    rec.addend = static_cast<std::int16_t>(u16(off + delta));
                } else
                    loss(src, "incomplete HIGHADJ", "adjustment word", site, 2, 1);
            } else {
                loss(src, "non-pointer PE fixup", "relocation-specific decoding", site, none, 1,
                     Status::Unsupported);
            }
            relocated(rec);
        }
        pos += block;
    }
}

void Visitor::addArray(U64 va, U64 size, U64 off) {
    constexpr auto f = Family::Initializers;
    const auto start = rva(va);
    if (!start || !checked_add_u64(va, size))
        return loss({f, off}, "invalid initializer extent", "mapped array", start, size);
    const U64 end = *start + size;
    const auto next = arrays.lower_bound(*start);
    if (next != arrays.end() && next->first == *start && next->second.end == end)
        return; // section and dynamic tag describe the same slots
    if ((next != arrays.end() && next->first < end) ||
        (next != arrays.begin() && std::prev(next)->second.end > *start))
        return loss({f, off}, "overlapping initializers", "consistent array extent", start, size);
    table(f, size / width);
    if (size % width)
        loss({f, off}, "partial initializer slot", "pointer-aligned array size", start, size);
    if (size)
        arrays.emplace(*start, Initializers{end, off});
}

void Visitor::peInitializers() {
    table(Family::Initializers, 0);
    for (const auto& s : image.sections()) {
        if (s.name.starts_with(".CRT$XI") || s.name.starts_with(".CRT$XC"))
            addArray(s.virtual_address, s.virtual_size ? s.virtual_size : s.file_size,
                     s.file_offset);
        else if (s.name == ".CRT")
            loss({Family::Initializers, s.file_offset}, "merged CRT sections",
                 "initializer boundary symbols", rva(s.virtual_address), s.virtual_size, none,
                 Status::Unsupported);
    }
    for (auto prefix : {std::string_view{"__xi_"}, std::string_view{"__xc_"}}) {
        Maybe first, last;
        for (const auto& sym : image.symbols()) {
            auto name = std::string_view{sym.name};
            if (name.starts_with("___"))
                name.remove_prefix(1);
            if (name.size() != prefix.size() + 1 || !name.starts_with(prefix))
                continue;
            if (name.back() == 'a')
                first = sym.virtual_address;
            if (name.back() == 'z')
                last = sym.virtual_address;
        }
        if (first && last && *last >= *first && *first >= base)
            addArray(*first, *last - *first, window(*first - base).offset);
    }
}

void Visitor::relocated(ImageRelocation rec) {
    const auto src = rec.source;
    const auto site = rec.site_rva;
    const bool code = rec.target_rva && executable(*rec.target_rva);
    const bool listed = functionSlots && std::ranges::binary_search(*functionSlots, site);
    if (listed)
        overridden.insert(site);
    if (!functionSlots)
        emit(src, sink.relocation(rec));
    if (code && (!functionSlots || listed || (functionEntry && functionEntry(*rec.target_rva))))
        emit(src, sink.address_use({src, Use::Relocation, site, *rec.target_rva}));
    const auto next = arrays.upper_bound(site);
    const bool init = !pe && next != arrays.begin() && site < std::prev(next)->second.end &&
                      (site - std::prev(next)->first) % width == 0;
    const auto w = window(site);
    const auto value = w.size >= width ? word(w.offset) : 0;
    // RELA bytes are not the relocated value. Suppress stale raw candidates;
    // remember only conflicting data slots and relocated initializers.
    if (!init && functionSlots)
        return;
    if (!init &&
        (!value || value < base || !executable(value - base) || rec.target_rva == value - base))
        return;
    auto& skipped = init ? skipArrays : skipData;
    if (skipped)
        return;
    const auto f = init ? Family::Initializers : Family::DataSlots;
    if (overridden.size() >= overrideLimit) {
        skipped = true;
        return loss({f, src.file_offset}, "relocation override limit",
                    "more slot tracking capacity", site, width, none, Status::Budget, overrideLimit,
                    overridden.size() + 1, "slots");
    }
    overridden.insert(site);
    if (init) {
        if (code)
            root({f, src.file_offset, src.detail}, Root::Initializer, *rec.target_rva, site);
        else
            loss({f, src.file_offset, src.detail}, "unresolved initializer",
                 "local relocation target", site, width, 1, Status::Unsupported);
    }
}

void Visitor::initializers() {
    constexpr auto f = Family::Initializers;
    if (skipArrays)
        return;
    for (const auto& [start, array] : arrays) {
        const auto w = window(start);
        const U64 n = (array.end - start) / width;
        const U64 available = std::min(n, w.size / width);
        if (available < n)
            loss({f, array.offset}, "truncated initializer array", "complete pointer slots",
                 start + available * width, (n - available) * width, n - available);
        if (!charge({f, w.offset}, available * width, start, array.end - start, available))
            continue;
        for (U64 i = 0; i < available; ++i) {
            raw(f);
            const U64 site = start + i * width;
            const U64 off = w.offset + i * width;
            const U64 va = word(off);
            if (!va || va == (wide ? max64 : UINT32_MAX) || overridden.contains(site))
                continue;
            if (va < base)
                loss({f, off}, "initializer below base", "pointer VA", site, width, 1);
            else
                root({f, off}, Root::Initializer, va - base, site);
        }
    }
}

void Visitor::dataSlots() {
    constexpr auto f = Family::DataSlots;
    if (skipData)
        return;
    // Do not reinterpret known loader metadata (especially in sectionless
    // ELF segments) as separate, untyped pointer-table evidence.
    std::ranges::sort(metadata, {}, &Window::offset);
    U64 previousEnd = 0;
    for (auto& w : metadata) {
        previousEnd = std::max(previousEnd, checked_add_u64(w.offset, w.size).value_or(w.offset));
        w.size = previousEnd - w.offset;
    }
    auto scan = [&](U64 begin, U64 size, U64 off) {
        const U64 padding = (width - (begin % width)) % width;
        if (size <= padding)
            return;
        const U64 start = begin + padding;
        const U64 n = (size - padding) / width;
        const auto w = window(start);
        const U64 available = w.offset == off + padding ? std::min(n, w.size / width) : 0;
        table(f, n);
        if (available < n)
            loss({f, off}, "truncated or conflicting data extent", "file-backed data slots",
                 start + available * width, (n - available) * width, n - available);
        if (!charge({f, off}, available * width, start, available * width, available))
            return;
        for (U64 i = 0; i < available; ++i) {
            raw(f);
            const U64 site = start + width * i;
            const ImageSource src{f, w.offset + width * i};
            const U64 va = word(src.file_offset);
            if (!va || va < base || !executable(va - base) || overridden.contains(site))
                continue;
            const auto it =
                std::ranges::upper_bound(metadata, src.file_offset, {}, &Window::offset);
            if (it != metadata.begin() && src.file_offset - it[-1].offset < it[-1].size)
                continue;
            emit(src, sink.address_use({src, Use::DataSlot, site, va - base}));
        }
    };
    if (functionSlots) {
        table(f, 0);
        for (const auto site : *functionSlots) {
            const auto w = window(site);
            if (overridden.contains(site) || executable(site) || site % width || w.size < width)
                continue;
            scan(site, width, w.offset);
        }
        return;
    }
    if (!pe) {
        const auto& sections = image.elf_section_headers();
        if (sections.empty()) {
            for (const auto& r : regions)
                if (!r.executable)
                    scan(r.begin, r.backed, r.offset);
        }
        for (const auto& s : sections) {
            if (s.type != 1 || !(s.flags & 2) || (s.flags & 4) || s.address < base ||
                s.name == ".eh_frame" || s.name == ".eh_frame_hdr" ||
                s.name == ".gcc_except_table" || s.name.starts_with(".got") || s.name == ".ctors" ||
                s.name == ".init_array" || s.name == ".preinit_array")
                continue;
            if (checked_add_u64(s.address, s.size) && checked_add_u64(s.offset, s.size))
                scan(s.address - base, s.size, s.offset);
            else
                loss({f, s.offset}, "invalid section extent", "representable data range");
        }
        return;
    }
    for (const auto& s : image.sections()) {
        if (s.executable || !s.readable || s.virtual_address < base || !s.file_size)
            continue;
        if (s.name == ".pdata" || s.name == ".reloc" || s.name == ".rsrc" ||
            s.name.starts_with(".CRT") || s.name == ".idata" || s.name == ".didat")
            continue;
        const U64 size = s.virtual_size ? std::min(s.file_size, s.virtual_size) : s.file_size;
        if (checked_add_u64(s.virtual_address, size) && checked_add_u64(s.file_offset, size))
            scan(s.virtual_address - base, size, s.file_offset);
    }
}

std::optional<Symbol> Visitor::symbol(SymbolTable syms, U64 index) const {
    const U64 stride = syms.stride;
    if (stride < (wide ? 24u : 16u) || index >= syms.entries.size / stride ||
        !fits_range(syms.entries.offset, (index + 1) * stride, bytes.size()))
        return none;
    const U64 off = syms.entries.offset + index * stride;
    const U64 info = off + (wide ? 4 : 12);
    return Symbol{word(off + width), u32(off), u16(info + 2), bytes[info],
                  static_cast<std::uint8_t>(bytes[info + 1] & 3)};
}

std::string_view Visitor::symbolName(ImageSource src, const SymbolTable& syms, const Symbol& sym) {
    const auto& s = syms.strings;
    if (sym.name >= s.size || !fits_range(s.offset, s.size, bytes.size()))
        return {};
    return text(src, {s.offset + sym.name, s.size - sym.name},
                syms.stringsRva ? checked_add_u64(*syms.stringsRva, sym.name) : none);
}

void Visitor::elfSymbols(SymbolTable syms) {
    constexpr auto imports = Family::Imports, exports = Family::Exports;
    const auto& data = syms.entries;
    const U64 stride = syms.stride;
    if (stride < (wide ? 24u : 16u)) {
        for (auto f : {imports, exports})
            loss({f, data.offset}, "invalid symbol stride", "ELF symbol records", syms.start,
                 data.size);
        return;
    }
    const U64 n = data.size / stride;
    const U64 available =
        data.offset < bytes.size() ? std::min(n, (bytes.size() - data.offset) / stride) : 0;
    for (auto f : {imports, exports}) {
        table(f, n);
        if (available < n || data.size % stride)
            loss({f, data.offset}, "partial dynamic symbols", "complete symbol table", syms.start,
                 data.size, n - available);
    }
    const bool readImports =
        charge({imports, data.offset}, available * stride, syms.start, data.size, available);
    const bool readExports =
        charge({exports, data.offset}, available * stride, syms.start, data.size, available);
    if (!readImports && !readExports)
        return;
    for (U64 i = 0; i < available; ++i) {
        if (readImports)
            raw(imports);
        if (readExports)
            raw(exports);
        const auto sym = *symbol(syms, i);
        if (!sym.external() || !sym.name)
            continue;
        const bool imported = !sym.section;
        if (imported ? !readImports : !readExports)
            continue;
        const auto type = sym.info & 15;
        if (!imported && (!sym.defined() || (sym.visibility != 0 && sym.visibility != 3) ||
                          (type != 2 && type != 10)))
            continue;
        const ImageSource src{imported ? imports : exports, data.offset + i * stride};
        const auto name = symbolName(src, syms, sym);
        if (name.empty()) {
            if (!budget(src.family).exhausted())
                loss(src, "invalid dynamic symbol name", "linked string table", none, none, 1);
            continue;
        }
        if (imported)
            emit(src, sink.import({src, none, {}, name}));
        else if (sym.value < base)
            loss(src, "export below base", "mapped symbol value", none, none, 1);
        else {
            const auto field = syms.start ? checked_add_u64(*syms.start, i * stride + width) : none;
            root(src, Root::Export, sym.value - base, field, name);
        }
    }
}

enum class Fixup { Relative, Absolute, Binding, Other };

Fixup fixup(Architecture arch, std::uint32_t type) {
    switch (arch) {
    case Architecture::X86:
    case Architecture::X86_64:
        if (type == 8)
            return Fixup::Relative;
        if (type == 1)
            return Fixup::Absolute;
        if (type == 6 || type == 7)
            return Fixup::Binding;
        break;
    case Architecture::ARM64:
        if (type == 1027)
            return Fixup::Relative;
        if (type == 257)
            return Fixup::Absolute;
        if (type == 1025 || type == 1026)
            return Fixup::Binding;
        break;
    case Architecture::ARM:
        if (type == 23)
            return Fixup::Relative;
        if (type == 2)
            return Fixup::Absolute;
        if (type == 21 || type == 22)
            return Fixup::Binding;
        break;
    case Architecture::RISCV32:
    case Architecture::RISCV64:
        if (type == 3)
            return Fixup::Relative;
        if (type == (arch == Architecture::RISCV32 ? 1u : 2u))
            return Fixup::Absolute;
        if (type == 5)
            return Fixup::Binding;
        break;
    default:
        break;
    }
    return Fixup::Other;
}

Maybe displaced(U64 value, std::int64_t delta) {
    if (delta >= 0)
        return checked_add_u64(value, static_cast<U64>(delta));
    const auto magnitude = U64{0} - static_cast<U64>(delta);
    return value >= magnitude ? Maybe{value - magnitude} : none;
}

void Visitor::elfRelocations(const RelTable& t) {
    constexpr auto f = Family::Relocations;
    const auto [off, size] = t.data;
    const bool packed = t.kind == 19, rela = t.kind == 4;
    const U64 stride = t.stride;
    if (stride < width * (packed ? 1 : rela ? 3 : 2))
        return loss({f, off}, "invalid relocation stride", "complete REL, RELA or RELR entries");
    const U64 n = size / stride;
    const U64 available = off < bytes.size() ? std::min(n, (bytes.size() - off) / stride) : 0;
    table(f, n);
    if (available < n || size % stride)
        loss({f, off}, "truncated ELF relocations", "complete relocation table", none, none,
             n - available);
    if (!charge({f, off}, available * stride, t.start, size, available))
        return;

    auto relative = [&](ImageSource src, U64 va) {
        if (va < base)
            return loss(src, "RELR below base", "mapped slot");
        const U64 site = va - base;
        ImageRelocation rec{src, site, 0, none, {}, none, none, true};
        const auto slot = window(site);
        if (slot.size < width)
            loss(src, "missing RELR addend", "file-backed slot", site, width);
        else if (auto target = rva(word(slot.offset)); target && region(*target))
            rec.target_rva = target;
        relocated(rec);
    };
    Maybe cursor;
    for (U64 i = 0; i < available; ++i) {
        raw(f);
        const U64 at = off + i * stride, va = word(at);
        const ImageSource src{f, at};
        if (packed) {
            if (!(va & 1)) {
                relative(src, va);
                cursor = checked_add_u64(va, width);
            } else {
                const U64 span = (width * 8 - 1) * width;
                if (!cursor || !checked_add_u64(*cursor, span)) {
                    loss(src, "invalid RELR bitmap", "preceding base and valid extent", none, none,
                         1);
                    cursor.reset();
                    continue;
                }
                for (U64 bit = 1; bit < width * 8; ++bit)
                    if (va & (U64{1} << bit))
                        relative({f, at, bit}, *cursor + (bit - 1) * width);
                *cursor += span;
            }
            continue;
        }
        const auto info = word(at + width);
        const auto type = static_cast<std::uint32_t>(wide ? info & UINT32_MAX : info & 255);
        const auto index = info >> (wide ? 32 : 8);
        if (!type)
            continue;
        if (va < base) {
            loss(src, "relocation below base", "mapped slot VA", none, none, 1);
            continue;
        }
        const U64 site = va - base;
        ImageRelocation rec{src, site, type, index};
        const auto how = fixup(image.architecture(), type);
        const auto slot = window(site);
        const auto sym = index ? symbol(t.symbols, index) : none;
        if (sym && sym->name)
            rec.symbol_name = symbolName(src, t.symbols, *sym);
        if (rela)
            rec.addend = wide ? std::bit_cast<std::int64_t>(word(at + width * 2))
                              : std::bit_cast<std::int32_t>(u32(at + width * 2));
        else if ((how == Fixup::Relative || how == Fixup::Absolute) && slot.size >= width)
            rec.addend = wide ? std::bit_cast<std::int64_t>(word(slot.offset))
                              : std::bit_cast<std::int32_t>(u32(slot.offset));
        const auto* mapped = region(site);
        Maybe target;
        if (!mapped || (how != Fixup::Other && !fits_range(site, width, mapped->end)))
            loss(src, "unmapped relocation", "mapped slot", site, width, 1);
        else if (index && (!sym || (sym->name && rec.symbol_name.empty())))
            loss(src, "unresolved symbol index", "linked symbol and string tables", site, width, 1);
        else if (how == Fixup::Other)
            loss(src, "non-pointer ELF relocation", "architecture-specific relocation semantics",
                 site, none, 1, Status::Unsupported);
        else if (how == Fixup::Relative && !index && rec.addend)
            target = wide ? static_cast<U64>(*rec.addend) : static_cast<std::uint32_t>(*rec.addend);
        else if (sym && !sym->section && sym->external() && !rec.symbol_name.empty() &&
                 (how == Fixup::Binding || how == Fixup::Absolute)) {
            const ImageSource binding{Family::Imports, at};
            emit(binding, sink.import({binding, site, {}, rec.symbol_name}));
        } else if (sym && sym->defined() && (sym->info & 15) != 10 &&
                   (how == Fixup::Absolute || how == Fixup::Binding)) {
            if (how == Fixup::Binding && image.architecture() != Architecture::ARM64)
                target = sym->value;
            else if (rec.addend)
                target = displaced(sym->value, *rec.addend);
            if (!target)
                loss(src, "missing or overflowing symbol addend", "representable symbol expression",
                     site, width, 1);
        } else
            loss(src, "unresolved ELF expression", "local symbol and decoded addend", site, width,
                 1, Status::Unsupported);
        if (target && *target >= base && region(*target - base))
            rec.target_rva = *target - base;
        relocated(rec);
    }
}

Maybe Visitor::dynamicCount(Window hash, Window gnu) const {
    if (hash.size >= 8)
        return u32(hash.offset + 4); // DT_HASH nchain
    if (gnu.size < 16)
        return none;
    const U64 buckets = u32(gnu.offset), first = u32(gnu.offset + 4);
    const U64 begin = 16 + width * u32(gnu.offset + 8);
    if (!buckets || !fits_range(begin, buckets * 4, gnu.size))
        return none;
    U64 last = 0;
    for (U64 i = 0; i < buckets; ++i)
        last = std::max<U64>(last, u32(gnu.offset + begin + 4 * i));
    if (!last)
        return first;
    if (last < first)
        return none;
    for (U64 at = begin + (buckets + last - first) * 4; at + 4 <= gnu.size; at += 4) {
        ++last;
        if (u32(gnu.offset + at) & 1)
            return last;
    }
    return none;
}

void Visitor::elfFacts() {
    const auto& sections = image.elf_section_headers();
    const U64 symSize = wide ? 24 : 16;
    auto symbols = [&](U64 index) -> SymbolTable {
        if (index >= sections.size())
            return {};
        const auto& s = sections[index];
        if (s.type != 2 && s.type != 11)
            return {};
        Window strings{};
        Maybe stringsRva;
        if (s.link < sections.size() && sections[s.link].type == 3) {
            strings = {sections[s.link].offset, sections[s.link].size};
            if (sections[s.link].flags & 2)
                stringsRva = rva(sections[s.link].address);
        }
        return {{s.offset, s.size},
                strings,
                s.entry_size ? s.entry_size : symSize,
                (s.flags & 2) ? rva(s.address) : none,
                stringsRva};
    };
    Window dyn{};
    Maybe dynRva;
    bool dynamicSeen{};
    auto dynamicTable = [&](U64 offset, U64 size, U64 va) {
        if (dynamicSeen && (dyn.offset != offset || dynRva != rva(va)))
            loss({Family::Dependencies, offset}, "conflicting dynamic tables",
                 "one loader dynamic table", rva(va), size);
        if (!size || !fits_range(offset, size, bytes.size()))
            loss({Family::Dependencies, offset}, "invalid dynamic extent",
                 "complete loader dynamic table", rva(va), size);
        dynamicSeen = true;
        dyn = {offset, size};
        dynRva = rva(va);
    };
    std::set<U64> symOffsets, relOffsets;
    for (U64 i = 0; i < sections.size(); ++i) {
        const auto& s = sections[i];
        if (s.type == 11 && symOffsets.insert(s.offset).second)
            elfSymbols(symbols(i));
        if (s.type == 6)
            dynamicTable(s.offset, s.size, s.address);
        if (!(s.flags & 2))
            continue;
        if (s.type == 14 || s.type == 16 || s.name == ".ctors" || s.name == ".init_array" ||
            s.name == ".preinit_array")
            addArray(s.address, s.size, s.offset);
        if (s.name == ".ARM.exidx")
            loss({Family::ExceptionHandlers, s.offset}, "ARM unwind table",
                 "EHABI personality decoding", rva(s.address), s.size, none, Status::Unsupported);
    }
    const auto& h = *image.elf_header();
    metadata.push_back({0, h.header_size});
    metadata.push_back({h.program_header_offset,
                        U64{h.program_header_entry_size} * image.elf_program_headers().size()});
    for (const auto& p : image.elf_program_headers()) {
        if (sections.empty() && p.type == 0x6474e550)
            loss({Family::ExceptionHandlers, p.offset}, "sectionless unwind index",
                 "bounded .eh_frame extent", rva(p.virtual_address), p.file_size, none,
                 Status::Unsupported);
        if (p.type == 2)
            dynamicTable(p.offset, p.file_size, p.virtual_address);
    }
    // Resolve repeatable DT_NEEDED entries only after the string table is known.
    std::array<Maybe, 38> tags{};
    Maybe gnuHash;
    const U64 length =
        dyn.offset < bytes.size() ? std::min(dyn.size, bytes.size() - dyn.offset) : 0;
    if (length)
        metadata.push_back({dyn.offset, length});
    bool terminated = !dyn.size;
    for (U64 pos = 0; pos + width * 2 <= length; pos += width * 2) {
        const U64 off = dyn.offset + pos, tag = word(off), value = word(off + width);
        if (!tag) {
            terminated = true;
            break;
        }
        if ((tag == 5 || tag == 10) && tags[tag] && *tags[tag] != value)
            loss({Family::Dependencies, off}, "conflicting dynamic string tables",
                 "unique DT_STRTAB and DT_STRSZ", dynRva, dyn.size);
        if (tag < tags.size())
            tags[tag] = value;
        if (tag == 0x6ffffef5)
            gnuHash = value;
        if (tag == 12) {
            constexpr auto f = Family::Initializers;
            table(f, 1);
            raw(f);
            const ImageSource src{f, off + width};
            if (value && value >= base)
                root(src, Root::Initializer, value - base,
                     dynRva ? checked_add_u64(*dynRva, pos + width) : none);
            else if (value)
                loss(src, "invalid DT_INIT", "mapped function VA", dynRva, dyn.size, 1);
        }
    }
    if (!terminated)
        for (auto f : {Family::Imports, Family::Exports, Family::Initializers, Family::Relocations,
                       Family::Dependencies})
            loss({f, dyn.offset}, "unterminated dynamic table", "DT_NULL", dynRva, dyn.size);
    auto fromVA = [&](Maybe va) { return va && *va >= base ? window(*va - base) : Window{}; };
    const auto strings = fromVA(tags[5]);
    table(Family::Dependencies, 0);
    for (U64 pos = 0; pos + width * 2 <= length; pos += width * 2) {
        const U64 off = dyn.offset + pos, tag = word(off);
        if (!tag)
            break;
        if (tag != 1)
            continue;
        const ImageSource dep{Family::Dependencies, off};
        table(dep.family, 1);
        raw(dep.family);
        const U64 index = word(off + width);
        std::string_view library;
        if (tags[10] && *tags[10] <= strings.size && index < *tags[10])
            library = text(dep, {strings.offset + index, *tags[10] - index}, dynRva);
        if (budget(dep.family).exhausted()) {
            count(dep.family).expected_records.reset();
            break;
        }
        if (library.empty())
            loss(dep, "invalid DT_NEEDED", "bounded DT_STRTAB and DT_STRSZ", dynRva, dyn.size, 1);
        else
            emit(dep, sink.dependency({dep, library, "needed"}));
    }
    for (auto [ptr, size] : {std::pair{25u, 27u}, std::pair{32u, 33u}}) {
        if (tags[ptr] && tags[size])
            addArray(*tags[ptr], *tags[size], fromVA(tags[ptr]).offset);
        else if (tags[ptr] || tags[size])
            loss({Family::Initializers, dyn.offset}, "incomplete initializer tags",
                 "array address and size", dynRva, dyn.size);
    }
    SymbolTable dynamic{};
    if (tags[6]) {
        const auto entries = fromVA(tags[6]);
        const U64 stride = tags[11].value_or(symSize);
        auto symbolCount = dynamicCount(fromVA(tags[4]), fromVA(gnuHash));
        if (symOffsets.contains(entries.offset)) {
            for (U64 i = 0; i < sections.size(); ++i)
                if (sections[i].type == 11 && sections[i].offset == entries.offset) {
                    dynamic = symbols(i);
                    break;
                }
        } else {
            const auto size = symbolCount ? checked_mul_u64(*symbolCount, stride) : none;
            if (!size || *size > entries.size || !tags[10] || *tags[10] > strings.size) {
                for (auto f : {Family::Imports, Family::Exports}) {
                    table(f, symbolCount);
                    loss({f, dyn.offset}, "unknown dynamic symbol extent",
                         "bounded symbol and string tables and hash count", dynRva, dyn.size,
                         symbolCount, symbolCount ? Status::Malformed : Status::Unsupported);
                }
            } else {
                dynamic = {{entries.offset, *size},
                           {strings.offset, *tags[10]},
                           stride,
                           rva(*tags[6]),
                           tags[5] ? rva(*tags[5]) : none};
                metadata.push_back(dynamic.entries);
                metadata.push_back(dynamic.strings);
                elfSymbols(dynamic);
            }
        }
    }
    for (const auto& s : sections) {
        if (s.type != 4 && s.type != 9 && s.type != 19)
            continue;
        if (s.info && s.info < sections.size() && !(sections[s.info].flags & 2))
            continue; // relocations of non-image debug sections have no image site
        const U64 stride = width * (s.type == 4 ? 3 : s.type == 9 ? 2 : 1);
        if (relOffsets.insert(s.offset).second)
            elfRelocations({{s.offset, s.size},
                            s.entry_size ? s.entry_size : stride,
                            s.type,
                            symbols(s.link),
                            (s.flags & 2) ? rva(s.address) : none});
    }
    auto dynamicRel = [&](unsigned ptr, unsigned size, unsigned ent, std::uint32_t kind) {
        if (!tags[ptr] && !tags[size])
            return;
        const auto data = fromVA(tags[ptr]);
        if (tags[ptr] && relOffsets.contains(data.offset))
            return;
        const U64 stride = tags[ent].value_or(width * (kind == 4 ? 3 : kind == 9 ? 2 : 1));
        if (!tags[ptr] || !tags[size] || *tags[size] > data.size || !kind) {
            const Maybe n = kind && tags[size] && stride ? Maybe{*tags[size] / stride} : none;
            table(Family::Relocations, n);
            return loss({Family::Relocations, dyn.offset}, "invalid dynamic relocation extent",
                        "mapped address, size and encoding", dynRva, dyn.size, n);
        }
        relOffsets.insert(data.offset);
        metadata.push_back({data.offset, *tags[size]});
        elfRelocations({{data.offset, *tags[size]}, stride, kind, dynamic, rva(*tags[ptr])});
    };
    dynamicRel(7, 8, 9, 4);     // DT_RELA
    dynamicRel(17, 18, 19, 9);  // DT_REL
    dynamicRel(36, 35, 37, 19); // DT_RELR
    dynamicRel(23, 2, tags[20] == 7 ? 9 : 19, tags[20] == 7 ? 4 : tags[20] == 17 ? 9 : 0);
    for (const auto& s : sections)
        if ((s.flags & 2) && s.name == ".eh_frame")
            elfFrames(s);
}

void Visitor::layoutLosses() {
    if (pe) {
        const auto* header = image.pe_header();
        if (!header || bytes.size() < 64) {
            loss({Family::Dependencies}, "missing PE header", "complete optional header");
            return;
        }
        const U64 opt = U64{u32(60)} + 24, first = opt + (wide ? 112 : 96);
        if (header->number_of_sections != image.sections().size())
            loss({Family::DataSlots, opt + header->optional_header_size}, "missing PE sections",
                 "complete section table");
        if (opt + header->optional_header_size < first || first > bytes.size()) {
            loss({Family::Dependencies, opt}, "missing PE directories", "directory count");
            return;
        }
        const auto declared = u32(first - 4);
        const bool complete = declared == image.pe_data_directories().size();
        if (!complete)
            loss({Family::Dependencies, first}, "incomplete PE directories",
                 "all declared loader directories");
        else
            table(Family::Dependencies, 0);
        for (auto [index, family] : {std::pair{0u, Family::Exports},
                                     {1u, Family::Imports},
                                     {3u, Family::ExceptionHandlers},
                                     {5u, Family::Relocations},
                                     {9u, Family::TlsCallbacks},
                                     {10u, Family::GuardCf},
                                     {13u, Family::DelayImports}}) {
            if (declared > index && index >= image.pe_data_directories().size())
                loss({family, first + index * 8}, "truncated PE directory list",
                     "declared optional header directories", first + index * 8, 8);
            else if (complete && family != Family::GuardCf && !directory(index))
                table(family, 0);
        }
        return;
    }
    const auto& h = *image.elf_header();
    const auto sh0 = h.section_header_offset;
    const bool extended = sh0 && h.section_header_entry_size >= (wide ? 64 : 40) &&
                          fits_range(sh0, h.section_header_entry_size, bytes.size()) &&
                          !u32(sh0 + 4);
    const U64 sections =
        !h.section_header_count && extended ? word(sh0 + (wide ? 32 : 20)) : h.section_header_count;
    const U64 programs = h.program_header_count == 0xffff && extended ? u32(sh0 + (wide ? 44 : 28))
                                                                      : h.program_header_count;
    auto check = [&](U64 off, U64 declared, U64 parsed, U64 limit, std::string_view unit) {
        if (declared == parsed && !(off && !declared))
            return;
        const bool capped = declared > limit;
        for (auto f : {Family::Exports, Family::Imports, Family::Relocations, Family::Initializers,
                       Family::ExceptionHandlers, Family::DataSlots, Family::Dependencies}) {
            count(f).expected_records.reset();
            loss({f, off}, "incomplete ELF layout", unit, none, none, none,
                 capped ? Status::Budget : Status::Malformed, capped ? Maybe{limit} : none,
                 capped ? Maybe{declared} : none, capped ? unit : std::string_view{});
        }
    };
    check(sh0, sections, image.elf_section_headers().size(), 262144, "ELF section headers");
    check(h.program_header_offset, programs, image.elf_program_headers().size(), 65536,
          "ELF program headers");
}

// Only CIE augmentation 'P' declares a personality. Neither an FDE's protected
// range nor an LSDA pointer is a handler address.
void Visitor::elfFrames(const ElfSectionHeader& s) {
    constexpr auto f = Family::ExceptionHandlers;
    const auto start = rva(s.address);
    const ImageSource section{f, s.offset};
    if (!start || !checked_add_u64(s.address, s.size) ||
        !fits_range(s.offset, s.size, bytes.size()))
        return loss(section, "truncated frame section", "complete .eh_frame", start, s.size);
    if (!charge(section, s.size, start, s.size))
        return;
    table(f, 0);
    const U64 end = s.offset + s.size;
    for (U64 off = s.offset; off < end;) {
        const ImageSource src{f, off};
        const U64 site = *start + (off - s.offset);
        U64 length = end - off >= 4 ? u32(off) : max64;
        if (!length)
            return;
        const bool extended = length == UINT32_MAX;
        U64 pos = off + (extended ? 12 : 4);
        if (extended)
            length = end - off >= 12 ? detail::rd64(bytes, off + 4, big) : max64;
        if (length < (extended ? 8u : 4u) || !fits_range(pos, length, end)) {
            count(f).expected_records.reset();
            return loss(src, "invalid frame length", "complete CIE or FDE", site, end - off);
        }
        off = pos + length;
        table(f, 1);
        raw(f);
        if (extended ? detail::rd64(bytes, pos, big) != 0 : u32(pos) != 0)
            continue;
        pos += extended ? 8 : 4;
        auto cie = [&]() -> bool {
            if (pos == off)
                return false;
            const auto version = bytes[pos++];
            if (version != 1 && version != 3 && version != 4)
                return false;
            const U64 aug = pos;
            while (pos < off && bytes[pos])
                ++pos;
            if (pos == off)
                return false;
            const U64 augEnd = pos++;
            if (aug == augEnd)
                return true;
            if (bytes[aug] != 'z')
                return false;
            if (version == 4 && (off - pos < 2 || bytes[pos++] != width || bytes[pos++] != 0))
                return false;
            auto leb = [&]() -> Maybe {
                U64 value = 0;
                for (unsigned shift = 0; shift < 64 && pos < off; shift += 7) {
                    const auto b = bytes[pos++];
                    if (shift == 63 && b > 1)
                        return none;
                    value |= U64(b & 127) << shift;
                    if (!(b & 128))
                        return value;
                }
                return none;
            };
            if (!leb() || !leb())
                return false;
            if (version == 1) {
                if (pos == off)
                    return false;
                ++pos;
            } else if (!leb())
                return false;
            const auto n = leb();
            if (!n || *n > off - pos)
                return false;
            const U64 limit = pos + *n;
            for (U64 i = aug + 1; i < augEnd; ++i) {
                const auto c = bytes[i];
                if (c == 'S')
                    continue;
                if (pos >= limit)
                    return false;
                const auto enc = bytes[pos++];
                if (c == 'L' || c == 'R')
                    continue;
                if (c != 'P' || ((enc & 0x70) && (enc & 0x70) != 0x10))
                    return false;
                const unsigned fmt = enc & 7;
                const U64 size = fmt == 0 ? width : fmt == 3 ? 4 : fmt == 4 ? 8 : 0;
                if (!size || size > limit - pos)
                    return false;
                const U64 field = *start + (pos - s.offset);
                const U64 value = size == 4 ? u32(pos) : detail::rd64(bytes, pos, big);
                Maybe addr = value;
                if (enc & 0x10) {
                    const std::int64_t delta =
                        size == 4 ? std::bit_cast<std::int32_t>(static_cast<std::uint32_t>(value))
                                  : std::bit_cast<std::int64_t>(value);
                    addr = (enc & 8) ? displaced(base + field, delta)
                                     : checked_add_u64(base + field, value);
                }
                if (!addr || *addr < base)
                    return false;
                U64 from = field;
                if (enc & 0x80) {
                    from = *addr - base;
                    const auto slot = window(from);
                    if (slot.size < width || !word(slot.offset) || word(slot.offset) < base ||
                        skipData || overridden.contains(from))
                        return false;
                    addr = word(slot.offset);
                }
                root({f, pos}, Root::ExceptionHandler, *addr - base, from);
                return true;
            }
            return true;
        };
        if (!cie())
            loss(src, "unresolved CIE augmentation", "supported encoding and local personality",
                 site, off - src.file_offset, 1, Status::Unsupported);
    }
}

void Visitor::run() {
    auto init = [&](Family f, std::string_view unit, std::string_view derivation) {
        count(f) = {f, Status::Missing, 0, 0, 0, none, 0, unit, derivation};
    };
    init(Family::Entry, "entry fields", "file header");
    init(Family::Exports, pe ? "EAT slots" : "dynamic symbols",
         pe ? "NumberOfFunctions" : "symbol table size or hash");
    init(Family::TlsCallbacks, "TLS slots", "null terminator");
    init(Family::Initializers, "initializer slots",
         pe ? "named CRT arrays and boundary symbols" : "array sizes and DT_INIT");
    init(Family::ExceptionHandlers, pe ? "runtime functions or SafeSEH entries" : "frame records",
         functionSlots ? "all records; first use of each distinct handler"
         : pe          ? "directory size or SafeSEH count"
                       : "CIE and FDE lengths");
    init(Family::Imports, pe ? "import thunks" : "dynamic symbols",
         pe ? "null terminators" : "symbol table size or hash");
    init(Family::DelayImports, "delay thunks", "null terminators");
    init(Family::GuardCf, "Guard CF entries", "GuardCFFunctionCount");
    init(Family::Relocations, pe ? "fixup words" : "relocation entries",
         functionSlots ? "all records; only referenced slots and function entries are reported"
         : pe          ? "block sizes"
                       : "table sizes and strides");
    init(Family::DataSlots, "aligned pointer slots",
         functionSlots ? "file-backed slots of call operands and tables without relocations"
                       : "file-backed non-executable data extents");
    init(Family::Dependencies, "loader requests",
         pe ? "normal and delay import descriptors" : "DT_NEEDED entries");
    if (!pe) {
        if (!functionSlots)
            accept(sink.guard_table({{Family::GuardCf}}));
        for (auto f : {Family::GuardCf, Family::DelayImports, Family::TlsCallbacks})
            count(f).status = Status::Unsupported;
    }
    const auto* elf = image.elf_header();
    if (!pe && (!elf || (elf->type != 2 && elf->type != 3))) {
        for (const auto& c : counts)
            if (c.status == Status::Missing)
                loss({c.family}, "no linked ELF address space", "ET_EXEC or ET_DYN image", none,
                     none, none, Status::Unsupported);
    } else {
        mappings();
        entry();
        if (pe) {
            layoutLosses();
            loadConfig();
            peImports(false);
            peImports(true);
            peExports();
            peTls();
            peHandlers();
            peRelocations();
            peInitializers();
        } else {
            elfFacts();
        }
        initializers();
        dataSlots();
        if (!pe)
            layoutLosses();
    }
    for (const auto& c : counts)
        if (requested(c.family))
            accept(sink.coverage(c));
}

struct LinkSink final : ImageFactSink {
    const std::function<void(const ImageImport&)>& on_import;
    const std::function<void(const ImageForward&)>& on_forward;

    LinkSink(const std::function<void(const ImageImport&)>& imports,
             const std::function<void(const ImageForward&)>& forwards)
        : on_import(imports), on_forward(forwards) {}
    Result<void> import(const ImageImport& row) override {
        on_import(row);
        return {};
    }
    Result<void> export_forward(const ImageForward& row) override {
        on_forward(row);
        return {};
    }
    Result<void> root(const ImageRoot&) override { return {}; }
    Result<void> dependency(const ImageDependency&) override { return {}; }
    Result<void> guard_table(const ImageGuardTable&) override { return {}; }
    Result<void> guard_target(const ImageGuardTarget&) override { return {}; }
    Result<void> relocation(const ImageRelocation&) override { return {}; }
    Result<void> address_use(const ImageAddressUse&) override { return {}; }
    Result<void> loss(const ImageLoss&) override { return {}; }
    Result<void> coverage(const ImageCoverage&) override { return {}; }
};

} // namespace

Result<void> visit_image_facts(const IBinaryImage& image, Bytes bytes, ImageFactSink& sink,
                               std::optional<std::span<const U64>> function_slots,
                               std::function<bool(U64)> function_entry) {
    if (image.format() != Format::PE && image.format() != Format::ELF)
        return make_error("image facts require a PE or ELF file");
    try {
        if (function_slots &&
            (!std::ranges::is_sorted(*function_slots) ||
             std::ranges::adjacent_find(*function_slots) != function_slots->end()))
            return make_error("expected sorted unique function slots");
        Visitor(image, bytes, sink, function_slots, std::move(function_entry)).run();
        return {};
    } catch (SinkFailure& failure) {
        return std::unexpected(std::move(failure.error));
    } catch (const std::exception& error) {
        return make_error(std::string("image facts: ") + error.what());
    }
}

Result<void> visit_pe_links(const IBinaryImage& image, Bytes bytes,
                            const std::function<void(const ImageImport&)>& on_import,
                            const std::function<void(const ImageForward&)>& on_forward) {
    if (image.format() != Format::PE)
        return make_error("image links require a PE file");
    try {
        LinkSink sink(on_import, on_forward);
        Visitor visitor(image, bytes, sink, std::nullopt, {});
        visitor.mappings();
        visitor.peImports(false);
        visitor.peImports(true);
        visitor.peExports();
        return {};
    } catch (const std::exception& error) {
        return make_error(std::string("image links: ") + error.what());
    }
}

} // namespace peelf::index
