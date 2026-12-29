#include <peelf/analysis/graphs/class_facts.hpp>

#include <peelf/foundation/endian_reader.hpp>
#include <peelf/foundation/parse_budget.hpp>

#include <algorithm>
#include <charconv>
#include <cstddef>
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

using Address = std::uint64_t;
using Bytes = std::span<const std::uint8_t>;
using Family = ClassFactFamily;
using Loss = ClassLossKind;
constexpr auto max_address = std::numeric_limits<Address>::max();

struct Region {
    Address start{};
    Bytes bytes{};
    bool executable{};
    [[nodiscard]] Address end() const { return start + bytes.size(); }
};

enum class Shape { Unknown, Leaf, Single, Multiple };

struct Type {
    ClassFact fact{};
    Shape shape{};
    bool conflicting{};
    std::vector<ClassBaseFact> edges{};
    std::size_t incoming{};
};

struct Table {
    VtableFact fact{};
    Address symbol_end{};
    bool conflicting_extent{};
};

struct Word {
    Address raw{};
    std::optional<Address> value{};
    const ElfRelocation* relocation{};
    bool conflict{};
    bool absolute{};
};

[[nodiscard]] std::string_view unversioned(std::string_view name) {
    return name.substr(0, name.find('@'));
}

[[nodiscard]] Shape meta_shape(std::string_view name) {
    name = unversioned(name);
    if (name == "_ZTVN10__cxxabiv117__class_type_infoE")
        return Shape::Leaf;
    if (name == "_ZTVN10__cxxabiv120__si_class_type_infoE")
        return Shape::Single;
    if (name == "_ZTVN10__cxxabiv121__vmi_class_type_infoE")
        return Shape::Multiple;
    return Shape::Unknown;
}

[[nodiscard]] bool class_encoding(std::string_view name) {
    if (name.starts_with('*'))
        name.remove_prefix(1);
    if (name.size() < 2 || name.find(' ') != name.npos)
        return false;
    if (name.starts_with('N'))
        return name.size() >= 4 && name.ends_with('E');
    if (name.starts_with('Z') || name.starts_with("St"))
        return name.size() >= 4;
    std::size_t length{};
    const auto [end, ec] = std::from_chars(name.data(), name.data() + name.size(), length);
    if (ec != std::errc{} || !length ||
        length > static_cast<std::size_t>(name.data() + name.size() - end))
        return false;
    const auto suffix = name.substr(static_cast<std::size_t>(end - name.data()) + length);
    return suffix.empty() || suffix.starts_with('B') ||
           (suffix.starts_with('I') && suffix.ends_with('E'));
}

class Reader {
  public:
    Reader(const IBinaryImage& image, Bytes bytes, ClassFactSink& sink,
           std::optional<std::span<const Address>> points)
        : image_(image), bytes_(bytes), sink_(sink), points_(points),
          layout_(TargetLayout::from_image(image)), width_(layout_.pointer_size()),
          base_(image.image_base()),
          limit_(detail::scaled_parse_limit(bytes.size(), 65536, 4, max_address)), budget_(limit_) {
    }

    Result<void> run(std::span<const Address> pe_publics);

  private:
    const IBinaryImage& image_;
    Bytes bytes_;
    ClassFactSink& sink_;
    std::optional<std::span<const Address>> points_;
    TargetLayout layout_;
    std::size_t width_;
    Address base_;
    Address limit_;
    detail::ParseBudget budget_;
    ClassFactCounts counts_{};
    std::vector<Region> regions_;
    std::map<Address, Type> types_;
    std::vector<Address> pending_;
    std::map<Address, Table> tables_;
    std::set<Address> boundaries_;
    std::set<Address> pe_labels_;
    std::set<Address> pe_points_;
    std::vector<std::uint32_t> pe_relocations_;
    std::map<Address, const ElfRelocation*> relocations_;
    std::map<std::string_view, std::optional<Address>> definitions_;
    std::map<Address, const Symbol*> descriptors_;
    std::map<Address, const Symbol*> groups_;
    std::map<Address, Shape> meta_;

    [[nodiscard]] ClassFactRange range(Address va, Address size) const {
        return {va - base_, va - base_ + size};
    }

    void loss(Family family, Loss kind, std::optional<ClassFactRange> scope,
              std::string_view reason, std::string_view needed) {
        deliver(sink_.on_loss({family, kind, scope, reason, needed}));
        ++counts_.losses;
    }

    void charge(Address amount, Family family, ClassFactRange scope);
    void map_regions();
    [[nodiscard]] std::vector<Region> table_regions();
    [[nodiscard]] const Region* region(Address va) const;
    [[nodiscard]] Bytes data(Address va) const;
    [[nodiscard]] std::optional<Address> code(Address va) const;
    [[nodiscard]] std::string_view name_at(Address va);
    [[nodiscard]] Word word(Address va, const EndianReader& rd, std::size_t offset) const;
    [[nodiscard]] std::optional<Address> msvc_ref(std::uint32_t value) const;
    [[nodiscard]] std::string_view msvc_name(Address va);
    bool msvc_type(Address va, std::optional<Address> hierarchy);
    void msvc_symbols(std::span<const Address> pe_publics);
    void msvc_tables(std::span<const Address> pe_publics);
    void msvc_relocations();
    [[nodiscard]] bool relocated(Address va) const;
    [[nodiscard]] Address msvc_end(Address va, const Table& table, Bytes bytes);
    void msvc_bases(Address va, Type& type);
    void elf_symbols();
    bool elf_type(Address va, bool referenced);
    void elf_tables();
    void elf_bases(Address va, Type& type);
    void emit_types();
    void emit_table(Address va, const Table& table);

    // Unwind immediately even if a sink stops inside nested record discovery.
    static void deliver(Result<void> result) {
        if (!result)
            throw std::move(result.error());
    }
};

struct BudgetStop {};

void Reader::charge(Address amount, Family family, ClassFactRange scope) {
    if (!budget_.charge(amount)) {
        deliver(sink_.on_loss({family, Loss::Budget, scope, "aliased input work budget exhausted",
                               "non-overlapping mappings and record extents", limit_,
                               checked_add_u64(budget_.used(), amount).value_or(max_address)}));
        ++counts_.losses;
        throw BudgetStop{};
    }
}

void Reader::map_regions() {
    auto add = [&](const auto& section) {
        if ((!section.readable && !section.executable) || !section.file_size)
            return;
        const auto start = section.virtual_address;
        const auto size = section.virtual_size ? std::min(section.virtual_size, section.file_size)
                                               : section.file_size;
        const auto end = checked_add_u64(start, size);
        if (!end || start < base_ || (!layout_.is_64bit() && *end > (1ULL << 32))) {
            loss(Family::Image, Loss::Malformed, {}, "invalid mapping address",
                 "representable image-relative mapping");
            return;
        }
        if (section.file_offset > bytes_.size() || size > bytes_.size() - section.file_offset) {
            loss(Family::Image, Loss::Malformed, range(start, size), "truncated mapping",
                 "complete file-backed bytes");
            return;
        }
        charge(size, Family::Image, range(start, size));
        regions_.push_back({start,
                            bytes_.subspan(static_cast<std::size_t>(section.file_offset),
                                           static_cast<std::size_t>(size)),
                            section.executable});
    };
    for (const auto& section : image_.sections())
        add(section);
    if (regions_.empty() && image_.format() == Format::ELF) {
        for (const auto& segment : image_.segments())
            if (segment.type == 1)
                add(segment);
    }
    std::ranges::sort(regions_, {}, &Region::start);
    std::size_t kept = 0;
    for (std::size_t i = 0; i < regions_.size();) {
        auto end = regions_[i].end();
        auto next = i + 1;
        while (next < regions_.size() && regions_[next].start < end)
            end = std::max(end, regions_[next++].end());
        if (next != i + 1) {
            loss(Family::Image, Loss::Ambiguous, range(regions_[i].start, end - regions_[i].start),
                 "overlapping virtual mappings", "unique file backing");
        } else {
            regions_[kept++] = regions_[i];
        }
        i = next;
    }
    regions_.resize(kept);
}

const Region* Reader::region(Address va) const {
    auto it = std::ranges::upper_bound(regions_, va, {}, &Region::start);
    if (it == regions_.begin())
        return nullptr;
    --it;
    return va < it->end() ? &*it : nullptr;
}

Bytes Reader::data(Address va) const {
    const auto* r = region(va);
    if (!r || r->executable)
        return {};
    return r->bytes.subspan(static_cast<std::size_t>(va - r->start));
}

std::optional<Address> Reader::code(Address va) const {
    if (layout_.architecture == Architecture::ARM)
        va &= ~Address{1};
    const auto* r = va ? region(va) : nullptr;
    if (r && r->executable)
        return va - base_;
    return {};
}

std::string_view Reader::name_at(Address va) {
    const auto bytes = data(va);
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        charge(1, Family::Class, range(va, i + 1));
        if (bytes[i] == 0)
            return {reinterpret_cast<const char*>(bytes.data()), i};
        if (bytes[i] < 0x20 || bytes[i] > 0x7e)
            break;
    }
    return {};
}

// Operate in link-time VAs. A RELATIVE addend already includes the preferred
// address: no runtime load bias is applied. Never index the flattened ELF
// symbol vector with a relocation's section-local symbol index.
Word Reader::word(Address va, const EndianReader& rd, std::size_t offset) const {
    const auto raw = *rd.read_pointer(offset);
    const auto it = relocations_.find(va);
    if (it == relocations_.end())
        return {raw, raw};
    const auto* rel = it->second;
    Word out{raw, {}, rel, !rel};
    if (!rel)
        return out;
    Address absolute = 1, relative = 8;
    switch (layout_.architecture) {
    case Architecture::ARM:
        absolute = 2;
        relative = 23;
        break;
    case Architecture::ARM64:
        absolute = 257;
        relative = 1027;
        break;
    case Architecture::RISCV32:
    case Architecture::RISCV64:
        absolute = layout_.is_64bit() ? 2 : 1;
        relative = 3;
        break;
    case Architecture::PowerPC:
        relative = 22;
        break;
    default:
        break;
    }
    if (rel->type == relative && !rel->symbol_index && rel->symbol_name.empty()) {
        out.value = rel->has_addend
                        ? checked_apply_signed_displacement(0, rel->addend, layout_.address_width)
                        : std::optional<Address>(raw);
    } else if (rel->type == absolute && !rel->symbol_name.empty()) {
        out.absolute = true;
        const auto def = definitions_.find(rel->symbol_name);
        if (def != definitions_.end() && def->second) {
            const auto addend = rel->has_addend ? rel->addend : *rd.read_signed_pointer(offset);
            out.value =
                checked_apply_signed_displacement(*def->second, addend, layout_.address_width);
        }
    }
    return out;
}

std::optional<Address> Reader::msvc_ref(std::uint32_t value) const {
    if (value == 0)
        return {};
    return checked_add_u64(layout_.is_64bit() ? base_ : 0, value);
}

std::string_view Reader::msvc_name(Address va) {
    if (va % width_ || data(va).size() <= 2 * width_)
        return {};
    const auto name = name_at(va + 2 * width_);
    if (name.size() < 7 || !(name.starts_with(".?AV") || name.starts_with(".?AU")))
        return {};
    // In .?AUNested@?A0x1234abcd@1@ the type is name 0 and the repeated
    // anonymous namespace is name 1. Other scopes can change that numbering.
    constexpr std::string_view backref = "@1@";
    if (name.ends_with(backref)) {
        constexpr std::string_view prefix = "@?A0x";
        constexpr std::string_view identifier =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_$0123456789";
        const auto scope = name.find('@', 4);
        const auto type = name.substr(4, scope - 4);
        const auto suffix = name.substr(scope);
        if (type.empty() || (type.front() >= '0' && type.front() <= '9') ||
            type.find_first_not_of(identifier) != type.npos || !suffix.starts_with(prefix) ||
            suffix.size() != prefix.size() + 8 + backref.size() ||
            suffix.substr(prefix.size(), 8).find_first_not_of("0123456789abcdefABCDEF") !=
                name.npos)
            return {};
        return name;
    }
    // A function-local class ends in its enclosing function signature,
    // e.g. .?AUInner@?1??local_user@@YAHXZ@. Keep the entire scope.
    if (!name.ends_with("@@")) {
        const auto scope = name.find("@?", 5);
        if (!name.ends_with("Z@") || scope == name.npos)
            return {};
        auto local = name.substr(scope + 2);
        if (local.front() >= '0' && local.front() <= '9')
            local.remove_prefix(1);
        else {
            const auto end = local.find_first_not_of("ABCDEFGHIJKLMNOP");
            if (!end || end == local.npos || local[end] != '@')
                return {};
            local.remove_prefix(end + 1);
        }
        if (!local.starts_with("??") || local.find("@@", 3) == local.npos)
            return {};
    }
    return name;
}

bool Reader::msvc_type(Address va, std::optional<Address> hierarchy) {
    auto found = types_.find(va);
    if (found == types_.end()) {
        const auto name = msvc_name(va);
        if (name.empty())
            return false;
        found = types_.try_emplace(va).first;
        found->second.fact = {RttiAbiKind::Msvc, range(va, 2 * width_ + name.size() + 1),
                              va + 2 * width_ - base_, name};
        boundaries_.insert(va);
    }
    auto& type = found->second;
    if (hierarchy && !type.conflicting) {
        if (*hierarchy < base_ || data(*hierarchy).size() < 16 || *hierarchy % 4) {
            loss(Family::Base, Loss::Malformed, type.fact.descriptor, "invalid hierarchy reference",
                 "mapped class hierarchy descriptor");
        } else if (!type.fact.hierarchy_rva) {
            type.fact.hierarchy_rva = *hierarchy - base_;
            boundaries_.insert(*hierarchy);
            pending_.push_back(va);
        } else if (type.fact.hierarchy_rva != *hierarchy - base_) {
            type.conflicting = true;
            type.fact.hierarchy_rva.reset();
            type.fact.declared_base_count.reset();
            loss(Family::Base, Loss::Ambiguous, type.fact.descriptor, "conflicting hierarchies",
                 "unique hierarchy for this descriptor");
        }
    }
    return true;
}

std::vector<Region> Reader::table_regions() {
    if (!points_)
        return regions_;
    std::vector<Region> result;
    if (image_.format() == Format::PE) {
        for (const auto va : pe_points_) {
            if (va - base_ < width_ || data(va - width_).size() < 2 * width_)
                continue;
            const auto header = va - width_;
            result.push_back({header, data(header).first(width_), false});
        }
    } else {
        for (const auto& [va, group] : groups_) {
            if (!group || !group->size || group->size % width_ || group->size > data(va).size())
                continue;
            charge(group->size, Family::Vtable, range(va, group->size));
            result.push_back({va, data(va).first(static_cast<std::size_t>(group->size)), false});
        }
    }
    return result;
}

void Reader::msvc_symbols(std::span<const Address> pe_publics) {
    auto designate = [&](Address rva, Address size, bool selected) {
        const auto va = checked_add_u64(base_, rva);
        const auto bytes = va ? data(*va) : Bytes{};
        if (!bytes.empty())
            pe_labels_.insert(*va);
        if (!va || *va % width_ || bytes.size() < width_) {
            std::optional<ClassFactRange> scope;
            if (const auto end = checked_add_u64(rva, width_))
                scope = ClassFactRange{rva, *end};
            loss(Family::Vtable, Loss::Malformed, scope, "invalid address point",
                 "aligned, file-backed MSVC vftable public");
            return;
        }
        if (points_) {
            pe_points_.insert(*va);
            if (!selected && !tables_.contains(*va))
                return;
        }
        auto [it, added] = tables_.try_emplace(*va);
        auto& table = it->second;
        if (added)
            table.fact = {RttiAbiKind::Msvc, {}, rva, range(*va, width_), {}, rva};
        if (!size)
            return;
        const auto end = *va + std::min<Address>(size, bytes.size());
        if (size % width_ || size > bytes.size() || (table.symbol_end && table.symbol_end != end))
            table.conflicting_extent = true;
        table.symbol_end = table.symbol_end ? std::min(table.symbol_end, end) : end;
    };
    if (points_)
        for (auto rva : *points_)
            designate(rva, 0, true);
    for (auto rva : pe_publics)
        designate(rva, 0, false);
    auto symbol = [&](Address va, std::string_view name, Address size) {
        if (data(va).empty())
            return;
        if (name.starts_with("??_7") || name.starts_with("??_S")) {
            designate(va - base_, size, false);
        } else {
            pe_labels_.insert(va);
            if (!points_ && (name.starts_with("??_R0?AV") || name.starts_with("??_R0?AU")) &&
                !msvc_type(va, {}))
                loss(Family::Class, Loss::Malformed, range(va, 1), "invalid type descriptor symbol",
                     "mapped MSVC class descriptor");
        }
    };
    for (const auto& sym : image_.symbols())
        symbol(sym.virtual_address, sym.name, sym.size);
    for (const auto& exp : image_.exports())
        if (exp.forwarder.empty())
            symbol(exp.virtual_address, exp.name, 0);
}

void Reader::msvc_tables(std::span<const Address> pe_publics) {
    const bool check_missing =
        points_ && layout_.architecture == Architecture::X86_64 && sink_.check_unlisted_tables();
    if (points_ && points_->empty() && !check_missing)
        return;
    msvc_symbols(pe_publics);
    if (check_missing) {
        // Follow only native fixups to revision-1 self-identifying locators.
        // Add headers to inspect, not address points to publish.
        msvc_relocations();
        for (const auto rva : pe_relocations_) {
            const auto va = checked_add_u64(base_, rva);
            if (!va || *va % width_)
                continue;
            const EndianReader header(data(*va), layout_);
            if (!header.can_read(0, 2 * width_) || tables_.contains(*va + width_))
                continue;
            const auto col = *header.read_pointer(0);
            const EndianReader loc(data(col), layout_);
            if (loc.can_read(0, 24) && *loc.read_u32(0) == 1 && msvc_ref(*loc.read_u32(20)) == col)
                pe_points_.insert(*va + width_);
        }
    }
    const auto signature = layout_.is_64bit() ? 1u : 0u;
    const auto col_size = layout_.is_64bit() ? 24u : 20u;
    const auto regions = table_regions();
    for (const auto& r : regions) {
        if (r.executable)
            continue;
        const EndianReader rd(r.bytes, layout_);
        for (auto off = static_cast<std::size_t>((width_ - r.start % width_) % width_);
             rd.can_read(off, width_); off += width_) {
            const auto col = *rd.read_pointer(off);
            if (!col || col % 4 || col < base_)
                continue;
            const EndianReader loc(data(col), layout_);
            if (!loc.can_read(0, col_size) || *loc.read_u32(0) != signature)
                continue;
            const auto td = msvc_ref(*loc.read_u32(12));
            const auto chd = msvc_ref(*loc.read_u32(16));
            const bool self = !signature || msvc_ref(*loc.read_u32(20)) == col;
            const auto header = r.start + off;
            const auto point = header + width_;
            const auto known = tables_.find(point);
            const bool unlisted = points_ && known == tables_.end();
            if (unlisted) {
                // A neighboring symbol is only a boundary. An independent
                // header and first-slot fixup can also witness an omission.
                if (!self || !td || !chd || (!signature && data(*chd).size() < 16) ||
                    msvc_name(*td).empty())
                    continue;
                boundaries_.insert(header);
                if (!check_missing || !relocated(header) || !relocated(point) || *loc.read_u32(8) ||
                    *chd % 4 || data(*chd).size() < 16 ||
                    !code(*EndianReader(data(point), layout_).read_pointer(0)))
                    continue;
            }
            if (!td || !chd || (!signature && data(*chd).size() < 16)) {
                if (signature && self)
                    loss(Family::Vtable, Loss::Malformed, range(col, col_size),
                         "incomplete locator", "type and hierarchy references");
                continue;
            }
            if (!self || !msvc_type(*td, chd)) {
                if ((signature && self) || (!self && data(*td).size() > 2 * width_ &&
                                            name_at(*td + 2 * width_).starts_with(".?A")))
                    loss(Family::Vtable, Loss::Malformed, range(col, col_size),
                         "invalid complete object locator", "matching self and type references");
                continue;
            }
            const auto offset = static_cast<std::int64_t>(*loc.read_u32(4));
            const auto cd = *loc.read_u32(8);
            VtableFact fact{RttiAbiKind::Msvc,
                            *td - base_,
                            point - base_,
                            range(header, width_),
                            col - base_,
                            known == tables_.end() ? std::nullopt : known->second.fact.symbol_rva,
                            -offset,
                            {},
                            cd};
            if (!cd)
                fact.object_offset = offset;
            else
                loss(Family::Vtable, Loss::Missing, range(col, col_size),
                     "construction displacement required", "complete object layout");
            boundaries_.insert(header);
            boundaries_.insert(col);
            if (unlisted)
                deliver(sink_.on_unlisted_table(fact));
            else
                tables_[point].fact = fact;
        }
    }
    for (const auto& [va, table] : tables_) {
        if (!table.fact.locator_rva)
            loss(Family::Vtable, Loss::Missing, table.fact.header,
                 "vftable public without validated locator", "MSVC RTTI or type records");
    }
    if (!check_missing && !tables_.empty())
        msvc_relocations();
}

void Reader::msvc_relocations() {
    const auto native = layout_.is_64bit() ? 10u : 3u; // DIR64 or HIGHLOW
    for (const auto& block : image_.pe_base_relocations()) {
        for (std::size_t i = 0; i < block.entries.size(); ++i) {
            const auto& entry = block.entries[i];
            if (entry.type == 4) {
                ++i; // HIGHADJ consumes a second word, not another site.
            } else if (entry.type == native) {
                pe_relocations_.push_back(entry.rva);
            }
        }
    }
    std::ranges::sort(pe_relocations_);
}

bool Reader::relocated(Address va) const {
    return std::ranges::binary_search(pe_relocations_, va - base_);
}

Address Reader::msvc_end(Address va, const Table& table, Bytes bytes) {
    const auto mapped_end = va + bytes.size();
    auto limit = mapped_end;
    if (const auto next = boundaries_.lower_bound(va); next != boundaries_.end())
        limit = std::min(limit, *next);
    // A label at this point may just be another spelling of the same public.
    if (const auto next = pe_labels_.upper_bound(va); next != pe_labels_.end())
        limit = std::min(limit, *next);
    if (table.symbol_end && !table.conflicting_extent && table.symbol_end <= limit)
        return table.symbol_end;

    // A public names slot zero, not a locator one word before it. Only a
    // validated locator (in boundaries_) can take that word from its neighbor.
    if (table.symbol_end)
        limit = std::min(limit, table.symbol_end);
    const bool adjacent = limit < mapped_end && (limit - va) % width_ == 0;
    limit -= (limit - va) % width_;
    const EndianReader rd(bytes, layout_);
    auto end = va;
    std::string_view reason = "MSVC vftable address point without corroborated slot extent";
    if (limit != va) {
        end += width_;
        const bool fixups = relocated(va) || (end < limit && relocated(end));
        if ((fixups || adjacent) && code(*rd.read_pointer(0))) {
            // Executable-looking words alone do not establish membership.
            // Keep a native relocation prefix, or a callable run directly
            // abutting a known record in an image without those fixups.
            auto cursor = end;
            while (cursor < limit && (!fixups || relocated(cursor)) &&
                   code(*rd.read_pointer(static_cast<std::size_t>(cursor - va))))
                cursor += width_;
            if (fixups) {
                end = cursor;
                reason = "MSVC vftable extent supported only by a native relocation prefix";
            } else if (adjacent && cursor == limit) {
                end = cursor;
                reason = "MSVC vftable callable prefix reaches an adjacent record";
            }
        }
    }
    if (!table.symbol_end && layout_.architecture == Architecture::X86_64 && table.fact.class_rva &&
        table.fact.object_offset == 0) {
        const auto& owner = types_.at(base_ + *table.fact.class_rva);
        const auto count = sink_.primary_slots(owner.fact.raw_name);
        if (count && *count > (end - va) / width_ && *count <= (limit - va) / width_) {
            const auto bytes_needed = *count * width_;
            Address offset = 0;
            while (offset < bytes_needed &&
                   code(*rd.read_pointer(static_cast<std::size_t>(offset))))
                offset += width_;
            if (offset == bytes_needed) {
                end = va + bytes_needed;
                reason = "MSVC primary vftable callable prefix supported by CodeView shape";
            }
        }
    }
    if (table.symbol_end)
        reason = "MSVC vftable symbol size conflicts with another extent or mapping";
    loss(Family::Vtable, table.symbol_end ? Loss::Ambiguous : Loss::Missing,
         end == va ? table.fact.header : range(va, end - va), reason,
         "exact MSVC vftable symbol size or compiler slot count");
    return end;
}

void Reader::msvc_bases(Address va, Type& type) {
    auto& fact = type.fact;
    if (!fact.hierarchy_rva || fact.declared_base_count)
        return;
    const auto chd = base_ + *fact.hierarchy_rva;
    const EndianReader header(data(chd), layout_);
    const auto count = *header.read_u32(8);
    const auto array = msvc_ref(*header.read_u32(12));
    fact.declared_base_count = count;
    if (*header.read_u32(0) != 0 || !array || *array % 4 || !count ||
        count > data(*array).size() / 4) {
        loss(Family::Base, Loss::Malformed, range(chd, 16), "invalid base class array",
             "bounded hierarchy and self descriptor");
        return;
    }
    charge(Address{count} * 4, Family::Base, range(chd, 16));
    const EndianReader entries(data(*array), layout_);
    boundaries_.insert(*array);
    // MSVC stores a preorder traversal including self. Skip each direct
    // child's entire subtree; grandchildren are not additional direct bases.
    std::set<Address> seen;
    for (Address i = 0; i < count;) {
        const auto at = *array + i * 4;
        const auto bcd = msvc_ref(*entries.read_u32(static_cast<std::size_t>(4 * i)));
        if (!bcd || *bcd % 4 || data(*bcd).size() < 24) {
            loss(Family::Base, Loss::Malformed, range(at, 4), "missing base descriptor",
                 "valid subtree extent");
            break;
        }
        boundaries_.insert(*bcd);
        const EndianReader rd(data(*bcd), layout_);
        const auto target = msvc_ref(*rd.read_u32(0));
        const auto nested = *rd.read_u32(4);
        const auto mdisp = *rd.read_i32(8);
        const auto pdisp = *rd.read_i32(12);
        const auto vdisp = *rd.read_i32(16);
        const auto flags = *rd.read_u32(20);
        if (nested >= count - i ||
            (!i && (target != va || nested != count - 1 || mdisp != 0 || pdisp != -1))) {
            loss(Family::Base, Loss::Malformed, range(*bcd, 24), "invalid hierarchy shape",
                 "matching self and bounded subtree counts");
            break;
        }
        if (!i) {
            ++i;
            continue;
        }
        std::optional<Address> hierarchy;
        if ((flags & 0x40u) && rd.can_read(24, 4))
            hierarchy = msvc_ref(*rd.read_u32(24));
        if (!target || *target == va || pdisp < -1 || !seen.insert(*target).second ||
            !msvc_type(*target, hierarchy)) {
            loss(Family::Base, Loss::Malformed, range(*bcd, 24), "invalid base identity or PMD",
                 "distinct type descriptor and valid displacement");
        } else {
            const bool virt = pdisp != -1 || (flags & 0x10u);
            type.edges.push_back({RttiAbiKind::Msvc, va - base_, *target - base_, range(*bcd, 24),
                                  at - base_, i, mdisp, virt ? std::nullopt : std::optional(mdisp),
                                  pdisp, vdisp, flags, virt});
        }
        i += Address{nested} + 1;
    }
}

void Reader::elf_symbols() {
    std::set<std::string_view> referenced;
    for (const auto& rel : image_.elf_relocations()) {
        if (!rel.type || data(rel.offset).empty())
            continue;
        auto [it, inserted] = relocations_.emplace(rel.offset, &rel);
        if (!inserted)
            it->second = nullptr;
        if (!rel.symbol_name.empty())
            referenced.insert(rel.symbol_name);
    }
    for (const auto& sym : image_.symbols()) {
        const auto va = sym.virtual_address;
        if (sym.name.empty())
            continue;
        const bool defined = sym.section_index && sym.section_index < 0xff00 && region(va);
        if (referenced.contains(sym.name)) {
            const auto [def, inserted] = definitions_.emplace(sym.name, va);
            if (!defined || (!inserted && def->second != va))
                def->second.reset();
        }
        if (!defined || data(va).empty())
            continue;
        const auto name = unversioned(sym.name);
        if (sym.type == 1 || name.starts_with("_ZTI") || name.starts_with("_ZTV") ||
            name.starts_with("_ZTC"))
            boundaries_.insert(va);
        const auto shape = meta_shape(name);
        if (shape != Shape::Unknown) {
            if (const auto point = checked_add_u64(va, 2 * width_)) {
                auto [it, added] = meta_.emplace(*point, shape);
                if (!added && it->second != shape)
                    it->second = Shape::Unknown;
            }
        } else if (name.starts_with("_ZTC") ||
                   ((name.starts_with("_ZTI") || name.starts_with("_ZTV")) &&
                    class_encoding(name.substr(4)))) {
            auto& symbols = name.starts_with("_ZTI") ? descriptors_ : groups_;
            auto [it, added] = symbols.emplace(va, &sym);
            if (!added && it->second) {
                if (unversioned(it->second->name) != name ||
                    (sym.size && it->second->size && sym.size != it->second->size)) {
                    it->second = nullptr;
                    loss(Family::Image, Loss::Ambiguous, range(va, 1), "conflicting RTTI symbols",
                         "unambiguous symbol identity and extent");
                } else if (sym.size) {
                    it->second = &sym;
                }
            }
        }
    }
    for (const auto& [va, sym] : descriptors_) {
        if (sym && !elf_type(va, true))
            loss(Family::Class, Loss::Malformed, range(va, 1), "invalid typeinfo symbol",
                 "consistent typeinfo, name and mapping");
    }
}

bool Reader::elf_type(Address va, bool referenced) {
    if (types_.contains(va))
        return true;
    const EndianReader rd(data(va), layout_);
    if (!va || va % width_ || !rd.can_read(0, 2 * width_))
        return false;
    const auto vptr = word(va, rd, 0);
    Shape shape = Shape::Unknown;
    if (vptr.absolute) {
        const auto& rel = *vptr.relocation;
        if (rel.symbol_name.starts_with("_ZTVN10__cxxabiv1") &&
            meta_shape(rel.symbol_name) == Shape::Unknown)
            return false;
        const auto addend = rel.has_addend ? rel.addend : *rd.read_signed_pointer(0);
        if (addend == static_cast<std::int64_t>(2 * width_))
            shape = meta_shape(rel.symbol_name);
    } else if (vptr.value) {
        if (const auto kind = meta_.find(*vptr.value); kind != meta_.end())
            shape = kind->second;
    }
    const auto symbol = descriptors_.find(va);
    const auto* sym = symbol == descriptors_.end() ? nullptr : symbol->second;
    if (symbol != descriptors_.end() && !sym)
        return false;
    if (shape == Shape::Unknown &&
        (!referenced || (!sym && (!vptr.value || !*vptr.value || data(*vptr.value).empty()))))
        return false;
    const auto name_ptr = word(va + width_, rd, width_).value;
    if (!name_ptr || !*name_ptr)
        return false;
    const auto name = name_at(*name_ptr);
    const auto spelling = name.starts_with('*') ? name.substr(1) : name;
    if (!class_encoding(name) || (sym && (unversioned(sym->name).substr(4) != spelling ||
                                          (sym->size && sym->size < 2 * width_))))
        return false;
    auto& type = types_[va];
    type.fact = {RttiAbiKind::Itanium, range(va, 2 * width_), *name_ptr - base_, name, va - base_};
    type.shape = shape;
    if (shape == Shape::Unknown && (vptr.relocation || vptr.conflict)) {
        loss(Family::Class, vptr.conflict ? Loss::Ambiguous : Loss::Unsupported, range(va, width_),
             "unrecognized typeinfo vptr relocation", "unique supported class typeinfo relocation");
    } else if (shape == Shape::Unknown && sym && sym->size) {
        loss(Family::Class, Loss::Missing, range(va, width_), "typeinfo layout from symbol extent",
             "confirming ABI typeinfo vptr");
        if (sym->size == 2 * width_)
            type.shape = Shape::Leaf;
        else if (sym->size == 3 * width_)
            type.shape = Shape::Single;
        else if (sym->size >= 4 * width_ + 8 && (sym->size - 8) % (2 * width_) == 0)
            type.shape = Shape::Multiple;
    }
    pending_.push_back(va);
    boundaries_.insert(va);
    boundaries_.insert(*name_ptr);
    return true;
}

void Reader::elf_tables() {
    elf_symbols();
    std::set<Address> seen_groups;
    std::map<Address, Address> group_owners;
    for (const auto& r : table_regions()) {
        if (r.executable)
            continue;
        const EndianReader rd(r.bytes, layout_);
        for (auto off = static_cast<std::size_t>((width_ - r.start % width_) % width_);
             rd.can_read(off, 2 * width_); off += width_) {
            const auto header = r.start + off;
            const auto top = word(header, rd, off);
            if (top.relocation || top.conflict || (top.raw && meta_.contains(top.raw))) {
                if (top.absolute || (top.value && meta_.contains(*top.value)))
                    elf_type(header, false);
                continue;
            }
            if (!rd.can_read(off, 3 * width_))
                continue;
            const auto offset = *rd.read_signed_pointer(off);
            const auto ti = word(header + width_, rd, off + width_);
            const auto point = header + 2 * width_;
            if ((!ti.value || !*ti.value) && !groups_.contains(header))
                continue;
            const auto first = word(point, rd, off + 2 * width_);
            const bool callable = first.value ? code(*first.value).has_value() : first.absolute;
            if ((!callable || offset > 0) && groups_.empty())
                continue;
            const Symbol* group = nullptr;
            Address end = 0;
            auto it = groups_.upper_bound(header);
            if (it != groups_.begin()) {
                const auto* candidate = std::prev(it)->second;
                if (!candidate && std::prev(it)->first == header)
                    continue;
                if (candidate) {
                    const auto start = candidate->virtual_address;
                    const auto limit = checked_add_u64(start, candidate->size);
                    if (candidate->size && (!limit || *limit > r.end() || start < r.start ||
                                            candidate->size % width_ != 0)) {
                        if (header == start)
                            continue;
                    } else if (candidate->size && limit && header < *limit) {
                        if (*limit < point + width_)
                            continue;
                        group = candidate;
                        end = *limit;
                    } else if (header == start && !candidate->size) {
                        group = candidate;
                    }
                }
            }
            if ((group && group->name.starts_with("_ZTC")) ||
                (!group && (!callable || offset > 0)) ||
                (group && !callable && (!ti.value || !*ti.value)))
                continue;
            const auto scope = range(header, 2 * width_);
            std::optional<Address> owner;
            if (ti.value && *ti.value && elf_type(*ti.value, true)) {
                const auto& cls = types_.at(*ti.value).fact;
                auto name = cls.raw_name;
                if (name.starts_with('*'))
                    name.remove_prefix(1);
                if (group) {
                    const auto start = group->virtual_address;
                    const auto known = group_owners.find(start);
                    if (known == group_owners.end())
                        charge(group->name.size(), Family::Vtable, scope);
                    if (known == group_owners.end() ? unversioned(group->name).substr(4) != name
                                                    : known->second != *ti.value) {
                        boundaries_.insert(header);
                        loss(Family::Vtable, Loss::Ambiguous, scope, "vtable and typeinfo disagree",
                             "consistent class identity");
                        continue;
                    }
                    group_owners.emplace(start, *ti.value);
                }
                owner = *ti.value - base_;
            } else if (group && header == group->virtual_address && callable && offset == 0 &&
                       (!ti.value || !*ti.value)) {
                loss(Family::Vtable, Loss::Missing, scope, "vtable lacks local RTTI",
                     "mapped typeinfo descriptor");
            } else {
                continue;
            }
            VtableFact fact{RttiAbiKind::Itanium, owner, point - base_, scope, {}, {}, offset};
            if (group) {
                fact.symbol_rva = group->virtual_address - base_;
                seen_groups.insert(group->virtual_address);
            }
            if (offset <= 0 && offset != std::numeric_limits<std::int64_t>::min())
                fact.object_offset = -offset;
            else
                loss(Family::Vtable, Loss::Unsupported, scope, "non-complete object offset",
                     "representable complete-object layout");
            boundaries_.insert(header);
            tables_.emplace(point, Table{fact, end});
        }
    }
    for (const auto& [va, sym] : groups_) {
        if (sym && !seen_groups.contains(va))
            loss(Family::Vtable, Loss::Unsupported, range(va, 1),
                 sym->name.starts_with("_ZTC") ? "construction vtable"
                                               : "unrecognized vtable layout",
                 "complete object address point with native pointer slots");
    }
}

void Reader::elf_bases(Address va, Type& type) {
    auto& fact = type.fact;
    if (type.shape == Shape::Unknown) {
        loss(Family::Base, Loss::Missing, fact.descriptor, "unknown typeinfo layout",
             "class, SI or VMI vptr or exact typeinfo extent");
        return;
    }
    auto bytes = data(va);
    if (const auto boundary = boundaries_.upper_bound(va);
        boundary != boundaries_.end() && *boundary - va < bytes.size())
        bytes = bytes.first(static_cast<std::size_t>(*boundary - va));
    const auto sym = descriptors_.find(va);
    const auto size = sym == descriptors_.end() ? 0 : sym->second->size;
    const EndianReader rd(bytes, layout_);
    const bool multiple = type.shape == Shape::Multiple;
    const auto header = 2 * width_ + (multiple ? 8 : 0);
    const auto stride = multiple ? 2 * width_ : width_;
    if (rd.size() < header || (multiple && (*rd.read_u32(2 * width_) & ~3u))) {
        loss(Family::Base, Loss::Malformed, fact.descriptor, "invalid typeinfo extent or flags",
             "complete supported typeinfo header");
        return;
    }
    const auto count =
        multiple ? *rd.read_u32(2 * width_ + 4) : (type.shape == Shape::Single ? 1u : 0u);
    fact.declared_base_count = count;
    const auto required = header + Address{count} * stride;
    if ((multiple && !count) || required > rd.size() || (size && required != size)) {
        loss(Family::Base, Loss::Malformed, fact.descriptor, "inconsistent typeinfo base extent",
             "complete bounded base records");
        return;
    }
    fact.descriptor = range(va, required);
    charge(required, Family::Base, fact.descriptor);
    std::set<Address> seen;
    for (std::size_t i = 0; i < count; ++i) {
        const auto off = header + i * stride;
        const auto entry = va + off;
        const auto target = word(entry, rd, off);
        const auto flags = multiple ? *rd.read_signed_pointer(off + width_) : 2;
        const auto scope = range(entry, stride);
        if ((flags & 0xfc) || (multiple && relocations_.contains(entry + width_)) ||
            !target.value || !*target.value || *target.value == va ||
            !seen.insert(*target.value).second || !elf_type(*target.value, true)) {
            loss(Family::Base, target.relocation && !target.value ? Loss::Missing : Loss::Malformed,
                 scope, "invalid or unresolved base entry", "distinct typeinfo and valid flags");
            continue;
        }
        const bool virt = (flags & 1) != 0;
        const auto offset = flags >> 8;
        type.edges.push_back({RttiAbiKind::Itanium, va - base_, *target.value - base_, scope,
                              entry - base_, i, offset, virt ? std::nullopt : std::optional(offset),
                              -1, 0, static_cast<std::uint32_t>(flags & 0xff), virt});
    }
}

void Reader::emit_types() {
    for (std::size_t i = 0; i < pending_.size(); ++i) {
        const auto va = pending_[i];
        auto& type = types_.at(va);
        if (type.fact.abi == RttiAbiKind::Msvc)
            msvc_bases(va, type);
        else
            elf_bases(va, type);
    }
    pending_.clear();
    for (auto& [va, type] : types_) {
        if (type.conflicting)
            type.edges.clear();
        else if (type.fact.abi == RttiAbiKind::Msvc && !type.fact.hierarchy_rva)
            loss(Family::Base, Loss::Missing, type.fact.descriptor, "no class hierarchy descriptor",
                 "base type hierarchy or type records");
        deliver(sink_.on_class(type.fact));
        ++counts_.classes;
        for (const auto& edge : type.edges)
            ++types_.at(base_ + edge.base_rva).incoming;
    }
    // Peel the DAG iteratively. Do not break a cycle by picking an arbitrary
    // edge to trust; quarantine the affected subgraph and retain its locators.
    for (const auto& [va, type] : types_)
        if (!type.incoming)
            pending_.push_back(va);
    for (std::size_t i = 0; i < pending_.size(); ++i) {
        for (const auto& edge : types_.at(pending_[i]).edges) {
            const auto target = base_ + edge.base_rva;
            if (--types_.at(target).incoming == 0)
                pending_.push_back(target);
        }
    }
    for (const auto& [va, type] : types_) {
        for (const auto& edge : type.edges) {
            if (type.incoming) {
                loss(Family::Base, Loss::Malformed, edge.record, "cyclic hierarchy dependency",
                     "acyclic inheritance records");
                continue;
            }
            deliver(sink_.on_base(edge));
            ++counts_.bases;
            if (edge.is_virtual)
                loss(Family::Base, Loss::Missing, edge.record, "dynamic virtual base displacement",
                     "complete object virtual base layout");
        }
    }
}

void Reader::emit_table(Address va, const Table& table) {
    const auto& fact = table.fact;
    deliver(sink_.on_vtable(fact));
    ++counts_.vtables;
    const auto bytes = data(va);
    const bool msvc = fact.abi == RttiAbiKind::Msvc;
    auto end = va + bytes.size();
    bool bounded = false;
    if (msvc) {
        end = msvc_end(va, table, bytes);
    } else {
        if (const auto next = boundaries_.lower_bound(va); next != boundaries_.end())
            end = std::min(end, *next);
        // A secondary address point may have vbase/vcall offsets before its
        // header. The group size alone cannot prove these are primary slots.
        bounded = table.symbol_end && table.symbol_end <= end;
        if (bounded)
            end = table.symbol_end;
        else
            loss(Family::Vtable, Loss::Missing, fact.header, "unknown method array extent",
                 "exact vtable slot extent or type records");
        end -= (end - va) % width_;
    }
    const EndianReader rd(bytes.first(static_cast<std::size_t>(end - va)), layout_);
    if (rd.size() < width_) {
        loss(Family::Slot, Loss::Malformed, fact.header, "truncated address point",
             "file-backed method array");
        return;
    }
    if (!msvc && table.symbol_end && !bounded) {
        // Keep unresolved interior slots, but not an unproven suffix of
        // vbase/vcall offsets immediately before the next address point.
        while (end - va > width_) {
            const auto last = end - width_;
            const auto ptr = word(last, rd, static_cast<std::size_t>(last - va));
            if (ptr.value ? code(*ptr.value).has_value() : ptr.absolute)
                break;
            end = last;
        }
    }
    for (std::size_t off = 0; off < end - va; off += width_) {
        const auto ptr = word(va + off, rd, off);
        const auto target = ptr.value ? code(*ptr.value) : std::nullopt;
        if (!msvc && !table.symbol_end && off && !target && (!ptr.absolute || ptr.value))
            break;
        VtableSlotFact slot{fact.vtable_rva, off / width_, range(va + off, width_), ptr.raw,
                            target};
        if (msvc && relocated(va + off)) {
            slot.relocation_type = layout_.is_64bit() ? 10u : 3u;
        } else if (ptr.relocation) {
            const auto& rel = *ptr.relocation;
            slot.relocation_type = rel.type;
            slot.relocation_symbol = rel.symbol_name;
            if (rel.has_addend)
                slot.relocation_addend = rel.addend;
        }
        deliver(sink_.on_slot(slot));
        ++counts_.slots;
        if (!target) {
            const auto kind =
                ptr.conflict ? Loss::Ambiguous
                             : (ptr.relocation && !ptr.absolute && !ptr.value ? Loss::Unsupported
                                                                              : Loss::Missing);
            loss(Family::Slot, kind, slot.record, "unresolved recorded method pointer",
                 "unique supported relocation or mapped code target");
        }
    }
}

Result<void> Reader::run(std::span<const Address> pe_publics) {
    const auto arch = layout_.architecture;
    const bool pe = image_.format() == Format::PE;
    const bool supported =
        layout_.is_64bit()
            ? (arch == Architecture::X86_64 || arch == Architecture::ARM64 ||
               (!pe && arch == Architecture::RISCV64))
            : (arch == Architecture::X86 || arch == Architecture::ARM ||
               (!pe && (arch == Architecture::RISCV32 || arch == Architecture::PowerPC)));
    if ((!pe && image_.format() != Format::ELF) || !supported ||
        (pe && layout_.endianness != Endianness::Little) ||
        (image_.kind() != ImageKind::Executable && image_.kind() != ImageKind::SharedLibrary)) {
        loss(Family::Image, Loss::Unsupported, {}, "unsupported class ABI or image kind",
             "linked PE or ELF image with native pointer vtables");
        return sink_.on_counts(counts_);
    }
    try {
        if (!image_.parse_warnings().empty())
            loss(Family::Image, Loss::Missing, {}, "input image has parser diagnostics",
                 "complete image metadata");
        map_regions();
        if (pe)
            msvc_tables(pe_publics);
        else
            elf_tables();
        emit_types();
        if (types_.empty())
            loss(Family::Class, Loss::Missing, {}, "no validated class descriptors",
                 "RTTI or type records");
        if (tables_.empty())
            loss(Family::Vtable, Loss::Missing, {}, "no validated address points",
                 "vtable headers and mapped slots");
        for (const auto& [va, table] : tables_)
            emit_table(va, table);
    } catch (const BudgetStop&) {
        // The specific loss was emitted where the budget was exceeded.
    }
    return sink_.on_counts(counts_);
}

} // namespace

Result<void> visit_class_facts(const IBinaryImage& image, std::span<const std::uint8_t> file_bytes,
                               ClassFactSink& sink,
                               std::optional<std::span<const std::uint64_t>> vtable_points,
                               std::span<const std::uint64_t> pe_publics) {
    try {
        return Reader(image, file_bytes, sink, vtable_points).run(pe_publics);
    } catch (Error& error) {
        return std::unexpected(std::move(error));
    } catch (const std::exception& ex) {
        return make_error(std::string("Class fact visit failed: ") + ex.what());
    }
}

} // namespace peelf::index
