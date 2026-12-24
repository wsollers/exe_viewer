// SPDX-License-Identifier: BSD-2-Clause
#include <peelf/analysis/operations/function_resolver.hpp>
#include <peelf/analysis/operations/snapshot.hpp>

#include <algorithm>
#include <charconv>
#include <cctype>
#include <expected>
#include <format>
#include <limits>
#include <map>
#include <set>
#include <utility>

namespace peelf::operations {
namespace {
using viewer::SymbolRecord;
using viewer::SymbolSource;

[[nodiscard]] std::string_view trim_ascii_sv(std::string_view sv) noexcept {
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front())) != 0) {
        sv.remove_prefix(1u);
    }
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back())) != 0) {
        sv.remove_suffix(1u);
    }
    return sv;
}

[[nodiscard]] std::string_view strip_lib_and_version(std::string_view sym) noexcept {
    if (const std::size_t bang = sym.find('!'); bang != std::string_view::npos) {
        sym.remove_prefix(bang + 1u);
    }
    if (!sym.empty() && sym.front() != '?') {
        if (const std::size_t at = sym.find('@'); at != std::string_view::npos && at > 0u) {
            sym = sym.substr(0u, at);
        }
    }
    while (sym.ends_with("@plt") || sym.ends_with(".plt")) {
        sym.remove_suffix(4u);
    }
    return sym;
}

struct DemangledFuncParts {
    std::string qualified{};
    std::string unqualified{};
};

[[nodiscard]] DemangledFuncParts split_demangled_parts(std::string_view text) {
    std::string_view work = strip_lib_and_version(text);
    int angle_depth = 0;
    std::size_t paren_pos = std::string_view::npos;
    for (std::size_t i = 0u; i < work.size(); ++i) {
        const char ch = work[i];
        if (ch == '<') ++angle_depth;
        else if (ch == '>' && angle_depth > 0) --angle_depth;
        else if (ch == '(' && angle_depth == 0) { paren_pos = i; break; }
    }
    if (paren_pos != std::string_view::npos) work = work.substr(0u, paren_pos);
    work = trim_ascii_sv(work);
    angle_depth = 0;
    std::size_t last_space = std::string_view::npos;
    for (std::size_t i = 0u; i < work.size(); ++i) {
        const char ch = work[i];
        if (ch == '<') ++angle_depth;
        else if (ch == '>' && angle_depth > 0) --angle_depth;
        else if ((std::isspace(static_cast<unsigned char>(ch)) != 0 || ch == '*' || ch == '&') &&
                 angle_depth == 0) {
            if (work.substr(0u, i).ends_with("operator")) continue;
            last_space = i;
        }
    }
    if (last_space != std::string_view::npos && (last_space + 1u) < work.size()) {
        work = work.substr(last_space + 1u);
    }

    std::string qualified(work);
    angle_depth = 0;
    std::size_t tmpl_pos = std::string::npos;
    for (std::size_t i = 0u; i < qualified.size(); ++i) {
        if (qualified[i] == '<') {
            if (angle_depth == 0) tmpl_pos = i;
            ++angle_depth;
        } else if (qualified[i] == '>' && angle_depth > 0) {
            --angle_depth;
        }
    }
    std::string qual_no_tmpl =
        (tmpl_pos != std::string::npos && tmpl_pos > 0u) ? qualified.substr(0u, tmpl_pos) : qualified;
    std::string unqual = qual_no_tmpl;
    if (const std::size_t sep = unqual.rfind("::"); sep != std::string::npos) {
        unqual = unqual.substr(sep + 2u);
    }
    return DemangledFuncParts{.qualified = std::move(qual_no_tmpl), .unqualified = std::move(unqual)};
}


using Address = std::uint64_t;
using Names = std::map<Address, std::string>;

struct Target {
    const IBinaryImage& image;
    const viewer::SymbolIndex& symbols;
    const viewer::FunctionIndex* functions;
    const Names* names;
    Address size;
    const SymbolRecord* fallback{};
    bool cross_reference{};

    bool arm() const { return image.architecture() == Architecture::ARM; }
    Address canonical(Address va) const { return arm() ? va & ~Address{1} : va; }
    bool in_slice(Address offset) const {
        return offset < size && (!image.is_universal_slice() ||
            (offset >= image.container_slice_offset() &&
             offset - image.container_slice_offset() < image.container_slice_size()));
    }
};

Target target(const AnalysisSnapshot& snapshot) {
    return {snapshot.image(), snapshot.symbol_index(), &snapshot.function_index(),
            &snapshot.annotations().names, snapshot.raw_bytes().size()};
}

struct Selection {
    SymbolRecord symbol{};
    FunctionRef function{};
};

using Resolution = std::expected<Selection, OperationError>;

OperationError failure(ErrorCode code, std::string reason) {
    return {.code = code, .message = std::move(reason), .stage = "function.resolve"};
}

enum class Rank { User, Debug, Image, Export, Synthetic, Entry };
Rank rank(const SymbolRecord& rec) {
    if (rec.source == SymbolSource::EntryPoint) return Rank::Entry;
    if (rec.heuristic_discovered) return Rank::Synthetic;
    if (rec.source == SymbolSource::DebugSymbol) return Rank::Debug;
    if (rec.source == SymbolSource::Export) return Rank::Export;
    return Rank::Image;
}

struct Choice {
    SymbolRecord preferred{};
    Rank priority{Rank::Entry};
    std::set<std::string> labels{};
    bool thumb{};
    Address size{};

    void add(const SymbolRecord& rec, bool arm, bool include_aliases = true) {
        if (arm && (rec.thumb || (rec.virtual_address.value_or(0) & 1u))) thumb = true;
        if (rec.source != SymbolSource::EntryPoint) size = std::max(size, rec.size);
        if (include_aliases) {
            for (const auto* name : {&rec.name, &rec.raw_name, &rec.demangled_name})
                if (!name->empty()) labels.insert(*name);
        }
        const auto candidate = rank(rec);
        if (candidate < priority ||
            (candidate == priority && rec.display_name() < preferred.display_name())) {
            preferred = rec;
            priority = candidate;
        }
    }
};

bool code(const Target& t, const SymbolRecord& rec) {
    if (!rec.virtual_address || rec.external || rec.source == SymbolSource::Import ||
        rec.function == false) return false;
    if (symbol_has_code(t.image, rec)) return true;
    if (!t.arm() || !(*rec.virtual_address & 1u)) return false;
    const auto va = t.canonical(*rec.virtual_address);
    return symbol_has_code(t.image, SymbolRecord{.virtual_address = va,
        .file_offset = t.image.virtual_address_to_file_offset(va), .function = rec.function});
}

using Choices = std::map<Address, Choice>;

// Group aliases once for the entire (bounded) candidate set. Never rescan the
// whole symbol table for every ambiguous name.
void collect(const Target& t, Choices& choices) {
    for (const auto& rec : t.symbols.records()) {
        if (!rec.virtual_address) continue;
        const auto item = choices.find(t.canonical(*rec.virtual_address));
        if (item != choices.end() && code(t, rec)) item->second.add(rec, t.arm());
    }
    for (auto& [va, choice] : choices) {
        if (t.functions) {
            const auto* fn = t.functions->find_exact(va);
            if (!fn && t.arm()) fn = t.functions->find_exact(va | 1u);
            if (fn) {
                if (choice.size == 0) choice.size = fn->size;
                if (t.arm() && (fn->virtual_address & 1u)) choice.thumb = true;
                if (choice.labels.empty()) {
                    choice.add(SymbolRecord{.name = fn->name, .raw_name = fn->raw_name,
                        .demangled_name = fn->demangled_name, .virtual_address = va,
                        .file_offset = fn->file_offset, .size = fn->size, .function = true}, t.arm());
                }
            }
        }
        if (t.names) {
            auto it = t.names->find(va);
            if (it == t.names->end() && t.arm()) it = t.names->find(va | 1u);
            if (it != t.names->end() && !it->second.empty()) {
                choice.labels.insert(it->second);
                choice.priority = Rank::User;
                choice.preferred.name = it->second;
                choice.preferred.demangled_name = it->second;
                if (t.arm() && (it->first & 1u)) choice.thumb = true;
            }
        }
    }
}

SymbolRecord canonical_record(const IBinaryImage& image, Address va, Choice& choice,
                              std::optional<DecodeMode> requested = {}) {
    auto rec = std::move(choice.preferred);
    rec.virtual_address = va;
    rec.file_offset = image.virtual_address_to_file_offset(va);
    rec.function = true;
    rec.size = choice.size;
    rec.thumb = requested ? *requested == DecodeMode::Thumb : choice.thumb;
    if (choice.priority == Rank::Entry) {
        rec.name = std::format("sub_{:X}", va);
        rec.heuristic_discovered = true;
    } else {
        rec.name = rec.display_name();
    }
    if (rec.raw_name.empty()) rec.raw_name = rec.name;
    return rec;
}

Resolution materialize(const Target& t, Address va, Choice choice, Address byte_limit,
                       std::optional<DecodeMode> requested = {}, bool synthetic = false) {
    auto rec = canonical_record(t.image, va, choice, requested);
    if (!rec.file_offset || !t.in_slice(*rec.file_offset)) {
        return std::unexpected(failure(ErrorCode::AddressUnmapped, std::format("Unmapped address 0x{:X}", va)));
    }
    auto extent = viewer::discover_function_extent(t.image, t.symbols, rec, t.size, byte_limit);
    if (!extent) {
        return std::unexpected(failure(ErrorCode::AddressUnmapped,
            std::format("Address 0x{:X} has no executable bytes", va)));
    }
    if (synthetic) extent->source = viewer::FunctionExtentSource::Synthetic;
    choice.labels.erase(rec.name);
    FunctionRef ref{.extent = *extent, .decode_mode = rec.thumb ? DecodeMode::Thumb : DecodeMode::Default,
                    .name = rec.name, .aliases = {choice.labels.begin(), choice.labels.end()}};
    return Selection{std::move(rec), std::move(ref)};
}

enum class Match { Exact, Base, Partial, None };

Match match(const SymbolRecord& rec, std::string_view name, bool partial) {
    if (rec.name == name || rec.raw_name == name || rec.demangled_name == name) return Match::Exact;
    if (strip_lib_and_version(rec.name) == name || strip_lib_and_version(rec.raw_name) == name)
        return Match::Base;
    if (!rec.demangled_name.empty()) {
        const auto parts = split_demangled_parts(rec.demangled_name);
        if (parts.qualified == name || parts.unqualified == name) return Match::Base;
    }
    if (partial && (viewer::symbol_name_matches(rec.name, name) ||
                    viewer::symbol_name_matches(rec.raw_name, name) ||
                    viewer::symbol_name_matches(rec.demangled_name, name))) return Match::Partial;
    return Match::None;
}

Resolution by_name(const Target& t, const NameSelector& selector, const OperationLimits& limits,
                   bool allow_data) {
    const auto name = trim_ascii_sv(selector.name);
    if (name.empty()) return std::unexpected(failure(ErrorCode::RequestInvalid, "Symbol query must not be empty"));
    Choices entries;
    const SymbolRecord* data = nullptr;
    Match best = Match::None;
    bool overflow = false;
    const auto consider = [&](Match quality, std::optional<Address> va, const SymbolRecord* other) {
        if (quality == Match::None || quality > best) return;
        if (quality < best) {
            best = quality;
            entries.clear();
            data = nullptr;
            overflow = false;
        }
        if (other) {
            if (!data || (other->virtual_address && !data->virtual_address)) data = other;
        } else if (va) {
            entries.try_emplace(t.canonical(*va));
            if (entries.size() > limits.unique_functions) {
                overflow = true;
                entries.erase(std::prev(entries.end()));
            }
        }
    };
    for (const auto& rec : t.symbols.records()) {
        const auto quality = match(rec, name, selector.allow_partial);
        if (quality != Match::None) consider(quality, rec.virtual_address, code(t, rec) ? nullptr : &rec);
    }
    if (t.names) {
        for (const auto& [va, label] : *t.names) {
            if (label == name) consider(Match::Exact, va, nullptr);
            else if (selector.allow_partial && viewer::symbol_name_matches(label, name))
                consider(Match::Partial, va, nullptr);
        }
    }
    if (entries.empty()) {
        if (data && allow_data) return Selection{*data, {}};
        return std::unexpected(failure(ErrorCode::SelectorNotFound, data ?
            std::format("Symbol '{}' is an external/non-code symbol without a function body", name) :
            std::format("Symbol '{}' not found", name)));
    }
    collect(t, entries);
    if (entries.size() == 1 && !overflow)
        return materialize(t, entries.begin()->first, std::move(entries.begin()->second), limits.function_bytes);

    auto error = failure(ErrorCode::SelectorAmbiguous, std::format("Ambiguous symbol '{}'", name));
    for (auto& [va, choice] : entries) {
        auto candidate = materialize(t, va, std::move(choice), limits.function_bytes);
        if (candidate) error.candidates.push_back(std::move(candidate->function));
    }
    if (overflow) error.message += " (candidate limit reached)";
    return std::unexpected(std::move(error));
}

Resolution by_address(const Target& t, const AddressSelector& selector,
                      const OperationLimits& limits, bool allow_data) {
    auto unmapped = [&] {
        return std::unexpected(failure(ErrorCode::AddressUnmapped,
            std::format("Address 0x{:X} does not map to executable bytes in this slice", selector.value)));
    };
    Address va = selector.value;
    if (selector.space == AddressSpace::FileOffset) {
        if (!t.in_slice(va)) return unmapped();
        auto mapped = t.image.file_offset_to_va(va);
        if (!mapped || t.image.virtual_address_to_file_offset(*mapped) != va) return unmapped();
        va = *mapped;
    } else if (selector.space == AddressSpace::RelativeVirtualAddress) {
        if (va > std::numeric_limits<Address>::max() - t.image.image_base()) return unmapped();
        va += t.image.image_base();
    }
    auto mode = selector.decode_mode;
    if ((!t.arm() && mode == DecodeMode::Thumb) ||
        (t.arm() && (va & 1u) && mode == DecodeMode::Default)) {
        return std::unexpected(failure(ErrorCode::RequestInvalid, "Decode mode conflicts with address or architecture"));
    }
    if (t.arm() && (va & 1u)) mode = DecodeMode::Thumb;
    va = t.canonical(va);
    const auto mapped = t.image.virtual_address_to_file_offset(va);
    if (!mapped || !t.in_slice(*mapped)) return unmapped();

    std::optional<Address> start;
    if (t.functions) {
        if (const auto* fn = t.functions->find_containing(va)) start = t.canonical(fn->virtual_address);
    }
    const SymbolRecord* data = nullptr;
    for (const auto& rec : t.symbols.records()) {
        if (!rec.virtual_address) continue;
        const auto entry = t.canonical(*rec.virtual_address);
        if (entry > va || (entry != va && va - entry >= rec.size)) continue;
        if (!code(t, rec)) {
            if (entry == va && !data) data = &rec;
            continue;
        }
        if (!start || entry > *start) start = entry;
    }
    if (!start && t.image.format() == Format::PE && t.image.architecture() == Architecture::X86_64 &&
        va >= t.image.image_base()) {
        const auto rva = va - t.image.image_base();
        for (const auto& runtime : t.image.pe_runtime_functions()) {
            if (rva >= runtime.begin_address_rva && rva < runtime.end_address_rva) {
                start = t.image.image_base() + runtime.begin_address_rva;
                break;
            }
        }
    }
    if (allow_data && (!start || *start != va)) {
        if (data) return Selection{*data, {}};
        // Cross-reference queries can target individual instructions or data.
        SymbolRecord rec{.name = std::format("addr_{:X}", va), .virtual_address = va, .file_offset = mapped};
        if (t.cross_reference || !symbol_has_code(t.image, rec)) return Selection{std::move(rec), {}};
    }
    const auto* fallback = t.fallback;
    if (!start && fallback && fallback->virtual_address) {
        const auto entry = t.canonical(*fallback->virtual_address);
        if (va == entry || (va > entry && va - entry < fallback->size)) start = entry;
    } else {
        fallback = nullptr;
    }
    const auto entry = start.value_or(va);
    Choices choices;
    auto& choice = choices[entry];
    if (fallback && start) choice.add(*fallback, t.arm());
    collect(t, choices);
    auto result = materialize(t, entry, std::move(choice), limits.function_bytes, mode, !start);
    if (result && selector.match == AddressMatch::Entry && entry != va) {
        auto error = failure(ErrorCode::SelectorNotAnEntry,
            std::format("Address 0x{:X} is inside a function", va));
        error.candidates.push_back(std::move(result->function));
        return std::unexpected(std::move(error));
    }
    return result;
}

Resolution resolve(const Target& t, const FunctionSelector& selector, const OperationLimits& limits,
                   bool allow_data = false) {
    if (limits.function_bytes == 0 || limits.unique_functions == 0)
        return std::unexpected(failure(ErrorCode::LimitExceeded, "Function and candidate limits must be positive"));
    if (const auto* name = std::get_if<NameSelector>(&selector))
        return by_name(t, *name, limits, allow_data);
    return by_address(t, std::get<AddressSelector>(selector), limits, allow_data);
}

std::string describe(const OperationError& error) {
    std::string text = std::format("{}: {}", to_string(error.code), error.message);
    for (const auto& candidate : error.candidates)
        text += std::format(" '{}' (0x{:X})", candidate.name, candidate.entry_va());
    return text;
}

} // namespace

std::vector<SymbolRecord> group_code_symbols(const IBinaryImage& image,
                                             std::span<const SymbolRecord* const> records) {
    const bool arm = image.architecture() == Architecture::ARM;
    Choices choices;
    for (const auto* record : records) {
        if (!record || !record->virtual_address) continue;
        const auto va = *record->virtual_address;
        choices[arm ? va & ~Address{1} : va].add(*record, arm, false);
    }
    std::vector<SymbolRecord> result;
    result.reserve(choices.size());
    for (auto& [va, choice] : choices) result.push_back(canonical_record(image, va, choice));
    return result;
}

OperationResult<FunctionResolve> resolve_function(const OperationRequest<FunctionResolve>& request) {
    OperationResult<FunctionResolve> result{.request_id = request.request_id};
    if (!request.snapshot) {
        result.error = failure(ErrorCode::RequestInvalid, "Missing analysis snapshot");
        return result;
    }
    result.snapshot = request.snapshot->id();
    auto expired = [&] {
        return request.limits.deadline && std::chrono::steady_clock::now() >= *request.limits.deadline;
    };
    if (!expired()) {
        auto selection = resolve(target(*request.snapshot), request.input, request.limits);
        if (!expired()) {
            if (selection) {
                result.status = OutcomeStatus::Complete;
                result.value = std::move(selection->function);
            } else {
                result.error = std::move(selection.error());
            }
            return result;
        }
    }
    result.error = failure(ErrorCode::JobDeadlineExceeded, "Function resolution deadline exceeded");
    return result;
}

std::expected<SymbolRecord, OperationError>
resolve_symbol_query(const AnalysisSnapshot& snapshot, std::string_view query, SymbolIntent intent) {
    query = trim_ascii_sv(query);
    FunctionSelector selector;
    if (query.starts_with("0x") || query.starts_with("0X")) {
        const auto hex = query.substr(2);
        std::uint64_t va{};
        const auto [end, ec] = std::from_chars(hex.data(), hex.data() + hex.size(), va, 16);
        if (ec != std::errc{} || end != hex.data() + hex.size())
            return std::unexpected(failure(ErrorCode::RequestInvalid, std::format("Invalid hex address '{}'", query)));
        selector = AddressSelector{.value = va};
    } else {
        // Legacy string queries support substrings. Typed operations default to exact names.
        selector = NameSelector{std::string(query), true};
    }
    OperationLimits limits;
    limits.unique_functions = 6;
    auto input = target(snapshot);
    input.cross_reference = intent == SymbolIntent::CrossReference;
    auto result = resolve(input, selector, limits, intent != SymbolIntent::Function);
    if (!result) {
        result.error().message = describe(result.error());
        return std::unexpected(std::move(result.error()));
    }
    return std::move(result->symbol);
}

} // namespace peelf::operations

namespace viewer {

peelf::Result<SymbolRecord> BinaryDissectionSession::resolve_symbol(std::string_view query,
                                                                  bool require_code) const {
    using peelf::operations::SymbolIntent;
    auto selection = peelf::operations::resolve_symbol_query(*snapshot_, query,
        require_code ? SymbolIntent::Function : SymbolIntent::Symbol);
    if (!selection) return peelf::make_error(std::move(selection.error().message));
    return std::move(*selection);
}

std::optional<SymbolRecord> containing_function(const peelf::IBinaryImage& image, const SymbolIndex& index,
        std::uint64_t address, const std::optional<SymbolRecord>& fallback) {
    namespace ops = peelf::operations;
    const ops::Target target{image, index, nullptr, nullptr,
                             std::numeric_limits<std::uint64_t>::max(), fallback ? &*fallback : nullptr};
    auto result = ops::resolve(target, ops::AddressSelector{.value = address,
                                                           .match = ops::AddressMatch::Containing}, {});
    if (!result) return std::nullopt;
    return std::move(result->symbol);
}

} // namespace viewer
