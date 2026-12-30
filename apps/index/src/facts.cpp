// SPDX-License-Identifier: BSD-2-Clause
#include "facts.hpp"

#include <peelf/foundation/endian_reader.hpp>

#include <algorithm>
#include <array>
#include <format>
#include <utility>

namespace peelf::index {
namespace {
using Text = std::optional<std::string>;
using Signed = std::optional<std::int64_t>;

std::string family(ImageFamily f) {
    constexpr std::array names{"entry",       "exports",    "tls_callbacks", "initializers",
                               "handlers",    "imports",    "delay_imports", "guard_cf",
                               "relocations", "data_slots", "dependencies"};
    return names.at(std::to_underlying(f));
}

std::string locator(const ImageSource& source) {
    return std::format("{}:file:{:x}:{}", family(source.family), source.file_offset, source.detail);
}

std::string locator(ClassFactRange range) {
    return std::format("rtti:rva:{:x}-{:x}", range.begin_rva, range.end_rva);
}

// Unlike a positive feature check, a missing or conflicting declaration cannot
// establish a clear bit. Keep all matching records in the consensus.
struct FeatureBits {
    std::optional<std::uint32_t> flags;
    bool invalid{};

    void add(std::uint32_t value) {
        invalid |= flags && *flags != value;
        flags = value;
    }
    std::string state(std::uint32_t mask) const {
        if (invalid || !flags)
            return "unknown";
        return (*flags & mask) ? "set" : "clear";
    }
};

FeatureBits extended_characteristics(const IBinaryImage& image, const EndianReader& file) {
    FeatureBits bits;
    for (const auto& record : image.pe_debug_directories()) {
        if (record.type != 20) // IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS
            continue;
        std::uint64_t offset = record.pointer_to_raw_data;
        if (record.address_of_raw_data) {
            const auto va = checked_add_u64(image.image_base(), record.address_of_raw_data);
            const auto mapped = va ? image.virtual_address_to_file_offset(*va) : std::nullopt;
            const auto last = va ? checked_add_u64(*va, 3) : std::nullopt;
            if (!mapped || (offset && *mapped != offset) || !last || *mapped > file.size() ||
                image.virtual_address_to_file_offset(*last) != *mapped + 3) {
                bits.invalid = true;
                continue;
            }
            offset = *mapped;
        }
        if (!offset || record.size_of_data < 4 || offset > file.size() ||
            record.size_of_data > file.size() - offset) {
            bits.invalid = true;
            continue;
        }
        bits.add(*file.read_u32(static_cast<std::size_t>(offset)) & 1u);
    }
    return bits;
}

FeatureBits gnu_x86_properties(const IBinaryImage& image) {
    FeatureBits bits;
    for (const auto& note : image.elf_notes()) {
        if (note.type != 5 || note.name != "GNU")
            continue;
        const EndianReader data(note.descriptor, TargetLayout::from_image(image));
        const auto align = data.pointer_size();
        for (std::size_t off = 0; off < data.size();) {
            if (!data.can_read(off, 8)) {
                bits.invalid = true;
                break;
            }
            const auto type = *data.read_u32(off);
            const std::size_t size = *data.read_u32(off + 4);
            off += 8;
            const auto padding = (align - size % align) % align;
            if (!data.can_read(off, size) || !data.can_read(off + size, padding)) {
                bits.invalid = true;
                break;
            }
            if (type == 0xc0000002u) { // GNU_PROPERTY_X86_FEATURE_1_AND
                if (size != 4)
                    bits.invalid = true;
                else
                    bits.add(*data.read_u32(off) & 3u);
            }
            off += size + padding;
        }
    }
    return bits;
}
} // namespace

bool StubProbes::owned(std::uint64_t target) const {
    const auto it = std::ranges::upper_bound(covered, target, {}, &Extent::start);
    return it != covered.begin() && std::prev(it)->end > target;
}

void StubProbes::offer(std::uint64_t target) {
    if (owned(target) || inspected.contains(target))
        return;
    if (metadata && inspected.size() + pending.size() >= max_provider_probes) {
        limited |= !pending.contains(target);
        return;
    }
    pending.insert(target);
}

void StubProbes::prioritize(std::uint64_t target, std::size_t queue) {
    if (owned(target) || inspected.contains(target))
        return;
    auto& targets = requested.at(queue);
    targets.insert(target);
    // Keep the lowest addresses, so that export order does not affect the choice.
    if (targets.size() > max_provider_probes) {
        targets.erase(std::prev(targets.end()));
        limited = true;
    }
}

void StubProbes::follow(std::uint64_t target) {
    if (following_)
        prioritize(target, 0);
    else
        offer(target);
}

std::optional<std::uint64_t> StubProbes::next() {
    const auto take = [&](std::set<std::uint64_t>& targets) -> std::optional<std::uint64_t> {
        while (!targets.empty()) {
            const auto target = *targets.begin();
            targets.erase(targets.begin());
            if (!inspected.contains(target))
                return target;
        }
        return std::nullopt;
    };
    std::optional<std::uint64_t> target;
    for (auto& targets : requested)
        if (!target)
            target = take(targets);
    following_ = target.has_value();
    if (target)
        pending.erase(*target); // offer adds the sizes of pending and inspected
    else
        target = take(pending);
    if (target && metadata && inspected.size() >= max_provider_probes) {
        limited = true;
        return std::nullopt;
    }
    return target;
}

void FactWriter::stub_target(std::uint64_t target) {
    if (probes_.metadata)
        probes_.offer(target);
    else if (writers_.functions())
        stub_targets_.push_back(target);
}

void FactWriter::protection(const IBinaryImage& image, std::span<const std::uint8_t> bytes) {
    const bool x86 =
        image.architecture() == Architecture::X86 || image.architecture() == Architecture::X86_64;
    const bool pe = image.format() == Format::PE;
    std::string cfg = "not_applicable";
    if (pe) {
        const auto* header = image.pe_header();
        cfg = !header ? "unknown" : (header->dll_characteristics & 0x4000u) ? "set" : "clear";
    }
    FeatureBits bits;
    if (x86)
        bits = pe ? extended_characteristics(image, EndianReader(bytes, Endianness::Little))
                  : gnu_x86_properties(image);
    const std::string where = pe ? "PE:DllCharacteristics,DebugDirectory:20"
                                 : "ELF:NT_GNU_PROPERTY_TYPE_0:X86_FEATURE_1_AND";
    write(0, where, "INSERT INTO image_protection VALUES(?,?,?,?,?,?)", cfg,
          pe && x86 ? bits.state(1) : "not_applicable",
          !pe && x86 ? bits.state(2) : "not_applicable",
          !pe && x86 ? bits.state(1) : "not_applicable");
    if (bits.invalid || cfg == "unknown")
        sink_.gap({"function_protection",
                   {},
                   where,
                   "invalid_protection_record",
                   "Consistent, file-backed build declarations",
                   {},
                   {}});
    sink_.counts({"function_protection", {}, "image declarations, not enforcement", 1, 1, 1});
}

void FactWriter::load_policy(const IBinaryImage& image) {
    if (image.format() != Format::PE)
        return;
    const auto directory =
        std::ranges::find(image.pe_data_directories(), 10u, &PeDataDirectory::index);
    std::optional<std::int64_t> flags;
    if (const auto* config = image.pe_load_config_directory())
        flags = config->dependent_load_flags;
    else if (directory == image.pe_data_directories().end() || !directory->rva)
        flags = 0;
    write(0, "PE:LoadConfig:DependentLoadFlags", "INSERT INTO image_load_policy VALUES(?,?,?)",
          flags);
}

Result<void> FactWriter::root(const ImageRoot& row) {
    constexpr std::array kinds{"entry", "export", "tls_callback", "initializer",
                               "exception_handler"};
    if (!probes_.metadata)
        root_targets_.insert(row.target_rva);
    else if (row.kind == ImageRootKind::Export) {
        if (const auto rank = requests_.rank(row.name, row.ordinal))
            probes_.request(row.target_rva, *rank);
        else
            probes_.offer(row.target_rva);
    }
    write(0, locator(row.source), "INSERT INTO root VALUES(?,?,?,?,?,?)",
          std::string(kinds.at(std::to_underlying(row.kind))), hex(row.target_rva),
          std::string(row.name), row.ordinal);
    return {};
}

Result<void> FactWriter::import(const ImageImport& row) {
    write(0, locator(row.source), "INSERT INTO import_slot VALUES(?,?,?,?,?,?,?)",
          address(row.slot_rva), std::string(row.library), std::string(row.name), row.ordinal,
          row.delay_load);
    return {};
}

Result<void> FactWriter::dependency(const ImageDependency& row) {
    write(0, locator(row.source), "INSERT INTO dependency VALUES(?,?,?,?,?)", std::string(row.kind),
          std::string(row.library), hex(row.source.file_offset));
    return {};
}

Result<void> FactWriter::export_forward(const ImageForward& row) {
    write(0, locator(row.source), "INSERT INTO export_forward VALUES(?,?,?,?,?,?,?)",
          std::string(row.name), row.ordinal, std::string(row.library),
          std::string(row.target_name), row.target_ordinal);
    return {};
}

Result<void> FactWriter::guard_table(const ImageGuardTable& row) {
    write(0, locator(row.source), "INSERT INTO guard_table VALUES(?,?,?,?,?,?)", row.present,
          address(row.table_rva),
          row.declared_count ? Text(std::to_string(*row.declared_count)) : Text{}, row.guard_flags);
    return {};
}

Result<void> FactWriter::guard_target(const ImageGuardTarget& row) {
    std::string flags;
    for (const auto byte : row.flags)
        flags += std::format("{:02x}", byte);
    write(0, locator(row.source), "INSERT INTO guard_target VALUES(?,?,?,?,?)", hex(row.entry_rva),
          hex(row.target_rva), std::move(flags));
    return {};
}

Result<void> FactWriter::relocation(const ImageRelocation& row) {
    write(0, locator(row.source), "INSERT INTO relocation VALUES(?,?,?,?,?,?,?,?,?,?)",
          hex(row.site_rva), row.type, address(row.symbol_index), std::string(row.symbol_name),
          row.addend, address(row.target_rva), row.packed_relative, row.locator_candidate);
    return {};
}

Result<void> FactWriter::address_use(const ImageAddressUse& row) {
    constexpr std::array kinds{"export", "exception_table", "relocation", "data_slot"};
    write(0, locator(row.source), "INSERT INTO address_use VALUES(?,?,?,?,?)", hex(row.site_rva),
          hex(row.target_rva), std::string(kinds.at(std::to_underlying(row.kind))));
    return {};
}

void FactWriter::code_use(std::uint64_t site, std::uint64_t target, std::string_view kind) {
    write(static_cast<unsigned>((site >> 16) % writers_.count()), "instruction:" + hex(site),
          "INSERT INTO address_use VALUES(?,?,?,?,?)", hex(site), hex(target), std::string(kind));
}

Result<void> FactWriter::loss(const ImageLoss& row) {
    std::string needed(row.needed);
    if (row.limit && row.observed)
        needed += std::format("; limit={}; observed={}; unit={}", *row.limit, *row.observed,
                              row.budget_unit);
    sink_.gap({family(row.source.family),
               {},
               locator(row.source),
               std::string(row.reason),
               needed,
               row.begin_rva,
               row.end_rva});
    return {};
}

Result<void> FactWriter::coverage(const ImageCoverage& source) {
    auto row = source;
    if (probes_.metadata && row.family == ImageFamily::DataSlots) {
        if (row.status == ImageStatus::Empty || row.status == ImageStatus::Complete)
            row.status = ImageStatus::Missing;
        row.expected_records.reset();
        row.derivation = "provider instructions not scanned";
        ++row.losses;
        sink_.gap({"data_slots",
                   {},
                   "provider scope",
                   "provider_metadata_only",
                   "Full extraction for code-referenced slots",
                   {},
                   {}});
    }
    constexpr std::array names{"missing",     "empty",     "complete",
                               "unsupported", "malformed", "budget"};
    const std::string state(names.at(std::to_underlying(row.status)));
    const auto name = family(row.family);
    if (!row.losses &&
        (row.status == ImageStatus::Unsupported || row.status == ImageStatus::Missing))
        sink_.gap({name,
                   {},
                   name + ":inventory",
                   state + "_image_family",
                   "Applicable image directory or table: " + std::string(row.derivation),
                   {},
                   {}});
    const auto ev = evidence_(name + ":inventory", 0);
    writers_.add(0, [image = image_, ev, state, name, unit = std::string(row.unit),
                     basis = std::string(row.derivation), expected = row.expected_records,
                     read = row.raw_records, emitted = row.emitted, affected = row.affected_records,
                     losses = row.losses](Database& db) {
        db.run("INSERT INTO image_family VALUES(?,?,?,?,?,?,?,?,?,?,?)", image, name, state, unit,
               expected, read, emitted, affected, losses, basis, ev);
        db.run("INSERT INTO coverage VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", ev, image, image, name,
               unit, basis, expected, read, emitted, nullptr, state == "budget" ? affected : 0u,
               state == "unsupported" ? affected : 0u, state == "malformed" ? affected : 0u,
               (state == "empty" || state == "complete") && !losses, ev);
    });
    return {};
}

void FactWriter::pdb_class(const PdbClassLayout& cls, std::string locator) {
    const auto [it, inserted] = primary_slots_.try_emplace(cls.unique_name, cls.slots);
    if (!inserted && it->second != cls.slots)
        it->second.reset();
    write(0, std::move(locator), "INSERT INTO pdb_class VALUES(?,?,?,?,?,?,?,?)", cls.type_id,
          cls.unique_name, cls.byte_size, cls.field_list, cls.shape, cls.slots);
    for (const auto& b : cls.bases) {
        consume_();
        writers_.add(0, [image = image_, id = cls.type_id, b](Database& db) {
            db.run("INSERT INTO pdb_base VALUES(?,?,?,?,?,?)", image, id, b.field_offset, b.type_id,
                   b.unique_name, b.object_offset);
        });
    }
}

std::optional<std::uint16_t> FactWriter::primary_slots(std::string_view name) const {
    const auto it = primary_slots_.find(name);
    return it == primary_slots_.end() ? std::nullopt : it->second;
}

Result<void> FactWriter::on_class(const ClassFact& row) {
    write(0, locator(row.descriptor), "INSERT INTO class_descriptor VALUES(?,?,?,?,?,?,?,?,?)",
          hex(row.descriptor.begin_rva), hex(row.descriptor.end_rva),
          std::string(to_string(row.abi)), hex(row.name_rva), std::string(row.raw_name),
          address(row.hierarchy_rva), row.declared_base_count);
    return {};
}

Result<void> FactWriter::on_base(const ClassBaseFact& row) {
    write(0, locator(row.record), "INSERT INTO class_base VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
          hex(row.class_rva), hex(row.base_rva), hex(row.record.begin_rva), hex(row.entry_rva),
          row.entry_index, Signed(row.abi_offset), row.object_offset, Signed(row.pdisp),
          Signed(row.vdisp), row.attributes, row.is_virtual, std::string("rtti"));
    return {};
}

Result<void> FactWriter::on_unlisted_table(const VtableFact& row) {
    write(0, locator(row.header), "INSERT INTO unlisted_vtable VALUES(?,?,?,?,?,?)",
          hex(row.vtable_rva), address(row.class_rva), row.object_offset, address(row.locator_rva));
    return {};
}

Result<void> FactWriter::on_vtable(const VtableFact& row) {
    write(0, locator(row.header), "INSERT INTO vtable VALUES(?,?,?,?,?,?,?,?,?,?,?)",
          hex(row.vtable_rva), address(row.class_rva), std::string(to_string(row.abi)),
          hex(row.header.begin_rva), address(row.locator_rva), address(row.symbol_rva),
          Signed(row.offset_to_top), row.object_offset, row.cd_offset);
    return {};
}

Result<void> FactWriter::on_slot(const VtableSlotFact& row) {
    if (row.target_rva)
        stub_target(*row.target_rva);
    write(0, locator(row.record), "INSERT INTO slot_record VALUES(?,?,?,?,?,?,?,?,?,?,?)",
          hex(row.vtable_rva), row.slot_index, hex(row.record.begin_rva),
          row.record.begin_rva - row.vtable_rva, hex(row.raw_value), address(row.target_rva),
          address(row.relocation_type), row.relocation_addend, std::string(row.relocation_symbol));
    return {};
}

Result<void> FactWriter::on_loss(const ClassFactLoss& row) {
    constexpr std::array families{"rtti", "class", "class_base", "vtable", "vtable_slot"};
    std::string needed(row.needed);
    if (row.limit && row.observed)
        needed += std::format("; limit={}; observed={}", *row.limit, *row.observed);
    Loss loss{families.at(std::to_underlying(row.family)),
              {},
              "rtti",
              std::string(row.reason),
              needed,
              {},
              {}};
    if (row.scope) {
        loss.locator = locator(*row.scope);
        loss.start = row.scope->begin_rva;
        loss.end = row.scope->end_rva;
    }
    sink_.gap(loss);
    return {};
}

Result<void> FactWriter::on_counts(const ClassFactCounts& row) {
    const auto count = [&](const char* name, std::uint64_t n) {
        sink_.gap({name,
                   {},
                   "rtti",
                   "unknown_rtti_denominator",
                   "Independent class and slot inventory to establish completeness",
                   {},
                   {}});
        sink_.counts({name, {}, "validated RTTI callbacks; no independent denominator", {}, n, n});
    };
    count("class", row.classes);
    count("class_base", row.bases);
    count("vtable", row.vtables);
    count("vtable_slot", row.slots);
    return {};
}

unsigned FactWriter::unit_shard(const std::string& unit) const {
    return owner(image_ + ":u:" + unit, writers_.count());
}

Text FactWriter::instance(const std::string& function) const {
    return function.empty() ? Text{} : Text(image_ + ":d:" + function);
}

namespace {
struct Scalar {
    unsigned width{};
    bool floating{};
};

Scalar scalar_type(std::string_view type, bool sysv) {
    for (auto qualifier :
         {std::string_view(" const"), std::string_view(" volatile"), std::string_view(" restrict")})
        if (type.ends_with(qualifier))
            type.remove_suffix(qualifier.size());
    if (type.ends_with('*') || type.ends_with('&') || type == "int64_t" || type == "uint64_t" ||
        type == "long long" || type == "long long int" || type == "unsigned long long" ||
        type == "long long unsigned int")
        return {8};
    if (type == "long" || type == "long int" || type == "unsigned long" ||
        type == "long unsigned int")
        return {sysv ? 8u : 4u};
    if (type == "int" || type == "unsigned int" || type == "int32_t" || type == "uint32_t" ||
        type == "char32_t")
        return {4};
    if (type == "short" || type == "unsigned short" || type == "short int" ||
        type == "short unsigned int" || type == "int16_t" || type == "uint16_t" ||
        type == "char16_t")
        return {2};
    if (type == "char" || type == "unsigned char" || type == "signed char" || type == "bool" ||
        type == "int8_t" || type == "uint8_t" || type == "char8_t")
        return {1};
    if (type == "double" || type == "float")
        return {type == "double" ? 8u : 4u, true};
    return {};
}

std::optional<std::uint32_t> outgoing_area(const CallSignature& sig) {
    if (sig.convention != "__cdecl" || sig.variadic || !sig.parameter_count ||
        *sig.parameter_count > UINT16_MAX || sig.parameters.size() != *sig.parameter_count)
        return {};
    // Standard Win64 passes aggregates that do not fit one slot indirectly.
    // Reserve a possible hidden result pointer; this is not a formal layout.
    const bool result = sig.return_type != "void" && !scalar_type(sig.return_type, false).width;
    return 8u * std::max(4u, *sig.parameter_count + sig.has_object + result);
}

// A type spelling alone cannot decide aggregate classification, including
// whether the return uses a hidden pointer. Do not shift later parameters.
struct Formal {
    std::string_view role;
    std::optional<unsigned> formal, position;
    Text bank;
    std::optional<unsigned> index, width;
    Text reason;
};

std::vector<Formal> layout(const CallSignature& sig, X64Abi abi) {
    std::vector<Formal> rows;
    if (abi == X64Abi::unsupported)
        return rows;
    const bool sysv = abi == X64Abi::sysv;
    Text reason;
    if (sysv ? !sig.convention.empty() && sig.convention != "DW_CC_normal"
             : sig.convention != "__cdecl")
        reason = "unsupported_convention";
    else if (sig.return_type != "void" && !scalar_type(sig.return_type, sysv).width) {
        reason = "unknown_return_abi";
        rows.push_back({"possible_result", {}, {}, {}, {}, {}, reason});
    }
    unsigned integer{}, vector{}, stack{}, position{};
    const auto append = [&](std::string_view role, std::optional<unsigned> formal, Scalar type) {
        if (!reason && !type.width)
            reason = "unknown_parameter_abi";
        if (reason) {
            rows.push_back({role, formal, {}, {}, {}, {}, reason});
            return;
        }
        const auto index = sysv ? (type.floating ? vector++ : integer++) : position;
        const bool via_stack = index >= (sysv ? (type.floating ? 8u : 6u) : 4u);
        rows.push_back({role,
                        formal,
                        position++,
                        via_stack       ? "stack"
                        : type.floating ? "xmm"
                                        : "gpr",
                        via_stack ? stack++ : index,
                        type.width,
                        {}});
    };
    if (sig.has_object)
        append("object", {}, {8});
    if (!sig.parameter_count || sig.parameters.size() != *sig.parameter_count)
        rows.push_back({"unknown", {}, {}, {}, {}, {}, "missing_parameter_list"});
    else
        for (unsigned i = 0; i < sig.parameters.size(); ++i)
            append("formal", i, scalar_type(sig.parameters[i], sysv));
    if (sig.variadic)
        rows.push_back({"variadic", {}, {}, {}, {}, {}, "unknown_variadic_arguments"});
    return rows;
}
} // namespace

bool FactWriter::signature(const CallSignature& sig, const std::string& location,
                           const std::string& unit, const std::string& function,
                           const DebugCallSite* site) {
    std::string params = "[";
    for (const auto& param : sig.parameters) {
        if (params.size() > 1)
            params += ',';
        params += quote(param);
    }
    params += ']';
    std::string names = "[";
    for (const auto& name : sig.parameter_names) {
        if (names.size() > 1)
            names += ',';
        names += name.empty() ? "null" : quote(name);
    }
    names += ']';
    const auto shard = unit_shard(unit);
    const auto signature_id =
        write(shard, location,
              "INSERT INTO debug_signature "
              "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
              instance(function), std::string(site ? "site" : "function"),
              site ? address(site->site) : Text{}, site ? address(site->return_site) : Text{},
              site ? Text(site->origin) : Text{}, site ? site->tail : std::optional<bool>{},
              sig.type_id, sig.convention, sig.return_type, sig.class_name, sig.parameter_count,
              sig.parameter_count || !sig.parameters.empty() ? Text(std::move(params)) : Text{},
              sig.member, sig.pointer, sig.variadic,
              sig.parameter_names.empty() ? Text{} : Text(std::move(names)),
              sig.object_name.empty() ? Text{} : Text(sig.object_name),
              sig.parameter_name_basis.empty() ? Text{} : Text(sig.parameter_name_basis),
              sig.class_unique_name.empty() ? Text{} : Text(sig.class_unique_name),
              sig.class_type_id.empty() ? Text{} : Text(sig.class_type_id),
              sig.first_pointee_unique_name.empty() ? Text{} : Text(sig.first_pointee_unique_name),
              sig.first_pointee_name.empty() ? Text{} : Text(sig.first_pointee_name),
              sig.first_pointee_type_id.empty() ? Text{} : Text(sig.first_pointee_type_id),
              sig.implicit_receiver, std::optional<std::int64_t>(sig.receiver_adjustment));
    auto rows = layout(sig, abi_);
    const bool registers = abi_ == X64Abi::windows && sig.convention == "__cdecl" && !sig.pointer &&
                           !sig.variadic && sig.parameter_count &&
                           std::ranges::all_of(rows, [](const Formal& row) {
                               return !row.reason && (row.bank == "gpr" || row.bank == "xmm");
                           });
    if (rows.empty())
        return registers;
    for (std::size_t i = 0; i < rows.size(); ++i)
        consume_();
    writers_.add(shard, [signature_id, rows = std::move(rows), abi = abi_](Database& db) {
        unsigned ordinal{};
        for (const auto& row : rows)
            db.run("INSERT INTO abi_formal VALUES(?,?,?,?,?,?,?,?,?,?)", signature_id, ordinal++,
                   abi == X64Abi::windows ? "windows_x64" : "sysv_x64", row.role, row.formal,
                   row.position, row.bank, row.index, row.width, row.reason);
    });
    return registers;
}

void FactWriter::procedure(std::uint64_t entry) {
    if (abi_ == X64Abi::windows) {
        const auto [it, unique] = procedures_.try_emplace(entry);
        if (!unique)
            it->second.ambiguous = true;
    }
}

Win64CallBounds FactWriter::call_bounds(const IBinaryImage& image,
                                        std::span<const std::uint8_t> bytes, std::uint64_t entry,
                                        std::uint64_t site,
                                        std::optional<std::uint64_t> target) const {
    Win64CallBounds bounds;
    const auto owner = procedures_.find(entry);
    if (owner != procedures_.end() && !owner->second.ambiguous && owner->second.frame) {
        const auto& frame = *owner->second.frame;
        bounds.frame_bytes = frame.bytes;
        if (frame.first_local && *frame.first_local >= 32)
            bounds.outgoing_bytes = frame.first_local;
    }
    const auto local = site_bounds_.find(site);
    if (local != site_bounds_.end()) {
        bounds.member_call = local->second.member_call;
        if (local->second.outgoing)
            bounds.outgoing_bytes = local->second.outgoing;
    }
    if (!target)
        return bounds;
    if (const auto stub = incremental_.find(*target); stub != incremental_.end()) {
        if (procedures_.contains(*target) || !stub->second || incremental_.contains(*stub->second))
            return bounds;
        const auto jump = decode_jump_stub(image, bytes, *target);
        if (!jump)
            throw std::runtime_error(jump.error().message);
        if (!*jump || (*jump)->instruction_size != 5 || (*jump)->target != stub->second)
            return bounds;
        target = stub->second;
    }
    const auto fn = procedures_.find(*target);
    if (fn != procedures_.end() && !fn->second.ambiguous) {
        bounds.register_only =
            fn->second.registers && (local == site_bounds_.end() || local->second.outgoing == 32);
        if (fn->second.outgoing) {
            bounds.outgoing_bytes = fn->second.outgoing;
            if (local != site_bounds_.end() && local->second.outgoing)
                bounds.outgoing_bytes = std::max(*local->second.outgoing, *fn->second.outgoing);
        }
    }
    return bounds;
}

void FactWriter::function_type(const FunctionType& row) {
    member_calls_ |=
        row.signature.implicit_receiver || !row.signature.first_pointee_unique_name.empty();
    const bool registers = signature(row.signature, row.locator, row.unit, row.function, nullptr);
    if (row.complete_entry) {
        const auto fn = procedures_.find(*row.complete_entry);
        if (fn != procedures_.end() && !fn->second.ambiguous) {
            fn->second.registers = registers;
            fn->second.outgoing = outgoing_area(row.signature);
            fn->second.frame = row.frame;
        }
    }
}

void FactWriter::call_site(const DebugCallSite& row) {
    member_calls_ |= row.signature.member;
    signature(row.signature, row.locator, row.unit, row.function, &row);
    if (abi_ == X64Abi::windows && row.site) {
        const auto bound = row.complete_signature ? outgoing_area(row.signature) : std::nullopt;
        const bool member = row.complete_signature && !row.function.empty() &&
                            (row.signature.implicit_receiver ||
                             row.signature.receiver_adjustment.value_or(0) != 0) &&
                            !row.signature.pointer;
        const auto [it, unique] = site_bounds_.try_emplace(*row.site, SiteBounds{bound, member});
        if (!unique) {
            it->second.member_call = false;
            if (it->second.outgoing != bound)
                it->second.outgoing.reset();
        }
    }
}

void FactWriter::compiler_relation(const CompilerRelation& row) {
    Text owner;
    if (!row.owner_compiler_id.empty())
        owner = image_ + ":u:" + row.unit + ":compiler:" + row.owner_compiler_id;
    write(unit_shard(row.unit), row.locator,
          "INSERT INTO compiler_relation VALUES(?,?,?,?,?,?,?,?)", instance(row.function), owner,
          row.kind, row.type_id, row.name, row.invocations);
}

void FactWriter::thunk(const DebugThunk& row) {
    if (abi_ == X64Abi::windows && row.kind == "incremental") {
        const auto target = row.size == 5 ? row.target : std::nullopt;
        const auto [it, unique] = incremental_.try_emplace(row.start, target);
        if (!unique && it->second != target)
            it->second.reset();
    }
    if (row.target)
        stub_target(*row.target);
    if (writers_.functions() && row.size && row.size <= UINT64_MAX - row.start &&
        row.kind != "incremental" && row.kind != "branch-island")
        thunk_ranges_.push_back({row.start, row.start + row.size});
    write(unit_shard(row.unit), row.locator, "INSERT INTO debug_thunk VALUES(?,?,?,?,?,?,?,?)",
          hex(row.start), hex(row.size), row.kind, row.name, address(row.target),
          row.size && row.size <= UINT64_MAX - row.start ? Text(hex(row.start + row.size))
                                                         : Text{});
}
} // namespace peelf::index
