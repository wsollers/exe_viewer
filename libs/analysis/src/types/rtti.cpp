#include <peelf/analysis/types/rtti.hpp>

#include <peelf/symbols/demangle/demangle.hpp>
#include <peelf/foundation/endian_reader.hpp>

#include <peelf/foundation/parse_budget.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <format>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace peelf {

std::string_view to_string(RttiAbiKind kind) noexcept {
    switch (kind) {
    case RttiAbiKind::Unknown: return "Unknown";
    case RttiAbiKind::Msvc:    return "MSVC";
    case RttiAbiKind::Itanium: return "Itanium";
    }
    return "Unknown";
}

std::string_view to_string(RttiInheritanceKind kind) noexcept {
    switch (kind) {
    case RttiInheritanceKind::None:         return "None";
    case RttiInheritanceKind::Single:       return "Single";
    case RttiInheritanceKind::Multiple:     return "Multiple";
    case RttiInheritanceKind::Virtual:      return "Virtual";
    case RttiInheritanceKind::DiamondOrVmi: return "Diamond/VMI";
    }
    return "None";
}

namespace {

constexpr std::uint32_t kMachOSAttrPureInstructions = 0x80000000u;
constexpr std::uint32_t kMachOSAttrSomeInstructions = 0x00000400u;

constexpr std::uint32_t kMsvcChdMultInh   = 0x01u;
constexpr std::uint32_t kMsvcChdVirtInh   = 0x02u;
constexpr std::uint32_t kMsvcChdAmbiguous = 0x04u;

constexpr std::uint32_t kMsvcBcdNotVisible        = 0x01u;
constexpr std::uint32_t kMsvcBcdPrivOrProtBase    = 0x04u;
constexpr std::uint32_t kMsvcBcdPrivOrProtInComp  = 0x08u;
constexpr std::uint32_t kMsvcBcdVbofContObj       = 0x10u;

constexpr std::uint32_t kItaniumVmiNonDiamondRepeatMask = 0x01u;
constexpr std::uint32_t kItaniumVmiDiamondShapedMask    = 0x02u;
constexpr std::uint32_t kItaniumVmiValidFlagsMask       = 0x03u;

constexpr std::int64_t kMaxPlausibleOffsetMagnitude = 16LL * 1024LL * 1024LL;

enum class ItaniumMetaKind : std::uint8_t {
    Unknown = 0,
    Class,
    SiClass,
    VmiClass,
};

struct MappedSpanEntry {
    std::string name{};
    std::uint64_t virtual_address{0};
    std::uint64_t virtual_size{0};
    std::uint64_t file_offset{0};
    bool has_file_backing{false};
    bool is_code{false};
    bool is_data{false};
    bool is_vtable_scan_candidate{false};
    std::vector<std::uint8_t> bytes{};
};

[[nodiscard]] bool is_non_vtable_metadata_section(std::string_view sec_name) noexcept {
    return sec_name.starts_with(".eh_frame") ||
           sec_name.starts_with(".gcc_except_table") ||
           sec_name.starts_with(".rela.") ||
           sec_name.starts_with(".rel.") ||
           sec_name == ".dynsym" ||
           sec_name == ".dynstr" ||
           sec_name == ".symtab" ||
           sec_name == ".strtab" ||
           sec_name == ".gnu.hash" ||
           sec_name == ".hash" ||
           sec_name.starts_with(".gnu.version") ||
           sec_name.starts_with(".note.") ||
           sec_name == "__unwind_info" ||
           sec_name == "__eh_frame";
}

struct RelocHint {
    std::uint64_t effective_target_va{0};
    std::string symbol_name{};
    bool has_target_va{false};
};

[[nodiscard]] bool is_printable_ascii(char ch) noexcept {
    const auto u = static_cast<unsigned char>(ch);
    return u >= 0x20u && u <= 0x7Eu;
}

[[nodiscard]] std::string_view strip_leading_underscores_for_itanium(std::string_view name) noexcept {
    // Mach-O C++ symbols carry an extra leading '_' (`__ZTV...`, `__ZTI...`, `___cxa_pure_virtual`).
    if (name.starts_with("__Z")) {
        return name.substr(1u);
    }
    if (name.starts_with("___cxa_")) {
        return name.substr(1u);
    }
    return name;
}

[[nodiscard]] std::string_view strip_import_prefix_and_version(std::string_view sym) noexcept {
    if (const std::size_t bang = sym.find('!'); bang != std::string_view::npos) {
        sym.remove_prefix(bang + 1u);
    }
    if (const std::size_t at = sym.find('@'); at != std::string_view::npos && !sym.starts_with("?")) {
        sym = sym.substr(0u, at);
    }
    return sym;
}

[[nodiscard]] bool is_pure_virtual_symbol_name(std::string_view raw_sym) noexcept {
    const std::string_view clean = strip_leading_underscores_for_itanium(
        strip_import_prefix_and_version(raw_sym));
    return clean == "__cxa_pure_virtual" ||
           clean == "__cxa_deleted_virtual" ||
           clean == "_purecall" ||
           clean == "__purecall" ||
           clean == "__imp__purecall" ||
           clean == "__imp___purecall" ||
           raw_sym.find("__cxa_pure_virtual") != std::string_view::npos ||
           raw_sym.find("_purecall") != std::string_view::npos;
}

[[nodiscard]] ItaniumMetaKind classify_cxxabi_typeinfo_symbol(std::string_view raw_sym) noexcept {
    const std::string_view clean = strip_leading_underscores_for_itanium(
        strip_import_prefix_and_version(raw_sym));
    if (clean.find("N10__cxxabiv117__class_type_infoE") != std::string_view::npos) {
        return ItaniumMetaKind::Class;
    }
    if (clean.find("N10__cxxabiv120__si_class_type_infoE") != std::string_view::npos) {
        return ItaniumMetaKind::SiClass;
    }
    if (clean.find("N10__cxxabiv121__vmi_class_type_infoE") != std::string_view::npos) {
        return ItaniumMetaKind::VmiClass;
    }
    return ItaniumMetaKind::Unknown;
}

[[nodiscard]] bool is_cxxabi_internal_type_name(std::string_view ntbs) noexcept {
    if (ntbs.starts_with('*')) {
        ntbs.remove_prefix(1u);
    }
    return ntbs.starts_with("N10__cxxabiv1") ||
           ntbs.starts_with("St9type_info");
}

[[nodiscard]] bool is_valid_itanium_class_ntbs(std::string_view ntbs) noexcept {
    if (ntbs.empty() || ntbs.size() > 1024u) {
        return false;
    }
    for (const char ch : ntbs) {
        if (!is_printable_ascii(ch)) {
            return false;
        }
    }
    if (ntbs.starts_with('*')) {
        ntbs.remove_prefix(1u);
        if (ntbs.empty()) {
            return false;
        }
    }
    // Itanium <class-enum-type> encodings begin with:
    //   - '1'..'9' : length-prefixed <source-name> (possibly followed by template args 'I...E')
    //   - 'N'      : <nested-name> ending in 'E'
    //   - 'Z'      : <local-name>
    //   - "St"     : ::std:: substitution (<unscoped-template-name> or std class)
    const char first = ntbs.front();
    if (first >= '1' && first <= '9') {
        std::size_t pos = 0u;
        std::size_t len = 0u;
        while (pos < ntbs.size() && ntbs[pos] >= '0' && ntbs[pos] <= '9') {
            len = len * 10u + static_cast<std::size_t>(ntbs[pos] - '0');
            if (len > ntbs.size()) {
                return false;
            }
            ++pos;
        }
        if (len == 0u || pos + len > ntbs.size()) {
            return false;
        }
        // First char of identifier must be identifier-start ('_', '$', 'A'-'Z', 'a'-'z').
        const char id0 = ntbs[pos];
        if (!((id0 >= 'A' && id0 <= 'Z') || (id0 >= 'a' && id0 <= 'z') || id0 == '_' || id0 == '$')) {
            return false;
        }
        return true;
    }
    if (first == 'N') {
        return ntbs.size() >= 4u && ntbs.back() == 'E';
    }
    if (first == 'Z') {
        return ntbs.size() >= 4u;
    }
    if (ntbs.starts_with("St") && ntbs.size() >= 4u) {
        const char third = ntbs[2u];
        return (third >= '1' && third <= '9') || third == 'I';
    }
    return false;
}

[[nodiscard]] std::optional<std::string> demangle_itanium_ntbs_class_name(std::string_view ntbs) {
    if (!is_valid_itanium_class_ntbs(ntbs)) {
        return std::nullopt;
    }
    std::string_view clean = ntbs;
    if (clean.starts_with('*')) {
        clean.remove_prefix(1u);
    }
    std::string zts_sym;
    zts_sym.reserve(4u + clean.size());
    zts_sym.append("_ZTS");
    zts_sym.append(clean);

    const DemangleResult res = demangle_itanium_portable(zts_sym);
    if (!res.succeeded || res.demangled.empty()) {
        return std::nullopt;
    }
    constexpr std::string_view kPrefix = "typeinfo name for ";
    if (!res.demangled.starts_with(kPrefix)) {
        return std::nullopt;
    }
    std::string class_name = res.demangled.substr(kPrefix.size());
    if (class_name.empty()) {
        return std::nullopt;
    }
    return class_name;
}

[[nodiscard]] std::optional<std::pair<std::string, bool>> demangle_msvc_type_descriptor_name(
    std::string_view raw_td_name) {
    // MSVC _RTTITypeDescriptor::name starts with ".?AV" (class), ".?AU" (struct), or ".?AT" (union)
    // and ends with "@@".
    if (raw_td_name.size() < 6u || !raw_td_name.starts_with(".?") || !raw_td_name.ends_with("@@")) {
        return std::nullopt;
    }
    for (const char ch : raw_td_name) {
        if (!is_printable_ascii(ch)) {
            return std::nullopt;
        }
    }

    // Check kind character after optional CV qualifier ('A' normally):
    bool is_struct = false;
    if (raw_td_name.starts_with(".?AU")) {
        is_struct = true;
    } else if (raw_td_name.starts_with(".?AV") || raw_td_name.starts_with(".?AT")) {
        is_struct = false;
    } else {
        return std::nullopt;
    }

    // Reuse peelf's full MSVC demangler via `??_R0<name_without_leading_dot>@8`.
    std::string synthetic;
    synthetic.reserve(5u + (raw_td_name.size() - 1u) + 2u);
    synthetic.append("??_R0");
    synthetic.append(raw_td_name.substr(1u));
    synthetic.append("@8");

    const DemangleResult res = demangle_symbol(synthetic);
    constexpr std::string_view kRttiSuffix = " `RTTI Type Descriptor'";
    if (res.succeeded && res.demangled.ends_with(kRttiSuffix)) {
        std::string clean = res.demangled.substr(0u, res.demangled.size() - kRttiSuffix.size());
        if (clean.starts_with("class ")) {
            clean.erase(0u, 6u);
        } else if (clean.starts_with("struct ")) {
            clean.erase(0u, 7u);
        } else if (clean.starts_with("union ")) {
            clean.erase(0u, 6u);
        }
        if (!clean.empty()) {
            return std::pair<std::string, bool>{std::move(clean), is_struct};
        }
    }

    // Simple fallback scope reversal for straightforward `.?AVDerived@ns@@` names if needed.
    std::string_view body = raw_td_name.substr(4u, raw_td_name.size() - 6u);
    if (body.empty()) {
        return std::nullopt;
    }
    std::vector<std::string_view> parts;
    while (!body.empty()) {
        const std::size_t at = body.find('@');
        if (at == std::string_view::npos) {
            parts.push_back(body);
            break;
        }
        if (at > 0u) {
            parts.push_back(body.substr(0u, at));
        }
        body.remove_prefix(at + 1u);
    }
    if (parts.empty()) {
        return std::nullopt;
    }
    std::string fallback;
    for (std::size_t i = parts.size(); i > 0u; --i) {
        if (!fallback.empty()) {
            fallback.append("::");
        }
        fallback.append(parts[i - 1u]);
    }
    return std::pair<std::string, bool>{std::move(fallback), is_struct};
}

class ImageRttiScanner {
public:
    ImageRttiScanner(const IBinaryImage& image, const RttiScanOptions& options)
        : image_(image),
          options_(options),
          layout_(TargetLayout::from_image(image)),
          ptr_size_(layout_.pointer_size()),
          budget_(detail::scaled_parse_limit(image.container_slice_size(),
                                             16ull * 1024u * 1024u,
                                             4u,
                                             std::numeric_limits<std::uint64_t>::max())) {
        build_mapped_spans();
        build_symbol_and_relocation_tables();
    }

    [[nodiscard]] RttiReport run() {
        if (image_.format() == Format::PE) {
            recover_msvc();
        } else if (image_.format() == Format::ELF || image_.format() == Format::MachO) {
            recover_itanium();
        } else {
            recover_msvc();
            if (report_.classes.empty() && report_.orphan_vtables.empty()) {
                recover_itanium();
            }
        }

        // Deterministic ordering by type_descriptor_va (then demangled_name), and vtables by vtable_va.
        for (RecoveredClassRecord& cls : report_.classes) {
            std::ranges::sort(cls.vtables, [](const RecoveredVtable& a, const RecoveredVtable& b) {
                return a.vtable_va < b.vtable_va;
            });
        }
        std::ranges::sort(report_.classes, [](const RecoveredClassRecord& a, const RecoveredClassRecord& b) {
            if (a.type_descriptor_va != b.type_descriptor_va) {
                return a.type_descriptor_va < b.type_descriptor_va;
            }
            return a.demangled_name < b.demangled_name;
        });
        std::ranges::sort(report_.orphan_vtables, [](const RecoveredVtable& a, const RecoveredVtable& b) {
            return a.vtable_va < b.vtable_va;
        });

        std::size_t total_slots = 0u;
        for (const RecoveredClassRecord& cls : report_.classes) {
            for (const RecoveredVtable& vt : cls.vtables) {
                total_slots += vt.slots.size();
            }
        }
        for (const RecoveredVtable& vt : report_.orphan_vtables) {
            total_slots += vt.slots.size();
        }
        report_.total_vtable_slots = total_slots;
        return std::move(report_);
    }

private:
    const IBinaryImage& image_;
    RttiScanOptions options_;
    TargetLayout layout_;
    std::size_t ptr_size_{8u};
    RttiReport report_{};
    // Bytes of section data and demangled names held at once. Sections may all map one file range.
    detail::ParseBudget budget_;

    std::vector<MappedSpanEntry> spans_{};
    std::vector<std::pair<std::uint64_t, std::uint64_t>> exec_ranges_{};
    std::unordered_map<std::uint64_t, std::string> symbol_by_va_{};
    std::unordered_set<std::uint64_t> pure_virtual_vas_{};
    std::unordered_map<std::uint64_t, RelocHint> reloc_by_va_{};
    std::unordered_map<std::uint64_t, ItaniumMetaKind> cxxabi_vptr_kinds_{};
    std::unordered_map<std::uint64_t, std::pair<std::string, std::uint64_t>> zti_symbols_{};
    std::unordered_map<std::uint64_t, std::pair<std::string, std::uint64_t>> ztv_symbols_{};

    void add_warning(std::string msg) {
        constexpr std::size_t kMaxWarnings = 128u;
        if (report_.warnings.size() < kMaxWarnings) {
            report_.warnings.push_back(std::move(msg));
        }
    }

    [[nodiscard]] bool charge_scan_bytes(std::uint64_t size) {
        const bool already_exhausted = budget_.exhausted();
        if (budget_.charge(size)) {
            return true;
        }
        if (!already_exhausted) {
            add_warning("RTTI scan stopped reading sections: overlapping data exceeds the scan limit");
        }
        return false;
    }

    // Demangled for display, or the raw name once the budget is spent.
    [[nodiscard]] std::string display_name(const std::string& raw) {
        if (budget_.exhausted()) {
            return raw;
        }
        std::string display = demangle_or_raw(raw);
        return budget_.charge(display.size()) ? display : raw;
    }

    void build_mapped_spans() {
        const auto& secs = image_.sections();
        bool macho_has_instr_attrs = false;
        if (image_.format() == Format::MachO) {
            for (const Section& sec : secs) {
                if ((sec.raw_flags & (kMachOSAttrPureInstructions | kMachOSAttrSomeInstructions)) != 0u) {
                    macho_has_instr_attrs = true;
                    break;
                }
            }
        }

        bool any_non_code_data = false;
        for (const Section& sec : secs) {
            const std::uint64_t eff_vsize = (std::max)(sec.virtual_size, sec.file_size);
            if (!sec.readable || eff_vsize == 0u) {
                continue;
            }
            bool is_code = sec.executable;
            if (image_.format() == Format::MachO && macho_has_instr_attrs) {
                is_code = (sec.raw_flags & (kMachOSAttrPureInstructions | kMachOSAttrSomeInstructions)) != 0u;
            }
            const bool is_data = sec.readable && !is_code;
            if (is_data) {
                any_non_code_data = true;
            }

            MappedSpanEntry entry{};
            entry.name = sec.name;
            entry.virtual_address = sec.virtual_address;
            entry.virtual_size = eff_vsize;
            entry.file_offset = sec.file_offset;
            entry.is_code = is_code;
            entry.is_data = is_data;
            entry.is_vtable_scan_candidate = is_data && !is_non_vtable_metadata_section(sec.name);

            if (sec.file_size > 0u) {
                const std::uint64_t capped = (std::min)(
                    sec.file_size,
                    static_cast<std::uint64_t>(options_.max_section_scan_bytes));
                if (capped < sec.file_size) {
                    add_warning(std::format(
                        "RTTI scan capped section '{}' at {} bytes", sec.name, capped));
                }
                if (!charge_scan_bytes(capped)) {
                    // Keep the address range; only its contents are left out.
                } else if (auto bytes_res = image_.read_bytes_at_offset(
                        sec.file_offset, static_cast<std::size_t>(capped));
                    bytes_res.has_value()) {
                    entry.bytes = std::move(*bytes_res);
                    entry.has_file_backing = true;
                } else if (auto va_res = image_.read_bytes_at_va(
                               sec.virtual_address, static_cast<std::size_t>(capped));
                           va_res.has_value()) {
                    entry.bytes = std::move(*va_res);
                    entry.has_file_backing = false;
                } else {
                    add_warning(std::format(
                        "RTTI scan skipped unreadable section '{}' at VA 0x{:X}",
                        sec.name, sec.virtual_address));
                    continue;
                }
            }
            spans_.push_back(std::move(entry));
        }

        // Fallback to segments for sectionless images (e.g. sstrip ELFs or memory-only views).
        if (spans_.empty()) {
            for (const Segment& seg : image_.segments()) {
                const std::uint64_t eff_vsize = (std::max)(seg.virtual_size, seg.file_size);
                if (!seg.readable || eff_vsize == 0u) {
                    continue;
                }
                MappedSpanEntry entry{};
                entry.name = seg.executable ? "LOAD_EXEC" : "LOAD_DATA";
                entry.virtual_address = seg.virtual_address;
                entry.virtual_size = eff_vsize;
                entry.file_offset = seg.file_offset;
                entry.is_code = seg.executable;
                entry.is_data = seg.readable && !seg.executable;
                entry.is_vtable_scan_candidate = entry.is_data;
                if (entry.is_data) {
                    any_non_code_data = true;
                }
                if (seg.file_size > 0u) {
                    const std::uint64_t capped = (std::min)(
                        seg.file_size,
                        static_cast<std::uint64_t>(options_.max_section_scan_bytes));
                    if (!charge_scan_bytes(capped)) {
                        // Keep the address range; only its contents are left out.
                    } else if (auto bytes_res = image_.read_bytes_at_offset(
                            seg.file_offset, static_cast<std::size_t>(capped));
                        bytes_res.has_value()) {
                        entry.bytes = std::move(*bytes_res);
                        entry.has_file_backing = true;
                    } else if (auto va_res = image_.read_bytes_at_va(
                                   seg.virtual_address, static_cast<std::size_t>(capped));
                               va_res.has_value()) {
                        entry.bytes = std::move(*va_res);
                    } else {
                        continue;
                    }
                }
                spans_.push_back(std::move(entry));
            }
        } else if (image_.format() != Format::MachO) {
            // Also record executable segment ranges if any code lives outside section headers.
            for (const Segment& seg : image_.segments()) {
                if (seg.executable && seg.virtual_size > 0u) {
                    bool covered = false;
                    for (const MappedSpanEntry& existing : spans_) {
                        if (existing.is_code &&
                            existing.virtual_address <= seg.virtual_address &&
                            existing.virtual_size >= seg.virtual_size) {
                            covered = true;
                            break;
                        }
                    }
                    if (!covered) {
                        MappedSpanEntry exec_only{};
                        exec_only.name = "EXEC_SEG";
                        exec_only.virtual_address = seg.virtual_address;
                        exec_only.virtual_size = seg.virtual_size;
                        exec_only.is_code = true;
                        exec_only.is_data = false;
                        spans_.push_back(std::move(exec_only));
                    }
                }
            }
        }

        // If all sections were merged into RWX/RX (`!any_non_code_data`), allow scanning readable spans.
        if (!any_non_code_data) {
            for (MappedSpanEntry& sp : spans_) {
                if (!sp.bytes.empty()) {
                    sp.is_data = true;
                    sp.is_vtable_scan_candidate = !is_non_vtable_metadata_section(sp.name);
                }
            }
        }

        for (const MappedSpanEntry& sp : spans_) {
            if (sp.is_code && sp.virtual_size > 0u) {
                exec_ranges_.emplace_back(sp.virtual_address, sp.virtual_size);
            }
        }
    }

    void register_cxxabi_vtable_symbol(std::string_view name, std::uint64_t va) {
        if (va == 0u) {
            return;
        }
        const ItaniumMetaKind kind = classify_cxxabi_typeinfo_symbol(name);
        if (kind != ItaniumMetaKind::Unknown) {
            cxxabi_vptr_kinds_[va] = kind;
            if (const auto addr_pt = checked_add_u64(va, 2u * ptr_size_); addr_pt.has_value()) {
                cxxabi_vptr_kinds_[*addr_pt] = kind;
            }
        }
    }

    void build_symbol_and_relocation_tables() {
        for (const Symbol& sym : image_.symbols()) {
            if (sym.name.empty() || sym.virtual_address == 0u) {
                continue;
            }
            const std::uint64_t norm_va = normalize_code_va(sym.virtual_address);
            const std::string_view clean_it = strip_leading_underscores_for_itanium(sym.name);

            if (is_pure_virtual_symbol_name(sym.name)) {
                pure_virtual_vas_.insert(sym.virtual_address);
                pure_virtual_vas_.insert(norm_va);
            }
            register_cxxabi_vtable_symbol(sym.name, sym.virtual_address);

            if (clean_it.starts_with("_ZTI")) {
                if (classify_cxxabi_typeinfo_symbol(sym.name) == ItaniumMetaKind::Unknown) {
                    zti_symbols_.try_emplace(
                        sym.virtual_address,
                        std::pair<std::string, std::uint64_t>{std::string(clean_it.substr(4u)), sym.size});
                }
            } else if (clean_it.starts_with("_ZTV")) {
                if (classify_cxxabi_typeinfo_symbol(sym.name) == ItaniumMetaKind::Unknown) {
                    ztv_symbols_.try_emplace(
                        sym.virtual_address,
                        std::pair<std::string, std::uint64_t>{std::string(clean_it.substr(4u)), sym.size});
                }
            }

            // Prefer function/non-meta symbols in symbol_by_va_.
            if (!clean_it.starts_with("_ZTI") &&
                !clean_it.starts_with("_ZTS") &&
                !clean_it.starts_with("_ZTV")) {
                const std::string display = display_name(sym.name);
                symbol_by_va_.try_emplace(sym.virtual_address, display);
                if (norm_va != sym.virtual_address) {
                    symbol_by_va_.try_emplace(norm_va, display);
                }
            }
        }

        for (const ExportEntry& exp : image_.exports()) {
            if (exp.name.empty() || exp.virtual_address == 0u) {
                continue;
            }
            const std::uint64_t norm_va = normalize_code_va(exp.virtual_address);
            if (is_pure_virtual_symbol_name(exp.name)) {
                pure_virtual_vas_.insert(exp.virtual_address);
                pure_virtual_vas_.insert(norm_va);
            }
            register_cxxabi_vtable_symbol(exp.name, exp.virtual_address);
            const std::string_view clean_it = strip_leading_underscores_for_itanium(exp.name);
            if (clean_it.starts_with("_ZTI") &&
                classify_cxxabi_typeinfo_symbol(exp.name) == ItaniumMetaKind::Unknown) {
                zti_symbols_.try_emplace(
                    exp.virtual_address,
                    std::pair<std::string, std::uint64_t>{std::string(clean_it.substr(4u)), 0u});
            } else if (clean_it.starts_with("_ZTV") &&
                       classify_cxxabi_typeinfo_symbol(exp.name) == ItaniumMetaKind::Unknown) {
                ztv_symbols_.try_emplace(
                    exp.virtual_address,
                    std::pair<std::string, std::uint64_t>{std::string(clean_it.substr(4u)), 0u});
            } else if (!clean_it.starts_with("_ZTS")) {
                const std::string display = display_name(exp.name);
                symbol_by_va_.try_emplace(exp.virtual_address, display);
                if (norm_va != exp.virtual_address) {
                    symbol_by_va_.try_emplace(norm_va, display);
                }
            }
        }

        for (const ImportEntry& imp : image_.imports()) {
            if (imp.name.empty() || imp.address == 0u) {
                continue;
            }
            if (is_pure_virtual_symbol_name(imp.name)) {
                pure_virtual_vas_.insert(imp.address);
            }
            register_cxxabi_vtable_symbol(imp.name, imp.address);
            const std::string display = display_name(imp.name);
            symbol_by_va_.try_emplace(imp.address, display);
        }

        const auto& elf_syms = image_.elf_symbols();
        for (const ElfRelocation& rel : image_.elf_relocations()) {
            if (rel.offset == 0u) {
                continue;
            }
            RelocHint hint{};
            hint.symbol_name = rel.symbol_name;
            if (rel.symbol_index > 0u && rel.symbol_index < elf_syms.size()) {
                const ElfSymbol& esym = elf_syms[static_cast<std::size_t>(rel.symbol_index)];
                if (hint.symbol_name.empty()) {
                    hint.symbol_name = esym.name;
                }
                if (esym.value != 0u) {
                    if (const auto target = checked_apply_signed_displacement(
                            esym.value, rel.has_addend ? rel.addend : 0, layout_.address_width);
                        target.has_value()) {
                        hint.effective_target_va = *target;
                        hint.has_target_va = true;
                    }
                }
            } else if (rel.symbol_index == 0u && rel.has_addend && rel.addend > 0) {
                hint.effective_target_va = static_cast<std::uint64_t>(rel.addend);
                hint.has_target_va = true;
            }

            if (!hint.symbol_name.empty()) {
                if (is_pure_virtual_symbol_name(hint.symbol_name)) {
                    pure_virtual_vas_.insert(rel.offset);
                }
                register_cxxabi_vtable_symbol(hint.symbol_name, rel.offset);
            }
            reloc_by_va_[rel.offset] = std::move(hint);
        }
    }

    [[nodiscard]] std::uint64_t normalize_code_va(std::uint64_t va) const noexcept {
        if (layout_.architecture == Architecture::ARM) {
            return va & ~std::uint64_t{1u};
        }
        return va;
    }

    [[nodiscard]] const MappedSpanEntry* find_span(std::uint64_t va, bool require_data) const noexcept {
        for (const MappedSpanEntry& sp : spans_) {
            if (require_data && !sp.is_data) {
                continue;
            }
            if (va >= sp.virtual_address && (va - sp.virtual_address) < sp.virtual_size) {
                return &sp;
            }
        }
        return nullptr;
    }

    [[nodiscard]] bool is_executable_va(std::uint64_t raw_va) const noexcept {
        if (raw_va == 0u) {
            return false;
        }
        const std::uint64_t va = normalize_code_va(raw_va);
        for (const auto& [start_va, span_sz] : exec_ranges_) {
            if (va >= start_va && (va - start_va) < span_sz) {
                return true;
            }
        }
        return false;
    }

    [[nodiscard]] std::optional<std::uint64_t> va_to_file_offset_fast(std::uint64_t va) const noexcept {
        for (const MappedSpanEntry& sp : spans_) {
            if (va >= sp.virtual_address && (va - sp.virtual_address) < sp.bytes.size()) {
                if (sp.has_file_backing) {
                    return checked_add_u64(sp.file_offset, va - sp.virtual_address);
                }
            }
        }
        return image_.virtual_address_to_file_offset(va);
    }

    [[nodiscard]] std::optional<EndianReader> reader_at_va(
        std::uint64_t va,
        std::size_t min_bytes,
        bool require_data = true) const noexcept {
        const MappedSpanEntry* sp = find_span(va, require_data);
        if (sp == nullptr) {
            return std::nullopt;
        }
        const std::uint64_t rel = va - sp->virtual_address;
        if (rel > sp->bytes.size() || min_bytes > (sp->bytes.size() - static_cast<std::size_t>(rel))) {
            return std::nullopt;
        }
        const auto sub = std::span<const std::uint8_t>(sp->bytes).subspan(
            static_cast<std::size_t>(rel));
        return EndianReader(sub, layout_);
    }

    [[nodiscard]] std::optional<std::uint64_t> read_effective_pointer_at_va(
        std::uint64_t va,
        bool require_data = true) const noexcept {
        auto rd = reader_at_va(va, ptr_size_, require_data);
        if (!rd.has_value()) {
            return std::nullopt;
        }
        auto raw_res = rd->read_pointer(0u);
        if (!raw_res.has_value()) {
            return std::nullopt;
        }
        std::uint64_t val = *raw_res;
        if (const auto rit = reloc_by_va_.find(va); rit != reloc_by_va_.end()) {
            if (rit->second.has_target_va && (val == 0u || find_span(val, false) == nullptr)) {
                val = rit->second.effective_target_va;
            }
        }
        return val;
    }

    [[nodiscard]] std::optional<std::int64_t> read_signed_pointer_at_va(
        std::uint64_t va,
        bool require_data = true) const noexcept {
        auto rd = reader_at_va(va, ptr_size_, require_data);
        if (!rd.has_value()) {
            return std::nullopt;
        }
        auto res = rd->read_signed_pointer(0u);
        if (!res.has_value()) {
            return std::nullopt;
        }
        return *res;
    }

    [[nodiscard]] std::optional<std::string> read_bounded_ntbs_at_va(std::uint64_t va) const {
        const MappedSpanEntry* sp = find_span(va, true);
        if (sp == nullptr) {
            sp = find_span(va, false);
            if (sp == nullptr) {
                return std::nullopt;
            }
        }
        const std::uint64_t rel = va - sp->virtual_address;
        if (rel >= sp->bytes.size()) {
            return std::nullopt;
        }
        const auto avail = sp->bytes.size() - static_cast<std::size_t>(rel);
        const std::size_t max_scan = (std::min)(avail, options_.max_type_name_length + 1u);
        const auto* base = sp->bytes.data() + static_cast<std::size_t>(rel);

        for (std::size_t i = 0u; i < max_scan; ++i) {
            if (base[i] == 0u) {
                if (i == 0u) {
                    return std::nullopt;
                }
                return std::string(reinterpret_cast<const char*>(base), i);
            }
            if (!is_printable_ascii(static_cast<char>(base[i]))) {
                return std::nullopt;
            }
        }
        return std::nullopt;
    }

    [[nodiscard]] bool is_pure_virtual_slot(
        std::uint64_t slot_va,
        std::uint64_t target_va,
        std::string& out_resolved_name) const {
        if (const auto rit = reloc_by_va_.find(slot_va); rit != reloc_by_va_.end()) {
            if (!rit->second.symbol_name.empty() &&
                is_pure_virtual_symbol_name(rit->second.symbol_name)) {
                out_resolved_name = std::string(strip_leading_underscores_for_itanium(
                    strip_import_prefix_and_version(rit->second.symbol_name)));
                return true;
            }
        }
        if (target_va != 0u &&
            (pure_virtual_vas_.contains(target_va) ||
             pure_virtual_vas_.contains(normalize_code_va(target_va)))) {
            if (const auto sit = symbol_by_va_.find(target_va); sit != symbol_by_va_.end()) {
                out_resolved_name = sit->second;
            } else {
                out_resolved_name = (image_.format() == Format::PE)
                                        ? "_purecall"
                                        : "__cxa_pure_virtual";
            }
            return true;
        }
        // Check x86/x64 FF 25 [rip+disp32] / [abs32] import jump stub targeting _purecall / __cxa_pure_virtual.
        if (target_va != 0u &&
            (layout_.architecture == Architecture::X86 || layout_.architecture == Architecture::X86_64)) {
            if (auto stub_rd = reader_at_va(normalize_code_va(target_va), 6u, false);
                stub_rd.has_value()) {
                const auto b0 = stub_rd->read_u8(0u);
                const auto b1 = stub_rd->read_u8(1u);
                const auto disp = stub_rd->read_i32(2u);
                if (b0.has_value() && b1.has_value() && disp.has_value() &&
                    *b0 == 0xFFu && *b1 == 0x25u) {
                    std::optional<std::uint64_t> iat_va;
                    if (layout_.is_64bit()) {
                        iat_va = checked_apply_signed_displacement(
                            normalize_code_va(target_va) + 6u, *disp, AddressWidth::Bits64);
                    } else {
                        iat_va = static_cast<std::uint64_t>(static_cast<std::uint32_t>(*disp));
                    }
                    if (iat_va.has_value() && pure_virtual_vas_.contains(*iat_va)) {
                        out_resolved_name = (image_.format() == Format::PE)
                                                ? "_purecall"
                                                : "__cxa_pure_virtual";
                        return true;
                    }
                }
            }
        }
        return false;
    }

    [[nodiscard]] std::string resolve_code_symbol(std::uint64_t slot_va, std::uint64_t target_va) const {
        if (const auto rit = reloc_by_va_.find(slot_va); rit != reloc_by_va_.end()) {
            if (!rit->second.symbol_name.empty()) {
                return demangle_or_raw(rit->second.symbol_name);
            }
        }
        if (const auto it = symbol_by_va_.find(target_va); it != symbol_by_va_.end()) {
            return it->second;
        }
        const std::uint64_t norm = normalize_code_va(target_va);
        if (norm != target_va) {
            if (const auto it = symbol_by_va_.find(norm); it != symbol_by_va_.end()) {
                return it->second;
            }
        }
        return {};
    }

    [[nodiscard]] std::vector<VtableMethodSlot> walk_vtable_slots(
        std::uint64_t vtable_va,
        std::string_view class_demangled_name,
        std::int64_t subobject_offset,
        const std::unordered_set<std::uint64_t>& boundary_vas) const {
        std::vector<VtableMethodSlot> slots;
        const std::size_t max_slots = options_.max_slots_per_vtable;
        if (max_slots == 0u) {
            return slots;
        }

        for (std::size_t idx = 0u; idx < max_slots; ++idx) {
            const auto off_bytes = checked_mul_u64(static_cast<std::uint64_t>(idx), ptr_size_);
            if (!off_bytes.has_value()) {
                break;
            }
            const auto slot_va_opt = checked_add_u64(vtable_va, *off_bytes);
            if (!slot_va_opt.has_value()) {
                break;
            }
            const std::uint64_t slot_va = *slot_va_opt;
            if (idx > 0u && boundary_vas.contains(slot_va)) {
                break;
            }

            const auto target_opt = read_effective_pointer_at_va(slot_va, true);
            if (!target_opt.has_value()) {
                break;
            }
            const std::uint64_t raw_target = *target_opt;

            std::string pure_name;
            const bool is_pure = is_pure_virtual_slot(slot_va, raw_target, pure_name);
            const bool is_exec = !is_pure && is_executable_va(raw_target);
            if (!is_pure && !is_exec) {
                break;
            }

            const std::uint64_t clean_target = is_pure ? raw_target : normalize_code_va(raw_target);
            VtableMethodSlot slot{};
            slot.slot_index = idx;
            slot.slot_va = slot_va;
            slot.slot_file_offset = va_to_file_offset_fast(slot_va);
            slot.target_va = clean_target;
            slot.is_pure_virtual = is_pure;
            slot.resolved_symbol_name = is_pure ? std::move(pure_name)
                                                : resolve_code_symbol(slot_va, raw_target);

            const std::string_view owner = class_demangled_name.empty()
                                               ? std::string_view{"AnonClass"}
                                               : class_demangled_name;
            if (subobject_offset != 0) {
                const std::uint64_t mag = unsigned_magnitude_of_signed(subobject_offset);
                slot.synthesized_name = std::format("{}::sub_{:X}_vfunc_{}", owner, mag, idx);
            } else {
                slot.synthesized_name = std::format("{}::vfunc_{}", owner, idx);
            }
            slots.push_back(std::move(slot));
        }

        return slots;
    }

    // =========================================================================
    // MSVC ABI Recovery (`sig == 0` PE32 VA & `sig == 1` PE32+ RVA)
    // =========================================================================

    struct MsvcParsedCol {
        std::uint64_t col_va{0};
        std::uint32_t signature{0};
        std::uint32_t offset{0};
        std::uint32_t cd_offset{0};
        std::uint64_t type_descriptor_va{0};
        std::uint64_t class_descriptor_va{0};
        std::string raw_td_name{};
        std::string demangled_name{};
        bool is_struct{false};
    };

    [[nodiscard]] std::optional<std::uint64_t> resolve_msvc_ref(
        std::uint32_t ref_val,
        std::uint32_t col_signature) const noexcept {
        if (ref_val == 0u) {
            return std::nullopt;
        }
        if (col_signature == 1u) {
            return checked_add_u64(image_.image_base(), static_cast<std::uint64_t>(ref_val));
        }
        return static_cast<std::uint64_t>(ref_val);
    }

    [[nodiscard]] std::optional<std::tuple<std::string, std::string, bool>> parse_msvc_type_descriptor(
        std::uint64_t td_va) const {
        const std::size_t name_off = 2u * ptr_size_;
        if (!reader_at_va(td_va, name_off + 6u, true).has_value()) {
            return std::nullopt;
        }
        const auto name_va = checked_add_u64(td_va, name_off);
        if (!name_va.has_value()) {
            return std::nullopt;
        }
        auto raw_name = read_bounded_ntbs_at_va(*name_va);
        if (!raw_name.has_value()) {
            return std::nullopt;
        }
        auto dem = demangle_msvc_type_descriptor_name(*raw_name);
        if (!dem.has_value()) {
            return std::nullopt;
        }
        return std::tuple<std::string, std::string, bool>{
            std::move(*raw_name), std::move(dem->first), dem->second};
    }

    [[nodiscard]] std::optional<MsvcParsedCol> try_parse_msvc_col(std::uint64_t col_va) const {
        const std::uint32_t expected_sig = layout_.is_64bit() ? 1u : 0u;
        const std::size_t min_col_bytes = (expected_sig == 1u) ? 24u : 20u;
        auto rd = reader_at_va(col_va, min_col_bytes, true);
        if (!rd.has_value()) {
            return std::nullopt;
        }

        const auto sig = rd->read_u32(0u);
        const auto offset = rd->read_u32(4u);
        const auto cd_offset = rd->read_u32(8u);
        const auto raw_td = rd->read_u32(12u);
        const auto raw_chd = rd->read_u32(16u);
        if (!sig.has_value() || !offset.has_value() || !cd_offset.has_value() ||
            !raw_td.has_value() || !raw_chd.has_value()) {
            return std::nullopt;
        }

        if (*sig != expected_sig) {
            return std::nullopt;
        }
        if (*offset > static_cast<std::uint32_t>(kMaxPlausibleOffsetMagnitude)) {
            return std::nullopt;
        }

        if (*sig == 1u) {
            const auto p_self = rd->read_u32(20u);
            if (!p_self.has_value() || *p_self == 0u) {
                return std::nullopt;
            }
            const auto self_va = checked_add_u64(image_.image_base(), *p_self);
            if (!self_va.has_value() || *self_va != col_va) {
                return std::nullopt;
            }
        }

        const auto td_va = resolve_msvc_ref(*raw_td, *sig);
        const auto chd_va = resolve_msvc_ref(*raw_chd, *sig);
        if (!td_va.has_value() || !chd_va.has_value()) {
            return std::nullopt;
        }

        // Validate ClassHierarchyDescriptor header is readable and plausible.
        auto chd_rd = reader_at_va(*chd_va, 16u, true);
        if (!chd_rd.has_value()) {
            return std::nullopt;
        }
        const auto chd_sig = chd_rd->read_u32(0u);
        const auto chd_num_bases = chd_rd->read_u32(8u);
        const auto chd_bca = chd_rd->read_u32(12u);
        if (!chd_sig.has_value() || !chd_num_bases.has_value() || !chd_bca.has_value() ||
            *chd_sig > 1u || *chd_bca == 0u) {
            return std::nullopt;
        }

        auto td_info = parse_msvc_type_descriptor(*td_va);
        if (!td_info.has_value()) {
            return std::nullopt;
        }

        MsvcParsedCol col{};
        col.col_va = col_va;
        col.signature = *sig;
        col.offset = *offset;
        col.cd_offset = *cd_offset;
        col.type_descriptor_va = *td_va;
        col.class_descriptor_va = *chd_va;
        col.raw_td_name = std::move(std::get<0>(*td_info));
        col.demangled_name = std::move(std::get<1>(*td_info));
        col.is_struct = std::get<2>(*td_info);
        return col;
    }

    void populate_msvc_hierarchy(RecoveredClassRecord& cls, std::uint32_t col_sig) {
        if (cls.hierarchy_descriptor_va == 0u) {
            return;
        }
        auto chd_rd = reader_at_va(cls.hierarchy_descriptor_va, 16u, true);
        if (!chd_rd.has_value()) {
            add_warning(std::format(
                "MSVC CHD at 0x{:X} for '{}' is out of bounds",
                cls.hierarchy_descriptor_va, cls.demangled_name));
            return;
        }

        const std::uint32_t chd_attrs = chd_rd->read_u32(4u).value_or(0u);
        const std::uint32_t raw_num_bases = chd_rd->read_u32(8u).value_or(0u);
        const std::uint32_t raw_bca = chd_rd->read_u32(12u).value_or(0u);
        const auto bca_va = resolve_msvc_ref(raw_bca, col_sig);
        if (!bca_va.has_value() || raw_num_bases == 0u) {
            return;
        }

        // Entry 0 is normally the self descriptor; allow +1 so max_bases_per_class applies to actual bases.
        const std::uint64_t max_entries = static_cast<std::uint64_t>(options_.max_bases_per_class) + 1u;
        const std::uint64_t count = (std::min)(static_cast<std::uint64_t>(raw_num_bases), max_entries);
        if (raw_num_bases > max_entries) {
            add_warning(std::format(
                "MSVC BaseClassArray for '{}' capped at {} entries (header declared {})",
                cls.demangled_name, options_.max_bases_per_class, raw_num_bases));
        }

        std::unordered_set<std::uint64_t> seen_bcd_vas;
        std::unordered_set<std::uint64_t> seen_base_td_vas;
        bool has_duplicate_base_td = false;
        bool any_virtual_base = false;

        for (std::uint64_t i = 0u; i < count; ++i) {
            const auto entry_va = checked_add_u64(*bca_va, i * 4u);
            if (!entry_va.has_value()) {
                break;
            }
            auto entry_rd = reader_at_va(*entry_va, 4u, true);
            if (!entry_rd.has_value()) {
                add_warning(std::format(
                    "MSVC BaseClassArray truncated at index {} for '{}'", i, cls.demangled_name));
                break;
            }
            const auto bcd_ref = entry_rd->read_u32(0u);
            if (!bcd_ref.has_value()) {
                break;
            }
            const auto bcd_va = resolve_msvc_ref(*bcd_ref, col_sig);
            if (!bcd_va.has_value()) {
                continue;
            }
            if (!seen_bcd_vas.insert(*bcd_va).second) {
                add_warning(std::format(
                    "Cycle/duplicate BaseClassDescriptor at 0x{:X} in '{}'",
                    *bcd_va, cls.demangled_name));
                continue;
            }

            auto bcd_rd = reader_at_va(*bcd_va, 24u, true);
            if (!bcd_rd.has_value()) {
                add_warning(std::format(
                    "MSVC BaseClassDescriptor at 0x{:X} out of bounds in '{}'",
                    *bcd_va, cls.demangled_name));
                break;
            }

            const std::uint32_t base_td_ref = bcd_rd->read_u32(0u).value_or(0u);
            const std::uint32_t num_contained = bcd_rd->read_u32(4u).value_or(0u);
            const std::int32_t mdisp = bcd_rd->read_i32(8u).value_or(0);
            const std::int32_t pdisp = bcd_rd->read_i32(12u).value_or(-1);
            const std::int32_t vdisp = bcd_rd->read_i32(16u).value_or(0);
            const std::uint32_t bcd_attrs = bcd_rd->read_u32(20u).value_or(0u);

            const auto base_td_va = resolve_msvc_ref(base_td_ref, col_sig);
            if (!base_td_va.has_value()) {
                continue;
            }

            // Skip MSVC's self entry at index 0.
            if (i == 0u && *base_td_va == cls.type_descriptor_va && mdisp == 0 && pdisp == -1) {
                continue;
            }
            if (cls.bases.size() >= options_.max_bases_per_class) {
                break;
            }

            auto td_info = parse_msvc_type_descriptor(*base_td_va);
            if (!td_info.has_value()) {
                add_warning(std::format(
                    "MSVC base TypeDescriptor at 0x{:X} unreadable in '{}'",
                    *base_td_va, cls.demangled_name));
                continue;
            }

            if (!seen_base_td_vas.insert(*base_td_va).second) {
                has_duplicate_base_td = true;
            }

            const bool is_virt = (pdisp != -1) || ((bcd_attrs & kMsvcBcdVbofContObj) != 0u);
            if (is_virt) {
                any_virtual_base = true;
            }
            const bool is_pub =
                (bcd_attrs & (kMsvcBcdNotVisible | kMsvcBcdPrivOrProtBase | kMsvcBcdPrivOrProtInComp)) == 0u;

            RttiBaseClassEntry base_entry{};
            base_entry.raw_name = std::move(std::get<0>(*td_info));
            base_entry.base_name = std::move(std::get<1>(*td_info));
            base_entry.type_descriptor_va = *base_td_va;
            base_entry.mdisp = static_cast<std::int64_t>(mdisp);
            base_entry.offset_bytes = static_cast<std::int64_t>(mdisp);
            base_entry.pdisp = pdisp;
            base_entry.vdisp = vdisp;
            base_entry.num_contained_bases = num_contained;
            base_entry.attributes = bcd_attrs;
            base_entry.is_virtual = is_virt;
            base_entry.is_public = is_pub;
            cls.bases.push_back(std::move(base_entry));
        }

        const bool chd_mult = (chd_attrs & kMsvcChdMultInh) != 0u;
        const bool chd_virt = (chd_attrs & kMsvcChdVirtInh) != 0u || any_virtual_base;
        const bool chd_ambig = (chd_attrs & kMsvcChdAmbiguous) != 0u;

        if (cls.bases.empty()) {
            cls.inheritance_kind = RttiInheritanceKind::None;
        } else if (chd_virt && (chd_mult || chd_ambig || has_duplicate_base_td)) {
            cls.inheritance_kind = RttiInheritanceKind::DiamondOrVmi;
        } else if (chd_virt) {
            cls.inheritance_kind = RttiInheritanceKind::Virtual;
        } else if (chd_mult || cls.bases.size() > 1u) {
            // Note: single linear chain A -> B -> C has 2 flattened entries in BaseClassArray,
            // with CHD_MULTINH == 0 and bases[0].num_contained_bases == 1!
            if (!chd_mult && cls.bases.front().num_contained_bases + 1u >= cls.bases.size()) {
                cls.inheritance_kind = RttiInheritanceKind::Single;
            } else {
                cls.inheritance_kind = RttiInheritanceKind::Multiple;
            }
        } else {
            cls.inheritance_kind = RttiInheritanceKind::Single;
        }
    }

    void recover_msvc() {
        struct PendingMsvcVtable {
            std::uint64_t vftable_va{0};
            MsvcParsedCol col{};
        };

        std::vector<PendingMsvcVtable> candidates;
        std::unordered_set<std::uint64_t> boundary_vas;
        std::unordered_map<std::uint64_t, std::optional<MsvcParsedCol>> col_cache;

        for (const MappedSpanEntry& sp : spans_) {
            if (!sp.is_data || sp.bytes.size() < 2u * ptr_size_) {
                continue;
            }
            const EndianReader rd(sp.bytes, layout_);
            // Pointer-aligned scan: [meta_ptr at off, vfunc_0 at off + ptr_size].
            const std::size_t limit = sp.bytes.size() - 2u * ptr_size_;
            for (std::size_t off = 0u; off <= limit; off += ptr_size_) {
                const auto meta_ptr_res = rd.read_pointer(off);
                const auto first_slot_res = rd.read_pointer(off + ptr_size_);
                if (!meta_ptr_res.has_value() || !first_slot_res.has_value()) {
                    continue;
                }
                const std::uint64_t col_va = *meta_ptr_res;
                const std::uint64_t slot0_target = *first_slot_res;
                if (col_va == 0u || (col_va % 4u) != 0u) {
                    continue;
                }

                const auto vftable_va = checked_add_u64(
                    sp.virtual_address, static_cast<std::uint64_t>(off + ptr_size_));
                if (!vftable_va.has_value()) {
                    continue;
                }

                std::string dummy_pure;
                if (!is_executable_va(slot0_target) &&
                    !is_pure_virtual_slot(*vftable_va, slot0_target, dummy_pure)) {
                    continue;
                }

                auto cache_it = col_cache.find(col_va);
                if (cache_it == col_cache.end()) {
                    cache_it = col_cache.emplace(col_va, try_parse_msvc_col(col_va)).first;
                }
                if (!cache_it->second.has_value()) {
                    continue;
                }

                boundary_vas.insert(sp.virtual_address + static_cast<std::uint64_t>(off));
                boundary_vas.insert(*vftable_va);
                boundary_vas.insert(col_va);
                boundary_vas.insert(cache_it->second->type_descriptor_va);
                boundary_vas.insert(cache_it->second->class_descriptor_va);
                candidates.push_back(PendingMsvcVtable{
                    .vftable_va = *vftable_va,
                    .col = *cache_it->second,
                });
            }
        }

        std::unordered_map<std::uint64_t, std::size_t> class_index_by_td;
        for (const PendingMsvcVtable& cand : candidates) {
            std::size_t cls_idx = 0u;
            if (const auto it = class_index_by_td.find(cand.col.type_descriptor_va);
                it != class_index_by_td.end()) {
                cls_idx = it->second;
            } else {
                if (report_.classes.size() >= options_.max_classes) {
                    add_warning(std::format(
                        "RTTI class count capped at max_classes ({})", options_.max_classes));
                    break;
                }
                RecoveredClassRecord cls{};
                cls.raw_type_name = cand.col.raw_td_name;
                cls.demangled_name = cand.col.demangled_name;
                cls.abi = RttiAbiKind::Msvc;
                cls.type_descriptor_va = cand.col.type_descriptor_va;
                cls.hierarchy_descriptor_va = cand.col.class_descriptor_va;
                cls.is_struct = cand.col.is_struct;
                populate_msvc_hierarchy(cls, cand.col.signature);

                cls_idx = report_.classes.size();
                class_index_by_td.emplace(cls.type_descriptor_va, cls_idx);
                report_.classes.push_back(std::move(cls));
            }

            RecoveredClassRecord& cls = report_.classes[cls_idx];
            if (cls.vtables.size() >= options_.max_vtables_per_class) {
                continue;
            }

            const auto sub_off = static_cast<std::int64_t>(cand.col.offset);
            auto slots = walk_vtable_slots(
                cand.vftable_va, cls.demangled_name, sub_off, boundary_vas);
            if (slots.empty()) {
                continue;
            }

            RecoveredVtable vt{};
            vt.vtable_va = cand.vftable_va;
            vt.vtable_file_offset = va_to_file_offset_fast(cand.vftable_va);
            vt.meta_or_typeinfo_va = cand.col.col_va;
            vt.offset_to_top = -sub_off;
            vt.subobject_offset = sub_off;
            vt.slots = std::move(slots);
            cls.vtables.push_back(std::move(vt));
        }
    }

    // =========================================================================
    // Itanium C++ ABI Recovery (ELF32/64 LE/BE & Mach-O 32/64 LE/BE)
    // =========================================================================

    struct ItaniumTypeInfoCandidate {
        std::uint64_t typeinfo_va{0};
        std::uint64_t vptr{0};
        std::uint64_t name_va{0};
        std::string raw_ntbs{};
        std::string demangled_name{};
        ItaniumMetaKind kind_hint{ItaniumMetaKind::Unknown};
        std::uint64_t symbol_size{0};
    };

    struct ItaniumVtableCandidate {
        std::uint64_t header_va{0};
        std::uint64_t address_point_va{0};
        std::int64_t offset_to_top{0};
        std::uint64_t typeinfo_va{0};
    };

    [[nodiscard]] ItaniumMetaKind lookup_vptr_meta_kind(
        std::uint64_t typeinfo_va,
        std::uint64_t vptr) const noexcept {
        if (const auto rit = reloc_by_va_.find(typeinfo_va); rit != reloc_by_va_.end()) {
            const ItaniumMetaKind k = classify_cxxabi_typeinfo_symbol(rit->second.symbol_name);
            if (k != ItaniumMetaKind::Unknown) {
                return k;
            }
        }
        if (vptr != 0u) {
            if (const auto it = cxxabi_vptr_kinds_.find(vptr); it != cxxabi_vptr_kinds_.end()) {
                return it->second;
            }
            if (const auto rit = reloc_by_va_.find(vptr); rit != reloc_by_va_.end()) {
                const ItaniumMetaKind k = classify_cxxabi_typeinfo_symbol(rit->second.symbol_name);
                if (k != ItaniumMetaKind::Unknown) {
                    return k;
                }
            }
        }
        return ItaniumMetaKind::Unknown;
    }

    [[nodiscard]] std::optional<ItaniumTypeInfoCandidate> try_parse_itanium_typeinfo_header(
        std::uint64_t ti_va) const {
        if (ti_va == 0u || (ti_va % ptr_size_) != 0u) {
            return std::nullopt;
        }
        if (!reader_at_va(ti_va, 2u * ptr_size_, true).has_value()) {
            return std::nullopt;
        }
        const auto vptr_opt = read_effective_pointer_at_va(ti_va, true);
        const auto name_va_opt = read_effective_pointer_at_va(ti_va + ptr_size_, true);
        if (!vptr_opt.has_value() || !name_va_opt.has_value() || *name_va_opt == 0u) {
            return std::nullopt;
        }

        auto ntbs = read_bounded_ntbs_at_va(*name_va_opt);
        if (!ntbs.has_value() || is_cxxabi_internal_type_name(*ntbs)) {
            return std::nullopt;
        }
        auto demangled = demangle_itanium_ntbs_class_name(*ntbs);
        if (!demangled.has_value()) {
            return std::nullopt;
        }

        ItaniumTypeInfoCandidate cand{};
        cand.typeinfo_va = ti_va;
        cand.vptr = *vptr_opt;
        cand.name_va = *name_va_opt;
        cand.raw_ntbs = std::move(*ntbs);
        cand.demangled_name = std::move(*demangled);
        cand.kind_hint = lookup_vptr_meta_kind(ti_va, cand.vptr);
        if (const auto zit = zti_symbols_.find(ti_va); zit != zti_symbols_.end()) {
            cand.symbol_size = zit->second.second;
        }
        return cand;
    }

    [[nodiscard]] bool is_plausible_itanium_offset_to_top(std::int64_t offset_to_top) const noexcept {
        if (offset_to_top > kMaxPlausibleOffsetMagnitude ||
            offset_to_top < -kMaxPlausibleOffsetMagnitude) {
            return false;
        }
        // In Itanium C++ ABI, primary vtables have offset_to_top == 0, and secondary subobject
        // vtables have negative byte offsets (-subobject_offset). Allow small positive offsets only
        // when aligned, and typical negative/zero offsets.
        if (offset_to_top > 4096) {
            return false;
        }
        return true;
    }

    void decode_itanium_bases_and_kind(
        const ItaniumTypeInfoCandidate& ti,
        RecoveredClassRecord& cls,
        const std::unordered_set<std::uint64_t>& object_boundaries,
        std::unordered_map<std::uint64_t, ItaniumTypeInfoCandidate>& confirmed_tis,
        std::vector<std::uint64_t>& worklist) {
        auto available_object_bytes = [&](std::uint64_t start_va) -> std::uint64_t {
            const MappedSpanEntry* sp = find_span(start_va, true);
            if (sp == nullptr) {
                return 0u;
            }
            const std::uint64_t sp_end = sp->virtual_address + sp->bytes.size();
            std::uint64_t limit_va = sp_end;
            if (ti.symbol_size >= 2u * ptr_size_) {
                if (const auto sym_end = checked_add_u64(start_va, ti.symbol_size);
                    sym_end.has_value() && *sym_end < limit_va) {
                    limit_va = *sym_end;
                }
            }
            // Check nearby object boundaries up to 256 pointer words ahead so stripped adjacent
            // typeinfos/vtables never get misread as trailing base fields.
            const std::uint64_t max_probe = (std::min)(
                limit_va,
                checked_add_u64(start_va, 256u * ptr_size_).value_or(limit_va));
            for (std::uint64_t probe = start_va + 2u * ptr_size_; probe < max_probe; probe += ptr_size_) {
                if (object_boundaries.contains(probe)) {
                    limit_va = probe;
                    break;
                }
            }
            return limit_va > start_va ? (limit_va - start_va) : 0u;
        };

        const std::uint64_t max_bytes = available_object_bytes(ti.typeinfo_va);
        ItaniumMetaKind kind = ti.kind_hint;

        if (kind == ItaniumMetaKind::Unknown && ti.symbol_size != 0u) {
            if (ti.symbol_size == 2u * ptr_size_) {
                kind = ItaniumMetaKind::Class;
            } else if (ti.symbol_size == 3u * ptr_size_) {
                kind = ItaniumMetaKind::SiClass;
            } else if (ti.symbol_size >= 2u * ptr_size_ + 8u + 2u * ptr_size_) {
                kind = ItaniumMetaKind::VmiClass;
            }
        }

        auto try_decode_vmi = [&](bool strict_unhinted) -> bool {
            const std::uint64_t hdr_size = 2u * ptr_size_ + 8u;
            if (strict_unhinted && max_bytes < hdr_size + 2u * ptr_size_) {
                return false;
            }
            auto rd = reader_at_va(ti.typeinfo_va, static_cast<std::size_t>(hdr_size), true);
            if (!rd.has_value()) {
                return false;
            }
            const auto flags_opt = rd->read_u32(2u * ptr_size_);
            const auto count_opt = rd->read_u32(2u * ptr_size_ + 4u);
            if (!flags_opt.has_value() || !count_opt.has_value()) {
                return false;
            }
            const std::uint32_t flags = *flags_opt;
            const std::uint32_t raw_count = *count_opt;
            if ((flags & ~kItaniumVmiValidFlagsMask) != 0u || raw_count == 0u) {
                return false;
            }
            if (strict_unhinted && raw_count > options_.max_bases_per_class) {
                return false;
            }

            const std::uint32_t capped_count = static_cast<std::uint32_t>(
                (std::min)(static_cast<std::size_t>(raw_count), options_.max_bases_per_class));
            if (raw_count > capped_count) {
                add_warning(std::format(
                    "Itanium __vmi_class_type_info base_count ({}) capped at {} for '{}'",
                    raw_count, capped_count, ti.demangled_name));
            }

            const std::uint64_t entry_stride = 2u * ptr_size_;
            if (strict_unhinted) {
                const auto needed = checked_add_u64(hdr_size, static_cast<std::uint64_t>(capped_count) * entry_stride);
                if (!needed.has_value() || *needed > max_bytes) {
                    return false;
                }
            }

            std::vector<RttiBaseClassEntry> parsed_bases;
            std::vector<ItaniumTypeInfoCandidate> discovered_base_tis;
            std::unordered_set<std::uint64_t> seen_bases{ti.typeinfo_va};
            bool any_virtual = false;

            for (std::uint32_t i = 0u; i < capped_count; ++i) {
                const auto ent_va = checked_add_u64(
                    ti.typeinfo_va + hdr_size, static_cast<std::uint64_t>(i) * entry_stride);
                if (!ent_va.has_value()) {
                    if (strict_unhinted) return false;
                    break;
                }
                const auto base_ti_va_opt = read_effective_pointer_at_va(*ent_va, true);
                const auto offset_flags_opt = read_signed_pointer_at_va(*ent_va + ptr_size_, true);
                if (!base_ti_va_opt.has_value() || !offset_flags_opt.has_value()) {
                    if (strict_unhinted) {
                        return false;
                    }
                    add_warning(std::format(
                        "Itanium __vmi_class_type_info truncated at base {} for '{}'",
                        i, ti.demangled_name));
                    break;
                }

                const std::uint64_t base_ti_va = *base_ti_va_opt;
                const std::int64_t offset_flags = *offset_flags_opt;
                const auto low_flags = static_cast<std::uint32_t>(
                    static_cast<std::uint64_t>(offset_flags) & 0xFFu);
                if (strict_unhinted && (low_flags & ~0x03u) != 0u) {
                    return false;
                }
                const std::int64_t signed_offset = offset_flags >> 8;
                if (unsigned_magnitude_of_signed(signed_offset) >
                    static_cast<std::uint64_t>(kMaxPlausibleOffsetMagnitude)) {
                    if (strict_unhinted) {
                        return false;
                    }
                    continue;
                }

                if (!seen_bases.insert(base_ti_va).second) {
                    if (base_ti_va == ti.typeinfo_va) {
                        if (strict_unhinted) {
                            return false;
                        }
                        add_warning(std::format(
                            "Self-referential base_type_info cycle at 0x{:X} in '{}'",
                            base_ti_va, ti.demangled_name));
                        continue;
                    }
                }

                std::optional<ItaniumTypeInfoCandidate> base_ti;
                if (const auto bit = confirmed_tis.find(base_ti_va); bit != confirmed_tis.end()) {
                    base_ti = bit->second;
                } else {
                    base_ti = try_parse_itanium_typeinfo_header(base_ti_va);
                }
                if (!base_ti.has_value()) {
                    if (strict_unhinted) {
                        return false;
                    }
                    add_warning(std::format(
                        "Itanium VMI base type_info at 0x{:X} unreadable in '{}'",
                        base_ti_va, ti.demangled_name));
                    continue;
                }

                const bool is_virt = (low_flags & 0x01u) != 0u;
                const bool is_pub = (low_flags & 0x02u) != 0u;
                if (is_virt) {
                    any_virtual = true;
                }

                RttiBaseClassEntry b{};
                b.raw_name = base_ti->raw_ntbs;
                b.base_name = base_ti->demangled_name;
                b.type_descriptor_va = base_ti_va;
                b.mdisp = is_virt ? 0 : signed_offset;
                b.offset_bytes = signed_offset;
                b.pdisp = is_virt ? 0 : -1;
                b.vdisp = is_virt ? static_cast<std::int32_t>(signed_offset) : 0;
                b.num_contained_bases = 0u;
                b.attributes = low_flags;
                b.is_virtual = is_virt;
                b.is_public = is_pub;
                parsed_bases.push_back(std::move(b));
                discovered_base_tis.push_back(std::move(*base_ti));
            }

            if (strict_unhinted && parsed_bases.empty()) {
                return false;
            }

            for (ItaniumTypeInfoCandidate& bti : discovered_base_tis) {
                const std::uint64_t bva = bti.typeinfo_va;
                if (!confirmed_tis.contains(bva) &&
                    confirmed_tis.size() < options_.max_classes) {
                    confirmed_tis.emplace(bva, std::move(bti));
                    worklist.push_back(bva);
                }
            }

            cls.bases = std::move(parsed_bases);
            const bool has_diamond_flags =
                (flags & (kItaniumVmiNonDiamondRepeatMask | kItaniumVmiDiamondShapedMask)) != 0u;
            if (cls.bases.empty()) {
                cls.inheritance_kind = RttiInheritanceKind::None;
            } else if (has_diamond_flags || (any_virtual && cls.bases.size() > 1u)) {
                cls.inheritance_kind = RttiInheritanceKind::DiamondOrVmi;
            } else if (any_virtual) {
                cls.inheritance_kind = RttiInheritanceKind::Virtual;
            } else if (cls.bases.size() > 1u) {
                cls.inheritance_kind = RttiInheritanceKind::Multiple;
            } else {
                cls.inheritance_kind = RttiInheritanceKind::Single;
            }
            return true;
        };

        auto try_decode_si = [&](bool strict_unhinted) -> bool {
            if (strict_unhinted && max_bytes < 3u * ptr_size_) {
                return false;
            }
            const auto base_ptr_va = checked_add_u64(ti.typeinfo_va, 2u * ptr_size_);
            if (!base_ptr_va.has_value()) {
                return false;
            }
            const auto base_ti_va_opt = read_effective_pointer_at_va(*base_ptr_va, true);
            if (!base_ti_va_opt.has_value() || *base_ti_va_opt == 0u) {
                if (!strict_unhinted) {
                    add_warning(std::format(
                        "Itanium __si_class_type_info base pointer missing for '{}'",
                        ti.demangled_name));
                }
                return false;
            }
            const std::uint64_t base_ti_va = *base_ti_va_opt;
            if (base_ti_va == ti.typeinfo_va) {
                add_warning(std::format(
                    "Self-referential __si_class_type_info cycle at 0x{:X} for '{}'",
                    base_ti_va, ti.demangled_name));
                return false;
            }

            std::optional<ItaniumTypeInfoCandidate> base_ti;
            if (const auto bit = confirmed_tis.find(base_ti_va); bit != confirmed_tis.end()) {
                base_ti = bit->second;
            } else {
                base_ti = try_parse_itanium_typeinfo_header(base_ti_va);
            }
            if (!base_ti.has_value()) {
                if (!strict_unhinted) {
                    add_warning(std::format(
                        "Itanium __si_class_type_info base at 0x{:X} unreadable for '{}'",
                        base_ti_va, ti.demangled_name));
                }
                return false;
            }

            if (!confirmed_tis.contains(base_ti_va) &&
                confirmed_tis.size() < options_.max_classes) {
                confirmed_tis.emplace(base_ti_va, *base_ti);
                worklist.push_back(base_ti_va);
            }

            RttiBaseClassEntry b{};
            b.raw_name = base_ti->raw_ntbs;
            b.base_name = base_ti->demangled_name;
            b.type_descriptor_va = base_ti_va;
            b.mdisp = 0;
            b.offset_bytes = 0;
            b.pdisp = -1;
            b.vdisp = 0;
            b.num_contained_bases = 0u;
            b.attributes = 0x02u;
            b.is_virtual = false;
            b.is_public = true;
            cls.bases.push_back(std::move(b));
            cls.inheritance_kind = RttiInheritanceKind::Single;
            return true;
        };

        if (kind == ItaniumMetaKind::Class) {
            cls.inheritance_kind = RttiInheritanceKind::None;
            return;
        }
        if (kind == ItaniumMetaKind::SiClass) {
            (void)try_decode_si(false);
            return;
        }
        if (kind == ItaniumMetaKind::VmiClass) {
            (void)try_decode_vmi(false);
            return;
        }

        // Stripped structural inference when __cxxabiv1 vptr symbol is unavailable:
        if (try_decode_vmi(true)) {
            return;
        }
        if (try_decode_si(true)) {
            return;
        }
        cls.inheritance_kind = RttiInheritanceKind::None;
    }

    void detect_itanium_base_cycles() {
        std::unordered_map<std::uint64_t, std::size_t> idx_by_va;
        idx_by_va.reserve(report_.classes.size());
        for (std::size_t i = 0u; i < report_.classes.size(); ++i) {
            idx_by_va.emplace(report_.classes[i].type_descriptor_va, i);
        }

        // 0 = unvisited, 1 = visiting (on stack), 2 = done
        std::vector<std::uint8_t> state(report_.classes.size(), 0u);
        for (std::size_t root = 0u; root < report_.classes.size(); ++root) {
            if (state[root] != 0u) {
                continue;
            }
            struct Frame {
                std::size_t cls_idx{0};
                std::size_t next_edge{0};
            };
            std::vector<Frame> stack;
            stack.push_back(Frame{root, 0u});
            state[root] = 1u;

            while (!stack.empty()) {
                Frame& top = stack.back();
                RecoveredClassRecord& cur = report_.classes[top.cls_idx];
                if (top.next_edge >= cur.bases.size()) {
                    state[top.cls_idx] = 2u;
                    stack.pop_back();
                    continue;
                }
                const std::size_t edge_i = top.next_edge++;
                const std::uint64_t target_va = cur.bases[edge_i].type_descriptor_va;
                const auto it = idx_by_va.find(target_va);
                if (it == idx_by_va.end()) {
                    continue;
                }
                const std::size_t next_idx = it->second;
                if (state[next_idx] == 1u) {
                    add_warning(std::format(
                        "Cyclic Itanium base-class graph edge '{}' -> '{}' pruned",
                        cur.demangled_name, report_.classes[next_idx].demangled_name));
                    cur.bases.erase(cur.bases.begin() + static_cast<std::ptrdiff_t>(edge_i));
                    --top.next_edge;
                    if (cur.bases.empty()) {
                        cur.inheritance_kind = RttiInheritanceKind::None;
                    }
                } else if (state[next_idx] == 0u) {
                    state[next_idx] = 1u;
                    stack.push_back(Frame{next_idx, 0u});
                }
            }
        }
    }

    void recover_itanium() {
        std::unordered_map<std::uint64_t, ItaniumTypeInfoCandidate> confirmed_tis;
        std::unordered_set<std::uint64_t> known_cxxabi_vptrs;
        for (const auto& [vptr_va, kind] : cxxabi_vptr_kinds_) {
            if (kind != ItaniumMetaKind::Unknown && vptr_va != 0u) {
                known_cxxabi_vptrs.insert(vptr_va);
            }
        }

        // 1. Seed from explicit `_ZTI*` / `__ZTI*` symbols when present.
        for (const auto& [ti_va, sym_meta] : zti_symbols_) {
            if (confirmed_tis.size() >= options_.max_classes) {
                break;
            }
            if (auto cand = try_parse_itanium_typeinfo_header(ti_va); cand.has_value()) {
                if (cand->vptr != 0u) {
                    known_cxxabi_vptrs.insert(cand->vptr);
                }
                confirmed_tis.emplace(ti_va, std::move(*cand));
            } else {
                add_warning(std::format(
                    "Itanium _ZTI symbol '{}' at 0x{:X} has invalid or truncated type_info header",
                    sym_meta.first, ti_va));
            }
        }

        // 2. Scan readable non-code data spans for vtable candidates:
        //    [offset_to_top (signed ptr_t), typeinfo_ptr (ptr_t), vfunc_0 (exec or pure virtual), ...]
        std::vector<ItaniumVtableCandidate> vtable_candidates;
        std::unordered_set<std::uint64_t> seen_address_points;
        std::unordered_set<std::uint64_t> object_boundaries;

        for (const auto& [zti_va, _] : zti_symbols_) {
            object_boundaries.insert(zti_va);
        }
        for (const auto& [ztv_va, _] : ztv_symbols_) {
            object_boundaries.insert(ztv_va);
        }

        std::unordered_map<std::uint64_t, std::optional<ItaniumTypeInfoCandidate>> ti_probe_cache;

        const bool has_relocs = !reloc_by_va_.empty();
        auto resolve_fast_ptr = [&](const EndianReader& sp_rd, std::size_t off, std::uint64_t va) noexcept
            -> std::optional<std::uint64_t> {
            const auto raw_res = sp_rd.read_pointer(off);
            if (!raw_res.has_value()) return std::nullopt;
            std::uint64_t val = *raw_res;
            if (has_relocs) {
                if (const auto rit = reloc_by_va_.find(va); rit != reloc_by_va_.end()) {
                    if (rit->second.has_target_va && (val == 0u || find_span(val, false) == nullptr)) {
                        val = rit->second.effective_target_va;
                    }
                }
            }
            return val;
        };

        for (const MappedSpanEntry& sp : spans_) {
            if (!sp.is_vtable_scan_candidate || sp.bytes.size() < 3u * ptr_size_) {
                continue;
            }
            const EndianReader sp_rd(sp.bytes, layout_);
            const std::size_t limit = sp.bytes.size() - 3u * ptr_size_;
            for (std::size_t off = 0u; off <= limit; off += ptr_size_) {
                const auto off_to_top_opt = sp_rd.read_signed_pointer(off);
                if (!off_to_top_opt.has_value() || !is_plausible_itanium_offset_to_top(*off_to_top_opt)) {
                    continue;
                }
                const std::uint64_t hdr_va = sp.virtual_address + static_cast<std::uint64_t>(off);
                const std::uint64_t ti_slot_va = hdr_va + ptr_size_;
                const std::uint64_t addr_pt_va = hdr_va + 2u * ptr_size_;

                const auto vfunc0_opt = resolve_fast_ptr(sp_rd, off + 2u * ptr_size_, addr_pt_va);
                if (!vfunc0_opt.has_value()) {
                    continue;
                }
                const auto ti_ptr_opt = resolve_fast_ptr(sp_rd, off + ptr_size_, ti_slot_va);
                if (!ti_ptr_opt.has_value()) {
                    continue;
                }

                std::string dummy_pure;
                if (!is_executable_va(*vfunc0_opt) &&
                    !is_pure_virtual_slot(addr_pt_va, *vfunc0_opt, dummy_pure)) {
                    continue;
                }

                const std::uint64_t ti_va = *ti_ptr_opt;
                if (ti_va == 0u) {
                    if (!options_.include_orphan_vtables) {
                        continue;
                    }
                    bool accept_orphan = ztv_symbols_.contains(hdr_va);
                    if (!accept_orphan && *off_to_top_opt == 0 &&
                        !object_boundaries.contains(hdr_va) &&
                        !object_boundaries.contains(ti_slot_va) &&
                        !object_boundaries.contains(addr_pt_va)) {
                        const auto vfunc1_opt =
                            read_effective_pointer_at_va(addr_pt_va + ptr_size_, true);
                        std::string dummy_pure1;
                        if (vfunc1_opt.has_value() &&
                            (is_executable_va(*vfunc1_opt) ||
                             is_pure_virtual_slot(addr_pt_va + ptr_size_, *vfunc1_opt, dummy_pure1))) {
                            accept_orphan = true;
                        }
                    }
                    if (accept_orphan && seen_address_points.insert(addr_pt_va).second) {
                        object_boundaries.insert(hdr_va);
                        object_boundaries.insert(ti_slot_va);
                        object_boundaries.insert(addr_pt_va);
                        vtable_candidates.push_back(ItaniumVtableCandidate{
                            .header_va = hdr_va,
                            .address_point_va = addr_pt_va,
                            .offset_to_top = *off_to_top_opt,
                            .typeinfo_va = 0u,
                        });
                    }
                    continue;
                }

                auto cache_it = ti_probe_cache.find(ti_va);
                if (cache_it == ti_probe_cache.end()) {
                    cache_it = ti_probe_cache.emplace(ti_va, try_parse_itanium_typeinfo_header(ti_va)).first;
                }
                if (!cache_it->second.has_value()) {
                    if (ztv_symbols_.contains(hdr_va) && seen_address_points.insert(addr_pt_va).second) {
                        add_warning(std::format(
                            "Itanium vtable at 0x{:X} references invalid type_info 0x{:X}",
                            addr_pt_va, ti_va));
                        object_boundaries.insert(hdr_va);
                        object_boundaries.insert(ti_slot_va);
                        object_boundaries.insert(addr_pt_va);
                        vtable_candidates.push_back(ItaniumVtableCandidate{
                            .header_va = hdr_va,
                            .address_point_va = addr_pt_va,
                            .offset_to_top = *off_to_top_opt,
                            .typeinfo_va = 0u,
                        });
                    }
                    continue;
                }

                if (!confirmed_tis.contains(ti_va)) {
                    if (confirmed_tis.size() < options_.max_classes) {
                        if (cache_it->second->vptr != 0u) {
                            known_cxxabi_vptrs.insert(cache_it->second->vptr);
                        }
                        confirmed_tis.emplace(ti_va, *cache_it->second);
                    }
                }

                if (seen_address_points.insert(addr_pt_va).second) {
                    object_boundaries.insert(hdr_va);
                    object_boundaries.insert(ti_slot_va);
                    object_boundaries.insert(addr_pt_va);
                    object_boundaries.insert(ti_va);
                    object_boundaries.insert(cache_it->second->name_va);
                    vtable_candidates.push_back(ItaniumVtableCandidate{
                        .header_va = hdr_va,
                        .address_point_va = addr_pt_va,
                        .offset_to_top = *off_to_top_opt,
                        .typeinfo_va = ti_va,
                    });
                }
            }
        }

        // 3. Also discover stripped `type_info` records whose `vptr` matches a known `__cxxabiv1`
        //    meta-vptr or relocation hint (catches classes without their own instantiated vtable).
        if (!known_cxxabi_vptrs.empty() || has_relocs) {
        for (const MappedSpanEntry& sp : spans_) {
            if (!sp.is_vtable_scan_candidate || sp.bytes.size() < 2u * ptr_size_) {
                continue;
            }
            const EndianReader sp_rd(sp.bytes, layout_);
            const std::size_t limit = sp.bytes.size() - 2u * ptr_size_;
            for (std::size_t off = 0u; off <= limit; off += ptr_size_) {
                if (confirmed_tis.size() >= options_.max_classes) {
                    break;
                }
                const std::uint64_t cand_va = sp.virtual_address + static_cast<std::uint64_t>(off);
                const auto vptr_opt = resolve_fast_ptr(sp_rd, off, cand_va);
                if (!vptr_opt.has_value()) {
                    continue;
                }
                const ItaniumMetaKind rel_kind = lookup_vptr_meta_kind(cand_va, *vptr_opt);
                const bool matches_known_vptr =
                    rel_kind != ItaniumMetaKind::Unknown ||
                    (*vptr_opt != 0u && known_cxxabi_vptrs.contains(*vptr_opt));
                if (!matches_known_vptr) {
                    continue;
                }
                if (confirmed_tis.contains(cand_va) || object_boundaries.contains(cand_va)) {
                    continue;
                }
                if (auto ti = try_parse_itanium_typeinfo_header(cand_va); ti.has_value()) {
                    object_boundaries.insert(cand_va);
                    object_boundaries.insert(ti->name_va);
                    confirmed_tis.emplace(cand_va, std::move(*ti));
                }
            }
        }
        }

        for (const auto& [ti_va, ti] : confirmed_tis) {
            object_boundaries.insert(ti_va);
            object_boundaries.insert(ti.name_va);
        }

        // Propagate shared `vptr` meta-kinds across all confirmed typeinfos.
        std::unordered_map<std::uint64_t, ItaniumMetaKind> learned_vptr_kind;
        for (const auto& [ti_va, ti] : confirmed_tis) {
            if (ti.vptr != 0u && ti.kind_hint != ItaniumMetaKind::Unknown) {
                learned_vptr_kind.emplace(ti.vptr, ti.kind_hint);
            }
        }
        for (auto& [ti_va, ti] : confirmed_tis) {
            if (ti.kind_hint == ItaniumMetaKind::Unknown && ti.vptr != 0u) {
                if (const auto it = learned_vptr_kind.find(ti.vptr); it != learned_vptr_kind.end()) {
                    ti.kind_hint = it->second;
                }
            }
        }

        // 4. Materialize class records and transitively follow base `type_info` pointers.
        std::vector<std::uint64_t> worklist;
        worklist.reserve(confirmed_tis.size());
        for (const auto& [ti_va, _] : confirmed_tis) {
            worklist.push_back(ti_va);
        }

        std::unordered_map<std::uint64_t, std::size_t> class_idx_by_ti;
        std::size_t cursor = 0u;
        while (cursor < worklist.size()) {
            const std::uint64_t ti_va = worklist[cursor++];
            if (class_idx_by_ti.contains(ti_va)) {
                continue;
            }
            if (report_.classes.size() >= options_.max_classes) {
                add_warning(std::format(
                    "RTTI class count capped at max_classes ({})", options_.max_classes));
                break;
            }
            const auto tit = confirmed_tis.find(ti_va);
            if (tit == confirmed_tis.end()) {
                continue;
            }
            const ItaniumTypeInfoCandidate ti_copy = tit->second;
            object_boundaries.insert(ti_copy.typeinfo_va);
            object_boundaries.insert(ti_copy.name_va);

            RecoveredClassRecord cls{};
            cls.raw_type_name = ti_copy.raw_ntbs;
            cls.demangled_name = ti_copy.demangled_name;
            cls.abi = RttiAbiKind::Itanium;
            cls.type_descriptor_va = ti_copy.typeinfo_va;
            cls.hierarchy_descriptor_va = 0u;
            cls.is_struct = false;

            decode_itanium_bases_and_kind(
                ti_copy, cls, object_boundaries, confirmed_tis, worklist);

            const std::size_t idx = report_.classes.size();
            class_idx_by_ti.emplace(ti_va, idx);
            report_.classes.push_back(std::move(cls));
        }

        detect_itanium_base_cycles();

        // 5. Attach vtables and walk virtual method slots.
        for (const ItaniumVtableCandidate& vcand : vtable_candidates) {
            const std::int64_t sub_off = -vcand.offset_to_top;
            if (vcand.typeinfo_va != 0u) {
                const auto cit = class_idx_by_ti.find(vcand.typeinfo_va);
                if (cit != class_idx_by_ti.end()) {
                    RecoveredClassRecord& cls = report_.classes[cit->second];
                    if (cls.vtables.size() >= options_.max_vtables_per_class) {
                        continue;
                    }
                    auto slots = walk_vtable_slots(
                        vcand.address_point_va, cls.demangled_name, sub_off, object_boundaries);
                    if (slots.empty()) {
                        continue;
                    }
                    RecoveredVtable vt{};
                    vt.vtable_va = vcand.address_point_va;
                    vt.vtable_file_offset = va_to_file_offset_fast(vcand.address_point_va);
                    vt.meta_or_typeinfo_va = vcand.typeinfo_va;
                    vt.offset_to_top = vcand.offset_to_top;
                    vt.subobject_offset = sub_off;
                    vt.slots = std::move(slots);
                    cls.vtables.push_back(std::move(vt));
                    continue;
                }
            }

            if (options_.include_orphan_vtables &&
                report_.orphan_vtables.size() < options_.max_orphan_vtables) {
                std::string owner_hint = "Orphan";
                if (const auto zit = ztv_symbols_.find(vcand.header_va); zit != ztv_symbols_.end()) {
                    if (auto dem = demangle_itanium_ntbs_class_name(zit->second.first); dem.has_value()) {
                        owner_hint = std::move(*dem);
                    }
                }
                auto slots = walk_vtable_slots(
                    vcand.address_point_va, owner_hint, sub_off, object_boundaries);
                if (!slots.empty()) {
                    RecoveredVtable vt{};
                    vt.vtable_va = vcand.address_point_va;
                    vt.vtable_file_offset = va_to_file_offset_fast(vcand.address_point_va);
                    vt.meta_or_typeinfo_va = vcand.typeinfo_va;
                    vt.offset_to_top = vcand.offset_to_top;
                    vt.subobject_offset = sub_off;
                    vt.slots = std::move(slots);
                    report_.orphan_vtables.push_back(std::move(vt));
                }
            }
        }
    }
};

} // namespace

RttiReport recover_rtti_and_vtables(const IBinaryImage& image, const RttiScanOptions& options) {
    ImageRttiScanner scanner(image, options);
    return scanner.run();
}

} // namespace peelf
