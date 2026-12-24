#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <peelf/images/common/binary_image.hpp>

namespace peelf {

enum class RttiAbiKind : std::uint8_t {
    Unknown = 0,
    Msvc,
    Itanium,
};

[[nodiscard]] std::string_view to_string(RttiAbiKind kind) noexcept;

enum class RttiInheritanceKind : std::uint8_t {
    None = 0,
    Single,
    Multiple,
    Virtual,
    DiamondOrVmi,
};

[[nodiscard]] std::string_view to_string(RttiInheritanceKind kind) noexcept;

struct RttiBaseClassEntry {
    std::string raw_name{};
    std::string base_name{};
    std::uint64_t type_descriptor_va{0};
    std::int64_t mdisp{0};
    std::int64_t offset_bytes{0};
    std::int32_t pdisp{-1};
    std::int32_t vdisp{0};
    std::uint32_t num_contained_bases{0};
    std::uint32_t attributes{0};
    bool is_virtual{false};
    bool is_public{true};
};

struct VtableMethodSlot {
    std::size_t slot_index{0};
    std::uint64_t slot_va{0};
    std::optional<std::uint64_t> slot_file_offset{};
    std::uint64_t target_va{0};
    std::string resolved_symbol_name{};
    std::string synthesized_name{};
    bool is_pure_virtual{false};
};

struct RecoveredVtable {
    std::uint64_t vtable_va{0};
    std::optional<std::uint64_t> vtable_file_offset{};
    std::uint64_t meta_or_typeinfo_va{0};
    std::int64_t offset_to_top{0};
    std::int64_t subobject_offset{0};
    std::vector<VtableMethodSlot> slots{};
};

struct RecoveredClassRecord {
    std::string raw_type_name{};
    std::string demangled_name{};
    RttiAbiKind abi{RttiAbiKind::Unknown};
    RttiInheritanceKind inheritance_kind{RttiInheritanceKind::None};
    std::uint64_t type_descriptor_va{0};
    std::uint64_t hierarchy_descriptor_va{0};
    bool is_struct{false};
    std::vector<RttiBaseClassEntry> bases{};
    std::vector<RecoveredVtable> vtables{};
};

struct RttiScanOptions {
    std::size_t max_classes{4096};
    std::size_t max_vtables_per_class{64};
    std::size_t max_slots_per_vtable{1024};
    std::size_t max_bases_per_class{128};
    std::size_t max_orphan_vtables{512};
    std::size_t max_type_name_length{1024};
    std::size_t max_section_scan_bytes{64u * 1024u * 1024u};
    bool include_orphan_vtables{true};
};

struct RttiReport {
    std::vector<RecoveredClassRecord> classes{};
    std::vector<RecoveredVtable> orphan_vtables{};
    std::vector<std::string> warnings{};
    std::size_t total_vtable_slots{0};
};

/// Clean-room C++23 RTTI and virtual method table (`vftable` / `_ZTV`) recovery
/// across MSVC (PE32 `sig=0` VA-based & PE32+ x64/ARM64 `sig=1` RVA-based) and
/// Itanium C++ ABI (ELF32/64 LE/BE & Mach-O 32/64 LE/BE, symbol-backed & stripped).
[[nodiscard]] RttiReport recover_rtti_and_vtables(
    const IBinaryImage& image,
    const RttiScanOptions& options = {});

} // namespace peelf
