#pragma once

#include <peelf/analysis/types/rtti.hpp>
#include <peelf/foundation/error.hpp>

#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

namespace peelf::index {

// All record ranges are half-open byte RVAs in this image. Names are raw ABI
// spellings, not identities; even equal names may have distinct descriptors.
struct ClassFactRange {
    std::uint64_t begin_rva{};
    std::uint64_t end_rva{};
};

struct ClassFact {
    RttiAbiKind abi{};
    ClassFactRange descriptor{};
    std::uint64_t name_rva{};
    std::string_view raw_name{};
    std::optional<std::uint64_t> hierarchy_rva{};
    // Includes the self and flattened entries for an MSVC hierarchy.
    std::optional<std::uint64_t> declared_base_count{};
};

// Only direct RTTI edges. For virtual bases abi_offset is the signed Itanium
// vtable displacement or MSVC mdisp, never a known complete-object offset.
struct ClassBaseFact {
    RttiAbiKind abi{};
    std::uint64_t class_rva{};
    std::uint64_t base_rva{};
    ClassFactRange record{};
    std::uint64_t entry_rva{};
    std::uint64_t entry_index{};
    std::int64_t abi_offset{};
    std::optional<std::int64_t> object_offset{};
    std::int32_t pdisp{-1};
    std::int32_t vdisp{};
    std::uint32_t attributes{};
    bool is_virtual{};
};

// vtable_rva is the address point, not the start of a _ZTV group. For an
// MSVC public without a validated locator, header anchors the address point
// itself and the owner and displacements are unknown.
struct VtableFact {
    RttiAbiKind abi{};
    std::optional<std::uint64_t> class_rva{};
    std::uint64_t vtable_rva{};
    ClassFactRange header{};
    std::optional<std::uint64_t> locator_rva{};
    std::optional<std::uint64_t> symbol_rva{};
    // Itanium offset-to-top or negated raw MSVC locator offset. Only
    // object_offset denotes a known complete-object displacement.
    std::optional<std::int64_t> offset_to_top{};
    std::optional<std::int64_t> object_offset{};
    std::optional<std::uint32_t> cd_offset{};
};

// target_rva denotes only a recorded in-image code pointer, possibly a thunk.
// No body resolution, runtime binding, or uniqueness is implied.
struct VtableSlotFact {
    std::uint64_t vtable_rva{};
    std::uint64_t slot_index{};
    ClassFactRange record{};
    std::uint64_t raw_value{};
    std::optional<std::uint64_t> target_rva{};
    std::optional<std::uint64_t> relocation_type{};
    std::optional<std::int64_t> relocation_addend{};
    std::string_view relocation_symbol{};
};

enum class ClassFactFamily : std::uint8_t { Image, Class, Base, Vtable, Slot };
enum class ClassLossKind : std::uint8_t { Missing, Malformed, Unsupported, Ambiguous, Budget };

struct ClassFactLoss {
    ClassFactFamily family{};
    ClassLossKind kind{};
    std::optional<ClassFactRange> scope{};
    std::string_view reason{};
    std::string_view needed{};
    std::optional<std::uint64_t> limit{};
    std::optional<std::uint64_t> observed{};
};

// Raw callback counts before any cross-source deduplication or target joins.
struct ClassFactCounts {
    std::uint64_t classes{};
    std::uint64_t bases{};
    std::uint64_t vtables{};
    std::uint64_t slots{};
    std::uint64_t losses{};
};

// Synchronous, borrowed records. The first callback failure stops the visit;
// on_counts closes a successful stream, not a claim of exhaustive recovery.
class ClassFactSink {
  public:
    virtual ~ClassFactSink() = default;
    // Optional matched CodeView shape, keyed by the complete decorated name.
    virtual std::optional<std::uint16_t> primary_slots(std::string_view) const { return {}; }
    // A selected visit can check relocated headers independently of symbol
    // coverage. Retain the owner hierarchy, but never emit their slots.
    virtual bool check_unlisted_tables() const { return false; }
    virtual Result<void> on_unlisted_table(const VtableFact&) { return {}; }
    virtual Result<void> on_class(const ClassFact&) = 0;
    virtual Result<void> on_base(const ClassBaseFact&) = 0;
    virtual Result<void> on_vtable(const VtableFact&) = 0;
    virtual Result<void> on_slot(const VtableSlotFact&) = 0;
    virtual Result<void> on_loss(const ClassFactLoss&) = 0;
    virtual Result<void> on_counts(const ClassFactCounts&) = 0;
};

// All points are image-local MSVC vftable RVAs from matched symbols.
// Supplying even an empty vtable_points span limits discovery to those PE
// points or sized ELF groups; no anonymous section scan. pe_publics augments
// full PE discovery or supplies additional boundaries during a selected visit.
// Unknown PE extents emit a scoped loss even when every retained slot resolves.
[[nodiscard]] Result<void>
visit_class_facts(const IBinaryImage& image, std::span<const std::uint8_t> file_bytes,
                  ClassFactSink& sink,
                  std::optional<std::span<const std::uint64_t>> vtable_points = std::nullopt,
                  std::span<const std::uint64_t> pe_publics = {});

} // namespace peelf::index
