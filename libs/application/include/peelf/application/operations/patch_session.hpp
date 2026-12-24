#pragma once

#include <peelf/application/sessions/binary_model.hpp>
#include <peelf/editing/preview/patch_preview.hpp>

namespace viewer {

[[nodiscard]] peelf::Result<PatchPreview> preview_patch(
    const BinaryModel& model,
    const SymbolIndex& symbols,
    std::uint64_t offset,
    std::span<const std::uint8_t> replacement,
    bool thumb = false);

[[nodiscard]] peelf::Result<PatchPreview> preview_assembly_patch(
    const BinaryModel& model,
    const SymbolIndex& symbols,
    std::uint64_t offset,
    std::string_view asm_text,
    bool thumb = false,
    bool pad_nops_to_boundary = false);

[[nodiscard]] peelf::Result<void> apply_preview(BinaryModel& model, const PatchPreview& preview);
[[nodiscard]] std::string patch_report(const BinaryModel& model);

} // namespace viewer
