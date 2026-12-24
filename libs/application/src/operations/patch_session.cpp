#include <peelf/application/operations/patch_session.hpp>

#include <peelf/editing/assembly/assembler.hpp>

#include <algorithm>
#include <format>
#include <sstream>
#include <utility>

namespace viewer {

peelf::Result<PatchPreview> preview_patch(const BinaryModel& model, const SymbolIndex& symbols,
    std::uint64_t offset, std::span<const std::uint8_t> replacement, bool thumb) {
    if (model.is_live_process()) {
        return peelf::make_error(
            "Live process inspection is strictly read-only; byte patches cannot be previewed or staged on live processes");
    }
    if (!model.image() || replacement.empty() || offset >= model.bytes().size() ||
        replacement.size() > model.bytes().size() - offset) return peelf::make_error("Replacement is outside the file");

    PatchPreview preview;
    preview.offset = offset;
    preview.revision = model.edit_revision();
    preview.replacement.assign(replacement.begin(), replacement.end());

    if (auto orig = model.read_effective_bytes(offset, replacement.size()); orig.has_value()) {
        preview.original_bytes = std::move(*orig);
    }

    const auto& image = *model.image();
    const auto address = image.file_offset_to_virtual_address(offset);
    preview.virtual_address = address;
    preview.replacement_disassembly = disassemble_patch_bytes(
        replacement,
        address.value_or(offset),
        image.architecture(),
        image.endianness(),
        thumb);

    if (!address) { preview.boundary = "Raw data: no mapped instruction address"; return preview; }
    SymbolRecord root{.name = "Patch preview", .virtual_address = address, .file_offset = offset};
    if (const auto* symbol = symbols.find_containing_address(*address); symbol && symbol_has_code(image, *symbol)) root = *symbol;
    auto extent = discover_function_extent(image, symbols, root, model.bytes().size());
    if (!extent) { preview.boundary = "Data region: instruction preview unavailable"; return preview; }
    if (offset < extent->file_offset || replacement.size() > extent->size ||
        offset - extent->file_offset > extent->size - replacement.size())
        return peelf::make_error("Patch crosses the analyzed function boundary; split the replacement");
    auto bytes = model.read_effective_bytes(extent->file_offset, extent->size);
    if (!bytes) return std::unexpected(bytes.error());
    preview.boundary = std::string(function_extent_source_name(extent->source));
    if (extent->source == FunctionExtentSource::ExecutableRegion)
        preview.boundary += "; instruction alignment is assumed at the selected address";
    const std::vector<Instruction> before_linear = disassemble_patch_bytes(
        *bytes,
        extent->virtual_address,
        image.architecture(),
        image.endianness(),
        thumb);
    preview.before = build_function_cfg_call_graph(*bytes, extent->virtual_address, image.architecture(),
        image.endianness(), extent->file_offset, root.name, thumb, true);
    std::ranges::copy(replacement, bytes->begin() + static_cast<std::ptrdiff_t>(offset - extent->file_offset));
    preview.after = build_function_cfg_call_graph(*bytes, extent->virtual_address, image.architecture(),
        image.endianness(), extent->file_offset, root.name, thumb, true);

    analyze_overwritten_boundaries(preview, before_linear);
    return preview;
}

peelf::Result<PatchPreview> preview_assembly_patch(
    const BinaryModel& model,
    const SymbolIndex& symbols,
    std::uint64_t offset,
    std::string_view asm_text,
    bool thumb,
    bool pad_nops_to_boundary) {
    if (model.is_live_process()) {
        return peelf::make_error(
            "Live process inspection is strictly read-only; assembly patches cannot be staged on live processes");
    }
    if (!model.image()) {
        return peelf::make_error("No static binary image is loaded");
    }
    if (offset >= model.bytes().size()) {
        return peelf::make_error("Selected patch offset is outside the file");
    }

    const auto& image = *model.image();
    const std::uint64_t base_va = image.file_offset_to_virtual_address(offset).value_or(offset);
    auto assembled = peelf::assemble_instructions(
        image.architecture(),
        image.endianness(),
        image.is_64bit(),
        thumb,
        base_va,
        asm_text);
    if (!assembled.has_value()) {
        return std::unexpected(assembled.error());
    }
    if (assembled->bytes.empty()) {
        return peelf::make_error("Assembly produced 0 encoded bytes");
    }

    std::vector<std::uint8_t> replacement = std::move(assembled->bytes);
    auto preview_res = preview_patch(model, symbols, offset, replacement, thumb);
    if (!preview_res.has_value()) {
        return preview_res;
    }

    if (pad_nops_to_boundary && preview_res->trailing_slack_bytes > 0) {
        const std::vector<std::uint8_t> nop =
            nop_pattern_for_target(image.architecture(), image.endianness(), thumb);
        if (!nop.empty() && (preview_res->trailing_slack_bytes % nop.size()) == 0u) {
            const std::size_t count =
                static_cast<std::size_t>(preview_res->trailing_slack_bytes) / nop.size();
            for (std::size_t i = 0; i < count; ++i) {
                replacement.insert(replacement.end(), nop.begin(), nop.end());
            }
            auto padded = preview_patch(model, symbols, offset, replacement, thumb);
            if (padded.has_value()) {
                preview_res = std::move(padded);
            }
        }
    }

    preview_res->asm_source = std::string(asm_text);
    preview_res->label = std::format("Assembly patch @ {:#x} ({})", base_va, assembled->provider_name);
    return preview_res;
}

peelf::Result<void> apply_preview(BinaryModel& model, const PatchPreview& preview) {
    if (model.is_live_process()) {
        return peelf::make_error("Live process inspection is strictly read-only");
    }
    if (model.edit_revision() != preview.revision) return peelf::make_error("Preview is stale; preview the current bytes again");
    const std::string label = preview.label.empty() ? "Reviewed byte replacement" : preview.label;
    auto applied = model.apply_patch_bytes(preview.offset, preview.replacement, label, preview.note);
    if (applied.has_value()) {
        model.record_patch_metadata(preview.offset, label, preview.asm_source, preview.note);
    }
    return applied;
}

std::string patch_report(const BinaryModel& model) {
    std::ostringstream out;
    out << "PE/ELF patch change report\nSource: " << model.file_info().path << "\nArchitecture: " << model.file_info().arch_str << "\n";
    for (const auto& patch : model.changed_intervals()) {
        out << std::format("\nOffset: 0x{:X}  Size: {}", patch.offset, patch.patched.size());
        if (model.image()) if (auto va = model.image()->file_offset_to_virtual_address(patch.offset)) out << std::format("  VA: 0x{:X}", *va);
        if (patch.timestamp_unix_ms > 0) out << std::format("  TimestampMs: {}", patch.timestamp_unix_ms);
        if (!patch.note.empty()) out << "\nNote: " << patch.note;
        out << "\nOriginal:";
        for (auto b : patch.original) out << std::format(" {:02X}", b);
        out << "\nReplacement:";
        for (auto b : patch.patched) out << std::format(" {:02X}", b);
        out << '\n';
    }
    return out.str();
}

} // namespace viewer
