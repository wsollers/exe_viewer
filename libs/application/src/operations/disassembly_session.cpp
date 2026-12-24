#include <peelf/application/operations/disassembly_session.hpp>

#include <algorithm>
#include <format>
#include <limits>
#include <utility>

namespace viewer {

std::string format_hex_row_address(
    AddressDisplayMode mode,
    std::uint64_t window_offset,
    const BinaryModel& model) {
    if (model.is_live_process()) {
        const std::optional<std::uint64_t> live_va = model.offset_to_virtual_address(window_offset);
        std::optional<std::uint64_t> base_va{};
        if (const peelf::ModuleInfo* mod = model.active_module(); mod != nullptr) {
            base_va = mod->base_address;
        } else {
            base_va = model.view_base_address();
        }
        const bool is_64 = model.target_layout().is_64bit();
        if (mode == AddressDisplayMode::FileOffset) {
            if (model.image() != nullptr && live_va.has_value()) {
                std::uint64_t image_va = *live_va;
                if (const peelf::ModuleInfo* mod = model.active_module();
                    mod != nullptr && *live_va >= mod->base_address) {
                    image_va = model.image()->image_base() + (*live_va - mod->base_address);
                }
                if (const auto disk_off = model.image()->virtual_address_to_file_offset(image_va);
                    disk_off.has_value()) {
                    return format_address_column(
                        AddressDisplayMode::FileOffset,
                        *disk_off,
                        model.image(),
                        live_va,
                        base_va,
                        is_64);
                }
            }
            return format_address_column(
                AddressDisplayMode::FileOffset,
                window_offset,
                nullptr,
                live_va,
                base_va,
                is_64);
        }
        return format_address_column(mode, window_offset, model.image(), live_va, base_va, is_64);
    }

    const bool is_64 = model.image() != nullptr ? model.image()->is_64bit()
                                                : model.target_layout().is_64bit();
    return format_address_column(mode, window_offset, model.image(), std::nullopt, std::nullopt, is_64);
}

HexAvailabilityStatus evaluate_hex_selection_availability(
    const BinaryModel& model,
    const ViewerSelection& selection) {
    if (!model.has_file()) {
        return HexAvailabilityStatus{.available = true, .unavailable_reason = {}};
    }
    if (selection.kind == SelectionKind::None ||
        selection.kind == SelectionKind::Group ||
        selection.kind == SelectionKind::Process ||
        selection.kind == SelectionKind::ProcessModule ||
        selection.kind == SelectionKind::ProcessHandle) {
        return HexAvailabilityStatus{.available = true, .unavailable_reason = {}};
    }

    if (!model.is_live_process()) {
        const peelf::IBinaryImage* img = model.image();
        const std::uint64_t file_size = model.view_size();

        if (selection.kind == SelectionKind::Section && img != nullptr) {
            const auto& sections = img->sections();
            const peelf::Section* matched_sec = nullptr;
            if (selection.object_index < sections.size()) {
                const peelf::Section& candidate =
                    sections[static_cast<std::size_t>(selection.object_index)];
                const bool label_ok = selection.label.empty() || candidate.name == selection.label;
                const bool va_ok = !selection.virtual_address.has_value() ||
                    candidate.virtual_address == *selection.virtual_address;
                if (label_ok && va_ok) {
                    matched_sec = &candidate;
                }
            }
            if (matched_sec == nullptr) {
                for (const peelf::Section& candidate : sections) {
                    const bool label_ok = !selection.label.empty() && candidate.name == selection.label;
                    const bool va_ok = !selection.virtual_address.has_value() ||
                        candidate.virtual_address == *selection.virtual_address;
                    if (label_ok && va_ok) {
                        matched_sec = &candidate;
                        break;
                    }
                }
            }
            if (matched_sec != nullptr) {
                return evaluate_section_hex_availability(*matched_sec, file_size);
            }
        }

        if (selection.file_offset.has_value()) {
            if (*selection.file_offset < file_size) {
                return HexAvailabilityStatus{.available = true, .unavailable_reason = {}};
            }
            return HexAvailabilityStatus{
                .available = false,
                .unavailable_reason = std::format(
                    "Selected file offset 0x{:X} is outside file bounds (0x{:X} bytes).",
                    *selection.file_offset,
                    file_size),
            };
        }

        if (selection.virtual_address.has_value()) {
            const std::uint64_t va = *selection.virtual_address;
            if (const auto mapped = model.virtual_address_to_offset(va);
                mapped.has_value() && *mapped < file_size) {
                return HexAvailabilityStatus{.available = true, .unavailable_reason = {}};
            }
            if (img != nullptr) {
                for (const peelf::Section& sec : img->sections()) {
                    const std::uint64_t vspan = std::max(sec.virtual_size, sec.file_size);
                    if (vspan != 0u && va >= sec.virtual_address && va - sec.virtual_address < vspan) {
                        if (sec.file_size == 0u || va - sec.virtual_address >= sec.file_size) {
                            const std::string sec_name = sec.name.empty() ? "<unnamed>" : sec.name;
                            return HexAvailabilityStatus{
                                .available = false,
                                .unavailable_reason = std::format(
                                    "Address 0x{:X} in section '{}' is virtual-only / unmapped in file "
                                    "(SHT_NOBITS / zero-fill).",
                                    va,
                                    sec_name),
                            };
                        }
                    }
                }
            }
            return HexAvailabilityStatus{
                .available = false,
                .unavailable_reason = std::format(
                    "Virtual address 0x{:X} is unmapped and has no file-backed bytes.",
                    va),
            };
        }

        if (selection.size > 0u) {
            return HexAvailabilityStatus{
                .available = false,
                .unavailable_reason = "Selected range is virtual-only or unmapped in file.",
            };
        }
        return HexAvailabilityStatus{.available = true, .unavailable_reason = {}};
    }

    // Live process / crash dump
    if (selection.kind == SelectionKind::MemoryRegion) {
        const auto& regions = model.memory_regions();
        if (selection.object_index < regions.size()) {
            const peelf::MemoryRegion& reg = regions[static_cast<std::size_t>(selection.object_index)];
            const bool va_ok = !selection.virtual_address.has_value() ||
                reg.contains(*selection.virtual_address) ||
                reg.start_address == *selection.virtual_address;
            if (va_ok && !reg.protection.readable) {
                return HexAvailabilityStatus{
                    .available = false,
                    .unavailable_reason = std::format(
                        "Memory region 0x{:X}-0x{:X} is guard/inaccessible (no read permission).",
                        reg.start_address,
                        reg.end_address),
                };
            }
        }
    }

    if (selection.virtual_address.has_value()) {
        const auto sample = model.read_virtual_bytes(*selection.virtual_address, 1u);
        if (!sample.has_value() || sample->empty()) {
            return HexAvailabilityStatus{
                .available = false,
                .unavailable_reason = std::format(
                    "Virtual address 0x{:X} is unmapped or unreadable in target memory.",
                    *selection.virtual_address),
            };
        }
    }

    return HexAvailabilityStatus{.available = true, .unavailable_reason = {}};
}

bool sync_disassembly(
    LinearDisassemblyView& view,
    const BinaryModel& model,
    bool thumb_mode,
    bool force_thumb_override) {
    if (!model.has_file()) {
        view.clear();
        return false;
    }
    const auto mapped_arch = to_disassembler_architecture(model.architecture());
    if (!mapped_arch.has_value()) {
        view.clear();
        return false;
    }

    const std::uint64_t model_identity =
        static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(&model)) ^
        (model.content_generation() * 0x9E3779B97F4A7C15ULL) ^
        (static_cast<std::uint64_t>(model.active_slice_index()) << 32u) ^
        (model.is_live_process() ? 0xA5A5A5A500000001ULL : 0ULL);

    std::uint64_t snapshot_rev =
        static_cast<std::uint64_t>(model.symbol_index().records().size()) ^
        (static_cast<std::uint64_t>(model.function_index().size()) << 24u);
    if (model.is_live_process()) {
        snapshot_rev ^= (model.memory_map_stamp().snapshot_revision << 8u) ^
                        model.view_base_address() ^
                        (model.view_size() << 4u) ^
                        (model.active_module_index().value_or(0xFFFFu) << 40u) ^
                        (model.active_region_index().value_or(0xFFFFu) << 48u);
    }

    const LinearDisassemblyRevision next_rev{
        .file_generation = model.content_generation(),
        .edit_revision = model.edit_revision(),
        .snapshot_revision = snapshot_rev,
        .thumb_mode = thumb_mode,
        .thumb_mode_forced = force_thumb_override,
        .source_identity = model_identity,
    };

    if (view.configured() && view.revision().source_identity == model_identity &&
        view.revision().snapshot_revision == next_rev.snapshot_revision &&
        view.revision().file_generation == next_rev.file_generation) {
        view.update_revision(next_rev);
        return !view.empty();
    }

    const std::optional<LinearDisassemblySpan> preserved_fallback = view.fallback_span();
    std::vector<LinearDisassemblySpan> spans;
    std::vector<ArmThumbRangeHint> hints;

    if (!model.is_live_process()) {
        const peelf::IBinaryImage* img = model.image();
        const std::uint64_t avail = model.view_size();
        if (img != nullptr) {
            hints = extract_arm_thumb_hints(*img);
            spans = executable_file_spans(*img, avail);
        }
    } else {
        if (const peelf::IBinaryImage* img = model.image(); img != nullptr) {
            hints = extract_arm_thumb_hints(*img);
        }
        // Prefer active module executable sections if mapped in live window, plus executable regions.
        if (model.live_target_kind() == LiveViewTargetKind::Module && !model.sections().empty()) {
            for (const SectionInfo& sec : model.sections()) {
                if ((sec.flags & 0x1u) == 0u || sec.size == 0u) {
                    continue;
                }
                spans.push_back(LinearDisassemblySpan{
                    .name = sec.name,
                    .virtual_address = sec.address,
                    .file_offset = model.virtual_address_to_offset(sec.address),
                    .byte_size = sec.size,
                    .executable = true,
                    .fallback_data = false,
                });
            }
        }
        if (spans.empty()) {
            for (const peelf::MemoryRegion& reg : model.memory_regions()) {
                if (!reg.protection.executable || !reg.protection.readable || reg.size() == 0u) {
                    continue;
                }
                const std::string reg_label = !reg.module_name.empty()
                    ? reg.module_name
                    : (!reg.pathname.empty() ? reg.pathname : "[exec]");
                spans.push_back(LinearDisassemblySpan{
                    .name = reg_label,
                    .virtual_address = reg.start_address,
                    .file_offset = model.virtual_address_to_offset(reg.start_address),
                    .byte_size = reg.size(),
                    .executable = true,
                    .fallback_data = false,
                });
            }
        }
    }

    const BinaryModel* model_ptr = &model;
    auto reader = [model_ptr](std::uint64_t va, std::span<std::uint8_t> out) -> std::size_t {
        if (out.empty() || model_ptr == nullptr || !model_ptr->has_file()) {
            return 0u;
        }
        if (!model_ptr->is_live_process()) {
            std::optional<std::uint64_t> off = model_ptr->virtual_address_to_offset(va);
            if (!off.has_value() && va < model_ptr->view_size() && model_ptr->image() == nullptr) {
                off = va;
            }
            if (!off.has_value() || *off >= model_ptr->view_size()) {
                return 0u;
            }
            const std::uint64_t avail = model_ptr->view_size() - *off;
            const auto req = static_cast<std::uint64_t>(out.size());
            const std::uint64_t clamped = std::min(req, avail);
            auto bytes = model_ptr->read_effective_bytes(*off, clamped);
            if (!bytes.has_value() || bytes->empty()) {
                return 0u;
            }
            const std::size_t n = std::min(out.size(), bytes->size());
            std::copy_n(bytes->data(), n, out.data());
            return n;
        }

        auto bytes = model_ptr->read_virtual_bytes(va, out.size());
        if (!bytes.has_value() || bytes->empty()) {
            return 0u;
        }
        const std::size_t n = std::min(out.size(), bytes->size());
        std::copy_n(bytes->data(), n, out.data());
        return n;
    };

    const std::vector<std::uint64_t> bounds = collect_disassembly_boundaries(
        &model.symbol_index(),
        &model.function_index(),
        *mapped_arch);

    (void)view.configure_synthetic(
        *mapped_arch,
        to_disassembler_endianness(model.endianness()),
        spans,
        std::move(reader),
        bounds,
        hints,
        next_rev);
    if (preserved_fallback.has_value() &&
        !view.contains_executable_address(preserved_fallback->virtual_address)) {
        view.set_fallback_span(preserved_fallback);
    }
    return !view.empty();
}

} // namespace viewer
