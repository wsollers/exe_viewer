// SPDX-License-Identifier: BSD-2-Clause
#include <peelf/gui/panels/ui_panels_rtti.hpp>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <format>
#include <limits>
#include <string>
#include <string_view>
#include <utility>

#include <imgui.h>

namespace viewer {
namespace {

[[nodiscard]] bool icontains_ascii(std::string_view haystack, std::string_view needle) noexcept {
    if (needle.empty()) {
        return true;
    }
    if (haystack.size() < needle.size()) {
        return false;
    }
    const auto it = std::search(
        haystack.begin(),
        haystack.end(),
        needle.begin(),
        needle.end(),
        [](char a, char b) noexcept {
            return std::tolower(static_cast<unsigned char>(a)) ==
                   std::tolower(static_cast<unsigned char>(b));
        });
    return it != haystack.end();
}

[[nodiscard]] std::string_view trim_ascii(std::string_view sv) noexcept {
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front())) != 0) {
        sv.remove_prefix(1u);
    }
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back())) != 0) {
        sv.remove_suffix(1u);
    }
    return sv;
}

[[nodiscard]] ImVec4 inheritance_badge_color(peelf::RttiInheritanceKind kind) noexcept {
    switch (kind) {
        case peelf::RttiInheritanceKind::None:
            return ImVec4(0.60f, 0.72f, 0.84f, 1.0f);
        case peelf::RttiInheritanceKind::Single:
            return ImVec4(0.46f, 0.88f, 0.64f, 1.0f);
        case peelf::RttiInheritanceKind::Multiple:
            return ImVec4(0.98f, 0.76f, 0.36f, 1.0f);
        case peelf::RttiInheritanceKind::Virtual:
            return ImVec4(0.94f, 0.56f, 0.96f, 1.0f);
        case peelf::RttiInheritanceKind::DiamondOrVmi:
            return ImVec4(1.00f, 0.52f, 0.48f, 1.0f);
    }
    return ImVec4(0.70f, 0.70f, 0.70f, 1.0f);
}

[[nodiscard]] const char* inheritance_short_badge(peelf::RttiInheritanceKind kind) noexcept {
    switch (kind) {
        case peelf::RttiInheritanceKind::None:
            return "[Root]";
        case peelf::RttiInheritanceKind::Single:
            return "[Single]";
        case peelf::RttiInheritanceKind::Multiple:
            return "[Multiple]";
        case peelf::RttiInheritanceKind::Virtual:
            return "[Virtual]";
        case peelf::RttiInheritanceKind::DiamondOrVmi:
            return "[Diamond/VMI]";
    }
    return "[Unknown]";
}

[[nodiscard]] std::string make_vtable_struct_name(std::string_view class_name,
                                                  const peelf::RecoveredVtable& vt,
                                                  std::size_t vt_idx) {
    if (vt_idx == 0u && vt.subobject_offset == 0) {
        return std::format("{}::vftable", class_name);
    }
    if (vt.subobject_offset > 0) {
        return std::format("{}::sub_{:X}_vftable",
                           class_name,
                           static_cast<std::uint64_t>(vt.subobject_offset));
    }
    if (vt.subobject_offset < 0) {
        const std::uint64_t mag =
            static_cast<std::uint64_t>(-(vt.subobject_offset + 1)) + 1u;
        return std::format("{}::sub_neg_{:X}_vftable", class_name, mag);
    }
    return std::format("{}::vftable_{}", class_name, vt_idx);
}

[[nodiscard]] bool class_matches_inheritance_filter(const peelf::RecoveredClassRecord& cls,
                                                    int mode) noexcept {
    switch (mode) {
        case 0:
            return true;
        case 1:
            return cls.inheritance_kind == peelf::RttiInheritanceKind::Single;
        case 2:
            return cls.inheritance_kind == peelf::RttiInheritanceKind::Multiple;
        case 3:
            return cls.inheritance_kind == peelf::RttiInheritanceKind::Virtual ||
                   cls.inheritance_kind == peelf::RttiInheritanceKind::DiamondOrVmi;
        case 4:
            return cls.inheritance_kind == peelf::RttiInheritanceKind::None;
        case 5:
            return !cls.vtables.empty();
        default:
            return true;
    }
}

[[nodiscard]] bool class_matches_text_filter(const peelf::RecoveredClassRecord& cls,
                                             std::string_view query) {
    if (query.empty()) {
        return true;
    }
    if (icontains_ascii(cls.demangled_name, query) || icontains_ascii(cls.raw_type_name, query)) {
        return true;
    }
    if (cls.type_descriptor_va != 0u) {
        const std::string td_hex = std::format("0x{:X}", cls.type_descriptor_va);
        if (icontains_ascii(td_hex, query)) {
            return true;
        }
    }
    for (const peelf::RttiBaseClassEntry& base : cls.bases) {
        if (icontains_ascii(base.base_name, query)) {
            return true;
        }
    }
    for (const peelf::RecoveredVtable& vt : cls.vtables) {
        const std::string vt_hex = std::format("0x{:X}", vt.vtable_va);
        if (icontains_ascii(vt_hex, query)) {
            return true;
        }
        for (const peelf::VtableMethodSlot& slot : vt.slots) {
            if (icontains_ascii(slot.resolved_symbol_name, query) ||
                icontains_ascii(slot.synthesized_name, query)) {
                return true;
            }
        }
    }
    return false;
}

} // namespace

RttiPanel::RttiPanel(BinaryModel& model,
                     ViewerSelection& selection,
                     NavigateCodeCallback on_navigate_code,
                     NavigateHexCallback on_navigate_hex,
                     InspectStructCallback on_inspect_struct)
    : UiPanel("Classes & VTables")
    , model_(model)
    , selection_(selection)
    , on_navigate_code_(std::move(on_navigate_code))
    , on_navigate_hex_(std::move(on_navigate_hex))
    , on_inspect_struct_(std::move(on_inspect_struct)) {}

void RttiPanel::sync_model_cache() {
    const peelf::IBinaryImage* img = model_.image();
    const peelf::RttiReport& report = model_.rtti_report();
    if (img == cached_image_ && report.classes.size() == cached_class_count_ &&
        report.orphan_vtables.size() == cached_orphan_count_ &&
        report.total_vtable_slots == cached_slot_count_) {
        return;
    }

    cached_image_ = img;
    cached_class_count_ = report.classes.size();
    cached_orphan_count_ = report.orphan_vtables.size();
    cached_slot_count_ = report.total_vtable_slots;
    selected_class_index_ = 0u;
    selected_vtable_index_ = 0u;
    selected_orphan_index_ = 0u;
    rebuild_filtered_classes();
}

void RttiPanel::rebuild_filtered_classes() {
    filtered_class_indices_.clear();
    const peelf::RttiReport& report = model_.rtti_report();
    if (report.classes.empty()) {
        return;
    }

    const std::string_view query =
        trim_ascii(std::string_view(filter_buf_.data(), std::strlen(filter_buf_.data())));
    filtered_class_indices_.reserve(report.classes.size());
    for (std::size_t i = 0; i < report.classes.size(); ++i) {
        const peelf::RecoveredClassRecord& cls = report.classes[i];
        if (!class_matches_inheritance_filter(cls, inheritance_filter_)) {
            continue;
        }
        if (!class_matches_text_filter(cls, query)) {
            continue;
        }
        filtered_class_indices_.push_back(i);
    }

    if (!filtered_class_indices_.empty() &&
        std::ranges::find(filtered_class_indices_, selected_class_index_) ==
            filtered_class_indices_.end()) {
        selected_class_index_ = filtered_class_indices_.front();
        selected_vtable_index_ = 0u;
    }
}

void RttiPanel::select_class_index(std::size_t class_index) {
    const peelf::RttiReport& report = model_.rtti_report();
    if (class_index >= report.classes.size()) {
        return;
    }
    selected_class_index_ = class_index;
    selected_vtable_index_ = 0u;

    const peelf::RecoveredClassRecord& cls = report.classes[class_index];
    const peelf::IBinaryImage* img = model_.image();
    const std::uint64_t ptr_size = (img != nullptr && img->is_64bit()) ? 8u : 4u;

    std::optional<std::uint64_t> va;
    std::optional<std::uint64_t> foff;
    std::uint64_t byte_size = 0u;
    if (!cls.vtables.empty()) {
        va = cls.vtables.front().vtable_va;
        foff = cls.vtables.front().vtable_file_offset;
        byte_size = static_cast<std::uint64_t>(cls.vtables.front().slots.size()) * ptr_size;
    } else if (cls.type_descriptor_va != 0u) {
        va = cls.type_descriptor_va;
        if (img != nullptr) {
            foff = img->virtual_address_to_file_offset(cls.type_descriptor_va);
        }
    }

    selection_ = ViewerSelection{
        .kind = SelectionKind::RttiClass,
        .label = cls.demangled_name,
        .file_offset = foff,
        .virtual_address = va,
        .size = byte_size,
        .object_index = static_cast<std::uint64_t>(class_index),
        .preferred_view = PreferredView::Details,
    };
}

void RttiPanel::render_summary_bar(const peelf::RttiReport& report) {
    std::string abi_label = "None";
    if (!report.classes.empty()) {
        abi_label = std::string(peelf::to_string(report.classes.front().abi));
    } else if (!report.orphan_vtables.empty()) {
        abi_label = "Itanium (-fno-rtti)";
    }

    std::size_t total_vtables = report.orphan_vtables.size();
    for (const peelf::RecoveredClassRecord& cls : report.classes) {
        total_vtables += cls.vtables.size();
    }

    ImGui::Text("ABI: %s  |  Classes: %zu  |  VTables: %zu  |  Slots: %zu",
                abi_label.c_str(),
                report.classes.size(),
                total_vtables,
                report.total_vtable_slots);
    if (!report.orphan_vtables.empty()) {
        ImGui::SameLine();
        ImGui::TextColored(ImVec4(0.96f, 0.80f, 0.42f, 1.0f),
                           " |  Orphan VTables: %zu",
                           report.orphan_vtables.size());
    }
    if (!report.warnings.empty()) {
        ImGui::SameLine();
        ImGui::TextColored(ImVec4(1.00f, 0.62f, 0.42f, 1.0f),
                           " |  Warnings: %zu",
                           report.warnings.size());
        if (ImGui::IsItemHovered()) {
            ImGui::BeginTooltip();
            for (const std::string& warn : report.warnings) {
                ImGui::BulletText("%s", warn.c_str());
            }
            ImGui::EndTooltip();
        }
    }
}

void RttiPanel::draw_contents() {
    if (model_.image() == nullptr) {
        ImGui::TextDisabled("Load a PE, ELF, or Mach-O binary to recover C++ classes & vtables.");
        return;
    }

    sync_model_cache();
    const peelf::RttiReport& report = model_.rtti_report();
    render_summary_bar(report);
    ImGui::Separator();

    if (report.classes.empty() && report.orphan_vtables.empty()) {
        ImGui::TextDisabled(
            "No MSVC CompleteObjectLocator / vftable or Itanium __type_info / _ZTV records detected.");
        return;
    }

    if (ImGui::BeginTabBar("##rtti_main_tabs")) {
        const std::string classes_tab_label =
            std::format("Classes & Hierarchy ({})###rtti_classes_tab", report.classes.size());
        if (ImGui::BeginTabItem(classes_tab_label.c_str())) {
            render_classes_tab(report);
            ImGui::EndTabItem();
        }

        if (!report.orphan_vtables.empty()) {
            const std::string orphan_tab_label = std::format(
                "Orphan VTables ({})###rtti_orphan_tab", report.orphan_vtables.size());
            if (ImGui::BeginTabItem(orphan_tab_label.c_str())) {
                render_orphan_vtables_tab(report);
                ImGui::EndTabItem();
            }
        }
        ImGui::EndTabBar();
    }
}

void RttiPanel::render_classes_tab(const peelf::RttiReport& report) {
    ImGui::SetNextItemWidth(240.0f);
    if (ImGui::InputTextWithHint("##rtti_filter",
                                 "Filter class, base, method, or VA...",
                                 filter_buf_.data(),
                                 filter_buf_.size())) {
        rebuild_filtered_classes();
    }
    ImGui::SameLine();
    if (ImGui::SmallButton("Clear")) {
        filter_buf_.fill('\0');
        inheritance_filter_ = 0;
        rebuild_filtered_classes();
    }
    ImGui::SameLine();
    ImGui::SetNextItemWidth(165.0f);
    static constexpr const char* kInheritanceFilterItems[] = {
        "All Inheritance",
        "Single",
        "Multiple",
        "Virtual / Diamond",
        "Root (No Bases)",
        "With VTables",
    };
    if (ImGui::Combo("##rtti_inh_filter",
                     &inheritance_filter_,
                     kInheritanceFilterItems,
                     IM_ARRAYSIZE(kInheritanceFilterItems))) {
        rebuild_filtered_classes();
    }
    ImGui::SameLine();
    ImGui::TextDisabled("%zu / %zu shown", filtered_class_indices_.size(), report.classes.size());

    if (filtered_class_indices_.empty()) {
        ImGui::Spacing();
        ImGui::TextDisabled("No recovered C++ classes match the active filter.");
        return;
    }

    const float avail_height = ImGui::GetContentRegionAvail().y;
    const float list_height = std::max(140.0f, avail_height * 0.42f);

    if (ImGui::BeginChild("##rtti_class_list_child", ImVec2(0.0f, list_height), true)) {
        constexpr ImGuiTableFlags kClassTableFlags =
            ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable |
            ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingStretchProp;

        if (ImGui::BeginTable("##rtti_classes_table", 7, kClassTableFlags)) {
            ImGui::TableSetupScrollFreeze(0, 1);
            ImGui::TableSetupColumn("Class / Struct", ImGuiTableColumnFlags_WidthStretch, 3.0f);
            ImGui::TableSetupColumn("Kind", ImGuiTableColumnFlags_WidthFixed, 48.0f);
            ImGui::TableSetupColumn("Inheritance", ImGuiTableColumnFlags_WidthFixed, 102.0f);
            ImGui::TableSetupColumn("Bases", ImGuiTableColumnFlags_WidthFixed, 46.0f);
            ImGui::TableSetupColumn("VTables", ImGuiTableColumnFlags_WidthFixed, 54.0f);
            ImGui::TableSetupColumn("Slots", ImGuiTableColumnFlags_WidthFixed, 46.0f);
            ImGui::TableSetupColumn("TypeInfo VA", ImGuiTableColumnFlags_WidthFixed, 110.0f);
            ImGui::TableHeadersRow();

            ImGuiListClipper clipper;
            const int row_count = static_cast<int>(
                (std::min)(filtered_class_indices_.size(),
                           static_cast<std::size_t>((std::numeric_limits<int>::max)())));
            clipper.Begin(row_count);
            while (clipper.Step()) {
                for (int row = clipper.DisplayStart; row < clipper.DisplayEnd; ++row) {
                    const std::size_t cls_idx =
                        filtered_class_indices_[static_cast<std::size_t>(row)];
                    const peelf::RecoveredClassRecord& cls = report.classes[cls_idx];
                    const bool is_selected = (cls_idx == selected_class_index_);

                    std::size_t slot_sum = 0u;
                    for (const peelf::RecoveredVtable& vt : cls.vtables) {
                        slot_sum += vt.slots.size();
                    }

                    ImGui::TableNextRow();
                    ImGui::PushID(static_cast<int>(cls_idx));

                    ImGui::TableSetColumnIndex(0);
                    if (ImGui::Selectable(cls.demangled_name.c_str(),
                                          is_selected,
                                          ImGuiSelectableFlags_SpanAllColumns |
                                              ImGuiSelectableFlags_AllowOverlap)) {
                        select_class_index(cls_idx);
                    }
                    if (ImGui::IsItemHovered() && !cls.raw_type_name.empty()) {
                        ImGui::SetTooltip("Raw RTTI Name: %s", cls.raw_type_name.c_str());
                    }

                    ImGui::TableSetColumnIndex(1);
                    ImGui::TextUnformatted(cls.is_struct ? "struct" : "class");

                    ImGui::TableSetColumnIndex(2);
                    ImGui::TextColored(inheritance_badge_color(cls.inheritance_kind),
                                       "%s",
                                       inheritance_short_badge(cls.inheritance_kind));

                    ImGui::TableSetColumnIndex(3);
                    ImGui::Text("%zu", cls.bases.size());

                    ImGui::TableSetColumnIndex(4);
                    ImGui::Text("%zu", cls.vtables.size());

                    ImGui::TableSetColumnIndex(5);
                    ImGui::Text("%zu", slot_sum);

                    ImGui::TableSetColumnIndex(6);
                    if (code_font_ != nullptr) {
                        ImGui::PushFont(code_font_, 0.0f);
                    }
                    if (cls.type_descriptor_va != 0u) {
                        const std::string va_str =
                            std::format("0x{:X}", cls.type_descriptor_va);
                        ImGui::TextUnformatted(va_str.c_str());
                    } else {
                        ImGui::TextDisabled("-");
                    }
                    if (code_font_ != nullptr) {
                        ImGui::PopFont();
                    }

                    ImGui::PopID();
                }
            }
            ImGui::EndTable();
        }
    }
    ImGui::EndChild();

    if (selected_class_index_ < report.classes.size()) {
        if (ImGui::BeginChild("##rtti_selected_class_detail", ImVec2(0.0f, 0.0f), true)) {
            render_selected_class_pane(report, selected_class_index_);
        }
        ImGui::EndChild();
    }
}

void RttiPanel::render_selected_class_pane(const peelf::RttiReport& report,
                                           std::size_t class_index) {
    const peelf::RecoveredClassRecord& cls = report.classes[class_index];
    const peelf::IBinaryImage* img = model_.image();

    ImGui::TextColored(inheritance_badge_color(cls.inheritance_kind),
                       "%s",
                       inheritance_short_badge(cls.inheritance_kind));
    ImGui::SameLine();
    ImGui::Text("%s %s", cls.is_struct ? "struct" : "class", cls.demangled_name.c_str());
    if (!cls.raw_type_name.empty()) {
        ImGui::SameLine();
        ImGui::TextDisabled("(%s)", cls.raw_type_name.c_str());
    }

    ImGui::TextDisabled("ABI: %s", std::string(peelf::to_string(cls.abi)).c_str());
    if (cls.type_descriptor_va != 0u) {
        ImGui::SameLine();
        const std::string td_label = std::format("TypeInfo: 0x{:X}", cls.type_descriptor_va);
        ImGui::TextDisabled("| %s", td_label.c_str());
        if (on_navigate_hex_) {
            ImGui::SameLine();
            if (ImGui::SmallButton("Hex##td_hex")) {
                const std::optional<std::uint64_t> foff =
                    img != nullptr ? img->virtual_address_to_file_offset(cls.type_descriptor_va)
                                   : std::nullopt;
                on_navigate_hex_(foff, cls.type_descriptor_va, 16u);
            }
        }
    }
    if (cls.hierarchy_descriptor_va != 0u) {
        ImGui::SameLine();
        const std::string chd_label = std::format("Hierarchy: 0x{:X}", cls.hierarchy_descriptor_va);
        ImGui::TextDisabled("| %s", chd_label.c_str());
    }

    ImGui::Separator();

    if (!cls.bases.empty() &&
        ImGui::CollapsingHeader(
            std::format("Base Classes ({})###rtti_bases_hdr", cls.bases.size()).c_str(),
            ImGuiTreeNodeFlags_DefaultOpen)) {
        constexpr ImGuiTableFlags kBaseFlags =
            ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable |
            ImGuiTableFlags_SizingStretchProp;
        if (ImGui::BeginTable("##rtti_bases_table", 7, kBaseFlags)) {
            ImGui::TableSetupColumn("#", ImGuiTableColumnFlags_WidthFixed, 28.0f);
            ImGui::TableSetupColumn("Base Class", ImGuiTableColumnFlags_WidthStretch, 2.5f);
            ImGui::TableSetupColumn("Offset", ImGuiTableColumnFlags_WidthFixed, 68.0f);
            ImGui::TableSetupColumn("pdisp", ImGuiTableColumnFlags_WidthFixed, 52.0f);
            ImGui::TableSetupColumn("vdisp", ImGuiTableColumnFlags_WidthFixed, 52.0f);
            ImGui::TableSetupColumn("Flags", ImGuiTableColumnFlags_WidthFixed, 106.0f);
            ImGui::TableSetupColumn("Type VA", ImGuiTableColumnFlags_WidthFixed, 96.0f);
            ImGui::TableHeadersRow();

            for (std::size_t bi = 0; bi < cls.bases.size(); ++bi) {
                const peelf::RttiBaseClassEntry& base = cls.bases[bi];
                ImGui::TableNextRow();
                ImGui::PushID(static_cast<int>(bi));

                ImGui::TableSetColumnIndex(0);
                ImGui::Text("%zu", bi);

                ImGui::TableSetColumnIndex(1);
                // Jump to base class in recovered list when clicked.
                std::optional<std::size_t> target_cls_idx;
                for (std::size_t ci = 0; ci < report.classes.size(); ++ci) {
                    if ((base.type_descriptor_va != 0u &&
                         report.classes[ci].type_descriptor_va == base.type_descriptor_va) ||
                        report.classes[ci].demangled_name == base.base_name) {
                        target_cls_idx = ci;
                        break;
                    }
                }
                if (target_cls_idx.has_value()) {
                    if (ImGui::Selectable(base.base_name.c_str(), false)) {
                        select_class_index(*target_cls_idx);
                    }
                } else {
                    ImGui::TextUnformatted(base.base_name.c_str());
                }

                ImGui::TableSetColumnIndex(2);
                const std::string off_str = std::format("{:+d}", base.offset_bytes);
                ImGui::TextUnformatted(off_str.c_str());

                ImGui::TableSetColumnIndex(3);
                ImGui::Text("%d", base.pdisp);

                ImGui::TableSetColumnIndex(4);
                ImGui::Text("%d", base.vdisp);

                ImGui::TableSetColumnIndex(5);
                ImGui::Text("%s%s",
                            base.is_virtual ? "virtual " : "",
                            base.is_public ? "public" : "non-public");

                ImGui::TableSetColumnIndex(6);
                if (base.type_descriptor_va != 0u) {
                    const std::string bva = std::format("0x{:X}", base.type_descriptor_va);
                    ImGui::TextUnformatted(bva.c_str());
                } else {
                    ImGui::TextDisabled("-");
                }

                ImGui::PopID();
            }
            ImGui::EndTable();
        }
    }

    if (cls.vtables.empty()) {
        ImGui::Spacing();
        ImGui::TextDisabled("No virtual method table (`vftable` / `_ZTV`) recovered for this class.");
        return;
    }

    if (selected_vtable_index_ >= cls.vtables.size()) {
        selected_vtable_index_ = 0u;
    }

    if (cls.vtables.size() > 1u) {
        ImGui::Spacing();
        ImGui::TextUnformatted("Subobject VTable:");
        ImGui::SameLine();
        const peelf::RecoveredVtable& cur_vt = cls.vtables[selected_vtable_index_];
        const std::string preview = std::format(
            "#{} @ 0x{:X} (subobject {:+d}, {} slots)",
            selected_vtable_index_,
            cur_vt.vtable_va,
            cur_vt.subobject_offset,
            cur_vt.slots.size());
        ImGui::SetNextItemWidth(340.0f);
        if (ImGui::BeginCombo("##rtti_vt_selector", preview.c_str())) {
            for (std::size_t vi = 0; vi < cls.vtables.size(); ++vi) {
                const peelf::RecoveredVtable& item = cls.vtables[vi];
                const std::string item_label = std::format(
                    "#{} @ 0x{:X} (subobject {:+d}, top_off {:+d}, {} slots)",
                    vi,
                    item.vtable_va,
                    item.subobject_offset,
                    item.offset_to_top,
                    item.slots.size());
                if (ImGui::Selectable(item_label.c_str(), vi == selected_vtable_index_)) {
                    selected_vtable_index_ = vi;
                }
            }
            ImGui::EndCombo();
        }
    }

    const peelf::RecoveredVtable& vt = cls.vtables[selected_vtable_index_];
    const std::string vt_struct_name =
        make_vtable_struct_name(cls.demangled_name, vt, selected_vtable_index_);
    render_vtable_slots_table(vt, vt_struct_name, "##rtti_class_vtable_slots");
}

void RttiPanel::render_vtable_slots_table(const peelf::RecoveredVtable& vt,
                                          std::string_view vtable_struct_name,
                                          const char* table_id) {
    const peelf::IBinaryImage* img = model_.image();
    const std::size_t ptr_size = (img != nullptr && img->is_64bit()) ? 8u : 4u;

    const std::string vt_hdr = std::format(
        "VTable @ 0x{:X}  |  {} slots  |  offset_to_top={:+d}  |  type: {}",
        vt.vtable_va,
        vt.slots.size(),
        vt.offset_to_top,
        vtable_struct_name);
    ImGui::TextUnformatted(vt_hdr.c_str());

    if (on_navigate_hex_) {
        ImGui::SameLine();
        if (ImGui::SmallButton("Hex##vt_hex")) {
            on_navigate_hex_(vt.vtable_file_offset,
                             vt.vtable_va,
                             std::max<std::size_t>(vt.slots.size() * ptr_size, ptr_size));
        }
    }
    if (on_inspect_struct_ && !vtable_struct_name.empty() && vt.vtable_va != 0u) {
        ImGui::SameLine();
        if (ImGui::SmallButton("Struct View##vt_struct")) {
            on_inspect_struct_(vtable_struct_name, vt.vtable_va);
        }
    }

    constexpr ImGuiTableFlags kSlotFlags =
        ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable |
        ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingStretchProp;

    if (ImGui::BeginTable(table_id, 5, kSlotFlags)) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Slot", ImGuiTableColumnFlags_WidthFixed, 44.0f);
        ImGui::TableSetupColumn("Slot VA", ImGuiTableColumnFlags_WidthFixed, 108.0f);
        ImGui::TableSetupColumn("Target VA", ImGuiTableColumnFlags_WidthFixed, 108.0f);
        ImGui::TableSetupColumn("Virtual Method", ImGuiTableColumnFlags_WidthStretch, 3.0f);
        ImGui::TableSetupColumn("Navigate", ImGuiTableColumnFlags_WidthFixed, 152.0f);
        ImGui::TableHeadersRow();

        ImGuiListClipper clipper;
        const int slot_count = static_cast<int>(
            (std::min)(vt.slots.size(),
                       static_cast<std::size_t>((std::numeric_limits<int>::max)())));
        clipper.Begin(slot_count);
        while (clipper.Step()) {
            for (int r = clipper.DisplayStart; r < clipper.DisplayEnd; ++r) {
                const peelf::VtableMethodSlot& slot = vt.slots[static_cast<std::size_t>(r)];
                ImGui::TableNextRow();
                ImGui::PushID(r);

                ImGui::TableSetColumnIndex(0);
                ImGui::Text("[%zu]", slot.slot_index);

                ImGui::TableSetColumnIndex(1);
                if (code_font_ != nullptr) {
                    ImGui::PushFont(code_font_, 0.0f);
                }
                const std::string slot_va_s = std::format("0x{:X}", slot.slot_va);
                ImGui::TextUnformatted(slot_va_s.c_str());
                if (code_font_ != nullptr) {
                    ImGui::PopFont();
                }

                ImGui::TableSetColumnIndex(2);
                if (code_font_ != nullptr) {
                    ImGui::PushFont(code_font_, 0.0f);
                }
                if (slot.target_va != 0u) {
                    const std::string tgt_va_s = std::format("0x{:X}", slot.target_va);
                    ImGui::TextUnformatted(tgt_va_s.c_str());
                } else {
                    ImGui::TextDisabled("0x0");
                }
                if (code_font_ != nullptr) {
                    ImGui::PopFont();
                }

                ImGui::TableSetColumnIndex(3);
                const std::string_view method_label =
                    !slot.resolved_symbol_name.empty()
                        ? std::string_view(slot.resolved_symbol_name)
                        : std::string_view(slot.synthesized_name);
                if (slot.is_pure_virtual) {
                    ImGui::TextColored(ImVec4(1.00f, 0.58f, 0.44f, 1.0f), "[PURE]");
                    ImGui::SameLine();
                }
                const std::string method_s(method_label);
                if (ImGui::Selectable(method_s.c_str(), false, ImGuiSelectableFlags_AllowDoubleClick)) {
                    if (ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left) &&
                        !slot.is_pure_virtual && slot.target_va != 0u && on_navigate_code_) {
                        on_navigate_code_(slot.target_va, false);
                    }
                }

                ImGui::TableSetColumnIndex(4);
                const bool can_jump_code = !slot.is_pure_virtual && slot.target_va != 0u;
                ImGui::BeginDisabled(!can_jump_code || !on_navigate_code_);
                if (ImGui::SmallButton("Disasm")) {
                    on_navigate_code_(slot.target_va, false);
                }
                ImGui::SameLine();
                if (ImGui::SmallButton("Decomp")) {
                    on_navigate_code_(slot.target_va, true);
                }
                ImGui::EndDisabled();
                ImGui::SameLine();
                ImGui::BeginDisabled(!on_navigate_hex_);
                if (ImGui::SmallButton("Hex")) {
                    on_navigate_hex_(slot.slot_file_offset, slot.slot_va, ptr_size);
                }
                ImGui::EndDisabled();

                ImGui::PopID();
            }
        }
        ImGui::EndTable();
    }
}

void RttiPanel::render_orphan_vtables_tab(const peelf::RttiReport& report) {
    if (report.orphan_vtables.empty()) {
        return;
    }
    if (selected_orphan_index_ >= report.orphan_vtables.size()) {
        selected_orphan_index_ = 0u;
    }

    const float avail_height = ImGui::GetContentRegionAvail().y;
    const float top_height = std::max(110.0f, avail_height * 0.34f);

    if (ImGui::BeginChild("##rtti_orphan_list", ImVec2(0.0f, top_height), true)) {
        constexpr ImGuiTableFlags kFlags =
            ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable |
            ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingStretchProp;
        if (ImGui::BeginTable("##rtti_orphan_table", 4, kFlags)) {
            ImGui::TableSetupScrollFreeze(0, 1);
            ImGui::TableSetupColumn("#", ImGuiTableColumnFlags_WidthFixed, 42.0f);
            ImGui::TableSetupColumn("VTable VA", ImGuiTableColumnFlags_WidthFixed, 120.0f);
            ImGui::TableSetupColumn("offset_to_top", ImGuiTableColumnFlags_WidthFixed, 108.0f);
            ImGui::TableSetupColumn("Slots", ImGuiTableColumnFlags_WidthStretch, 1.0f);
            ImGui::TableHeadersRow();

            ImGuiListClipper clipper;
            const int count = static_cast<int>(
                (std::min)(report.orphan_vtables.size(),
                           static_cast<std::size_t>((std::numeric_limits<int>::max)())));
            clipper.Begin(count);
            while (clipper.Step()) {
                for (int r = clipper.DisplayStart; r < clipper.DisplayEnd; ++r) {
                    const auto idx = static_cast<std::size_t>(r);
                    const peelf::RecoveredVtable& vt = report.orphan_vtables[idx];
                    const bool is_sel = (idx == selected_orphan_index_);

                    ImGui::TableNextRow();
                    ImGui::PushID(r);

                    ImGui::TableSetColumnIndex(0);
                    const std::string idx_s = std::format("{}", idx);
                    if (ImGui::Selectable(idx_s.c_str(),
                                          is_sel,
                                          ImGuiSelectableFlags_SpanAllColumns |
                                              ImGuiSelectableFlags_AllowOverlap)) {
                        selected_orphan_index_ = idx;
                    }

                    ImGui::TableSetColumnIndex(1);
                    const std::string va_s = std::format("0x{:X}", vt.vtable_va);
                    ImGui::TextUnformatted(va_s.c_str());

                    ImGui::TableSetColumnIndex(2);
                    const std::string off_s = std::format("{:+d}", vt.offset_to_top);
                    ImGui::TextUnformatted(off_s.c_str());

                    ImGui::TableSetColumnIndex(3);
                    ImGui::Text("%zu", vt.slots.size());

                    ImGui::PopID();
                }
            }
            ImGui::EndTable();
        }
    }
    ImGui::EndChild();

    const peelf::RecoveredVtable& sel_vt = report.orphan_vtables[selected_orphan_index_];
    const std::string orphan_struct = std::format("Orphan_0x{:X}::vftable", sel_vt.vtable_va);
    if (ImGui::BeginChild("##rtti_orphan_slots", ImVec2(0.0f, 0.0f), true)) {
        render_vtable_slots_table(sel_vt, orphan_struct, "##rtti_orphan_vtable_slots");
    }
    ImGui::EndChild();
}

} // namespace viewer
