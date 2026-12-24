// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <peelf/application/sessions/binary_model.hpp>
#include <peelf/application/navigation/viewer_navigation.hpp>
#include <peelf/gui/panels/ui_panel.hpp>

#include <peelf/analysis/types/rtti.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

struct ImFont;

namespace viewer {

class RttiPanel final : public UiPanel {
public:
    using NavigateCodeCallback = std::function<void(std::uint64_t virtual_address, bool decompile)>;
    using NavigateHexCallback =
        std::function<void(std::optional<std::uint64_t> file_offset,
                           std::optional<std::uint64_t> virtual_address,
                           std::size_t byte_length)>;
    using InspectStructCallback =
        std::function<void(std::string_view type_name, std::uint64_t virtual_address)>;

    RttiPanel(BinaryModel& model,
              ViewerSelection& selection,
              NavigateCodeCallback on_navigate_code,
              NavigateHexCallback on_navigate_hex,
              InspectStructCallback on_inspect_struct = {});

    void set_code_font(ImFont* font) noexcept { code_font_ = font; }

protected:
    void draw_contents() override;

private:
    void sync_model_cache();
    void rebuild_filtered_classes();
    void select_class_index(std::size_t class_index);

    void render_summary_bar(const peelf::RttiReport& report);
    void render_classes_tab(const peelf::RttiReport& report);
    void render_selected_class_pane(const peelf::RttiReport& report, std::size_t class_index);
    void render_vtable_slots_table(const peelf::RecoveredVtable& vt,
                                   std::string_view vtable_struct_name,
                                   const char* table_id);
    void render_orphan_vtables_tab(const peelf::RttiReport& report);

    BinaryModel& model_;
    ViewerSelection& selection_;
    NavigateCodeCallback on_navigate_code_{};
    NavigateHexCallback on_navigate_hex_{};
    InspectStructCallback on_inspect_struct_{};
    ImFont* code_font_ = nullptr;

    const peelf::IBinaryImage* cached_image_ = nullptr;
    std::size_t cached_class_count_ = 0;
    std::size_t cached_orphan_count_ = 0;
    std::size_t cached_slot_count_ = 0;

    std::array<char, 256> filter_buf_{};
    int inheritance_filter_ = 0;
    std::vector<std::size_t> filtered_class_indices_{};
    std::size_t selected_class_index_ = 0;
    std::size_t selected_vtable_index_ = 0;
    std::size_t selected_orphan_index_ = 0;
};

} // namespace viewer
