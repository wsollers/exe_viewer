#include <peelf/gui/panels/ui_panels_autostart.hpp>

#include <peelf/application/operations/monitor/problem.hpp>
#include <peelf/monitoring/query.hpp>

#include <imgui.h>

#include <algorithm>
#include <numeric>
#include <utility>

namespace viewer {
namespace {

using peelf::monitoring::printable;

constexpr ImGuiTableFlags kTableFlags = ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg |
                                        ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY |
                                        ImGuiTableFlags_ScrollX | ImGuiTableFlags_Hideable |
                                        ImGuiTableFlags_Reorderable | ImGuiTableFlags_Sortable;
// Readable on the light and the dark theme.
constexpr ImVec4 kWarning{0.80F, 0.45F, 0.05F, 1.0F};

void text(const std::string& value) {
    ImGui::TextUnformatted(value.data(), value.data() + value.size());
}

/// What a person would want to look at first.
[[nodiscard]] bool stands_out(const peelf::AutostartEntry& entry) {
    using enum peelf::ProgramTrust;
    return entry.trust == Invalid || entry.trust == Untrusted || entry.trust == Unsigned ||
           entry.trust == Unpackaged || entry.file == peelf::AutostartEntry::File::Missing;
}

} // namespace

AutostartPanel::AutostartPanel(SourceRef source, Open open_program)
    : UiPanel("Autostart"), source_(std::move(source)), open_program_(std::move(open_program)) {}

void AutostartPanel::read() {
    problem_.clear();
    list_.start([source = source_](std::stop_token stop) {
        return source->autostarts({}, std::move(stop));
    });
    update_rows();
}

void AutostartPanel::update_rows() {
    rows_.clear();
    selected_.reset();
    if (const auto& result = list_.result(); result && *result) {
        std::ranges::copy_if((*result)->rows, std::back_inserter(rows_),
                             [&](const auto& row) { return matches(row, filter_); });
    }
    const auto unsorted = monitor::make_autostart_table(rows_, true);
    std::vector<std::size_t> order(rows_.size());
    std::iota(order.begin(), order.end(), std::size_t{0});
    std::ranges::stable_sort(order, [&](std::size_t a, std::size_t b) {
        const auto& left = unsorted.rows[sort_descending_ ? b : a][sort_column_];
        const auto& right = unsorted.rows[sort_descending_ ? a : b][sort_column_];
        return left < right;
    });
    std::vector<peelf::AutostartEntry> sorted;
    sorted.reserve(rows_.size());
    for (const auto at : order) {
        sorted.push_back(std::move(rows_[at]));
    }
    rows_ = std::move(sorted);
    table_ = monitor::make_autostart_table(rows_, true);
}

void AutostartPanel::draw_controls() {
    if (ImGui::Button("Read again")) {
        read();
    }
    ImGui::SameLine();
    ImGui::SetNextItemWidth(130.0F);
    bool changed = ImGui::Combo("##kind", &kind_,
                                "All kinds\0startup\0service\0driver\0task\0library\0system\0");
    ImGui::SameLine();
    ImGui::SetNextItemWidth(260.0F);
    changed = ImGui::InputTextWithHint("##text", "Name, program, publisher or location",
                                       text_.data(), text_.size()) ||
              changed;
    ImGui::SameLine();
    changed = ImGui::Checkbox("Hide system entries", &filter_.third_party) || changed;
    if (ImGui::IsItemHovered()) {
        ImGui::SetTooltip("Hides programs that Microsoft signed, or on Linux entries whose files\n"
                          "belong to installed packages. A shell or script host always stays.");
    }
    if (changed) {
        filter_.text = text_.data();
        filter_.kinds = kind_ == 0 ? peelf::kAllAutostarts : 1U << (kind_ - 1);
        update_rows();
    }
}

void AutostartPanel::draw_table() {
    const float below = ImGui::GetTextLineHeightWithSpacing() * 6.0F;
    const float height = std::max(ImGui::GetContentRegionAvail().y - below, 120.0F);
    if (!ImGui::BeginTable("##autostarts", static_cast<int>(table_.columns.size()), kTableFlags,
                           ImVec2(0.0F, height))) {
        return;
    }
    for (const auto column : table_.columns) {
        ImGui::TableSetupColumn(std::string{column}.c_str());
    }
    ImGui::TableSetupScrollFreeze(0, 1);
    ImGui::TableHeadersRow();
    if (auto* sort = ImGui::TableGetSortSpecs(); sort != nullptr && sort->SpecsDirty) {
        sort->SpecsDirty = false;
        if (sort->SpecsCount > 0) {
            sort_column_ = static_cast<std::size_t>(sort->Specs[0].ColumnIndex);
            sort_descending_ = sort->Specs[0].SortDirection == ImGuiSortDirection_Descending;
            update_rows();
        }
    }
    ImGuiListClipper clipper;
    clipper.Begin(static_cast<int>(rows_.size()));
    while (clipper.Step()) {
        for (int index = clipper.DisplayStart; index < clipper.DisplayEnd; ++index) {
            const auto at = static_cast<std::size_t>(index);
            const auto& entry = rows_[at];
            ImGui::TableNextRow();
            ImGui::PushID(index);
            const bool marked = stands_out(entry);
            if (marked) {
                ImGui::PushStyleColor(ImGuiCol_Text, kWarning);
            } else if (!entry.enabled) {
                ImGui::PushStyleColor(ImGuiCol_Text,
                                      ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled));
            }
            for (std::size_t i = 0; i < table_.columns.size(); ++i) {
                ImGui::TableNextColumn();
                if (i == 0) {
                    if (ImGui::Selectable("##entry", selected_ == at,
                                          ImGuiSelectableFlags_SpanAllColumns |
                                              ImGuiSelectableFlags_AllowDoubleClick)) {
                        selected_ = at;
                        problem_.clear();
                        if (ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left) &&
                            monitor::can_open(entry)) {
                            open_program_(entry.program);
                        }
                    }
                    ImGui::SameLine();
                }
                text(printable(table_.rows[at][i]));
            }
            if (marked || !entry.enabled) {
                ImGui::PopStyleColor();
            }
            ImGui::PopID();
        }
    }
    ImGui::EndTable();
}

void AutostartPanel::draw_selection() {
    if (!selected_ || *selected_ >= rows_.size()) {
        ImGui::TextDisabled(
            "Select an entry for its command. Double-click to take its program apart.");
        return;
    }
    const auto& entry = rows_[*selected_];
    ImGui::BeginDisabled(!monitor::can_open(entry));
    if (ImGui::Button("Open in viewer")) {
        problem_.clear();
        open_program_(entry.program);
    }
    ImGui::EndDisabled();
    ImGui::SameLine();
    if (ImGui::Button("Copy command")) {
        ImGui::SetClipboardText(entry.command.c_str());
    }
    ImGui::SameLine();
    if (ImGui::Button("Copy location")) {
        ImGui::SetClipboardText(entry.location.c_str());
    }
    ImGui::SameLine();
    text(printable(entry.title.empty() ? entry.name : entry.title));
    if (!problem_.empty()) {
        ImGui::TextColored(kWarning, "%s", problem_.c_str());
    }
    text("Runs: " + printable(entry.command));
    if (!entry.program.empty()) {
        text("Program: " + printable(entry.program));
    }
    text("Set in: " + printable(entry.location) +
         (entry.account.empty() ? "" : "    Account: " + printable(entry.account)));
}

void AutostartPanel::draw_contents() {
    if (!list_.running() && !list_.result()) {
        read();
    }
    if (list_.poll()) {
        update_rows();
    }
    draw_controls();
    if (list_.running()) {
        ImGui::TextDisabled("Reading and checking signatures...");
        return;
    }
    const auto& result = *list_.result();
    if (!result) {
        ImGui::TextColored(kWarning, "%s", monitor::problem_text(result.error()).c_str());
        return;
    }
    text(monitor::autostart_summary(rows_));
    if (const auto gaps = monitor::autostart_gaps(*result); !gaps.empty()) {
        ImGui::PushStyleColor(ImGuiCol_Text, kWarning);
        ImGui::TextWrapped("%s", printable(gaps).c_str());
        ImGui::PopStyleColor();
    }
    draw_table();
    draw_selection();
}

} // namespace viewer
