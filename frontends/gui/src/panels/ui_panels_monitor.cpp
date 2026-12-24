#include <peelf/gui/panels/ui_panels_monitor.hpp>

#include <peelf/application/operations/monitor/detail_table.hpp>
#include <peelf/application/operations/monitor/problem.hpp>
#include <peelf/storage/paths.hpp>

#include <imgui.h>

#include <algorithm>
#include <cmath>
#include <format>
#include <utility>

namespace viewer {
namespace {

using namespace peelf::monitoring;

constexpr ImGuiTableFlags kTableFlags = ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg |
                                        ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY |
                                        ImGuiTableFlags_ScrollX | ImGuiTableFlags_Hideable |
                                        ImGuiTableFlags_Reorderable;
constexpr ImVec4 kWarning{0.95F, 0.70F, 0.30F, 1.0F};
constexpr float kPlotHeight = 90.0F;
constexpr std::array kDetailKinds{
    peelf::DetailKind::Descriptor, peelf::DetailKind::Threads,   peelf::DetailKind::MemoryTotals,
    peelf::DetailKind::Regions,    peelf::DetailKind::Objects,   peelf::DetailKind::Endpoints,
    peelf::DetailKind::Modules};

void text(const std::string& value) {
    ImGui::TextUnformatted(value.data(), value.data() + value.size());
}

void headers(std::span<const std::string_view> columns) {
    for (const auto column : columns) {
        ImGui::TableSetupColumn(std::string{column}.c_str());
    }
    ImGui::TableSetupScrollFreeze(0, 1);
    ImGui::TableHeadersRow();
}

[[nodiscard]] float table_height(std::size_t rows, std::size_t most = 12) {
    const auto shown = static_cast<float>(std::clamp<std::size_t>(rows, 1, most) + 1);
    return shown * ImGui::GetTextLineHeightWithSpacing() + 8.0F;
}

/// Draws a line that stays empty where a reading is missing.
void plot(const std::vector<SeriesPoint>& points, const FieldInfo& field) {
    double highest = field.unit == "percent" ? 100.0 : 0.0;
    for (const auto& point : points) {
        highest = std::max(highest, point.value.value_or(0.0));
    }
    const ImVec2 origin = ImGui::GetCursorScreenPos();
    const ImVec2 size{std::max(ImGui::GetContentRegionAvail().x, 50.0F), kPlotHeight};
    ImGui::InvisibleButton("##plot", size);
    auto* draw = ImGui::GetWindowDrawList();
    const ImVec2 corner{origin.x + size.x, origin.y + size.y};
    draw->AddRectFilled(origin, corner, ImGui::GetColorU32(ImGuiCol_FrameBg));
    if (points.size() < 2 || highest <= 0.0) {
        return;
    }
    const auto begin = points.front().time_ns;
    const auto span = std::max<double>(static_cast<double>(points.back().time_ns - begin), 1.0);
    const auto place = [&](const SeriesPoint& point) {
        const auto x = static_cast<double>(point.time_ns - begin) / span;
        return ImVec2{origin.x + static_cast<float>(x) * size.x,
                      corner.y - static_cast<float>(*point.value / highest) * (size.y - 4.0F)};
    };
    const auto color = ImGui::GetColorU32(ImGuiCol_PlotLines);
    for (std::size_t i = 1; i < points.size(); ++i) {
        if (points[i - 1].value && points[i].value) {
            draw->AddLine(place(points[i - 1]), place(points[i]), color, 1.5F);
        }
    }
    const auto shown = [&](std::optional<double> value) {
        return value ? display_cell(field, {.value = Value{*value},
                                             .availability = peelf::CaptureAvailability::Complete}) : std::string{"-"};
    };
    const auto scale =
        std::format("{} (top {})", shown(points.back().value), shown(highest));
    draw->AddText({origin.x + 4.0F, origin.y + 2.0F}, ImGui::GetColorU32(ImGuiCol_TextDisabled),
                  scale.c_str());
    if (ImGui::IsItemHovered()) {
        const auto x = static_cast<double>((ImGui::GetIO().MousePos.x - origin.x) / size.x);
        const auto wanted = static_cast<double>(begin) + x * span;
        const auto nearest = std::ranges::min_element(points, {}, [&](const SeriesPoint& point) {
            return std::abs(static_cast<double>(point.time_ns) - wanted);
        });
        const auto value =
            nearest->value ? shown(nearest->value)
                           : std::format("({})", peelf::to_string(nearest->reason));
        ImGui::SetTooltip("%s", value.c_str());
    }
}

} // namespace

MonitorPanel::MonitorPanel(SourceRef local, Open open_process)
    : UiPanel("System Monitor"), local_(std::move(local)),
      open_process_(std::move(open_process)) {}

void MonitorPanel::report(const peelf::Result<void>& result) {
    problem_ = result ? std::string{} : monitor::problem_text(result.error());
}

void MonitorPanel::use_layout(monitor::Layout layout) {
    session_->set_layout(std::move(layout));
    show_filter();
}

/// The text field follows the layout, which may bring its own filter.
void MonitorPanel::show_filter() {
    const auto text = monitor::filter_text(session_->layout().table.where);
    filter_.fill('\0');
    text.copy(filter_.data(), filter_.size() - 1);
}

void MonitorPanel::open(Choice choice) {
    auto source = [&]() -> peelf::Result<SourceRef> {
        switch (choice) {
        case Choice::Recording:
            return monitor::open_source(
                monitor::RecordedSource{peelf::storage::selected_path(recording_path_.data()),
                                        ReplaySource::Pace::Recorded});
        case Choice::StandardInput:
            return monitor::open_source(monitor::StandardInputSource{});
        case Choice::Local:
            break;
        }
        return local_;
    }();
    if (!source) {
        problem_ = monitor::problem_text(source.error());
        return;
    }
    problem_.clear();
    choice_ = choice;
    recorder_.reset();
    auto layout = session_ ? session_->layout() : monitor::built_in_layouts().front();
    session_ = std::make_unique<monitor::MonitorSession>(
        *source, std::move(layout), session_ ? session_->interval() : std::chrono::seconds{1},
        HistoryLimits{.max_frames = static_cast<std::size_t>(max_frames_)});
    show_filter();
    source_ = std::move(*source);
    search_ = std::make_unique<monitor::BackgroundSearch>(source_);
    replay_ = std::dynamic_pointer_cast<ReplaySource>(source_);
    if (replay_) {
        replay_->play();
    }
}

void MonitorPanel::draw_source() {
    if (ImGui::RadioButton("This machine", choice_ == Choice::Local) && choice_ != Choice::Local) {
        open(Choice::Local);
    }
    ImGui::SameLine();
    if (ImGui::RadioButton("Remote stream", choice_ == Choice::StandardInput) &&
        choice_ != Choice::StandardInput) {
        open(Choice::StandardInput);
    }
    if (ImGui::IsItemHovered()) {
        ImGui::SetTooltip("Reads the standard input of this program. Start it like this:\n"
                          "ssh HOST peelf_viewer monitor --stream | peelf_viewer");
    }
    ImGui::SameLine();
    ImGui::SetNextItemWidth(260.0F);
    const bool entered =
        ImGui::InputTextWithHint("##recording", "Recording file", recording_path_.data(),
                                 recording_path_.size(), ImGuiInputTextFlags_EnterReturnsTrue);
    ImGui::SameLine();
    if ((ImGui::Button("Open recording") || entered) && recording_path_[0] != '\0') {
        open(Choice::Recording);
    }
}

void MonitorPanel::draw_playback() {
    if (ImGui::Button("Play")) {
        replay_->play();
    }
    ImGui::SameLine();
    if (ImGui::Button("Pause")) {
        replay_->pause();
    }
    ImGui::SameLine();
    int position = static_cast<int>(replay_->position()) + 1;
    const int last = std::max(static_cast<int>(replay_->size()), 1);
    ImGui::SetNextItemWidth(-1.0F);
    if (ImGui::SliderInt("##position", &position, 1, last, "Sample %d")) {
        report(replay_->seek(static_cast<std::size_t>(std::clamp(position, 1, last) - 1)));
    }
}

void MonitorPanel::draw_recorder() {
    if (recorder_) {
        if (auto message = recorder_->finished()) {
            recorder_status_ = std::move(*message);
            recorder_.reset();
        } else if (ImGui::Button("Stop recording")) {
            recorder_->stop();
        }
    } else {
        ImGui::SetNextItemWidth(260.0F);
        ImGui::InputTextWithHint("##output", "New recording file", output_path_.data(),
                                 output_path_.size());
        ImGui::SameLine();
        ImGui::BeginDisabled(output_path_[0] == '\0');
        if (ImGui::Button("Record")) {
            recorder_status_.clear();
            recorder_ = std::make_unique<monitor::BackgroundRecorder>(
                source_, monitor::RecordTarget{.path = peelf::storage::selected_path(output_path_.data())});
        }
        ImGui::EndDisabled();
    }
    if (!recorder_status_.empty()) {
        ImGui::SameLine();
        text(printable(recorder_status_));
    }
}

void MonitorPanel::draw_layout_file() {
    ImGui::SetNextItemWidth(260.0F);
    ImGui::InputTextWithHint("##layout-file", "Layout file", layout_path_.data(),
                             layout_path_.size());
    const auto path = peelf::storage::selected_path(layout_path_.data());
    ImGui::BeginDisabled(path.empty());
    ImGui::SameLine();
    if (ImGui::Button("Save layout")) {
        report(monitor::save_layout(session_->layout(), path));
    }
    ImGui::SameLine();
    if (ImGui::Button("Load layout")) {
        if (auto layout = monitor::load_layout(path)) {
            use_layout(std::move(*layout));
            problem_.clear();
        } else {
            problem_ = monitor::problem_text(layout.error());
        }
    }
    ImGui::EndDisabled();
}

void MonitorPanel::draw_view_controls() {
    ImGui::SetNextItemWidth(130.0F);
    if (ImGui::BeginCombo("Layout", session_->layout().name.c_str())) {
        for (const auto& layout : monitor::built_in_layouts()) {
            if (ImGui::Selectable(layout.name.c_str(), layout.name == session_->layout().name)) {
                use_layout(layout);
            }
        }
        ImGui::EndCombo();
    }
    ImGui::SameLine();
    if (ImGui::BeginCombo("Widgets", nullptr, ImGuiComboFlags_NoPreview)) {
        for (const auto& widget : monitor::widget_catalog()) {
            auto layout = session_->layout();
            bool on = std::ranges::contains(layout.widgets, widget.id);
            if (ImGui::Checkbox(std::string{widget.title}.c_str(), &on)) {
                if (on) {
                    layout.widgets.emplace_back(widget.id);
                } else {
                    std::erase(layout.widgets, widget.id);
                }
                use_layout(std::move(layout));
            }
        }
        ImGui::EndCombo();
    }
    ImGui::SameLine();
    bool held = session_->held();
    if (ImGui::Checkbox("Hold", &held)) {
        session_->hold(held);
    }
    ImGui::SameLine();
    if (ImGui::ArrowButton("##older", ImGuiDir_Left)) {
        session_->step(-1);
    }
    ImGui::SameLine();
    if (ImGui::ArrowButton("##newer", ImGuiDir_Right)) {
        session_->step(1);
    }
    ImGui::SameLine();
    if (ImGui::Button(session_->pinned() ? "Unpin" : "Pin")) {
        session_->pinned() ? session_->unpin() : session_->pin();
    }
    if (ImGui::IsItemHovered()) {
        ImGui::SetTooltip("Marks this moment. The growth widget compares with it.");
    }
    ImGui::SameLine();
    ImGui::SetNextItemWidth(220.0F);
    ImGui::InputTextWithHint("##filter", "Name, PID or rss_bytes>1000000", filter_.data(),
                             filter_.size());
    if (ImGui::IsItemDeactivatedAfterEdit()) {
        report(session_->set_filter(filter_.data()));
    }
    ImGui::SameLine();
    ImGui::SetNextItemWidth(100.0F);
    const auto group = session_->layout().table.group_by;
    if (ImGui::BeginCombo("Group", group ? group->c_str() : "none")) {
        if (ImGui::Selectable("none", !group)) {
            report(session_->set_group(std::nullopt));
        }
        for (const auto& field : field_catalog()) {
            const std::string name{field.name};
            if (field.scope == FieldScope::Process && field.groupable &&
                ImGui::Selectable(name.c_str(), group == name)) {
                report(session_->set_group(name));
            }
        }
        ImGui::EndCombo();
    }
    ImGui::SameLine();
    bool tree = session_->layout().table.tree;
    ImGui::BeginDisabled(group.has_value());
    if (ImGui::Checkbox("Tree", &tree)) {
        session_->set_tree(tree);
    }
    ImGui::EndDisabled();
}

void MonitorPanel::draw_search() {
    if (std::exchange(focus_search_, false)) {
        ImGui::SetKeyboardFocusHere();
    }
    ImGui::SetNextItemWidth(360.0F);
    const bool entered = ImGui::InputTextWithHint(
        "##who", "Who uses this file, folder or :port", search_text_.data(), search_text_.size(),
        ImGuiInputTextFlags_EnterReturnsTrue);
    if (ImGui::IsItemHovered() && !search_->result()) {
        ImGui::SetTooltip("A path      a file, or a folder with everything below it\n"
                          ":8080       a port of this machine\n"
                          "remote:443  a port on the other side\n"
                          "listening   everything that waits for connections\n"
                          "Other text  part of a file name, address or registry key");
    }
    ImGui::SameLine();
    if ((ImGui::Button("Find users") || entered) && search_text_[0] != '\0') {
        search_row_.reset();
        search_->start(monitor::parse_resource_target(search_text_.data()));
    }
    if (search_->running() || search_->result()) {
        ImGui::SameLine();
        if (ImGui::Button("Clear")) {
            search_->clear();
        }
    }
}

void MonitorPanel::draw_search_results() {
    search_->poll();
    if (search_->running()) {
        ImGui::TextDisabled("Searching all processes...");
        return;
    }
    const auto& result = search_->result();
    if (!result) {
        return;
    }
    if (!*result) {
        ImGui::TextColored(kWarning, "%s", monitor::problem_text(result->error()).c_str());
        return;
    }
    const auto& uses = **result;
    text(monitor::found_text(uses));
    if (const auto gap = monitor::gap_text(uses); !gap.empty()) {
        ImGui::PushStyleColor(ImGuiCol_Text, kWarning);
        ImGui::TextWrapped("%s", gap.c_str());
        ImGui::PopStyleColor();
    }
    const auto table = monitor::make_use_table(uses, true);
    if (table.rows.empty() ||
        !ImGui::BeginTable("##uses", static_cast<int>(table.columns.size()), kTableFlags,
                           ImVec2(0.0F, table_height(table.rows.size())))) {
        return;
    }
    headers(table.columns);
    ImGuiListClipper clipper;
    clipper.Begin(static_cast<int>(table.rows.size()));
    while (clipper.Step()) {
        for (int index = clipper.DisplayStart; index < clipper.DisplayEnd; ++index) {
            const auto at = static_cast<std::size_t>(index);
            const auto& use = uses.rows[at];
            ImGui::TableNextRow();
            ImGui::PushID(index);
            for (std::size_t i = 0; i < table.columns.size(); ++i) {
                ImGui::TableNextColumn();
                if (i == 0) {
                    if (ImGui::Selectable("##use", search_row_ == at,
                                          ImGuiSelectableFlags_SpanAllColumns)) {
                        search_row_ = at;
                        if (use.holder == peelf::ResourceUse::Holder::Known && use.creation) {
                            session_->select(peelf::InstanceInScope{use.pid, *use.creation});
                        }
                    }
                    ImGui::SameLine();
                }
                text(printable(table.rows[at][i]));
            }
            ImGui::PopID();
        }
    }
    ImGui::EndTable();
}

void MonitorPanel::draw_rows(const char* id, const QueryResult& result, bool main_table) {
    if (result.columns.empty()) {
        return;
    }
    const auto extra = result.grouped ? 1 : 0;
    const auto columns = static_cast<int>(result.columns.size()) + extra;
    auto flags = kTableFlags;
    if (main_table) {
        flags |= ImGuiTableFlags_Sortable | ImGuiTableFlags_SortTristate;
    }
    const auto height = table_height(result.rows.size(), main_table ? 14 : 12);
    if (!ImGui::BeginTable(id, columns, flags, ImVec2(0.0F, height))) {
        return;
    }
    if (result.grouped) {
        ImGui::TableSetupColumn("Members", ImGuiTableColumnFlags_NoSort);
    }
    for (std::size_t i = 0; i < result.columns.size(); ++i) {
        ImGui::TableSetupColumn(std::string{result.columns[i]->title}.c_str(),
                                ImGuiTableColumnFlags_PreferSortDescending, 0.0F,
                                static_cast<ImGuiID>(i));
    }
    ImGui::TableSetupScrollFreeze(0, 1);
    ImGui::TableHeadersRow();
    ImGuiListClipper clipper;
    clipper.Begin(static_cast<int>(result.rows.size()));
    while (clipper.Step()) {
        for (int index = clipper.DisplayStart; index < clipper.DisplayEnd; ++index) {
            const auto& row = result.rows[static_cast<std::size_t>(index)];
            ImGui::TableNextRow();
            ImGui::PushID(index);
            if (result.grouped) {
                ImGui::TableNextColumn();
                text(std::to_string(row.members));
            }
            for (std::size_t i = 0; i < row.cells.size(); ++i) {
                ImGui::TableNextColumn();
                auto shown = display_cell(*result.columns[i], row.cells[i]);
                if (result.grouped && row.cells[i].value && row.known[i] < row.members) {
                    shown += std::format(" ({} of {})", row.known[i], row.members);
                }
                if (result.columns[i]->name == "name" && row.depth > 0) {
                    shown.insert(0, std::string(std::min(row.depth, 12U) * std::size_t{2}, ' '));
                }
                if (i == 0 && row.instance) {
                    if (ImGui::Selectable("##row", session_->selected() == row.instance,
                                          ImGuiSelectableFlags_SpanAllColumns)) {
                        session_->select(row.instance);
                    }
                    ImGui::SameLine();
                }
                if (row.cells[i].value) {
                    text(shown);
                } else {
                    ImGui::TextDisabled("%s", shown.c_str());
                }
            }
            ImGui::PopID();
        }
    }
    // The result above belongs to the session, so change its query only after the last use.
    auto* specs = main_table ? ImGui::TableGetSortSpecs() : nullptr;
    std::optional<std::pair<std::string, bool>> sort;
    if (specs != nullptr && specs->SpecsDirty && specs->SpecsCount > 0) {
        const auto column = static_cast<std::size_t>(specs->Specs[0].ColumnUserID);
        if (column < result.columns.size()) {
            sort.emplace(std::string{result.columns[column]->name},
                         specs->Specs[0].SortDirection == ImGuiSortDirection_Descending);
        }
        specs->SpecsDirty = false;
    }
    ImGui::EndTable();
    if (sort) {
        report(session_->set_sort(std::move(sort->first), sort->second));
    }
}

void MonitorPanel::draw_trend(const monitor::Widget& widget) {
    for (const auto metric : widget.metrics) {
        const auto* field = find_field(metric, FieldScope::Host);
        const auto points = session_->history().series(metric);
        if (field == nullptr || !points) {
            continue;
        }
        ImGui::PushID(metric.data());
        if (widget.metrics.size() > 1) {
            text(std::string{field->title});
        }
        plot(*points, *field);
        ImGui::PopID();
    }
}

void MonitorPanel::draw_churn() {
    const auto rows = session_->churn(200);
    if (!rows) {
        ImGui::TextDisabled("%s", monitor::problem_text(rows.error()).c_str());
        return;
    }
    constexpr std::array<std::string_view, 3> kColumns{"Change", "Name", "PID"};
    if (!ImGui::BeginTable("##churn", static_cast<int>(kColumns.size()), kTableFlags,
                           ImVec2(0.0F, table_height(rows->size())))) {
        return;
    }
    headers(kColumns);
    for (const auto& row : *rows) {
        ImGui::TableNextRow();
        for (const auto& cell : {std::string{row.started ? "Started" : "Ended"},
                                 printable(row.name), std::to_string(row.instance.pid)}) {
            ImGui::TableNextColumn();
            text(cell);
        }
    }
    ImGui::EndTable();
}

void MonitorPanel::draw_growth(const monitor::Widget& widget) {
    const auto rows = session_->growth(widget.metrics.front(), 20);
    if (!rows) {
        ImGui::TextDisabled("%s", monitor::problem_text(rows.error()).c_str());
        return;
    }
    const auto* field = find_field(widget.metrics.front(), FieldScope::Process);
    constexpr std::array<std::string_view, 5> kColumns{"Name", "PID", "Change", "Before", "Now"};
    if (field == nullptr || !ImGui::BeginTable("##growth", static_cast<int>(kColumns.size()),
                                               kTableFlags, ImVec2(0.0F, table_height(rows->size())))) {
        return;
    }
    headers(kColumns);
    const auto show = [&](std::uint64_t value) {
        return display_cell(*field, {.value = value,
                                     .reason = peelf::ReadingReason::None});
    };
    for (const auto& row : *rows) {
        const auto amount = row.change < 0 ? row.before - row.after : row.after - row.before;
        ImGui::TableNextRow();
        for (const auto& cell : {printable(row.name), std::to_string(row.instance.pid),
                                 (row.change < 0 ? "-" : "+") + show(amount), show(row.before),
                                 show(row.after)}) {
            ImGui::TableNextColumn();
            text(cell);
        }
    }
    ImGui::EndTable();
}

void MonitorPanel::draw_detail(peelf::DetailKind kind) {
    if (!session_->selected()) {
        ImGui::TextDisabled("Select a process to see this.");
        return;
    }
    if (session_->detail_kind() != kind) {
        if (ImGui::Button("Show for the selected process")) {
            session_->request_detail(kind);
        }
        return;
    }
    if (!session_->detail()) {
        ImGui::TextDisabled("Reading...");
        return;
    }
    const auto table = monitor::make_detail_table(*session_->detail());
    if (const auto missing = monitor::missing_text(table); !missing.empty()) {
        ImGui::TextColored(kWarning, "%s", missing.c_str());
    }
    if (ImGui::SmallButton("Read again")) {
        session_->request_detail(kind);
    }
    if (table.columns.empty() ||
        !ImGui::BeginTable("##detail", static_cast<int>(table.columns.size()), kTableFlags,
                           ImVec2(0.0F, table_height(table.rows.size())))) {
        return;
    }
    headers(table.columns);
    ImGuiListClipper clipper;
    clipper.Begin(static_cast<int>(table.rows.size()));
    while (clipper.Step()) {
        for (int index = clipper.DisplayStart; index < clipper.DisplayEnd; ++index) {
            ImGui::TableNextRow();
            for (const auto& cell : table.rows[static_cast<std::size_t>(index)]) {
                ImGui::TableNextColumn();
                text(printable(cell));
            }
        }
    }
    ImGui::EndTable();
}

void MonitorPanel::draw_widget(const monitor::Widget& widget) {
    if (!ImGui::CollapsingHeader(std::string{widget.title}.c_str(),
                                 ImGuiTreeNodeFlags_DefaultOpen)) {
        return;
    }
    ImGui::PushID(widget.id.data());
    if (widget.id == "processes") {
        if (const auto& rows = session_->table()) {
            draw_rows("##processes", *rows, true);
        } else {
            ImGui::TextDisabled("%s", monitor::problem_text(rows.error()).c_str());
        }
        ImGui::PopID();
        return;
    }
    switch (widget.kind) {
    case monitor::WidgetKind::Growth:
        draw_growth(widget);
        break;
    case monitor::WidgetKind::Churn:
        draw_churn();
        break;
    case monitor::WidgetKind::Detail:
        draw_detail(widget.detail);
        break;
    case monitor::WidgetKind::Trend:
        draw_trend(widget);
        [[fallthrough]];
    case monitor::WidgetKind::Rank:
        if (const auto rows = session_->run(widget.query)) {
            draw_rows("##rows", *rows, false);
        } else {
            ImGui::TextDisabled("%s", monitor::problem_text(rows.error()).c_str());
        }
        break;
    }
    ImGui::PopID();
}

void MonitorPanel::draw_actions() {
    struct Action {
        const char* label;
        const char* hint;
        MonitorDestination destination;
    };
    constexpr std::array<Action, 6> kActions{{
        {"Inspect", "Attach read-only and show handles, heaps and environment",
         MonitorDestination::Inspector},
        {"Memory map", "Attach read-only and show its memory", MonitorDestination::MemoryMap},
        {"Threads", "Attach read-only and show threads and stacks", MonitorDestination::Threads},
        {"Modules", "Attach read-only and show its modules", MonitorDestination::Modules},
        {"Program file", "Open the program file for analysis", MonitorDestination::ProgramFile},
        {"Debug", "Attach the debugger. This stops the process.", MonitorDestination::Debugger},
    }};
    const peelf::ProcessInstanceKey process{session_->shown()->counters.scope,
                                            *session_->selected()};
    for (const auto& action : kActions) {
        ImGui::SameLine();
        if (ImGui::Button(action.label)) {
            open_process_(process, action.destination);
        }
        if (ImGui::IsItemHovered()) {
            ImGui::SetTooltip("%s", action.hint);
        }
    }
}

void MonitorPanel::draw_sampling() {
    constexpr std::array<std::pair<const char*, int>, 6> kIntervals{{
        {"250 ms", 250}, {"500 ms", 500}, {"1 s", 1'000}, {"2 s", 2'000}, {"5 s", 5'000},
        {"10 s", 10'000}}};
    const auto now =
        std::chrono::duration_cast<std::chrono::milliseconds>(session_->interval()).count();
    const auto shown = std::format("{} ms", now);
    ImGui::BeginDisabled(choice_ != Choice::Local);  // Other sources come with their own interval.
    ImGui::SetNextItemWidth(110.0F);
    if (ImGui::BeginCombo("Interval", shown.c_str())) {
        for (const auto& [label, milliseconds] : kIntervals) {
            if (ImGui::Selectable(label, milliseconds == now)) {
                session_->set_interval(std::chrono::milliseconds{milliseconds});
            }
        }
        ImGui::EndCombo();
    }
    ImGui::EndDisabled();
    ImGui::SameLine();
    ImGui::SetNextItemWidth(140.0F);
    ImGui::InputInt("Samples to keep", &max_frames_, 60, 600);
    if (ImGui::IsItemDeactivatedAfterEdit()) {
        max_frames_ = std::clamp(max_frames_, 2, 86'400);
        session_->set_retention({.max_frames = static_cast<std::size_t>(max_frames_)});
    }
}

void MonitorPanel::draw_selection() {
    const auto frame = session_->shown();
    if (!session_->selected() || !frame ||
        !ImGui::CollapsingHeader("Selected process", ImGuiTreeNodeFlags_DefaultOpen)) {
        return;
    }
    ImGui::PushID("selection");
    text(std::format("PID {}", session_->selected()->pid));
    if (choice_ == Choice::Local) {
        draw_actions();
    }
    for (const std::string_view name : {"host_cpu_percent", "rss_bytes"}) {
        const auto* field = find_field(name, FieldScope::Process);
        if (const auto points = session_->history().series(name, session_->selected());
            points && field) {
            ImGui::PushID(name.data());
            text(std::string{field->title});
            plot(*points, *field);
            ImGui::PopID();
        }
    }
    ImGui::SetNextItemWidth(160.0F);
    const auto kind = kDetailKinds[static_cast<std::size_t>(detail_kind_)];
    if (ImGui::BeginCombo("Details", std::string{peelf::to_string(kind)}.c_str())) {
        for (std::size_t i = 0; i < kDetailKinds.size(); ++i) {
            if (ImGui::Selectable(std::string{peelf::to_string(kDetailKinds[i])}.c_str(),
                                  kDetailKinds[i] == kind)) {
                detail_kind_ = static_cast<int>(i);
                session_->request_detail(kDetailKinds[i]);
            }
        }
        ImGui::EndCombo();
    }
    draw_detail(kDetailKinds[static_cast<std::size_t>(detail_kind_)]);
    ImGui::PopID();
}

void MonitorPanel::draw_contents() {
    // Collection starts when the panel is first shown.
    if (!session_ && problem_.empty()) {
        open(Choice::Local);
    }
    draw_source();
    if (!problem_.empty()) {
        ImGui::TextColored(kWarning, "%s", printable(problem_).c_str());
    }
    if (!session_) {
        return;
    }
    session_->poll();
    if (replay_) {
        draw_playback();
    }
    draw_search();
    draw_view_controls();
    if (ImGui::TreeNode("Sampling, recording and layout files")) {
        draw_sampling();
        draw_recorder();
        draw_layout_file();
        ImGui::TreePop();
    }
    const auto status = session_->status();
    const auto frame = session_->shown();
    text(std::format("{}: {}{}{}", printable(status.label),
                     frame ? std::format("sample {}", frame->sequence) : "waiting for a sample",
                     session_->held() ? ", held" : "", status.finished ? ", ended" : ""));
    if (const auto problem = session_->problem()) {
        ImGui::TextColored(kWarning, "The data may be out of date: %s",
                           monitor::problem_text(*problem).c_str());
    }
    if (!ImGui::BeginChild("##widgets")) {
        ImGui::EndChild();
        return;
    }
    draw_search_results();
    const auto widgets = session_->layout().widgets;
    for (const auto& id : widgets) {
        if (const auto* widget = monitor::find_widget(id)) {
            draw_widget(*widget);
        }
    }
    draw_selection();
    ImGui::EndChild();
}

} // namespace viewer
