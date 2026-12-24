#pragma once

#include <peelf/application/operations/monitor/recorder.hpp>
#include <peelf/application/operations/monitor/resource_search.hpp>
#include <peelf/application/operations/monitor/session.hpp>
#include <peelf/gui/panels/ui_panel.hpp>
#include <peelf/monitoring/sources.hpp>

#include <array>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>

namespace viewer {

/// Where the monitor can take a process next. All but `ProgramFile` attach to it.
enum class MonitorDestination : std::uint8_t {
    Inspector, MemoryMap, Threads, Modules, ProgramFile, Debugger
};

/// The system monitor dashboard. It draws a MonitorSession and never reads a process itself.
class MonitorPanel : public UiPanel {
public:
    using SourceRef = std::shared_ptr<peelf::IFrameSource>;
    using Open = std::function<void(const peelf::ProcessInstanceKey&, MonitorDestination)>;

    MonitorPanel(SourceRef local, Open open_process);

    /// Puts the cursor in the field that searches for users of a file or port.
    void focus_search() noexcept { focus_search_ = true; }

protected:
    void draw_contents() override;

private:
    enum class Choice : std::uint8_t { Local, Recording, StandardInput };

    void open(Choice choice);
    void use_layout(monitor::Layout layout);
    void show_filter();
    void draw_source();
    void draw_playback();
    void draw_recorder();
    void draw_view_controls();
    void draw_search();
    void draw_search_results();
    void draw_layout_file();
    void draw_widget(const monitor::Widget& widget);
    void draw_trend(const monitor::Widget& widget);
    void draw_growth(const monitor::Widget& widget);
    void draw_churn();
    void draw_sampling();
    void draw_actions();
    void draw_detail(peelf::DetailKind kind);
    void draw_rows(const char* id, const peelf::monitoring::QueryResult& result, bool main_table);
    void draw_selection();
    void report(const peelf::Result<void>& result);

    SourceRef local_;
    Open open_process_;
    Choice choice_{Choice::Local};
    SourceRef source_{};
    std::shared_ptr<peelf::monitoring::ReplaySource> replay_{};
    std::unique_ptr<monitor::MonitorSession> session_{};
    std::unique_ptr<monitor::BackgroundSearch> search_{};
    std::array<char, 1024> search_text_{};
    std::optional<std::size_t> search_row_{};
    bool focus_search_{};
    std::string problem_{};
    std::array<char, 1024> recording_path_{};
    std::array<char, 1024> output_path_{};
    std::array<char, 1024> layout_path_{};
    std::array<char, 256> filter_{};
    int detail_kind_{};
    int max_frames_{static_cast<int>(peelf::monitoring::HistoryLimits{}.max_frames)};

    std::unique_ptr<monitor::BackgroundRecorder> recorder_{};
    std::string recorder_status_{};
};

} // namespace viewer
