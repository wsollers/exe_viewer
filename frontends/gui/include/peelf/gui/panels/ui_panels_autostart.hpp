#pragma once

#include <peelf/application/operations/monitor/autostart_list.hpp>
#include <peelf/gui/panels/ui_panel.hpp>

#include <array>
#include <cstddef>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace viewer {

/// Lists what this machine starts by itself, and opens the programs for analysis.
class AutostartPanel : public UiPanel {
  public:
    using SourceRef = std::shared_ptr<peelf::IFrameSource>;
    /// Takes the path of a program. It loads later, when no panel is being drawn.
    using Open = std::function<void(const std::string&)>;

    AutostartPanel(SourceRef source, Open open_program);

    /// Tells why a program did not open. Empty when it did.
    void report(std::string problem) { problem_ = std::move(problem); }

  protected:
    void draw_contents() override;

  private:
    void read();
    void draw_controls();
    void draw_table();
    void draw_selection();
    void update_rows();

    SourceRef source_;
    Open open_program_;
    monitor::BackgroundTask<peelf::Autostarts> list_{};
    peelf::AutostartQuery filter_{};
    std::array<char, 256> text_{};
    int kind_{}; ///< 0 for all, otherwise one more than the kind.
    std::vector<peelf::AutostartEntry> rows_{};
    monitor::DetailTable table_{};
    std::size_t sort_column_{};
    bool sort_descending_{};
    std::optional<std::size_t> selected_{};
    std::string problem_{};
};

} // namespace viewer
