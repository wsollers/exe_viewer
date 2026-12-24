#pragma once

#include <peelf/application/operations/monitor/autostart_list.hpp>
#include <peelf/application/operations/monitor/recorder.hpp>
#include <peelf/application/operations/monitor/resource_search.hpp>
#include <peelf/application/operations/monitor/session.hpp>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace viewer::tui {

enum class Key : std::uint8_t { Text, Up, Down, Left, Right, PageUp, PageDown, Home, End,
                                Enter, Escape, Backspace, Tab, Interrupt };

struct KeyPress {
    Key key{Key::Text};
    std::string text{};  ///< One character, for `Text` only.
    bool operator==(const KeyPress&) const = default;
};

/// Turns terminal bytes into keys. A sequence may arrive in several pieces.
class KeyDecoder {
public:
    [[nodiscard]] std::vector<KeyPress> feed(std::string_view bytes);
    /// Call when input has paused. A lone escape byte is then the Escape key.
    [[nodiscard]] std::vector<KeyPress> flush();

private:
    std::string pending_{};
};

struct Size {
    std::size_t rows{24};
    std::size_t columns{80};
};

struct Screen {
    std::vector<std::string> lines{};  ///< Printable text, never wider than the terminal.
    std::optional<std::size_t> highlighted{};
};

/// The terminal dashboard without a terminal: keys go in, lines come out.
class Dashboard {
public:
    Dashboard(std::shared_ptr<peelf::IFrameSource> source, monitor::Layout layout,
              std::chrono::nanoseconds interval);

    /// Takes over new data. Returns whether the screen should be drawn again.
    bool poll();
    /// Returns false when the person wants to leave.
    [[nodiscard]] bool handle(const KeyPress& press);
    [[nodiscard]] Screen render(Size size);
    [[nodiscard]] monitor::MonitorSession& session() noexcept { return session_; }

private:
    enum class Prompt : std::uint8_t { None, Filter, Command, Search, AutostartFilter };

    void run_command(std::string_view text);
    /// Keys while search results cover the view. Returns false for keys that mean the same as ever.
    [[nodiscard]] bool handle_results(const KeyPress& press);
    [[nodiscard]] std::vector<std::string> result_lines(std::size_t height,
                                                        std::optional<std::size_t>& highlighted);
    void read_autostarts();
    /// Picks the entries that the filter wants out of the last list.
    void filter_autostarts();
    [[nodiscard]] bool handle_autostarts(const KeyPress& press);
    [[nodiscard]] std::vector<std::string> autostart_lines(std::size_t height,
                                                           std::optional<std::size_t>& highlighted);
    void next_view();
    void next_detail();
    void next_sort(std::ptrdiff_t step);
    void report(const peelf::Result<void>& result);
    [[nodiscard]] std::vector<std::string> view_lines(std::size_t width, std::size_t height,
                                                      std::optional<std::size_t>& highlighted);
    [[nodiscard]] std::vector<std::string> detail_lines();

    std::shared_ptr<peelf::IFrameSource> source_;
    monitor::MonitorSession session_;
    std::unique_ptr<monitor::BackgroundRecorder> recorder_{};
    monitor::BackgroundSearch search_;
    std::string searched_{};  ///< What the results are for. Empty while no results are shown.
    std::size_t result_row_{};
    monitor::BackgroundTask<peelf::Autostarts> autostarts_{};
    peelf::AutostartQuery autostart_filter_{};
    std::vector<peelf::AutostartEntry> autostart_rows_{};
    std::size_t autostart_row_{};
    bool showing_autostarts_{};
    std::string view_{"processes"};
    std::size_t first_row_{};
    std::size_t page_{10};
    bool inspecting_{};
    std::size_t detail_kind_{};
    std::size_t detail_row_{};
    Prompt prompt_{Prompt::None};
    std::string input_{};
    std::string message_{};
};

} // namespace viewer::tui
