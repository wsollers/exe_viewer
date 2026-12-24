#include <peelf/tui/monitor_tui.hpp>

#include "terminal.hpp"

#include <peelf/application/operations/monitor/problem.hpp>
#include <peelf/tui/dashboard.hpp>

#include <chrono>
#include <format>
#include <ostream>
#include <utility>

namespace viewer::tui {

using monitor::Outcome;

Outcome run_monitor(std::shared_ptr<peelf::IFrameSource> source,
                    monitor::Layout layout, std::chrono::nanoseconds interval,
                    std::ostream& diagnostics, std::stop_token stop) {
    auto opened = Terminal::open();
    if (!opened) {
        diagnostics << "Error: " << monitor::problem_text(opened.error()) << '\n';
        return Outcome::Failed;
    }
    auto terminal = std::move(*opened);
    const auto fail = [&](const peelf::Error& error) {
        terminal.reset();  // Leave the full screen first, so that the message stays visible.
        diagnostics << "Error: " << monitor::problem_text(error) << '\n';
        return Outcome::Failed;
    };
    Dashboard dashboard{std::move(source), std::move(layout), interval};
    KeyDecoder decoder;
    Size drawn{0, 0};
    bool stale = true;
    while (!stop.stop_requested()) {
        const auto size = terminal->size();
        const bool resized = size.rows != drawn.rows || size.columns != drawn.columns;
        if (dashboard.poll() || stale || resized) {
            const auto screen = dashboard.render(size);
            std::string bytes = resized ? "\x1b[2J" : "";
            // Clear first: after a full line the cursor still stands on the last column.
            for (std::size_t i = 0; i < screen.lines.size(); ++i) {
                const bool marked = screen.highlighted == i;
                bytes += std::format("\x1b[{};1H{}\x1b[K{}{}", i + 1, marked ? "\x1b[7m" : "",
                                     screen.lines[i], marked ? "\x1b[0m" : "");
            }
            if (auto written = terminal->write(bytes); !written) {
                return fail(written.error());
            }
            drawn = size;
            stale = false;
        }
        const auto bytes = terminal->read(std::chrono::milliseconds{50});
        if (!bytes) {
            return fail(bytes.error());
        }
        for (const auto& press : bytes->empty() ? decoder.flush() : decoder.feed(*bytes)) {
            if (!dashboard.handle(press)) {
                return Outcome::Complete;
            }
            stale = true;
        }
    }
    return Outcome::Cancelled;
}

} // namespace viewer::tui
