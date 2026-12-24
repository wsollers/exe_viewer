#pragma once

#include <peelf/application/operations/monitor/catalog.hpp>
#include <peelf/application/operations/monitor/run.hpp>

#include <chrono>
#include <iosfwd>
#include <memory>
#include <stop_token>

namespace viewer::tui {

/// Runs the terminal dashboard until the person leaves or `stop` is requested. Keys come from
/// the terminal itself, so standard input stays free for a stream from another machine.
[[nodiscard]] monitor::Outcome run_monitor(
    std::shared_ptr<peelf::IFrameSource> source, monitor::Layout layout,
    std::chrono::nanoseconds interval, std::ostream& diagnostics, std::stop_token stop);

} // namespace viewer::tui
