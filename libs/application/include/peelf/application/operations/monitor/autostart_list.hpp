#pragma once

#include <peelf/application/operations/monitor/background_task.hpp>
#include <peelf/application/operations/monitor/detail_table.hpp>
#include <peelf/application/operations/monitor/run.hpp>
#include <peelf/monitoring/process_sampler.hpp>
#include <peelf/runtime/contracts/autostart.hpp>

#include <iosfwd>
#include <span>
#include <stop_token>
#include <string>
#include <string_view>

namespace viewer::monitor {

/// Kinds such as `service` or `task`, separated by commas.
[[nodiscard]] peelf::Result<std::uint32_t> parse_autostart_kinds(std::string_view text);

/// The same columns for every interface. `compact` keeps those that fit on a screen.
[[nodiscard]] DetailTable make_autostart_table(std::span<const peelf::AutostartEntry> rows,
                                               bool compact);
/// How many entries there are and what about them deserves a look.
[[nodiscard]] std::string autostart_summary(std::span<const peelf::AutostartEntry> rows);
/// What could not be read. Empty when the list is complete.
[[nodiscard]] std::string autostart_gaps(const peelf::Autostarts& list);
/// Whether the viewer can be asked to open the program of an entry.
[[nodiscard]] bool can_open(const peelf::AutostartEntry& entry) noexcept;

[[nodiscard]] Outcome run_autostart(peelf::IFrameSource& source,
                                    const peelf::AutostartQuery& query,
                                    peelf::monitoring::OutputFormat format, std::ostream& out,
                                    std::ostream& diagnostics, std::stop_token stop);

} // namespace viewer::monitor
