#pragma once

#include <iosfwd>
#include <optional>
#include <span>
#include <stop_token>
#include <string_view>

namespace viewer {

/// Runs `ps`, `top`, `monitor`, `who` or `autostart`. Returns nothing when the first argument is
/// another command. Results go to `out`, messages to `diagnostics`, and the exit code is a
/// `monitor::Outcome`.
[[nodiscard]] std::optional<int> try_run_monitor_cli(std::span<const std::string_view> args,
                                                     std::ostream& out, std::ostream& diagnostics,
                                                     std::stop_token stop);

/// The same for a whole program run: Ctrl+C ends the command in an orderly way, a second one
/// ends the program, and the standard streams carry bytes unchanged.
[[nodiscard]] std::optional<int> try_run_monitor_program(std::span<const std::string_view> args);

} // namespace viewer
