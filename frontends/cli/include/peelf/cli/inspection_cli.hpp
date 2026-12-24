#pragma once

#include <iosfwd>
#include <optional>
#include <span>
#include <string_view>

namespace peelf {

/// Parses `argv` (excluding `argv[0]`) and executes `--headless` / `--help` workflows.
/// Returns `std::nullopt` if neither `--headless` nor `--help` was requested (meaning
/// `peelf_viewer` should proceed to normal GUI startup).
/// Otherwise returns the deterministic process exit code (`0`, `1`, or `2`).
[[nodiscard]] std::optional<int> try_run_headless_or_help_cli(
    std::span<const std::string_view> args,
    std::ostream& stdout_stream,
    std::ostream& stderr_stream);

} // namespace peelf
