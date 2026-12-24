#pragma once

#include <iosfwd>
#include <optional>
#include <span>
#include <string_view>

namespace viewer {

int run_process_cli(std::span<const std::string_view> args, std::istream& input,
                    std::ostream& output, std::ostream& errors);

/// Handles `--help` / `-h`, `--version` / `-V`, and `--headless` CLI invocations for `peelf_viewer`.
/// Supports `--headless <binary> --script <file.lua>` (with `--slice`,
/// `--script-allow-mutations`, `--allow-modified-binary`, `--output-binary`,
/// `--project`, `--script-max-instructions`, `--script-timeout-ms`,
/// `--format text|json`, `--output`) and delegates standard headless
/// static/security inspection to `peelf::try_run_headless_or_help_cli`.
[[nodiscard]] std::optional<int> try_run_headless_or_help_cli(
    std::span<const std::string_view> args,
    std::ostream& stdout_stream,
    std::ostream& stderr_stream);

} // namespace viewer
