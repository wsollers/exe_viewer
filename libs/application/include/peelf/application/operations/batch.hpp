#pragma once

#include <peelf/reports/batch.hpp>
#include <peelf/reports/graphs/graphviz.hpp>
#include <peelf/foundation/error.hpp>

#include <cstdint>
#include <filesystem>
#include <iosfwd>
#include <optional>
#include <string>
#include <vector>

namespace viewer {

enum class HeadlessScriptOutputFormat : std::uint8_t {
    Text = 0,
    Json,
};

struct HeadlessScriptCliOptions {
    std::filesystem::path binary_path{};
    std::filesystem::path script_path{};
    std::optional<std::string> slice_selector{};
    std::optional<std::filesystem::path> output_report_path{};
    std::optional<std::filesystem::path> output_binary_path{};
    std::optional<std::filesystem::path> project_path{};
    HeadlessScriptOutputFormat format{HeadlessScriptOutputFormat::Text};
    bool allow_mutations{false};
    bool allow_modified_binary{false};
    peelf::ScriptLimits limits{};
};

[[nodiscard]] peelf::Result<HeadlessScriptRunReport> run_headless_script(
    const HeadlessScriptCliOptions& options, peelf::ScriptExecutor& execute);

struct HeadlessOptions {
    std::filesystem::path binary_path{};
    std::optional<std::string> slice_selector{};
    HeadlessGraphKind graph_kind{HeadlessGraphKind::Entry};
    std::vector<HeadlessGraphKind> graph_kinds{};
    std::optional<std::string> symbol{};
    std::vector<std::string> symbols{};
    std::optional<std::filesystem::path> symbols_file{};
    std::vector<std::filesystem::path> debug_file_paths{};
    std::size_t graph_depth{3u};
    std::size_t graph_max_nodes{64u};
    std::optional<HeadlessGraphFormat> graph_format{};
    std::optional<std::filesystem::path> output_path{};
};

[[nodiscard]] HeadlessGraphFormat resolve_headless_graph_format(
    const HeadlessOptions& options) noexcept;

[[nodiscard]] peelf::Result<HeadlessGraphRunReport> build_headless_graph(
    const HeadlessOptions& options);

[[nodiscard]] peelf::Result<void> export_headless_graph(
    const HeadlessOptions& options,
    std::ostream& stdout_stream,
    const IProcessRunner* runner_override = nullptr);

} // namespace viewer
