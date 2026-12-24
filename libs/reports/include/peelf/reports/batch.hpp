#pragma once

#include <peelf/analysis/graphs/call_graph.hpp>

#include <peelf/execution/scripts/script_transaction.hpp>

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>

namespace viewer {

struct HeadlessScriptRunReport {
    std::filesystem::path binary_path{};
    std::filesystem::path script_path{};
    std::size_t selected_slice_index{0u};
    std::string selected_slice_arch{};
    bool allow_mutations{false};
    bool output_binary_written{false};
    bool project_written{false};
    peelf::ScriptExecutionResult execution{};
};

[[nodiscard]] std::string format_headless_script_report_text(
    const HeadlessScriptRunReport& report);

[[nodiscard]] std::string format_headless_script_report_json(
    const HeadlessScriptRunReport& report);

enum class HeadlessGraphKind : std::uint8_t {
    Entry = 0,
    Fanout,
    Cfg,
};

enum class HeadlessGraphFormat : std::uint8_t {
    Dot = 0,
    Svg,
    Png,
    Json,
};

[[nodiscard]] constexpr std::string_view to_string(HeadlessGraphKind kind) noexcept {
    switch (kind) {
        case HeadlessGraphKind::Entry:  return "entry";
        case HeadlessGraphKind::Fanout: return "fanout";
        case HeadlessGraphKind::Cfg:    return "cfg";
    }
    return "entry";
}

[[nodiscard]] constexpr std::string_view to_string(HeadlessGraphFormat format) noexcept {
    switch (format) {
        case HeadlessGraphFormat::Dot:  return "dot";
        case HeadlessGraphFormat::Svg:  return "svg";
        case HeadlessGraphFormat::Png:  return "png";
        case HeadlessGraphFormat::Json: return "json";
    }
    return "dot";
}

struct HeadlessGraphRunReport {
    HeadlessGraphKind kind{HeadlessGraphKind::Entry};
    std::string root{};
    CallGraph graph{};
};

[[nodiscard]] std::string format_headless_graph_json(
    HeadlessGraphKind kind,
    std::string_view root,
    const CallGraph& graph);

void append_headless_graph_json_object(
    std::string& out,
    HeadlessGraphKind kind,
    std::string_view root,
    const CallGraph& graph,
    std::string_view base_indent);

} // namespace viewer
