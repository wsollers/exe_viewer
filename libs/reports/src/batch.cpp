#include <peelf/storage/paths.hpp>
#include <peelf/reports/batch.hpp>
#include <peelf/foundation/format_hex.hpp>
#include <peelf/foundation/text.hpp>
#include <peelf/foundation/json.hpp>

#include <format>
#include <sstream>

namespace viewer {
using peelf::append_json_escaped;
using peelf::encode_hex_lower;

std::string format_headless_script_report_text(const HeadlessScriptRunReport& report) {
    const peelf::ScriptExecutionResult& res = report.execution;
    std::string out{};
    out.reserve(res.output.size() + 512u);

    if (!res.output.empty()) {
        out += res.output;
        if (out.back() != '\n') {
            out.push_back('\n');
        }
    }

    const std::string_view mode_str =
        !report.allow_mutations
            ? "read-only"
            : (res.committed ? "committed" : "dry-run");
    out += std::format(
        "[script] target={} slice={} ({}) status={} mode={} insns={} peak_mem_bytes={} elapsed_ms={}\n",
        peelf::storage::path_label(report.binary_path).text,
        report.selected_slice_index,
        report.selected_slice_arch,
        res.ok ? "OK" : std::string(peelf::to_string(res.error_kind)),
        mode_str,
        res.instructions_executed,
        res.peak_memory_bytes,
        res.elapsed.count());

    const auto& staged = res.staged_summary;
    if (!staged.staged_patches.empty() || !staged.staged_labels.empty() ||
        !staged.staged_comments.empty() || !staged.staged_bookmarks.empty()) {
        out += std::format(
            "[script] mutations: patches={} labels={} comments={} bookmarks={} (committed={})\n",
            staged.staged_patches.size(),
            staged.staged_labels.size(),
            staged.staged_comments.size(),
            staged.staged_bookmarks.size(),
            res.committed ? "true" : "false");
    }
    if (!res.ok && !res.error_message.empty()) {
        out += std::format("[script] error [{}]: {}\n",
                           peelf::to_string(res.error_kind),
                           res.error_message);
    }
    return out;
}

std::string format_headless_script_report_json(const HeadlessScriptRunReport& report) {
    const peelf::ScriptExecutionResult& res = report.execution;
    const peelf::ScriptExecutionSummary& staged = res.staged_summary;
    std::string out{};
    out.reserve(res.output.size() + 1024u);

    auto key = [&out](std::string_view k) {
        append_json_escaped(out, k);
        out += ": ";
    };

    out += "{\n";
    out += "  "; key("binary_path"); append_json_escaped(out, peelf::storage::path_label(report.binary_path).text); out += ",\n";
    out += "  "; key("script_path"); append_json_escaped(out, peelf::storage::path_label(report.script_path).text); out += ",\n";
    out += std::format("  \"selected_slice_index\": {},\n", report.selected_slice_index);
    out += "  "; key("selected_slice_arch"); append_json_escaped(out, report.selected_slice_arch); out += ",\n";
    out += std::format("  \"ok\": {},\n", res.ok ? "true" : "false");
    out += "  "; key("error_kind"); append_json_escaped(out, peelf::to_string(res.error_kind)); out += ",\n";
    out += "  "; key("error_message"); append_json_escaped(out, res.error_message); out += ",\n";
    out += std::format("  \"allow_mutations\": {},\n", report.allow_mutations ? "true" : "false");
    out += std::format("  \"committed\": {},\n", res.committed ? "true" : "false");
    out += std::format("  \"output_binary_written\": {},\n", report.output_binary_written ? "true" : "false");
    out += std::format("  \"project_written\": {},\n", report.project_written ? "true" : "false");
    out += "  "; key("output"); append_json_escaped(out, res.output); out += ",\n";
    out += std::format("  \"output_truncated\": {},\n", res.output_truncated ? "true" : "false");
    out += std::format("  \"instructions_executed\": {},\n", res.instructions_executed);
    out += std::format("  \"peak_memory_bytes\": {},\n", res.peak_memory_bytes);
    out += std::format("  \"elapsed_ms\": {},\n", res.elapsed.count());

    out += "  \"staged_summary\": {\n";
    out += "    \"patches\": [";
    for (std::size_t i = 0u; i < staged.staged_patches.size(); ++i) {
        const peelf::StagedBytePatch& sp = staged.staged_patches[i];
        out += (i == 0u) ? "\n" : ",\n";
        out += std::format("      {{ \"virtual_address\": {}, \"file_offset\": {}, ",
                           sp.virtual_address,
                           sp.file_offset);
        key("original_hex"); append_json_escaped(out, encode_hex_lower(sp.original_bytes)); out += ", ";
        key("patched_hex"); append_json_escaped(out, encode_hex_lower(sp.patched_bytes));
        out += " }";
    }
    if (!staged.staged_patches.empty()) out += "\n    ";
    out += "],\n";

    out += "    \"labels\": [";
    std::size_t idx = 0u;
    for (const auto& [va, maybe_lbl] : staged.staged_labels) {
        out += (idx++ == 0u) ? "\n" : ",\n";
        out += std::format("      {{ \"virtual_address\": {}, ", va);
        key("label");
        if (maybe_lbl.has_value()) {
            append_json_escaped(out, *maybe_lbl);
        } else {
            out += "null";
        }
        out += " }";
    }
    if (!staged.staged_labels.empty()) out += "\n    ";
    out += "],\n";

    out += "    \"comments\": [";
    idx = 0u;
    for (const auto& [va, maybe_cmt] : staged.staged_comments) {
        out += (idx++ == 0u) ? "\n" : ",\n";
        out += std::format("      {{ \"virtual_address\": {}, ", va);
        key("comment");
        if (maybe_cmt.has_value()) {
            append_json_escaped(out, *maybe_cmt);
        } else {
            out += "null";
        }
        out += " }";
    }
    if (!staged.staged_comments.empty()) out += "\n    ";
    out += "],\n";

    out += "    \"bookmarks\": [";
    for (std::size_t i = 0u; i < staged.staged_bookmarks.size(); ++i) {
        const peelf::ScriptBookmark& bm = staged.staged_bookmarks[i];
        out += (i == 0u) ? "\n" : ",\n";
        out += std::format("      {{ \"virtual_address\": {}, ", bm.virtual_address);
        key("label"); append_json_escaped(out, bm.label);
        out += " }";
    }
    if (!staged.staged_bookmarks.empty()) out += "\n    ";
    out += "]\n";
    out += "  }\n";
    out += "}\n";
    return out;
}

namespace {

[[nodiscard]] std::string_view node_kind_json_name(CallGraphNodeKind kind) noexcept {
    switch (kind) {
        case CallGraphNodeKind::Function:    return "function";
        case CallGraphNodeKind::BasicBlock:  return "basic_block";
        case CallGraphNodeKind::Instruction: return "instruction";
        case CallGraphNodeKind::Import:      return "import";
        case CallGraphNodeKind::External:    return "external";
        case CallGraphNodeKind::Unknown:     return "unknown";
    }
    return "unknown";
}

[[nodiscard]] std::string_view edge_kind_json_name(CallGraphEdgeKind kind) noexcept {
    switch (kind) {
        case CallGraphEdgeKind::Call:                return "call";
        case CallGraphEdgeKind::ConditionalBranch:   return "conditional_branch";
        case CallGraphEdgeKind::UnconditionalBranch: return "unconditional_branch";
        case CallGraphEdgeKind::Fallthrough:         return "fallthrough";
        case CallGraphEdgeKind::Return:              return "return";
        case CallGraphEdgeKind::DataReference:       return "data_reference";
        case CallGraphEdgeKind::Unknown:             return "unknown";
    }
    return "unknown";
}

} // namespace

void append_headless_graph_json_object(
    std::string& out,
    HeadlessGraphKind kind,
    std::string_view root,
    const CallGraph& graph,
    std::string_view base_indent) {
    auto key = [&out](std::string_view k) {
        append_json_escaped(out, k);
        out += ": ";
    };

    out += "{\n";
    out += base_indent; out += "  "; key("kind"); append_json_escaped(out, to_string(kind)); out += ",\n";
    out += base_indent; out += "  "; key("root"); append_json_escaped(out, root); out += ",\n";
    out += base_indent; out += "  "; key("graph_id"); append_json_escaped(out, graph.id); out += ",\n";
    out += base_indent; out += "  "; key("label"); append_json_escaped(out, graph.label); out += ",\n";
    out += base_indent; out += "  "; key("architecture"); append_json_escaped(out, peelf::to_string(graph.architecture)); out += ",\n";

    out += base_indent; out += "  \"nodes\": [";
    for (std::size_t i = 0u; i < graph.nodes.size(); ++i) {
        const CallGraphNode& node = graph.nodes[i];
        out += (i == 0u) ? "\n" : ",\n";
        out += base_indent; out += "    {\n";
        out += base_indent; out += "      "; key("id"); append_json_escaped(out, node.id); out += ",\n";
        out += base_indent; out += "      "; key("label"); append_json_escaped(out, node.label); out += ",\n";
        out += base_indent; out += "      "; key("kind"); append_json_escaped(out, node_kind_json_name(node.kind)); out += ",\n";
        out += base_indent; out += "      "; key("virtual_address");
        if (node.bytes.start.virtual_address.has_value()) {
            append_json_escaped(out, peelf::format_hex(*node.bytes.start.virtual_address));
        } else {
            out += "null";
        }
        out += ",\n";
        out += base_indent; out += "      "; key("file_offset");
        if (node.bytes.start.file_offset.has_value()) {
            append_json_escaped(out, peelf::format_hex(*node.bytes.start.file_offset));
        } else {
            out += "null";
        }
        out += ",\n";
        out += base_indent; out += std::format("      \"size\": {},\n", node.bytes.size);
        out += base_indent; out += "      "; key("symbol");
        if (node.symbol.has_value() && !node.symbol->name.empty()) {
            append_json_escaped(out, node.symbol->name);
        } else {
            out += "null";
        }
        out += ",\n";
        if (!node.source_file.empty() && node.source_line > 0u) {
            out += base_indent; out += "      "; key("source_file"); append_json_escaped(out, node.source_file); out += ",\n";
            out += base_indent; out += std::format("      \"source_line\": {},\n", node.source_line);
        }
        out += base_indent; out += std::format("      \"instruction_count\": {},\n", node.instruction_count);
        out += base_indent; out += "      \"instructions\": [";
        for (std::size_t j = 0u; j < node.instructions.size(); ++j) {
            const GraphInstruction& ins = node.instructions[j];
            out += (j == 0u) ? "\n" : ",\n";
            out += base_indent; out += "        { ";
            key("address"); append_json_escaped(out, peelf::format_hex(ins.address)); out += ", ";
            key("mnemonic"); append_json_escaped(out, ins.mnemonic); out += ", ";
            key("operands"); append_json_escaped(out, ins.operands); out += ", ";
            key("branch_target");
            if (ins.branch_target.has_value()) {
                append_json_escaped(out, peelf::format_hex(*ins.branch_target));
            } else {
                out += "null";
            }
            if (!ins.source_file.empty() && ins.source_line > 0u) {
                out += ", ";
                key("source_file"); append_json_escaped(out, ins.source_file);
                out += std::format(", \"source_line\": {}", ins.source_line);
            }
            out += " }";
        }
        if (!node.instructions.empty()) {
            out += "\n";
            out += base_indent;
            out += "      ";
        }
        out += "]\n";
        out += base_indent; out += "    }";
    }
    if (!graph.nodes.empty()) {
        out += "\n";
        out += base_indent;
        out += "  ";
    }
    out += "],\n";

    out += base_indent; out += "  \"edges\": [";
    for (std::size_t i = 0u; i < graph.edges.size(); ++i) {
        const CallGraphEdge& edge = graph.edges[i];
        out += (i == 0u) ? "\n" : ",\n";
        out += base_indent; out += "    { ";
        key("from"); append_json_escaped(out, edge.from_node_id); out += ", ";
        key("to"); append_json_escaped(out, edge.to_node_id); out += ", ";
        key("kind"); append_json_escaped(out, edge_kind_json_name(edge.kind)); out += ", ";
        key("label"); append_json_escaped(out, edge.label);
        out += " }";
    }
    if (!graph.edges.empty()) {
        out += "\n";
        out += base_indent;
        out += "  ";
    }
    out += "]\n";
    out += base_indent; out += "}";
}

std::string format_headless_graph_json(
    HeadlessGraphKind kind,
    std::string_view root,
    const CallGraph& graph) {
    std::string out{};
    out.reserve(1024u + graph.nodes.size() * 256u + graph.edges.size() * 128u);
    append_headless_graph_json_object(out, kind, root, graph, "");
    out.push_back('\n');
    return out;
}

} // namespace viewer
