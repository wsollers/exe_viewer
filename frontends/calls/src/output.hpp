// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <peelf/analysis/graphs/call_neighborhood.hpp>
#include <peelf/foundation/json.hpp>

#include <format>
#include <iostream>

namespace viewer::calls {

inline std::string hex(std::uint64_t address) {
    return std::format("0x{:X}", address);
}

// Symbols and source paths can contain terminal escapes or malformed UTF-8.
inline std::string printable(std::string_view text) {
    std::string out;
    for (std::size_t i = 0; i < text.size();) {
        const auto c = static_cast<unsigned char>(text[i]);
        const std::size_t width = c < 128 ? 1u : c < 224 ? 2u : c < 240 ? 3u : 4u;
        bool valid = width == 1 ? c >= 32 && c < 127 : c >= 194 && c <= 244 && text.size() - i >= width;
        for (std::size_t j = 1; valid && j < width; ++j) {
            const auto next = static_cast<unsigned char>(text[i + j]);
            valid = (next & 192) == 128;
            if (j == 1) {
                if (c == 224 || c == 194) valid &= next >= 160;
                if (c == 237) valid &= next < 160;
                if (c == 240) valid &= next >= 144;
                if (c == 244) valid &= next < 144;
            }
        }
        if (valid) {
            out.append(text.substr(i, width));
            i += width;
        } else {
            out += std::format("\\x{:02X}", c);
            ++i;
        }
    }
    return out;
}

// One schema for the JSON document and the read-only Lua input. Only fixed
// field names are identifiers. All external text is quoted, including paths.
inline std::string serialize(const CallNeighborhood& graph, bool lua) {
    std::string out;
    const auto key = [&](std::string_view name) {
        if (lua) out.append(name).append("=");
        else out.append("\"").append(name).append("\":");
    };
    const auto string = [&](std::string_view value) { peelf::append_json_escaped(out, printable(value)); };
    const auto address = [&](std::optional<std::uint64_t> value) {
        if (value) string(hex(*value));
        else out += lua ? "nil" : "null";
    };
    const auto flag = [&](bool value) { out += value ? "true" : "false"; };
    out += '{';
    key("center"); address(graph.center);
    out += ','; key("incomplete_scan"); flag(graph.incomplete_scan);
    out += ','; key("truncated"); flag(graph.truncated);
    out += ','; key("nodes"); out += lua ? '{' : '[';
    bool first = true;
    for (const auto& [va, node] : graph.nodes) {
        if (!first) out += ',';
        first = false;
        out += '{'; key("address"); address(va);
        out += ','; key("name"); string(node.label);
        out += ','; key("origin"); string(node.origin);
        out += ','; key("source"); string(node.source);
        out += ','; key("on_stack"); flag(node.on_stack);
        out += ','; key("handler"); flag(node.handler);
        out += '}';
    }
    out += lua ? "}," : "],";
    key("links"); out += lua ? '{' : '[';
    first = true;
    for (const auto& edge : graph.links) {
        if (!first) out += ',';
        first = false;
        out += '{'; key("from"); address(edge.from);
        out += ','; key("to"); address(edge.to);
        out += ','; key("site"); address(edge.site);
        out += ','; key("target"); address(edge.target);
        out += ','; key("evidence"); string(call_evidence_name(edge.evidence));
        out += ','; key("detail"); string(edge.detail);
        out += ','; key("incoming"); flag(edge.incoming);
        out += ','; key("depth"); out += std::to_string(edge.depth);
        out += ','; key("cycle"); flag(edge.cycle);
        out += '}';
    }
    out += lua ? "}}" : "]}";
    return out;
}

inline void display(const CallNeighborhood& graph) {
    const auto label = [&](std::uint64_t va) {
        const auto& node = graph.nodes.at(va);
        return printable(node.label) + " [" + hex(va) + "]";
    };
    const auto& root = graph.nodes.at(graph.center);
    std::cout << label(graph.center) << "  " << root.origin << "  " << printable(root.source) << '\n';
    if (graph.incomplete_scan) std::cout << "Partial executable scan\n";
    if (graph.truncated) std::cout << "Neighborhood limited\n";
    std::size_t number = 0;
    for (const auto& edge : graph.links) {
        std::cout << std::format("{:3}  {}{}  {} -> {}  {}", ++number, edge.incoming ? "in " : "out",
            edge.depth, label(edge.from), edge.to ? label(*edge.to) : "?", call_evidence_name(edge.evidence));
        if (edge.site) std::cout << " at " << hex(*edge.site);
        if (edge.cycle) std::cout << " (cycle)";
        if (!edge.detail.empty()) std::cout << "  " << printable(edge.detail);
        std::cout << '\n';
    }
}
} // namespace viewer::calls
