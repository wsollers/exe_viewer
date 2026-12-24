// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <peelf/analysis/graphs/call_neighborhood.hpp>
#include <imgui.h>

#include <algorithm>
#include <array>
#include <format>
#include <map>

namespace viewer::detail {

// A self-contained view over the same result as the expandable evidence list.
// Use one card per address even for diamonds, recursion and repeated call sites.
template<class Navigate>
void draw_call_neighborhood(const CallNeighborhood& graph, Navigate navigate) {
    using VA = std::uint64_t;
    struct Card { int level; int row; ImVec2 pos; };
    std::map<VA, Card> cards;
    std::array<int, 5> counts{};
    const auto add = [&](VA va, int level) {
        if (!cards.contains(va)) cards.emplace(va, Card{level, counts[static_cast<std::size_t>(level)]++, {}});
    };
    add(graph.center, 2);
    for (const auto& edge : graph.links) {
        if (!edge.to || edge.depth > 2) continue;
        const auto depth = static_cast<int>(edge.depth);
        add(edge.incoming ? edge.from : *edge.to, edge.incoming ? 2 - depth : 2 + depth);
    }
    const int first = counts[0] ? 0 : 1;
    const int last = counts[4] ? 4 : 3;
    const float line = ImGui::GetTextLineHeightWithSpacing();
    const float gap = 1.65f * line;
    const float width = std::clamp((ImGui::GetContentRegionAvail().x - 16.0f) /
                                   static_cast<float>(last - first + 1) - gap, 7.4f * line, 14.0f * line);
    const float height = 2.6f * line;
    const float pitch = height + line * 0.55f;
    const auto rows = *std::ranges::max_element(counts);
    const float canvas = static_cast<float>(rows) * pitch + 2.0f * line;
    if (ImGui::BeginChild("CallDiagram", ImVec2(0, std::min(canvas + line, 14.0f * line)), true,
                          ImGuiWindowFlags_HorizontalScrollbar)) {
        const ImVec2 base = ImGui::GetCursorScreenPos();
        auto* draw = ImGui::GetWindowDrawList();
        const auto x = [&](int level) { return base.x + (width + gap) * static_cast<float>(level - first); };
        constexpr std::array headings{"Callers of callers", "Callers", "Selection", "Callees", "Further calls"};
        for (int level = first; level <= last; ++level)
            draw->AddText({x(level), base.y}, ImGui::GetColorU32(ImGuiCol_TextDisabled), headings[static_cast<std::size_t>(level)]);
        for (auto& [va, card] : cards) {
            const float inset = std::min(1.0f, 0.5f * static_cast<float>(rows - counts[static_cast<std::size_t>(card.level)]));
            card.pos = {x(card.level), base.y + line * 1.4f + pitch * (static_cast<float>(card.row) + inset)};
        }
        constexpr ImU32 stack = IM_COL32(73, 213, 151, 255);
        constexpr ImU32 handler = IM_COL32(245, 184, 85, 255);
        constexpr ImU32 normal = IM_COL32(107, 159, 214, 205);
        for (const auto& edge : graph.links) {
            if (!edge.to || !cards.contains(edge.from) || !cards.contains(*edge.to)) continue;
            const auto a = cards.at(edge.from).pos;
            const auto b = cards.at(*edge.to).pos;
            const auto color = edge.evidence == CallEvidence::Stack ? stack :
                               edge.evidence == CallEvidence::Handler ? handler : normal;
            const float dir = b.x >= a.x ? 1.0f : -1.0f;
            const ImVec2 start{a.x + (dir > 0 ? width : 0), a.y + height * 0.5f};
            const ImVec2 end{b.x + (dir > 0 ? 0 : width), b.y + height * 0.5f};
            if (a.x == b.x) {
                draw->AddBezierCubic({a.x + width * 0.6f, a.y}, {a.x + width, a.y - 0.7f * line},
                                     {b.x + width, b.y - 0.7f * line}, {b.x + width * 0.8f, b.y}, color, 1.5f);
                continue;
            }
            draw->AddBezierCubic(start, {start.x + dir * gap * 0.65f, start.y},
                                 {end.x - dir * gap * 0.65f, end.y}, end, color, 1.6f);
            draw->AddTriangleFilled(end, {end.x - dir * 6, end.y - 3}, {end.x - dir * 6, end.y + 3}, color);
        }
        for (const auto& [va, card] : cards) {
            const auto& node = graph.nodes.at(va);
            const auto pos = card.pos;
            const ImVec2 end{pos.x + width, pos.y + height};
            ImGui::SetCursorScreenPos(pos);
            ImGui::PushID(std::format("va-{:X}", va).c_str());
            const bool clicked = ImGui::InvisibleButton("card", {width, height});
            const bool hover = ImGui::IsItemHovered();
            const auto accent = node.on_stack ? stack : node.handler ? handler : normal;
            draw->AddRectFilled(pos, end, ImGui::GetColorU32(hover ? ImGuiCol_ButtonHovered :
                                va == graph.center ? ImGuiCol_Button : ImGuiCol_FrameBg), 5.0f);
            draw->AddRect(pos, end, accent, 5.0f, 0, va == graph.center ? 2.5f : 1.0f);
            draw->PushClipRect(pos, end, true);
            draw->AddText({pos.x + 7, pos.y + line * 0.3f}, ImGui::GetColorU32(ImGuiCol_Text), node.label.c_str());
            draw->AddText({pos.x + 7, pos.y + line * 1.3f}, accent, std::format("0x{:X}", va).c_str());
            draw->PopClipRect();
            if (hover) ImGui::SetTooltip("%s\n%s\n%s", node.label.c_str(), node.origin.c_str(), node.source.c_str());
            if (clicked) navigate(va);
            ImGui::PopID();
        }
        ImGui::SetCursorScreenPos(base);
        ImGui::Dummy({x(last) - base.x + width, canvas});
    }
    ImGui::EndChild();
}
} // namespace viewer::detail
