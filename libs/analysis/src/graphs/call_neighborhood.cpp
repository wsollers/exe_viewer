// SPDX-License-Identifier: BSD-2-Clause
#include <peelf/analysis/graphs/call_neighborhood.hpp>

#include <algorithm>
#include <deque>
#include <format>
#include <set>
#include <tuple>

namespace viewer {

std::string_view call_evidence_name(CallEvidence evidence) noexcept {
    switch (evidence) {
        case CallEvidence::Direct: return "direct";
        case CallEvidence::Indirect: return "indirect";
        case CallEvidence::PointerSlot: return "pointer slot";
        case CallEvidence::Unresolved: return "unresolved";
        case CallEvidence::Stack: return "stack";
        case CallEvidence::Handler: return "exception metadata";
    }
    return "unknown";
}

namespace {
using VA = std::uint64_t;

struct FunctionRange {
    VA start;
    VA size;
    const FunctionEntry* entry{};
};

// Bound inferred extents by the next entry. Never assign a gap to an unrelated function.
FunctionRange locate(std::span<const FunctionEntry> functions, VA address) {
    const auto next = std::ranges::upper_bound(functions, address, {}, &FunctionEntry::virtual_address);
    if (next != functions.begin()) {
        const auto& fn = *std::prev(next);
        VA size = std::max<VA>(1, fn.size);
        if (next != functions.end()) size = std::min(size, next->virtual_address - fn.virtual_address);
        if (address - fn.virtual_address < size) return {fn.virtual_address, size, &fn};
    }
    return {address, 1};
}

struct Step {
    VA address;
    bool incoming;
    std::vector<VA> path;
};

using Adjacency = std::multimap<VA, CallLink>;
struct Context {
    Adjacency outgoing, incoming;
    std::set<VA> stack, handlers;
    void add(CallLink link) {
        incoming.emplace(*link.to, link);
        outgoing.emplace(link.from, std::move(link));
    }
};

void collect_context(Context& context, const CallInputs& input, CallNeighborhood& result,
                     std::stop_token stop) {
    const auto stack = input.stack.first(std::min<std::size_t>(input.stack.size(), 256));
    const auto handlers = input.handlers.first(std::min<std::size_t>(input.handlers.size(), 4096));
    result.truncated = stack.size() < input.stack.size() || handlers.size() < input.handlers.size();
    std::optional<VA> child;
    for (std::size_t i = 0; i < stack.size(); ++i) {
        if (stop.stop_requested()) return;
        if (!stack[i]) {
            child.reset();
            continue;
        }
        // Return PCs can sit exactly at the next function boundary.
        const auto location = locate(input.functions, i == 0 ? stack[i] : stack[i] - 1);
        const auto parent = location.entry ? location.start : stack[i];
        context.stack.insert(parent);
        if (child) {
            context.add({.from = parent, .to = child, .evidence = CallEvidence::Stack,
                         .detail = std::format("frame {} return 0x{:X}", i, stack[i])});
        }
        child = parent;
    }
    for (const auto& h : handlers) {
        if (stop.stop_requested()) return;
        if (!h.handler_address || !h.validated_safe || (h.pointer_encoded && !h.pointer_decoded)) continue;
        const auto destination = locate(input.functions, h.handler_address).start;
        context.handlers.insert(destination);
        if (h.category != peelf::HandlerCategory::PeUnwindException &&
            h.category != peelf::HandlerCategory::ElfEhFramePersonality) continue;
        if (!h.scope_start || !h.scope_end || *h.scope_start >= *h.scope_end) continue;
        const auto from = locate(input.functions, *h.scope_start).start;
        context.add({.from = from, .to = destination, .target = h.handler_address,
                     .evidence = CallEvidence::Handler,
                     .detail = std::format("{} [0x{:X}, 0x{:X})", peelf::to_string(h.category),
                                           *h.scope_start, *h.scope_end)});
    }
}

CallNode describe(const CallInputs& input, const Context& context, VA address) {
    const auto range = locate(input.functions, address);
    CallNode node{};
    node.address = address;
    if (range.entry && range.start == address) {
        node.label = range.entry->display_name().substr(0, 512);
        node.origin = to_string(range.entry->origin);
    }
    if (node.label.empty() && input.symbols) {
        if (const auto* symbol = input.symbols->find_exact_address(address)) {
            node.label = symbol->display_name().substr(0, 512);
            node.origin = "Symbol";
        }
    }
    if (node.label.empty()) {
        node.label = std::format("0x{:X}", address);
        node.origin = "Address only";
    }
    const auto line = std::ranges::lower_bound(input.lines, address, {}, &SourceLineMapping::virtual_address);
    if (line != input.lines.end() && line->virtual_address - address < range.size && line->line) {
        node.source = std::format("{}:{}", (line->file_path.empty() ? line->file_name : line->file_path).substr(0, 512),
                                  line->line);
    }
    node.on_stack = context.stack.contains(address);
    node.handler = context.handlers.contains(address);
    return node;
}
} // namespace

CallNeighborhood call_neighborhood(const CallInputs& input, std::uint64_t address,
                                   CallLimits limits, std::stop_token stop) {
    CallNeighborhood result;
    result.center = locate(input.functions, address).start;
    result.incomplete_scan = input.references.incomplete() || input.references.is_scanning();
    if (stop.stop_requested()) {
        result.cancelled = true;
        return result;
    }
    if (!limits.nodes) {
        result.truncated = true;
        return result;
    }
    limits.nodes = std::min<std::size_t>(limits.nodes, 4096);
    limits.links = std::min<std::size_t>(limits.links, 16384);
    limits.fanout = std::min<std::size_t>(limits.fanout, 1024);
    if (limits.depth > 8) {
        limits.depth = 8;
        result.truncated = true;
    }
    Context context;
    collect_context(context, input, result, stop);
    result.nodes.emplace(result.center, describe(input, context, result.center));
    std::deque<Step> queue;
    std::set<std::pair<VA, bool>> scheduled;
    for (bool incoming : {true, false}) {
        scheduled.emplace(result.center, incoming);
        queue.push_back({result.center, incoming, {result.center}});
    }
    // Traverse each direction independently. Moving sideways would include siblings.
    using LinkKey = std::tuple<VA, std::optional<VA>, std::optional<VA>, CallEvidence, std::optional<VA>>;
    std::map<LinkKey, std::size_t> seen;
    while (!queue.empty() && !stop.stop_requested()) {
        auto step = std::move(queue.front());
        queue.pop_front();
        if (step.path.size() > limits.depth) continue;
        std::size_t examined = 0;
        const auto add = [&](CallLink link) {
            if (stop.stop_requested()) return false;
            if (++examined > limits.fanout || result.links.size() >= limits.links) {
                result.truncated = true;
                return false;
            }
            link.incoming = step.incoming;
            link.depth = static_cast<unsigned>(step.path.size());
            const auto other = step.incoming ? std::optional{link.from} : link.to;
            if (other) link.cycle = std::ranges::find(step.path, *other) != step.path.end();
            const LinkKey key{link.from, link.to, link.site, link.evidence, link.target};
            if (const auto prior = seen.find(key); prior != seen.end()) {
                // Mutual recursion can be found first as two direct neighbors.
                if (link.cycle) result.links[prior->second].cycle = true;
                return true;
            }
            if (other && !result.nodes.contains(*other)) {
                if (result.nodes.size() >= limits.nodes) {
                    result.truncated = true;
                    return false;
                }
                result.nodes.emplace(*other, describe(input, context, *other));
            }
            if (other && !link.cycle && link.evidence != CallEvidence::PointerSlot &&
                link.depth < limits.depth && scheduled.emplace(*other, step.incoming).second) {
                auto path = step.path;
                path.push_back(*other);
                queue.push_back({*other, step.incoming, std::move(path)});
            }
            seen.emplace(key, result.links.size());
            result.links.push_back(std::move(link));
            return true;
        };
        const auto& extra = step.incoming ? context.incoming : context.outgoing;
        const auto [first, last] = extra.equal_range(step.address);
        for (auto it = first; it != last; ++it) if (!add(it->second)) break;
        if (examined > limits.fanout || stop.stop_requested()) continue;
        const auto range = locate(input.functions, step.address);
        input.references.visit_calls(range.start, range.size, step.incoming, [&](CallSite site) {
            CallLink link{};
            link.site = site.address;
            link.from = locate(input.functions, site.address).start;
            link.target = site.target;
            if (!site.target) {
                link.evidence = CallEvidence::Unresolved;
            } else if (site.confidence == ReferenceConfidence::IndirectPointerSlot) {
                link.to = site.target;
                link.evidence = CallEvidence::PointerSlot;
                if (step.incoming && *link.to != step.address) {
                    if (++examined <= limits.fanout && !stop.stop_requested()) return true;
                    result.truncated = true;
                    return false;
                }
            } else {
                link.to = locate(input.functions, *site.target).start;
                link.evidence = site.confidence == ReferenceConfidence::Direct
                    ? CallEvidence::Direct : CallEvidence::Indirect;
            }
            return add(std::move(link));
        });
    }
    result.cancelled = stop.stop_requested();
    return result;
}

} // namespace viewer
