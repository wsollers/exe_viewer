// SPDX-License-Identifier: BSD-2-Clause
#include <peelf/analysis/graphs/export_requests.hpp>

#include <utility>
#include <vector>

namespace peelf::index {
std::optional<std::size_t> ExportRequests::rank(std::string_view name,
                                                std::optional<std::uint32_t> ordinal) const {
    const ExportKey by_name{std::string(name), {}}, by_ordinal{{}, ordinal};
    for (std::size_t i = 0; i < ranks.size(); ++i)
        if ((!name.empty() && ranks[i].contains(by_name)) ||
            (ordinal && ranks[i].contains(by_ordinal)))
            return i;
    return std::nullopt;
}

std::map<ExportModule, ExportRequests> follow_export_requests(const ExportLinks& links) {
    std::map<ExportModule, ExportRequests> result;
    for (const auto& [module, forwards] : links.modules)
        result.try_emplace(module);
    // Each rank visits an export once, at its lowest depth, which also ends a
    // cycle. The two ranks need separate visits: a later start can be nearer.
    constexpr unsigned max_forwarders = 32;
    for (std::size_t rank = 0; rank < links.imports.size(); ++rank) {
        // Both point into the result, whose nodes do not move.
        std::vector<std::pair<const ExportModule*, const ExportKey*>> found;
        const auto request = [&](const ExportModule& module, const ExportKey& key) {
            const auto supplied = result.find(module);
            if (supplied == result.end())
                return;
            const auto [at, added] = supplied->second.ranks[rank].insert(key);
            if (added)
                found.emplace_back(&supplied->first, &*at);
        };
        for (const auto& [module, keys] : links.imports[rank])
            for (const auto& key : keys)
                request(module, key);
        for (unsigned hop = 0; hop < max_forwarders && !found.empty(); ++hop)
            for (const auto& [module, key] : std::exchange(found, {})) {
                const auto& forwards = links.modules.at(*module);
                if (const auto next = forwards.find(*key); next != forwards.end())
                    for (const auto& link : next->second)
                        request({link.module, module->machine}, link.key);
            }
    }
    return result;
}
} // namespace peelf::index
