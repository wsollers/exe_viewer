// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <array>
#include <compare>
#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace peelf::index {
struct Plan;

// How an import or forwarder names an export. An ordinal takes priority: the
// name is then empty.
struct ExportKey {
    std::string name;
    std::optional<std::uint32_t> ordinal;
    auto operator<=>(const ExportKey&) const = default;
};

// The exports of one metadata-only image that the supplied images ask for.
// A request orders jump stub probes. It says nothing about the export's target.
struct ExportRequests {
    // Requests that start in a fully extracted image come first: only such an
    // image has recorded calls that can use the import.
    std::array<std::set<ExportKey>, 2> ranks;

    std::optional<std::size_t> rank(std::string_view name,
                                    std::optional<std::uint32_t> ordinal) const;
};

// One entry per image of the plan, empty for an image that is extracted in full.
// The result depends only on the supplied files and their settings, not on their
// order, so each shard process selects the same probes.
std::vector<ExportRequests> export_requests(const Plan&);
} // namespace peelf::index