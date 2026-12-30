// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <peelf/images/common/binary_image.hpp>

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>

namespace peelf::index {
// How an import or forwarder names an export. An ordinal takes priority: the
// name is then empty.
struct ExportKey {
    std::string name;
    std::optional<std::uint32_t> ordinal;
    auto operator<=>(const ExportKey&) const = default;
};

// A module as an import finds it. Images with the same file name and machine are
// one module here. The caller folds the case of the name.
struct ExportModule {
    std::string name;
    Architecture machine{};
    auto operator<=>(const ExportModule&) const = default;
};

struct ExportLink {
    std::string module;
    ExportKey key;
    auto operator<=>(const ExportLink&) const = default;
};

struct ExportLinks {
    // Imports of fully extracted images, then of metadata-only images.
    std::array<std::map<ExportModule, std::set<ExportKey>>, 2> imports;
    // Every supplied module, with the forwarders of all of its images.
    std::map<ExportModule, std::map<ExportKey, std::set<ExportLink>>> modules;
};

// The exports of one module that the supplied images ask for, whether or not an
// image has them. A request orders jump stub probes. It says nothing about the
// export's target.
struct ExportRequests {
    // Requests that start in a fully extracted image come first: only such an
    // image has recorded calls that can use the import.
    std::array<std::set<ExportKey>, 2> ranks;

    std::optional<std::size_t> rank(std::string_view name,
                                    std::optional<std::uint32_t> ordinal) const;
};

// Follow each import through at most 32 forwarders. The result has one entry per
// supplied module, so its size does not grow with the images that share it.
std::map<ExportModule, ExportRequests> follow_export_requests(const ExportLinks&);
} // namespace peelf::index
