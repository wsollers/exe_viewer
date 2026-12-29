// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include "database.hpp"

#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace peelf::index {
// The files that one target location holds. An empty image id is a file that
// the target has and the build does not supply.
struct LoaderListing {
    using Files = std::map<std::string, std::string, std::less<>>;
    std::string path;
    bool complete{};
    Files files;
    std::map<std::string, Files, std::less<>> requesters;
};

// One process on the target, as the build manifest declares it. A stage that is
// absent here is unknown. Nothing is filled in from the machine that runs PEELF.
struct LoaderContext {
    std::string id, application, app_type, dll_directory;
    std::optional<std::uint64_t> windows_build;
    std::optional<bool> safe_search, delay_helper, delay_search_changes;
    std::map<std::string, std::vector<LoaderListing>, std::less<>> stages;
};

std::vector<LoaderContext> read_loader_contexts(const JsonValue::Object& manifest,
                                                const std::set<std::string>& images);
// Predict which supplied image provides each import, and withdraw an import
// binding proof that a declared context contradicts.
void predict_providers(Database&, const std::vector<LoaderContext>&);
} // namespace peelf::index
