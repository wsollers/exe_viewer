// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <peelf/foundation/json.hpp>
#include <peelf/foundation/sha256.hpp>
#include <sqlite3.h>

#include <filesystem>
#include <istream>
#include <ostream>
#include <stdexcept>

namespace peelf::index {
namespace fs = std::filesystem;
inline constexpr unsigned schema_version = 3;

enum class ValidationIo { normal, buffered, mapped };

struct Options {
    fs::path output, image, debug, manifest, map, dataset, report, other;
    unsigned threads{1}, shards{1};
    std::optional<unsigned> single;
    std::uint64_t max_records{};
    bool merge{}, functions{}, timings{}, defer_validation{};
    ValidationIo validation_io{};
};
int export_index(const Options&);
void query(sqlite3*, std::string_view, bool functions, const Options&, std::istream&,
           std::ostream&);
void import_run(sqlite3*, std::string_view, const fs::path&, const fs::path&);
void observation(sqlite3*, std::string_view, const fs::path&, std::istream&, std::ostream&);
void compare(sqlite3*, sqlite3*, std::istream&, std::ostream&);
} // namespace peelf::index
