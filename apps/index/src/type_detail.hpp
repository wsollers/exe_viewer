// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include "symbol_detail.hpp"

#include <peelf/symbols/index/type_detail.hpp>

namespace peelf::index {
class Database;
struct Plan;
void record_receivers(Database&, const Plan&);

struct TypePage {
    bool matched{}, complete{};
    std::optional<std::int64_t> next;
};

TypePage append_type_detail(std::string& json, sqlite3*, CodeProvenance&, const MatchedPdb&,
                            const PdbTypeReader&, std::string_view name, std::string_view type,
                            std::string_view site, std::int64_t offset, std::int64_t limit);

std::string type_tables(sqlite3*, const MatchedPdb&, const PdbTypeReader&, const TypeDefinition&,
                        std::size_t& remaining, std::size_t& table_budget);
std::string type_dispatch(sqlite3*, CodeProvenance&, const MatchedPdb&, const PdbTypeReader&,
                          std::string_view site, const TypeDefinition* selected = nullptr);
} // namespace peelf::index
