// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include "index.hpp"

#include <peelf/images/common/shared_image.hpp>
#include <peelf/storage/bytes.hpp>
#include <peelf/symbols/index/variable_records.hpp>

namespace peelf::index {
class CodeProvenance;
struct MatchedPdb {
    std::string scope, digest;
    std::unique_ptr<IBinaryImage> image;
    storage::ByteLease debug, binary;
};

MatchedPdb match_pdb(sqlite3*, std::string_view scope, const Options&);
std::uint64_t address_value(std::string_view);
Result<VariableRecords> procedure_variables(const MatchedPdb&, std::string_view locator,
                                            VariableRange, std::string_view local);
std::string_view append_value_flow(std::string&, sqlite3*, CodeProvenance&, const MatchedPdb&,
                                   std::string_view instance, std::string_view local,
                                   unsigned depth);
void append_operand_flow(std::string&, sqlite3*, CodeProvenance&, const MatchedPdb&,
                         std::string_view body, std::string_view site,
                         std::string_view transfer_kind);
std::string_view append_symbol_detail(std::string&, sqlite3*, CodeProvenance&, const MatchedPdb&,
                                      std::string_view instance, std::string_view local,
                                      std::string_view rva);
} // namespace peelf::index
