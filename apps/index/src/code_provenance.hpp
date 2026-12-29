// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include "database.hpp"

#include <map>

namespace peelf::index {
void validate_owners(const JsonValue::Object&);
void record_owners(Database&, std::string_view image, const JsonValue::Object&);

struct Ownership {
    std::string category{"unknown"}, certainty{"unknown"}, basis{"no_evidence"}, witness;
    std::string json() const;
    void combine(const Ownership&);
};

Ownership import_hint(std::string_view library);

// Per-query prepared point lookups. Never expand the graph to classify an endpoint.
class CodeProvenance {
  public:
    explicit CodeProvenance(sqlite3*);
    Ownership definition(std::string_view id);
    Ownership scope(std::string_view instance);
    Ownership body(std::string_view id);
    Ownership unit(std::string_view id);
    Ownership caller(std::string_view image, std::string_view site, std::string_view body);

  private:
    struct Rule {
        std::string selector, pattern, owner;
    };
    std::map<std::string, std::vector<Rule>, std::less<>> rules_;
    std::unordered_map<std::string, Ownership> definitions_;
    std::map<std::string, Ownership, std::less<>> bodies_;
    Statement definitions, instances, bodies, units;
    std::optional<Statement> aliases_, contexts_;
    Ownership image(std::string_view id);
    Ownership contribution(std::string_view unit, std::string_view source, bool inlined);
};
} // namespace peelf::index
