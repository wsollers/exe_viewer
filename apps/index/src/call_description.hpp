// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include "code_provenance.hpp"

namespace peelf::index {
class ImageLocations {
  public:
    explicit ImageLocations(sqlite3*);
    std::string location(std::string_view image, std::string_view rva, std::string_view file = {},
                         std::string_view section = {});

  private:
    Statement images_;
    std::optional<Statement> sections_;
};

class CallDescription {
  public:
    enum class Selection { site, edge, pointer_path, virtual_path };
    CallDescription(sqlite3*, CodeProvenance&, Selection);
    void append(std::string&, std::string_view image, std::string_view site,
                std::string_view caller, std::string_view callee, std::string_view evidence = {},
                std::string_view target = {}, std::string_view external = {});

  private:
    CodeProvenance& owners_;
    Selection selection_;
    Statement site_, destinations_;
    std::optional<Statement> externals_, unresolved_;
    ImageLocations locations_;
};
} // namespace peelf::index
