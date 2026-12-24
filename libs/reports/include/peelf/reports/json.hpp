#pragma once

#include <string>
#include <string_view>

namespace peelf {

void append_json_escaped(std::string& out, std::string_view text);

} // namespace peelf
