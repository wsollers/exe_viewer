#pragma once

#include <filesystem>

namespace peelf {

/// Reads an environment variable without losing characters. Empty when it is not set.
[[nodiscard]] std::filesystem::path environment_path(const char* name);

} // namespace peelf
