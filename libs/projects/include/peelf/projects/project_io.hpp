#pragma once

#include <peelf/foundation/error.hpp>

#include <cstddef>
#include <filesystem>
#include <string>
#include <string_view>

namespace viewer {

inline constexpr std::size_t kMaxProjectFileBytes = 64u * 1024u * 1024u;

[[nodiscard]] peelf::Result<std::string> read_project_file(const std::filesystem::path&);
[[nodiscard]] peelf::Result<void> write_analysis_file(const std::filesystem::path&, std::string_view);

} // namespace viewer
