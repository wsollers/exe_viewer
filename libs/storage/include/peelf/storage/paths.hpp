#pragma once

#include <filesystem>
#include <string>
#include <string_view>

namespace peelf {

/// Decode UTF-8 at text boundaries. Filesystem operations use native paths.
[[nodiscard]] inline std::filesystem::path path_from_utf8(std::string_view text) {
    return std::filesystem::path(std::u8string(text.begin(), text.end()));
}

/// Encode a native path for UI text and APIs accepting UTF-8, including FileMapping::open.
[[nodiscard]] inline std::string path_to_utf8(const std::filesystem::path& path) {
    const auto bytes = path.u8string();
    return {bytes.begin(), bytes.end()};
}

/// Encode a path with generic separators for persisted records and comparison keys.
[[nodiscard]] inline std::string generic_path_to_utf8(const std::filesystem::path& path) {
    const auto bytes = path.generic_u8string();
    return {bytes.begin(), bytes.end()};
}

}  // namespace peelf
