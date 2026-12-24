#pragma once

#include <filesystem>
#include <peelf/foundation/recorded_path.hpp>
#include <peelf/storage/error.hpp>
#include <string_view>

namespace peelf::storage {

[[nodiscard]] StorageResult<std::filesystem::path> native_path_from_utf8(std::string_view text);
[[nodiscard]] StorageResult<std::string> native_path_to_utf8(const std::filesystem::path& path);

// Project files use slash separators regardless of the writing host.
[[nodiscard]] StorageResult<std::string> project_path_text(const std::filesystem::path& path);

struct PathLabel {
    std::string text; // always valid UTF-8 without control characters
    bool exact;       // false when anything was escaped
};
[[nodiscard]] PathLabel path_label(const std::filesystem::path& path);

[[nodiscard]] RecordedPath record_path(const std::filesystem::path& path);
[[nodiscard]] StorageResult<std::filesystem::path> restore_path(const RecordedPath& record);

// POSIX argv already contains native bytes. The Windows launcher supplies UTF-8.
[[nodiscard]] inline std::filesystem::path argument_path(std::string_view text) {
#ifdef _WIN32
    return native_path_from_utf8(text).value_or(std::filesystem::path{});
#else
    return text.contains('\0') ? std::filesystem::path{} : std::filesystem::path{text};
#endif
}

// GUI fields treat invalid or absent text as an unselected file.
[[nodiscard]] inline std::filesystem::path selected_path(std::string_view text) {
    return native_path_from_utf8(text).value_or(std::filesystem::path{});
}
} // namespace peelf::storage
