#pragma once
#include <peelf/storage/paths.hpp>
namespace peelf::storage {
inline auto fail(StorageErrc code, const std::filesystem::path& path = {},
                 std::error_code os = {}) {
    return std::unexpected(StorageError{code, os, path_label(path).text});
}
[[nodiscard]] std::string unique_name();
} // namespace peelf::storage
