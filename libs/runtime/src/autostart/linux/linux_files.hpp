#pragma once

#if defined(__linux__)
#include <cstddef>
#include <expected>
#include <filesystem>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace peelf::autostart {

/// A regular file of at most `largest` bytes.
[[nodiscard]] std::expected<std::string, std::error_code> read_text(
    const std::filesystem::path& path, std::size_t largest = std::size_t{4} << 20u);

struct Listing {
    std::vector<std::filesystem::path> paths{};  ///< In order of name.
    bool denied{};
};
/// The entries of a folder. A missing folder is empty.
[[nodiscard]] Listing list_folder(const std::filesystem::path& folder);

/// A Linux system below a folder, which is `/` except for tests.
class Root {
public:
    explicit Root(std::filesystem::path folder) : folder_(std::move(folder)) {}
    [[nodiscard]] const std::filesystem::path& folder() const noexcept { return folder_; }
    /// The real place of a path of that system.
    [[nodiscard]] std::filesystem::path real(std::string_view path) const;
    /// The path inside that system.
    [[nodiscard]] std::string inside(const std::filesystem::path& real) const;
    /// Follows all links without leaving the root. Empty when nothing is there.
    [[nodiscard]] std::string resolve(std::string_view path) const;

private:
    std::filesystem::path folder_;
};

}  // namespace peelf::autostart
#endif
