#pragma once

#if defined(__linux__)
#include "../common/native_autostart.hpp"

#include <filesystem>
#include <string>
#include <unordered_map>
#include <vector>

namespace peelf::autostart {

/// Which installed package owns a file, for the package managers that keep plain lists.
class PackageOwners {
  public:
    /// `paths` begin with a slash and are looked for in all lists at once.
    PackageOwners(const std::filesystem::path& root, const std::vector<std::string>& paths,
                  const Limits& limits);
    /// Whether every list was read.
    [[nodiscard]] bool available() const noexcept { return available_; }
    /// Empty when no package owns it.
    [[nodiscard]] std::string owner(const std::string& path) const;

  private:
    void claim(const std::string& path, std::string_view package);
    [[nodiscard]] bool read_dpkg(const std::filesystem::path& root, const Limits& limits);
    [[nodiscard]] bool read_pacman(const std::filesystem::path& root, const Limits& limits);
    [[nodiscard]] bool read_apk(const std::filesystem::path& root);

    std::unordered_map<std::string, std::string> owners_{};
    bool available_{};
};

} // namespace peelf::autostart
#endif
