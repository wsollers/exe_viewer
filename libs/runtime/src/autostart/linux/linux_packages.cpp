#if defined(__linux__)
#include "linux_packages.hpp"

#include "linux_files.hpp"

#include <ranges>

namespace peelf::autostart {
namespace fs = std::filesystem;
namespace {

constexpr std::size_t kLargestList = std::size_t{256} << 20u;

template <class Use>
void each_line(std::string_view text, Use use) {
    for (const auto part : text | std::views::split('\n')) {
        use(std::string_view{part.begin(), part.end()});
    }
}

/// Since `/bin` became a link to `/usr/bin`, a list can name a file by either path.
[[nodiscard]] std::string other_name(const std::string& path) {
    if (path.starts_with("/usr/")) {
        return path.substr(4);
    }
    return "/usr" + path;
}

}  // namespace

PackageOwners::PackageOwners(const fs::path& root, const std::vector<std::string>& paths,
                             const Limits& limits) {
    for (const auto& path : paths) {
        if (!path.empty()) {
            owners_.try_emplace(path);
        }
    }
    available_ = read_dpkg(root, limits) || read_pacman(root, limits) || read_apk(root);
}

std::string PackageOwners::owner(const std::string& path) const {
    const auto found = owners_.find(path);
    return found == owners_.end() ? std::string{} : found->second;
}

void PackageOwners::claim(const std::string& path, std::string_view package) {
    auto found = owners_.find(path);
    if (found == owners_.end()) {
        found = owners_.find(other_name(path));
    }
    if (found != owners_.end() && found->second.empty()) {
        found->second = package;
    }
}

bool PackageOwners::read_dpkg(const fs::path& root, const Limits& limits) {
    bool any = false;
    std::string line_text;
    for (const auto& path : list_folder(root / "var/lib/dpkg/info").paths) {
        if (path.extension() != ".list") {
            continue;
        }
        const auto text = read_text(path, kLargestList);
        if (!text || limits.over()) {
            return false;
        }
        any = true;
        const auto package = path.stem().string();
        each_line(*text, [&](std::string_view line) {
            line_text = line;
            claim(line_text, std::string_view{package}.substr(0, package.find(':')));
        });
    }
    return any;
}

bool PackageOwners::read_pacman(const fs::path& root, const Limits& limits) {
    bool any = false;
    std::string line_text;
    for (const auto& path : list_folder(root / "var/lib/pacman/local").paths) {
        const auto text = read_text(path / "files", kLargestList);
        if (!text) {
            continue;
        }
        if (limits.over()) {
            return false;
        }
        any = true;
        // The folder is `name-version-release`.
        auto package = path.filename().string();
        for (int i = 0; i < 2; ++i) {
            package.resize(std::min(package.rfind('-'), package.size()));
        }
        each_line(*text, [&](std::string_view line) {
            line_text = "/";
            line_text += line;
            claim(line_text, package);
        });
    }
    return any;
}

bool PackageOwners::read_apk(const fs::path& root) {
    const auto text = read_text(root / "lib/apk/db/installed", kLargestList);
    if (!text) {
        return false;
    }
    std::string package, folder;
    each_line(*text, [&](std::string_view line) {
        if (line.starts_with("P:")) {
            package = line.substr(2);
        } else if (line.starts_with("F:")) {
            folder = line.substr(2);
        } else if (line.starts_with("R:")) {
            claim("/" + folder + "/" + std::string{line.substr(2)}, package);
        }
    });
    return true;
}

}  // namespace peelf::autostart
#endif
