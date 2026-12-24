#pragma once

#include <peelf/storage/paths.hpp>

#include <algorithm>
#include <cwctype>
#include <filesystem>
#include <peelf/storage/bytes.hpp>
#include <peelf/storage/output.hpp>
#include <sstream>
#include <iomanip>
#include <string>
#include <vector>

namespace viewer {
// UI-independent, most-recent-first history; persisted paths use UTF-8.
class RecentBinaries {
public:
    static constexpr std::size_t capacity = 5;
    [[nodiscard]] const auto& paths() const noexcept { return paths_; }
    void remember(const std::filesystem::path& path) {
        if (path.empty()) return;
        std::error_code ec;
        auto normalized = std::filesystem::absolute(path, ec).lexically_normal();
        if (ec) return;
        std::erase_if(paths_, [&](const auto& existing) {
#ifdef _WIN32
            auto left = existing.wstring(), right = normalized.wstring();
            std::ranges::transform(left, left.begin(), [](wchar_t c) { return std::towlower(c); });
            std::ranges::transform(right, right.begin(), [](wchar_t c) { return std::towlower(c); });
            return left == right;
#else
            return existing == normalized;
#endif
        });
        paths_.insert(paths_.begin(), std::move(normalized));
        if (paths_.size() > capacity) paths_.resize(capacity);
    }
    void load(const std::filesystem::path& storage, const std::filesystem::path& seed) {
        paths_.clear();
        auto file = peelf::storage::load_file(storage, peelf::storage::ReadPolicy{1u << 20});
        std::istringstream input(file ? std::string(file->text()) : std::string{});
        std::string magic; unsigned version = 0;
        std::vector<std::filesystem::path> loaded;
        if (input >> magic >> version; magic == "PEELF_RECENT" && version == 1) {
            std::string encoded;
            while (loaded.size() < capacity && input >> std::quoted(encoded)) {
                if (auto path = peelf::storage::native_path_from_utf8(encoded)) loaded.push_back(*path);
            }
        }
        for (auto it = loaded.rbegin(); it != loaded.rend(); ++it) remember(*it);
        if (paths_.empty()) remember(seed);
    }
    [[nodiscard]] bool save(const std::filesystem::path& storage) const {
        std::ostringstream output;
        output << "PEELF_RECENT 1\n";
        for (const auto& path : paths_) {
            auto encoded = peelf::storage::native_path_to_utf8(path);
            if (!encoded) return false;
            output << std::quoted(*encoded) << '\n';
        }
        return output && peelf::storage::save_file(storage, output.view(), peelf::storage::report_output).has_value();
    }
private:
    std::vector<std::filesystem::path> paths_;
};
}
