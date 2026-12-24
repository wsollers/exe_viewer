#pragma once

#include <optional>
#include <peelf/foundation/artifact_id.hpp>
#include <peelf/storage/paths.hpp>
#include <variant>

namespace peelf::storage {

class ApprovedRoot { // a folder the user or project owner allowed
  public:
    [[nodiscard]] static StorageResult<ApprovedRoot> approve(const std::filesystem::path& folder);
    [[nodiscard]] const std::filesystem::path& folder() const& noexcept { return folder_; }

  private:
    explicit ApprovedRoot(std::filesystem::path folder) noexcept : folder_(std::move(folder)) {}
    std::filesystem::path folder_;
};

class NativeSource {
  public:
    // The user named this file. `base` is used only when `path` is relative.
    [[nodiscard]] static StorageResult<NativeSource>
    explicit_file(const std::filesystem::path& path, const std::filesystem::path& base);
    [[nodiscard]] static StorageResult<NativeSource> local(const std::filesystem::path& path);
    // A search or a project named this file. The opened file must lie inside `root`.
    [[nodiscard]] static StorageResult<NativeSource> within(ApprovedRoot root,
                                                            const std::filesystem::path& relative);
    [[nodiscard]] const std::filesystem::path& path() const& noexcept { return path_; }
    [[nodiscard]] const std::optional<ApprovedRoot>& root() const& noexcept { return root_; }

  private:
    NativeSource(std::filesystem::path path, std::optional<ApprovedRoot> root) noexcept
        : path_(std::move(path)), root_(std::move(root)) {}
    std::filesystem::path path_;
    std::optional<ApprovedRoot> root_;
};

using SourceRef = std::variant<NativeSource, ArtifactId>;

} // namespace peelf::storage
