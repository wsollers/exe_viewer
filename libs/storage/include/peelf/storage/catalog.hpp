#pragma once
#include <peelf/foundation/target_view.hpp>
#include <peelf/storage/bytes.hpp>
#include <set>
namespace peelf::storage {
// One catalog per request. Only listed names can become native sources.
class ArtifactCatalog final : public ITargetDirectory, public IByteReader {
  public:
    explicit ArtifactCatalog(PathFlavor flavor) : flavor_(flavor) {}
    [[nodiscard]] StorageResult<void> mount(std::string_view prefix,
                                            const std::filesystem::path& folder);
    [[nodiscard]] TargetEntry entry(std::string_view key) const override;
    [[nodiscard]] StorageResult<std::unique_ptr<IByteSource>> open(const SourceRef&, ReadPolicy,
                                                                   std::stop_token) const override;
    [[nodiscard]] const NativeSource* source(const ArtifactId&) const;

  private:
    struct Folder {
        ApprovedRoot root;
        std::filesystem::path relative;
    };
    void list(const std::string& prefix, const Folder& folder) const;
    PathFlavor flavor_;
    mutable std::map<std::string, Folder> folders_;
    mutable std::map<std::string, TargetEntry> entries_;
    mutable std::map<ArtifactId, NativeSource> sources_;
    mutable std::map<std::string, CandidateOutcome> listed_;
    mutable std::size_t budget_{32u << 20};
};
} // namespace peelf::storage
