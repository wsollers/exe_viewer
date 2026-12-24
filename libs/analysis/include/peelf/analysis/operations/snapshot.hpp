// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <peelf/analysis/functions/function_index.hpp>
#include <peelf/analysis/operations/contract.hpp>
#include <peelf/analysis/operations/readers.hpp>
#include <peelf/analysis/types/rtti.hpp>
#include <peelf/storage/bytes.hpp>
#include <peelf/symbols/discovery/debug_symbols.hpp>

#include <filesystem>
#include <map>
#include <span>
#include <stop_token>

namespace peelf::operations {

struct SymbolFile;

// Copy only the inputs that affect analysis. No editor callbacks or session views.
struct SnapshotAnnotations {
    std::map<std::uint64_t, std::string> names{};
    std::vector<viewer::DataTypeRecord> types{};
    std::map<std::uint64_t, viewer::DecompilerFunctionOverride> overrides{};
};

class AnalysisSnapshot final {
    struct ConstructionKey { explicit ConstructionKey() = default; };

  public:
    explicit AnalysisSnapshot(ConstructionKey) {}
    ~AnalysisSnapshot() = default;
    AnalysisSnapshot(const AnalysisSnapshot&) = delete;
    AnalysisSnapshot& operator=(const AnalysisSnapshot&) = delete;

    // Storage sources grant access to the image only. Sidecar lookup is opt-in.
    [[nodiscard]] static Result<Snapshot> open(const storage::IByteReader&, const storage::SourceRef&,
                                               const BinaryOpenOptions& = {}, std::stop_token = {});
    [[nodiscard]] static Result<Snapshot> from_bytes(storage::ByteLease, const BinaryOpenOptions& = {},
                                                     std::uint64_t edit_revision = 0,
                                                     SnapshotAnnotations = {}, std::stop_token = {},
                                                     ImageBinding = {});
    // Local dissection uses explicit files in order, or the existing local discovery policy.
    [[nodiscard]] static Result<Snapshot> open_local(const std::filesystem::path&,
        const BinaryOpenOptions&, std::span<const std::filesystem::path> explicit_files);

    // Optional per-source diagnostics come from the exact load used to build the snapshot.
    [[nodiscard]] Result<Snapshot> with_symbols(std::span<const std::filesystem::path>,
                                                std::stop_token = {},
                                                std::vector<SymbolFile>* attempts = nullptr,
                                                const SidecarReader* = nullptr) const;
    [[nodiscard]] SymbolFile verify_symbols(const std::filesystem::path& path,
        const SidecarReader* = nullptr, std::stop_token = {}) const;
    [[nodiscard]] Result<BinaryContainerInfo> container_info() const;
    [[nodiscard]] const ImageBinding& image_reader() const noexcept { return reader_; }
    [[nodiscard]] Result<Snapshot> discover_symbols(const std::filesystem::path& local_image,
                                                    std::stop_token = {}) const;
    [[nodiscard]] Result<Snapshot> select_slice(const BinaryOpenOptions&, std::stop_token = {}) const;

    [[nodiscard]] const SnapshotId& id() const noexcept { return id_; }
    [[nodiscard]] const SnapshotAnnotations& annotations() const noexcept { return annotations_; }
    [[nodiscard]] std::span<const std::uint8_t> raw_bytes() const noexcept { return bytes_.bytes(); }
    [[nodiscard]] const IBinaryImage& image() const noexcept { return *image_; }
    [[nodiscard]] const viewer::SymbolIndex& symbol_index() const noexcept { return symbols_; }
    [[nodiscard]] const viewer::FunctionIndex& function_index() const noexcept { return functions_; }
    [[nodiscard]] const RttiReport& rtti_report() const noexcept { return rtti_; }
    [[nodiscard]] std::span<const viewer::SourceLineMapping> source_lines() const noexcept { return lines_; }
    [[nodiscard]] const std::vector<viewer::DataTypeRecord>& debug_types() const noexcept { return types_; }
    [[nodiscard]] std::span<const viewer::DebugFunctionVariableSet> function_variables() const noexcept {
        return variables_;
    }
    [[nodiscard]] std::span<const std::filesystem::path> loaded_debug_files() const noexcept { return files_; }

  private:
    [[nodiscard]] Result<void> initialize(storage::ByteLease, const BinaryOpenOptions&,
                                          std::uint64_t, SnapshotAnnotations, std::stop_token);
    [[nodiscard]] Result<void> load(std::span<const std::filesystem::path>, std::stop_token,
                                    std::vector<SymbolFile>* attempts = nullptr,
                                    const SidecarReader* = nullptr);
    void absorb(viewer::DebugSymbolLoadResult);
    void discover(const std::filesystem::path&);
    void finish();
    [[nodiscard]] std::shared_ptr<AnalysisSnapshot> fork_inputs() const;

    SnapshotId id_{};
    SnapshotAnnotations annotations_{};
    storage::ByteLease bytes_{};
    ImageBinding reader_{};
    std::shared_ptr<const BinaryContainerInfo> container_{};
    std::shared_ptr<const IBinaryImage> image_{};
    viewer::SymbolIndex symbols_{};
    std::size_t accepted_records_{};
    viewer::FunctionIndex functions_{};
    RttiReport rtti_{};
    std::vector<viewer::SourceLineMapping> lines_{};
    std::vector<viewer::DataTypeRecord> types_{};
    std::vector<viewer::DebugFunctionVariableSet> variables_{};
    std::vector<std::filesystem::path> files_{};
    bool embedded_{};
};

} // namespace peelf::operations
