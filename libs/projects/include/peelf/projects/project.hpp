#pragma once
#include <peelf/analysis/references/reference_index.hpp>
#include <peelf/editing/patches/patching.hpp>
#include <peelf/projects/project_io.hpp>
#include <peelf/projects/selection.hpp>
#include <peelf/symbols/index/data_types.hpp>

#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace viewer {

struct AnalysisProject {
    static constexpr int kCurrentSchemaVersion = 2;

    int schema_version = kCurrentSchemaVersion;
    bool migrated_from_v1 = false;
    std::string source;
    std::string relative_source;
    std::string source_sha256;
    std::uint64_t source_size{};
    std::uint64_t fingerprint{};
    std::uint64_t saved_unix_ms{};
    std::vector<peelf::PatchInterval> patches;
    std::map<std::uint64_t, Annotation> annotations;
    std::vector<DebugSymbol> symbols;
    std::vector<Bookmark> bookmarks;
    std::vector<AppliedStructureBinding> structure_bindings;
    std::string custom_c_types_source;
    std::uint32_t custom_c_types_abi = 0;
    std::vector<DataTypeRecord> custom_types;
    std::vector<DecompilerFunctionOverride> decompiler_overrides;
    std::vector<ViewerSelection> history;
    std::size_t cursor{};
    std::string layout;
    bool thumb = false;
};

enum class ProjectBinaryMatchStatus : std::uint8_t {
    ExactMatch,
    ModifiedMismatch,
    RelocationNeeded,
    ReadError,
};

struct ProjectBinaryResolution {
    ProjectBinaryMatchStatus status = ProjectBinaryMatchStatus::RelocationNeeded;
    std::filesystem::path resolved_path;
    std::vector<std::filesystem::path> tried_paths;
    std::string actual_sha256;
    std::uint64_t actual_size = 0;
    std::uint64_t actual_fingerprint = 0;
    std::string diagnostic;
};

[[nodiscard]] std::uint64_t binary_fingerprint(std::span<const std::uint8_t>) noexcept;
[[nodiscard]] std::uint64_t next_project_timestamp_ms() noexcept;

[[nodiscard]] std::string encode_project(const AnalysisProject&);
[[nodiscard]] peelf::Result<AnalysisProject> decode_project(std::string_view);

[[nodiscard]] ProjectBinaryResolution resolve_project_binary_path(
    const AnalysisProject& project,
    const std::filesystem::path& peproj_path,
    const std::filesystem::path& manual_relocated_path = {});

[[nodiscard]] peelf::Result<void> validate_project_patches(
    const AnalysisProject& project,
    std::span<const std::uint8_t> source,
    bool allow_modified_binary,
    bool has_existing_edits);

// Off-/mnt/c autosave & crash-recovery journal helpers.
[[nodiscard]] std::filesystem::path default_project_recovery_directory();
[[nodiscard]] std::filesystem::path project_recovery_journal_path(
    const std::filesystem::path& key_path,
    const std::filesystem::path& recovery_dir = default_project_recovery_directory());
[[nodiscard]] peelf::Result<std::filesystem::path> write_recovery_journal(
    const AnalysisProject& project,
    const std::filesystem::path& key_path,
    const std::filesystem::path& recovery_dir = default_project_recovery_directory());
[[nodiscard]] std::optional<AnalysisProject> check_newer_recovery_journal(
    const std::filesystem::path& key_path,
    std::uint64_t baseline_saved_unix_ms = 0,
    const std::filesystem::path& recovery_dir = default_project_recovery_directory());
void clear_recovery_journal(
    const std::filesystem::path& key_path,
    const std::filesystem::path& recovery_dir = default_project_recovery_directory());

} // namespace viewer
