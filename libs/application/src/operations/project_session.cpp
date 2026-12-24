#include <peelf/application/operations/project_session.hpp>

#include <peelf/foundation/sha256.hpp>

#include <algorithm>
#include <peelf/storage/paths.hpp>
#include <utility>

namespace viewer {

AnalysisProject build_analysis_project(const BinaryModel& model,
                                       const std::filesystem::path& peproj_path,
                                       const std::map<std::uint64_t, Annotation>& annotations,
                                       std::span<const DebugSymbol> symbols,
                                       std::span<const ViewerSelection> history,
                                       std::size_t cursor,
                                       std::string layout,
                                       bool thumb,
                                       std::span<const DecompilerFunctionOverride> decompiler_overrides) {
    AnalysisProject p;
    p.schema_version = AnalysisProject::kCurrentSchemaVersion;
    std::error_code ec;
    const auto raw_src = peelf::storage::native_path_from_utf8(model.file_info().path).value_or(std::filesystem::path{});
    const std::filesystem::path abs_src = raw_src.empty()
                                              ? std::filesystem::path{}
                                              : std::filesystem::absolute(raw_src, ec);
    p.source = (!ec && !abs_src.empty()) ? peelf::storage::native_path_to_utf8(abs_src).value_or(model.file_info().path) : model.file_info().path;

    if (!peproj_path.empty() && !abs_src.empty()) {
        const std::filesystem::path base_dir =
            std::filesystem::absolute(peproj_path, ec).parent_path();
        if (!ec && !base_dir.empty()) {
            const auto rel = std::filesystem::proximate(abs_src, base_dir, ec);
            if (!ec && !rel.empty()) {
                p.relative_source = peelf::storage::project_path_text(rel).value_or("");
            }
        }
    }

    p.source_size = model.bytes().size();
    p.fingerprint = binary_fingerprint(model.bytes());
    p.source_sha256 = peelf::sha256_hex(model.bytes());
    p.saved_unix_ms = next_project_timestamp_ms();
    p.patches = model.changed_intervals();
    p.annotations = annotations;
    p.symbols.assign(symbols.begin(), symbols.end());
    p.bookmarks.assign(model.bookmarks().begin(), model.bookmarks().end());
    p.structure_bindings.assign(model.applied_structures().begin(), model.applied_structures().end());
    p.custom_c_types_source = model.custom_c_types_source();
    p.custom_c_types_abi = static_cast<std::uint32_t>(model.custom_c_types_abi());
    p.custom_types.assign(model.custom_types().begin(), model.custom_types().end());
    p.decompiler_overrides.assign(decompiler_overrides.begin(), decompiler_overrides.end());
    p.history.assign(history.begin(), history.end());
    p.cursor = p.history.empty() ? 0 : std::min(cursor, p.history.size() - 1);
    p.layout = std::move(layout);
    p.thumb = thumb;
    return p;
}

peelf::Result<void> restore_project_patches(BinaryModel& model,
                                            const AnalysisProject& p,
                                            bool allow_modified_binary) {
    const auto valid = validate_project_patches(
        p, model.bytes(), allow_modified_binary, !model.changed_intervals().empty());
    if (!valid) return valid;
    if (p.patches.empty()) {
        return {};
    }
    return model.apply_patch_set(p.patches);
}

peelf::Result<void> replace_project_patches_from_snapshot(BinaryModel& model,
                                                          const AnalysisProject& p,
                                                          bool allow_modified_binary) {
    const auto valid = validate_project_patches(p, model.bytes(), allow_modified_binary, false);
    if (!valid) return valid;
    if (auto reset_res = model.reset_static_patches_to_baseline(); !reset_res.has_value()) {
        return reset_res;
    }
    if (p.patches.empty()) {
        return {};
    }
    return model.apply_patch_set(p.patches);
}

} // namespace viewer
