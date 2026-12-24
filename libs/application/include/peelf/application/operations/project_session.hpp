#pragma once

#include <peelf/application/sessions/binary_model.hpp>
#include <peelf/projects/project.hpp>

namespace viewer {

[[nodiscard]] AnalysisProject build_analysis_project(
    const BinaryModel& model,
    const std::filesystem::path& peproj_path = {},
    const std::map<std::uint64_t, Annotation>& annotations = {},
    std::span<const DebugSymbol> symbols = {},
    std::span<const ViewerSelection> history = {},
    std::size_t cursor = 0,
    std::string layout = {},
    bool thumb = false,
    std::span<const DecompilerFunctionOverride> decompiler_overrides = {});

[[nodiscard]] peelf::Result<void> restore_project_patches(
    BinaryModel&,
    const AnalysisProject&,
    bool allow_modified_binary = false);

[[nodiscard]] peelf::Result<void> replace_project_patches_from_snapshot(
    BinaryModel&,
    const AnalysisProject&,
    bool allow_modified_binary = false);

} // namespace viewer
