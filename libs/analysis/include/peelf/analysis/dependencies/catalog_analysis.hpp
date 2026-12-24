#pragma once
#include <filesystem>
#include <peelf/images/dependencies/dependency_tree.hpp>
#include <peelf/runtime/contracts/process.hpp>
namespace peelf {
struct DependencyInputs {
    std::filesystem::path root_path{}, sysroot{};
    std::vector<std::filesystem::path> search_roots{};
    std::uint32_t max_depth{8};
    LoaderProfile loader{};
    std::string cwd{}, system_folder{};
    std::vector<std::string> ld_library_paths{};
    std::vector<ObservedModule> observed{};
    bool recorded_root{};
};
[[nodiscard]] std::vector<std::filesystem::path> parse_search_roots_list(std::string_view text);
[[nodiscard]] Result<Resolution>
resolve_module_files(const ObservedModule&, const std::filesystem::path& sysroot,
                     std::span<const std::filesystem::path> folders, std::stop_token stop = {});
void record_modules(DependencyInputs&, std::span<const ModuleInfo>);
[[nodiscard]] Result<DependencyGraph>
analyze_dependencies(const IBinaryImage&, const DependencyInputs&, std::stop_token stop = {});
[[nodiscard]] Result<DependencyGraph> analyze_dependencies_from_file(const std::filesystem::path&,
                                                                     DependencyInputs inputs = {},
                                                                     std::stop_token stop = {});
} // namespace peelf
