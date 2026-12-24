#include <peelf/projects/project_io.hpp>

#include <peelf/storage/output.hpp>

#include <peelf/storage/bytes.hpp>

namespace viewer {

peelf::Result<std::string> read_project_file(const std::filesystem::path& path) {
    auto file = peelf::storage::load_file(path, peelf::storage::ReadPolicy{kMaxProjectFileBytes});
    if (!file) return std::unexpected(file.error());
    return std::string(file->text());
}

peelf::Result<void> write_analysis_file(const std::filesystem::path& path, std::string_view text) {
    if (path.empty() || path.filename().empty()) {
        return peelf::make_error("Invalid analysis file path");
    }
    if (text.size() > kMaxProjectFileBytes) {
        return peelf::make_error("Project exceeds 64 MiB limit");
    }

    return peelf::storage::save_file(path, text, peelf::storage::project_output);
}

} // namespace viewer
