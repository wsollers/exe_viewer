#include <peelf/projects/project_io.hpp>

#include <peelf/storage/transactions/atomic_file_writer.hpp>

#include <array>
#include <cstdint>
#include <fstream>

namespace viewer {

peelf::Result<std::string> read_project_file(const std::filesystem::path& path) {
    std::error_code ec;
    if (!std::filesystem::is_regular_file(path, ec) || ec) {
        return peelf::make_error("Cannot open project");
    }
    const std::uintmax_t disk_size = std::filesystem::file_size(path, ec);
    if (ec) {
        return peelf::make_error("Cannot open project");
    }
    if (disk_size > kMaxProjectFileBytes) {
        return peelf::make_error("Project exceeds 64 MiB limit");
    }

    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return peelf::make_error("Cannot open project");
    }
    std::string text;
    text.reserve(static_cast<std::size_t>(disk_size));
    std::array<char, 65536> buf{};
    while (in) {
        in.read(buf.data(), static_cast<std::streamsize>(buf.size()));
        const auto got = static_cast<std::size_t>(in.gcount());
        if (got == 0) break;
        if (got > kMaxProjectFileBytes - text.size()) {
            return peelf::make_error("Project exceeds 64 MiB limit");
        }
        text.append(buf.data(), got);
    }
    if (!in.eof() && in.fail()) {
        return peelf::make_error("Cannot read project");
    }
    return text;
}

peelf::Result<void> write_analysis_file(const std::filesystem::path& path, std::string_view text) {
    if (path.empty() || path.filename().empty()) {
        return peelf::make_error("Invalid analysis file path");
    }
    if (text.size() > kMaxProjectFileBytes) {
        return peelf::make_error("Project exceeds 64 MiB limit");
    }

    return peelf::detail::write_text_atomically(
        path, text, /*overwrite=*/true, /*create_parent_dirs=*/true);
}

} // namespace viewer
