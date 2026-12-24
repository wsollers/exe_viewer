#if defined(__linux__)
#include "linux_files.hpp"

#include <algorithm>
#include <cerrno>
#include <deque>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace peelf::autostart {
namespace fs = std::filesystem;

std::expected<std::string, std::error_code> read_text(const fs::path& path, std::size_t largest) {
    const auto failed = [](int error) {
        return std::unexpected(std::error_code{error, std::generic_category()});
    };
    // Never waits for the other side of a pipe that lies where a file should be.
    const int file = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (file < 0) {
        return failed(errno);
    }
    struct Closer {
        explicit Closer(int descriptor) noexcept : fd(descriptor) {}
        ~Closer() { ::close(fd); }
        Closer(const Closer&) = delete;
        Closer& operator=(const Closer&) = delete;
        Closer(Closer&&) = delete;
        Closer& operator=(Closer&&) = delete;
        int fd;
    };
    const Closer closer(file);
    struct stat info{};
    if (::fstat(file, &info) != 0) {
        return failed(errno);
    }
    if (!S_ISREG(info.st_mode)) {
        return failed(EINVAL);
    }
    std::string text;
    std::vector<char> block(64u << 10u);
    for (;;) {
        const auto count = ::read(file, block.data(), block.size());
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0) {
            return failed(errno);
        }
        if (count == 0) {
            return text;
        }
        text.append(block.data(), static_cast<std::size_t>(count));
        if (text.size() > largest) {
            return failed(EFBIG);
        }
    }
}

Listing list_folder(const fs::path& folder) {
    Listing out;
    std::error_code error;
    for (fs::directory_iterator it{folder, error}, end; !error && it != end; it.increment(error)) {
        out.paths.push_back(it->path());
    }
    out.denied = error == std::errc::permission_denied;
    std::ranges::sort(out.paths);
    return out;
}

fs::path Root::real(std::string_view path) const {
    return folder_ / fs::path{path}.relative_path();
}

std::string Root::inside(const fs::path& real) const {
    if (folder_ == "/") {
        return real.string();
    }
    return "/" + real.lexically_relative(folder_).string();
}

std::string Root::resolve(std::string_view path) const {
    fs::path done{"/"};
    std::deque<fs::path> parts;
    for (const auto& part : fs::path{path}.relative_path()) {
        parts.push_back(part);
    }
    for (int links = 0; !parts.empty();) {
        const auto part = std::move(parts.front());
        parts.pop_front();
        if (part.empty() || part == ".") {
            continue;
        }
        if (part == "..") {
            done = done.parent_path();
            continue;
        }
        const auto next = done / part;
        std::error_code error;
        const auto status = fs::symlink_status(real(next.native()), error);
        if (error || status.type() == fs::file_type::not_found) {
            return {};
        }
        if (status.type() != fs::file_type::symlink) {
            done = next;
            continue;
        }
        const auto target = fs::read_symlink(real(next.native()), error);
        if (error || ++links > 40) {
            return {};
        }
        if (target.is_absolute()) {
            done = "/";
        }
        const auto relative = target.relative_path();
        parts.insert(parts.begin(), relative.begin(), relative.end());
    }
    return done.string();
}

}  // namespace peelf::autostart
#endif
