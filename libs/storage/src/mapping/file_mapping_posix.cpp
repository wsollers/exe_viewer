#ifndef _WIN32

#include <peelf/storage/mapping/file_mapping.hpp>

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <limits>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

namespace peelf {

std::error_code PosixFileMappingBackend::open_and_map(PosixFileMappingBackend& self,
                                                     const std::string& path,
                                                     MapMode mode,
                                                     void** out_ptr,
                                                     std::size_t* out_size) noexcept
{
    *out_ptr = nullptr;
    *out_size = 0;

    int flags = (mode == MapMode::read_only) ? O_RDONLY : O_RDWR;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    const int fd = ::open(path.c_str(), flags);
    if (fd < 0) return make_error_code(MapErrc::open_failed);
#ifndef O_CLOEXEC
    const int fd_flags = ::fcntl(fd, F_GETFD);
    if (fd_flags < 0 || ::fcntl(fd, F_SETFD, fd_flags | FD_CLOEXEC) != 0) {
        ::close(fd);
        return make_error_code(MapErrc::open_failed);
    }
#endif

    struct stat st {};
    if (::fstat(fd, &st) != 0) {
        ::close(fd);
        return make_error_code(MapErrc::stat_failed);
    }

    if (st.st_size <= 0) {
        ::close(fd);
        return make_error_code(MapErrc::size_zero);
    }

    if (static_cast<std::uintmax_t>(st.st_size) >
        static_cast<std::uintmax_t>(std::numeric_limits<std::size_t>::max())) {
        ::close(fd);
        return make_error_code(MapErrc::stat_failed);
    }
    const std::size_t size = static_cast<std::size_t>(st.st_size);

    const int prot = (mode == MapMode::read_only) ? PROT_READ : (PROT_READ | PROT_WRITE);
    void* ptr = ::mmap(nullptr, size, prot, MAP_SHARED, fd, 0);
    if (ptr == MAP_FAILED) {
        ::close(fd);
        return make_error_code(MapErrc::map_failed);
    }

    self.fd = fd;
    *out_ptr = ptr;
    *out_size = size;
    return {};
}

std::error_code PosixFileMappingBackend::unmap_and_close(PosixFileMappingBackend& self,
                                                        void* ptr,
                                                        std::size_t size) noexcept
{
    std::error_code ec{};

    if (ptr && size) {
        if (::munmap(ptr, size) != 0) {
            ec = make_error_code(MapErrc::unmap_failed);
        }
    }
    if (self.fd >= 0) {
        ::close(self.fd);
        self.fd = -1;
    }
    return ec;
}

std::error_code PosixFileMappingBackend::flush(PosixFileMappingBackend&,
                                              void* ptr,
                                              std::size_t size) noexcept
{
    if (!ptr || !size) return {};
    if (::msync(ptr, size, MS_SYNC) != 0) return make_error_code(MapErrc::flush_failed);
    return {};
}

} // namespace peelf

#endif
