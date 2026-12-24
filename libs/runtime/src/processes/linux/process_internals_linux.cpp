#include <peelf/runtime/processes/common/process_internals.hpp>
#include <peelf/runtime/dumps/crash_dump.hpp>
#include <peelf/runtime/gdb/gdb_remote.hpp>

#if defined(__linux__)

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <cstdint>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace peelf {
namespace {

constexpr std::size_t kMaxEnumeratedFds = 4096;

[[nodiscard]] bool read_proc_file(const std::string& path, std::string& out) {
    std::ifstream ifs(path, std::ios::in | std::ios::binary);
    if (!ifs.is_open()) {
        return false;
    }
    constexpr std::size_t limit = 8u << 20u;
    std::array<char, 8192> block;
    out.clear();
    while (ifs.read(block.data(), block.size()) || ifs.gcount()) {
        const auto n = static_cast<std::size_t>(ifs.gcount());
        if (n > limit - out.size()) {
            out.clear();
            errno = EFBIG;
            return false;
        }
        out.append(block.data(), n);
    }
    return ifs.eof() && !ifs.bad();
}

[[nodiscard]] std::string read_symlink_str(const std::string& path) {
    std::array<char, 4096> buf{};
    const ssize_t len = ::readlink(path.c_str(), buf.data(), buf.size() - 1);
    if (len <= 0) {
        return {};
    }
    return std::string(buf.data(), static_cast<std::size_t>(len));
}

}  // namespace

ProcessInternalsSnapshot inspect_process_internals(IProcessSession& session, InternalsSelection selection) {
    if (session.is_crash_dump()) {
        if (const auto* dump = dynamic_cast<const ICrashDumpSession*>(&session)) {
            return dump->crash_internals();
        }
        ProcessInternalsSnapshot snap{};
        snap.handles.status = SubsystemStatus::unavailable("crash_dump", "No handle stream in crash dump");
        snap.sockets.status = SubsystemStatus::unavailable("crash_dump", "Live sockets not captured in crash dump");
        snap.security.status = SubsystemStatus::unavailable("crash_dump", "Live token/seccomp not captured in crash dump");
        return snap;
    }
    if (const auto* remote = dynamic_cast<const IGdbRemoteSession*>(&session); remote != nullptr) {
        return remote->process_internals();
    }

    ProcessInternalsSnapshot snap{};
    const ProcessId pid = session.pid();
    struct PinnedDirectory {
        int fd;
        explicit PinnedDirectory(int value) noexcept : fd(value) {}
        PinnedDirectory(const PinnedDirectory&) = delete;
        PinnedDirectory& operator=(const PinnedDirectory&) = delete;
        PinnedDirectory(PinnedDirectory&&) = delete;
        PinnedDirectory& operator=(PinnedDirectory&&) = delete;
        ~PinnedDirectory() { if (fd >= 0) { ::close(fd); } }
    };
    const PinnedDirectory pin{::open(("/proc/" + std::to_string(pid)).c_str(),
                                     O_DIRECTORY | O_CLOEXEC | O_RDONLY)};
    if (pin.fd < 0 || !session.is_alive()) {
        snap.handles.status = snap.sockets.status = snap.security.status =
            SubsystemStatus::unavailable("procfs", "Process exited or access denied");
        return snap;
    }
    const std::string proc_root = "/proc/self/fd/" + std::to_string(pin.fd);

    // 1. Open file descriptors (/proc/<pid>/fd + /proc/<pid>/fdinfo/<fd>)
    {
        class ScopedDir {
        public:
            explicit ScopedDir(DIR* d) noexcept : dir_(d) {}
            ~ScopedDir() noexcept { reset(); }
            ScopedDir(const ScopedDir&) = delete;
            ScopedDir& operator=(const ScopedDir&) = delete;
            ScopedDir(ScopedDir&& other) noexcept : dir_(std::exchange(other.dir_, nullptr)) {}
            ScopedDir& operator=(ScopedDir&& other) noexcept {
                if (this != &other) {
                    reset(std::exchange(other.dir_, nullptr));
                }
                return *this;
            }
            [[nodiscard]] DIR* get() const noexcept { return dir_; }
            [[nodiscard]] explicit operator bool() const noexcept { return dir_ != nullptr; }
            void reset(DIR* next = nullptr) noexcept {
                if (dir_ != nullptr) {
                    ::closedir(dir_);
                }
                dir_ = next;
            }

        private:
            DIR* dir_{nullptr};
        };

        const std::string fd_dir_path = proc_root + "/fd";
        const ScopedDir dir(::opendir(fd_dir_path.c_str()));
        if (!dir) {
            snap.handles.status = SubsystemStatus::unavailable(
                "/proc/<pid>/fd", "unable to open fd directory (permission denied or exited)");
        } else {
            std::vector<ProcessHandleEntry> handles;
            std::uint32_t total_seen = 0;
            bool capped = false;
            bool any_partial = false;

            for (;;) {
                errno = 0;
                const auto* ent = ::readdir(dir.get());
                if (!ent) {
                    if (errno) { any_partial = true; }
                    break;
                }
                const std::string_view name(ent->d_name);
                if (name == "." || name == "..") {
                    continue;
                }
                std::uint64_t fd_num = 0;
                const auto [ptr, ec] =
                    std::from_chars(name.data(), name.data() + name.size(), fd_num, 10);
                if (ec != std::errc{} || ptr != name.data() + name.size()) {
                    continue;
                }
                ++total_seen;
                if (handles.size() >= kMaxEnumeratedFds) {
                    capped = true;
                    continue;
                }

                const std::string link_path = fd_dir_path + "/" + std::string(name);
                const std::string target = read_symlink_str(link_path);
                if (target.empty()) {
                    any_partial = true;
                    continue;
                }

                bool is_dir = false;
                struct stat st{};
                if (target.starts_with('/') && ::stat(link_path.c_str(), &st) == 0) {
                    is_dir = S_ISDIR(st.st_mode);
                }

                std::string fdinfo_text;
                const std::string fdinfo_path = proc_root + "/fdinfo/" + std::string(name);
                if (!read_proc_file(fdinfo_path, fdinfo_text)) {
                    any_partial = true;
                }

                handles.push_back(build_linux_fd_entry(fd_num, target, fdinfo_text, is_dir));
            }

            std::ranges::sort(handles, {}, &ProcessHandleEntry::handle_or_fd);
            snap.total_os_handle_count = total_seen;
            const std::size_t count = handles.size();
            snap.handles.value = std::move(handles);
            if (capped) {
                snap.handles.status = SubsystemStatus::partial(
                    "/proc/<pid>/fd",
                    "enumerated first " + std::to_string(kMaxEnumeratedFds) + " of " +
                        std::to_string(total_seen) + " open FDs");
            } else if (any_partial) {
                snap.handles.status = SubsystemStatus::partial(
                    "/proc/<pid>/fd+fdinfo",
                    "enumerated " + std::to_string(count) +
                        " FDs (some transient FDs closed or fdinfo restricted)");
            } else {
                snap.handles.status = SubsystemStatus::available(
                    "/proc/<pid>/fd+fdinfo",
                    std::to_string(count) + " open file descriptors");
            }
        }
    }

    if (selection == InternalsSelection::Objects) { return snap; }

    // 2. Network sockets (/proc/<pid>/net/{tcp,tcp6,udp,udp6,unix} correlated with socket:[ino] FDs)
    if (!snap.handles.has_value()) {
        snap.sockets.status = SubsystemStatus::unavailable(
            "/proc/<pid>/net/*",
            "socket FD correlation unavailable because /proc/<pid>/fd could not be read");
    } else {
        std::vector<ProcessSocketEntry> all_net;
        struct NetSource {
            const char* rel_path;
            SocketProtocol proto;
            bool is_unix;
        };
        static constexpr std::array<NetSource, 5> kSources{{
            {"/net/tcp", SocketProtocol::Tcp4, false},
            {"/net/tcp6", SocketProtocol::Tcp6, false},
            {"/net/udp", SocketProtocol::Udp4, false},
            {"/net/udp6", SocketProtocol::Udp6, false},
            {"/net/unix", SocketProtocol::Unix, true},
        }};

        bool partial = !snap.handles.status.ok();
        std::size_t readable_tables = 0;
        for (const auto& src : kSources) {
            std::string content;
            if (!read_proc_file(proc_root + src.rel_path, content)) {
                const bool ipv6 = src.proto == SocketProtocol::Tcp6 || src.proto == SocketProtocol::Udp6;
                if (!ipv6 || errno != ENOENT) { partial = true; }
                continue;
            }
            ++readable_tables;
            auto parsed = src.is_unix ? parse_linux_proc_net_unix(content)
                                      : parse_linux_proc_net_inet(content, src.proto);
            all_net.insert(all_net.end(),
                           std::make_move_iterator(parsed.begin()),
                           std::make_move_iterator(parsed.end()));
        }

        if (readable_tables == 0) {
            snap.sockets.status = SubsystemStatus::unavailable(
                "/proc/<pid>/net", "unable to read network tables");
        } else {
            auto matched = correlate_linux_process_sockets(*snap.handles.value, all_net);
            const std::size_t sock_count = matched.size();
            snap.sockets.value = std::move(matched);
            if (partial) {
                snap.sockets.status = SubsystemStatus::partial(
                    "/proc/<pid>/net",
                    std::to_string(sock_count) +
                        " process sockets matched (incomplete descriptor list or network tables)");
            } else {
                snap.sockets.status = SubsystemStatus::available(
                    "/proc/<pid>/net",
                    std::to_string(sock_count) + " open sockets correlated");
            }
        }
    }

    if (selection != InternalsSelection::All) { return snap; }

    // 3. Security context, capabilities, seccomp, LSM, cgroup, namespaces
    {
        std::string status_text;
        if (!read_proc_file(proc_root + "/status", status_text)) {
            snap.security.status = SubsystemStatus::unavailable(
                "/proc/<pid>/status", "unable to read process status");
        } else {
            std::string lsm_text;
            const bool has_lsm = read_proc_file(proc_root + "/attr/current", lsm_text);
            std::string cgroup_text;
            (void)read_proc_file(proc_root + "/cgroup", cgroup_text);

            std::vector<ProcessNamespaceEntry> ns_entries;
            static constexpr std::array<const char*, 8> kNsNames{{
                "mnt", "pid", "net", "uts", "ipc", "user", "cgroup", "time",
            }};
            for (const char* ns_name : kNsNames) {
                const std::string link = read_symlink_str(proc_root + "/ns/" + ns_name);
                if (!link.empty()) {
                    ns_entries.push_back(ProcessNamespaceEntry{
                        .ns_type = ns_name,
                        .ns_id = link,
                    });
                }
            }

            snap.security.value = parse_linux_security_status(
                status_text, lsm_text, cgroup_text, ns_entries);

            if (!has_lsm && ns_entries.empty()) {
                snap.security.status = SubsystemStatus::partial(
                    "/proc/<pid>/status",
                    "UID/GID, capabilities & seccomp read; LSM/namespaces restricted");
            } else {
                snap.security.status = SubsystemStatus::available(
                    "/proc/<pid>/status+attr+ns",
                    "Linux security profile, capabilities, seccomp & namespaces read");
            }
        }
    }

    return snap;
}

}  // namespace peelf

#endif  // defined(__linux__)
