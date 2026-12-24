#if defined(__linux__)
#include "../common/native_observer.hpp"

#include <peelf/runtime/processes/common/resource_match.hpp>

#include <array>
#include <cerrno>
#include <charconv>
#include <dirent.h>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <pwd.h>
#include <set>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_map>
#include <utility>
#include <vector>

namespace peelf::sampling {
namespace {

class Descriptor {
public:
    explicit Descriptor(int fd) noexcept : fd_(fd) {}
    Descriptor(const Descriptor&) = delete;
    Descriptor& operator=(const Descriptor&) = delete;
    Descriptor(Descriptor&&) = delete;
    Descriptor& operator=(Descriptor&&) = delete;
    ~Descriptor() { if (fd_ >= 0) { ::close(fd_); } }
    [[nodiscard]] int get() const noexcept { return fd_; }
    [[nodiscard]] int release() noexcept { return std::exchange(fd_, -1); }

private:
    int fd_;
};
struct CloseDirectory {
    void operator()(DIR* dir) const noexcept { ::closedir(dir); }
};
using Directory = std::unique_ptr<DIR, CloseDirectory>;

/// A whole proc file, or the error number.
[[nodiscard]] std::expected<std::string, int> read_file(int directory, const std::string& name) {
    constexpr std::size_t kLargest = 64u << 20u;
    const Descriptor file(::openat(directory, name.c_str(), O_RDONLY | O_CLOEXEC));
    if (file.get() < 0) {
        return std::unexpected(errno);
    }
    std::string text;
    std::vector<char> block(64u << 10u);
    for (;;) {
        const auto count = ::read(file.get(), block.data(), block.size());
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0) {
            return std::unexpected(errno);
        }
        if (count == 0) {
            return text;
        }
        if (text.size() + static_cast<std::size_t>(count) > kLargest) {
            return std::unexpected(EFBIG);
        }
        text.append(block.data(), static_cast<std::size_t>(count));
    }
}

[[nodiscard]] std::expected<std::string, int> read_link(int directory, const char* name) {
    std::array<char, 4097> buffer;
    const auto count = ::readlinkat(directory, name, buffer.data(), buffer.size());
    if (count < 0) {
        return std::unexpected(errno);
    }
    return std::string(buffer.data(), static_cast<std::size_t>(count));
}

[[nodiscard]] bool refused(int error) noexcept { return error == EACCES || error == EPERM; }

/// What names a file on every path to it, such as a hard link.
struct FileIdentity {
    std::uint32_t major{}, minor{};
    std::uint64_t inode{};
    bool operator==(const FileIdentity&) const = default;
};
/// Never asks a file server, which could block for as long as the server is away.
[[nodiscard]] std::optional<FileIdentity> identify(int directory, const char* name) {
    struct statx found{};
    if (::statx(directory, name, AT_STATX_DONT_SYNC | AT_NO_AUTOMOUNT, STATX_INO, &found) != 0 ||
        (found.stx_mask & STATX_INO) == 0) {
        return std::nullopt;
    }
    return FileIdentity{found.stx_dev_major, found.stx_dev_minor, found.stx_ino};
}

struct Wanted {
    std::vector<std::string> paths{};
    bool folder{};
    bool missing{};
    std::optional<FileIdentity> file{};
};

[[nodiscard]] Wanted resolve(const ResourceQuery& query) {
    Wanted out;
    if (query.target != ResourceQuery::Target::Path) {
        return out;
    }
    std::error_code error;
    const auto given = std::filesystem::absolute(query.text, error).lexically_normal();
    out.paths.push_back(error ? query.text : given.native());
    const auto real = std::filesystem::canonical(given, error);
    if (!error) {
        out.paths.push_back(real.native());
        out.folder = std::filesystem::is_directory(real, error);
        if (!out.folder) {
            out.file = identify(AT_FDCWD, real.c_str());
        }
    } else {
        // A deleted file or folder can still be in use. Its parents may contain links.
        out.missing = true;
        out.folder = true;
        const auto parent = std::filesystem::weakly_canonical(given, error);
        if (!error) {
            out.paths.push_back(parent.native());
        }
    }
    return out;
}

struct SocketHolder {
    const ProcessCounters* process;
    std::uint64_t handle;
    bool reported{};
};

class Search {
public:
    Search(ResourceUses& out, const ResourceQuery& query, const CounterFrame& frame,
           const ProcessTable& processes, std::stop_token stop)
        : out_(out), query_(query), frame_(frame), processes_(processes), stop_(std::move(stop)),
          wanted_(resolve(query)), matcher_(query, wanted_.paths, wanted_.folder, false),
          end_(Clock::now() + query.time_limit) {
        out_.path_missing = wanted_.missing;
        out_.administrator = ::geteuid() == 0;
    }

    void run() {
        for (const auto& [pid, process] : processes_) {
            if (query_.pid && pid != *query_.pid) {
                continue;
            }
            if (ended()) {
                return;
            }
            scan(*process);
        }
        if (matcher_.wants_sockets()) {
            join_sockets();
        }
        // The socket tables are complete by themselves. Reading every process only names the
        // holders, so nothing is missing when each socket found has one.
        if (!matcher_.wants_names() && !query_.pid &&
            std::ranges::none_of(out_.rows, [](const ResourceUse& row) {
                return row.holder == ResourceUse::Holder::Hidden;
            })) {
            out_.unreadable = 0;
        }
    }

private:
    [[nodiscard]] bool ended() {
        out_.timed_out = out_.timed_out || Clock::now() >= end_;
        return out_.timed_out || out_.rows_capped || stop_.stop_requested();
    }

    void add(ResourceUse row) {
        if (out_.rows.size() >= query_.max_rows) {
            out_.rows_capped = true;
            return;
        }
        out_.rows.push_back(std::move(row));
    }
    void add(const ProcessCounters& process, UseKind kind, std::string target, std::string access) {
        auto row = use_of(frame_, process);
        row.kind = kind;
        row.target = std::move(target);
        row.access = std::move(access);
        add(std::move(row));
    }

    void scan(const ProcessCounters& process) {
        const Descriptor directory(::open(("/proc/" + std::to_string(process.pid)).c_str(),
                                          O_DIRECTORY | O_CLOEXEC | O_RDONLY));
        const auto stat = directory.get() < 0 ? std::unexpected(errno)
                                              : read_file(directory.get(), "stat");
        if (!stat) {
            out_.unreadable += refused(stat.error()) ? 1U : 0U;
            return;  // Otherwise it has ended.
        }
        // The directory stays with one process, so a PID that was used again shows here.
        const auto sample = parse_linux_task_stat_sample(*stat);
        if (!process.creation || sample.start_ticks != process.creation->value ||
            sample.state_char == 'Z' || sample.state_char == 'X' || is_linux_kernel_thread(*stat)) {
            return;
        }
        ++out_.processes;
        bool hidden = false;
        if (matcher_.wants_names()) {
            const auto program = scan_link(directory.get(), process, UseKind::Program, "exe", hidden);
            scan_link(directory.get(), process, UseKind::WorkingFolder, "cwd", hidden);
            scan_link(directory.get(), process, UseKind::RootFolder, "root", hidden);
            if (query_.wants(UseKind::Mapped)) {
                scan_maps(directory.get(), process, program, hidden);
            }
        }
        if (matcher_.wants_sockets()) {
            note_network(directory.get(), process.pid);
        }
        scan_descriptors(directory.get(), process, hidden);
        out_.unreadable += hidden ? 1U : 0U;
    }

    std::string scan_link(int directory, const ProcessCounters& process, UseKind kind,
                          const char* name, bool& hidden) {
        auto target = read_link(directory, name);
        if (!target) {
            hidden = hidden || refused(target.error());
            return {};
        }
        if ((kind != UseKind::RootFolder || *target != "/") && matches(kind, *target, directory, name)) {
            add(process, kind, *target, {});
        }
        return *std::move(target);
    }

    [[nodiscard]] bool matches(UseKind kind, const std::string& target, int directory,
                               const char* name) const {
        if (matcher_.name(kind, target)) {
            return true;
        }
        return wanted_.file && query_.wants(kind) && target.starts_with('/') &&
               identify(directory, name) == wanted_.file;
    }

    void scan_maps(int directory, const ProcessCounters& process, const std::string& program,
                   bool& hidden) {
        const auto maps = read_file(directory, "maps");
        if (!maps) {
            hidden = hidden || refused(maps.error());
            out_.source_failed = out_.source_failed || maps.error() == EFBIG;
            return;
        }
        for (auto& path : parse_linux_mapped_files(*maps)) {
            if (path != program && matcher_.name(UseKind::Mapped, path)) {
                add(process, UseKind::Mapped, std::move(path), {});
            }
        }
    }

    void scan_descriptors(int directory, const ProcessCounters& process, bool& hidden) {
        Descriptor folder(::openat(directory, "fd", O_RDONLY | O_CLOEXEC | O_DIRECTORY));
        const Directory list(folder.get() < 0 ? nullptr : ::fdopendir(folder.get()));
        if (!list) {
            hidden = hidden || refused(errno);
            return;
        }
        const int fds = folder.release();  // Closed with `list`.
        while (!ended()) {
            const auto* entry = ::readdir(list.get());
            if (entry == nullptr) {
                break;
            }
            const std::string_view name(entry->d_name);
            std::uint64_t number = 0;
            const auto [end, error] =
                std::from_chars(name.data(), name.data() + name.size(), number);
            if (error != std::errc{} || end != name.data() + name.size()) {
                continue;
            }
            const auto target = read_link(fds, entry->d_name);
            if (!target) {
                hidden = hidden || refused(target.error());
                continue;
            }
            const auto entry_of = build_linux_fd_entry(number, *target, {});
            if (entry_of.kind == ProcessHandleKind::Socket) {
                if (matcher_.wants_sockets() && entry_of.inode) {
                    holders_[*entry_of.inode].push_back({&process, number});
                }
                continue;
            }
            if (matcher_.wants_names()) {
                scan_descriptor(directory, fds, process, entry->d_name, number, *target);
            }
        }
    }

    void scan_descriptor(int directory, int fds, const ProcessCounters& process, const char* name,
                         std::uint64_t number, const std::string& target) {
        auto kind = kind_of(build_linux_fd_entry(number, target, {}).kind);
        // Only a closer look tells a folder from a file, so look when either may match.
        const bool plain = kind == UseKind::File;
        if (!matches(kind, target, fds, name) &&
            !(plain && matches(UseKind::Folder, target, fds, name))) {
            return;
        }
        const auto text = read_file(directory, std::string{"fdinfo/"} + name).value_or("");
        const auto info = parse_linux_fdinfo(text);
        if (plain) {
            struct statx found{};
            if (::statx(fds, name, AT_STATX_DONT_SYNC | AT_NO_AUTOMOUNT, STATX_TYPE, &found) == 0 &&
                S_ISDIR(found.stx_mode)) {
                kind = UseKind::Folder;
            }
            if (!query_.wants(kind)) {
                return;
            }
        }
        auto row = use_of(frame_, process);
        row.kind = kind;
        row.target = target;
        row.handle = number;
        if (info.raw_flags) {
            constexpr std::uint64_t kPathOnly = 010000000;
            const auto mode = *info.raw_flags & 3U;
            row.access = (*info.raw_flags & kPathOnly) != 0
                             ? std::string{}
                             : access_text(mode == 0 || mode == 2, mode == 1 || mode == 2);
        }
        add(std::move(row));
    }

    [[nodiscard]] static UseKind kind_of(ProcessHandleKind kind) noexcept {
        switch (kind) {
        case ProcessHandleKind::File:      return UseKind::File;
        case ProcessHandleKind::Directory: return UseKind::Folder;
        case ProcessHandleKind::Device:    return UseKind::Device;
        case ProcessHandleKind::Pipe:      return UseKind::Pipe;
        default:                           return UseKind::Object;
        }
    }

    /// Containers have their own socket tables. One process of each is enough to read them.
    void note_network(int directory, ProcessId pid) {
        if (auto space = read_link(directory, "ns/net")) {
            networks_.try_emplace(*std::move(space), std::to_string(pid));
        }
    }

    void join_sockets() {
        networks_[read_link(AT_FDCWD, "/proc/self/ns/net").value_or("")] = "self";
        struct Table {
            const char* name;
            SocketProtocol protocol;
        };
        constexpr std::array<Table, 5> kTables{{{"tcp", SocketProtocol::Tcp4},
                                                {"tcp6", SocketProtocol::Tcp6},
                                                {"udp", SocketProtocol::Udp4},
                                                {"udp6", SocketProtocol::Udp6},
                                                {"unix", SocketProtocol::Unix}}};
        for (const auto& [space, process] : networks_) {
            for (const auto& table : kTables) {
                if (ended()) {
                    return;
                }
                const auto text =
                    read_file(AT_FDCWD, "/proc/" + process + "/net/" + table.name);
                if (!text) {
                    // Without IPv6 its tables do not exist, and another process may have ended.
                    out_.source_failed = out_.source_failed || text.error() != ENOENT;
                    continue;
                }
                const auto sockets = table.protocol == SocketProtocol::Unix
                                         ? parse_linux_proc_net_unix(*text)
                                         : parse_linux_proc_net_inet(*text, table.protocol, true);
                for (const auto& socket : sockets) {
                    join(socket);
                }
            }
        }
        // Raw, packet and netlink sockets are in none of these tables.
        for (const auto& [inode, holders] : holders_) {
            for (const auto& holder : holders) {
                const auto text = "socket:[" + std::to_string(inode) + "]";
                if (!holder.reported && matcher_.socket({.protocol = SocketProtocol::Unix,
                                                         .local_endpoint = text})) {
                    auto row = use_of(frame_, *holder.process);
                    row.kind = UseKind::Socket;
                    row.type = "other";
                    row.target = text;
                    row.handle = holder.handle;
                    add(std::move(row));
                }
            }
        }
    }

    void join(const ProcessSocketEntry& socket) {
        const auto held = socket.inode == 0 ? holders_.end() : holders_.find(socket.inode);
        if (held != holders_.end()) {
            for (auto& holder : held->second) {
                holder.reported = true;
            }
        }
        if (!matcher_.socket(socket)) {
            return;
        }
        if (held == holders_.end()) {
            if (query_.pid) {
                return;
            }
            auto row = socket_use(socket);
            row.owner = socket.uid && socket.inode != 0 ? std::to_string(*socket.uid) : std::string{};
            row.holder = socket.inode != 0 && out_.unreadable > 0 ? ResourceUse::Holder::Hidden
                                                                  : ResourceUse::Holder::None;
            add(std::move(row));
            return;
        }
        for (const auto& holder : held->second) {
            auto row = socket_use(socket);
            auto named = use_of(frame_, *holder.process);
            row.pid = named.pid;
            row.creation = named.creation;
            row.process = std::move(named.process);
            row.owner = std::move(named.owner);
            row.service = std::move(named.service);
            row.handle = holder.handle;
            add(std::move(row));
        }
    }

    ResourceUses& out_;
    const ResourceQuery& query_;
    const CounterFrame& frame_;
    const ProcessTable& processes_;
    std::stop_token stop_;
    Wanted wanted_;
    ResourceMatcher matcher_;
    Clock::time_point end_;
    std::unordered_map<std::uint64_t, std::vector<SocketHolder>> holders_{};
    std::map<std::string, std::string> networks_{};  ///< Namespace and a process inside it.
};

}  // namespace

std::string account_name(const std::string& identifier) {
    uid_t uid{};
    const auto* end = identifier.data() + identifier.size();
    if (const auto parsed = std::from_chars(identifier.data(), end, uid);
        parsed.ec != std::errc{} || parsed.ptr != end) {
        return identifier;
    }
    std::vector<char> buffer(16u << 10u);
    passwd entry{};
    passwd* found = nullptr;
    return ::getpwuid_r(uid, &entry, buffer.data(), buffer.size(), &found) == 0 && found != nullptr
               ? std::string{found->pw_name}
               : identifier;
}

Result<void> collect_uses(ResourceUses& out, const ResourceQuery& query, const CounterFrame& frame,
                          const ProcessTable& processes, std::stop_token stop) {
    Search(out, query, frame, processes, std::move(stop)).run();
    return {};
}

}  // namespace peelf::sampling
#endif
