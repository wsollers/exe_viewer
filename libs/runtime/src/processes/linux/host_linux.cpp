#if defined(__linux__)
#include "../common/native_observer.hpp"

#include <peelf/runtime/processes/common/linux_host.hpp>

#include <cerrno>
#include <expected>
#include <fcntl.h>
#include <sys/statvfs.h>
#include <unistd.h>

namespace peelf::sampling {
namespace {

// Tables of large machines stay far below this.
constexpr std::size_t kMaxHostText = 4u << 20u;

[[nodiscard]] Reason failure() noexcept {
    switch (errno) {
    case EPERM: case EACCES: return Reason::Denied;
    case ENOENT: case EOPNOTSUPP: return Reason::Unsupported;
    default: return Reason::SourceFailed;
    }
}

[[nodiscard]] std::expected<std::string, Reason> read_table(const char* path) {
    const int file = ::open(path, O_RDONLY | O_CLOEXEC);
    if (file < 0) { return std::unexpected(failure()); }
    std::string text;
    std::expected<std::string, Reason> out = std::unexpected(Reason::SourceCapped);
    while (text.size() < kMaxHostText) {
        const auto used = text.size();
        text.resize(used + 16'384);
        const auto n = ::read(file, text.data() + used, text.size() - used);
        const auto why = n < 0 ? failure() : Reason::None;
        text.resize(used + static_cast<std::size_t>(std::max<ssize_t>(n, 0)));
        if (n < 0 && errno == EINTR) { continue; }
        if (n < 0) { out = std::unexpected(why); break; }
        if (n == 0) { out = std::move(text); break; }
    }
    ::close(file);
    return out;
}

[[nodiscard]] bool idle_virtual_device(const DeviceCounters& device) {
    const auto numbered = [&](std::string_view prefix) {
        const std::string_view name = device.name;
        return name.starts_with(prefix) && name.size() > prefix.size() &&
               name.substr(prefix.size()).find_first_not_of("0123456789") == name.npos;
    };
    return (numbered("loop") || numbered("ram")) && device.read_ops.value() == 0u &&
           device.write_ops.value() == 0u;
}

void read_pressure(PressureTimes& out) {
    const auto read = [](const char* path) {
        const auto text = read_table(path);
        return text ? parse_linux_pressure(*text)
                    : LinuxPressure{Count::missing(text.error()), Count::missing(text.error())};
    };
    out.cpu_some = read("/proc/pressure/cpu").some;
    const auto memory = read("/proc/pressure/memory");
    const auto io = read("/proc/pressure/io");
    out.memory_some = memory.some;
    out.memory_full = memory.full;
    out.io_some = io.some;
    out.io_full = io.full;
}

void read_filesystems(HostCounters& host) {
    const auto text = read_table("/proc/self/mountinfo");
    if (!text) {
        host.filesystems_reason = text.error();
        return;
    }
    auto mounts = parse_linux_mountinfo(*text);
    host.filesystems_reason = mounts.reason;
    for (auto& mount : mounts.rows) {
        FilesystemUsage row{.name = std::move(mount.point), .type = std::move(mount.type)};
        struct statvfs usage{};
        if (!mount.local) {
            row.total_bytes = row.available_bytes = Count::missing(Reason::NotRequested);
        } else if (::statvfs(row.name.c_str(), &usage) != 0) {
            row.total_bytes = row.available_bytes = Count::missing(failure());
        } else {
            const auto bytes = [&](std::uint64_t blocks) {
                return usage.f_frsize != 0 && blocks > UINT64_MAX / usage.f_frsize
                           ? Count::missing(Reason::Overflow)
                           : Count::complete(blocks * usage.f_frsize);
            };
            row.total_bytes = bytes(usage.f_blocks);
            row.available_bytes = bytes(usage.f_bavail);
        }
        host.filesystems.push_back(std::move(row));
    }
}
} // namespace

HostCounters collect_host() {
    HostCounters host;
    host.read.begin_ns = now_ns();
    if (const auto text = read_table("/proc/stat")) {
        auto times = parse_linux_cpu_times(*text);
        host.cpu = times.total;
        host.cores = std::move(times.cores);
        host.cores_reason = host.cores.empty() ? Reason::SourceFailed : Reason::None;
    } else {
        host.cpu = {Count::missing(text.error()), Count::missing(text.error())};
        host.cores_reason = text.error();
    }
    // The processor clock is the denominator, so its reading decides the interval.
    host.read.end_ns = now_ns();
    read_pressure(host.pressure);
    if (const auto text = read_table("/proc/loadavg")) {
        const auto load = parse_linux_loadavg(*text);
        host.load_1m = load.one;
        host.load_5m = load.five;
        host.load_15m = load.fifteen;
    } else {
        host.load_1m = host.load_5m = host.load_15m = Count::missing(text.error());
    }
    if (const auto text = read_table("/proc/meminfo")) {
        const auto memory = parse_linux_meminfo(*text);
        host.memory_total_bytes = memory.total_bytes;
        host.memory_available_bytes = memory.available_bytes;
        host.swap_total_bytes = memory.swap_total_bytes;
        host.swap_used_bytes = memory.swap_used_bytes;
        host.commit_limit_bytes = memory.commit_limit_bytes;
        host.commit_used_bytes = memory.commit_used_bytes;
    } else {
        host.memory_total_bytes = host.memory_available_bytes = host.swap_total_bytes =
            host.swap_used_bytes = host.commit_limit_bytes = host.commit_used_bytes =
            Count::missing(text.error());
    }
    const auto uptime = read_table("/proc/uptime");
    host.uptime_ns = uptime ? parse_linux_uptime(*uptime) : Count::missing(uptime.error());
    if (const auto text = read_table("/proc/diskstats")) {
        auto disks = parse_linux_diskstats(*text);
        host.devices_reason = disks.reason;
        host.devices = std::move(disks.rows);
        std::erase_if(host.devices, idle_virtual_device);
    } else {
        host.devices_reason = text.error();
    }
    if (const auto text = read_table("/proc/net/dev")) {
        auto links = parse_linux_net_dev(*text);
        host.interfaces_reason = links.reason;
        host.interfaces = std::move(links.rows);
    } else {
        host.interfaces_reason = text.error();
    }
    read_filesystems(host);
    return host;
}
} // namespace peelf::sampling
#endif
