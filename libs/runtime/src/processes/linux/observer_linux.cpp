#if defined(__linux__)
#include "../common/native_observer.hpp"

#include <peelf/runtime/processes/common/linux_host.hpp>

#include <array>
#include <cerrno>
#include <charconv>
#include <dirent.h>
#include <fcntl.h>
#include <limits>
#include <sys/stat.h>
#include <unistd.h>

namespace peelf::sampling {
namespace {
struct Fd {
    int value;
    explicit Fd(int fd) noexcept : value(fd) {}
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    Fd(Fd&&) = delete;
    Fd& operator=(Fd&&) = delete;
    ~Fd() { if (value >= 0) { ::close(value); } }
};
struct CloseDirectory {
    void operator()(DIR* dir) const noexcept { ::closedir(dir); }
};
using Directory = std::unique_ptr<DIR, CloseDirectory>;

Reason failure() noexcept {
    switch (errno) {
    case EPERM: case EACCES: return Reason::Denied;
    case ENOENT: case ESRCH: return Reason::Exited;
    default: return Reason::SourceFailed;
    }
}

using Text = std::expected<std::string, Reason>;
Text read_at(int pin, const char* name) {
    Fd file(::openat(pin, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    if (file.value < 0) { return std::unexpected(failure()); }
    std::array<char, 8192> bytes;
    std::size_t used{};
    while (used < bytes.size()) {
        const auto n = ::read(file.value, bytes.data() + used, bytes.size() - used);
        if (n < 0 && errno == EINTR) { continue; }
        if (n < 0) { return std::unexpected(failure()); }
        if (!n) { return std::string(bytes.data(), used); }
        used += static_cast<std::size_t>(n);
    }
    return std::unexpected(Reason::SourceCapped);
}

Count number(std::string_view input, std::string_view prefix) {
    const auto at = input.find(prefix);
    if (at != input.npos) {
        input.remove_prefix(at + prefix.size());
        while (input.starts_with(' ')) { input.remove_prefix(1); }
        std::uint64_t value{};
        const auto [end, ec] = std::from_chars(input.data(), input.data() + input.size(), value);
        if (ec == std::errc{} && (end == input.data() + input.size() || *end == '\n' || *end == ' ')) {
            return Count::complete(value);
        }
    }
    return Count::missing(Reason::SourceFailed);
}

Count descriptors(int pin, std::stop_token stop) {
    struct stat st{};
    if (::fstatat(pin, "fd", &st, AT_SYMLINK_NOFOLLOW) == 0 && st.st_size > 0) {
        return Count::complete(static_cast<std::uint64_t>(st.st_size));
    }
    Fd fd(::openat(pin, "fd", O_RDONLY | O_CLOEXEC | O_DIRECTORY));
    if (fd.value < 0) { return Count::missing(failure()); }
    Directory dir(::fdopendir(fd.value));
    if (!dir) { return Count::missing(failure()); }
    fd.value = -1;
    std::uint64_t count{};
    while (!stop.stop_requested()) {
        errno = 0;
        const auto* entry = ::readdir(dir.get());
        if (!entry) { return errno ? Count::missing(failure()) : Count::complete(count); }
        if (entry->d_name[0] != '.' && ++count == 65536) { return Count::lower_bound(count); }
    }
    return Count::missing(Reason::SourceFailed);
}

ProcessCounters observe(ProcessId pid, const SampleRequest& request, std::stop_token stop,
                        bool optional, long page_size, Labels& labels) {
    ProcessCounters row{.pid = pid};
    row.read.begin_ns = now_ns();
    Fd dir(::open(("/proc/" + std::to_string(pid)).c_str(), O_DIRECTORY | O_CLOEXEC | O_RDONLY));
    const Text text = dir.value < 0 ? Text(std::unexpected(failure())) : read_at(dir.value, "stat");
    row.read.end_ns = now_ns();
    if (!text) {
        missing(row, request, text.error());
        row.entry_reason = text.error();
        return row;
    }
    const auto stat = parse_linux_task_stat_sample(*text);
    const auto begin = text->find('(');
    const auto end = text->rfind(')');
    if (begin < end && end != text->npos) { row.name = text->substr(begin + 1, end - begin - 1); }
    row.parent_pid = stat.parent_pid.value_or(0);
    if (stat.start_ticks) { row.creation = CreationStamp{*stat.start_ticks, CreationUnit::LinuxTicksSinceBoot}; }
    if (stat.state_char == 'Z' || stat.state_char == 'X') { row.lifecycle = Lifecycle::Exited; }
    const auto failed = Count::missing(Reason::SourceFailed);
    row.cpu_user = stat.utime_ticks ? Count::complete(*stat.utime_ticks) : failed;
    row.cpu_kernel = stat.stime_ticks ? Count::complete(*stat.stime_ticks) : failed;
    if (request.wants(MetricGroup::Threads)) {
        row.thread_count = stat.thread_count ? Count::complete(*stat.thread_count) : failed;
    }
    if (!stop.stop_requested() && request.wants(MetricGroup::Memory)) {
        row.private_commit_bytes = Count::missing(Reason::Unsupported);
        const auto statm = read_at(dir.value, "statm");
        row.resident_bytes = statm ? failed : Count::missing(statm.error());
        if (statm && page_size > 0) {
            const auto pages = number(*statm, " ").value();
            const auto size = static_cast<std::uint64_t>(page_size);
            if (pages) {
                row.resident_bytes = *pages <= std::numeric_limits<std::uint64_t>::max() / size
                    ? Count::complete(*pages * size) : Count::missing(Reason::Overflow);
            }
        }
    }
    if (!optional) {
        skip_optional(row, request);
        return row;
    }
    if (!stop.stop_requested() && request.wants(MetricGroup::Io)) {
        const auto io = read_at(dir.value, "io");
        const auto field = [&](std::string_view key) {
            return io ? number(*io, key) : Count::missing(io.error());
        };
        row.io_read_bytes = field("rchar:");
        row.io_write_bytes = field("wchar:");
        row.io_read_ops = field("syscr:");
        row.io_write_ops = field("syscw:");
    }
    if (!stop.stop_requested() && request.wants(MetricGroup::Objects)) {
        row.object_count = descriptors(dir.value, stop);
    }
    if (!stop.stop_requested() && request.wants(MetricGroup::Owner)) {
        const auto status = read_at(dir.value, "status");
        const auto uid = status ? parse_linux_status_uid(*status) : std::nullopt;
        row.owner = uid      ? labels.add(std::to_string(*uid))
                    : status ? Label::missing(Reason::SourceFailed)
                             : Label::missing(status.error());
    }
    if (!stop.stop_requested() && request.wants(MetricGroup::Placement)) {
        row.job = Label::missing(Reason::Unsupported);
        const auto text_of_group = read_at(dir.value, "cgroup");
        if (const auto place = text_of_group ? parse_linux_cgroup(*text_of_group) : std::nullopt) {
            row.cgroup = labels.add(place->cgroup);
            row.service = labels.add(place->service);
        } else {
            row.cgroup = row.service = Label::missing(text_of_group ? Reason::SourceFailed
                                                                    : text_of_group.error());
        }
    }
    return row;
}
} // namespace

Result<void> collect_native(CounterFrame& frame, const SampleRequest& request, std::stop_token stop) {
    const auto units = ::sysconf(_SC_CLK_TCK);
    const auto cpus = ::sysconf(_SC_NPROCESSORS_ONLN);
    const auto page_size = ::sysconf(_SC_PAGESIZE);
    if (units <= 0) { return make_error("process.clock_unavailable"); }
    frame.cpu_units_per_second = static_cast<std::uint64_t>(units);
    frame.logical_cpus = cpus > 0 ? Reading<std::uint32_t>::complete(static_cast<std::uint32_t>(cpus))
                                  : Reading<std::uint32_t>::missing(Reason::SourceFailed);
    Labels labels(frame.labels);
    const auto add = [&](ProcessId pid) {
        auto row = observe(pid, request, stop, within_budget(frame, request), page_size, labels);
        if (row.cpu_user.reason() != Reason::Exited || !request.targets.empty()) {
            frame.rows.push_back(std::move(row));
        }
    };
    if (!request.targets.empty()) {
        for (const auto& key : request.targets) {
            if (stop.stop_requested()) { break; }
            if (frame.rows.size() >= request.max_rows) { frame.rows_capped = true; break; }
            add(key.instance.pid);
        }
    } else {
        Directory root(::opendir("/proc"));
        if (!root) { return make_error("process.proc_unavailable"); }
        while (!stop.stop_requested()) {
            errno = 0;
            const auto* entry = ::readdir(root.get());
            if (!entry) {
                if (errno) { return make_error("process.enumeration_failed"); }
                break;
            }
            const std::string_view name(entry->d_name);
            ProcessId pid{};
            const auto [end, ec] = std::from_chars(name.data(), name.data() + name.size(), pid);
            if (ec != std::errc{} || end != name.data() + name.size() || !pid) { continue; }
            if (frame.rows.size() >= request.max_rows) { frame.rows_capped = true; break; }
            add(pid);
        }
    }
    return {};
}
} // namespace peelf::sampling
#endif
