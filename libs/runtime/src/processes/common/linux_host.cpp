#include <peelf/runtime/processes/common/linux_host.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <limits>
#include <span>

namespace peelf {
namespace {

constexpr std::string_view kSpace = " \t\r\n";

[[nodiscard]] std::string_view trim_ws(std::string_view text) noexcept {
    const auto begin = text.find_first_not_of(kSpace);
    return begin == std::string_view::npos
               ? std::string_view{}
               : text.substr(begin, text.find_last_not_of(kSpace) - begin + 1);
}

template <typename T>
[[nodiscard]] std::optional<T> parse_int(std::string_view text) noexcept {
    text = trim_ws(text);
    T value{};
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    return error == std::errc{} && end == text.data() + text.size() ? std::optional{value}
                                                                   : std::nullopt;
}

using Counter = Reading<std::uint64_t>;
constexpr Counter kFailed = Counter::missing(ReadingReason::SourceFailed);

[[nodiscard]] Counter counter(std::string_view text) noexcept {
    const auto value = parse_int<std::uint64_t>(text);
    return value ? Counter::complete(*value) : kFailed;
}

[[nodiscard]] Counter scaled(Counter value, std::uint64_t factor) noexcept {
    if (!value.value()) {
        return value;
    }
    return factor != 0 && *value.value() > std::numeric_limits<std::uint64_t>::max() / factor
               ? Counter::missing(ReadingReason::Overflow)
               : Counter::complete(*value.value() * factor);
}

[[nodiscard]] Counter sum(Counter a, Counter b) noexcept {
    if (!a.value() || !b.value()) {
        return a.value() ? b : a;
    }
    return *a.value() > std::numeric_limits<std::uint64_t>::max() - *b.value()
               ? Counter::missing(ReadingReason::Overflow)
               : Counter::complete(*a.value() + *b.value());
}

/// Fills `fields` with the first words of `text` and returns how many there were.
[[nodiscard]] std::size_t split_fields(std::string_view text,
                                       std::span<std::string_view> fields) noexcept {
    std::size_t count = 0;
    while (count < fields.size()) {
        const std::size_t begin = text.find_first_not_of(kSpace);
        if (begin == std::string_view::npos) {
            break;
        }
        const std::size_t end = std::min(text.find_first_of(kSpace, begin), text.size());
        fields[count++] = text.substr(begin, end - begin);
        text.remove_prefix(end);
    }
    return count;
}

/// Returns false when the last line was cut.
template <typename Fn>
bool for_each_complete_line(std::string_view text, Fn&& fn) {
    const bool complete = text.empty() || text.ends_with('\n');
    for (std::size_t end = text.find('\n'); end != std::string_view::npos; end = text.find('\n')) {
        fn(text.substr(0, end));
        text.remove_prefix(end + 1);
    }
    return complete;
}

/// The kernel lists partitions directly after their disk. It appends the number to the disk
/// name, with a `p` between them when that name already ends in a digit.
[[nodiscard]] bool is_partition_of(std::string_view name, std::string_view disk) noexcept {
    if (disk.empty() || !name.starts_with(disk)) {
        return false;
    }
    name.remove_prefix(disk.size());
    if (disk.back() >= '0' && disk.back() <= '9') {
        if (!name.starts_with('p')) {
            return false;
        }
        name.remove_prefix(1);
    }
    return !name.empty() && name.find_first_not_of("0123456789") == std::string_view::npos;
}

/// The kernel writes spaces, tabs, newlines and backslashes of a path as octal escapes.
[[nodiscard]] std::string unescape(std::string_view text) {
    std::string out;
    for (std::size_t i = 0; i < text.size(); ++i) {
        int code = 0;
        if (text[i] == '\\' && text.size() - i > 3 &&
            std::from_chars(text.data() + i + 1, text.data() + i + 4, code, 8).ptr ==
                text.data() + i + 4) {
            out += static_cast<char>(code);
            i += 3;
        } else {
            out += text[i];
        }
    }
    return out;
}

/// A decimal with two places, in thousandths.
[[nodiscard]] Counter thousandths(std::string_view text) noexcept {
    const auto dot = text.find('.');
    if (dot == std::string_view::npos || text.size() - dot != 3) {
        return kFailed;
    }
    return sum(scaled(counter(text.substr(0, dot)), 1000),
               scaled(counter(text.substr(dot + 1)), 10));
}

}  // namespace

std::optional<std::uint32_t> parse_linux_status_uid(std::string_view text) noexcept {
    std::optional<std::uint32_t> uid;
    for_each_complete_line(text, [&](std::string_view line) {
        std::array<std::string_view, 2> fields{};
        if (!uid && line.starts_with("Uid:") && split_fields(line, fields) == fields.size()) {
            uid = parse_int<std::uint32_t>(fields[1]);
        }
    });
    return uid;
}

std::optional<LinuxPlacement> parse_linux_cgroup(std::string_view text) {
    std::string_view unified;
    std::string_view manager;
    bool found = false;
    const bool complete = for_each_complete_line(text, [&](std::string_view line) {
        const auto first = line.find(':');
        const auto second = line.find(':', first == std::string_view::npos ? first : first + 1);
        if (second == std::string_view::npos) {
            return;
        }
        found = true;
        const auto controllers = line.substr(first + 1, second - first - 1);
        if (controllers.empty()) {
            unified = line.substr(second + 1);
        } else if (controllers == "name=systemd") {
            manager = line.substr(second + 1);
        }
    });
    if (!complete || !found) {
        return std::nullopt;
    }
    // In the mixed layout the unified path is only a root, and the units are in the named one.
    LinuxPlacement out{.cgroup = std::string(manager.size() > unified.size() ? manager : unified)};
    std::string_view rest = out.cgroup;
    while (!rest.empty()) {
        const auto slash = rest.rfind('/');
        const auto part = rest.substr(slash == std::string_view::npos ? 0 : slash + 1);
        if (part.ends_with(".service") || part.ends_with(".scope")) {
            out.service = part;
            break;
        }
        rest = slash == std::string_view::npos ? std::string_view{} : rest.substr(0, slash);
    }
    return out;
}

LinuxLoad parse_linux_loadavg(std::string_view text) noexcept {
    std::array<std::string_view, 4> fields{};
    if (split_fields(text, fields) != fields.size()) {
        return {kFailed, kFailed, kFailed};
    }
    return {thousandths(fields[0]), thousandths(fields[1]), thousandths(fields[2])};
}

LinuxPressure parse_linux_pressure(std::string_view text) noexcept {
    LinuxPressure out{kFailed, Counter::missing(ReadingReason::Unsupported)};
    for_each_complete_line(text, [&](std::string_view line) {
        constexpr std::string_view kTotal = "total=";
        const auto at = line.rfind(kTotal);
        const auto value =
            at == std::string_view::npos ? kFailed : counter(line.substr(at + kTotal.size()));
        if (line.starts_with("some ")) {
            out.some = value;
        } else if (line.starts_with("full ")) {
            out.full = value;
        }
    });
    return out;
}

LinuxTable<LinuxMount> parse_linux_mountinfo(std::string_view text) {
    LinuxTable<LinuxMount> out;
    std::vector<std::string> devices;
    const bool complete = for_each_complete_line(text, [&](std::string_view line) {
        // ID, parent, major:minor, root, mount point, options, optional fields, a dash, then
        // the type and the source.
        std::array<std::string_view, 6> head{};
        std::array<std::string_view, 2> tail{};
        const auto dash = line.find(" - ");
        if (dash == std::string_view::npos ||
            split_fields(line.substr(0, dash), head) != head.size() ||
            split_fields(line.substr(dash + 3), tail) != tail.size()) {
            out.reason = ReadingReason::SourceFailed;
            return;
        }
        const auto [type, source] = tail;
        const auto point = unescape(head[4]);
        constexpr auto kRemote = std::to_array<std::string_view>(
            {"nfs", "nfs4", "cifs", "smb3", "ceph", "9p", "afs", "glusterfs", "drvfs"});
        const bool remote = std::ranges::contains(kRemote, type) || type.starts_with("fuse.");
        const bool local = !remote && (source.starts_with("/dev/") || point == "/" || type == "zfs" ||
                                       type == "btrfs");
        // Compressed images are full by design. Everything else is an interface of the kernel.
        if (type == "squashfs" || (!remote && !local) ||
            std::ranges::contains(devices, head[2])) {
            return;
        }
        devices.emplace_back(head[2]);
        out.rows.push_back({point, std::string(type), local});
    });
    out.reason = complete ? out.reason : ReadingReason::SourceFailed;
    return out;
}

LinuxCpuTimes parse_linux_cpu_times(std::string_view text) {
    LinuxCpuTimes out{.total = {kFailed, kFailed}};
    for_each_complete_line(text, [&](std::string_view line) {
        if (!line.starts_with("cpu")) {
            return;
        }
        // Label, user, nice, system, idle, iowait, irq, softirq, steal. Guest columns follow
        // and repeat time that user and nice already hold.
        std::array<std::string_view, 9> fields{};
        const std::size_t count = split_fields(line, fields);
        CpuTime time{Counter::complete(0), Counter::complete(0)};
        for (std::size_t i = 1; i < fields.size(); ++i) {
            const Counter ticks = i < count ? counter(fields[i]) : kFailed;
            time.total = sum(time.total, ticks);
            if (i != 4 && i != 5) {
                time.busy = sum(time.busy, ticks);
            }
        }
        if (fields[0] == "cpu") {
            out.total = time;
        } else {
            // A label this parser cannot read still counts, so that the set visibly changes.
            out.cores.push_back({parse_int<std::uint32_t>(fields[0].substr(3)).value_or(~0u), time});
        }
    });
    return out;
}

LinuxMemoryTotals parse_linux_meminfo(std::string_view text) noexcept {
    Counter total = kFailed;
    Counter swap_total = kFailed;
    Counter swap_free = kFailed;
    Counter limit = kFailed;
    Counter committed = kFailed;
    // Kernels before 3.14 have no such line. A cut text cannot tell.
    Counter available = text.ends_with('\n') ? Counter::missing(ReadingReason::Unsupported) : kFailed;
    for_each_complete_line(text, [&](std::string_view line) {
        std::array<std::string_view, 3> fields{};
        const bool usable = split_fields(line, fields) == fields.size() && fields[2] == "kB";
        const Counter bytes = usable ? scaled(counter(fields[1]), 1024) : kFailed;
        if (fields[0] == "MemTotal:") {
            total = bytes;
        } else if (fields[0] == "MemAvailable:") {
            available = bytes;
        } else if (fields[0] == "SwapTotal:") {
            swap_total = bytes;
        } else if (fields[0] == "SwapFree:") {
            swap_free = bytes;
        } else if (fields[0] == "CommitLimit:") {
            limit = bytes;
        } else if (fields[0] == "Committed_AS:") {
            committed = bytes;
        }
    });
    LinuxMemoryTotals out{total, available, swap_total, kFailed, limit, committed};
    if (!swap_total.value() || !swap_free.value()) {
        out.swap_used_bytes = swap_total.value() ? swap_free : swap_total;
    } else if (*swap_free.value() <= *swap_total.value()) {
        out.swap_used_bytes = Counter::complete(*swap_total.value() - *swap_free.value());
    }
    return out;
}

Reading<std::uint64_t> parse_linux_uptime(std::string_view text) noexcept {
    std::array<std::string_view, 2> fields{};
    if (split_fields(text, fields) != fields.size()) {
        return kFailed;
    }
    const std::size_t dot = fields[0].find('.');
    if (dot == std::string_view::npos || fields[0].size() - dot != 3) {
        return kFailed;
    }
    return sum(scaled(counter(fields[0].substr(0, dot)), 1'000'000'000),
               scaled(counter(fields[0].substr(dot + 1)), 10'000'000));
}

LinuxTable<DeviceCounters> parse_linux_diskstats(std::string_view text) {
    LinuxTable<DeviceCounters> out;
    std::string disk;
    const bool complete = for_each_complete_line(text, [&](std::string_view line) {
        // Major, minor, name, reads, merged, sectors, ms, writes, merged, sectors.
        std::array<std::string_view, 10> fields{};
        const std::size_t count = split_fields(line, fields);
        if (count < 3) {
            out.reason = count == 0 ? out.reason : ReadingReason::SourceFailed;
            return;
        }
        const auto field = [&](std::size_t i) { return i < count ? counter(fields[i]) : kFailed; };
        DeviceCounters device{
            .name = std::string(fields[2]),
            .partition = is_partition_of(fields[2], disk),
            .read_bytes = scaled(field(5), 512),
            .write_bytes = scaled(field(9), 512),
            .read_ops = field(3),
            .write_ops = field(7),
        };
        if (!device.partition) {
            disk = device.name;
        }
        out.rows.push_back(std::move(device));
    });
    out.reason = complete ? out.reason : ReadingReason::SourceFailed;
    return out;
}

LinuxTable<InterfaceCounters> parse_linux_net_dev(std::string_view text) {
    LinuxTable<InterfaceCounters> out;
    const bool complete = for_each_complete_line(text, [&](std::string_view line) {
        if (line.find('|') != std::string_view::npos || trim_ws(line).empty()) {
            return;  // The two heading lines.
        }
        // A name may hold a colon. The numbers after it cannot.
        const std::size_t colon = line.rfind(':');
        if (colon == std::string_view::npos) {
            out.reason = ReadingReason::SourceFailed;
            return;
        }
        // Eight receive columns, then transmit. Bytes come first and errors third.
        std::array<std::string_view, 11> fields{};
        const std::size_t count = split_fields(line.substr(colon + 1), fields);
        const auto field = [&](std::size_t i) { return i < count ? counter(fields[i]) : kFailed; };
        const std::string_view name = trim_ws(line.substr(0, colon));
        out.rows.push_back(InterfaceCounters{
            .name = std::string(name),
            .loopback = name == "lo",
            .receive_bytes = field(0),
            .transmit_bytes = field(8),
            .receive_errors = field(2),
            .transmit_errors = field(10),
        });
    });
    // Unlike a disk table, this one always has its heading lines.
    out.reason = complete && !text.empty() ? out.reason : ReadingReason::SourceFailed;
    return out;
}

}  // namespace peelf
