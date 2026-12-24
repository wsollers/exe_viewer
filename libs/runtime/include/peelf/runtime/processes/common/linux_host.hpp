#pragma once

#include <peelf/runtime/contracts/process_sample.hpp>

#include <optional>
#include <string>
#include <string_view>
#include <vector>

/// Parsers for Linux host tables. They take text, so every platform can test them. A last line
/// without its newline was cut and is never used. A line that cannot be understood makes its
/// values missing with `SourceFailed` and leaves the others alone.
namespace peelf {

/// The real UID of a `/proc/<pid>/status` record.
[[nodiscard]] std::optional<std::uint32_t> parse_linux_status_uid(std::string_view text) noexcept;

struct LinuxPlacement {
    std::string cgroup{};   ///< Path in the unified hierarchy, or in the service manager's.
    std::string service{};  ///< The innermost unit in that path. Empty outside every unit.
};
/// `/proc/<pid>/cgroup`.
[[nodiscard]] std::optional<LinuxPlacement> parse_linux_cgroup(std::string_view text);

struct LinuxCpuTimes {
    CpuTime total{};
    std::vector<CoreTime> cores{};  ///< Online processors in kernel order.
};
/// `/proc/stat`. Idle and iowait are not busy. Guest time is already part of user time.
[[nodiscard]] LinuxCpuTimes parse_linux_cpu_times(std::string_view text);

struct LinuxMemoryTotals {
    Reading<std::uint64_t> total_bytes{}, available_bytes{}, swap_total_bytes{}, swap_used_bytes{};
    Reading<std::uint64_t> commit_limit_bytes{}, commit_used_bytes{};
};
[[nodiscard]] LinuxMemoryTotals parse_linux_meminfo(std::string_view text) noexcept;
[[nodiscard]] Reading<std::uint64_t> parse_linux_uptime(std::string_view text) noexcept;

struct LinuxLoad {
    Reading<std::uint64_t> one{}, five{}, fifteen{};  ///< Thousandths.
};
[[nodiscard]] LinuxLoad parse_linux_loadavg(std::string_view text) noexcept;

struct LinuxPressure {
    Reading<std::uint64_t> some{}, full{};  ///< Cumulative microseconds.
};
/// One file of `/proc/pressure`. Older kernels have no `full` line for the processor.
[[nodiscard]] LinuxPressure parse_linux_pressure(std::string_view text) noexcept;

template <typename Row>
struct LinuxTable {
    std::vector<Row> rows{};
    ReadingReason reason{ReadingReason::None};  ///< Set when rows may be missing.
};
/// `/proc/diskstats`. Sectors are always 512 bytes there, whatever the device uses.
[[nodiscard]] LinuxTable<DeviceCounters> parse_linux_diskstats(std::string_view text);
[[nodiscard]] LinuxTable<InterfaceCounters> parse_linux_net_dev(std::string_view text);

struct LinuxMount {
    std::string point{};
    std::string type{};
    bool local{};  ///< Safe to query. A network server could block the caller.
};
/// `/proc/self/mountinfo` without kernel interfaces and repeated mounts of one device.
[[nodiscard]] LinuxTable<LinuxMount> parse_linux_mountinfo(std::string_view text);

}  // namespace peelf
