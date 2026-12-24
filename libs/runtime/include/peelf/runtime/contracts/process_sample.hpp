#pragma once

#include <chrono>
#include <compare>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace peelf {

using ProcessId = std::uint32_t;
using ThreadId = std::uint32_t;

enum class CreationUnit : std::uint8_t { LinuxTicksSinceBoot, Windows100nsSince1601 };

struct CreationStamp {
    std::uint64_t value{};
    CreationUnit unit{};
    auto operator<=>(const CreationStamp&) const = default;
};

struct HostScope {
    std::string host_id{};
    std::string boot_id{};
    std::optional<std::uint64_t> pid_namespace{};
    auto operator<=>(const HostScope&) const = default;
};

struct CaptureScope {
    std::string capture_id{};
    auto operator<=>(const CaptureScope&) const = default;
};

using IdentityScope = std::variant<HostScope, CaptureScope>;

[[nodiscard]] inline bool has_identity_scope(const IdentityScope& scope) noexcept {
    if (const auto* host = std::get_if<HostScope>(&scope)) {
        return !host->host_id.empty() && !host->boot_id.empty();
    }
    const auto* capture = std::get_if<CaptureScope>(&scope);
    return capture && !capture->capture_id.empty();
}

struct InstanceInScope {
    ProcessId pid{};
    CreationStamp creation{};
    auto operator<=>(const InstanceInScope&) const = default;
};

struct ProcessInstanceKey {
    IdentityScope scope{};
    InstanceInScope instance{};
    auto operator<=>(const ProcessInstanceKey&) const = default;
};

struct ThreadInstanceKey {
    ProcessInstanceKey process{};
    ThreadId tid{};
    CreationStamp creation{};
    auto operator<=>(const ThreadInstanceKey&) const = default;
};

enum class CaptureAvailability : std::uint8_t {
    Complete = 0,
    Partial,
    Stale,
    Unavailable,
    Redacted,
};

enum class ReadingReason : std::uint8_t {
    None, FirstSample, InstanceChanged, IdentityUnproven, CounterDecreased,
    NonpositiveInterval, MissingInterval, CapacityChanged, Denied, Exited, Unsupported,
    NotRequested, NotCaptured, SourceCapped, SourceFailed, PreviouslyObserved, Redacted,
    Overflow,
};

/// Small numeric observations own their values and keep missing and measured zero distinct.
template <typename T>
    requires std::is_trivially_copyable_v<T>
class Reading {
public:
    constexpr Reading() noexcept = default;

    [[nodiscard]] static constexpr Reading complete(T value) noexcept {
        return {value, CaptureAvailability::Complete, ReadingReason::None};
    }
    [[nodiscard]] static constexpr Reading lower_bound(T value) noexcept {
        return {value, CaptureAvailability::Partial, ReadingReason::SourceCapped};
    }
    [[nodiscard]] static constexpr Reading missing(ReadingReason reason) noexcept {
        return {std::nullopt,
                reason == ReadingReason::Redacted ? CaptureAvailability::Redacted
                                                  : CaptureAvailability::Unavailable,
                reason};
    }
    [[nodiscard]] constexpr Reading as_stale() const noexcept {
        return value_ ? Reading{value_, CaptureAvailability::Stale, ReadingReason::PreviouslyObserved}
                      : *this;
    }
    [[nodiscard]] constexpr std::optional<T> value() const noexcept { return value_; }
    [[nodiscard]] constexpr CaptureAvailability availability() const noexcept { return availability_; }
    [[nodiscard]] constexpr ReadingReason reason() const noexcept { return reason_; }

private:
    constexpr Reading(std::optional<T> value, CaptureAvailability state, ReadingReason reason) noexcept
        : value_(value), availability_(state), reason_(reason) {}

    std::optional<T> value_{};
    CaptureAvailability availability_{CaptureAvailability::Unavailable};
    ReadingReason reason_{ReadingReason::NotRequested};
};

struct ReadInterval {
    std::uint64_t begin_ns{};
    std::uint64_t end_ns{};
};

enum class Lifecycle : std::uint8_t { Running, Exited };

struct ProcessCounters {
    ProcessId pid{};
    ProcessId parent_pid{};
    std::string name{};
    std::optional<CreationStamp> creation{};
    Lifecycle lifecycle{Lifecycle::Running};
    ReadInterval read{};
    Reading<std::uint64_t> cpu_user{}, cpu_kernel{};
    Reading<std::uint64_t> resident_bytes{}, private_commit_bytes{};
    Reading<std::uint64_t> io_read_bytes{}, io_write_bytes{}, io_read_ops{}, io_write_ops{};
    Reading<std::uint64_t> thread_count{}, object_count{};
    /// Why the parent, name and lifecycle are unknown. None when they were read.
    ReadingReason entry_reason{ReadingReason::None};
    /// Indexes into the frame's `labels`: the account (UID or SID), the control group, the
    /// service manager's unit or service, and the job object.
    Reading<std::uint32_t> owner{}, cgroup{}, service{}, job{};
};

/// A block device as the operating system names it. Partitions repeat the traffic of their
/// parent disk, so never add the two.
struct DeviceCounters {
    std::string name{};
    bool partition{};
    Reading<std::uint64_t> read_bytes{}, write_bytes{}, read_ops{}, write_ops{};
};

struct InterfaceCounters {
    std::string name{};
    bool loopback{};
    Reading<std::uint64_t> receive_bytes{}, transmit_bytes{};
    Reading<std::uint64_t> receive_errors{}, transmit_errors{};
};

/// A mounted volume. Network and user-space file systems are listed without being queried,
/// because an unreachable server would block the read.
struct FilesystemUsage {
    std::string name{};    ///< Mount point or drive.
    std::string type{};
    Reading<std::uint64_t> total_bytes{}, available_bytes{};
};

/// Time in native units. `total` includes idle time, so it is the exact denominator.
struct CpuTime {
    Reading<std::uint64_t> busy{}, total{};
};

/// The operating system's processor number. Offline processors leave gaps in it.
struct CoreTime {
    std::uint32_t id{};
    CpuTime time{};
};

/// Cumulative microseconds in which some or all runnable work waited for a resource.
struct PressureTimes {
    Reading<std::uint64_t> cpu_some{}, memory_some{}, memory_full{}, io_some{}, io_full{};
};

/// Totals for the observed machine. A container can see host totals beside smaller limits.
struct HostCounters {
    ReadInterval read{};
    CpuTime cpu{};
    std::vector<CoreTime> cores{};
    ReadingReason cores_reason{ReadingReason::NotRequested};    ///< None when the list was read.
    Reading<std::uint64_t> load_1m{}, load_5m{}, load_15m{};    ///< Thousandths of a runnable task.
    Reading<std::uint64_t> memory_total_bytes{}, memory_available_bytes{};
    Reading<std::uint64_t> swap_total_bytes{}, swap_used_bytes{};
    Reading<std::uint64_t> commit_limit_bytes{}, commit_used_bytes{};
    Reading<std::uint64_t> uptime_ns{};
    PressureTimes pressure{};
    ReadingReason devices_reason{ReadingReason::NotRequested};
    std::vector<DeviceCounters> devices{};
    ReadingReason interfaces_reason{ReadingReason::NotRequested};
    std::vector<InterfaceCounters> interfaces{};
    ReadingReason filesystems_reason{ReadingReason::NotRequested};
    std::vector<FilesystemUsage> filesystems{};
};

struct CounterFrame {
    IdentityScope scope{};
    std::uint64_t cpu_units_per_second{};
    Reading<std::uint32_t> logical_cpus{};
    ReadInterval collection{};
    std::vector<ProcessCounters> rows{};
    bool rows_capped{};
    std::vector<std::string> labels{};   ///< Distinct texts that rows refer to by index.
    std::optional<HostCounters> host{};  ///< Present when the Host group was requested.
};

/// Numerator stays in native counter units. Perform conversion only for display.
struct Ratio {
    std::uint64_t amount{};
    std::uint64_t elapsed_ns{};
    bool operator==(const Ratio&) const = default;
};

struct ProcessRates {
    std::uint64_t baseline_sequence{};
    Reading<Ratio> cpu{};
    Reading<Ratio> io_read{}, io_write{};
    ReadingReason host_share{ReadingReason::None};
    std::optional<std::uint64_t> kernel_delta{};

    [[nodiscard]] std::optional<double> one_core_percent(std::uint64_t units_per_second) const noexcept;
    [[nodiscard]] std::optional<double> host_percent(const CounterFrame& current) const noexcept;
};

[[nodiscard]] ProcessRates derive_rates(const CounterFrame& baseline_frame,
                                        const ProcessCounters& baseline,
                                        const CounterFrame& current_frame,
                                        const ProcessCounters& current,
                                        std::chrono::nanoseconds interval) noexcept;

struct Share {
    std::uint64_t part{};
    std::uint64_t whole{};
    bool operator==(const Share&) const = default;
};
struct DeviceRates {
    Reading<Ratio> read{}, write{};
};
struct InterfaceRates {
    Reading<Ratio> receive{}, transmit{};
};
/// Waiting time in nanoseconds against the elapsed time.
struct PressureShares {
    Reading<Share> cpu_some{}, memory_some{}, memory_full{}, io_some{}, io_full{};
};

/// Lists have the same order and size as the current frame's host lists.
struct HostRates {
    Reading<Share> cpu{};
    std::vector<Reading<Share>> cores{};
    PressureShares pressure{};
    std::vector<DeviceRates> devices{};
    std::vector<InterfaceRates> interfaces{};
};

/// The host's part of a baseline.
struct HostSample {
    IdentityScope scope{};
    HostCounters counters{};
};

/// Devices and interfaces are matched by name. A new one has no rate until its second sample.
[[nodiscard]] HostRates derive_host_rates(const std::optional<HostSample>& baseline,
                                          const CounterFrame& current,
                                          std::chrono::nanoseconds interval);

/// A direct reading taken together with a creation stamp on the source's monotonic clock.
struct CpuObservation {
    std::uint64_t user{};
    std::uint64_t kernel{};
    std::uint64_t units_per_second{};
    std::uint64_t read_end_ns{};

    [[nodiscard]] static CpuObservation now(std::uint64_t user, std::uint64_t kernel,
                                            std::uint64_t units_per_second) noexcept;
    [[nodiscard]] std::optional<std::uint64_t> to_ns(std::uint64_t units) const noexcept;
    [[nodiscard]] std::optional<std::uint64_t> total_ns() const noexcept;
    auto operator<=>(const CpuObservation&) const = default;
};

struct ThreadInfo;
struct ProcessInfo;

/// One owner per consumer. Retains only keys and counters from the last inventory.
class CpuBaselines {
public:
    void update(std::span<ThreadInfo> threads, const std::optional<ProcessInstanceKey>& process,
                std::chrono::nanoseconds interval);
    void reset() noexcept { previous_.clear(); }

private:
    using Key = std::variant<ProcessInstanceKey, ThreadInstanceKey>;
    std::map<Key, CpuObservation> previous_{};
};

}  // namespace peelf
