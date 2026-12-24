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
};

struct CounterFrame {
    IdentityScope scope{};
    std::uint64_t cpu_units_per_second{};
    Reading<std::uint32_t> logical_cpus{};
    ReadInterval collection{};
    std::vector<ProcessCounters> rows{};
    bool rows_capped{};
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
