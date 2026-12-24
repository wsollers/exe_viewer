#pragma once

#include "exact.hpp"

#include <peelf/monitoring/query.hpp>

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace peelf::monitoring::detail {

/// Position in the field catalog.
enum class FieldId : std::uint8_t {
    Pid,
    ParentPid,
    Name,
    Owner,
    State,
    CpuPercent,
    HostCpuPercent,
    CpuTime,
    Resident,
    PrivateCommit,
    ReadBytes,
    WriteBytes,
    ReadRate,
    WriteRate,
    ReadOps,
    WriteOps,
    Threads,
    Objects,
    Quality,
    ControlGroup,
    Service,
    Job,
    HostCpu,
    LogicalCpus,
    MemoryTotal,
    MemoryAvailable,
    MemoryUsedPercent,
    SwapTotal,
    SwapUsed,
    Uptime,
    HostProcesses,
    HostThreads,
    Load1,
    Load5,
    Load15,
    CommitLimit,
    CommitUsed,
    CpuPressure,
    MemoryPressure,
    MemoryStall,
    IoPressure,
    IoStall,
    DiskReadRate,
    DiskWriteRate,
    NetReceiveRate,
    NetTransmitRate,
    DeviceName,
    DeviceReadBytes,
    DeviceWriteBytes,
    DeviceReadOps,
    DeviceWriteOps,
    DeviceReadRate,
    DeviceWriteRate,
    InterfaceName,
    ReceiveBytes,
    TransmitBytes,
    ReceiveErrors,
    TransmitErrors,
    ReceiveRate,
    TransmitRate,
    CoreId,
    CoreCpu,
    VolumeName,
    VolumeType,
    VolumeTotal,
    VolumeAvailable,
    VolumeUsed,
    VolumeUsedPercent,
    Count,
};

[[nodiscard]] FieldId id_of(const FieldInfo& field) noexcept;

/// One reading in raw units. Its value is amount * multiplier / (divisor * scale divisors), so
/// readings of one field in one frame can be ordered without their common scale.
struct Measure {
    std::uint64_t amount{};
    std::uint64_t divisor{1};
    std::string_view text{}; ///< Borrowed from the frame.
    bool known{};
    CaptureAvailability availability{CaptureAvailability::Unavailable};
    ReadingReason reason{ReadingReason::NotRequested};

    [[nodiscard]] static Measure missing(ReadingReason why) noexcept;
};

/// The factor shared by every reading of a field in one frame.
struct Scale {
    std::uint64_t multiplier{1};
    std::uint64_t divisor{1};
    std::uint32_t parts{1};
};

/// Rows of one scope seen as raw measures. It borrows the frame.
class Table {
  public:
    Table(const SampleFrame& frame, FieldScope scope) noexcept;

    [[nodiscard]] std::size_t size() const noexcept { return size_; }
    /// Why the list of devices or interfaces is empty. None when it was read.
    [[nodiscard]] ReadingReason reason() const noexcept { return reason_; }
    [[nodiscard]] Measure measure(FieldId field, std::size_t row) const noexcept;
    [[nodiscard]] Scale scale(FieldId field) const noexcept;
    [[nodiscard]] std::optional<InstanceInScope> instance(std::size_t row) const noexcept;
    /// Ascending PID, creation, then name.
    [[nodiscard]] std::strong_ordering tie_order(std::size_t a, std::size_t b) const noexcept;

  private:
    [[nodiscard]] Measure process_measure(FieldId field, std::size_t row) const noexcept;
    [[nodiscard]] Measure host_measure(FieldId field) const noexcept;
    [[nodiscard]] Measure device_measure(FieldId field, std::size_t row) const noexcept;
    [[nodiscard]] Measure interface_measure(FieldId field, std::size_t row) const noexcept;
    [[nodiscard]] Measure filesystem_measure(FieldId field, std::size_t row) const noexcept;
    [[nodiscard]] Measure label(const Reading<std::uint32_t>& index) const noexcept;
    [[nodiscard]] Measure total_threads() const noexcept;

    const SampleFrame* frame_;
    const CounterFrame* counters_;
    FieldScope scope_;
    std::size_t size_{};
    ReadingReason reason_{ReadingReason::None};
};

/// A sum over group members. Ratios with different divisors have no common exact form, so each
/// term is rounded once to 1e-18 of a unit per second and the sum is exact from there.
class Sum {
  public:
    void add(const Measure& term, bool ratio) noexcept;

    [[nodiscard]] std::uint64_t known() const noexcept { return known_; }
    /// The sum of whole terms, or why there is none.
    [[nodiscard]] Measure measure() const noexcept;
    [[nodiscard]] Cell cell(const FieldInfo& field, const Scale& scale) const;
    /// Unknown sums last in both directions.
    [[nodiscard]] static int compare(const Sum& a, const Sum& b, bool descending) noexcept;

  private:
    [[nodiscard]] bool has_value() const noexcept { return known_ != 0 && !overflow_; }
    [[nodiscard]] ReadingReason common_reason() const noexcept;

    std::uint64_t whole_{};
    std::uint64_t fraction_{}; // Units of 1e-18.
    std::uint64_t known_{};
    std::uint64_t incomplete_{};
    std::array<std::uint32_t, static_cast<std::size_t>(ReadingReason::Overflow) + 1> reasons_{};
    bool overflow_{};
};

/// The double nearest to the exact value whose three-decimal form is the exact value rounded
/// half to even. Doubles alone would misplace ties such as 0.0005.
[[nodiscard]] double rounded_double(const Wide& numerator, const Wide& denominator,
                                    double approximate);
[[nodiscard]] double to_double(const Measure& measure, const Scale& scale);
[[nodiscard]] Cell to_cell(const FieldInfo& field, const Measure& measure, const Scale& scale);

/// A comparison operand as mantissa / 10^decimals in the unit of the field.
struct Operand {
    std::uint64_t mantissa{};
    std::uint64_t power{1};
};
[[nodiscard]] Result<Operand> parse_operand(const FieldInfo& field, std::string_view text);
[[nodiscard]] std::strong_ordering compare_value(const Measure& measure, const Scale& scale,
                                                 const Operand& operand) noexcept;

[[nodiscard]] std::string_view scope_name(FieldScope scope) noexcept;
/// The field, or an error that names it and lists close matches.
[[nodiscard]] Result<const FieldInfo*> resolve_field(std::string_view name, FieldScope scope);
[[nodiscard]] Result<const FieldInfo*> resolve_field(std::string_view name);

} // namespace peelf::monitoring::detail
