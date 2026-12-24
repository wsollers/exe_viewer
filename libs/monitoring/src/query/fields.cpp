#include "access.hpp"
#include "text.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <format>
#include <limits>
#include <numeric>
#include <utility>

namespace peelf::monitoring {
namespace {

using enum ValueType;
using Scope = FieldScope;
using Group = MetricGroup;

struct Flags {
    bool needs_rate{};
    bool groupable{};
    bool additive{};
};
constexpr Flags kPlain{};
constexpr Flags kKey{.groupable = true};
constexpr Flags kSum{.additive = true};
constexpr Flags kRate{.needs_rate = true};
constexpr Flags kRateSum{.needs_rate = true, .additive = true};

[[nodiscard]] constexpr FieldInfo describe(std::string_view name, std::string_view metric,
                                           std::string_view title, std::string_view unit,
                                           ValueType type, Scope scope, Group group, Flags flags) {
    return {name,  metric,           title,           unit,          type, scope,
            group, flags.needs_rate, flags.groupable, flags.additive};
}

// Same order as FieldId. The metric ID stays empty where the field catalog has no single row:
// `state` is the lifecycle and not the scheduler state, and `objects` is a descriptor count
// on Linux and a handle count on Windows.
constexpr auto kCatalog = std::to_array<FieldInfo>({
    describe("pid", "identity.pid", "PID", "", Unsigned, Scope::Process, Group::Identity, kPlain),
    describe("ppid", "identity.parent_pid", "Parent", "", Unsigned, Scope::Process, Group::Identity,
             kKey),
    describe("name", "", "Name", "", Text, Scope::Process, Group::Identity, kKey),
    describe("owner", "process.owner", "Owner", "", Text, Scope::Process, Group::Owner, kKey),
    describe("state", "", "State", "", Text, Scope::Process, Group::Identity, kKey),
    describe("cpu_percent", "cpu.one_core_percent", "CPU %", "percent", Real, Scope::Process,
             Group::Cpu, kRateSum),
    describe("host_cpu_percent", "cpu.host_percent", "Host CPU %", "percent", Real, Scope::Process,
             Group::Cpu, kRateSum),
    describe("cpu_time_ns", "", "CPU time", "ns", Unsigned, Scope::Process, Group::Cpu, kSum),
    describe("rss_bytes", "mem.resident", "Resident", "bytes", Unsigned, Scope::Process,
             Group::Memory, kSum),
    describe("private_commit_bytes", "mem.private_commit", "Private commit", "bytes", Unsigned,
             Scope::Process, Group::Memory, kSum),
    describe("read_bytes", "io.read_bytes", "Read", "bytes", Unsigned, Scope::Process, Group::Io,
             kSum),
    describe("write_bytes", "io.write_bytes", "Written", "bytes", Unsigned, Scope::Process,
             Group::Io, kSum),
    describe("read_rate", "io.read_rate", "Read rate", "bytes/s", Real, Scope::Process, Group::Io,
             kRateSum),
    describe("write_rate", "io.write_rate", "Write rate", "bytes/s", Real, Scope::Process,
             Group::Io, kRateSum),
    describe("read_ops", "io.read_ops", "Reads", "count", Unsigned, Scope::Process, Group::Io,
             kSum),
    describe("write_ops", "io.write_ops", "Writes", "count", Unsigned, Scope::Process, Group::Io,
             kSum),
    describe("threads", "threads.count", "Threads", "count", Unsigned, Scope::Process,
             Group::Threads, kSum),
    describe("objects", "", "Objects", "count", Unsigned, Scope::Process, Group::Objects, kSum),
    describe("quality", "", "Quality", "", Text, Scope::Process, Group::Identity, kKey),
    describe("cgroup", "process.cgroup", "Control group", "", Text, Scope::Process, Group::Placement, kKey),
    describe("service", "process.service", "Service", "", Text, Scope::Process, Group::Placement, kKey),
    describe("job", "process.job", "Job", "", Text, Scope::Process, Group::Placement, kKey),

    describe("host_cpu_percent", "", "CPU %", "percent", Real, Scope::Host, Group::Host, kRate),
    describe("logical_cpus", "host.logical_cpus", "Logical CPUs", "count", Unsigned, Scope::Host,
             Group::Host, kPlain),
    describe("memory_total_bytes", "", "Memory", "bytes", Unsigned, Scope::Host, Group::Host,
             kPlain),
    describe("memory_available_bytes", "", "Available", "bytes", Unsigned, Scope::Host, Group::Host,
             kPlain),
    describe("memory_used_percent", "", "Memory %", "percent", Real, Scope::Host, Group::Host,
             kPlain),
    describe("swap_total_bytes", "", "Swap", "bytes", Unsigned, Scope::Host, Group::Host, kPlain),
    describe("swap_used_bytes", "", "Swap used", "bytes", Unsigned, Scope::Host, Group::Host,
             kPlain),
    describe("uptime_ns", "", "Uptime", "ns", Unsigned, Scope::Host, Group::Host, kPlain),
    describe("processes", "", "Processes", "count", Unsigned, Scope::Host, Group::Identity, kPlain),
    describe("threads", "", "Threads", "count", Unsigned, Scope::Host, Group::Threads, kPlain),
    describe("load_1m", "", "Load 1 min", "", Real, Scope::Host, Group::Host, kPlain),
    describe("load_5m", "", "Load 5 min", "", Real, Scope::Host, Group::Host, kPlain),
    describe("load_15m", "", "Load 15 min", "", Real, Scope::Host, Group::Host, kPlain),
    describe("commit_limit_bytes", "", "Commit limit", "bytes", Unsigned, Scope::Host, Group::Host, kPlain),
    describe("commit_used_bytes", "", "Committed", "bytes", Unsigned, Scope::Host, Group::Host, kPlain),
    describe("cpu_pressure_percent", "", "CPU pressure", "percent", Real, Scope::Host, Group::Host, kRate),
    describe("memory_pressure_percent", "", "Memory pressure", "percent", Real, Scope::Host, Group::Host, kRate),
    describe("memory_stall_percent", "", "Memory stall", "percent", Real, Scope::Host, Group::Host, kRate),
    describe("io_pressure_percent", "", "I/O pressure", "percent", Real, Scope::Host, Group::Host, kRate),
    describe("io_stall_percent", "", "I/O stall", "percent", Real, Scope::Host, Group::Host, kRate),
    describe("disk_read_rate", "", "Disk read", "bytes/s", Real, Scope::Host, Group::Host, kRate),
    describe("disk_write_rate", "", "Disk write", "bytes/s", Real, Scope::Host, Group::Host, kRate),
    describe("net_receive_rate", "", "Received", "bytes/s", Real, Scope::Host, Group::Host, kRate),
    describe("net_transmit_rate", "", "Sent", "bytes/s", Real, Scope::Host, Group::Host, kRate),

    describe("name", "", "Device", "", Text, Scope::Device, Group::Host, kPlain),
    describe("read_bytes", "", "Read", "bytes", Unsigned, Scope::Device, Group::Host, kPlain),
    describe("write_bytes", "", "Written", "bytes", Unsigned, Scope::Device, Group::Host, kPlain),
    describe("read_ops", "", "Reads", "count", Unsigned, Scope::Device, Group::Host, kPlain),
    describe("write_ops", "", "Writes", "count", Unsigned, Scope::Device, Group::Host, kPlain),
    describe("read_rate", "", "Read rate", "bytes/s", Real, Scope::Device, Group::Host, kRate),
    describe("write_rate", "", "Write rate", "bytes/s", Real, Scope::Device, Group::Host, kRate),

    describe("name", "", "Interface", "", Text, Scope::Interface, Group::Host, kPlain),
    describe("receive_bytes", "", "Received", "bytes", Unsigned, Scope::Interface, Group::Host,
             kPlain),
    describe("transmit_bytes", "", "Sent", "bytes", Unsigned, Scope::Interface, Group::Host,
             kPlain),
    describe("receive_errors", "", "Receive errors", "count", Unsigned, Scope::Interface,
             Group::Host, kPlain),
    describe("transmit_errors", "", "Send errors", "count", Unsigned, Scope::Interface, Group::Host,
             kPlain),
    describe("receive_rate", "", "Receive rate", "bytes/s", Real, Scope::Interface, Group::Host,
             kRate),
    describe("transmit_rate", "", "Send rate", "bytes/s", Real, Scope::Interface, Group::Host,
             kRate),

    describe("core", "", "Core", "", Unsigned, Scope::Core, Group::Host, kPlain),
    describe("cpu_percent", "", "CPU %", "percent", Real, Scope::Core, Group::Host, kRate),

    describe("name", "", "Volume", "", Text, Scope::Filesystem, Group::Host, kPlain),
    describe("type", "", "Type", "", Text, Scope::Filesystem, Group::Host, kPlain),
    describe("total_bytes", "", "Size", "bytes", Unsigned, Scope::Filesystem, Group::Host, kPlain),
    describe("available_bytes", "", "Free", "bytes", Unsigned, Scope::Filesystem, Group::Host, kPlain),
    describe("used_bytes", "", "Used", "bytes", Unsigned, Scope::Filesystem, Group::Host, kPlain),
    describe("used_percent", "", "Used %", "percent", Real, Scope::Filesystem, Group::Host, kPlain),
});
static_assert(kCatalog.size() == static_cast<std::size_t>(detail::FieldId::Count));

} // namespace

std::span<const FieldInfo> field_catalog() noexcept { return kCatalog; }

const FieldInfo* find_field(std::string_view name, FieldScope scope) noexcept {
    const auto it = std::ranges::find_if(kCatalog, [&](const FieldInfo& entry) {
        return entry.scope == scope && entry.name == name;
    });
    return it == kCatalog.end() ? nullptr : &*it;
}

namespace detail {
namespace {

using Reason = ReadingReason;
using Availability = CaptureAvailability;
constexpr std::uint64_t kNanosPerSecond = 1'000'000'000;
constexpr std::uint64_t kFractionUnits = 1'000'000'000'000'000'000;
constexpr auto kMax = std::numeric_limits<std::uint64_t>::max();

[[nodiscard]] Measure exact(std::uint64_t amount) noexcept {
    return {.amount = amount,
            .known = true,
            .availability = Availability::Complete,
            .reason = Reason::None};
}

[[nodiscard]] Measure exact(std::string_view text) noexcept {
    return {.text = text,
            .known = true,
            .availability = Availability::Complete,
            .reason = Reason::None};
}

template <typename T> [[nodiscard]] Measure whole(const Reading<T>& reading) noexcept {
    return {.amount = reading.value().value_or(T{}),
            .known = reading.value().has_value(),
            .availability = reading.availability(),
            .reason = reading.reason()};
}

[[nodiscard]] Measure ratio(const Reading<Ratio>& reading) noexcept {
    const auto value = reading.value();
    if (value && value->elapsed_ns == 0) {
        return Measure::missing(Reason::NonpositiveInterval);
    }
    return {.amount = value ? value->amount : 0,
            .divisor = value ? value->elapsed_ns : 1,
            .known = value.has_value(),
            .availability = reading.availability(),
            .reason = reading.reason()};
}

[[nodiscard]] Measure share(const Reading<Share>& reading) noexcept {
    const auto value = reading.value();
    if (value && value->whole == 0) {
        return Measure::missing(Reason::NonpositiveInterval);
    }
    return {.amount = value ? value->part : 0,
            .divisor = value ? value->whole : 1,
            .known = value.has_value(),
            .availability = reading.availability(),
            .reason = reading.reason()};
}

/// Repeats traffic that another row counts as well.
[[nodiscard]] bool is_repeated(const DeviceCounters& device) noexcept {
    constexpr std::array<std::string_view, 5> kLayers{"dm-", "md", "loop", "ram", "zram"};
    return device.partition || std::ranges::any_of(kLayers, [&](std::string_view prefix) {
               return device.name.starts_with(prefix);
           });
}
[[nodiscard]] bool is_repeated(const InterfaceCounters& link) noexcept { return link.loopback; }

/// Whole bytes per second over all rows that carry their own traffic.
template <typename Row, typename Rates>
[[nodiscard]] Measure total_rate(const std::vector<Row>& rows, const std::vector<Rates>& rates,
                                 Reading<Ratio> Rates::* part, Reason reason) noexcept {
    if (reason != Reason::None) {
        return Measure::missing(reason);
    }
    Sum total;
    bool any = false;
    for (std::size_t i = 0; i < std::min(rows.size(), rates.size()); ++i) {
        if (!is_repeated(rows[i])) {
            any = true;
            total.add(ratio(rates[i].*part), true);
        }
    }
    return any ? total.measure() : exact(std::uint64_t{0});
}

/// The result of two inputs is only as good as the weaker one.
void weaken(Measure& result, const Measure& a, const Measure& b) noexcept {
    const auto& weak = a.availability != Availability::Complete ? a : b;
    result.availability = weak.availability;
    result.reason = weak.reason;
}

[[nodiscard]] Measure cpu_time(const ProcessCounters& row, std::uint64_t units) noexcept {
    const auto user = whole(row.cpu_user);
    const auto kernel = whole(row.cpu_kernel);
    if (!user.known || !kernel.known) {
        return user.known ? kernel : user;
    }
    if (units == 0) {
        return Measure::missing(Reason::SourceFailed);
    }
    const auto total = CpuObservation{user.amount, kernel.amount, units, 0}.total_ns();
    if (!total) {
        return Measure::missing(Reason::Overflow);
    }
    auto result = exact(*total);
    weaken(result, user, kernel);
    return result;
}

/// Unsupported, unrequested and withheld fields are not failures of this row.
[[nodiscard]] bool is_fault(Reason reason) noexcept {
    switch (reason) {
    case Reason::None:
    case Reason::FirstSample:
    case Reason::Unsupported:
    case Reason::NotRequested:
    case Reason::NotCaptured:
    case Reason::PreviouslyObserved:
    case Reason::Redacted:
        return false;
    default:
        return true;
    }
}

/// What the process table says about a row, when that was read.
[[nodiscard]] Measure entry_measure(const ProcessCounters& row, const Measure& value) noexcept {
    return row.entry_reason == Reason::None ? value : Measure::missing(row.entry_reason);
}

[[nodiscard]] std::string_view row_quality(const ProcessCounters& row) noexcept {
    bool any = false;
    bool stale = false;
    bool fault = is_fault(row.entry_reason);
    const auto visit = [&](const auto&... readings) {
        ((any = any || readings.value().has_value(),
          stale = stale || readings.availability() == Availability::Stale,
          fault = fault || is_fault(readings.reason())),
         ...);
    };
    visit(row.cpu_user, row.cpu_kernel, row.resident_bytes, row.private_commit_bytes,
          row.io_read_bytes, row.io_write_bytes, row.io_read_ops, row.io_write_ops,
          row.thread_count, row.object_count, row.owner, row.cgroup, row.service, row.job);
    if (fault) {
        return any ? "partial" : "unavailable";
    }
    return stale ? "stale" : "complete";
}

/// What is not available, as a share of the total.
[[nodiscard]] Measure used(const Reading<std::uint64_t>& all,
                           const Reading<std::uint64_t>& free) noexcept {
    const auto total = whole(all);
    const auto available = whole(free);
    if (!total.known || !available.known) {
        return total.known ? available : total;
    }
    if (total.amount == 0 || available.amount > total.amount) {
        return Measure::missing(Reason::SourceFailed);
    }
    auto result = exact(total.amount - available.amount);
    result.divisor = total.amount;
    weaken(result, total, available);
    return result;
}

[[nodiscard]] std::size_t edit_distance(std::string_view a, std::string_view b) {
    std::vector<std::size_t> row(b.size() + 1);
    std::iota(row.begin(), row.end(), std::size_t{0});
    for (std::size_t i = 0; i < a.size(); ++i) {
        auto diagonal = std::exchange(row[0], i + 1);
        for (std::size_t j = 0; j < b.size(); ++j) {
            const auto replace = diagonal + (a[i] == b[j] ? 0u : 1u);
            diagonal = row[j + 1];
            row[j + 1] = std::min({replace, row[j] + 1, diagonal + 1});
        }
    }
    return row.back();
}

/// Names that a typing mistake or a remembered fragment most likely meant, best first.
[[nodiscard]] std::string suggest(std::string_view name, std::optional<FieldScope> scope) {
    constexpr std::size_t kLongestName = 32;
    std::vector<std::pair<std::size_t, std::string_view>> close;
    std::string all;
    for (const auto& entry : kCatalog) {
        if (scope && entry.scope != *scope) {
            continue;
        }
        if (all.find(std::format(" {},", entry.name)) == std::string::npos) {
            all += std::format(" {},", entry.name);
        }
        if (name.empty() || name.size() > kLongestName) {
            continue;
        }
        auto distance = edit_distance(name, entry.name);
        const bool fragment = name.size() >= 3 && entry.name.contains(name);
        if (distance > std::max<std::size_t>(2, name.size() / 3) && !fragment) {
            continue;
        }
        if (std::ranges::find(close, entry.name, &decltype(close)::value_type::second) ==
            close.end()) {
            close.emplace_back(distance, entry.name);
        }
    }
    std::ranges::sort(close);
    if (close.empty()) {
        all.back() = '.';
        return "Use one of" + all;
    }
    close.resize(std::min<std::size_t>(close.size(), 3));
    std::string text = "Did you mean ";
    for (std::size_t i = 0; i < close.size(); ++i) {
        text += i == 0 ? "" : i + 1 == close.size() ? " or " : ", ";
        text += close[i].second;
    }
    return text + "?";
}

[[nodiscard]] std::string quoted(std::string_view text) {
    std::string out = "\"";
    append_visible(out, text.substr(0, 64));
    return out + "\"";
}

} // namespace

FieldId id_of(const FieldInfo& entry) noexcept {
    return static_cast<FieldId>(&entry - kCatalog.data());
}

Measure Measure::missing(ReadingReason why) noexcept {
    return whole(Reading<std::uint64_t>::missing(why));
}

Table::Table(const SampleFrame& frame, FieldScope scope) noexcept
    : frame_(&frame), counters_(&frame.counters), scope_(scope) {
    const auto* host = counters_->host ? &*counters_->host : nullptr;
    switch (scope) {
    case FieldScope::Process:
        size_ = counters_->rows.size();
        break;
    case FieldScope::Host:
        size_ = 1;
        break;
    case FieldScope::Device:
        size_ = host ? host->devices.size() : 0;
        reason_ = host ? host->devices_reason : Reason::NotRequested;
        break;
    case FieldScope::Interface:
        size_ = host ? host->interfaces.size() : 0;
        reason_ = host ? host->interfaces_reason : Reason::NotRequested;
        break;
    case FieldScope::Core:
        size_ = host ? host->cores.size() : 0;
        reason_ = host ? host->cores_reason : Reason::NotRequested;
        break;
    case FieldScope::Filesystem:
        size_ = host ? host->filesystems.size() : 0;
        reason_ = host ? host->filesystems_reason : Reason::NotRequested;
        break;
    }
}

Measure Table::measure(FieldId id, std::size_t row) const noexcept {
    switch (scope_) {
    case FieldScope::Process:
        return process_measure(id, row);
    case FieldScope::Host:
        return host_measure(id);
    case FieldScope::Device:
        return device_measure(id, row);
    case FieldScope::Interface:
        return interface_measure(id, row);
    case FieldScope::Core:
        if (id == FieldId::CoreId) {
            return exact(counters_->host->cores[row].id);
        }
        return row < frame_->host_rates.cores.size() ? share(frame_->host_rates.cores[row])
                                                     : Measure{};
    case FieldScope::Filesystem:
        return filesystem_measure(id, row);
    }
    return {};
}

Measure Table::process_measure(FieldId id, std::size_t index) const noexcept {
    const auto& row = counters_->rows[index];
    const auto& rates = frame_->rates[index];
    switch (id) {
    case FieldId::Pid:
        return exact(row.pid);
    case FieldId::ParentPid:
        return entry_measure(row, exact(row.parent_pid));
    case FieldId::Name:
        return entry_measure(row, exact(std::string_view{row.name}));
    case FieldId::Owner:
        return label(row.owner);
    case FieldId::ControlGroup:
        return label(row.cgroup);
    case FieldId::Service:
        return label(row.service);
    case FieldId::Job:
        return label(row.job);
    case FieldId::State:
        // An end is known even when nothing else about the process is.
        return row.lifecycle == Lifecycle::Exited
                   ? exact(std::string_view{"exited"})
                   : entry_measure(row, exact(std::string_view{"running"}));
    case FieldId::CpuPercent:
        return rates.cpu.value() && counters_->cpu_units_per_second == 0
                   ? Measure::missing(Reason::SourceFailed)
                   : ratio(rates.cpu);
    case FieldId::HostCpuPercent: {
        const auto one_core = process_measure(FieldId::CpuPercent, index);
        if (!one_core.known) {
            return one_core;
        }
        if (rates.host_share != Reason::None) {
            return Measure::missing(rates.host_share);
        }
        const auto capacity = whole(counters_->logical_cpus);
        if (!capacity.known) {
            return capacity;
        }
        return capacity.amount == 0 ? Measure::missing(Reason::SourceFailed) : one_core;
    }
    case FieldId::CpuTime:
        return cpu_time(row, counters_->cpu_units_per_second);
    case FieldId::Resident:
        return whole(row.resident_bytes);
    case FieldId::PrivateCommit:
        return whole(row.private_commit_bytes);
    case FieldId::ReadBytes:
        return whole(row.io_read_bytes);
    case FieldId::WriteBytes:
        return whole(row.io_write_bytes);
    case FieldId::ReadRate:
        return ratio(rates.io_read);
    case FieldId::WriteRate:
        return ratio(rates.io_write);
    case FieldId::ReadOps:
        return whole(row.io_read_ops);
    case FieldId::WriteOps:
        return whole(row.io_write_ops);
    case FieldId::Threads:
        return whole(row.thread_count);
    case FieldId::Objects:
        return whole(row.object_count);
    case FieldId::Quality:
        return exact(row_quality(row));
    default:
        return {};
    }
}

Measure Table::label(const Reading<std::uint32_t>& index) const noexcept {
    auto result = whole(index);
    if (result.known) {
        if (result.amount >= counters_->labels.size()) {
            return Measure::missing(Reason::SourceFailed);
        }
        const auto& text = counters_->labels[static_cast<std::size_t>(result.amount)];
        result.text = text.empty() ? std::string_view{"(none)"} : std::string_view{text};
        result.amount = 0;
    }
    return result;
}

Measure Table::total_threads() const noexcept {
    Sum total;
    std::uint64_t running = 0;
    for (const auto& row : counters_->rows) {
        if (row.lifecycle == Lifecycle::Running) {
            ++running;
            total.add(whole(row.thread_count), false);
        }
    }
    if (running == 0) {
        const bool asked = (frame_->requested_groups & metric_mask(MetricGroup::Threads)) != 0;
        return asked ? exact(std::uint64_t{0}) : Measure{};
    }
    auto result = total.measure();
    if (result.known && result.availability == Availability::Complete && counters_->rows_capped) {
        result.availability = Availability::Partial;
        result.reason = Reason::SourceCapped;
    }
    return result;
}

Measure Table::host_measure(FieldId id) const noexcept {
    switch (id) {
    case FieldId::LogicalCpus:
        return whole(counters_->logical_cpus);
    case FieldId::HostProcesses: {
        const auto running =
            std::ranges::count(counters_->rows, Lifecycle::Running, &ProcessCounters::lifecycle);
        const auto count = static_cast<std::uint64_t>(running);
        return whole(counters_->rows_capped ? Reading<std::uint64_t>::lower_bound(count)
                                            : Reading<std::uint64_t>::complete(count));
    }
    case FieldId::HostThreads:
        return total_threads();
    default:
        break;
    }
    if (!counters_->host) {
        return {};
    }
    const auto& host = *counters_->host;
    const auto& rates = frame_->host_rates;
    switch (id) {
    case FieldId::HostCpu:
        return share(rates.cpu);
    case FieldId::Load1:
        return whole(host.load_1m);
    case FieldId::Load5:
        return whole(host.load_5m);
    case FieldId::Load15:
        return whole(host.load_15m);
    case FieldId::CommitLimit:
        return whole(host.commit_limit_bytes);
    case FieldId::CommitUsed:
        return whole(host.commit_used_bytes);
    case FieldId::CpuPressure:
        return share(rates.pressure.cpu_some);
    case FieldId::MemoryPressure:
        return share(rates.pressure.memory_some);
    case FieldId::MemoryStall:
        return share(rates.pressure.memory_full);
    case FieldId::IoPressure:
        return share(rates.pressure.io_some);
    case FieldId::IoStall:
        return share(rates.pressure.io_full);
    case FieldId::DiskReadRate:
        return total_rate(host.devices, rates.devices, &DeviceRates::read, host.devices_reason);
    case FieldId::DiskWriteRate:
        return total_rate(host.devices, rates.devices, &DeviceRates::write, host.devices_reason);
    case FieldId::NetReceiveRate:
        return total_rate(host.interfaces, rates.interfaces, &InterfaceRates::receive,
                          host.interfaces_reason);
    case FieldId::NetTransmitRate:
        return total_rate(host.interfaces, rates.interfaces, &InterfaceRates::transmit,
                          host.interfaces_reason);
    case FieldId::MemoryTotal:
        return whole(host.memory_total_bytes);
    case FieldId::MemoryAvailable:
        return whole(host.memory_available_bytes);
    case FieldId::MemoryUsedPercent:
        return used(host.memory_total_bytes, host.memory_available_bytes);
    case FieldId::SwapTotal:
        return whole(host.swap_total_bytes);
    case FieldId::SwapUsed:
        return whole(host.swap_used_bytes);
    case FieldId::Uptime:
        return whole(host.uptime_ns);
    default:
        return {};
    }
}

Measure Table::device_measure(FieldId id, std::size_t index) const noexcept {
    const auto& row = counters_->host->devices[index];
    const auto& all = frame_->host_rates.devices;
    const auto rates = index < all.size() ? all[index] : DeviceRates{};
    switch (id) {
    case FieldId::DeviceName:
        return exact(std::string_view{row.name});
    case FieldId::DeviceReadBytes:
        return whole(row.read_bytes);
    case FieldId::DeviceWriteBytes:
        return whole(row.write_bytes);
    case FieldId::DeviceReadOps:
        return whole(row.read_ops);
    case FieldId::DeviceWriteOps:
        return whole(row.write_ops);
    case FieldId::DeviceReadRate:
        return ratio(rates.read);
    case FieldId::DeviceWriteRate:
        return ratio(rates.write);
    default:
        return {};
    }
}

Measure Table::interface_measure(FieldId id, std::size_t index) const noexcept {
    const auto& row = counters_->host->interfaces[index];
    const auto& all = frame_->host_rates.interfaces;
    const auto rates = index < all.size() ? all[index] : InterfaceRates{};
    switch (id) {
    case FieldId::InterfaceName:
        return exact(std::string_view{row.name});
    case FieldId::ReceiveBytes:
        return whole(row.receive_bytes);
    case FieldId::TransmitBytes:
        return whole(row.transmit_bytes);
    case FieldId::ReceiveErrors:
        return whole(row.receive_errors);
    case FieldId::TransmitErrors:
        return whole(row.transmit_errors);
    case FieldId::ReceiveRate:
        return ratio(rates.receive);
    case FieldId::TransmitRate:
        return ratio(rates.transmit);
    default:
        return {};
    }
}

Measure Table::filesystem_measure(FieldId id, std::size_t index) const noexcept {
    const auto& row = counters_->host->filesystems[index];
    switch (id) {
    case FieldId::VolumeName:
        return exact(std::string_view{row.name});
    case FieldId::VolumeType:
        return exact(std::string_view{row.type});
    case FieldId::VolumeTotal:
        return whole(row.total_bytes);
    case FieldId::VolumeAvailable:
        return whole(row.available_bytes);
    case FieldId::VolumeUsedPercent:
        return used(row.total_bytes, row.available_bytes);
    case FieldId::VolumeUsed: {
        auto result = used(row.total_bytes, row.available_bytes);
        result.divisor = 1;
        return result;
    }
    default:
        return {};
    }
}

Scale Table::scale(FieldId id) const noexcept {
    const auto units = std::max<std::uint64_t>(counters_->cpu_units_per_second, 1);
    switch (id) {
    case FieldId::CpuPercent:
        return {.multiplier = 100 * kNanosPerSecond, .divisor = units};
    case FieldId::HostCpuPercent:
        return {.multiplier = 100 * kNanosPerSecond,
                .divisor = units,
                .parts = std::max(counters_->logical_cpus.value().value_or(1), 1u)};
    case FieldId::HostCpu:
    case FieldId::MemoryUsedPercent:
    case FieldId::CpuPressure:
    case FieldId::MemoryPressure:
    case FieldId::MemoryStall:
    case FieldId::IoPressure:
    case FieldId::IoStall:
    case FieldId::CoreCpu:
    case FieldId::VolumeUsedPercent:
        return {.multiplier = 100};
    case FieldId::Load1:
    case FieldId::Load5:
    case FieldId::Load15:
        return {.divisor = 1000};
    case FieldId::ReadRate:
    case FieldId::WriteRate:
    case FieldId::DeviceReadRate:
    case FieldId::DeviceWriteRate:
    case FieldId::ReceiveRate:
    case FieldId::TransmitRate:
        return {.multiplier = kNanosPerSecond};
    default:
        return {};
    }
}

std::optional<InstanceInScope> Table::instance(std::size_t index) const noexcept {
    if (scope_ != FieldScope::Process || !has_identity_scope(counters_->scope)) {
        return std::nullopt;
    }
    const auto& row = counters_->rows[index];
    return row.creation ? std::optional{InstanceInScope{row.pid, *row.creation}} : std::nullopt;
}

std::strong_ordering Table::tie_order(std::size_t a, std::size_t b) const noexcept {
    switch (scope_) {
    case FieldScope::Process: {
        const auto& left = counters_->rows[a];
        const auto& right = counters_->rows[b];
        if (const auto order = left.pid <=> right.pid; order != 0) {
            return order;
        }
        if (const auto order = left.creation <=> right.creation; order != 0) {
            return order;
        }
        return left.name <=> right.name;
    }
    case FieldScope::Device:
        return counters_->host->devices[a].name <=> counters_->host->devices[b].name;
    case FieldScope::Interface:
        return counters_->host->interfaces[a].name <=> counters_->host->interfaces[b].name;
    case FieldScope::Filesystem:
        return counters_->host->filesystems[a].name <=> counters_->host->filesystems[b].name;
    case FieldScope::Core:
    case FieldScope::Host:
        break;
    }
    return a <=> b;
}

void Sum::add(const Measure& term, bool is_ratio) noexcept {
    if (term.availability != Availability::Complete) {
        ++incomplete_;
        ++reasons_[static_cast<std::size_t>(term.reason)];
    }
    if (!term.known) {
        return;
    }
    ++known_;
    auto part = Division{term.amount, 0};
    if (is_ratio) {
        const auto scaled = multiply(term.amount, kNanosPerSecond);
        if (scaled.high >= term.divisor) {
            overflow_ = true;
            return;
        }
        part = divide(scaled, term.divisor);
        auto fraction = divide(multiply(part.remainder, kFractionUnits), term.divisor);
        if (fraction.remainder >= term.divisor - fraction.remainder) {
            ++fraction.quotient;
        }
        fraction_ += fraction.quotient;
    }
    const std::uint64_t carry = fraction_ >= kFractionUnits ? 1 : 0;
    fraction_ -= carry * kFractionUnits;
    if (part.quotient > kMax - whole_ || carry > kMax - whole_ - part.quotient) {
        overflow_ = true;
        return;
    }
    whole_ += part.quotient + carry;
}

ReadingReason Sum::common_reason() const noexcept {
    const auto it = std::ranges::max_element(reasons_);
    return static_cast<Reason>(it - reasons_.begin());
}

Measure Sum::measure() const noexcept {
    if (overflow_) {
        return Measure::missing(Reason::Overflow);
    }
    if (known_ == 0) {
        return Measure::missing(common_reason());
    }
    auto result = exact(whole_);
    if (incomplete_ != 0) {
        result.availability = Availability::Partial;
        result.reason = common_reason();
    }
    return result;
}

Cell Sum::cell(const FieldInfo& entry, const Scale& scale) const {
    const auto total = measure();
    if (entry.type != ValueType::Real || !total.known) {
        return to_cell(entry, total, scale);
    }
    // Terms already carry the factor of 1e9 that turns nanoseconds into seconds.
    const auto multiplier = scale.multiplier / kNanosPerSecond;
    const auto approximate =
        (static_cast<double>(whole_) +
         static_cast<double>(fraction_) / static_cast<double>(kFractionUnits)) *
        static_cast<double>(multiplier) / static_cast<double>(scale.divisor) /
        static_cast<double>(scale.parts);
    const auto value =
        rounded_double(Wide{whole_}.times(kFractionUnits).plus(fraction_).times(multiplier),
                       Wide{kFractionUnits}.times(scale.divisor).times(scale.parts), approximate);
    return {.value = value, .availability = total.availability, .reason = total.reason};
}

int Sum::compare(const Sum& a, const Sum& b, bool descending) noexcept {
    if (a.has_value() != b.has_value()) {
        return a.has_value() ? -1 : 1;
    }
    if (!a.has_value()) {
        return 0;
    }
    const auto order = a.whole_ != b.whole_ ? a.whole_ <=> b.whole_ : a.fraction_ <=> b.fraction_;
    return order == 0 ? 0 : ((order < 0) != descending ? -1 : 1);
}

double rounded_double(const Wide& numerator, const Wide& denominator, double approximate) {
    const auto thousandths = approximate * 1000.0;
    constexpr double kExactIntegers = 4503599627370496.0; // 2^52
    if (!(thousandths < kExactIntegers)) {
        return approximate;
    }
    const auto floor = std::floor(thousandths);
    // The approximation is within a few units in the last place, so only values next to a
    // rounding boundary need the exact comparison.
    if (std::abs(thousandths - floor - 0.5) > thousandths * 0x1p-48) {
        return approximate;
    }
    const auto below = static_cast<std::uint64_t>(floor);
    const auto order = numerator.times(2000) <=> denominator.times(2 * below + 1);
    const auto target = below + (order > 0 || (order == 0 && below % 2 == 1) ? 1u : 0u);
    const auto wanted = std::format("{}.{:03}", target / 1000, target % 1000);
    const auto toward = target == below ? 0.0 : std::numeric_limits<double>::infinity();
    auto candidate = approximate;
    for (int step = 0; step < 32; ++step) {
        if (std::format("{:.3f}", candidate) == wanted) {
            return candidate;
        }
        candidate = std::nextafter(candidate, toward);
    }
    return approximate;
}

double to_double(const Measure& value, const Scale& scale) {
    const auto approximate = static_cast<double>(value.amount) *
                             static_cast<double>(scale.multiplier) /
                             static_cast<double>(value.divisor) /
                             static_cast<double>(scale.divisor) / static_cast<double>(scale.parts);
    return rounded_double(Wide{value.amount}.times(scale.multiplier),
                          Wide{value.divisor}.times(scale.divisor).times(scale.parts), approximate);
}

Cell to_cell(const FieldInfo& entry, const Measure& value, const Scale& scale) {
    Cell cell{.availability = value.availability, .reason = value.reason};
    if (!value.known) {
        return cell;
    }
    switch (entry.type) {
    case Unsigned:
        cell.value = value.amount;
        break;
    case Real:
        cell.value = to_double(value, scale);
        break;
    case Text:
        cell.value = std::string{value.text};
        break;
    case Signed:
        break; // No catalog field is signed.
    }
    return cell;
}

Result<Operand> parse_operand(const FieldInfo& entry, std::string_view text) {
    const auto fail = [&](std::string_view why) {
        return make_error(
            std::format("{} cannot be compared with {}: {}", entry.name, quoted(text), why));
    };
    const bool bytes = entry.unit == "bytes" || entry.unit == "bytes/s";
    if (text.empty()) {
        return make_error(std::format("{} needs a value to compare with", entry.name));
    }
    if (text.front() == '-') {
        return fail("the value is never negative");
    }
    Operand out;
    std::size_t digits = 0;
    std::size_t decimals = 0;
    bool point = false;
    std::size_t at = 0;
    for (; at < text.size(); ++at) {
        const char ch = text[at];
        if (ch == '.' && !point && digits != 0) {
            point = true;
            continue;
        }
        if (ch < '0' || ch > '9') {
            break;
        }
        const auto digit = static_cast<std::uint64_t>(ch - '0');
        if (out.mantissa > (kMax - digit) / 10 || (point && decimals == 18)) {
            return fail("the number has too many digits");
        }
        out.mantissa = out.mantissa * 10 + digit;
        ++digits;
        if (point) {
            ++decimals;
            out.power *= 10;
        }
    }
    if (digits == 0 || (point && decimals == 0)) {
        return fail("a number is expected");
    }
    const auto suffix = text.substr(at);
    if (!suffix.empty()) {
        constexpr auto kUnits = std::to_array<std::pair<std::string_view, unsigned>>(
            {{"KiB", 10u}, {"MiB", 20u}, {"GiB", 30u}, {"TiB", 40u}});
        const auto it =
            std::ranges::find(kUnits, suffix, &std::pair<std::string_view, unsigned>::first);
        if (!bytes) {
            return fail("only digits are expected after the operator");
        }
        if (it == kUnits.end()) {
            return fail("the size suffix must be KiB, MiB, GiB or TiB");
        }
        if (out.mantissa > (kMax >> it->second)) {
            return fail("the number is too large");
        }
        out.mantissa <<= it->second;
    } else if (point && entry.type == Unsigned) {
        return fail("a whole number is expected");
    }
    return out;
}

std::strong_ordering compare_value(const Measure& value, const Scale& scale,
                                   const Operand& operand) noexcept {
    if (value.divisor == 1 && scale.multiplier == 1 && scale.divisor == 1 && operand.power == 1) {
        return value.amount <=> operand.mantissa;
    }
    return Wide{value.amount}.times(scale.multiplier).times(operand.power) <=>
           Wide{value.divisor}.times(scale.divisor).times(scale.parts).times(operand.mantissa);
}

std::string_view scope_name(FieldScope scope) noexcept {
    switch (scope) {
    case FieldScope::Process:
        return "process";
    case FieldScope::Host:
        return "host";
    case FieldScope::Device:
        return "device";
    case FieldScope::Interface:
        return "interface";
    case FieldScope::Core:
        return "core";
    case FieldScope::Filesystem:
        return "filesystem";
    }
    return {};
}

Result<const FieldInfo*> resolve_field(std::string_view name, FieldScope scope) {
    if (const auto* found = find_field(name, scope)) {
        return found;
    }
    const auto elsewhere = std::ranges::find(kCatalog, name, &FieldInfo::name);
    if (elsewhere != kCatalog.end()) {
        return make_error(std::format("{} is a field of the {} table and not of the {} table", name,
                                      scope_name(elsewhere->scope), scope_name(scope)));
    }
    return make_error(std::format("Unknown {} field {}. {}", scope_name(scope), quoted(name),
                                  suggest(name, scope)));
}

Result<const FieldInfo*> resolve_field(std::string_view name) {
    const auto it = std::ranges::find(kCatalog, name, &FieldInfo::name);
    if (it != kCatalog.end()) {
        return &*it;
    }
    return make_error(
        std::format("Unknown field {}. {}", quoted(name), suggest(name, std::nullopt)));
}

} // namespace detail
} // namespace peelf::monitoring
