#include <peelf/runtime/contracts/process_sample.hpp>

#include <peelf/runtime/contracts/process.hpp>
#include <peelf/runtime/contracts/provenance.hpp>

#include <algorithm>
#include <limits>

namespace peelf {
namespace {

using Reason = ReadingReason;
using Counter = Reading<std::uint64_t>;
using Rate = Reading<Ratio>;
constexpr std::uint64_t kNanosPerSecond = 1'000'000'000;
constexpr auto kMax = std::numeric_limits<std::uint64_t>::max();

[[nodiscard]] Reason continuity(std::uint64_t before, std::uint64_t now,
                                std::chrono::nanoseconds interval) noexcept {
    if (interval.count() <= 0 || now <= before) {
        return Reason::NonpositiveInterval;
    }
    const auto elapsed = now - before;
    const auto requested = static_cast<std::uint64_t>(interval.count());
    // Compare against 2.5 intervals without overflowing either side.
    if (elapsed > requested && elapsed - requested > requested &&
        elapsed - requested - requested > requested / 2) {
        return Reason::MissingInterval;
    }
    return Reason::None;
}

[[nodiscard]] Reading<Ratio> counter_rate(Counter before, Counter now,
                                           ReadingReason reason, std::uint64_t elapsed) noexcept {
    if (now.availability() != CaptureAvailability::Complete) {
        return Rate::missing(now.reason());
    }
    if (reason != Reason::None) {
        return Rate::missing(reason);
    }
    if (before.availability() != CaptureAvailability::Complete) {
        return Rate::missing(Reason::FirstSample);
    }
    if (*now.value() < *before.value()) {
        return Rate::missing(Reason::CounterDecreased);
    }
    return Rate::complete({*now.value() - *before.value(), elapsed});
}

[[nodiscard]] ProcessRates compute_rates(const ProcessCounters& before,
                                          const ProcessCounters& now, Reason reason,
                                          std::uint64_t old_units, std::uint64_t units,
                                          std::chrono::nanoseconds interval) noexcept {
    if (reason == Reason::None) {
        reason = continuity(before.read.end_ns, now.read.end_ns, interval);
    }
    const auto elapsed = reason == Reason::None ? now.read.end_ns - before.read.end_ns : 0;
    ProcessRates rates;
    rates.io_read = counter_rate(before.io_read_bytes, now.io_read_bytes, reason, elapsed);
    rates.io_write = counter_rate(before.io_write_bytes, now.io_write_bytes, reason, elapsed);

    if (reason == Reason::None && (units == 0 || units != old_units)) {
        reason = Reason::SourceFailed;
    }
    const auto user = counter_rate(before.cpu_user, now.cpu_user, reason, elapsed);
    const auto kernel = counter_rate(before.cpu_kernel, now.cpu_kernel, reason, elapsed);
    if (!user.value() || !kernel.value()) {
        rates.cpu = Rate::missing(!user.value() ? user.reason() : kernel.reason());
    } else if (user.value()->amount > kMax - kernel.value()->amount) {
        rates.cpu = Rate::missing(Reason::Overflow);
    } else {
        rates.kernel_delta = kernel.value()->amount;
        rates.cpu = Rate::complete({user.value()->amount + *rates.kernel_delta, elapsed});
    }
    rates.host_share = rates.cpu.reason();
    return rates;
}

[[nodiscard]] ProcessCounters counters(const CpuObservation& obs) noexcept {
    ProcessCounters row;
    row.read.end_ns = obs.read_end_ns;
    row.cpu_user = Counter::complete(obs.user);
    row.cpu_kernel = Counter::complete(obs.kernel);
    return row;
}

template <typename Row, typename Map, typename KeyFor>
void update_rows(std::span<Row> rows, Map& previous, std::chrono::nanoseconds interval,
                 KeyFor key_for) {
    Map next;
    for (auto& row : rows) {
        row.cpu_percent.reset();
        if constexpr (std::is_same_v<Row, ThreadInfo>) {
            row.kernel_share.reset();
        }
        if (!row.cpu_observation || row.cpu_observation->units_per_second == 0) {
            continue;
        }
        auto key = key_for(row);
        if (!key) {
            continue;
        }
        const auto& current = *row.cpu_observation;
        const auto it = previous.find(*key);
        if (it != previous.end()) {
            const auto& prior = it->second;
            if (current.read_end_ns <= prior.read_end_ns) {
                // A duplicate or late read cannot replace an accepted baseline.
                next.emplace(std::move(*key), prior);
                continue;
            }
            const auto rates = compute_rates(counters(prior), counters(current), Reason::None,
                                             prior.units_per_second, current.units_per_second,
                                             interval);
            row.cpu_percent = rates.one_core_percent(current.units_per_second);
            if constexpr (std::is_same_v<Row, ThreadInfo>) {
                if (const auto rate = rates.cpu.value(); rate && rate->amount != 0) {
                    row.kernel_share = static_cast<double>(*rates.kernel_delta) /
                                       static_cast<double>(rate->amount);
                }
            }
        }
        next.emplace(std::move(*key), current);
    }
    previous.swap(next);
}

[[nodiscard]] Reading<Share> cpu_share(const CpuTime& before, const CpuTime& now, Reason reason,
                                       std::uint64_t elapsed) noexcept {
    const auto busy = counter_rate(before.busy, now.busy, reason, elapsed);
    const auto total = counter_rate(before.total, now.total, reason, elapsed);
    if (!busy.value() || !total.value()) {
        return Reading<Share>::missing(!busy.value() ? busy.reason() : total.reason());
    }
    const auto part = busy.value()->amount;
    const auto whole = total.value()->amount;
    // Too short an interval for the clock to advance says nothing about the load.
    if (whole == 0) {
        return Reading<Share>::missing(Reason::NonpositiveInterval);
    }
    return part > whole ? Reading<Share>::missing(Reason::SourceFailed)
                        : Reading<Share>::complete({part, whole});
}

[[nodiscard]] Reading<Share> stall_share(Counter before, Counter now, Reason reason,
                                         std::uint64_t elapsed) noexcept {
    const auto waited = counter_rate(before, now, reason, elapsed);
    if (!waited.value()) {
        return Reading<Share>::missing(waited.reason());
    }
    if (waited.value()->amount > kMax / 1000) {
        return Reading<Share>::missing(Reason::Overflow);
    }
    // The two clocks are read a moment apart, so a full stall can exceed the interval slightly.
    return Reading<Share>::complete({std::min(waited.value()->amount * 1000, elapsed), elapsed});
}

template <typename Item>
[[nodiscard]] Item baseline_for(const std::vector<Item>& items, const std::string& name) {
    const auto it = std::ranges::find(items, name, &Item::name);
    return it == items.end() ? Item{} : *it;
}

}  // namespace

HostRates derive_host_rates(const std::optional<HostSample>& baseline, const CounterFrame& current,
                            std::chrono::nanoseconds interval) {
    HostRates rates;
    if (!current.host) {
        return rates;
    }
    const auto& now = *current.host;
    const HostCounters none;
    const auto& before = baseline ? baseline->counters : none;
    auto reason = Reason::None;
    if (!has_identity_scope(current.scope)) {
        reason = Reason::IdentityUnproven;
    } else if (!baseline) {
        reason = Reason::FirstSample;
    } else if (baseline->scope != current.scope) {
        reason = Reason::InstanceChanged;
    } else {
        reason = continuity(before.read.end_ns, now.read.end_ns, interval);
    }
    const auto elapsed = reason == Reason::None ? now.read.end_ns - before.read.end_ns : 0;

    // A changed set of processors makes both the total and each index incomparable.
    const auto cpu_reason =
        reason == Reason::None &&
                !std::ranges::equal(before.cores, now.cores, {}, &CoreTime::id, &CoreTime::id)
            ? Reason::CapacityChanged
            : reason;
    rates.cpu = cpu_share(before.cpu, now.cpu, cpu_reason, elapsed);
    rates.cores.reserve(now.cores.size());
    for (std::size_t i = 0; i < now.cores.size(); ++i) {
        rates.cores.push_back(cpu_share(i < before.cores.size() ? before.cores[i].time : CpuTime{},
                                        now.cores[i].time, cpu_reason, elapsed));
    }
    const auto stall = [&](Counter PressureTimes::* resource) {
        return stall_share(before.pressure.*resource, now.pressure.*resource, reason, elapsed);
    };
    rates.pressure = {stall(&PressureTimes::cpu_some), stall(&PressureTimes::memory_some),
                      stall(&PressureTimes::memory_full), stall(&PressureTimes::io_some),
                      stall(&PressureTimes::io_full)};
    rates.devices.reserve(now.devices.size());
    for (const auto& device : now.devices) {
        const auto prior = baseline_for(before.devices, device.name);
        rates.devices.push_back(
            {counter_rate(prior.read_bytes, device.read_bytes, reason, elapsed),
             counter_rate(prior.write_bytes, device.write_bytes, reason, elapsed)});
    }
    rates.interfaces.reserve(now.interfaces.size());
    for (const auto& link : now.interfaces) {
        const auto prior = baseline_for(before.interfaces, link.name);
        rates.interfaces.push_back(
            {counter_rate(prior.receive_bytes, link.receive_bytes, reason, elapsed),
             counter_rate(prior.transmit_bytes, link.transmit_bytes, reason, elapsed)});
    }
    return rates;
}

ProcessRates derive_rates(const CounterFrame& baseline_frame, const ProcessCounters& baseline,
                          const CounterFrame& current_frame, const ProcessCounters& current,
                          std::chrono::nanoseconds interval) noexcept {
    auto reason = Reason::None;
    // Pinned reads completed before exit are valid, but cannot seed a new baseline.
    if (!current.creation || !has_identity_scope(current_frame.scope)) {
        reason = Reason::IdentityUnproven;
    } else if (!baseline.creation || baseline.lifecycle == Lifecycle::Exited) {
        reason = Reason::FirstSample;
    } else if (!has_identity_scope(baseline_frame.scope)) {
        reason = Reason::IdentityUnproven;
    } else if (baseline_frame.scope != current_frame.scope || baseline.pid != current.pid ||
               baseline.creation != current.creation) {
        reason = Reason::InstanceChanged;
    }

    auto rates = compute_rates(baseline, current, reason, baseline_frame.cpu_units_per_second,
                               current_frame.cpu_units_per_second, interval);
    if (rates.cpu.value()) {
        if (current_frame.logical_cpus.availability() != CaptureAvailability::Complete) {
            rates.host_share = current_frame.logical_cpus.reason();
        } else if (baseline_frame.logical_cpus.availability() != CaptureAvailability::Complete ||
                   baseline_frame.logical_cpus.value() != current_frame.logical_cpus.value() ||
                   current_frame.logical_cpus.value() == 0u) {
            rates.host_share = Reason::CapacityChanged;
        }
    }
    return rates;
}

std::optional<double> ProcessRates::one_core_percent(std::uint64_t units_per_second) const noexcept {
    const auto rate = cpu.value();
    if (!rate || units_per_second == 0 || rate->elapsed_ns == 0) {
        return std::nullopt;
    }
    return static_cast<double>(rate->amount) * 100.0 * kNanosPerSecond /
           static_cast<double>(units_per_second) / static_cast<double>(rate->elapsed_ns);
}

std::optional<double> ProcessRates::host_percent(const CounterFrame& current) const noexcept {
    const auto percent = one_core_percent(current.cpu_units_per_second);
    const auto capacity = current.logical_cpus.value();
    if (host_share != Reason::None || !percent || !capacity || *capacity == 0) {
        return std::nullopt;
    }
    return *percent / static_cast<double>(*capacity);
}

CpuObservation CpuObservation::now(std::uint64_t user, std::uint64_t kernel,
                                   std::uint64_t units_per_second) noexcept {
    const auto elapsed = std::chrono::steady_clock::now().time_since_epoch();
    const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(elapsed).count();
    return {user, kernel, units_per_second, static_cast<std::uint64_t>(ns)};
}

std::optional<std::uint64_t> CpuObservation::to_ns(std::uint64_t units) const noexcept {
    if (units_per_second == 0) {
        return std::nullopt;
    }
    const auto seconds = units / units_per_second;
    const auto fraction = units % units_per_second;
    if (fraction > kMax / kNanosPerSecond) {
        return std::nullopt;
    }
    const auto subsecond = fraction * kNanosPerSecond / units_per_second;
    if (seconds > (kMax - subsecond) / kNanosPerSecond) {
        return std::nullopt;
    }
    return seconds * kNanosPerSecond + subsecond;
}

std::optional<std::uint64_t> CpuObservation::total_ns() const noexcept {
    return user > kMax - kernel ? std::nullopt : to_ns(user + kernel);
}

void CpuBaselines::update(std::span<ThreadInfo> threads,
                          const std::optional<ProcessInstanceKey>& process,
                          std::chrono::nanoseconds interval) {
    update_rows(threads, previous_, interval, [&](const ThreadInfo& row)
                -> std::optional<ThreadInstanceKey> {
        if (!process || !has_identity_scope(process->scope) || !row.creation ||
            process->instance.pid == 0u || row.tid == 0u) {
            return std::nullopt;
        }
        return ThreadInstanceKey{*process, row.tid, *row.creation};
    });
}

}  // namespace peelf
