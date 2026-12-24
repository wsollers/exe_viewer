#include <peelf/monitoring/sample_table.hpp>
#include <peelf/storage/paths.hpp>

#include <algorithm>

namespace peelf {
namespace {
std::string label(std::string_view text) {
    const auto path = storage::argument_path(text);
    if (path.empty() && !text.empty()) { return "[invalid encoding]"; }
    return storage::path_label(path).text;
}
template<class T>
std::string display(Reading<T> reading) {
    if (!reading.value()) { return std::string(to_string(reading.reason())); }
    auto text = std::to_string(*reading.value());
    if (reading.availability() != CaptureAvailability::Complete) {
        text += " ";
        text += to_string(reading.reason());
    }
    return text;
}
// Divide a decimal numerator by one 64-bit factor. The fallback avoids
// overflowing 10 * remainder even for a full-width denominator.
std::uint64_t divide(std::string& digits, std::uint64_t divisor) {
    std::uint64_t remainder{};
    for (auto& ch : digits) {
        const auto digit = static_cast<unsigned>(ch - '0');
        if (remainder <= (UINT64_MAX - digit) / 10) {
            const auto number = remainder * 10 + digit;
            ch = static_cast<char>('0' + number / divisor);
            remainder = number % divisor;
        } else {
            const auto prior = remainder;
            remainder = digit;
            ch = '0';
            for (unsigned i{}; i < 10; ++i) {
                if (remainder >= divisor - prior) { remainder -= divisor - prior; ++ch; }
                else { remainder += prior; }
            }
        }
    }
    return remainder;
}

// CPU percent and bytes per second share this conversion. Keep each discarded
// remainder so an exact half can be distinguished from a value just above it.
std::string decimal_rate(Reading<Ratio> rate, bool cpu = false,
                         std::uint64_t units = 1, std::uint32_t cpus = 1) {
    const auto value = rate.value();
    if (!value) { return std::string(to_string(rate.reason())); }
    if (!value->elapsed_ns || !cpus || !units) { return "source_failed"; }
    auto digits = std::to_string(value->amount);
    digits.append(cpu ? 14u : 12u, '0'); // 10^9 ns/s, three decimals and optionally percent
    const auto units_remainder = divide(digits, units);
    const auto capacity_remainder = divide(digits, cpus);
    const auto remainder = divide(digits, value->elapsed_ns);
    const auto complement = value->elapsed_ns - remainder;
    const bool odd = ((digits.back() - '0') % 2) != 0;
    // For odd divisors the discarded fractional part can also cross the midpoint.
    bool round_up = remainder > complement;
    if (remainder == complement) {
        round_up = units_remainder || capacity_remainder || odd;
    } else if (remainder < complement && complement - remainder == 1) {
        const auto twice = 2 * capacity_remainder;
        if (twice == cpus) { round_up = units_remainder || odd; }
        else if (twice + 1 == cpus) {
            round_up = units_remainder > units - units_remainder ||
                       (units_remainder == units - units_remainder && odd);
        } else { round_up = twice > cpus; }
    }
    if (round_up) {
        const auto last = digits.find_last_not_of('9');
        if (last == digits.npos) { digits.insert(0, 1, '1'); }
        else { ++digits[last]; }
        digits.replace(last == digits.npos ? 1 : last + 1, digits.npos,
                       last == digits.npos ? digits.size() - 1 : digits.size() - last - 1, '0');
    }
    const auto first = std::min(digits.find_first_not_of('0'), digits.size() - 4);
    digits.erase(0, first);
    digits.insert(digits.size() - 3, 1, '.');
    return digits;
}
} // namespace

std::optional<SampleAge> sample_age(std::uint64_t read_end_ns, std::uint64_t source_now_ns,
                                    std::chrono::nanoseconds interval) noexcept {
    if (interval.count() <= 0 || source_now_ns < read_end_ns) { return {}; }
    const auto age = source_now_ns - read_end_ns;
    const auto step = static_cast<std::uint64_t>(interval.count());
    return SampleAge{age, age > step && age - step > step && age - step - step > step / 2};
}

SampleTable project_sample(const Delivery& sample) {
    const auto& frame = *sample.frame;
    const auto& counters = frame.counters;
    SampleTable table;
    table.metadata = {
        {"schema", "peelf.process.sample/1"},
        {"sequence", std::to_string(frame.sequence)},
        {"generation", std::to_string(frame.generation)},
        {"missed_before", std::to_string(frame.missed_before)},
        {"coalesced", std::to_string(sample.coalesced)},
        {"captured_unix_ms", std::to_string(frame.captured_unix_ms)},
        {"requested_groups", std::to_string(frame.requested_groups)},
        {"begin_ns", std::to_string(counters.collection.begin_ns)},
        {"end_ns", std::to_string(counters.collection.end_ns)},
        {"cpu_units_per_second", std::to_string(counters.cpu_units_per_second)},
        {"logical_cpus", display(counters.logical_cpus)},
        {"rows_capped", counters.rows_capped ? "true" : "false"}};
    if (const auto* host = std::get_if<HostScope>(&counters.scope)) {
        table.metadata.emplace_back("host", label(host->host_id));
        table.metadata.emplace_back("boot", label(host->boot_id));
        if (host->pid_namespace) {
            table.metadata.emplace_back("pid_namespace", std::to_string(*host->pid_namespace));
        }
    } else {
        table.metadata.emplace_back("capture", label(std::get<CaptureScope>(counters.scope).capture_id));
    }
    for (const auto& row : counters.rows) {
        const auto& rate = frame.rates.at(table.rows.size());
        const auto source = !row.creation ? "unproven" :
            row.creation->unit == CreationUnit::LinuxTicksSinceBoot ? "linux.procfs" : "win32";
        table.rows.push_back({
            {"pid", std::to_string(row.pid)}, {"name", label(row.name)},
            {"cpu_one_core_percent", decimal_rate(rate.cpu, true, counters.cpu_units_per_second)},
            {"cpu_host_percent", rate.host_share == ReadingReason::None
                ? decimal_rate(rate.cpu, true, counters.cpu_units_per_second, counters.logical_cpus.value().value_or(0))
                : std::string(to_string(rate.host_share))},
            {"resident_bytes", display(row.resident_bytes)}, {"threads", display(row.thread_count)},
            {"objects", display(row.object_count)}, {"read_bytes_s", decimal_rate(rate.io_read)},
            {"write_bytes_s", decimal_rate(rate.io_write)},
            {"parent_pid", std::to_string(row.parent_pid)}, {"source", source},
            {"creation", row.creation ? std::to_string(row.creation->value) : "identity_unproven"},
            {"lifecycle", row.lifecycle == Lifecycle::Exited ? "exited" : "running"},
            {"read_begin_ns", std::to_string(row.read.begin_ns)}, {"read_end_ns", std::to_string(row.read.end_ns)},
            {"baseline_sequence", std::to_string(rate.baseline_sequence)},
            {"cpu_user", display(row.cpu_user)}, {"cpu_kernel", display(row.cpu_kernel)},
            {"private_commit_bytes", display(row.private_commit_bytes)},
            {"io_read_bytes", display(row.io_read_bytes)}, {"io_write_bytes", display(row.io_write_bytes)},
            {"io_read_ops", display(row.io_read_ops)}, {"io_write_ops", display(row.io_write_ops)}});
    }
    return table;
}
} // namespace peelf
