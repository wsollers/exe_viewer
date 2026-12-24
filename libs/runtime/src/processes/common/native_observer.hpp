#pragma once

#include <peelf/runtime/contracts/process_observer.hpp>

#include <algorithm>

namespace peelf::sampling {
using Count = Reading<std::uint64_t>;
using Reason = ReadingReason;
using Clock = std::chrono::steady_clock;

inline std::uint64_t now_ns() noexcept {
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
        Clock::now().time_since_epoch()).count());
}

inline void missing(ProcessCounters& row, const SampleRequest& request, Reason why) {
    auto missing_value = Count::missing(why);
    row.cpu_user = row.cpu_kernel = missing_value;
    if (request.wants(MetricGroup::Threads)) { row.thread_count = missing_value; }
    if (request.wants(MetricGroup::Objects)) { row.object_count = missing_value; }
    if (request.wants(MetricGroup::Memory)) {
        row.resident_bytes = row.private_commit_bytes = missing_value;
    }
    if (request.wants(MetricGroup::Io)) {
        row.io_read_bytes = row.io_write_bytes = row.io_read_ops = row.io_write_ops = missing_value;
    }
    if (why == Reason::Exited) { row.lifecycle = Lifecycle::Exited; }
}

inline bool selected(const SampleRequest& request, ProcessId pid) {
    return request.targets.empty() || std::ranges::any_of(request.targets,
        [pid](const auto& key) { return key.instance.pid == pid; });
}

Result<std::unique_ptr<IProcessSession>> open_detail(const DetailRequest&, std::stop_token);
Result<void> collect_native(CounterFrame&, const SampleRequest&, std::stop_token);
} // namespace peelf::sampling
