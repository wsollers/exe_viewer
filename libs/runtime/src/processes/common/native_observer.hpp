#pragma once

#include <peelf/runtime/contracts/process_observer.hpp>

#include <algorithm>
#include <map>

namespace peelf::sampling {
using Count = Reading<std::uint64_t>;
using Label = Reading<std::uint32_t>;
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
    if (request.wants(MetricGroup::Owner)) { row.owner = Label::missing(why); }
    if (request.wants(MetricGroup::Placement)) {
        row.cgroup = row.service = row.job = Label::missing(why);
    }
    if (why == Reason::Exited) { row.lifecycle = Lifecycle::Exited; }
}

/// Optional groups stop once a pass has used 50 ms or a tenth of its interval. Rows after that
/// say `source_capped`, never `not_requested`.
inline bool within_budget(const CounterFrame& frame, const SampleRequest& request) noexcept {
    const auto share = std::max<std::int64_t>(request.interval.count() / 10, 50'000'000);
    return request.targets.size() == 1 ||
           now_ns() - frame.collection.begin_ns < static_cast<std::uint64_t>(share);
}

/// Marks what a row over budget leaves out.
inline void skip_optional(ProcessCounters& row, const SampleRequest& request) noexcept {
    const auto capped = Count::missing(Reason::SourceCapped);
    if (request.wants(MetricGroup::Io)) {
        row.io_read_bytes = row.io_write_bytes = row.io_read_ops = row.io_write_ops = capped;
    }
    if (request.wants(MetricGroup::Objects)) { row.object_count = capped; }
    if (request.wants(MetricGroup::Owner)) { row.owner = Label::missing(Reason::SourceCapped); }
    if (request.wants(MetricGroup::Placement)) {
        row.cgroup = row.service = row.job = Label::missing(Reason::SourceCapped);
    }
}

/// The frame's label table while it is being filled.
class Labels {
public:
    explicit Labels(std::vector<std::string>& texts) noexcept : texts_(texts) {}
    [[nodiscard]] Label add(std::string text) {
        const auto [it, added] = index_.try_emplace(std::move(text),
                                                    static_cast<std::uint32_t>(texts_.size()));
        if (added) { texts_.push_back(it->first); }
        return Label::complete(it->second);
    }

private:
    std::vector<std::string>& texts_;
    std::map<std::string, std::uint32_t, std::less<>> index_;
};

inline bool selected(const SampleRequest& request, ProcessId pid) {
    return request.targets.empty() || std::ranges::any_of(request.targets,
        [pid](const auto& key) { return key.instance.pid == pid; });
}

Result<std::unique_ptr<IProcessSession>> open_detail(const DetailRequest&, std::stop_token);
Result<void> collect_native(CounterFrame&, const SampleRequest&, std::stop_token);
HostCounters collect_host();

using ProcessTable = std::map<ProcessId, const ProcessCounters*>;
/// Fills everything but scope and read interval. `processes` borrows from `frame`.
Result<void> collect_uses(ResourceUses& out, const ResourceQuery& query, const CounterFrame& frame,
                          const ProcessTable& processes, std::stop_token stop);
/// Name of an account that is given as a user ID or `S-1-...`, or the same text without one.
std::string account_name(const std::string& identifier);
/// A row that names its process.
ResourceUse use_of(const CounterFrame& frame, const ProcessCounters& process);
} // namespace peelf::sampling
