// SPDX-License-Identifier: BSD-2-Clause
#include <peelf/remote_client/subscription.hpp>

#include <algorithm>
#include <chrono>
#include <limits>
#include <string>
#include <utility>

namespace peelf::remote {
namespace {

constexpr auto cadence = std::chrono::seconds{1};
constexpr std::uint64_t cadence_ns = 1'000'000'000;
constexpr std::uint64_t recording_limit = 2u << 20;

Reply<void> validate(const Overview& frame, const Agreement& agreed, const SampleFrame* last) {
    if (frame.session != agreed.session || frame.host != agreed.host)
        return std::unexpected(Failure::Stale);
    if (frame.rows.size() > agreed.rows || frame.sequence == std::numeric_limits<std::uint64_t>::max())
        return std::unexpected(Failure::Limit);
    if (!frame.sequence || frame.begin_ns > frame.end_ns ||
        frame.memory_available_bytes > frame.memory_total_bytes)
        return std::unexpected(Failure::Invalid);
    if (last) {
        const auto end = last->counters.collection.end_ns;
        if (frame.end_ns <= end || frame.end_ns - end < cadence_ns)
            return std::unexpected(Failure::Invalid);
    }
    ProcessId previous{};
    for (const auto& row : frame.rows) {
        if (row.instance.pid <= previous) return std::unexpected(Failure::Invalid);
        previous = row.instance.pid;
    }
    return {};
}

RecordedSample translate(const Overview& frame, std::uint64_t lost) {
    const auto& host = frame.host;
    RecordedSample sample{.sequence = frame.sequence, .generation = frame.session,
        .lost_before = lost, .captured_unix_ms = frame.unix_ms,
        .requested_groups = metric_mask(MetricGroup::Host, MetricGroup::Identity,
                                         MetricGroup::Cpu, MetricGroup::Memory)};
    auto& counters = sample.counters;
    counters.scope = HostScope{"remote-" + std::to_string(host.id),
                               std::to_string(host.boot), host.pid_namespace};
    counters.collection = {frame.begin_ns, frame.end_ns};
    counters.cpu_units_per_second = host.cpu_units_per_second;
    counters.logical_cpus = Reading<std::uint32_t>::complete(host.logical_cpus);
    counters.rows_capped = frame.capped;
    using Counter = Reading<std::uint64_t>;
    auto& totals = counters.host.emplace();
    totals.read = counters.collection;
    totals.memory_total_bytes = Counter::complete(frame.memory_total_bytes);
    totals.memory_available_bytes = Counter::complete(frame.memory_available_bytes);
    const auto unit = host.platform == Platform::Linux ? CreationUnit::LinuxTicksSinceBoot
                                                       : CreationUnit::Windows100nsSince1601;
    counters.rows.reserve(frame.rows.size());
    for (const auto& row : frame.rows) {
        auto& out = counters.rows.emplace_back();
        out.pid = row.instance.pid;
        out.creation = CreationStamp{row.instance.created, unit};
        out.read = counters.collection;
        out.entry_reason = ReadingReason::Redacted;
        out.cpu_user = Counter::complete(row.user);
        out.cpu_kernel = Counter::complete(row.kernel);
        out.resident_bytes = row.resident_bytes ? Counter::complete(*row.resident_bytes)
                                                : Counter::missing(ReadingReason::Denied);
    }
    return sample;
}

} // namespace

Subscription::Subscription(Agreement agreement)
    : agreement_(agreement),
      recording_(std::in_place, cadence, RecordingOptions{.max_bytes = recording_limit}) {}

Subscription::~Subscription() {
    if (endpoint_) endpoint_->close();
}

Reply<std::unique_ptr<Subscription>> Subscription::start(std::unique_ptr<Endpoint> endpoint,
                                                         const Request& request) {
    if (!endpoint) return std::unexpected(Failure::Invalid);
    try {
        auto offer = endpoint->subscribe(request);
        if (!offer) {
            endpoint->close();
            return std::unexpected(offer.error());
        }
        auto agreement = negotiate(request, *offer);
        if (!agreement) {
            endpoint->close();
            return std::unexpected(agreement.error());
        }
        auto session = std::unique_ptr<Subscription>(new Subscription(*agreement));
        session->endpoint_ = std::move(endpoint);
        return session;
    } catch (...) {
        if (endpoint) endpoint->close();
        return std::unexpected(Failure::Failed);
    }
}

std::unexpected<Failure> Subscription::interrupt(Failure reason) noexcept {
    interruption_ = reason;
    endpoint_->close();
    endpoint_.reset();
    return std::unexpected(reason);
}

Reply<Delivery> Subscription::next(std::stop_token stop) {
    if (!endpoint_) return std::unexpected(Failure::Closed);
    if (stop.stop_requested()) return std::unexpected(Failure::Cancelled);
    try {
        auto incoming = endpoint_->next(stop);
        if (!incoming) return interrupt(incoming.error());
        if (stop.stop_requested()) return interrupt(Failure::Cancelled);
        // A late delivery from this session never changes the rate baseline.
        if (last_ && incoming->session == agreement_.session && incoming->host == agreement_.host &&
            incoming->sequence && incoming->sequence <= last_->sequence)
            return std::unexpected(Failure::Stale);
        if (auto ok = validate(*incoming, agreement_, last_.get()); !ok) return interrupt(ok.error());
        const auto lost = incoming->sequence - (last_ ? last_->sequence : 0) - 1;
        Delivery delivery{builder_.build(translate(*incoming, lost), cadence), lost};
        if (stop.stop_requested()) return interrupt(Failure::Cancelled);
        if (!recording_->append(delivery)) return interrupt(Failure::Limit);
        gap_ = gap_ || lost != 0;
        last_ = delivery.frame;
        return delivery;
    } catch (...) {
        return interrupt(Failure::Failed);
    }
}

Reply<ProcessInstanceKey> Subscription::select(ProcessId pid) const {
    if (!endpoint_) return std::unexpected(Failure::Closed);
    if (!last_) return std::unexpected(Failure::Stale);
    const auto& frame = last_->counters;
    const auto row = std::ranges::find(frame.rows, pid, &ProcessCounters::pid);
    if (row == frame.rows.end() || !row->creation) return std::unexpected(Failure::Stale);
    return ProcessInstanceKey{frame.scope, {pid, *row->creation}};
}

Reply<Inspection> Subscription::inspect(const ProcessInstanceKey& key, std::stop_token stop) {
    if (!endpoint_) return std::unexpected(Failure::Closed);
    if (!agreement_.inspect) return std::unexpected(Failure::Denied);
    if (stop.stop_requested()) return std::unexpected(Failure::Cancelled);
    const auto current = select(key.instance.pid);
    if (!current || *current != key) return std::unexpected(Failure::Stale);
    const Selection selection{agreement_.session, last_->sequence,
                              {key.instance.pid, key.instance.creation.value}};
    try {
        auto detail = endpoint_->inspect(selection, stop);
        if (!detail) {
            // Losing one inspection grant need not end the independent monitor.
            if (detail.error() == Failure::Denied || detail.error() == Failure::Stale ||
                detail.error() == Failure::Cancelled) return std::unexpected(detail.error());
            return interrupt(detail.error());
        }
        if (stop.stop_requested()) return std::unexpected(Failure::Cancelled);
        if (detail->target != selection || detail->host != agreement_.host)
            return interrupt(Failure::Stale);
        return detail;
    } catch (...) {
        return interrupt(Failure::Failed);
    }
}

Reply<ProcessRecording> Subscription::finish() {
    if (!recording_) return std::unexpected(Failure::Closed);
    if (endpoint_) {
        endpoint_->close();
        endpoint_.reset();
    }
    if (interruption_ || gap_) {
        recording_->finish({RecordingStatus::Partial,
            interruption_ ? "remote.subscription_interrupted" : "remote.sequence_gap"});
    }
    auto result = std::move(*recording_);
    recording_.reset();
    return result;
}

} // namespace peelf::remote
