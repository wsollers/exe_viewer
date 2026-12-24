#pragma once
#include <peelf/monitoring/process_sampler.hpp>

#include <algorithm>
#include <condition_variable>
#include <deque>
#include <mutex>

namespace peelf {
using FramePtr = std::shared_ptr<const SampleFrame>;

/// The rows a subscriber asked for. A frame that fits is shared as it is.
[[nodiscard]] inline FramePtr select_rows(const FramePtr& frame, const SampleRequest& request) {
    if (request.targets.empty() && frame->counters.rows.size() <= request.max_rows) { return frame; }
    auto view = std::make_shared<SampleFrame>(*frame);
    auto& counters = view->counters;
    counters.rows.clear();
    view->rates.clear();
    for (std::size_t i{}; i < frame->counters.rows.size(); ++i) {
        const auto& row = frame->counters.rows[i];
        if (!request.targets.empty()) {
            const auto it = std::ranges::lower_bound(request.targets, row.pid, {},
                [](const auto& key) { return key.instance.pid; });
            if (it == request.targets.end() || it->instance.pid != row.pid) { continue; }
            if (it->scope != counters.scope || (row.creation && row.creation != it->instance.creation)) {
                ProcessCounters changed{.pid = row.pid};
                changed.entry_reason = ReadingReason::InstanceChanged;
                changed.cpu_user = changed.cpu_kernel =
                    Reading<std::uint64_t>::missing(ReadingReason::InstanceChanged);
                counters.rows.push_back(std::move(changed));
                view->rates.push_back(derive_rates({}, {}, counters, counters.rows.back(), request.interval));
                continue;
            }
        }
        if (counters.rows.size() == request.max_rows) { counters.rows_capped = true; break; }
        counters.rows.push_back(row);
        view->rates.push_back(frame->rates[i]);
    }
    return view;
}

/// Checks a request against the limits of its source and orders its targets.
[[nodiscard]] inline Result<void> prepare_request(SampleRequest& request, std::size_t capacity,
                                                  const SamplerLimits& limits) {
    if (request.interval < limits.min_interval || request.interval.count() <= 0 ||
        request.interval > std::chrono::hours(24) || !capacity || capacity > limits.max_mailbox ||
        !request.max_rows || request.max_rows > limits.max_rows ||
        request.targets.size() > request.max_rows) {
        return make_error("process.invalid_request");
    }
    const auto pid = [](const auto& key) { return key.instance.pid; };
    std::ranges::sort(request.targets, {}, pid);
    if (std::ranges::adjacent_find(request.targets, {}, pid) != request.targets.end()) {
        return make_error("process.duplicate_pid");
    }
    return {};
}

struct Mailbox {
    SampleRequest request;
    std::size_t capacity{};
    std::deque<FramePtr> frames{};
    std::uint64_t dropped{};

    void push(FramePtr frame) {
        if (frames.size() == capacity) {
            frames.pop_front();
            ++dropped;
        }
        frames.push_back(std::move(frame));
    }
    Delivery pop() {
        Delivery out{std::move(frames.front()), std::exchange(dropped, 0)};
        frames.pop_front();
        return out;
    }
};

/// Delivery of one source to its subscribers. Subscriptions share it, so it can outlive the
/// source. The source publishes under `mutex` and never waits for a reader while holding it.
struct PublisherState {
    std::mutex mutex;
    std::condition_variable_any changed;
    std::map<std::uint64_t, Mailbox> clients;
    std::uint64_t next_id{}, generation{};
    bool closed{};
    bool lost{}; ///< The source ended before its content did.
    std::optional<Error> error{};
    std::optional<Error> last_error{};
    SourceStatus status{};
    /// Recorded and streamed sources show a late reader where they stand.
    FramePtr latest{};

    void close(std::optional<Error> why = {}, bool loss = false) {
        std::lock_guard lock(mutex);
        end(std::move(why), loss);
    }
    /// With the mutex held. A replay that waits for room learns that there is some.
    [[nodiscard]] Delivery take(Mailbox& box) {
        const bool full = box.frames.size() == box.capacity;
        auto out = box.pop();
        if (full) { changed.notify_all(); }
        return out;
    }
    /// With the mutex held.
    void end(std::optional<Error> why, bool loss) {
        lost = loss;
        error = std::move(why);
        closed = true;
        changed.notify_all();
    }
    void publish(const FramePtr& frame) {
        for (auto& [id, box] : clients) { box.push(select_rows(frame, box.request)); }
        ++status.published;
        last_error.reset();
        changed.notify_all();
    }
};

struct Subscription::Impl {
    Impl() = default;
    Impl(const Impl&) = delete;
    Impl& operator=(const Impl&) = delete;
    Impl(Impl&&) = delete;
    Impl& operator=(Impl&&) = delete;
    std::shared_ptr<PublisherState> state;
    std::uint64_t id{};
    ~Impl() {
        if (!state) { return; }
        std::lock_guard lock(state->mutex);
        state->clients.erase(id);
        ++state->generation;
        state->changed.notify_all();
    }
};

/// Registers a reader. The caller holds the mutex and has checked the request.
[[nodiscard]] inline Subscription add_reader(const std::shared_ptr<PublisherState>& state,
                                             std::unique_ptr<Subscription::Impl> impl,
                                             SampleRequest request, std::size_t capacity) {
    impl->id = ++state->next_id;
    state->clients.emplace(impl->id, Mailbox{std::move(request), capacity});
    impl->state = state;
    ++state->generation;
    state->changed.notify_all();
    return Subscription(std::move(impl));
}
/// Subscribes to a source that already has its frames, so the interval changes nothing.
[[nodiscard]] inline Result<Subscription> read_recorded(const std::shared_ptr<PublisherState>& state,
                                                        SampleRequest request, std::size_t capacity) {
    constexpr SamplerLimits limits;
    if (auto valid = prepare_request(request, capacity, limits); !valid) {
        return std::unexpected(valid.error());
    }
    auto impl = std::make_unique<Subscription::Impl>();
    std::lock_guard lock(state->mutex);
    if (state->clients.size() >= limits.max_subscribers) {
        return make_error("process.subscription_unavailable");
    }
    const auto id = state->next_id + 1;
    auto reader = add_reader(state, std::move(impl), std::move(request), capacity);
    if (state->latest) {
        auto& box = state->clients.at(id);
        box.push(select_rows(state->latest, box.request));
    }
    return reader;
}

[[nodiscard]] inline SourceStatus status_of(PublisherState& state) {
    std::lock_guard lock(state.mutex);
    auto out = state.status;
    out.finished = state.closed;
    out.subscribers = state.clients.size();
    return out;
}
} // namespace peelf
