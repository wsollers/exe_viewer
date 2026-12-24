#include <peelf/monitoring/process_sampler.hpp>

#include <algorithm>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <set>
#include <thread>

namespace peelf {
namespace {
using Clock = std::chrono::steady_clock;
using Interval = std::chrono::nanoseconds;
using FramePtr = std::shared_ptr<const SampleFrame>;
struct Mailbox {
    SampleRequest request;
    std::size_t capacity{};
    std::deque<FramePtr> frames{};
    std::uint64_t dropped{};

    Delivery pop() {
        Delivery out{std::move(frames.front()), std::exchange(dropped, 0)};
        frames.pop_front();
        return out;
    }
};

struct Cadence {
    Clock::time_point due{};
    SampleHistory history{};
    std::map<ProcessId, CreationStamp> visible{};
    IdentityScope scope{};
    std::uint64_t missed{};
    std::uint64_t sequence{};
};
} // namespace

void SampleHistory::apply(SampleFrame& frame, Interval interval) {
    auto& counters = frame.counters;
    CounterFrame prior{.scope = scope_};
    std::map<ProcessId, Baseline> next;
    frame.rates.clear();
    frame.rates.reserve(counters.rows.size());
    for (const auto& row : counters.rows) {
        const auto it = previous_.find(row.pid);
        const Baseline empty{};
        const auto& old = it == previous_.end() ? empty : it->second;
        prior.cpu_units_per_second = old.units;
        prior.logical_cpus = old.cpus;
        auto rates = derive_rates(prior, old.row, counters, row, interval);
        if (rates.cpu.value() || rates.io_read.value() || rates.io_write.value()) {
            rates.baseline_sequence = old.sequence;
        }
        frame.rates.push_back(rates);
        if (!row.creation || row.lifecycle == Lifecycle::Exited || !has_identity_scope(counters.scope)) {
            continue;
        }
        if (scope_ == counters.scope && old.row.creation == row.creation &&
            row.read.end_ns <= old.row.read.end_ns) {
            next.emplace(row.pid, old);
        } else {
            next.emplace(row.pid, Baseline{row, frame.sequence, counters.logical_cpus,
                                           counters.cpu_units_per_second});
        }
    }
    previous_ = std::move(next);
    scope_ = counters.scope;
}

std::vector<ProcessInventoryRow> inventory_rows(const SampleFrame& frame) {
    std::vector<ProcessInventoryRow> rows;
    rows.reserve(frame.counters.rows.size());
    for (const auto& sample : frame.counters.rows) {
        const auto& rate = frame.rates.at(rows.size());
        auto& row = rows.emplace_back();
        row.pid = sample.pid;
        row.parent_pid = sample.parent_pid;
        row.name = sample.name;
        row.creation = sample.creation;
        row.access = sample.lifecycle == Lifecycle::Exited ? ProcessAccessStatus::Exited
            : sample.cpu_user.reason() == ReadingReason::Denied ? ProcessAccessStatus::AccessDenied
            : sample.creation ? ProcessAccessStatus::ReadOnly : ProcessAccessStatus::Unknown;
        if (const auto threads = sample.thread_count.value(); threads && *threads <= UINT32_MAX) {
            row.thread_count = static_cast<std::uint32_t>(*threads);
        }
        row.working_set_bytes = sample.resident_bytes.value();
        row.handle_count = sample.object_count.value();
        row.cpu_reason = rate.cpu.reason();
        row.threads_reason = sample.thread_count.reason();
        row.memory_reason = sample.resident_bytes.reason();
        row.objects_reason = sample.object_count.reason();
        row.cpu_percent = rate.one_core_percent(frame.counters.cpu_units_per_second);
        if (sample.cpu_user.value() && sample.cpu_kernel.value()) {
            row.cpu_time_ns = CpuObservation{*sample.cpu_user.value(), *sample.cpu_kernel.value(),
                frame.counters.cpu_units_per_second, sample.read.end_ns}.total_ns();
        }
    }
    return rows;
}

struct PublisherState {
    std::mutex mutex;
    std::condition_variable_any changed;
    std::map<std::uint64_t, Mailbox> clients;
    std::uint64_t next_id{}, generation{};
    bool closed{};
    std::optional<Error> error{};

    void close(std::optional<Error> why = {}) {
        std::lock_guard lock(mutex);
        error = std::move(why);
        closed = true;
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
Subscription::Subscription(std::unique_ptr<Impl> impl) noexcept : impl_(std::move(impl)) {}
Subscription::Subscription(Subscription&&) noexcept = default;
Subscription& Subscription::operator=(Subscription&&) noexcept = default;
Subscription::~Subscription() = default;

std::optional<Delivery> Subscription::try_next() {
    if (!impl_) { return {}; }
    auto& state = *impl_->state;
    std::lock_guard lock(state.mutex);
    auto& box = state.clients.at(impl_->id);
    if (box.frames.empty()) { return {}; }
    return box.pop();
}

std::optional<Error> Subscription::failure() const {
    if (!impl_) { return Error{"process.closed"}; }
    auto& state = *impl_->state;
    std::lock_guard lock(state.mutex);
    if (state.error) { return state.error; }
    if (state.closed) { return Error{"process.closed"}; }
    return {};
}

Result<Delivery> Subscription::wait_next(std::stop_token stop) {
    if (!impl_) { return make_error("process.closed"); }
    auto& state = *impl_->state;
    std::unique_lock lock(state.mutex);
    auto& box = state.clients.at(impl_->id);
    state.changed.wait(lock, stop, [&] { return state.closed || !box.frames.empty(); });
    if (stop.stop_requested()) { return make_error("process.cancelled"); }
    if (!box.frames.empty()) { return box.pop(); }
    if (state.error) { return std::unexpected(*state.error); }
    return make_error("process.closed");
}

struct ProcessSampler::Impl {
    std::unique_ptr<IProcessObserver> observer;
    SamplerLimits limits;
    std::shared_ptr<PublisherState> state = std::make_shared<PublisherState>();
    std::mutex detail_mutex;
    std::set<ProcessInstanceKey> active;
    std::jthread publisher;

    Impl(std::unique_ptr<IProcessObserver> source, SamplerLimits bounds)
        : observer(std::move(source)), limits(bounds), publisher([this](std::stop_token stop) {
            try {
                run(stop);
                state->close();
            } catch (...) {
                state->close(Error{"process.publisher_failed"});
            }
        }) {}

    // A complete inventory can prove disappearance. A capped one cannot.
    static void track_exits(Cadence& cadence, CounterFrame& frame, std::size_t limit) {
        std::map<ProcessId, CreationStamp> current;
        for (const auto& row : frame.rows) {
            if (row.creation && row.lifecycle == Lifecycle::Running) { current[row.pid] = *row.creation; }
            cadence.visible.erase(row.pid);
        }
        if (!frame.rows_capped && cadence.scope == frame.scope) {
            using Count = Reading<std::uint64_t>;
            for (const auto& [pid, birth] : cadence.visible) {
                if (frame.rows.size() >= limit) { frame.rows_capped = true; break; }
                auto& row = frame.rows.emplace_back();
                row.pid = pid;
                row.creation = birth;
                row.lifecycle = Lifecycle::Exited;
                row.read = frame.collection;
                row.cpu_user = row.cpu_kernel = row.thread_count = row.object_count =
                    row.resident_bytes = row.private_commit_bytes = row.io_read_bytes =
                    row.io_write_bytes = row.io_read_ops = row.io_write_ops =
                    Count::missing(ReadingReason::Exited);
            }
            if (!cadence.visible.empty()) { std::ranges::sort(frame.rows, {}, &ProcessCounters::pid); }
        }
        cadence.scope = frame.scope;
        cadence.visible = std::move(current);
    }

    static FramePtr select(const FramePtr& frame, const SampleRequest& request) {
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

    void run(std::stop_token stop) {
        std::map<Interval, Cadence> schedules;
        std::uint64_t generation{};
        auto& shared = *state;
        while (!stop.stop_requested()) {
            std::unique_lock lock(shared.mutex);
            if (generation != shared.generation) {
                generation = shared.generation;
                std::set<Interval> needed;
                const auto start = Clock::now();
                for (const auto& [id, box] : shared.clients) {
                    const auto interval = box.request.interval;
                    needed.insert(interval);
                    schedules.try_emplace(interval, Cadence{.due = start});
                }
                std::erase_if(schedules, [&](const auto& item) { return !needed.contains(item.first); });
            }
            auto next = Clock::time_point::max();
            for (const auto& [interval, cadence] : schedules) { next = std::min(next, cadence.due); }
            const auto changed = [&] { return shared.generation != generation; };
            if (schedules.empty()) {
                shared.changed.wait(lock, stop, changed);
                continue;
            }
            if (Clock::now() < next) {
                shared.changed.wait_until(lock, stop, next, changed);
                continue;
            }
            SampleRequest merged{.groups = 3, .interval = std::chrono::hours(24), .max_rows = 0};
            bool all = false;
            std::set<ProcessInstanceKey> targets;
            std::vector<Interval> due;
            const auto start = Clock::now();
            for (auto& [interval, cadence] : schedules) {
                if (cadence.due <= start) {
                    due.push_back(interval);
                    ++cadence.sequence;
                    merged.interval = std::min(merged.interval, interval);
                }
            }
            for (const auto& [id, box] : shared.clients) {
                const auto& request = box.request;
                if (schedules.at(request.interval).due > start) { continue; }
                merged.groups |= request.groups;
                merged.max_rows = std::max(merged.max_rows, request.max_rows);
                all |= request.targets.empty();
                targets.insert(request.targets.begin(), request.targets.end());
            }
            if (!all) {
                merged.targets.assign(targets.begin(), targets.end());
                merged.max_rows = std::max(merged.max_rows, targets.size());
            }
            if (merged.max_rows > limits.max_rows || targets.size() > limits.max_rows) {
                lock.unlock();
                state->close(Error{"process.invalid_limit"});
                return;
            }
            lock.unlock();
            auto collected = observer->collect(merged, stop);
            if (stop.stop_requested()) { return; }
            const auto finished = Clock::now();
            lock.lock();
            if (changed()) {
                for (auto interval : due) { ++schedules.at(interval).missed; }
                continue;
            }
            if (!collected) {
                lock.unlock();
                state->close(std::move(collected.error()));
                return;
            }
            for (auto interval : due) {
                auto& cadence = schedules.at(interval);
                auto frame = std::make_shared<SampleFrame>();
                frame->counters = *collected;
                frame->requested_groups = merged.groups;
                frame->sequence = cadence.sequence;
                frame->generation = generation;
                frame->missed_before = std::exchange(cadence.missed, 0);
                frame->captured_unix_ms = static_cast<std::uint64_t>(
                    std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::system_clock::now().time_since_epoch()).count());
                if (all) { track_exits(cadence, frame->counters, merged.max_rows); }
                else { cadence.visible.clear(); }
                cadence.history.apply(*frame, interval);
                for (auto& [id, box] : shared.clients) {
                    if (box.request.interval != interval) { continue; }
                    if (box.frames.size() == box.capacity) {
                        box.frames.pop_front();
                        ++box.dropped;
                    }
                    box.frames.push_back(select(frame, box.request));
                }
                cadence.due += interval;
                if (cadence.due <= finished) {
                    const auto skipped = (finished - cadence.due) / interval + 1;
                    cadence.due += skipped * interval;
                    cadence.missed = static_cast<std::uint64_t>(skipped);
                    cadence.sequence += cadence.missed;
                }
            }
            shared.changed.notify_all();
        }
    }
};

ProcessSampler::ProcessSampler(std::unique_ptr<IProcessObserver> observer, SamplerLimits limits)
    : impl_(std::make_unique<Impl>(std::move(observer), limits)) {}
ProcessSampler::~ProcessSampler() = default;

Result<Subscription> ProcessSampler::subscribe(SampleRequest request, std::size_t capacity) {
    const auto& limits = impl_->limits;
    if (!impl_->observer || request.interval < limits.min_interval || request.interval.count() <= 0 ||
        request.interval > std::chrono::hours(24) || !capacity || capacity > limits.max_mailbox ||
        !request.max_rows || request.max_rows > limits.max_rows || request.targets.size() > request.max_rows) {
        return make_error("process.invalid_request");
    }
    std::ranges::sort(request.targets, {}, [](const auto& key) { return key.instance.pid; });
    if (std::ranges::adjacent_find(request.targets, {}, [](const auto& key) {
            return key.instance.pid;
        }) != request.targets.end()) { return make_error("process.duplicate_pid"); }
    auto impl = std::make_unique<Subscription::Impl>();
    auto& state = *impl_->state;
    std::lock_guard lock(state.mutex);
    if (state.closed || state.clients.size() >= limits.max_subscribers) {
        return make_error("process.subscription_unavailable");
    }
    std::map<ProcessId, ProcessInstanceKey> selected;
    for (const auto& [id, box] : state.clients) {
        for (const auto& key : box.request.targets) { selected.emplace(key.instance.pid, key); }
    }
    for (const auto& key : request.targets) {
        const auto [it, added] = selected.emplace(key.instance.pid, key);
        if (!added && it->second != key) { return make_error("process.instance_changed"); }
    }
    if (selected.size() > limits.max_rows) { return make_error("process.invalid_limit"); }
    impl->id = ++state.next_id;
    state.clients.emplace(impl->id, Mailbox{std::move(request), capacity});
    impl->state = impl_->state;
    ++state.generation;
    state.changed.notify_all();
    return Subscription(std::move(impl));
}

Result<ProcessDetail> ProcessSampler::detail(DetailRequest request, std::stop_token stop) {
    {
        std::lock_guard lock(impl_->detail_mutex);
        if (!impl_->observer || impl_->active.size() >= impl_->limits.max_concurrent_details ||
            !impl_->active.insert(request.target).second) {
            return make_error("process.detail_busy");
        }
    }
    struct Release {
        Impl& owner;
        const ProcessInstanceKey& key;
        Release(Impl& impl, const ProcessInstanceKey& target) : owner(impl), key(target) {}
        Release(const Release&) = delete;
        Release& operator=(const Release&) = delete;
        Release(Release&&) = delete;
        Release& operator=(Release&&) = delete;
        ~Release() {
            std::lock_guard lock(owner.detail_mutex);
            owner.active.erase(key);
        }
    } release{*impl_, request.target};
    Result<ProcessDetail> value = make_error("process.detail_failed");
    try {
        std::jthread worker([&] {
            try { value = impl_->observer->detail(request, stop); }
            catch (...) { value = make_error("process.detail_failed"); }
        });
    } catch (...) { return make_error("process.detail_launch_failed"); }
    return value;
}
} // namespace peelf
