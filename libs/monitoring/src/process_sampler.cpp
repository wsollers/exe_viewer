#include "publisher.hpp"

#include <list>
#include <set>
#include <thread>

namespace peelf {
namespace {
using Clock = std::chrono::steady_clock;
using Interval = std::chrono::nanoseconds;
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

    frame.interval = interval;
    frame.host_rates = derive_host_rates(host_, counters, interval);
    if (counters.host && has_identity_scope(counters.scope) &&
        (!host_ || host_->scope != counters.scope ||
         counters.host->read.end_ns > host_->counters.read.end_ns)) {
        host_ = HostSample{counters.scope, *counters.host};
    }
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
    return state.take(box);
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
    if (!box.frames.empty()) { return state.take(box); }
    if (state.error) { return std::unexpected(*state.error); }
    return make_error("process.closed");
}

std::optional<Error> Subscription::last_error() const {
    if (!impl_) { return {}; }
    auto& state = *impl_->state;
    std::lock_guard lock(state.mutex);
    return state.lost ? state.error : state.last_error;
}

bool Subscription::finished() const {
    if (!impl_) { return true; }
    auto& state = *impl_->state;
    std::lock_guard lock(state.mutex);
    return state.closed && state.clients.at(impl_->id).frames.empty();
}

struct ProcessSampler::Impl {
    struct DetailJob {
        ProcessInstanceKey target;
        std::stop_source cancel{};
        std::optional<Result<ProcessDetail>> value{};
        bool ended{};
        std::jthread worker{};
    };
    std::unique_ptr<IProcessObserver> observer;
    SamplerLimits limits;
    std::shared_ptr<PublisherState> state = std::make_shared<PublisherState>();
    std::mutex detail_mutex;
    std::condition_variable_any detail_changed;
    std::list<DetailJob> details; ///< Includes reads whose caller has left.
    struct SearchJob {
        std::stop_source cancel{};
        std::optional<Result<ResourceUses>> value{};
        bool ended{};
        std::jthread worker{};
    };
    std::shared_ptr<SearchJob> search; ///< Also guarded by `detail_mutex`.
    std::jthread publisher;

    Impl(std::unique_ptr<IProcessObserver> source, SamplerLimits bounds)
        : observer(std::move(source)), limits(bounds), publisher([this](std::stop_token stop) {
            try {
                run(stop);
                // A failure that already ended the source keeps its reason.
                std::lock_guard lock(state->mutex);
                if (!state->closed) { state->end({}, false); }
            } catch (...) {
                state->close(Error{"process.publisher_failed"}, true);
            }
        }) { state->status.label = "This machine"; }
    Impl(const Impl&) = delete;
    Impl& operator=(const Impl&) = delete;
    Impl(Impl&&) = delete;
    Impl& operator=(Impl&&) = delete;
    ~Impl() {
        std::lock_guard lock(detail_mutex);
        for (auto& job : details) { job.cancel.request_stop(); }
        if (search) { search->cancel.request_stop(); }
    }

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
                row.entry_reason = ReadingReason::Exited;
                row.read = frame.collection;
                row.owner = row.cgroup = row.service = row.job =
                    Reading<std::uint32_t>::missing(ReadingReason::Exited);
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

    /// Starts that passed during a read are lost. Running them late would only add load.
    void advance(Cadence& cadence, Interval interval, Clock::time_point finished) {
        cadence.due += interval;
        if (cadence.due <= finished) {
            const auto skipped = (finished - cadence.due) / interval + 1;
            cadence.due += skipped * interval;
            const auto count = static_cast<std::uint64_t>(skipped);
            cadence.missed += count;
            cadence.sequence += count;
            state->status.missed += count;
        }
    }

    void run(std::stop_token stop) {
        std::map<Interval, Cadence> schedules;
        std::uint64_t generation{};
        std::size_t failures{};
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
                state->close(Error{"process.invalid_limit"}, true);
                return;
            }
            ++shared.status.collections;
            lock.unlock();
            auto collected = observer->collect(merged, stop);
            if (stop.stop_requested()) { return; }
            const auto finished = Clock::now();
            lock.lock();
            shared.status.last_collection = finished - start;
            if (changed()) {
                ++shared.status.discarded;
                for (auto interval : due) { ++schedules.at(interval).missed; }
                continue;
            }
            if (!collected) {
                ++shared.status.failed;
                shared.last_error = collected.error();
                // Without any earlier frame the source does not work at all.
                if (!shared.status.published || ++failures >= limits.max_failures) {
                    shared.end(std::move(collected.error()), true);
                    return;
                }
                for (auto interval : due) {
                    auto& cadence = schedules.at(interval);
                    ++cadence.missed;
                    advance(cadence, interval, finished);
                }
                shared.changed.notify_all();
                continue;
            }
            failures = 0;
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
                    box.push(select_rows(frame, box.request));
                }
                advance(cadence, interval, finished);
            }
            ++shared.status.published;
            shared.last_error.reset();
            shared.changed.notify_all();
        }
    }
};

ProcessSampler::ProcessSampler(std::unique_ptr<IProcessObserver> observer, SamplerLimits limits)
    : impl_(std::make_unique<Impl>(std::move(observer), limits)) {}
ProcessSampler::~ProcessSampler() = default;

Result<Subscription> ProcessSampler::subscribe(SampleRequest request, std::size_t capacity) {
    const auto& limits = impl_->limits;
    if (!impl_->observer) { return make_error("process.invalid_request"); }
    if (auto valid = prepare_request(request, capacity, limits); !valid) {
        return std::unexpected(valid.error());
    }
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
    return add_reader(impl_->state, std::move(impl), std::move(request), capacity);
}

SourceStatus ProcessSampler::status() const { return status_of(*impl_->state); }

Result<ProcessDetail> ProcessSampler::detail(DetailRequest request, std::stop_token stop) {
    auto& owner = *impl_;
    if (stop.stop_requested() || request.deadline <= Clock::now()) {
        return make_error("process.cancelled");
    }
    std::list<Impl::DetailJob> finished; // Joined after the lock.
    std::unique_lock lock(owner.detail_mutex);
    for (auto it = owner.details.begin(); it != owner.details.end();) {
        const auto next = std::next(it);
        if (it->ended) { finished.splice(finished.end(), owner.details, it); }
        it = next;
    }
    if (!owner.observer || owner.details.size() >= owner.limits.max_concurrent_details ||
        std::ranges::contains(owner.details, request.target, &Impl::DetailJob::target)) {
        return make_error("process.detail_busy");
    }
    const auto job = owner.details.insert(owner.details.end(), Impl::DetailJob{.target = request.target});
    try {
        job->worker = std::jthread([&owner, job, request] {
            Result<ProcessDetail> value = make_error("process.detail_failed");
            try { value = owner.observer->detail(request, job->cancel.get_token()); }
            catch (...) { value = make_error("process.detail_failed"); }
            std::lock_guard guard(owner.detail_mutex);
            job->value = std::move(value);
            job->ended = true;
            owner.detail_changed.notify_all();
        });
    } catch (...) {
        owner.details.erase(job);
        return make_error("process.detail_launch_failed");
    }
    owner.detail_changed.wait_until(lock, stop, request.deadline, [&] { return job->ended; });
    if (job->ended) {
        auto value = std::move(*job->value);
        finished.splice(finished.end(), owner.details, job);
        lock.unlock();
        return value;
    }
    job->cancel.request_stop();
    return make_error("process.cancelled");
}

Result<Autostarts> ProcessSampler::autostarts(AutostartQuery query, std::stop_token stop) {
    return collect_autostarts(query, std::move(stop));
}

Result<ResourceUses> ProcessSampler::find_uses(ResourceQuery query, std::stop_token stop) {
    constexpr std::chrono::seconds kGrace{2}; // The provider ends by itself at the limit.
    auto& owner = *impl_;
    if (!owner.observer) { return make_error("process.invalid_request"); }
    if (stop.stop_requested()) { return make_error("process.cancelled"); }
    const auto deadline = Clock::now() + query.time_limit + kGrace;
    const auto job = std::make_shared<Impl::SearchJob>();
    std::shared_ptr<Impl::SearchJob> previous; // Joined after the lock.
    std::unique_lock lock(owner.detail_mutex);
    if (owner.search && !owner.search->ended) { return make_error("process.detail_busy"); }
    previous = std::exchange(owner.search, job);
    try {
        job->worker = std::jthread([&owner, job = job.get(), query = std::move(query)] {
            Result<ResourceUses> value = make_error("process.detail_failed");
            try { value = owner.observer->find_uses(query, job->cancel.get_token()); }
            catch (...) { value = make_error("process.detail_failed"); }
            std::lock_guard guard(owner.detail_mutex);
            job->value = std::move(value);
            job->ended = true;
            owner.detail_changed.notify_all();
        });
    } catch (...) {
        owner.search.reset();
        return make_error("process.detail_launch_failed");
    }
    owner.detail_changed.wait_until(lock, stop, deadline, [&] { return job->ended; });
    if (!job->ended) {
        job->cancel.request_stop();
        return make_error("process.cancelled");
    }
    return std::move(*job->value);
}
} // namespace peelf
