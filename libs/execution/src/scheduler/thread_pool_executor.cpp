// SPDX-License-Identifier: BSD-2-Clause
#include "batch_run.hpp"

#include <peelf/execution/scheduler/batch_executor.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <exception>
#include <iterator>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <stop_token>
#include <string>
#include <utility>
#include <vector>

namespace peelf::execution {
namespace {

using detail::StopInbox;

enum class Phase : std::uint8_t { Staged, Ready, Running, Returned };

// Owned by the thread that called run(). Workers use it from Ready until Returned.
struct Task {
    BatchCollector::WorkId work{};
    const BatchBackend* backend{};
    StopInbox* owner{};
    operations::FunctionRef function{};
    DecompileRequest request{};
    std::uint32_t slots{};
    std::uint64_t memory_bytes{};
    std::stop_source stop{};
    bool expired{};
    bool stopping{};

    // Guarded by the pool's mutex.
    Phase phase{Phase::Staged};
    std::optional<DeadlineClock::time_point> own_deadline{};
    DeadlineClock::time_point returned_at{};
    std::size_t stops_before_return{};       // requests pending in the owner's inbox at that time
    std::optional<DecompileResult> result{}; // empty if the task never ran
};

struct PoolState {
    PoolState(ResourceBudget limits, std::shared_ptr<DeadlineClock> time)
        : budget(limits), clock(std::move(time)) {
        budget.slots = std::max(budget.slots, 1U);
    }

    ResourceBudget budget;
    std::shared_ptr<DeadlineClock> clock;
    std::mutex join_mutex{}; // guards the threads; never taken while holding `mutex`

    std::mutex mutex{}; // guards everything below
    std::condition_variable work_ready{};
    std::condition_variable run_ended{};
    std::deque<Task*> ready{};
    std::vector<StopInbox*> runs{};
    std::deque<StopInbox*> turns{}; // runs that want to admit a task, in order
    PoolUsage usage{};
    bool shutting_down{};
    bool closed{};

    // The oldest task always starts first, so a wide task cannot be starved by narrow ones.
    [[nodiscard]] bool can_start() const {
        return !ready.empty() && ready.front()->slots <= budget.slots - usage.running_slots;
    }

    [[nodiscard]] bool has_room(const Task& task) const {
        return usage.admitted_tasks < std::uint64_t{2} * budget.slots &&
               task.memory_bytes <= budget.memory_bytes - usage.memory_bytes;
    }

    void notify_worker() {
        if (can_start()) {
            work_ready.notify_one();
        }
    }

    void notify_turn() {
        if (!turns.empty()) {
            turns.front()->wake();
        }
    }
};

thread_local const PoolState* current_pool = nullptr;

// Marks a thread as running a task or a callback for a pool, where a nested run could deadlock.
class InsidePool {
  public:
    explicit InsidePool(const PoolState& pool) : previous_(std::exchange(current_pool, &pool)) {}
    InsidePool(const InsidePool&) = delete;
    InsidePool& operator=(const InsidePool&) = delete;
    ~InsidePool() { current_pool = previous_; }

  private:
    const PoolState* previous_;
};

void run_tasks(PoolState& pool) {
    const InsidePool inside(pool);
    std::unique_lock lock(pool.mutex);
    while (true) {
        pool.work_ready.wait(lock, [&] { return pool.closed || pool.can_start(); });
        if (pool.closed) {
            return;
        }
        auto& task = *pool.ready.front();
        pool.ready.pop_front();
        task.phase = Phase::Running;
        pool.usage.running_slots += task.slots;
        pool.usage.peak_running_slots =
            std::max(pool.usage.peak_running_slots, pool.usage.running_slots);
        task.own_deadline = detail::set_deadline(task.request, pool.clock->now());
        if (task.own_deadline) {
            task.owner->wake();
        }
        pool.notify_worker();

        lock.unlock();
        auto result =
            detail::invoke(*task.backend, task.request, task.function, task.stop.get_token());
        lock.lock();

        task.result = std::move(result);
        task.returned_at = pool.clock->now();
        task.stops_before_return = task.owner->pending();
        task.phase = Phase::Returned;
        pool.usage.running_slots -= task.slots;
        --pool.usage.admitted_tasks;
        task.owner->wake();
        pool.notify_turn();
    }
}

// One call to run(). Its thread is the only one that uses the collector.
class PoolRun {
  public:
    PoolRun(PoolState& pool, const BatchRequest& request, const BatchBackend& backend,
            const BatchControl& control)
        : pool_(pool), request_(request), backend_(backend),
          collector_(request, backend, pool.budget), progress_(control),
          inbox_(pool.mutex, control) {
        const std::scoped_lock lock(pool_.mutex);
        pool_.runs.push_back(&inbox_);
        if (pool_.shutting_down) {
            inbox_.request({.cause = JobEnd::ShutDown});
        }
    }
    PoolRun(const PoolRun&) = delete;
    PoolRun& operator=(const PoolRun&) = delete;

    ~PoolRun() {
        // Tasks are left only if an exception ended the run early.
        for (const auto& task : active_) {
            stop(*task);
        }
        std::unique_lock lock(pool_.mutex);
        while (std::ranges::any_of(active_, [](const auto& task) {
            return task->phase == Phase::Ready || task->phase == Phase::Running;
        })) {
            inbox_.wait(*pool_.clock, lock, std::nullopt);
        }
        for (const auto& task : active_) {
            if (task->phase == Phase::Returned) {
                pool_.usage.memory_bytes -= task->memory_bytes;
            }
        }
        std::erase(pool_.turns, &inbox_);
        std::erase(pool_.runs, &inbox_);
        pool_.notify_turn();
        pool_.run_ended.notify_all();
    }

    [[nodiscard]] BatchResult execute() {
        do {
            receive();
        } while (collector_.plan_next());
        receive();
        while (!collector_.finished() || !active_.empty()) {
            admit();
            wait();
            receive();
        }
        return collector_.take();
    }

  private:
    void receive() {
        std::vector<detail::StopRequest> requests;
        std::vector<std::unique_ptr<Task>> returned;
        DeadlineClock::time_point now;
        {
            const std::scoped_lock lock(pool_.mutex);
            now = pool_.clock->now();
            requests = inbox_.take();
            const auto [first, last] = std::ranges::partition(
                active_, [](const auto& task) { return task->phase != Phase::Returned; });
            returned.assign(std::move_iterator(first), std::move_iterator(last));
            active_.erase(first, last);
            for (const auto& task : returned) {
                pool_.usage.memory_bytes -= task->memory_bytes;
            }
            if (!returned.empty()) {
                pool_.notify_turn();
            }
            for (const auto& task : active_) {
                task->expired = task->own_deadline && now >= *task->own_deadline;
            }
        }

        std::ranges::sort(returned, {}, [](const auto& task) { return task->stops_before_return; });
        const std::span<const detail::StopRequest> stops(requests);
        std::size_t applied = 0;
        for (const auto& task : returned) {
            const auto before = task->stops_before_return;
            detail::apply_stops(collector_, stops.subspan(applied, before - applied));
            applied = before;
            if (task->result) {
                detail::finish(collector_, request_, task->work, std::move(*task->result),
                               task->own_deadline, task->returned_at);
            }
        }
        detail::apply_stops(collector_, stops.subspan(applied));
        for (const auto& task : active_) {
            if (task->expired) {
                collector_.time_out(task->work);
            }
        }
        detail::apply_deadline(collector_, request_, now);
        for (const auto& task : active_) {
            if (!task->stopping && !collector_.wanted(task->work)) {
                stop(*task);
            }
        }
        progress_.report(collector_.progress());
    }

    void admit() {
        while (const auto id = collector_.next_work()) {
            if (!staged_ || staged_->work != *id) {
                staged_ = make_task(*id);
            }
            active_.push_back(std::move(staged_));
            if (!try_admit(*active_.back())) {
                staged_ = std::move(active_.back());
                active_.pop_back();
                return; // keeps its turn
            }
            collector_.start(*id);
        }
        if (queued_) {
            const std::scoped_lock lock(pool_.mutex);
            end_turn();
        }
    }

    [[nodiscard]] std::unique_ptr<Task> make_task(BatchCollector::WorkId id) {
        const auto& cost = collector_.cost(id);
        auto task = std::make_unique<Task>();
        task->work = id;
        task->backend = &backend_;
        task->owner = &inbox_;
        task->function = collector_.function(id);
        task->request = detail::task_request(request_, task->function, cost);
        task->slots = cost.slots.value();
        task->memory_bytes = cost.memory_bytes + cost.result_bytes;
        return task;
    }

    [[nodiscard]] bool try_admit(Task& task) {
        const std::scoped_lock lock(pool_.mutex);
        if (!queued_) {
            pool_.turns.push_back(&inbox_);
            queued_ = true;
        }
        if (pool_.turns.front() != &inbox_ || !pool_.has_room(task)) {
            return false;
        }
        pool_.ready.push_back(&task);
        task.phase = Phase::Ready;
        auto& usage = pool_.usage;
        ++usage.admitted_tasks;
        usage.memory_bytes += task.memory_bytes;
        usage.peak_admitted_tasks = std::max(usage.peak_admitted_tasks, usage.admitted_tasks);
        usage.peak_memory_bytes = std::max(usage.peak_memory_bytes, usage.memory_bytes);
        pool_.notify_worker();
        // Rejoin the queue in the same step, so competing jobs alternate exactly.
        pool_.turns.pop_front();
        pool_.turns.push_back(&inbox_);
        pool_.notify_turn();
        return true;
    }

    void end_turn() { // needs the lock
        std::erase(pool_.turns, &inbox_);
        queued_ = false;
        pool_.notify_turn();
    }

    void wait() {
        auto deadline = collector_.finished() ? std::nullopt : request_.limits.deadline;
        std::unique_lock lock(pool_.mutex);
        for (const auto& task : active_) {
            if (task->phase == Phase::Running && task->own_deadline &&
                collector_.wanted(task->work)) {
                deadline = std::min(*task->own_deadline, deadline.value_or(*task->own_deadline));
            }
        }
        inbox_.wait(*pool_.clock, lock, deadline);
    }

    // Takes back a task that has not started. Asks one that has started to stop.
    void stop(Task& task) {
        task.stopping = true;
        {
            const std::scoped_lock lock(pool_.mutex);
            if (task.phase == Phase::Ready) {
                std::erase(pool_.ready, &task);
                task.phase = Phase::Returned;
                --pool_.usage.admitted_tasks;
                inbox_.wake();
                pool_.notify_worker();
                pool_.notify_turn();
                return;
            }
        }
        task.stop.request_stop(); // the provider's stop callbacks run here, without the lock
    }

    PoolState& pool_;
    const BatchRequest& request_;
    const BatchBackend& backend_;
    BatchCollector collector_;
    detail::ProgressReporter progress_;
    std::vector<std::unique_ptr<Task>> active_{}; // ready, running or returned
    std::unique_ptr<Task> staged_{};              // next to be admitted
    bool queued_{};
    StopInbox inbox_;
};

} // namespace

struct ThreadPoolExecutor::State : PoolState {
    using PoolState::PoolState;
};

ThreadPoolExecutor::ThreadPoolExecutor(ResourceBudget budget, std::shared_ptr<DeadlineClock> clock)
    : state_(std::make_shared<State>(budget, std::move(clock))) {
    try {
        for (std::uint32_t slot = 0; slot < state_->budget.slots; ++slot) {
            threads_.emplace_back([pool = state_.get()] { run_tasks(*pool); });
        }
    } catch (...) {
        shutdown();
        throw;
    }
}

ThreadPoolExecutor::~ThreadPoolExecutor() { shutdown(); }

BatchResult ThreadPoolExecutor::run(const BatchRequest& request, const BatchBackend& backend,
                                    const BatchControl& control) {
    const auto state = state_; // the pool may be destroyed as soon as this run ends
    if (current_pool == state.get()) {
        return detail::failed(request, backend, operations::ErrorCode::Internal,
                              "A task or callback tried to run a batch on its own pool.");
    }
    if (auto rejected = detail::reject(request, backend, control)) {
        return std::move(*rejected);
    }
    const InsidePool inside(*state);
    try {
        return PoolRun(*state, request, backend, control).execute();
    } catch (const std::exception& error) {
        return detail::failed(request, backend, operations::ErrorCode::Internal,
                              std::string("The thread pool failed: ") + error.what());
    }
}

void ThreadPoolExecutor::shutdown() noexcept {
    {
        std::unique_lock lock(state_->mutex);
        if (!std::exchange(state_->shutting_down, true)) {
            for (auto* run : state_->runs) {
                run->request({.cause = JobEnd::ShutDown});
            }
        }
        state_->run_ended.wait(lock, [this] { return state_->runs.empty(); });
        state_->closed = true;
        state_->work_ready.notify_all();
    }
    const std::scoped_lock lock(state_->join_mutex);
    threads_.clear();
}

PoolUsage ThreadPoolExecutor::usage() const {
    const std::scoped_lock lock(state_->mutex);
    return state_->usage;
}

} // namespace peelf::execution
