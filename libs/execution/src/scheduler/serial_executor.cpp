// SPDX-License-Identifier: BSD-2-Clause
#include "batch_run.hpp"

#include <peelf/execution/scheduler/batch_executor.hpp>

#include <algorithm>
#include <exception>
#include <mutex>
#include <optional>
#include <stop_token>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace peelf::execution {
namespace {

class SerialRun {
  public:
    SerialRun(const BatchRequest& request, const BatchBackend& backend, const BatchControl& control,
              const ResourceBudget& budget, DeadlineClock& clock)
        : request_(request), backend_(backend), clock_(clock), collector_(request, backend, budget),
          progress_(control), inbox_(mutex_, control) {
        if (inbox_.can_receive() || request.limits.deadline || request.limits.per_item_timeout) {
            watcher_ = std::jthread([this] { watch(); });
        }
    }
    SerialRun(const SerialRun&) = delete;
    SerialRun& operator=(const SerialRun&) = delete;
    ~SerialRun() {
        const std::scoped_lock lock(mutex_);
        closing_ = true;
        inbox_.wake();
    }

    [[nodiscard]] BatchResult execute() {
        do {
            receive();
        } while (collector_.plan_next());
        receive();
        while (!collector_.finished()) {
            // Nothing is running, so the lowest unfinished ordinal can always start.
            run_task(collector_.next_work().value());
            receive();
        }
        return collector_.take();
    }

  private:
    struct Running {
        BatchCollector::WorkId work{};
        std::stop_source stop{};
        std::optional<DeadlineClock::time_point> own_deadline{};
        bool stopped{};
    };

    void receive() {
        std::vector<detail::StopRequest> requests;
        {
            const std::scoped_lock lock(mutex_);
            requests = inbox_.take();
        }
        detail::apply_stops(collector_, requests);
        detail::apply_deadline(collector_, request_, clock_.now());
        progress_.report(collector_.progress());
    }

    void run_task(BatchCollector::WorkId id) {
        const auto function = collector_.function(id);
        auto request = detail::task_request(request_, function, collector_.cost(id));
        collector_.start(id);
        const std::stop_source stop;
        const auto own_deadline = detail::set_deadline(request, clock_.now());
        {
            const std::scoped_lock lock(mutex_);
            running_ = Running{.work = id, .stop = stop, .own_deadline = own_deadline};
            inbox_.wake();
        }
        auto result = detail::invoke(backend_, request, function, stop.get_token());
        std::vector<detail::StopRequest> requests; // that came before the return
        DeadlineClock::time_point returned_at;
        {
            const std::scoped_lock lock(mutex_);
            returned_at = clock_.now();
            requests = inbox_.take();
            running_.reset();
            if (watcher_failure_) {
                std::rethrow_exception(watcher_failure_);
            }
        }
        detail::apply_stops(collector_, requests);
        detail::finish(collector_, request_, id, std::move(result), own_deadline, returned_at);
    }

    // While a task runs, this thread owns the collector and stops the task when its result is no
    // longer wanted. The calling thread owns the collector at all other times.
    void watch() noexcept {
        std::unique_lock lock(mutex_);
        try {
            watch_tasks(lock);
        } catch (...) {
            watcher_failure_ = std::current_exception();
            if (running_) {
                auto stop = running_->stop;
                lock.unlock();
                stop.request_stop();
            }
        }
    }

    void watch_tasks(std::unique_lock<std::mutex>& lock) {
        while (!closing_) {
            if (!running_ || running_->stopped) {
                inbox_.wait(clock_, lock, std::nullopt);
                continue;
            }
            const auto now = clock_.now();
            detail::apply_stops(collector_, inbox_.take());
            if (running_->own_deadline && now >= *running_->own_deadline) {
                collector_.time_out(running_->work);
            }
            detail::apply_deadline(collector_, request_, now);
            if (!collector_.wanted(running_->work)) {
                running_->stopped = true;
                auto stop = running_->stop;
                lock.unlock(); // the provider's stop callbacks run here
                stop.request_stop();
                lock.lock();
                continue;
            }
            // A task's own deadline is set only if it comes no later than the job's.
            inbox_.wait(clock_, lock,
                        running_->own_deadline ? running_->own_deadline : request_.limits.deadline);
        }
    }

    const BatchRequest& request_;
    const BatchBackend& backend_;
    DeadlineClock& clock_;
    BatchCollector collector_;
    detail::ProgressReporter progress_;
    std::mutex mutex_{};
    std::optional<Running> running_{};
    std::exception_ptr watcher_failure_{};
    bool closing_{};
    detail::StopInbox inbox_;
    std::jthread watcher_{}; // last, so it is joined first
};

} // namespace

SerialExecutor::SerialExecutor(ResourceBudget budget, std::shared_ptr<DeadlineClock> clock)
    : budget_(budget), clock_(std::move(clock)) {}

BatchResult SerialExecutor::run(const BatchRequest& request, const BatchBackend& backend,
                                const BatchControl& control) {
    if (auto rejected = detail::reject(request, backend, control)) {
        return std::move(*rejected);
    }
    try {
        return SerialRun(request, backend, control, budget_, *clock_).execute();
    } catch (const std::exception& error) {
        return detail::failed(request, backend, operations::ErrorCode::Internal,
                              std::string("The serial executor failed: ") + error.what());
    }
}

} // namespace peelf::execution
