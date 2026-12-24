// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <peelf/execution/scheduler/batch_collector.hpp>

#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <mutex>
#include <optional>
#include <span>
#include <stop_token>
#include <string>
#include <vector>

// Steps that the serial and pooled executors share.
namespace peelf::execution::detail {

// For one ordinal or, without one, for the whole job.
struct StopRequest {
    std::optional<std::uint32_t> ordinal{};
    JobEnd cause{JobEnd::Cancelled}; // of the whole job
};

// Collects one run's stop requests in order and wakes its owner. Callbacks run on the thread that
// requests the stop, so they only take notes. The owner applies them to the collector.
//
// Construct and destroy this without holding the mutex. Hold it for every other call.
class StopInbox {
  public:
    StopInbox(std::mutex& mutex, const BatchControl& control);
    StopInbox(const StopInbox&) = delete;
    StopInbox& operator=(const StopInbox&) = delete;
    ~StopInbox() = default;

    void wake() noexcept;
    void request(StopRequest stop);
    [[nodiscard]] std::size_t pending() const noexcept { return requests_.size(); }
    [[nodiscard]] std::vector<StopRequest> take();
    // Returns at once if woken since the last take() or wait(). Requests stay until taken.
    void wait(DeadlineClock& clock, std::unique_lock<std::mutex>& lock,
              std::optional<DeadlineClock::time_point> deadline);
    [[nodiscard]] bool can_receive() const noexcept { return !callbacks_.empty(); }

  private:
    struct Callback {
        StopInbox* inbox{};
        std::optional<std::uint32_t> ordinal{};
        void operator()() const noexcept;
    };

    std::mutex& mutex_;
    std::condition_variable changed_{};
    std::vector<StopRequest> requests_{};
    bool woken_{};
    std::deque<std::stop_callback<Callback>> callbacks_{}; // last, so it is destroyed first
};

[[nodiscard]] BatchResult failed(const BatchRequest& request, const BatchBackend& backend,
                                 operations::ErrorCode code, std::string message);

// A result if the call is malformed and must not run.
[[nodiscard]] std::optional<BatchResult>
reject(const BatchRequest& request, const BatchBackend& backend, const BatchControl& control);

// Executors record task returns and stop requests under one lock and apply them in that order, so
// a result counts only if its task returned first. Deadlines compare times and are applied last.
void apply_stops(BatchCollector& collector, std::span<const StopRequest> requests);
void apply_deadline(BatchCollector& collector, const BatchRequest& batch,
                    DeadlineClock::time_point now);

[[nodiscard]] DecompileRequest task_request(const BatchRequest& batch,
                                            const operations::FunctionRef& function,
                                            const TaskCost& cost);

// Sets a starting task's deadline. Returns it if it is the task's own limit and not the job's.
std::optional<DeadlineClock::time_point> set_deadline(DecompileRequest& request,
                                                      DeadlineClock::time_point now);

// Records a returned task's result unless a deadline had already passed.
void finish(BatchCollector& collector, const BatchRequest& batch, BatchCollector::WorkId work,
            DecompileResult result, std::optional<DeadlineClock::time_point> own_deadline,
            DeadlineClock::time_point returned_at);

// Contains every exception. The collector turns an empty result into an `internal` error.
[[nodiscard]] DecompileResult invoke(const BatchBackend& backend, const DecompileRequest& request,
                                     const operations::FunctionRef& function,
                                     std::stop_token stop) noexcept;

class ProgressReporter {
  public:
    explicit ProgressReporter(const BatchControl& control) : control_(control) {}
    void report(operations::JobProgress progress) noexcept;

  private:
    const BatchControl& control_;
    std::uint64_t reported_{};
};

} // namespace peelf::execution::detail
