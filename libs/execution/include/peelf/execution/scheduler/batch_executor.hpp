// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <peelf/execution/scheduler/batch_job.hpp>

#include <cstdint>
#include <memory>
#include <thread>
#include <vector>

namespace peelf::execution {

// Runs a batch to one terminal result. run() blocks, and returns only after every task it started
// has returned. The request, backend and control must stay valid until then.
//
// A result counts only if its task returned before every stop request for it and before its
// deadline. A batch that ends early keeps the results that did.
//
// The result holds the whole batch in memory. Set limits.result_bytes to bound it.
class BatchExecutor {
  public:
    virtual ~BatchExecutor() = default;
    [[nodiscard]] virtual BatchResult run(const BatchRequest& request, const BatchBackend& backend,
                                          const BatchControl& control = {}) = 0;
};

// The reference. Tasks run one at a time, in order, on the calling thread. A second thread exists
// only while a job has a deadline or can be cancelled, and it only delivers stop requests.
//
// The slot budget limits what one task may declare. Give this executor and a pool the same budget
// and they accept and reject the same work.
class SerialExecutor final : public BatchExecutor {
  public:
    explicit SerialExecutor(ResourceBudget budget = {},
                            std::shared_ptr<DeadlineClock> clock = DeadlineClock::steady());

    [[nodiscard]] BatchResult run(const BatchRequest& request, const BatchBackend& backend,
                                  const BatchControl& control = {}) override;

  private:
    ResourceBudget budget_;
    std::shared_ptr<DeadlineClock> clock_;
};

struct PoolUsage {
    std::uint32_t running_slots{}, peak_running_slots{};
    std::uint64_t admitted_tasks{}, peak_admitted_tasks{}; // ready or running
    std::uint64_t memory_bytes{}, peak_memory_bytes{};
};

// One budget shared by every job that uses this pool. It admits at most two tasks per slot, and
// jobs that compete for room take turns. run() may be called from several threads at once.
class ThreadPoolExecutor final : public BatchExecutor {
  public:
    explicit ThreadPoolExecutor(ResourceBudget budget,
                                std::shared_ptr<DeadlineClock> clock = DeadlineClock::steady());
    ~ThreadPoolExecutor() override; // calls shutdown()

    ThreadPoolExecutor(const ThreadPoolExecutor&) = delete;
    ThreadPoolExecutor& operator=(const ThreadPoolExecutor&) = delete;
    ThreadPoolExecutor(ThreadPoolExecutor&&) = delete;
    ThreadPoolExecutor& operator=(ThreadPoolExecutor&&) = delete;

    // A task or callback must not call run() on its own pool. That fails with `internal`.
    [[nodiscard]] BatchResult run(const BatchRequest& request, const BatchBackend& backend,
                                  const BatchControl& control = {}) override;

    // Cancels current and later jobs, then waits for them and for the pool's threads. It may be
    // called more than once, but not from a task or a callback of a job on this pool.
    void shutdown() noexcept;

    [[nodiscard]] PoolUsage usage() const;

  private:
    struct State;
    std::shared_ptr<State> state_;
    std::vector<std::jthread> threads_;
};

} // namespace peelf::execution
