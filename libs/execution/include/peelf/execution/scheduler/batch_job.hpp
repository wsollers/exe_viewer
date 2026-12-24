// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <peelf/analysis/operations/offline.hpp>

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <stop_token>
#include <vector>

namespace peelf::execution {

using BatchRequest = operations::OperationRequest<operations::FunctionDecompileBatch>;
using BatchResult = operations::OperationResult<operations::FunctionDecompileBatch>;
using DecompileRequest = operations::OperationRequest<operations::FunctionDecompile>;
using DecompileResult = operations::OperationResult<operations::FunctionDecompile>;
using ResolveResult = operations::OperationResult<operations::FunctionResolve>;

// What one executor may use. The composition root works out the CPUs and memory available to the
// process and passes them in. The default of one slot is the rule for an unknown limit.
struct ResourceBudget {
    std::uint32_t slots{1}; // zero is treated as one
    // Reservations of all ready and running tasks, including their largest permitted results.
    std::uint64_t memory_bytes{512ULL << 20U};
    // Finished results of one job that wait for a lower ordinal, plus room held for running tasks.
    std::uint64_t result_buffer_bytes{128ULL << 20U};
};

// Declared before a task runs. A task that exceeds the whole budget fails with limit.exceeded.
struct TaskCost {
    std::optional<std::uint32_t> slots{1};   // unknown takes every slot, so the task runs alone
    std::uint64_t memory_bytes{};            // input copies and scratch space
    std::uint64_t result_bytes{1ULL << 20U}; // a larger result fails with limit.exceeded
};

// One immutable snapshot and one provider, bound by the composition root. No type maps a Snapshot
// to its SnapshotId yet, so `snapshot` must name the snapshot that the request points to.
struct BatchBackend {
    operations::SnapshotId snapshot{};
    operations::ProviderIdentity provider{};
    // Called one selector at a time on the thread that called run().
    std::function<ResolveResult(const operations::FunctionSelector&)> resolve{};
    // Optional. Called once per unique function on the thread that called run().
    std::function<TaskCost(const operations::FunctionRef&)> cost{};
    // Called concurrently. It must return soon after a stop request, because the job waits for it.
    std::function<DecompileResult(const DecompileRequest&, const operations::FunctionRef&,
                                  std::stop_token)>
        decompile{};
};

struct BatchControl {
    std::stop_token cancel{}; // the whole job
    // Empty, or one token per ordinal. Shared work stops once all of its ordinals are cancelled.
    std::vector<std::stop_token> cancel_items{};
    // Called on the thread that called run(), with no lock held. Exceptions are ignored. Keep it
    // short, because a job that holds its turn here delays other jobs on the same pool.
    std::function<void(const operations::JobProgress&)> on_progress{};
};

// Time source for deadlines. Tests replace it to avoid real delays.
class DeadlineClock {
  public:
    using time_point = std::chrono::steady_clock::time_point;

    virtual ~DeadlineClock() = default;
    [[nodiscard]] virtual time_point now() const noexcept = 0;
    // Waits for a notification or until the deadline. It may also return early.
    virtual void wait(std::unique_lock<std::mutex>& lock, std::condition_variable& changed,
                      std::optional<time_point> deadline) = 0;

    [[nodiscard]] static std::shared_ptr<DeadlineClock> steady();
};

} // namespace peelf::execution
