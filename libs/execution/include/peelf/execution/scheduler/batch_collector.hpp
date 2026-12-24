// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <peelf/execution/scheduler/batch_job.hpp>

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <utility>
#include <vector>

namespace peelf::execution {

enum class JobEnd : std::uint8_t { Cancelled, ShutDown, DeadlineExceeded };

// Turns completions in any order into one ordered batch. It groups equal requests, decides which
// work may start next and keeps the first outcome recorded for each ordinal. It has no threads or
// locks. One owner calls it, and the request and backend must outlive it.
class BatchCollector {
  public:
    using WorkId = std::size_t;

    BatchCollector(const BatchRequest& request, const BatchBackend& backend,
                   const ResourceBudget& budget);

    // Resolves the next selector. Returns false once every ordinal is resolved or finished.
    // All selectors must be planned before any work starts.
    [[nodiscard]] bool plan_next();

    // The unstarted work with the lowest ordinal, or nothing while the result buffer is full.
    [[nodiscard]] std::optional<WorkId> next_work() const;
    void start(WorkId id);

    // Outcomes for started work. Each is ignored if another outcome was recorded first.
    void complete(WorkId id, DecompileResult result);
    void time_out(WorkId id);

    void cancel(std::uint32_t ordinal);
    void end(JobEnd cause);

    // False once a running task's result has no use, so it should be stopped.
    [[nodiscard]] bool wanted(WorkId id) const;
    [[nodiscard]] const operations::FunctionRef& function(WorkId id) const;
    [[nodiscard]] const TaskCost& cost(WorkId id) const; // slots is always set
    [[nodiscard]] std::uint64_t buffered_bytes() const noexcept { return buffered_bytes_; }

    [[nodiscard]] bool finished() const noexcept;
    [[nodiscard]] operations::JobProgress progress() const noexcept;
    [[nodiscard]] BatchResult take(); // once, after finished()

  private:
    struct Outcome {
        operations::OutcomeStatus status{operations::OutcomeStatus::Failed};
        std::optional<viewer::DecompiledUnit> unit{};
        std::optional<operations::OperationError> error{};
        std::vector<operations::Diagnostic> diagnostics{};
        std::uint64_t bytes{}; // zero for errors made here, which are small and always kept
    };

    enum class WorkState : std::uint8_t { Pending, Running, Done, Dropped };
    struct Work {
        operations::FunctionRef function{};
        TaskCost cost{};
        std::vector<std::uint32_t> ordinals{};
        std::size_t next_ordinal{}; // index of the first ordinal that still wants a result
        std::size_t wanted_by{};
        WorkState state{WorkState::Pending};
        Outcome outcome{};
        std::uint64_t outcome_bytes{};
        std::uint64_t buffered_bytes{};
        std::optional<std::uint32_t> published_at{};
    };
    struct Slot {
        std::optional<WorkId> work{};
        std::size_t own_diagnostics{}; // from resolution, ahead of the shared ones
        bool settled{};
    };

    void plan(std::uint32_t ordinal);
    void add_work(const operations::FunctionRef& function);
    void queue(WorkId id);
    void unqueue(WorkId id);
    void record(Work& work, Outcome outcome);
    void settle(std::uint32_t ordinal, operations::OutcomeStatus status,
                operations::OperationError error);
    void publish_ready();
    void publish(std::uint32_t ordinal, Work& work);
    void resize_buffer(Work& work, std::uint64_t bytes) noexcept;
    [[nodiscard]] bool exceeds_job_limit(std::uint64_t bytes) const noexcept;
    [[nodiscard]] Outcome outcome_of(const Work& work, DecompileResult result) const;

    const BatchRequest& request_;
    const BatchBackend& backend_;
    ResourceBudget budget_;
    std::vector<operations::BatchItem> items_;
    std::vector<Slot> slots_;
    std::vector<Work> works_{};
    std::map<std::pair<std::uint64_t, operations::DecodeMode>, WorkId> work_by_function_{};
    std::set<std::pair<std::uint32_t, WorkId>> pending_{}; // by lowest ordinal still wanting it
    std::size_t planned_{};
    std::size_t published_{}; // every ordinal below this one is in its final form
    std::size_t completed_{};
    std::uint64_t buffered_bytes_{};
    std::uint64_t reserved_share_{}; // largest result of any work, kept for the lowest ordinal
    std::uint64_t published_bytes_{};
    std::optional<JobEnd> ended_{};
};

} // namespace peelf::execution
