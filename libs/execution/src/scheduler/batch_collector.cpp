// SPDX-License-Identifier: BSD-2-Clause
#include <peelf/execution/scheduler/batch_collector.hpp>

#include <algorithm>
#include <exception>
#include <iterator>
#include <string>
#include <string_view>

namespace peelf::execution {
namespace {

using operations::ErrorCode;
using operations::OperationError;
using operations::OutcomeStatus;

// Text plus a fixed allowance per record. sizeof would make a limit act differently per platform.
constexpr std::uint64_t record_bytes = 64;

std::uint64_t payload_bytes(const std::vector<std::string>& texts) {
    std::uint64_t total = 0;
    for (const auto& text : texts) {
        total += record_bytes + text.size();
    }
    return total;
}

std::uint64_t payload_bytes(const std::vector<Evidence>& evidence) {
    std::uint64_t total = 0;
    for (const auto& entry : evidence) {
        total += record_bytes + entry.source.size() + entry.detail.size();
    }
    return total;
}

std::uint64_t payload_bytes(const viewer::DecompiledUnit& unit) {
    std::uint64_t total = record_bytes + unit.provider.size() + unit.diagnostic.size();
    for (const auto& line : unit.lines) {
        total += record_bytes + line.text.size() + line.ranges.size() * sizeof(std::uint64_t) * 2;
    }
    for (const auto& type : unit.types) {
        total += record_bytes + type.name.size() + type.underlying_type.size();
        total += payload_bytes(type.aliases);
        for (const auto& member : type.members) {
            total += record_bytes + member.name.size() + member.type.size();
        }
        for (const auto& constant : type.enum_constants) {
            total += record_bytes + constant.name.size();
        }
    }
    return total;
}

std::uint64_t payload_bytes(const OperationError& error) {
    std::uint64_t total = record_bytes + error.message.size() + error.stage.size() +
                          error.provider.size() + payload_bytes(error.evidence);
    for (const auto& candidate : error.candidates) {
        total += record_bytes + candidate.name.size() + payload_bytes(candidate.aliases);
    }
    if (error.current_snapshot) {
        total += record_bytes + error.current_snapshot->image_sha256.size() +
                 error.current_snapshot->symbols_sha256.size() +
                 error.current_snapshot->annotations_sha256.size();
    }
    return total;
}

std::uint64_t payload_bytes(const std::vector<operations::Diagnostic>& diagnostics) {
    std::uint64_t total = 0;
    for (const auto& diagnostic : diagnostics) {
        total += record_bytes + diagnostic.code.size() + diagnostic.message.size() +
                 payload_bytes(diagnostic.evidence);
    }
    return total;
}

OperationError limit_error(std::string message) {
    return {.code = ErrorCode::LimitExceeded, .message = std::move(message), .stage = "schedule"};
}

OperationError internal_error(std::string message, std::string stage) {
    return {.code = ErrorCode::Internal, .message = std::move(message), .stage = std::move(stage)};
}

OperationError cancelled_error(std::string message) {
    return {.code = ErrorCode::JobCancelled,
            .message = std::move(message),
            .stage = "schedule",
            .retryable = true};
}

OperationError end_error(JobEnd cause) {
    switch (cause) {
    case JobEnd::Cancelled:
        break;
    case JobEnd::ShutDown:
        return cancelled_error("The executor shut down before this finished.");
    case JobEnd::DeadlineExceeded:
        return {.code = ErrorCode::JobDeadlineExceeded,
                .message = "The job reached its deadline before this finished.",
                .stage = "schedule",
                .retryable = true};
    }
    return cancelled_error("The job was cancelled before this finished.");
}

// Cancelled is the one status that may lack an error, and an item always names its reason.
std::optional<OperationError> with_reason(OutcomeStatus status,
                                          std::optional<OperationError> error) {
    if (status == OutcomeStatus::Cancelled && !error) {
        return cancelled_error("This item was cancelled.");
    }
    return error;
}

bool same_provider(const operations::ProviderIdentity& left,
                   const operations::ProviderIdentity& right) {
    return left.id == right.id && left.version == right.version &&
           left.options_sha256 == right.options_sha256;
}

ResolveResult resolve(const BatchBackend& backend, const operations::FunctionSelector& selector) {
    const auto failed = [&](std::string message) {
        ResolveResult result;
        result.snapshot = backend.snapshot;
        result.error = internal_error(std::move(message), "resolve");
        return result;
    };
    try {
        auto result = backend.resolve(selector);
        if (!result.valid_outcome() || result.snapshot != backend.snapshot) {
            return failed("The resolver returned an inconsistent result.");
        }
        return result;
    } catch (const std::exception& error) {
        return failed(std::string("The resolver threw: ") + error.what());
    } catch (...) {
        return failed("The resolver threw an unknown exception.");
    }
}

std::optional<std::string> over_budget(const TaskCost& cost, const ResourceBudget& budget) {
    const auto message = [](std::string_view what, std::uint64_t need, std::uint64_t limit) {
        return "The task needs " + std::to_string(need) + " " + std::string(what) +
               "; the whole budget is " + std::to_string(limit) + ".";
    };
    if (*cost.slots > budget.slots) {
        return message("CPU slots", *cost.slots, budget.slots);
    }
    if (cost.result_bytes > budget.result_buffer_bytes) {
        return message("bytes for its result", cost.result_bytes, budget.result_buffer_bytes);
    }
    if (cost.memory_bytes > budget.memory_bytes) {
        return message("bytes of memory", cost.memory_bytes, budget.memory_bytes);
    }
    if (cost.result_bytes > budget.memory_bytes - cost.memory_bytes) {
        return "The task and its result do not fit in the whole budget of " +
               std::to_string(budget.memory_bytes) + " bytes of memory.";
    }
    return std::nullopt;
}

} // namespace

BatchCollector::BatchCollector(const BatchRequest& request, const BatchBackend& backend,
                               const ResourceBudget& budget)
    : request_(request), backend_(backend), budget_(budget), items_(request.input.size()),
      slots_(request.input.size()) {
    budget_.slots = std::max(budget_.slots, 1U);
    std::uint32_t ordinal = 0;
    for (auto& item : items_) {
        item.ordinal = ordinal++;
    }
}

bool BatchCollector::plan_next() {
    while (planned_ < slots_.size() && slots_[planned_].settled) {
        ++planned_;
    }
    if (planned_ == slots_.size()) {
        return false;
    }
    plan(static_cast<std::uint32_t>(planned_++));
    return true;
}

void BatchCollector::plan(std::uint32_t ordinal) {
    auto& item = items_[ordinal];
    auto& slot = slots_[ordinal];
    auto resolved = resolve(backend_, request_.input[ordinal]);
    item.diagnostics = std::move(resolved.diagnostics);
    slot.own_diagnostics = item.diagnostics.size();
    const bool usable =
        resolved.status == OutcomeStatus::Complete || resolved.status == OutcomeStatus::Partial;
    if (!usable) {
        settle(ordinal, resolved.status,
               with_reason(resolved.status, std::move(resolved.error)).value_or(OperationError{}));
        publish_ready();
        return;
    }
    item.function = std::move(resolved.value);

    // Snapshot, provider, options and limits are common to the batch, so the function alone tells
    // two requests apart. A forced reanalysis is never shared.
    WorkId id = works_.size();
    if (request_.options.force_reanalyze) {
        add_work(*item.function);
    } else {
        const std::pair key{item.function->entry_va(), item.function->decode_mode};
        const auto [entry, inserted] = work_by_function_.try_emplace(key, id);
        id = entry->second;
        if (inserted) {
            add_work(*item.function);
        }
    }

    auto& work = works_[id];
    slot.work = id;
    if (work.state == WorkState::Pending) {
        unqueue(id);
    } else {
        ++completed_; // it already failed a limit
    }
    work.ordinals.push_back(ordinal);
    ++work.wanted_by;
    if (work.state == WorkState::Pending) {
        queue(id);
    }
    publish_ready();
}

void BatchCollector::add_work(const operations::FunctionRef& function) {
    const auto position = works_.size();
    auto& work = works_.emplace_back();
    work.function = function;
    if (position >= request_.limits.unique_functions) {
        record(work, {.error = limit_error("The batch names more than " +
                                           std::to_string(request_.limits.unique_functions) +
                                           " different functions.")});
        return;
    }
    try {
        if (backend_.cost) {
            work.cost = backend_.cost(function);
        }
    } catch (const std::exception& error) {
        record(work, {.error = internal_error(
                          std::string("The cost estimate threw: ") + error.what(), "schedule")});
        return;
    } catch (...) {
        record(work, {.error = internal_error("The cost estimate threw an unknown exception.",
                                              "schedule")});
        return;
    }
    work.cost.slots = std::max(work.cost.slots.value_or(budget_.slots), 1U);
    if (request_.limits.result_bytes) {
        work.cost.result_bytes = std::min(work.cost.result_bytes, *request_.limits.result_bytes);
    }
    if (auto reason = over_budget(work.cost, budget_)) {
        record(work, {.error = limit_error(std::move(*reason))});
        return;
    }
    reserved_share_ = std::max(reserved_share_, work.cost.result_bytes);
}

void BatchCollector::queue(WorkId id) {
    auto& work = works_[id];
    if (work.wanted_by == 0) {
        return;
    }
    while (slots_[work.ordinals[work.next_ordinal]].settled) {
        ++work.next_ordinal;
    }
    pending_.emplace(work.ordinals[work.next_ordinal], id);
}

void BatchCollector::unqueue(WorkId id) {
    const auto& work = works_[id];
    if (work.wanted_by > 0) {
        pending_.erase({work.ordinals[work.next_ordinal], id});
    }
}

std::optional<BatchCollector::WorkId> BatchCollector::next_work() const {
    if (pending_.empty()) {
        return std::nullopt;
    }
    const auto [ordinal, id] = *pending_.begin();
    if (ordinal == published_) {
        return id;
    }
    // The lowest unfinished ordinal is running and has its own share. Everything else must fit
    // beside that share, so a later result can never block it.
    const auto& lowest = works_[slots_[published_].work.value()];
    const auto others = buffered_bytes_ - lowest.buffered_bytes;
    const auto limit = budget_.result_buffer_bytes - reserved_share_;
    if (others <= limit && works_[id].cost.result_bytes <= limit - others) {
        return id;
    }
    return std::nullopt;
}

void BatchCollector::start(WorkId id) {
    unqueue(id);
    auto& work = works_[id];
    work.state = WorkState::Running;
    resize_buffer(work, work.cost.result_bytes);
}

void BatchCollector::complete(WorkId id, DecompileResult result) {
    auto& work = works_[id];
    if (work.state == WorkState::Running) {
        record(work, outcome_of(work, std::move(result)));
    }
}

void BatchCollector::time_out(WorkId id) {
    auto& work = works_[id];
    if (work.state != WorkState::Running) {
        return;
    }
    const auto limit = request_.limits.per_item_timeout.value_or(std::chrono::milliseconds{});
    record(work, {.error = OperationError{
                      .code = ErrorCode::ProviderTimeout,
                      .message = "The provider did not finish within " +
                                 std::to_string(limit.count()) + " ms.",
                      .stage = "decompile",
                      .provider = backend_.provider.id,
                  }});
}

void BatchCollector::cancel(std::uint32_t ordinal) {
    auto& slot = slots_.at(ordinal);
    if (slot.settled) {
        return;
    }
    if (slot.work) {
        auto& work = works_[*slot.work];
        if (work.state == WorkState::Done) {
            return;
        }
        const bool pending = work.state == WorkState::Pending;
        if (pending) {
            unqueue(*slot.work);
        }
        --work.wanted_by;
        slot.settled = true;
        if (pending) {
            queue(*slot.work);
        } else if (work.wanted_by == 0) {
            work.state = WorkState::Dropped;
            resize_buffer(work, 0);
        }
    }
    settle(ordinal, OutcomeStatus::Cancelled, cancelled_error("This item was cancelled."));
    publish_ready();
}

void BatchCollector::end(JobEnd cause) {
    if (ended_ || finished()) {
        return;
    }
    ended_ = cause;
    pending_.clear();
    for (auto& work : works_) {
        if (work.state != WorkState::Done) {
            work.state = WorkState::Dropped;
            work.wanted_by = 0;
            resize_buffer(work, 0);
        }
    }
    for (auto& item : items_) {
        const auto& slot = slots_[item.ordinal];
        const bool recorded = slot.work && works_[*slot.work].state == WorkState::Done;
        if (!slot.settled && !recorded) {
            settle(item.ordinal, OutcomeStatus::Cancelled, end_error(cause));
        }
    }
    publish_ready();
}

bool BatchCollector::wanted(WorkId id) const { return works_[id].state == WorkState::Running; }

const operations::FunctionRef& BatchCollector::function(WorkId id) const {
    return works_[id].function;
}

const TaskCost& BatchCollector::cost(WorkId id) const { return works_[id].cost; }

bool BatchCollector::finished() const noexcept { return completed_ == items_.size(); }

operations::JobProgress BatchCollector::progress() const noexcept {
    return {.completed = completed_, .total = items_.size()};
}

BatchResult BatchCollector::take() {
    BatchResult result;
    result.request_id = request_.request_id;
    result.snapshot = backend_.snapshot;
    const bool complete = std::ranges::all_of(
        items_, [](const auto& item) { return item.status == OutcomeStatus::Complete; });
    result.status = complete ? OutcomeStatus::Complete : OutcomeStatus::Partial;
    if (ended_) {
        result.status = OutcomeStatus::Cancelled;
        result.error = end_error(*ended_);
    }
    result.value = operations::DecompileBatch{
        .provider = backend_.provider,
        .items = std::move(items_),
        .unique_work_items = static_cast<std::uint32_t>(works_.size()),
    };
    return result;
}

void BatchCollector::record(Work& work, Outcome outcome) {
    if (outcome.bytes > work.cost.result_bytes) {
        outcome = {.error = limit_error("The result needs " + std::to_string(outcome.bytes) +
                                        " bytes; the task may return " +
                                        std::to_string(work.cost.result_bytes) + ".")};
    }
    resize_buffer(work, outcome.bytes);
    work.outcome_bytes = outcome.bytes;
    work.outcome = std::move(outcome);
    work.state = WorkState::Done;
    completed_ += work.wanted_by;
    publish_ready();
}

void BatchCollector::settle(std::uint32_t ordinal, OutcomeStatus status, OperationError error) {
    auto& item = items_[ordinal];
    item.status = status;
    item.error = std::move(error);
    slots_[ordinal].settled = true;
    ++completed_;
}

void BatchCollector::publish_ready() {
    for (; published_ < slots_.size(); ++published_) {
        const auto& slot = slots_[published_];
        if (slot.settled) {
            continue;
        }
        if (!slot.work || works_[*slot.work].state != WorkState::Done) {
            return;
        }
        publish(static_cast<std::uint32_t>(published_), works_[*slot.work]);
    }
}

void BatchCollector::publish(std::uint32_t ordinal, Work& work) {
    auto& item = items_[ordinal];
    slots_[ordinal].settled = true;
    const auto job_limit_error = [&] {
        return limit_error("The batch result would exceed its limit of " +
                           std::to_string(request_.limits.result_bytes.value_or(0)) + " bytes.");
    };

    if (work.published_at) {
        if (exceeds_job_limit(work.outcome_bytes)) {
            item.status = OutcomeStatus::Failed;
            item.error = job_limit_error();
            return;
        }
        const auto& original = items_[*work.published_at];
        const auto shared =
            std::next(original.diagnostics.begin(),
                      static_cast<std::ptrdiff_t>(slots_[*work.published_at].own_diagnostics));
        item.status = original.status;
        item.unit = original.unit;
        item.error = original.error;
        item.diagnostics.insert(item.diagnostics.end(), shared, original.diagnostics.end());
        item.same_as_ordinal = work.published_at;
        published_bytes_ += work.outcome_bytes;
        return;
    }

    resize_buffer(work, 0);
    auto outcome = std::move(work.outcome);
    if (exceeds_job_limit(work.outcome_bytes)) {
        outcome = {.error = job_limit_error()};
        work.outcome_bytes = 0;
    }
    item.status = outcome.status;
    item.unit = std::move(outcome.unit);
    item.error = std::move(outcome.error);
    std::ranges::move(outcome.diagnostics, std::back_inserter(item.diagnostics));
    work.published_at = ordinal;
    published_bytes_ += work.outcome_bytes;
}

void BatchCollector::resize_buffer(Work& work, std::uint64_t bytes) noexcept {
    buffered_bytes_ = buffered_bytes_ - work.buffered_bytes + bytes;
    work.buffered_bytes = bytes;
}

bool BatchCollector::exceeds_job_limit(std::uint64_t bytes) const noexcept {
    const auto& limit = request_.limits.result_bytes;
    return limit && (published_bytes_ > *limit || bytes > *limit - published_bytes_);
}

BatchCollector::Outcome BatchCollector::outcome_of(const Work& work, DecompileResult result) const {
    const bool consistent =
        result.valid_outcome() && result.snapshot == backend_.snapshot &&
        (!result.value || (result.value->function.entry_va() == work.function.entry_va() &&
                           result.value->function.decode_mode == work.function.decode_mode &&
                           same_provider(result.value->provider, backend_.provider)));
    if (!consistent) {
        return {.error =
                    internal_error("The provider returned an inconsistent result.", "decompile")};
    }
    Outcome outcome{.status = result.status,
                    .error = with_reason(result.status, std::move(result.error)),
                    .diagnostics = std::move(result.diagnostics)};
    if (result.value) {
        outcome.unit = std::move(result.value->unit);
        outcome.bytes += payload_bytes(*outcome.unit);
    }
    if (outcome.error) {
        outcome.bytes += payload_bytes(*outcome.error);
    }
    outcome.bytes += payload_bytes(outcome.diagnostics);
    return outcome;
}

} // namespace peelf::execution
