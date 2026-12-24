// SPDX-License-Identifier: BSD-2-Clause
#include "batch_run.hpp"

#include <algorithm>
#include <exception>
#include <limits>
#include <string_view>
#include <utility>

namespace peelf::execution {
namespace {

class SteadyClock final : public DeadlineClock {
  public:
    [[nodiscard]] time_point now() const noexcept override {
        return std::chrono::steady_clock::now();
    }

    void wait(std::unique_lock<std::mutex>& lock, std::condition_variable& changed,
              std::optional<time_point> deadline) override {
        if (!deadline) {
            changed.wait(lock);
            return;
        }
        // Some implementations convert to another clock and overflow on a very distant deadline.
        const auto longest = now() + std::chrono::hours{1};
        changed.wait_until(lock, std::min(*deadline, longest));
    }
};

} // namespace

std::shared_ptr<DeadlineClock> DeadlineClock::steady() { return std::make_shared<SteadyClock>(); }

} // namespace peelf::execution

namespace peelf::execution::detail {

using operations::ErrorCode;

StopInbox::StopInbox(std::mutex& mutex, const BatchControl& control) : mutex_(mutex) {
    // Each token reports once and the pool shuts down once, so request() never has to allocate.
    requests_.reserve(control.cancel_items.size() + 2);
    if (control.cancel.stop_possible()) {
        callbacks_.emplace_back(control.cancel, Callback{.inbox = this});
    }
    std::uint32_t ordinal = 0;
    for (const auto& token : control.cancel_items) {
        if (token.stop_possible()) {
            callbacks_.emplace_back(token, Callback{.inbox = this, .ordinal = ordinal});
        }
        ++ordinal;
    }
}

void StopInbox::Callback::operator()() const noexcept {
    const std::scoped_lock lock(inbox->mutex_);
    inbox->request({.ordinal = ordinal});
}

void StopInbox::wake() noexcept {
    woken_ = true;
    changed_.notify_all();
}

void StopInbox::request(StopRequest stop) {
    requests_.push_back(stop);
    wake();
}

std::vector<StopRequest> StopInbox::take() {
    auto taken = requests_;
    requests_.clear(); // keeps its capacity
    woken_ = false;
    return taken;
}

void StopInbox::wait(DeadlineClock& clock, std::unique_lock<std::mutex>& lock,
                     std::optional<DeadlineClock::time_point> deadline) {
    if (!woken_) {
        clock.wait(lock, changed_, deadline);
    }
    woken_ = false;
}

BatchResult failed(const BatchRequest& request, const BatchBackend& backend, ErrorCode code,
                   std::string message) {
    BatchResult result;
    result.request_id = request.request_id;
    result.snapshot = backend.snapshot;
    result.error = operations::OperationError{
        .code = code, .message = std::move(message), .stage = "schedule"};
    return result;
}

std::optional<BatchResult> reject(const BatchRequest& request, const BatchBackend& backend,
                                  const BatchControl& control) {
    if (!backend.resolve || !backend.decompile) {
        return failed(request, backend, ErrorCode::Internal,
                      "The backend has no resolver or no decompiler.");
    }
    if (request.input.size() > std::numeric_limits<std::uint32_t>::max()) {
        return failed(request, backend, ErrorCode::RequestInvalid,
                      "The batch has more selectors than ordinals can number.");
    }
    if (!control.cancel_items.empty() && control.cancel_items.size() != request.input.size()) {
        return failed(request, backend, ErrorCode::RequestInvalid,
                      "Item cancellation needs exactly one token per selector.");
    }
    if (request.limits.per_item_timeout &&
        *request.limits.per_item_timeout <= std::chrono::milliseconds::zero()) {
        return failed(request, backend, ErrorCode::RequestInvalid,
                      "The time limit per item must be positive.");
    }
    return std::nullopt;
}

void apply_stops(BatchCollector& collector, std::span<const StopRequest> requests) {
    for (const auto& request : requests) {
        if (request.ordinal) {
            collector.cancel(*request.ordinal);
        } else {
            collector.end(request.cause);
        }
    }
}

void apply_deadline(BatchCollector& collector, const BatchRequest& batch,
                    DeadlineClock::time_point now) {
    if (batch.limits.deadline && now >= *batch.limits.deadline) {
        collector.end(JobEnd::DeadlineExceeded);
    }
}

DecompileRequest task_request(const BatchRequest& batch, const operations::FunctionRef& function,
                              const TaskCost& cost) {
    DecompileRequest request;
    request.request_id = batch.request_id;
    request.snapshot = batch.snapshot;
    request.input = operations::AddressSelector{.value = function.entry_va(),
                                                .decode_mode = function.decode_mode};
    request.options = batch.options;
    request.limits = batch.limits;
    request.limits.result_bytes = cost.result_bytes;
    return request;
}

std::optional<DeadlineClock::time_point> set_deadline(DecompileRequest& request,
                                                      DeadlineClock::time_point now) {
    const auto& timeout = request.limits.per_item_timeout;
    if (!timeout) {
        return std::nullopt;
    }
    constexpr auto latest = DeadlineClock::time_point::max();
    const auto room = std::chrono::duration_cast<std::chrono::milliseconds>(latest - now);
    const auto own = *timeout < room ? now + *timeout : latest;
    if (request.limits.deadline && *request.limits.deadline < own) {
        return std::nullopt;
    }
    request.limits.deadline = own;
    return own;
}

void finish(BatchCollector& collector, const BatchRequest& batch, BatchCollector::WorkId work,
            DecompileResult result, std::optional<DeadlineClock::time_point> own_deadline,
            DeadlineClock::time_point returned_at) {
    if (own_deadline && returned_at >= *own_deadline) {
        collector.time_out(work);
    } else if (!batch.limits.deadline || returned_at < *batch.limits.deadline) {
        collector.complete(work, std::move(result));
    }
}

DecompileResult invoke(const BatchBackend& backend, const DecompileRequest& request,
                       const operations::FunctionRef& function, std::stop_token stop) noexcept {
    const auto threw = [&](std::string_view what) noexcept {
        try {
            DecompileResult result;
            result.snapshot = backend.snapshot;
            result.error =
                operations::OperationError{.code = ErrorCode::Internal,
                                           .message = "The provider threw: " + std::string(what),
                                           .stage = "decompile",
                                           .provider = backend.provider.id};
            return result;
        } catch (...) {
            return DecompileResult{};
        }
    };
    try {
        return backend.decompile(request, function, std::move(stop));
    } catch (const std::exception& error) {
        return threw(error.what());
    } catch (...) {
        return threw("unknown exception");
    }
}

void ProgressReporter::report(operations::JobProgress progress) noexcept {
    if (!control_.on_progress || progress.completed == reported_) {
        return;
    }
    reported_ = progress.completed;
    try {
        control_.on_progress(progress);
    } catch (...) { // progress is advisory and must not change the result
    }
}

} // namespace peelf::execution::detail
