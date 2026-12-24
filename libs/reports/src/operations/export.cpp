// SPDX-License-Identifier: BSD-2-Clause
#include "writer.hpp"

#include <peelf/analysis/operations/snapshot.hpp>

#include <algorithm>
#include <limits>
#include <type_traits>
#include <utility>

namespace peelf::operations {
namespace report {

OperationError error(ErrorCode code, std::string message) {
    return {.code = code, .message = std::move(message), .stage = std::string(ResultExport::id),
            .retryable = code == ErrorCode::JobCancelled || code == ErrorCode::JobDeadlineExceeded};
}

void fail(ErrorCode code, std::string message) { throw error(code, std::move(message)); }

void storage_failure(const storage::StorageError& cause) {
    using enum storage::StorageErrc;
    const auto code = cause.code == already_exists ? ErrorCode::ExportExists :
                      cause.code == cancelled ? ErrorCode::JobCancelled : ErrorCode::ExportFailed;
    fail(code, storage::to_error(cause).message);
}

// Storage discards on its own error returns. Encoding and deadline checks
// can also fail between storage calls, while a transaction is still private.
template<class Transaction, class Action>
auto before_commit(Transaction& transaction, Action action) {
    try {
        return action();
    } catch (...) {
        (void)std::move(transaction).discard();
        throw;
    }
}

void Writer::check() const {
    if (stop_.stop_requested()) fail(ErrorCode::JobCancelled, "Export cancelled");
    if (!limits_.deadline && !limits_.per_item_timeout) return;
    const auto now = std::chrono::steady_clock::now();
    if ((limits_.deadline && now >= *limits_.deadline) ||
        (limits_.per_item_timeout &&
         std::chrono::duration_cast<std::chrono::milliseconds>(now - start_) >= *limits_.per_item_timeout))
        fail(ErrorCode::JobDeadlineExceeded, "Export deadline exceeded");
}

void Writer::append(std::string_view bytes) {
    check();
    const auto cap = limits_.result_bytes.value_or(std::numeric_limits<std::uint64_t>::max());
    if (bytes.size() > cap - size_) fail(ErrorCode::LimitExceeded, "Encoded report exceeds byte limit");
    size_ += bytes.size();
    if (!output_) {
        buffer_.append(bytes);
        return;
    }
    constexpr std::size_t block = 32768;
    while (!bytes.empty()) {
        const auto n = std::min(bytes.size(), block - buffer_.size());
        buffer_.append(bytes.substr(0, n));
        bytes.remove_prefix(n);
        if (buffer_.size() == block) flush();
    }
}

void Writer::flush() {
    if (!output_ || buffer_.empty()) return;
    check();
    const auto bytes = std::span{reinterpret_cast<const std::uint8_t*>(buffer_.data()), buffer_.size()};
    if (auto written = output_->write(bytes, stop_); !written) storage_failure(written.error());
    hash_.update(bytes);
    buffer_.clear();
}

ExportReceipt Writer::receipt(const std::filesystem::path& path) {
    flush();
    return {path, size_, hash_.finalize_hex()};
}

} // namespace report

std::expected<std::string, OperationError>
serialize_result(AnalysisReport source, std::string_view format, const OperationLimits& limits,
                 std::stop_token stop) {
    try {
        report::Writer writer(limits, std::move(stop));
        const auto selected = report::validate(source, format, writer);
        report::encode(writer, source, selected);
        writer.check();
        return std::move(writer).take_string();
    } catch (OperationError& e) {
        return std::unexpected(std::move(e));
    } catch (...) {
        return std::unexpected(report::error(ErrorCode::ExportFailed, "Cannot encode report"));
    }
}

OperationResult<ResultExport> export_result(const OperationRequest<ResultExport>& request,
                                            AnalysisReport source, std::stop_token stop,
                                            const storage::IOutputStore& store) {
    OperationResult<ResultExport> result;
    result.request_id = request.request_id;
    try {
        report::Writer writer(request.limits, stop);
        writer.check();
        std::visit([&](auto view) {
            const auto& input = view.get();
            result.snapshot = input.snapshot;
            const std::string_view id = request.input.result_id;
            if (input.request_id.empty() || (id != input.request_id &&
                !(id.starts_with("result:") && id.substr(7) == input.request_id)))
                report::fail(ErrorCode::RequestInvalid, "Result handle does not match the supplied result");
            if (request.snapshot && request.snapshot->id() != input.snapshot)
                report::fail(ErrorCode::SnapshotStale, "Result belongs to a different snapshot");
            if (input.status == OutcomeStatus::Stale)
                report::fail(ErrorCode::SnapshotStale, "Stale results cannot be published");
            if (input.status == OutcomeStatus::Cancelled)
                report::fail(ErrorCode::JobCancelled, "Cancelled result cannot be published");
            if (input.status == OutcomeStatus::Failed)
                report::fail(ErrorCode::RequestInvalid, "A failed operation has no exportable result");
        }, source);
        const auto format = report::validate(source, request.input.format, writer);
        const auto destination = storage::NativeSource::local(request.input.path);
        if (!destination) report::storage_failure(destination.error());
        const storage::OutputPolicy policy{
            request.options.overwrite ? storage::Publish::replace_existing : storage::Publish::create_new,
            storage::Durability::visible, storage::Parents::create};
        writer.check();
        auto staged = store.stage(*destination, policy);
        if (!staged) report::storage_failure(staged.error());
        auto receipt = report::before_commit(*staged, [&] {
            writer.attach(*staged);
            report::encode(writer, source, format);
            // Finish allocations for the successful response before publication.
            auto completed = writer.receipt(request.input.path);
            writer.check();
            return completed;
        });
        auto ready = std::move(*staged).prepare(stop);
        if (!ready) report::storage_failure(ready.error());
        report::before_commit(*ready, [&] { writer.check(); });
        auto published = std::move(*ready).commit(stop);
        if (!published) report::storage_failure(published.error());
        static_assert(std::is_nothrow_move_constructible_v<ExportReceipt>);
        result.value.emplace(std::move(receipt));
        result.status = OutcomeStatus::Complete;
    } catch (OperationError& e) {
        if (e.code == ErrorCode::JobCancelled || e.code == ErrorCode::JobDeadlineExceeded)
            result.status = OutcomeStatus::Cancelled;
        if (e.code == ErrorCode::SnapshotStale) {
            result.status = OutcomeStatus::Stale;
            if (request.snapshot) e.current_snapshot = request.snapshot->id();
        }
        result.error = std::move(e);
    } catch (...) {
        result.error = report::error(ErrorCode::ExportFailed, "Unable to write report");
    }
    return result;
}

} // namespace peelf::operations
