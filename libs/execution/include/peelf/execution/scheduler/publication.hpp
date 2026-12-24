// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <peelf/analysis/operations/contract.hpp>

#include <cstdint>
#include <utility>

namespace peelf::execution {

// A session owner calls this before it shows or caches a result. A one-shot caller has no session
// to replace and keeps its result as is. The generation catches a session that moved away and back
// to the same content, which SnapshotId alone cannot show.
template <class Op>
[[nodiscard]] operations::OperationResult<Op>
check_current(operations::OperationResult<Op> result, std::uint64_t submitted_generation,
              std::uint64_t current_generation, const operations::SnapshotId& current_snapshot) {
    if (submitted_generation == current_generation && result.snapshot == current_snapshot) {
        return result;
    }
    operations::OperationResult<Op> stale;
    stale.request_id = std::move(result.request_id);
    stale.snapshot = std::move(result.snapshot);
    stale.status = operations::OutcomeStatus::Stale;
    stale.error = operations::OperationError{
        .code = operations::ErrorCode::SnapshotStale,
        .message = "The session moved to another snapshot before this result was ready.",
        .stage = "publish",
        .current_snapshot = current_snapshot,
    };
    return stale;
}

} // namespace peelf::execution
