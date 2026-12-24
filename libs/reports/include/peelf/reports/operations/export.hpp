// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <peelf/analysis/operations/offline.hpp>
#include <peelf/storage/output.hpp>

#include <expected>
#include <functional>
#include <stop_token>
#include <string>
#include <string_view>
#include <variant>

namespace peelf::operations {

// The caller resolves the result handle and retains ownership throughout the call.
// Reference wrappers reject temporaries and avoid copying a batch or its type records.
template<class Op>
using ResultView = std::reference_wrapper<const OperationResult<Op>>;

using AnalysisReport = std::variant<ResultView<FunctionDisassemble>, ResultView<RangeDisassemble>,
                                    ResultView<FunctionDecompile>, ResultView<FunctionDecompileBatch>>;

// JSON preserves the complete operation result. Text is a listing. C is available
// only for complete decompilations. The byte limit includes all framing and escapes.
[[nodiscard]] std::expected<std::string, OperationError>
serialize_result(AnalysisReport source, std::string_view format = "json",
                 const OperationLimits& limits = {}, std::stop_token stop = {});

// File output uses the same encoder and streams to a private transaction.
// A successful commit wins over a concurrent stop request.
[[nodiscard]] OperationResult<ResultExport>
export_result(const OperationRequest<ResultExport>& request, AnalysisReport source,
              std::stop_token stop = {}, const storage::IOutputStore& store = storage::NativeOutputStore{});

} // namespace peelf::operations
