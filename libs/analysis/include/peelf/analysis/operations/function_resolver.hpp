// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <peelf/analysis/operations/offline.hpp>

#include <expected>

namespace peelf::operations {

enum class SymbolIntent { Function, Symbol, CrossReference };

// A cross-reference may also name an import, data or an instruction inside a function.
// Only SelectorNotFound permits the caller to try a literal string search instead.
[[nodiscard]] std::expected<viewer::SymbolRecord, OperationError>
resolve_symbol_query(const AnalysisSnapshot&, std::string_view, SymbolIntent);

// Graph expansion already has code records. Collapse aliases with the same display policy.
[[nodiscard]] std::vector<viewer::SymbolRecord> group_code_symbols(
    const IBinaryImage& image, std::span<const viewer::SymbolRecord* const> records);

// All returned names, extents and ambiguity candidates are owned by the result.
[[nodiscard]] OperationResult<FunctionResolve>
resolve_function(const OperationRequest<FunctionResolve>& request);

} // namespace peelf::operations
