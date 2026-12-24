// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <peelf/analysis/operations/offline.hpp>

#include <stop_token>

namespace peelf::operations {

// Decode from the supplied frozen image. Results own their bytes and strings.
[[nodiscard]] OperationResult<FunctionDisassemble>
disassemble_function(const OperationRequest<FunctionDisassemble>& request, std::stop_token stop = {});

[[nodiscard]] OperationResult<RangeDisassemble>
disassemble_range(const OperationRequest<RangeDisassemble>& request, std::stop_token stop = {});

} // namespace peelf::operations
