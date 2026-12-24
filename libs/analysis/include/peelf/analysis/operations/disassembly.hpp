// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <peelf/analysis/operations/offline.hpp>

#include <expected>
#include <stop_token>

namespace peelf::operations {

// Apply the same slice and ARM address rules as range decoding.
[[nodiscard]] std::expected<std::uint64_t, ErrorCode>
convert_address(const AnalysisSnapshot& snapshot, const AddressConversion& conversion);

// Decode from the supplied frozen image. Results own their bytes and strings.
[[nodiscard]] OperationResult<FunctionDisassemble>
disassemble_function(const OperationRequest<FunctionDisassemble>& request, std::stop_token stop = {});

[[nodiscard]] OperationResult<RangeDisassemble>
disassemble_range(const OperationRequest<RangeDisassemble>& request, std::stop_token stop = {});

} // namespace peelf::operations
