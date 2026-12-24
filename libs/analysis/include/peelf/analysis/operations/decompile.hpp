// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <peelf/analysis/operations/offline.hpp>
#include <stop_token>

namespace peelf::operations {

// Composition roots configure optional providers before dispatch. Borrowed
// only for this synchronous call. The built-in structured provider needs no binding.
struct DecompileBinding {
    ProviderInfo info{};
    const viewer::IDecompiler* implementation{};
    std::map<std::string, std::string> settings{};
    bool needs_image_bytes{};
};

struct DecompileItemResult {
    ProviderIdentity provider{};
    BatchItem item{};
};

// Shared execution path for a batch ordinal and a single request. A failed
// provider can still return the resolved function and its native status here.
[[nodiscard]] DecompileItemResult decompile_item(
    const OperationRequest<FunctionDecompile>& request, std::uint32_t ordinal,
    std::stop_token stop = {}, const DecompileBinding* binding = nullptr);

[[nodiscard]] OperationResult<FunctionDecompile> decompile_function(
    const OperationRequest<FunctionDecompile>& request, std::stop_token stop = {},
    const DecompileBinding* binding = nullptr);

} // namespace peelf::operations
