#pragma once

#include <peelf/analysis/decompile/decompiler.hpp>

#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace viewer {

// The declaration of every function in the debug information, sorted by address. Leaves out
// addresses where the linker merged functions that are declared differently.
[[nodiscard]] std::vector<DecompileFunctionPrototype>
describe_function_prototypes(std::span<const DebugFunctionVariableSet> functions);

// The debug information of the function at `address`. Merged functions share one address, so
// `name` picks between them when it can.
[[nodiscard]] const DebugFunctionVariableSet*
find_debug_function(std::span<const DebugFunctionVariableSet> functions, std::uint64_t address,
                    std::string_view name);

// The names and types to show in a decompiler's text: those from the debug information, then
// the user's own changes on top.
[[nodiscard]] std::optional<DecompilerFunctionOverride>
text_override(const DecompileRequest& request);

} // namespace viewer
