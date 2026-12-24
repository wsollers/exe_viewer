#pragma once

#include <peelf/foundation/forgiving.hpp>

#include <filesystem>

namespace peelf {

/// Resolve an explicit executable or discover llvm-mc on the host. Return its
/// path only when the bounded --version probe confirms the tool is usable.
[[nodiscard]] ForgivingValue<std::filesystem::path> probe_llvm_mc(
    const std::filesystem::path& explicit_path = {});

}  // namespace peelf
