// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <peelf/foundation/error.hpp>

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace peelf::index {

struct CopyStep {
    std::uint64_t site{};
    std::string_view operation;
    std::optional<std::int64_t> entry_rsp_offset;
};

struct ArgumentValue {
    enum class Origin { unknown, parameter, integer, address };
    Origin origin{};
    std::uint64_t value{}; // Zero-based ABI position, integer or image RVA.
    unsigned width{};
    std::vector<CopyStep> steps;
};

struct CallPrefix {
    std::uint64_t site{}, next{}, frame{};
    std::optional<std::uint64_t> direct;
    ArgumentValue operand;
    std::array<ArgumentValue, 4> arguments;
};

// One straight-line prefix from the actual procedure entry to its first call.
// Widths come from the scalar signature, never inferred from register use.
[[nodiscard]] Result<CallPrefix> x64_call_prefix(std::span<const std::uint8_t> code,
                                                 std::uint64_t entry,
                                                 std::span<const unsigned> widths);
} // namespace peelf::index
