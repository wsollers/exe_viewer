#pragma once

#include <peelf/foundation/target_layout.hpp>

#include <cstdint>
#include <optional>
#include <span>

namespace peelf::debugger {

/// Decodes the instruction at `instruction_pointer` (`insn_bytes`) and returns the fallthrough
/// return address if and only if the instruction is a subroutine `CALL` / `BL` / `BLR` / `JAL(ra)`.
/// Returns `std::nullopt` for non-call instructions so `step_over` falls back to `step_into`.
[[nodiscard]] std::optional<std::uint64_t> compute_step_over_fallthrough(
    Architecture arch,
    Endianness endian,
    std::uint64_t instruction_pointer,
    std::span<const std::uint8_t> insn_bytes,
    bool thumb_mode = false) noexcept;

}  // namespace peelf::debugger
