// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <peelf/analysis/decode/disassembler.hpp>
#include <peelf/analysis/graphs/call_graph.hpp>

namespace viewer::detail {
// Internal CFG builder. Instructions must describe the supplied contiguous byte prefix.
[[nodiscard]] CallGraph decoded_cfg(CallGraph graph, std::span<const std::uint8_t> function_bytes,
                      std::uint64_t virtual_address, std::optional<std::uint64_t> file_offset,
                      bool thumb_mode, bool reachable_only, const GraphByteReader& read_virtual_bytes,
                      const std::vector<Instruction>& instructions);
} // namespace viewer::detail
