#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <peelf/analysis/decode/disassembler.hpp>
#include <peelf/analysis/graphs/call_graph.hpp>

namespace viewer {

struct PatchPreview {
    std::uint64_t offset{};
    std::uint64_t revision{};
    std::vector<std::uint8_t> replacement{};
    CallGraph before{};
    CallGraph after{};
    std::string boundary{};
    std::optional<std::uint64_t> virtual_address{};
    std::vector<std::uint8_t> original_bytes{};
    std::vector<Instruction> replacement_disassembly{};
    std::vector<Instruction> overwritten_instructions{};
    bool misaligns_instruction_boundary{false};
    std::uint64_t trailing_slack_bytes{0};
    std::string boundary_warning{};
    std::optional<std::string> asm_source{};
    std::string label{"Reviewed byte replacement"};
    std::string note{};
};

[[nodiscard]] std::vector<Instruction> disassemble_patch_bytes(
    std::span<const std::uint8_t> bytes,
    std::uint64_t base_address,
    peelf::Architecture arch,
    peelf::Endianness endian,
    bool thumb = false);

[[nodiscard]] std::vector<std::uint8_t> nop_pattern_for_target(
    peelf::Architecture arch, peelf::Endianness endian, bool thumb);

void analyze_overwritten_boundaries(PatchPreview& preview,
                                    std::span<const Instruction> before_insns);

} // namespace viewer
