#include <peelf/editing/preview/patch_preview.hpp>

#include <algorithm>
#include <format>
#include <optional>
#include <sstream>

namespace viewer {

[[nodiscard]] std::vector<std::uint8_t> nop_pattern_for_target(peelf::Architecture arch,
                                                               peelf::Endianness endian,
                                                               bool thumb) {
    switch (arch) {
        case peelf::Architecture::X86:
        case peelf::Architecture::X86_64:
            return {0x90u};
        case peelf::Architecture::ARM64:
            return endian == peelf::Endianness::Big
                       ? std::vector<std::uint8_t>{0xD5u, 0x03u, 0x20u, 0x1Fu}
                       : std::vector<std::uint8_t>{0x1Fu, 0x20u, 0x03u, 0xD5u};
        case peelf::Architecture::ARM:
            if (thumb) {
                return endian == peelf::Endianness::Big
                           ? std::vector<std::uint8_t>{0xBFu, 0x00u}
                           : std::vector<std::uint8_t>{0x00u, 0xBFu};
            }
            return endian == peelf::Endianness::Big
                       ? std::vector<std::uint8_t>{0xE3u, 0x20u, 0xF0u, 0x00u}
                       : std::vector<std::uint8_t>{0x00u, 0xF0u, 0x20u, 0xE3u};
        case peelf::Architecture::RISCV32:
        case peelf::Architecture::RISCV64:
            return {0x13u, 0x00u, 0x00u, 0x00u};
        default:
            return {};
    }
}

void analyze_overwritten_boundaries(PatchPreview& preview,
                                    std::span<const Instruction> before_insns) {
    if (!preview.virtual_address.has_value() || preview.replacement.empty()) {
        return;
    }
    const std::uint64_t patch_start = *preview.virtual_address;
    const std::uint64_t patch_end = patch_start + static_cast<std::uint64_t>(preview.replacement.size());

    std::vector<Instruction> overlapped;
    for (const auto& inst : before_insns) {
        const std::uint64_t inst_start = inst.address;
        const std::uint64_t inst_end = inst_start + static_cast<std::uint64_t>(inst.bytes.size());
        if (inst.bytes.empty()) {
            continue;
        }
        if (inst_start < patch_end && patch_start < inst_end) {
            overlapped.push_back(inst);
        }
    }

    std::ranges::sort(overlapped, [](const Instruction& a, const Instruction& b) {
        return a.address < b.address;
    });
    overlapped.erase(std::unique(overlapped.begin(),
                                 overlapped.end(),
                                 [](const Instruction& a, const Instruction& b) {
                                     return a.address == b.address;
                                 }),
                     overlapped.end());

    preview.overwritten_instructions = std::move(overlapped);
    if (preview.overwritten_instructions.empty()) {
        return;
    }

    const Instruction& first = preview.overwritten_instructions.front();
    const Instruction& last = preview.overwritten_instructions.back();
    const std::uint64_t last_end = last.address + static_cast<std::uint64_t>(last.bytes.size());

    std::vector<std::string> warnings;
    if (first.address < patch_start) {
        preview.misaligns_instruction_boundary = true;
        warnings.push_back(std::format(
            "Patch starts {} byte(s) inside instruction at {:#x} ({})",
            patch_start - first.address,
            first.address,
            first.to_string()));
    }
    if (last_end > patch_end) {
        preview.misaligns_instruction_boundary = true;
        preview.trailing_slack_bytes = last_end - patch_end;
        warnings.push_back(std::format(
            "Replacement ({} B) splits instruction at {:#x} ({}), leaving {} trailing slack byte(s); consider NOP padding",
            preview.replacement.size(),
            last.address,
            last.to_string(),
            preview.trailing_slack_bytes));
    }

    if (!warnings.empty()) {
        std::ostringstream oss;
        for (std::size_t i = 0; i < warnings.size(); ++i) {
            if (i > 0) {
                oss << "; ";
            }
            oss << warnings[i];
        }
        preview.boundary_warning = oss.str();
    }
}

std::vector<Instruction> disassemble_patch_bytes(
    std::span<const std::uint8_t> bytes,
    std::uint64_t base_address,
    peelf::Architecture arch,
    peelf::Endianness endian,
    bool thumb) {
    if (bytes.empty()) {
        return {};
    }
    const auto dis_arch = to_disassembler_architecture(arch);
    if (!dis_arch.has_value()) {
        return {};
    }
    Disassembler dis;
    if (!dis.init(*dis_arch, to_disassembler_endianness(endian))) {
        return {};
    }
    if (*dis_arch == Architecture::ARM32) {
        (void)dis.set_thumb_mode(thumb);
    }
    return dis.disassemble(bytes.data(), bytes.size(), base_address);
}

} // namespace viewer
