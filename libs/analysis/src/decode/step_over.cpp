#include <peelf/analysis/decode/step_over.hpp>
#include <peelf/foundation/endian_reader.hpp>

#include <capstone/capstone.h>

#include <cstddef>
#include <limits>

namespace peelf::debugger {
namespace {

class ScopedCapstoneHandle {
public:
    ScopedCapstoneHandle() noexcept = default;
    ~ScopedCapstoneHandle() noexcept {
        if (handle_ != 0) {
            cs_close(&handle_);
        }
    }

    ScopedCapstoneHandle(const ScopedCapstoneHandle&) = delete;
    ScopedCapstoneHandle& operator=(const ScopedCapstoneHandle&) = delete;
    ScopedCapstoneHandle(ScopedCapstoneHandle&&) = delete;
    ScopedCapstoneHandle& operator=(ScopedCapstoneHandle&&) = delete;

    [[nodiscard]] csh* put() noexcept { return &handle_; }
    [[nodiscard]] csh get() const noexcept { return handle_; }

private:
    csh handle_{0};
};

class ScopedCapstoneInsn {
public:
    ScopedCapstoneInsn(cs_insn* insn, std::size_t count) noexcept
        : insn_(insn), count_(count) {}
    ~ScopedCapstoneInsn() noexcept {
        if (insn_ != nullptr) {
            cs_free(insn_, count_);
        }
    }

    ScopedCapstoneInsn(const ScopedCapstoneInsn&) = delete;
    ScopedCapstoneInsn& operator=(const ScopedCapstoneInsn&) = delete;
    ScopedCapstoneInsn(ScopedCapstoneInsn&&) = delete;
    ScopedCapstoneInsn& operator=(ScopedCapstoneInsn&&) = delete;

private:
    cs_insn* insn_{nullptr};
    std::size_t count_{0};
};

[[nodiscard]] std::optional<std::size_t> decode_x86_modrm_length(
    std::span<const std::uint8_t> bytes,
    std::size_t modrm_index,
    bool addr_size_16) noexcept {
    if (modrm_index >= bytes.size()) {
        return std::nullopt;
    }
    const std::uint8_t modrm = bytes[modrm_index];
    const std::uint8_t mod = static_cast<std::uint8_t>((modrm >> 6u) & 0x3u);
    const std::uint8_t rm = static_cast<std::uint8_t>(modrm & 0x7u);

    if (mod == 0x3u) {
        return std::size_t{1};
    }

    if (addr_size_16) {
        std::size_t len = 1u;
        if (mod == 0x0u && rm == 0x6u) {
            len += 2u;
        } else if (mod == 0x1u) {
            len += 1u;
        } else if (mod == 0x2u) {
            len += 2u;
        }
        return (modrm_index + len <= bytes.size()) ? std::optional<std::size_t>(len) : std::nullopt;
    }

    std::size_t len = 1u;
    std::uint8_t sib_base = 0u;
    const bool has_sib = (rm == 0x4u);
    if (has_sib) {
        if (modrm_index + 1u >= bytes.size()) {
            return std::nullopt;
        }
        sib_base = static_cast<std::uint8_t>(bytes[modrm_index + 1u] & 0x7u);
        len += 1u;
    }

    if (mod == 0x0u) {
        if (rm == 0x5u || (has_sib && sib_base == 0x5u)) {
            len += 4u;
        }
    } else if (mod == 0x1u) {
        len += 1u;
    } else if (mod == 0x2u) {
        len += 4u;
    }

    return (modrm_index + len <= bytes.size()) ? std::optional<std::size_t>(len) : std::nullopt;
}

}  // namespace

std::optional<std::uint64_t> compute_step_over_fallthrough(
    Architecture arch,
    Endianness endian,
    std::uint64_t instruction_pointer,
    std::span<const std::uint8_t> insn_bytes,
    bool thumb_mode) noexcept {
    if (insn_bytes.empty()) {
        return std::nullopt;
    }

    const auto checked_ip_plus = [](std::uint64_t base_pc, std::size_t insn_len) noexcept
        -> std::optional<std::uint64_t> {
        const auto len_u64 = static_cast<std::uint64_t>(insn_len);
        if (len_u64 == 0u || base_pc > std::numeric_limits<std::uint64_t>::max() - len_u64) {
            return std::nullopt;
        }
        return base_pc + len_u64;
    };

    if (arch == Architecture::X86 || arch == Architecture::X86_64) {
        const bool is_64 = (arch == Architecture::X86_64);

        // Use Capstone's active-architecture instruction decoder as the authoritative
        // source of x86/x86-64 CALL recognition and exact instruction length (including
        // 66 E8 operand-size overrides, REX/VEX/segment/address-size prefixes, SIB + disp).
        ScopedCapstoneHandle cs_handle;
        const cs_mode mode = is_64 ? CS_MODE_64 : CS_MODE_32;
        if (cs_open(CS_ARCH_X86, mode, cs_handle.put()) == CS_ERR_OK &&
            cs_option(cs_handle.get(), CS_OPT_DETAIL, CS_OPT_ON) == CS_ERR_OK) {
            cs_insn* insn = nullptr;
            const std::size_t count = cs_disasm(
                cs_handle.get(), insn_bytes.data(), insn_bytes.size(), instruction_pointer, 1u, &insn);
            const ScopedCapstoneInsn insn_guard(insn, count);
            if (count == 1u && insn != nullptr) {
                if (cs_insn_group(cs_handle.get(), &insn[0], CS_GRP_CALL)) {
                    return checked_ip_plus(instruction_pointer, insn[0].size);
                }
                return std::nullopt;
            }
            return std::nullopt;
        }

        bool operand_size_override = false;
        bool address_size_override = false;
        std::size_t idx = 0u;

        // Consume legacy prefixes (bounded to 14 bytes max per x86 architectural 15-byte limit)
        while (idx < insn_bytes.size() && idx < 14u) {
            const std::uint8_t b = insn_bytes[idx];
            if (b == 0x66u) {
                operand_size_override = true;
                ++idx;
            } else if (b == 0x67u) {
                address_size_override = true;
                ++idx;
            } else if (b == 0xF0u || b == 0xF2u || b == 0xF3u ||
                       b == 0x26u || b == 0x2Eu || b == 0x36u || b == 0x3Eu ||
                       b == 0x64u || b == 0x65u) {
                ++idx;
            } else {
                break;
            }
        }

        // Optional REX prefix in 64-bit mode (`0x40..0x4F`)
        if (is_64 && idx < insn_bytes.size() && (insn_bytes[idx] & 0xF0u) == 0x40u) {
            ++idx;
        }

        if (idx >= insn_bytes.size()) {
            return std::nullopt;
        }

        const std::uint8_t opcode = insn_bytes[idx++];

        // `E8 rel16/rel32` — near direct CALL (AMD64 uses rel32; 32-bit 66 E8 uses rel16)
        if (opcode == 0xE8u) {
            const std::size_t disp_len = (!is_64 && operand_size_override) ? 2u : 4u;
            if (idx + disp_len <= insn_bytes.size()) {
                return checked_ip_plus(instruction_pointer, idx + disp_len);
            }
            return std::nullopt;
        }

        // `9A ptr16:16/32` — far direct CALL (valid in 32-bit x86 mode only)
        if (!is_64 && opcode == 0x9Au) {
            const std::size_t ptr_len = operand_size_override ? 4u : 6u;
            if (idx + ptr_len <= insn_bytes.size()) {
                return checked_ip_plus(instruction_pointer, idx + ptr_len);
            }
            return std::nullopt;
        }

        // `FF /2` (near indirect CALL r/m) or `FF /3` (far indirect CALL m16:16/32/64)
        if (opcode == 0xFFu && idx < insn_bytes.size()) {
            const std::uint8_t reg_op = static_cast<std::uint8_t>((insn_bytes[idx] >> 3u) & 0x7u);
            if (reg_op == 2u || reg_op == 3u) {
                const bool addr16 = !is_64 && address_size_override;
                if (const auto modrm_len = decode_x86_modrm_length(insn_bytes, idx, addr16)) {
                    return checked_ip_plus(instruction_pointer, idx + *modrm_len);
                }
            }
        }

        return std::nullopt;
    }

    const EndianReader rd(insn_bytes, endian, AddressWidth::Bits64);

    if (arch == Architecture::ARM64) {
        const auto w = rd.read_u32(0u);
        if (!w.has_value()) {
            return std::nullopt;
        }
        // `BL imm26` (`100101...`) or `BLR Rn` (`1101011 0001 11111 000000 Rn 00000`)
        if ((*w & 0xFC000000u) == 0x94000000u || (*w & 0xFFFFFC1Fu) == 0xD63F0000u) {
            return checked_ip_plus(instruction_pointer, 4u);
        }
        return std::nullopt;
    }

    if (arch == Architecture::ARM) {
        if (thumb_mode || (instruction_pointer & 1u) != 0u) {
            const std::uint64_t clean_pc = instruction_pointer & ~std::uint64_t{1u};
            const auto hw0 = rd.read_u16(0u);
            if (!hw0.has_value()) {
                return std::nullopt;
            }
            // 16-bit Thumb `BLX Rm`: `010001 11 1 Rm 000`
            if ((*hw0 & 0xFF87u) == 0x4780u) {
                return checked_ip_plus(clean_pc, 2u);
            }
            // 32-bit Thumb-2 `BL` / `BLX imm`: `11110 S imm10` followed by `11 J1 1/0 J2 imm11`
            if ((*hw0 & 0xF800u) == 0xF000u) {
                if (const auto hw1 = rd.read_u16(2u); hw1.has_value() && (*hw1 & 0xC000u) == 0xC000u) {
                    return checked_ip_plus(clean_pc, 4u);
                }
            }
            return std::nullopt;
        }

        const auto w = rd.read_u32(0u);
        if (!w.has_value()) {
            return std::nullopt;
        }
        // ARM32 conditional `BL imm24`, unconditional `BLX imm24`, or conditional `BLX Rm`
        if ((*w & 0x0F000000u) == 0x0B000000u ||
            (*w & 0xFE000000u) == 0xFA000000u ||
            (*w & 0x0FFFFFF0u) == 0x012FFF30u) {
            return checked_ip_plus(instruction_pointer, 4u);
        }
        return std::nullopt;
    }

    if (arch == Architecture::RISCV32 || arch == Architecture::RISCV64) {
        const auto hw0 = rd.read_u16(0u);
        if (!hw0.has_value()) {
            return std::nullopt;
        }
        if ((*hw0 & 0x3u) != 0x3u) {
            // 16-bit compressed `C.JALR rs1` (`1001 rs1!=0 00000 10`) or RV32 `C.JAL` (`001 ... 01`)
            if (((*hw0 & 0xF07Fu) == 0x9002u && ((*hw0 >> 7u) & 0x1Fu) != 0u) ||
                (arch == Architecture::RISCV32 && (*hw0 & 0xE003u) == 0x2001u)) {
                return checked_ip_plus(instruction_pointer, 2u);
            }
            return std::nullopt;
        }
        if (const auto w = rd.read_u32(0u); w.has_value()) {
            const std::uint32_t opcode = *w & 0x7Fu;
            const std::uint32_t rd_reg = (*w >> 7u) & 0x1Fu;
            // `JAL` (`0x6F`) or `JALR` (`0x67`) writing a link register (`rd != x0`)
            if ((opcode == 0x6Fu || opcode == 0x67u) && rd_reg != 0u) {
                return checked_ip_plus(instruction_pointer, 4u);
            }
        }
        return std::nullopt;
    }

    if (arch == Architecture::PowerPC || arch == Architecture::PowerPC64) {
        if (const auto w = rd.read_u32(0u); w.has_value()) {
            // `bl` (`LK == 1`, opcode 18) or `bctrl` / `blrl` (`LK == 1`, opcode 19)
            const std::uint32_t opcd = (*w >> 26u) & 0x3Fu;
            const bool lk = (*w & 1u) != 0u;
            if (lk && (opcd == 18u || opcd == 19u)) {
                return checked_ip_plus(instruction_pointer, 4u);
            }
        }
        return std::nullopt;
    }

    if (arch == Architecture::MIPS32 || arch == Architecture::MIPS64) {
        if (const auto w = rd.read_u32(0u); w.has_value()) {
            const std::uint32_t opcd = (*w >> 26u) & 0x3Fu;
            const std::uint32_t funct = *w & 0x3Fu;
            // `JAL` (`opcd == 3`) or `JALR` (`opcd == 0 && funct == 9`): +8 skips branch delay slot
            if (opcd == 3u || (opcd == 0u && funct == 9u)) {
                return checked_ip_plus(instruction_pointer, 8u);
            }
        }
        return std::nullopt;
    }

    return std::nullopt;
}

}  // namespace peelf::debugger
