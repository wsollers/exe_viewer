// SPDX-License-Identifier: BSD-2-Clause
#include <peelf/analysis/graphs/transfers.hpp>

#include "code_paths.hpp"
#include "x64_operand.hpp"

#include <peelf/analysis/decode/disassembler.hpp>
#include <peelf/analysis/graphs/ordered_stream.hpp>
#include <peelf/foundation/endian_reader.hpp>

#include <algorithm>
#include <bit>
#include <cstddef>
#include <cstring>
#include <iterator>
#include <limits>
#include <map>
#include <set>
#include <vector>

namespace peelf::index {

X64Abi x64_abi(const IBinaryImage& image) {
    if (image.architecture() != Architecture::X86_64 || !image.is_64bit() ||
        image.endianness() != Endianness::Little)
        return X64Abi::unsupported;
    if (image.format() == Format::PE)
        return X64Abi::windows;
    const auto* elf = image.elf_header();
    if (image.format() == Format::ELF && elf && (elf->type == 2 || elf->type == 3) &&
        (elf->os_abi == 0 || elf->os_abi == 3))
        return X64Abi::sysv;
    return X64Abi::unsupported;
}

namespace {

using Address = std::uint64_t;
using Emit = std::function<void(const Transfer&)>;
using Gap = std::function<void(Address, Address, std::string_view)>;
using ProcessedRange = std::function<void(Address, Address)>;
using Use = std::function<void(const CodeAddressUse&)>;
using Pointer = std::function<void(const PointerFact&)>;

enum class Scope { image, functions };

// Among ranges starting before the query end, the two largest ends suffice
// to distinguish zero, one and multiple intersections, even for nested ranges.
struct Owners {
    const Extent* longest{};
    Address second{};

    void include(const Extent& extent, Scope scope) {
        if (scope == Scope::functions && longest && longest->start == extent.start &&
            longest->end == extent.end)
            return;
        if (!longest || longest->end < extent.end) {
            second = longest ? longest->end : 0;
            longest = &extent;
        } else {
            second = std::max(second, extent.end);
        }
    }
};

class BodyIndex {
  public:
    BodyIndex(std::span<const Extent> ranges, Scope scope) : ranges_(ranges), scope_(scope) {
        // Sample the prefix index to bound scratch memory independently of the input size.
        stride_ = 1 + ranges.size() / 65536;
        Owners prefix;
        for (std::size_t i = 0; i < ranges.size(); ++i) {
            if (i % stride_ == 0)
                prefixes_.push_back(prefix);
            prefix.include(ranges[i], scope_);
        }
    }

    void classify_jump(Transfer& row, Address size) const {
        const auto source = ownership(row.site, row.site + size - 1);
        const auto target = ownership(*row.target, *row.target);
        if (source.second > row.site || target.second > *row.target) {
            row.resolution = "ambiguous_ownership";
        } else if (!source.longest || !target.longest || source.longest->start > row.site ||
                   source.longest->end < row.site + size || target.longest->end <= *row.target) {
            row.resolution = "unowned";
        } else if (source.longest == target.longest) {
            row.kind = "intra_body_jump";
        } else if (target.longest->start == *row.target) {
            row.kind = "tail_candidate";
        } else {
            row.resolution = "other_body_interior";
        }
    }

    [[nodiscard]] bool is_body_end(Address site, Address end, Address clean_start) const {
        const auto source = ownership(site, end - 1);
        return source.longest && source.second <= site && source.longest->start >= clean_start &&
               source.longest->start <= site && source.longest->end == end;
    }

    [[nodiscard]] bool crosses_entry(Address start, Address end) const {
        const auto next = std::ranges::upper_bound(ranges_, start, {}, &Extent::start);
        return next != ranges_.end() && next->start < end;
    }

    [[nodiscard]] bool starts_at(Address rva) const {
        return std::ranges::binary_search(ranges_, rva, {}, &Extent::start);
    }

    [[nodiscard]] std::span<const Extent> starting_at_or_after(Address start) const {
        return {std::ranges::lower_bound(ranges_, start, {}, &Extent::start), ranges_.end()};
    }

  private:
    [[nodiscard]] Owners ownership(Address first, Address last) const {
        const auto end = std::ranges::upper_bound(ranges_, last, {}, &Extent::start);
        const auto count = static_cast<std::size_t>(end - ranges_.begin());
        if (!count)
            return {};
        const auto block = (count - 1) / stride_;
        Owners result = prefixes_[block];
        for (std::size_t i = block * stride_; i < count && result.second <= first; ++i)
            result.include(ranges_[i], scope_);
        return result;
    }

    std::span<const Extent> ranges_;
    Scope scope_;
    std::vector<Owners> prefixes_;
    std::size_t stride_{};
};

// Consume the union in order as section boundaries advance. Keep touching but
// non-overlapping bodies separate so a clipped instruction cannot eat the next entry.
struct RequestedRanges {
    std::span<const Extent> pending;
    Extent active{};

    std::optional<Extent> take_before(Address end) {
        if (active.start == active.end) {
            if (pending.empty())
                return {};
            active = pending.front();
            pending = pending.subspan(1);
            while (!pending.empty() && pending.front().start < active.end) {
                active.end = std::max(active.end, pending.front().end);
                pending = pending.subspan(1);
            }
        }
        if (active.start >= end)
            return {};
        const auto start = active.start;
        active.start = std::min(end, active.end);
        return Extent{start, active.start};
    }
};

struct Decoder {
    cs_arch arch;
    unsigned mode;
    std::size_t alignment;
};

struct DetailedDecoder {
    viewer::ScopedCsHandle handle;
    viewer::ScopedCsInsn insn;
    std::optional<unsigned> reusable_mode;

    Result<bool> prepare(const Decoder& decoder) {
        if (reusable_mode == decoder.mode)
            return true;
        if (!cs_support(decoder.arch) || cs_support(CS_SUPPORT_DIET))
            return false;
        reusable_mode.reset();
        insn.reset();
        const auto status = cs_open(decoder.arch, static_cast<cs_mode>(decoder.mode), handle.put());
        if (status == CS_ERR_ARCH || status == CS_ERR_MODE)
            return false;
        if (status != CS_ERR_OK || cs_option(handle.get(), CS_OPT_DETAIL, CS_OPT_ON) != CS_ERR_OK)
            return make_error("Cannot initialize detailed Capstone transfer decoder");
        insn.reset(cs_malloc(handle.get()), 1);
        if (!insn)
            return make_error("Cannot allocate Capstone transfer instruction");
        reusable_mode = decoder.mode;
        return true;
    }
};

[[nodiscard]] std::optional<Decoder> decoder_for(const IBinaryImage& image, bool thumb) {
    const bool big = image.endianness() == Endianness::Big;
    const auto endian = static_cast<unsigned>(big ? CS_MODE_BIG_ENDIAN : CS_MODE_LITTLE_ENDIAN);
    const auto flags = image.elf_header() ? image.elf_header()->flags : 0u;
    switch (image.architecture()) {
    case Architecture::X86:
    case Architecture::X86_64:
        if (big)
            return {};
        return Decoder{CS_ARCH_X86,
                       static_cast<unsigned>(
                           image.architecture() == Architecture::X86 ? CS_MODE_32 : CS_MODE_64),
                       1};
    case Architecture::ARM: {
        // EF_ARM_BE8 denotes big-endian data but little-endian instructions.
        const auto code_endian = (flags & 0x0080'0000u) ? 0u : endian;
        return Decoder{CS_ARCH_ARM, code_endian | (thumb ? CS_MODE_THUMB : CS_MODE_ARM),
                       thumb ? 2u : 4u};
    }
    case Architecture::ARM64:
        return Decoder{CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, 4};
    case Architecture::MIPS32:
    case Architecture::MIPS64:
        // Neither microMIPS/MIPS16 nor the Release 6 encodings use this decoder mode.
        if ((flags & 0x0600'0000u) != 0 || (flags >> 28) >= 9)
            return {};
        return Decoder{CS_ARCH_MIPS,
                       endian | (image.architecture() == Architecture::MIPS32 ? CS_MODE_MIPS32
                                                                              : CS_MODE_MIPS64),
                       4};
    case Architecture::PowerPC:
        return Decoder{CS_ARCH_PPC, endian, 4};
    case Architecture::PowerPC64:
        return Decoder{CS_ARCH_PPC, endian | CS_MODE_64, 4};
    case Architecture::RISCV32:
    case Architecture::RISCV64:
        if (big)
            return {};
        return Decoder{
            CS_ARCH_RISCV,
            static_cast<unsigned>(CS_MODE_RISCVC | (image.architecture() == Architecture::RISCV32
                                                        ? CS_MODE_RISCV32
                                                        : CS_MODE_RISCV64)),
            2};
    case Architecture::Unknown:
        return {};
    }
    return {};
}

struct Flow {
    std::string_view kind{};
    std::string_view resolution{};
    std::optional<Address> target{};
};

// The last operand, not an arbitrary immediate (e.g. a bit index in TBZ), is the target.
template <typename Detail, typename Type>
[[nodiscard]] Flow direct(std::string_view kind, const Detail& detail, Type immediate) {
    if (detail.op_count) {
        const auto& op = detail.operands[detail.op_count - 1];
        if (op.type == immediate)
            return {kind, "direct", static_cast<Address>(op.imm)};
    }
    return {kind, "missing_operand"};
}

[[nodiscard]] Flow x86_flow(const cs_insn& insn) {
    const auto& x = insn.detail->x86;
    switch (insn.id) {
    case X86_INS_CALL:
    case X86_INS_LCALL:
    case X86_INS_JMP:
    case X86_INS_LJMP: {
        const bool call = insn.id == X86_INS_CALL || insn.id == X86_INS_LCALL;
        const auto kind = call ? "direct_call" : "unknown_jump";
        if (x.op_count == 0)
            return {"unknown", "missing_operand"};
        const auto& op = x.operands[0];
        if (op.type == X86_OP_IMM) {
            if (insn.id == X86_INS_LCALL || insn.id == X86_INS_LJMP)
                return {kind, "segmented"};
            return direct(kind, x, X86_OP_IMM);
        }
        if (op.type == X86_OP_REG)
            return {call ? "indirect_call" : "dispatch", "register"};
        if (op.type == X86_OP_MEM)
            return {call ? "indirect_call" : "dispatch",
                    op.mem.index == X86_REG_INVALID ? "memory" : "indexed_memory"};
        return {"unknown", "unknown_operand"};
    }
    case X86_INS_LOOP:
    case X86_INS_LOOPE:
    case X86_INS_LOOPNE:
    case X86_INS_XBEGIN:
        return direct("conditional_jump", x, X86_OP_IMM);
    case X86_INS_SYSRET:
    case X86_INS_SYSRETQ:
    case X86_INS_SYSEXIT:
    case X86_INS_SYSEXITQ:
        return {"return", "system"};
    default:
        return {};
    }
}

[[nodiscard]] std::optional<Address> x86_memory_rva(const cs_insn& insn, const x86_op_mem& mem,
                                                    Address image_base) {
    if (mem.index != X86_REG_INVALID || mem.segment != X86_REG_INVALID)
        return {};

    std::optional<Address> va;
    if (mem.base == X86_REG_RIP || mem.base == X86_REG_EIP) {
        const auto next = checked_add_u64(insn.address, insn.size);
        if (!next)
            return {};
        if (mem.base == X86_REG_RIP) {
            va = checked_apply_signed_displacement(*next, mem.disp);
        } else {
            // A 32-bit address-size override computes the effective address modulo 2^32.
            va = static_cast<std::uint32_t>(*next) + static_cast<std::uint32_t>(mem.disp);
        }
    } else if (mem.base == X86_REG_INVALID) {
        const auto& x = insn.detail->x86;
        va = static_cast<Address>(mem.disp);
        if (x.addr_size == 4)
            *va &= 0xffff'ffffu;
        else if (x.addr_size == 2)
            *va &= 0xffffu;
    }
    if (!va || *va < image_base)
        return {};
    return *va - image_base;
}

[[nodiscard]] std::optional<Address> memory_operand(const cs_insn& insn, Address image_base) {
    const auto& x = insn.detail->x86;
    if (x.op_count != 2)
        return {};
    for (const auto& op : {x.operands[1], x.operands[0]})
        if (op.type == X86_OP_MEM)
            return x86_memory_rva(insn, op.mem, image_base);
    return {};
}

struct X86Load {
    x86_reg reg;
    Address va, slot;
};

void x86_operand(Transfer& row, const cs_insn& insn, csh handle, Address image_base) {
    const auto& x = insn.detail->x86;
    if (!x.op_count || (insn.id != X86_INS_CALL && insn.id != X86_INS_LCALL &&
                        insn.id != X86_INS_JMP && insn.id != X86_INS_LJMP))
        return;
    const auto name = [handle](x86_reg reg) {
        const auto* text = reg == X86_REG_INVALID ? nullptr : cs_reg_name(handle, reg);
        return text ? text : "";
    };
    const auto& operand = x.operands[0];
    if (operand.type == X86_OP_REG) {
        row.base_register = name(operand.reg);
        return;
    }
    if (operand.type != X86_OP_MEM)
        return;
    const auto& mem = operand.mem;
    row.base_register = name(mem.base);
    row.index_register = name(mem.index);
    row.displacement = mem.disp;
    row.slot = x86_memory_rva(insn, mem, image_base);
}

[[nodiscard]] Flow arm_flow(const cs_insn& insn) {
    const auto& a = insn.detail->arm;
    const bool conditional = a.cc != ARM_CC_AL && a.cc != ARM_CC_INVALID;
    const auto reg = [&](unsigned i, arm_reg r) {
        return i < a.op_count && a.operands[i].type == ARM_OP_REG &&
               a.operands[i].reg == static_cast<int>(r);
    };
    switch (insn.id) {
    case ARM_INS_BL:
    case ARM_INS_BLX:
    case ARM_INS_BLXNS:
        if (a.op_count && a.operands[0].type == ARM_OP_REG)
            return {"indirect_call", conditional ? "conditional_register" : "register"};
        return direct("direct_call", a, ARM_OP_IMM);
    case ARM_INS_B:
        return direct(conditional ? "conditional_jump" : "unknown_jump", a, ARM_OP_IMM);
    case ARM_INS_CBZ:
    case ARM_INS_CBNZ:
        return direct("conditional_jump", a, ARM_OP_IMM);
    case ARM_INS_BX:
    case ARM_INS_BXNS:
    case ARM_INS_BXJ:
        if (reg(0, ARM_REG_LR))
            return {"return", conditional ? "conditional_link_register" : "link_register"};
        return {conditional ? "conditional_jump" : "dispatch", "register"};
    case ARM_INS_TBB:
    case ARM_INS_TBH:
        return {"dispatch", "indexed_memory"};
    case ARM_INS_POP:
    case ARM_INS_LDM:
    case ARM_INS_LDMDA:
    case ARM_INS_LDMDB:
    case ARM_INS_LDMIB:
        for (unsigned i = 0; i < a.op_count; ++i) {
            if (reg(i, ARM_REG_PC)) {
                if (insn.id == ARM_INS_POP || reg(0, ARM_REG_SP))
                    return {"return", conditional ? "conditional_stack" : "stack"};
                return {"dispatch", "memory"};
            }
        }
        break;
    case ARM_INS_MOV:
        if (reg(0, ARM_REG_PC) && reg(1, ARM_REG_LR))
            return {"return", conditional ? "conditional_link_register" : "link_register"};
        break;
    default:
        break;
    }
    if (reg(0, ARM_REG_PC) && (a.operands[0].access & CS_AC_WRITE) != 0)
        return {conditional ? "conditional_jump" : "dispatch", "pc_write"};
    return {};
}

[[nodiscard]] Flow arm64_flow(const cs_insn& insn) {
    const auto& a = insn.detail->arm64;
    switch (insn.id) {
    case ARM64_INS_BL:
        return direct("direct_call", a, ARM64_OP_IMM);
    case ARM64_INS_BLR:
    case ARM64_INS_BLRAA:
    case ARM64_INS_BLRAAZ:
    case ARM64_INS_BLRAB:
    case ARM64_INS_BLRABZ:
        return {"indirect_call", "register"};
    case ARM64_INS_BR:
    case ARM64_INS_BRAA:
    case ARM64_INS_BRAAZ:
    case ARM64_INS_BRAB:
    case ARM64_INS_BRABZ:
        return {"dispatch", "register"};
    case ARM64_INS_B:
        if (a.cc == ARM64_CC_AL || a.cc == ARM64_CC_INVALID || a.cc == ARM64_CC_NV)
            return direct("unknown_jump", a, ARM64_OP_IMM);
        [[fallthrough]];
    case ARM64_INS_BC:
    case ARM64_INS_CBZ:
    case ARM64_INS_CBNZ:
    case ARM64_INS_TBZ:
    case ARM64_INS_TBNZ:
        return direct("conditional_jump", a, ARM64_OP_IMM);
    case ARM64_INS_RET:
    case ARM64_INS_RETAA:
    case ARM64_INS_RETAB:
        return {"return", "register"};
    case ARM64_INS_ERET:
    case ARM64_INS_ERETAA:
    case ARM64_INS_ERETAB:
        return {"return", "system"};
    default:
        return {};
    }
}

[[nodiscard]] Flow mips_flow(const cs_insn& insn) {
    const auto& m = insn.detail->mips;
    switch (insn.id) {
    case MIPS_INS_JAL:
    case MIPS_INS_JALX:
    case MIPS_INS_BAL:
    case MIPS_INS_BGEZAL:
    case MIPS_INS_BGEZALL:
    case MIPS_INS_BLTZAL:
    case MIPS_INS_BLTZALL:
        return direct("direct_call", m, MIPS_OP_IMM);
    case MIPS_INS_JALR:
    case MIPS_INS_JALR_HB:
        if (m.op_count < 2 || m.operands[0].type != MIPS_OP_REG ||
            m.operands[0].reg != MIPS_REG_ZERO)
            return {"indirect_call", "register"};
        [[fallthrough]];
    case MIPS_INS_JR:
    case MIPS_INS_JR_HB:
        if (m.op_count && m.operands[m.op_count - 1].type == MIPS_OP_REG &&
            m.operands[m.op_count - 1].reg == MIPS_REG_RA)
            return {"return", "link_register"};
        return {"dispatch", "register"};
    case MIPS_INS_J:
    case MIPS_INS_B:
        return direct("unknown_jump", m, MIPS_OP_IMM);
    case MIPS_INS_ERET:
        return {"return", "system"};
    default:
        return {};
    }
}

[[nodiscard]] Flow ppc_flow(const cs_insn& insn, Endianness endian) {
    if (insn.size != 4)
        return {};
    // Aliases can omit operands or disagree with Capstone's generic call group.
    std::uint32_t word{};
    std::memcpy(&word, insn.bytes, sizeof(word));
    if ((endian == Endianness::Big) != (std::endian::native == std::endian::big))
        word = std::byteswap(word);
    const auto opcode = word >> 26;
    const bool link = (word & 1u) != 0;
    const bool conditional = opcode != 18 && ((word >> 21) & 0x14u) != 0x14u;
    if (opcode == 16 || opcode == 18) {
        const auto kind = link ? "direct_call" : conditional ? "conditional_jump" : "unknown_jump";
        return direct(kind, insn.detail->ppc, PPC_OP_IMM);
    }
    const auto xo = (word >> 1) & 0x3ffu;
    if (opcode == 19 && (xo == 16 || xo == 528 || xo == 560)) {
        if (link)
            return {"indirect_call", conditional ? "conditional_register" : "register"};
        if (xo == 16)
            return {"return", conditional ? "conditional_link_register" : "link_register"};
        return {conditional ? "conditional_jump" : "dispatch", "register"};
    }
    return {};
}

[[nodiscard]] Flow riscv_flow(const cs_insn& insn, AddressWidth width) {
    // JAL/JALR aliases omit rd and sometimes rs1. Use the encoded registers.
    const auto rd = (insn.bytes[0] >> 7) | ((insn.bytes[1] & 0x0fu) << 1);
    const auto relative = [&](std::string_view kind) {
        auto flow = direct(kind, insn.detail->riscv, RISCV_OP_IMM);
        if (flow.target) {
            flow.target = checked_apply_signed_displacement(
                insn.address, static_cast<std::int64_t>(*flow.target), width);
            if (!flow.target)
                flow.resolution = "target_overflow";
        }
        return flow;
    };
    switch (insn.id) {
    case RISCV_INS_JAL:
        return relative(rd == 0 ? "unknown_jump" : "direct_call");
    case RISCV_INS_C_JAL:
        return relative("direct_call");
    case RISCV_INS_C_J:
        return relative("unknown_jump");
    case RISCV_INS_JALR: {
        if (rd != 0)
            return {"indirect_call", "register"};
        const auto rs1 = (insn.bytes[1] >> 7) | ((insn.bytes[2] & 0x0fu) << 1);
        if ((rs1 == 1 || rs1 == 5) && (insn.bytes[2] >> 4) == 0 && insn.bytes[3] == 0)
            return {"return", "link_register"};
        return {"dispatch", "register"};
    }
    case RISCV_INS_C_JALR:
        return {"indirect_call", "register"};
    case RISCV_INS_C_JR:
        if (rd == 1 || rd == 5)
            return {"return", "link_register"};
        return {"dispatch", "register"};
    case RISCV_INS_C_BEQZ:
    case RISCV_INS_C_BNEZ:
    case RISCV_INS_BEQ:
    case RISCV_INS_BNE:
    case RISCV_INS_BLT:
    case RISCV_INS_BLTU:
    case RISCV_INS_BGE:
    case RISCV_INS_BGEU:
        return relative("conditional_jump");
    case RISCV_INS_MRET:
    case RISCV_INS_SRET:
    case RISCV_INS_URET:
        return {"return", "system"};
    default:
        return {};
    }
}

[[nodiscard]] Flow classify(const cs_insn& insn, cs_arch arch, TargetLayout layout) {
    Flow flow;
    switch (arch) {
    case CS_ARCH_X86:
        flow = x86_flow(insn);
        break;
    case CS_ARCH_ARM:
        flow = arm_flow(insn);
        break;
    case CS_ARCH_ARM64:
        flow = arm64_flow(insn);
        break;
    case CS_ARCH_MIPS:
        flow = mips_flow(insn);
        break;
    case CS_ARCH_PPC:
        flow = ppc_flow(insn, layout.endianness);
        break;
    case CS_ARCH_RISCV:
        flow = riscv_flow(insn, layout.address_width);
        break;
    default:
        break;
    }
    const auto& detail = *insn.detail;
    if (flow.kind.empty()) {
        for (unsigned i = 0; i < detail.groups_count; ++i) {
            switch (detail.groups[i]) {
            case CS_GRP_RET:
            case CS_GRP_IRET:
                return {"return", "implicit"};
            case CS_GRP_INT:
                return {"unknown", "system"};
            case CS_GRP_JUMP:
            case CS_GRP_BRANCH_RELATIVE:
                if (arch == CS_ARCH_X86)
                    flow = direct("conditional_jump", detail.x86, X86_OP_IMM);
                else if (arch == CS_ARCH_MIPS)
                    flow = direct("conditional_jump", detail.mips, MIPS_OP_IMM);
                else
                    flow = {"unknown", "unclassified"};
                break;
            case CS_GRP_CALL:
                return {"unknown", "unclassified"};
            default:
                break;
            }
        }
    }
    if (flow.target && !layout.is_64bit())
        *flow.target &= 0xffff'ffffu;
    return flow;
}

[[nodiscard]] Transfer transfer_row(Flow flow, const cs_insn& insn, csh handle, TargetLayout layout,
                                    Address base) {
    if (flow.target) {
        const auto next = insn.address + insn.size;
        if (layout.architecture == Architecture::X86_64 &&
            std::max(next, *flow.target) - std::min(next, *flow.target) > 0x8000'0000u) {
            // A near x64 branch has at most a signed 32-bit displacement.
            flow.target.reset();
            flow.resolution = "target_overflow";
        } else if (*flow.target < base) {
            flow.target.reset();
            flow.resolution = "below_image_base";
        } else {
            *flow.target -= base;
        }
    }
    Transfer row{insn.address - base, flow.target, std::string(flow.kind),
                 std::string(flow.resolution), insn.mnemonic};
    row.instruction_size = insn.size;
    if (layout.architecture == Architecture::X86 || layout.architecture == Architecture::X86_64)
        x86_operand(row, insn, handle, base);
    return row;
}

// An ELF mapping symbol changes the instruction set (or starts a literal pool)
// until the next mark in the same section. Conflicting marks cannot select a mode.
[[nodiscard]] std::map<Address, char> arm_markers(const IBinaryImage& image) {
    std::map<Address, char> markers;
    const bool arm = image.architecture() == Architecture::ARM;
    if (!arm && image.architecture() != Architecture::ARM64)
        return markers;
    for (const auto& sym : image.elf_symbols()) {
        const std::string_view name = sym.name;
        if (name.size() < 2 || name[0] != '$' || (name.size() > 2 && name[2] != '.'))
            continue;
        const auto mode = name[1];
        if (mode != 'd' && !(arm ? mode == 'a' || mode == 't' : mode == 'x'))
            continue;
        const auto [it, inserted] = markers.try_emplace(sym.value, mode);
        if (!inserted && it->second != mode)
            it->second = '?';
    }
    return markers;
}

[[nodiscard]] std::optional<Address> range_end(const IBinaryImage& image, Address va,
                                               Address size) {
    const auto end = checked_add_u64(va, size);
    if (!end || va < image.image_base() || (!image.is_64bit() && *end > 0x1'0000'0000ULL))
        return {};
    return end;
}

struct SectionEnds {
    Address backed, present;
};

[[nodiscard]] SectionEnds section_ends(const Section& section, Address end, Address file_size) {
    const auto va = section.virtual_address;
    const auto available = section.file_offset < file_size ? file_size - section.file_offset : 0;
    const auto backed = va + std::min(end - va, section.file_size);
    return {backed, va + std::min(backed - va, available)};
}

struct Region {
    const Section* section;
    Extent rva;
    std::string_view reason;
};
constexpr Address batch_bytes = 32u << 10;

struct Scanner {
    const IBinaryImage& image;
    std::span<const std::uint8_t> bytes;
    const BodyIndex& bodies;
    const Emit& emit;
    const Gap& gap;
    const ProcessedRange& processed_range;
    const Use& use;
    const Pointer& pointer;
    const CallBounds& bounds;
    Scope scope;
    // The survey pass fills paths and reports nothing.
    CodePaths* paths{};
    bool survey{};
    const Address base = image.image_base();
    const TargetLayout layout = TargetLayout::from_image(image);
    const std::map<Address, char> markers = arm_markers(image);
    ScanStats stats{};
    Extent pending{};
    DetailedDecoder engine{};
    viewer::ScopedCsInsn scratch{};
    std::vector<Address>* cuts{};

    void flush_processed() {
        if (pending.start < pending.end && processed_range)
            processed_range(pending.start - base, pending.end - base);
        pending = {};
    }

    void decoded(Address begin, Address end) {
        if (survey)
            return;
        append({begin, end});
        stats.processed += end - begin;
        ++stats.instructions;
    }

    void skip_rva(Address begin, Address end, std::string_view reason) {
        if (begin < end && !survey) {
            flush_processed();
            stats.unread += end - begin;
            gap(begin, end, reason);
        }
    }

    void skip(Address begin, Address end, std::string_view reason) {
        skip_rva(begin - base, end - base, reason);
    }

    [[nodiscard]] std::optional<X86Load> x86_data(const cs_insn& insn) const {
        const auto& x = insn.detail->x86;
        if (x.op_count != 2 || x.operands[0].size != layout.pointer_size())
            return {};
        const auto& dst = x.operands[0];
        const auto& src = x.operands[1];
        if (insn.id == X86_INS_LEA && use && dst.type == X86_OP_REG && src.type == X86_OP_MEM) {
            if (const auto rva = x86_memory_rva(insn, src.mem, base))
                use({insn.address - base, *rva, "lea"});
        } else if (insn.id == X86_INS_MOV || insn.id == X86_INS_MOVABS) {
            if (use && src.type == X86_OP_IMM && x.encoding.imm_size == layout.pointer_size()) {
                auto va = static_cast<Address>(src.imm);
                if (!layout.is_64bit())
                    va &= 0xffff'ffffu;
                if (va >= base)
                    use({insn.address - base, va - base, "mov_immediate"});
            } else if (dst.type == X86_OP_REG && src.type == X86_OP_MEM &&
                       src.mem.base == X86_REG_RIP && src.size == 8) {
                if (const auto slot = x86_memory_rva(insn, src.mem, base))
                    return X86Load{dst.reg, insn.address, *slot};
            }
        }
        return {};
    }

    void transfer(const cs_insn& insn, cs_arch arch, csh handle, Address clean_start,
                  const std::optional<X86Load>& load, X64OperandFlow* operands) const {
        const auto flow = classify(insn, arch, layout);
        if (flow.kind.empty())
            return;
        if (scope == Scope::functions && flow.kind != "direct_call" &&
            flow.kind != "indirect_call" && flow.kind != "unknown_jump" &&
            !(arch == CS_ARCH_X86 && insn.id == X86_INS_JMP && flow.kind == "dispatch" &&
              flow.resolution != "indexed_memory"))
            return;
        auto row = transfer_row(flow, insn, handle, layout, base);
        if (row.kind == "unknown_jump" && row.target)
            bodies.classify_jump(row, insn.size);
        if (arch == CS_ARCH_X86 && insn.id == X86_INS_JMP && row.kind == "dispatch" &&
            (row.resolution == "register" || row.resolution == "memory") &&
            bodies.is_body_end(row.site, row.site + insn.size, clean_start - base))
            row.kind = "indirect_tail_candidate";
        if (arch == CS_ARCH_X86) {
            const auto& x = insn.detail->x86;
            if (load && insn.id == X86_INS_CALL && x.op_count == 1 &&
                x.operands[0].type == X86_OP_REG && x.operands[0].reg == load->reg) {
                const auto entry = image.entry_point();
                const auto end = insn.address + insn.size;
                if ((entry <= load->va || entry >= end) &&
                    !bodies.crosses_entry(load->va - base, end - base))
                    row.loaded_slot = load->slot;
            }
            if (operands && x.op_count == 1 &&
                (flow.kind == "indirect_call" || flow.kind == "dispatch" ||
                 flow.kind == "direct_call" || row.kind == "tail_candidate")) {
                auto op = operands->operand(insn, row, bounds);
                if (flow.kind == "indirect_call" || flow.kind == "dispatch" || op.receiver_entry)
                    row.operand = op;
            }
        }
        if (scope == Scope::functions &&
            (row.kind == "intra_body_jump" ||
             (row.kind == "dispatch" && !row.slot && !(row.operand && row.operand->slot_offset))))
            return;
        emit(row);
    }

    // Values carried by a backedge arrive after the header was reported. Walk the
    // run once without reporting to collect them.
    Result<void> refine(Address start, std::span<const std::uint8_t> code, bool enters,
                        X64OperandFlow::Backs& backs) {
        const auto handle = engine.handle.get();
        if (!scratch)
            scratch.reset(cs_malloc(handle), 1);
        if (!scratch)
            return make_error("Capstone instruction allocation failed");
        const std::function<void(const PointerFact&)> silent;
        X64OperandFlow flow(image, silent, *paths, nullptr, &backs);
        const auto* data = code.data();
        auto remaining = code.size();
        auto pc = start;
        for (bool first = true; remaining; first = false) {
            if (!cs_disasm_iter(handle, &data, &remaining, &pc, scratch.get()))
                return cs_errno(handle) == CS_ERR_OK
                           ? Result<void>{}
                           : make_error("Capstone transfer decoder failed");
            const auto& insn = scratch[0];
            if (!insn.detail || !insn.size)
                return make_error("Incomplete Capstone instruction detail");
            const auto site = insn.address - base, next = pc - base;
            flow.begin(site, next, first && enters, first);
            if (const auto loops = paths->loops(site, next); !loops.empty())
                flow.loop_header(site, loops, bounds);
            flow.step(insn, memory_operand(insn, base), bounds);
        }
        return {};
    }

    Result<void> decode(Address start, std::span<const std::uint8_t> code, bool thumb) {
        const auto decoder = decoder_for(image, thumb);
        const auto ready = decoder ? engine.prepare(*decoder) : Result<bool>{false};
        if (!ready)
            return std::unexpected(ready.error());
        if (!*ready) {
            skip(start, start + code.size(), "unsupported_isa");
            return {};
        }
        const auto& handle = engine.handle;
        const auto& insn = engine.insn;
        const auto misalignment = start % decoder->alignment;
        if (misalignment) {
            const auto n = std::min<Address>(decoder->alignment - misalignment, code.size());
            skip(start, start + n, "misaligned_code");
            code = code.subspan(static_cast<std::size_t>(n));
            start += n;
        }
        auto pc = start;
        auto decoded_end = start;
        auto clean_start = start;
        const auto* data = code.data();
        auto remaining = code.size();
        std::optional<X86Load> load;
        std::optional<X64OperandFlow> operands;
        const bool x64 = image.architecture() == Architecture::X86_64;
        X64OperandFlow::Backs backs;
        if (paths && !survey)
            operands.emplace(image, pointer, *paths, &backs);
        bool fresh = true;
        auto entries = bodies.starting_at_or_after(start - base);
        Address previous_end{};
        std::set<Address> ends;
        while (remaining) {
            if (!cs_disasm_iter(handle.get(), &data, &remaining, &pc, insn.get())) {
                if (cs_errno(handle.get()) != CS_ERR_OK)
                    return make_error("Capstone transfer decoder failed");
                const auto n = std::min(remaining, decoder->alignment);
                data += n;
                pc += n;
                remaining -= n;
                clean_start = pc;
                continue;
            }
            if (!insn[0].detail || !insn[0].size)
                return make_error("Incomplete Capstone instruction detail");
            if (!insn[0].id) {
                clean_start = pc;
                continue;
            }
            if (x64) {
                const auto site = insn[0].address - base;
                bool entry = false;
                const auto next = pc - base;
                bool crossed = !entries.empty() && entries.front().start < site;
                const bool separate = previous_end <= site && !crossed;
                while (!entries.empty() && entries.front().start <= site) {
                    entry |= entries.front().start == site;
                    previous_end = std::max(previous_end, entries.front().end);
                    if (entries.front().end < start - base + code.size())
                        ends.insert(entries.front().end);
                    entries = entries.subspan(1);
                }
                // The section/union can outlive an inner extent. Do not carry
                // its entry registers or an adjacent MOV past the exclusive end.
                while (!ends.empty() && *ends.begin() <= site) {
                    crossed = true;
                    ends.erase(ends.begin());
                }
                const bool straddles = (!entries.empty() && entries.front().start < next) ||
                                       (!ends.empty() && *ends.begin() < next);
                if (crossed || straddles)
                    load.reset();
                if (paths) {
                    const bool at_entry = insn[0].address == image.entry_point();
                    const bool process_entry = at_entry && image.format() == Format::ELF;
                    const bool fragment = entry && paths->fragment(site);
                    const bool enters =
                        (entry || at_entry) && !process_entry && !straddles && !fragment;
                    const bool interrupted = process_entry || crossed || straddles || fragment ||
                                             fresh || decoded_end != insn[0].address;
                    fresh = false;
                    if (survey) {
                        // Audit may split only at a decoded entry where no body
                        // spans the cut. In particular, never split an instruction.
                        if (cuts && enters && separate && cuts->size() < 65536 &&
                            site - (cuts->empty() ? start - base : cuts->back()) >= batch_bytes)
                            cuts->push_back(site);
                        paths->visit(insn[0], site, enters || interrupted);
                        decoded_end = pc;
                        continue;
                    }
                    if (enters || interrupted) {
                        backs.clear();
                        if (const auto run = paths->looping(site)) {
                            const auto at = static_cast<std::size_t>(insn[0].address - start);
                            const auto size = std::min<Address>(run->end - site, code.size() - at);
                            if (auto result =
                                    refine(insn[0].address,
                                           code.subspan(at, static_cast<std::size_t>(size)), enters,
                                           backs);
                                !result)
                                return result;
                        }
                    }
                    operands->begin(site, next, enters, interrupted);
                    if (const auto loops = paths->loops(site, next); !loops.empty()) {
                        operands->loop_header(site, loops, bounds);
                        load.reset();
                    }
                }
            }
            if (survey) {
                decoded_end = pc;
                continue;
            }
            if (decoded_end != insn[0].address) {
                load.reset();
                skip(decoded_end, insn[0].address, "undecodable");
            }
            decoded_end = pc;
            decoded(insn[0].address, pc);
            // A register jump can be the end of an indexed table lookup. Do not promote
            // it to an indirect tail if any indexed addressing occurred in its body.
            if (decoder->arch == CS_ARCH_X86) {
                const auto& x = insn[0].detail->x86;
                for (unsigned i = 0; i < x.op_count; ++i) {
                    const auto& op = x.operands[i];
                    if (op.type == X86_OP_MEM && op.mem.index != X86_REG_INVALID)
                        clean_start = pc;
                }
            } else if (decoder->arch == CS_ARCH_ARM && insn[0].id == ARM_INS_IT) {
                // Capstone's iterative API retains Thumb IT state on the handle.
                engine.reusable_mode.reset();
            }
            transfer(insn[0], decoder->arch, handle.get(), clean_start, load,
                     operands ? &*operands : nullptr);
            if (operands)
                operands->step(insn[0], memory_operand(insn[0], base), bounds);
            // Keep just this instruction, never propagating across even a NOP or a control.
            if (decoder->arch == CS_ARCH_X86)
                load = x86_data(insn[0]);
        }
        skip(decoded_end, pc, "undecodable");
        return {};
    }

    Result<void> region(const Section& section, Address start, Address end) {
        const auto va = section.virtual_address;
        const auto [backed, present] = section_ends(section, end, bytes.size());
        const auto* pe = image.pe_header();
        const bool default_thumb = image.architecture() == Architecture::ARM &&
                                   ((image.entry_point() & 1) || (pe && pe->machine == 0x1c4));
        while (start < present) {
            const auto next = markers.upper_bound(start);
            const auto stop = next == markers.end() ? present : std::min(present, next->first);
            char mode = default_thumb ? 't' : 'a';
            if (next != markers.begin() && std::prev(next)->first >= va)
                mode = std::prev(next)->second;
            if (mode == 'd' || mode == '?') {
                skip(start, stop, mode == 'd' ? "mapped_data" : "ambiguous_mode");
            } else {
                const auto offset = static_cast<std::size_t>(section.file_offset + (start - va));
                const auto code = bytes.subspan(offset, static_cast<std::size_t>(stop - start));
                if (auto result = decode(start, code, mode == 't'); !result)
                    return result;
            }
            start = stop;
        }
        skip(start, backed, "truncated");
        skip(std::max(start, backed), end, "not_file_backed");
        return {};
    }

    Result<void> visit(const Region& part) {
        if (part.section)
            return region(*part.section, base + part.rva.start, base + part.rva.end);
        skip_rva(part.rva.start, part.rva.end, part.reason);
        return {};
    }

    // The decoder and operand flow belong to a single batch. Only ordered
    // callbacks touch the parent scanner and the collector's evidence counters.
    void batch(std::span<const Region> parts, OrderedStream& stream) {
        const Emit row = [&](const Transfer& t) { stream.send([this, t] { emit(t); }); };
        const Gap loss = [&](Address a, Address b, std::string_view reason) {
            stream.send([this, a, b, reason] { skip_rva(a, b, reason); });
        };
        const ProcessedRange range = [&](Address a, Address b) {
            stream.send([this, a, b] {
                append({base + a, base + b});
                flush_processed();
            });
        };
        Use address;
        if (use)
            address = [&](const CodeAddressUse& u) { stream.send([this, u] { use(u); }); };
        Pointer fact;
        if (pointer)
            fact = [&](const PointerFact& p) { stream.send([this, p] { pointer(p); }); };
        Scanner local{image, bytes, bodies, row, loss, range, address, fact, bounds, scope, paths};
        stream.send([this, start = parts.front().rva.start] {
            if (pending.end != base + start)
                flush_processed();
        });
        for (const auto& part : parts) {
            if (auto status = local.visit(part); !status) {
                stream.send([error = std::move(status.error())] { throw DecodeError{error}; });
                return;
            }
        }
        stream.send([this, tail = local.pending, processed = local.stats.processed,
                     instructions = local.stats.instructions] {
            if (tail.start < tail.end)
                append(tail);
            stats.processed += processed;
            stats.instructions += instructions;
        });
    }

    // A processed interval can span multiple adjacent batches.
    void append(Extent part) {
        if (pending.end != part.start) {
            flush_processed();
            pending.start = part.start;
        }
        pending.end = part.end;
    }

    struct DecodeError {
        Error error;
    };
};

Result<ScanStats> scan(const IBinaryImage& image, std::span<const std::uint8_t> image_bytes,
                       std::span<const Extent> sorted, const Emit& emit, const Gap& gap,
                       const ProcessedRange& processed_range, const Use& use,
                       const Pointer& pointer, const CallBounds& bounds, const ControlHints& hints,
                       Scope scope, unsigned workers) {
    if (!emit || !gap)
        return make_error("Missing transfer scan callback");
    if (!std::ranges::is_sorted(sorted, {}, &Extent::start) ||
        std::ranges::any_of(sorted, [](const Extent& r) { return r.start >= r.end; }))
        return make_error("Expected nonempty body extents ordered by starting RVA");
    if (scope == Scope::functions && sorted.empty())
        return ScanStats{};

    struct Boundary {
        Address va;
        const Section* section{};
        int present{}, truncated{};
    };
    std::vector<Boundary> boundaries;
    for (const auto& section : image.sections()) {
        if (!section.executable)
            continue;
        const auto size = section.virtual_size || image.format() == Format::PE
                              ? section.virtual_size
                              : section.file_size;
        if (!size)
            continue;
        const auto end = range_end(image, section.virtual_address, size);
        if (!end)
            return make_error("Executable section address range cannot be represented");
        boundaries.push_back({section.virtual_address, &section});
        boundaries.push_back({*end, &section});
    }
    if (image.format() == Format::ELF) {
        constexpr std::uint32_t pt_load = 1;
        for (const auto& segment : image.segments()) {
            if (segment.type != pt_load || !segment.executable || !segment.file_size)
                continue;
            const auto va = segment.virtual_address;
            const auto end = range_end(image, va, segment.file_size);
            if (!end || segment.file_size > segment.virtual_size)
                return make_error("Invalid executable ELF load range");
            const auto available = segment.file_offset < image_bytes.size()
                                       ? image_bytes.size() - segment.file_offset
                                       : 0;
            const auto present_end = va + std::min(segment.file_size, available);
            if (va < present_end) {
                boundaries.push_back({va, nullptr, 1, 0});
                boundaries.push_back({present_end, nullptr, -1, 0});
            }
            if (present_end < *end) {
                boundaries.push_back({present_end, nullptr, 0, 1});
                boundaries.push_back({*end, nullptr, 0, -1});
            }
        }
    }
    if (boundaries.empty() && scope == Scope::image) {
        gap(0, 0, "no_executable_sections");
        return ScanStats{};
    }

    // A segment boundary inside a section must not split an instruction. Only flush
    // when the effective section or the reason for an uncovered interval changes.
    std::ranges::sort(boundaries, {}, &Boundary::va);
    const BodyIndex bodies(sorted, scope);
    std::optional<CodePaths> paths;
    if (const auto abi = x64_abi(image); abi != X64Abi::unsupported)
        paths.emplace(image, image_bytes, abi == X64Abi::sysv, sorted, hints, [&](Address rva) {
            return (bodies.starts_at(rva) && !hints.fragments.contains(rva)) ||
                   (image.entry_point() >= image.image_base() &&
                    image.entry_point() - image.image_base() == rva);
        });
    Scanner scanner{image,
                    image_bytes,
                    bodies,
                    emit,
                    gap,
                    processed_range,
                    use,
                    pointer,
                    bounds,
                    scope,
                    paths ? &*paths : nullptr};
    std::set<const Section*> active;
    std::ptrdiff_t present{}, truncated{};
    struct Source {
        const Section* section{};
        std::string_view reason{};
        bool operator==(const Source&) const = default;
    };
    const auto source = [&]() -> Source {
        if (active.size() == 1)
            return {*active.begin()};
        if (active.size() > 1)
            return {nullptr, "overlapping_sections"};
        if (present)
            return {nullptr, "uncovered_executable_segment"};
        if (truncated)
            return {nullptr, "truncated"};
        return {};
    };
    Source current;
    const bool parallel =
        workers > 1 &&
        (paths || (scope == Scope::functions && image.architecture() == Architecture::X86));
    std::vector<Address> cuts;
    if (parallel && scope == Scope::image)
        scanner.cuts = &cuts;
    std::vector<Region> window;
    const auto drain = [&]() -> Result<void> {
        if (window.empty())
            return {};
        std::vector<std::size_t> offsets{0};
        Address size{};
        for (std::size_t i = 0; i < window.size(); ++i) {
            if (size >= batch_bytes || i - offsets.back() >= 512) {
                offsets.push_back(i);
                size = 0;
            }
            size += window[i].rva.end - window[i].rva.start;
        }
        offsets.push_back(window.size());
        try {
            OrderedStream::run(
                offsets.size() - 1, std::min(workers, 16u),
                [&](std::size_t i, OrderedStream& stream) {
                    scanner.batch(
                        std::span(window).subspan(offsets[i], offsets[i + 1] - offsets[i]), stream);
                });
        } catch (const Scanner::DecodeError& error) {
            return std::unexpected(error.error);
        }
        window.clear();
        return {};
    };
    std::size_t cut{};
    const auto visit = [&](Extent rva) -> Result<void> {
        if (!current.section && current.reason.empty() && scope == Scope::image)
            return {};
        const auto reason = current.reason.empty() ? "unmapped" : current.reason;
        if (!parallel || scanner.survey)
            return scanner.visit({current.section, rva, reason});
        while (rva.start < rva.end) {
            while (cut < cuts.size() && cuts[cut] <= rva.start)
                ++cut;
            const auto stop = cut == cuts.size() ? rva.end : std::min(rva.end, cuts[cut]);
            window.push_back({current.section, {rva.start, stop}, reason});
            if (window.size() >= 16384)
                if (auto result = drain(); !result)
                    return result;
            rva.start = stop;
        }
        return {};
    };
    const auto walk = [&]() -> Result<void> {
        active.clear();
        present = truncated = 0;
        current = {};
        RequestedRanges requested{sorted};
        Address start{};
        for (auto it = boundaries.begin(); it != boundaries.end();) {
            const auto end = it->va;
            do {
                if (const auto* section = it->section) {
                    if (end == section->virtual_address)
                        active.insert(section);
                    else
                        active.erase(section);
                }
                present += it->present;
                truncated += it->truncated;
                ++it;
            } while (it != boundaries.end() && it->va == end);
            const auto next = source();
            if (next == current)
                continue;
            const auto stop = end - scanner.base;
            if (scope == Scope::image) {
                if (auto result = visit({start, stop}); !result)
                    return std::unexpected(result.error());
            } else {
                while (const auto range = requested.take_before(stop)) {
                    if (auto result = visit(*range); !result)
                        return std::unexpected(result.error());
                }
            }
            current = next;
            start = stop;
        }
        if (scope == Scope::functions) {
            current = {};
            while (const auto range = requested.take_before(std::numeric_limits<Address>::max()))
                if (auto result = visit(*range); !result)
                    return result;
        }
        return drain();
    };
    if (paths) {
        scanner.survey = true;
        if (auto result = walk(); !result)
            return std::unexpected(result.error());
        paths->finish();
        scanner.survey = false;
    }
    if (auto result = walk(); !result)
        return std::unexpected(result.error());
    scanner.flush_processed();
    if (paths) {
        const auto open = paths->open_runs();
        scanner.stats.open.assign(open.begin(), open.end());
    }
    return scanner.stats;
}

} // namespace

Result<ScanStats> scan_transfers(const IBinaryImage& image,
                                 std::span<const std::uint8_t> image_bytes,
                                 std::span<const Extent> sorted, const Emit& emit, const Gap& gap,
                                 const ProcessedRange& processed_range, const Use& use,
                                 const Pointer& pointer, const CallBounds& bounds,
                                 const ControlHints& hints, unsigned workers) {
    return scan(image, image_bytes, sorted, emit, gap, processed_range, use, pointer, bounds, hints,
                Scope::image, workers);
}

Result<ScanStats> scan_function_transfers(const IBinaryImage& image,
                                          std::span<const std::uint8_t> image_bytes,
                                          std::span<const Extent> sorted, const Emit& emit,
                                          const Gap& gap, const ProcessedRange& processed_range,
                                          const Use& use, const Pointer& pointer,
                                          const CallBounds& bounds, const ControlHints& hints,
                                          unsigned workers) {
    return scan(image, image_bytes, sorted, emit, gap, processed_range, use, pointer, bounds, hints,
                Scope::functions, workers);
}

Result<std::optional<Transfer>> decode_jump_stub(const IBinaryImage& image,
                                                 std::span<const std::uint8_t> image_bytes,
                                                 Address rva) {
    const auto decoder = decoder_for(image, false);
    const auto va = checked_add_u64(image.image_base(), rva);
    if (!decoder || decoder->arch != CS_ARCH_X86 || !va)
        return {};

    // A competing mapping may start inside the instruction, not only at its first byte.
    const Section* mapped = nullptr;
    auto stop = std::numeric_limits<Address>::max();
    for (const auto& section : image.sections()) {
        const auto size = section.virtual_size || image.format() == Format::PE
                              ? section.virtual_size
                              : section.file_size;
        if (!section.executable || !size)
            continue;
        const auto start = section.virtual_address;
        if (start > *va) {
            stop = std::min(stop, start);
        } else if (*va - start < size) {
            const auto end = range_end(image, start, size);
            if (mapped || !end)
                return {};
            mapped = &section;
            stop = std::min(stop, *end);
        }
    }
    if (!mapped)
        return {};
    const auto present = section_ends(*mapped, stop, image_bytes.size()).present;
    if (*va >= present)
        return {};

    DetailedDecoder engine;
    const auto ready = engine.prepare(*decoder);
    if (!ready)
        return std::unexpected(ready.error());
    if (!*ready)
        return {};
    const auto offset = mapped->file_offset + (*va - mapped->virtual_address);
    const auto* data = image_bytes.data() + static_cast<std::size_t>(offset);
    auto remaining = static_cast<std::size_t>(present - *va);
    auto pc = *va;
    if (!cs_disasm_iter(engine.handle.get(), &data, &remaining, &pc, engine.insn.get())) {
        if (cs_errno(engine.handle.get()) != CS_ERR_OK)
            return make_error("Capstone transfer decoder failed");
        return {};
    }
    const auto& insn = engine.insn[0];
    if (!insn.detail || !insn.size)
        return make_error("Incomplete Capstone instruction detail");
    const auto layout = TargetLayout::from_image(image);
    const auto& x = insn.detail->x86;
    if (insn.id != X86_INS_JMP || x.op_count != 1 || x.operands[0].size != layout.pointer_size())
        return {};
    auto row = transfer_row(classify(insn, CS_ARCH_X86, layout), insn, engine.handle.get(), layout,
                            image.image_base());
    if (row.target)
        row.resolution = "unowned";
    else if (!row.slot)
        return {};
    return row;
}

} // namespace peelf::index
