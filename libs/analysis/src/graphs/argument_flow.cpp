// SPDX-License-Identifier: BSD-2-Clause
#include <peelf/analysis/graphs/argument_flow.hpp>

#include <peelf/analysis/decode/disassembler.hpp>

#include <algorithm>
#include <format>
#include <map>
#include <utility>

namespace peelf::index {
namespace {
using Origin = ArgumentValue::Origin;
constexpr std::array inputs{X86_REG_RCX, X86_REG_RDX, X86_REG_R8, X86_REG_R9};

// Partial-register operations and implicit extensions are outside this model.
x86_reg full(x86_reg reg) {
    switch (reg) {
    case X86_REG_EAX:
        return X86_REG_RAX;
    case X86_REG_ECX:
        return X86_REG_RCX;
    case X86_REG_EDX:
        return X86_REG_RDX;
    case X86_REG_R8D:
        return X86_REG_R8;
    case X86_REG_R9D:
        return X86_REG_R9;
    case X86_REG_R10D:
        return X86_REG_R10;
    case X86_REG_R11D:
        return X86_REG_R11;
    case X86_REG_RAX:
    case X86_REG_RCX:
    case X86_REG_RDX:
    case X86_REG_R8:
    case X86_REG_R9:
    case X86_REG_R10:
    case X86_REG_R11:
        return reg;
    default:
        return X86_REG_INVALID;
    }
}

bool relative(const cs_x86_op& op, x86_reg base) {
    return op.type == X86_OP_MEM && op.mem.base == base && op.mem.index == X86_REG_INVALID &&
           op.mem.segment == X86_REG_INVALID;
}

struct Frame {
    std::int64_t rsp{};
    std::map<x86_reg, ArgumentValue> regs;
    std::map<std::int64_t, ArgumentValue> homes;

    std::optional<ArgumentValue> read(const cs_x86_op& op, std::uint64_t site) const {
        if (op.size != 4 && op.size != 8)
            return {};
        ArgumentValue value;
        if (op.type == X86_OP_IMM) {
            value.origin = Origin::integer;
            value.value = op.size == 4 ? static_cast<std::uint32_t>(op.imm)
                                       : static_cast<std::uint64_t>(op.imm);
            value.steps.push_back({site, "immediate", {}});
        } else if (op.type == X86_OP_REG && full(op.reg)) {
            const auto it = regs.find(full(op.reg));
            if (it != regs.end())
                value = it->second;
        } else if (relative(op, X86_REG_RSP)) {
            const auto slot = rsp + op.mem.disp;
            const auto it = homes.find(slot);
            if (it == homes.end())
                return {};
            value = it->second;
            value.steps.push_back({site, "reload", slot});
        } else {
            return {};
        }
        if (value.width && value.width != op.size)
            return {};
        value.width = op.size;
        return value;
    }

    bool copy(const cs_insn& insn) {
        const auto& x = insn.detail->x86;
        if (x.op_count != 2)
            return false;
        const auto& to = x.operands[0];
        const auto& from = x.operands[1];
        if (insn.id == X86_INS_SUB && to.type == X86_OP_REG && to.reg == X86_REG_RSP &&
            from.type == X86_OP_IMM && from.imm > 0 && from.imm <= 65536 && !rsp) {
            rsp = -from.imm;
            return true;
        }
        if (insn.id == X86_INS_LEA && to.type == X86_OP_REG && full(to.reg) && to.size == 8 &&
            relative(from, X86_REG_RIP)) {
            const auto target = static_cast<std::int64_t>(insn.address + insn.size) + from.mem.disp;
            if (!std::in_range<std::uint32_t>(target))
                return false;
            regs[full(to.reg)] = {Origin::address,
                                  static_cast<std::uint64_t>(target),
                                  8,
                                  {{insn.address, "rip_address", {}}}};
            return true;
        }
        if (insn.id != X86_INS_MOV || to.size != from.size)
            return false;
        auto value = read(from, insn.address);
        if (!value)
            return false;
        if (to.type == X86_OP_REG && full(to.reg)) {
            if (from.type == X86_OP_REG)
                value->steps.push_back({insn.address, "copy", {}});
            regs[full(to.reg)] = std::move(*value);
            return true;
        }
        if (!relative(to, X86_REG_RSP))
            return false;
        const auto slot = rsp + to.mem.disp;
        if (slot < rsp || slot + to.size > 40 || (slot < 8 && slot + to.size > 0))
            return false;
        for (const auto& [offset, existing] : homes)
            if (offset < slot + to.size && slot < offset + existing.width &&
                (offset != slot || existing.width != to.size))
                return false;
        value->steps.push_back({insn.address, homes.contains(slot) ? "overwrite" : "store", slot});
        homes[slot] = std::move(*value);
        return true;
    }
};
} // namespace

Result<CallPrefix> x64_call_prefix(std::span<const std::uint8_t> code, std::uint64_t entry,
                                   std::span<const unsigned> widths) {
    if (entry > UINT32_MAX || code.size() > UINT32_MAX - entry || widths.size() > inputs.size())
        return make_error("Invalid x64 procedure or parameter count");
    Frame state;
    for (std::size_t i = 0; i < widths.size(); ++i) {
        if (widths[i] != 4 && widths[i] != 8)
            return make_error("Expected 32-bit or 64-bit integer-class parameters");
        state.regs[inputs[i]] = {Origin::parameter, i, widths[i], {}};
    }
    viewer::ScopedCsHandle handle;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, handle.put()) != CS_ERR_OK ||
        cs_option(handle.get(), CS_OPT_DETAIL, CS_OPT_ON) != CS_ERR_OK)
        return make_error("Cannot initialize x64 instruction decoder");
    const viewer::ScopedCsInsn insn(cs_malloc(handle.get()), 1);
    if (!insn)
        return make_error("Cannot allocate x64 instruction record");
    auto pc = entry;
    auto remaining = code.size();
    const auto* bytes = code.data();
    for (unsigned count = 0; count < 128; ++count) {
        if (!remaining || !cs_disasm_iter(handle.get(), &bytes, &remaining, &pc, insn.get()) ||
            !insn[0].detail)
            return make_error(
                std::format("Missing call or undecodable instruction at {:016x}", pc));
        const auto& inst = insn[0];
        const auto& x = inst.detail->x86;
        if (inst.id == X86_INS_NOP || inst.id == X86_INS_ENDBR64)
            continue;
        if (x.addr_size != 8 || x.prefix[0] || x.prefix[1] || x.prefix[2] || x.prefix[3])
            return make_error(std::format("Unsupported x64 prefix at {:016x}", inst.address));
        if (inst.id == X86_INS_CALL && x.op_count == 1) {
            CallPrefix result;
            result.site = inst.address;
            result.next = pc;
            result.frame = static_cast<std::uint64_t>(-state.rsp);
            const auto& op = x.operands[0];
            if (op.type == X86_OP_IMM && std::in_range<std::uint32_t>(op.imm))
                result.direct = static_cast<std::uint64_t>(op.imm);
            else if (auto value = state.read(op, inst.address);
                     value && op.type != X86_OP_IMM && value->width == 8)
                result.operand = std::move(*value);
            else
                return make_error(std::format("Unsupported call operand at {:016x}", inst.address));
            for (std::size_t i = 0; i < inputs.size(); ++i)
                result.arguments[i] = std::move(state.regs[inputs[i]]);
            return result;
        }
        if (!state.copy(inst))
            return make_error(std::format(
                "Unsupported instruction, branch or ambiguous alias at {:016x}", inst.address));
    }
    return make_error("128-instruction prefix limit reached");
}
} // namespace peelf::index
