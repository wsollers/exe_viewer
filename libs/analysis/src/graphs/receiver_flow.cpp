// SPDX-License-Identifier: BSD-2-Clause
#include <peelf/analysis/graphs/receiver_flow.hpp>

#include <peelf/analysis/decode/disassembler.hpp>

#include <algorithm>
#include <format>
#include <iterator>
#include <map>
#include <utility>

namespace peelf::index {
namespace {
constexpr std::int64_t extent = 65536;
constexpr std::int64_t shadow = 32;

struct Step {
    std::uint64_t site{}, next{};
    unsigned id{};
    cs_x86_op dst{}, src{};
};

// Decode once, in byte order. A supported selector must consume both consecutive arms
// and rejoin at an instruction boundary; no scanning for a usable suffix after a gap.
Result<std::vector<Step>> decode(std::span<const std::uint8_t> code, std::uint64_t entry,
                                 std::optional<std::uint64_t> site) {
    if (entry > UINT32_MAX || code.size() > UINT32_MAX - entry ||
        (site && (*site < entry || *site >= entry + code.size())))
        return make_error("Invalid x64 procedure or dispatch RVA");
    viewer::ScopedCsHandle handle;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, handle.put()) != CS_ERR_OK ||
        cs_option(handle.get(), CS_OPT_DETAIL, CS_OPT_ON) != CS_ERR_OK)
        return make_error("Cannot initialize x64 instruction decoder");
    const viewer::ScopedCsInsn insn(cs_malloc(handle.get()), 1);
    if (!insn)
        return make_error("Cannot allocate x64 instruction record");
    std::vector<Step> steps;
    auto pc = entry;
    auto remaining = code.size();
    const auto* bytes = code.data();
    for (unsigned count = 0; count < 128; ++count) {
        if (!remaining || !cs_disasm_iter(handle.get(), &bytes, &remaining, &pc, insn.get()) ||
            !insn[0].detail)
            return make_error(std::format("Incomplete x64 evidence at {:x}", pc));
        const auto& inst = insn[0];
        const auto& x = inst.detail->x86;
        if (site && pc > *site && (inst.address != *site || inst.id != X86_INS_CALL))
            return make_error("Dispatch RVA is not a call instruction boundary");
        if (inst.id == X86_INS_NOP || inst.id == X86_INS_ENDBR64)
            continue;
        const bool fill = inst.id == X86_INS_STOSB && inst.size == 2 && inst.bytes[0] == 0xf3;
        if (x.addr_size != 8 || x.op_count > 2 || x.prefix[1] || x.prefix[2] || x.prefix[3] ||
            (inst.id == X86_INS_STOSB ? !fill : x.prefix[0] != 0))
            return make_error(
                std::format("Unsupported x64 operand or prefix at {:x}", inst.address));
        auto& step = steps.emplace_back(Step{inst.address, pc, inst.id});
        if (x.op_count)
            step.dst = x.operands[0];
        if (x.op_count == 2)
            step.src = x.operands[1];
        if (step.id == X86_INS_CALL && step.dst.type == X86_OP_IMM &&
            std::cmp_greater_equal(step.dst.imm, entry) &&
            std::cmp_less(step.dst.imm, entry + code.size()))
            return make_error("Direct call within receiver procedure");
        if (site == inst.address || (!site && !remaining && inst.id == X86_INS_RET))
            return steps;
    }
    return make_error("128-instruction receiver evidence limit reached");
}

struct Cursor {
    std::span<const Step> rest;

    const Step& peek(std::size_t ahead = 0) const {
        static const Step missing{};
        return ahead < rest.size() ? rest[ahead] : missing;
    }

    const Step& take() {
        const auto& step = peek();
        if (!rest.empty())
            rest = rest.subspan(1);
        return step;
    }
};

bool reg(const cs_x86_op& op, x86_reg r) { return op.type == X86_OP_REG && op.reg == r; }

bool scratch(const cs_x86_op& op) {
    return reg(op, X86_REG_RAX) || reg(op, X86_REG_RCX) || reg(op, X86_REG_RDX) ||
           reg(op, X86_REG_R8) || reg(op, X86_REG_R9) || reg(op, X86_REG_R10) ||
           reg(op, X86_REG_R11);
}

bool mem(const cs_x86_op& op, x86_reg base, unsigned size = 8) {
    return op.type == X86_OP_MEM && op.size == size && op.mem.base == base &&
           op.mem.index == X86_REG_INVALID && op.mem.segment == X86_REG_INVALID;
}

bool stack(const cs_x86_op& op, std::int64_t offset, unsigned size = 8) {
    return mem(op, X86_REG_RSP, size) && op.mem.disp == offset;
}

bool local(const cs_x86_op& op, std::int64_t limit) {
    return mem(op, X86_REG_RSP) && op.mem.disp >= shadow && op.mem.disp <= limit - 8 &&
           op.mem.disp % 8 == 0;
}

bool immediate(const cs_x86_op& op) {
    return op.type == X86_OP_IMM && op.imm > 0 && op.imm <= extent;
}

bool target(const cs_x86_op& op) {
    return op.type == X86_OP_IMM && op.imm > 0 && std::in_range<std::uint32_t>(op.imm);
}

std::int64_t allocation(Cursor& cursor) {
    if (cursor.peek().id != X86_INS_SUB)
        return 0;
    const auto& sub = cursor.take();
    return reg(sub.dst, X86_REG_RSP) && immediate(sub.src) ? sub.src.imm : -1;
}

bool reload(const Step& step, std::int64_t offset) {
    return step.id == X86_INS_MOV && scratch(step.dst) && stack(step.src, offset);
}

bool dereference(const Step& step, x86_reg from) {
    return step.id == X86_INS_MOV && scratch(step.dst) && mem(step.src, from) &&
           step.src.mem.disp >= 0 && step.src.mem.disp <= extent - 8 && step.src.mem.disp % 8 == 0;
}

bool selector(Cursor& cursor, std::int64_t arg) {
    const auto& load = cursor.take();
    const auto& mask = cursor.take();
    const auto& test = cursor.take();
    const auto& branch = cursor.peek();
    return load.id == X86_INS_MOV && reg(load.dst, X86_REG_EAX) && stack(load.src, arg, 4) &&
           mask.id == X86_INS_AND && reg(mask.dst, X86_REG_EAX) && mask.src.type == X86_OP_IMM &&
           mask.src.imm != 0 && test.id == X86_INS_TEST && reg(test.dst, X86_REG_EAX) &&
           reg(test.src, X86_REG_EAX) && (branch.id == X86_INS_JE || branch.id == X86_INS_JNE) &&
           target(branch.dst);
}

} // namespace

Result<std::vector<ReceiverPath>> receiver_dispatch(std::span<const std::uint8_t> code,
                                                    std::uint64_t entry, std::uint64_t site) {
    const auto steps = decode(code, entry, site);
    if (!steps)
        return std::unexpected(steps.error());
    Cursor cursor{*steps};
    const auto& save = cursor.take();
    const auto frame = allocation(cursor);
    if (save.id != X86_INS_MOV || !stack(save.dst, 8, 4) || !reg(save.src, X86_REG_ECX) ||
        frame < shadow || frame % 16 != 8)
        return make_error("Unsupported receiver parameter home or frame");

    // Do not carry any volatile registers across calls. Each call needs a fresh local
    // address and each local must be selected on exactly one path.
    std::map<std::int64_t, ReceiverPath> locals;
    while (cursor.peek().id == X86_INS_LEA && cursor.peek(1).id == X86_INS_CALL) {
        const auto& address = cursor.take();
        const auto& call = cursor.take();
        if (locals.size() == 2 || !reg(address.dst, X86_REG_RCX) || !local(address.src, frame) ||
            !target(call.dst) || locals.contains(address.src.mem.disp))
            return make_error("Unsupported or duplicate local construction");
        auto& path = locals[address.src.mem.disp];
        path.frame = static_cast<std::uint32_t>(frame);
        path.entry_rsp_offset = address.src.mem.disp - frame;
        path.constructor_address_site = address.site;
        path.constructor_site = call.site;
        path.constructor_target = static_cast<std::uint64_t>(call.dst.imm);
    }
    if (locals.empty())
        return make_error("No direct local construction");
    const auto limit = locals.begin()->first;
    const Step* branch = nullptr;
    if (locals.size() == 2) {
        if (!selector(cursor, frame + 8))
            return make_error("Expected a masked input selector for two locals");
        branch = &cursor.take();
    }
    std::vector<ReceiverPath> paths;
    std::int64_t home{};
    std::uint64_t join{};
    for (std::size_t arm = 0; arm < locals.size(); ++arm) {
        const auto& address = cursor.take();
        const auto& copy = cursor.take();
        if (address.id != X86_INS_LEA || !scratch(address.dst) || !local(address.src, frame) ||
            copy.id != X86_INS_MOV || !reg(copy.src, address.dst.reg) || !local(copy.dst, limit))
            return make_error("Unproved local receiver selection");
        const auto it = locals.find(address.src.mem.disp);
        if (it == locals.end() || it->second.receiver_site ||
            (arm && (copy.dst.mem.disp != home || cursor.peek().site != join)))
            return make_error("Ambiguous receiver, home or selector join");
        home = copy.dst.mem.disp;
        auto& path = it->second;
        const auto next = std::next(it);
        path.object_capacity = static_cast<std::uint64_t>(
            (next == locals.end() ? frame : next->first) - address.src.mem.disp);
        path.receiver_site = address.site;
        if (branch) {
            path.selector_site = branch->site;
            path.taken = arm != 0;
            if (!arm) {
                const auto& jump = cursor.take();
                if (jump.id != X86_INS_JMP || !target(jump.dst) ||
                    cursor.peek().site != static_cast<std::uint64_t>(branch->dst.imm))
                    return make_error("Unproved receiver selector edges");
                join = static_cast<std::uint64_t>(jump.dst.imm);
            }
        }
        paths.push_back(path);
    }

    const auto original = home;
    if (reload(cursor.peek(), home) && cursor.peek(1).id == X86_INS_MOV &&
        local(cursor.peek(1).dst, limit)) {
        const auto& load = cursor.take();
        const auto& copy = cursor.take();
        if (!reg(copy.src, load.dst.reg) || copy.dst.mem.disp == home)
            return make_error("Unsupported receiver copy or overwrite");
        home = copy.dst.mem.disp;
    }
    const auto& receiver = cursor.take();
    const auto& table = cursor.take();
    const auto& slot = cursor.take();
    const auto& spill = cursor.take();
    if (!reload(receiver, home) || !dereference(table, receiver.dst.reg) ||
        !dereference(slot, table.dst.reg) || spill.id != X86_INS_MOV ||
        !reg(spill.src, slot.dst.reg) || !local(spill.dst, limit) || spill.dst.mem.disp == home ||
        spill.dst.mem.disp == original)
        return make_error("Unproved vfptr, slot load or distinct spill");
    const auto& arg = cursor.take();
    const auto& rcx = cursor.take();
    const auto& call = cursor.take();
    if (arg.id != X86_INS_MOV || !reg(arg.dst, X86_REG_EDX) || !stack(arg.src, frame + 8, 4) ||
        !reload(rcx, home) || !reg(rcx.dst, X86_REG_RCX) || call.id != X86_INS_CALL ||
        call.site != site || !stack(call.dst, spill.dst.mem.disp))
        return make_error("Unproved receiver or call operand at requested site");
    for (auto& path : paths) {
        path.receiver_load = receiver.site;
        path.vfptr_load = table.site;
        path.vfptr_offset = static_cast<std::uint64_t>(table.src.mem.disp);
        if (path.vfptr_offset + 8 > path.object_capacity)
            return make_error("Receiver vfptr crosses an object boundary");
        path.slot_load = slot.site;
        path.slot_offset = static_cast<std::uint64_t>(slot.src.mem.disp);
        path.spill_site = spill.site;
        path.rcx_load = rcx.site;
    }
    return paths;
}

Result<std::vector<VfptrStore>> constructor_stores(std::span<const std::uint8_t> code,
                                                   std::uint64_t entry) {
    const auto steps = decode(code, entry, {});
    if (!steps)
        return std::unexpected(steps.error());
    Cursor cursor{*steps};
    const auto& save = cursor.take();
    if (save.id != X86_INS_MOV || !stack(save.dst, 8) || !reg(save.src, X86_REG_RCX))
        return make_error("Unsupported constructor this home");
    const bool saved_rdi = cursor.peek().id == X86_INS_PUSH;
    if (saved_rdi && !reg(cursor.take().dst, X86_REG_RDI))
        return make_error("Unsupported constructor register save");
    const auto frame = allocation(cursor);
    const auto depth = frame + (saved_rdi ? 8 : 0);
    if (frame < 0 || depth > extent || (depth && depth % 16 != 8))
        return make_error("Unsupported constructor frame");

    std::map<std::int64_t, const Step*> bases;
    std::vector<VfptrStore> stores;
    std::vector<std::pair<std::int64_t, std::int64_t>> writes;
    std::int64_t end{};
    for (;;) {
        const auto& load = cursor.take();
        if (!reload(load, depth + 8))
            return make_error("Expected constructor this reload");
        const auto object = load.dst.reg;
        std::int64_t offset{};
        if (cursor.peek().id == X86_INS_ADD && reg(cursor.peek().dst, object)) {
            const auto& add = cursor.take();
            if (!immediate(add.src))
                return make_error("Unbounded subobject adjustment");
            offset = add.src.imm;
        }
        if (cursor.peek().id == X86_INS_ADD || cursor.peek().id == X86_INS_POP ||
            cursor.peek().id == X86_INS_RET) {
            if (object != X86_REG_RAX || offset || stores.empty() || !bases.empty())
                return make_error("Unproved constructor return or missing final vfptr");
            break;
        }
        if (cursor.peek().id == X86_INS_CALL || cursor.peek(1).id == X86_INS_CALL) {
            if (object != X86_REG_RCX) {
                const auto& copy = cursor.take();
                if (copy.id != X86_INS_MOV || !reg(copy.dst, X86_REG_RCX) || !reg(copy.src, object))
                    return make_error("Expected base constructor receiver");
            }
            const auto& call = cursor.take();
            if (frame < shadow || call.id != X86_INS_CALL || !target(call.dst) || !writes.empty() ||
                offset % 8 || !bases.emplace(offset, &call).second)
                return make_error("Unsupported, duplicate or late base call");
            continue;
        }
        std::int64_t width{};
        if (cursor.peek().id == X86_INS_LEA) {
            const auto& address = cursor.take();
            const auto& store = cursor.take();
            if (!scratch(address.dst) || address.dst.reg == object ||
                !mem(address.src, X86_REG_RIP) || store.id != X86_INS_MOV ||
                !mem(store.dst, object) || !reg(store.src, address.dst.reg))
                return make_error("Expected RIP-relative pointer store through this");
            const auto table = static_cast<std::int64_t>(address.next) + address.src.mem.disp;
            offset += store.dst.mem.disp;
            if (!std::in_range<std::uint32_t>(table) || !table || table % 8 || offset < 0 ||
                offset % 8)
                return make_error("Invalid table address or unaligned vfptr");
            width = 8;
            auto& result = stores.emplace_back();
            result.vfptr_offset = static_cast<std::uint64_t>(offset);
            result.table_rva = static_cast<std::uint64_t>(table);
            result.address_site = address.site;
            result.store_site = store.site;
            if (const auto base = bases.find(offset); base != bases.end()) {
                result.base_call_site = base->second->site;
                result.base_call_target = static_cast<std::uint64_t>(base->second->dst.imm);
                bases.erase(base);
            }
        } else if (saved_rdi && reg(cursor.peek().dst, X86_REG_RDI)) {
            // The MS x64 ABI requires DF clear. Only accept an explicit bounded zero-fill.
            const auto& dest = cursor.take();
            const auto& zero = cursor.take();
            const auto& count = cursor.take();
            if (dest.id != X86_INS_MOV || !reg(dest.src, object) || zero.id != X86_INS_XOR ||
                !reg(zero.dst, X86_REG_EAX) || !reg(zero.src, X86_REG_EAX) ||
                count.id != X86_INS_MOV || !reg(count.dst, X86_REG_ECX) || !immediate(count.src) ||
                cursor.take().id != X86_INS_STOSB)
                return make_error("Unproved constructor fill");
            width = count.src.imm;
        } else {
            const auto& init = cursor.take();
            if (init.id != X86_INS_MOV || init.src.type != X86_OP_IMM ||
                (!mem(init.dst, object, 4) && !mem(init.dst, object)))
                return make_error("Unknown constructor write or operation");
            offset += init.dst.mem.disp;
            width = init.dst.size;
        }
        if (offset < 0 || offset > extent - width)
            return make_error("Constructor write outside object limit");
        for (const auto& [first, last] : writes)
            if (offset < last && first < offset + width)
                return make_error("Overlapping constructor writes");
        writes.emplace_back(offset, offset + width);
        end = std::max(end, offset + width);
    }
    if (frame) {
        const auto& add = cursor.take();
        if (add.id != X86_INS_ADD || !reg(add.dst, X86_REG_RSP) || add.src.type != X86_OP_IMM ||
            add.src.imm != frame)
            return make_error("Unbalanced constructor frame");
    }
    if (saved_rdi) {
        const auto& pop = cursor.take();
        if (pop.id != X86_INS_POP || !reg(pop.dst, X86_REG_RDI))
            return make_error("Unbalanced constructor register save");
    }
    const auto& ret = cursor.take();
    if (ret.id != X86_INS_RET || ret.dst.type != X86_OP_INVALID || !cursor.rest.empty())
        return make_error("Expected final constructor return");
    for (auto& store : stores)
        store.required_object_bytes = static_cast<std::uint64_t>(end);
    return stores;
}

} // namespace peelf::index
