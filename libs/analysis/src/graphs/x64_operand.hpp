// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include "x86_register.hpp"

#include <peelf/analysis/graphs/transfers.hpp>
#include <peelf/foundation/endian_reader.hpp>

#include <capstone/capstone.h>

#include <algorithm>
#include <array>
#include <map>
#include <memory>
#include <set>
#include <utility>
#include <vector>

namespace peelf::index {

// One forward pass alongside the instruction decoder. Tokens denote copies of
// the same pointer, not a register number, lifetime or type. A partial
// selection is never a single address, even when only one arm is known.
class X64OperandFlow {
    using Rva = std::uint64_t;
    using Offset = std::int64_t;
    using Selector = std::optional<PointerSelector>;
    struct Arm {
        std::optional<Rva> address;
        Selector selector;
    };
    // One witness per defining instruction, plus a null key for an unknown arm.
    using Addresses = std::map<std::optional<Rva>, Arm>;
    enum class Source {
        opaque,
        address,
        storage,
        load,
        frame,
        argument,
        scalar_argument,
        vector_argument,
        literal,
        derived_address,
        stack_load,
        scalar_load,
        mask,
        table,
        alternatives,
        loop_seed,
        advanced,
        iterator,
        result
    };
    struct Sequence {
        Rva stride{}, step{}, bound{}, backedge{}, increment{}, exit{};
    };
    struct Value {
        Source source{};
        Rva token{}, from{}, receiver{}, definition{}, vfptr{};
        Rva address{};
        Offset offset{};
        int induction_reg{-1};
        unsigned width{8};
        std::optional<Rva> spill;
        std::shared_ptr<const Addresses> choices;
        std::shared_ptr<const Sequence> sequence;
        bool materialized() const {
            return source == Source::address || source == Source::alternatives;
        }
    };
    struct Incoming {
        Offset rsp{};
        Rva frame{}, branch{};
        std::map<unsigned, Value> registers;
        std::map<Offset, Value> homes;
        Selector selector;
        bool compatible{true}, private_homes{true}, merged{};
    };
    std::array<Value, 16> regs_{};
    std::array<Value, 16> vectors_{};
    std::map<Offset, Value> homes_;
    // A saved target can outlive the receiver read. These are source locations,
    // not permission to reuse a memory value or bind an incoming parameter.
    std::map<Offset, Value> saved_slots_;
    struct ReceiverHome {
        Rva origin;
        bool private_word;
    };
    std::map<Offset, ReceiverHome> receiver_homes_;
    std::map<Rva, Rva> global_origins_;
    std::set<Offset> exposed_;
    std::optional<Rva> procedure_;
    Rva allocation_{}, probe_size_{}, probe_return_{}, last_call_{};
    bool frame_escaped_{};
    // Address expressions survive stores; aliased read identities do not. Key zero
    // denotes the current frame, independent of RSP adjustments and RBP copies.
    std::map<std::pair<Rva, Offset>, Rva> addresses_;
    std::map<Rva, Rva> reads_;
    std::map<Rva, Rva> globals_;
    std::map<Rva, Incoming> joins_;
    Selector path_;
    struct StackStep {
        Rva start{}, header{}, step{}, stride{};
        Offset offset{};
        x86_reg reg{};
        bool stored{};
    } increment_;
    struct Comparison {
        Rva site{}, next{}, end{};
        Value cursor;
        Offset home{};
        int reg{-1};
    } comparison_;
    struct Deferred {
        PointerFact fact;
        Rva increment, exit;
    };
    std::vector<Deferred> pending_;
    Rva token_{}, base_, incoming_{}, entry_{}, frame_{};
    std::optional<Rva> guard_;
    const std::function<void(const PointerFact&)>& report_;
    bool falls_through_{true}, known_entry_{}, private_homes_{};
    static constexpr std::array windows_registers{1u, 2u, 8u, 9u};
    static constexpr std::array sysv_registers{7u, 6u, 2u, 1u, 8u, 9u};
    bool sysv_;
    std::span<const unsigned> argument_registers_;

    Value fresh(Source source = Source::opaque) {
        Value v;
        v.source = source;
        v.token = ++token_;
        return v;
    }

    void forget() {
        path_.reset();
        homes_.clear();
        saved_slots_.clear();
        receiver_homes_.clear();
        global_origins_.clear();
        addresses_.clear();
        reads_.clear();
        globals_.clear();
        regs_.fill({});
        vectors_.fill({});
        regs_[4] = fresh(Source::frame);
        incoming_ = 0;
        frame_ = 0;
        private_homes_ = false;
    }

    Rva effective(const Value& p, Offset disp) {
        if (!disp && p.source != Source::frame)
            return p.token;
        const auto key = p.source == Source::frame ? std::pair{Rva{}, p.offset + disp}
                                                   : std::pair{p.token, disp};
        auto& id = addresses_[key];
        if (!id)
            id = ++token_;
        return id;
    }

    Rva read(Rva address) {
        auto& id = reads_[address];
        if (!id)
            id = ++token_;
        return id;
    }

    Value reg(x86_reg r) {
        const int i = viewer::cfg_norm_x86_gpr(r);
        if (i < 0)
            return {};
        auto& v = regs_[static_cast<unsigned>(i)];
        if (!v.token)
            v = fresh();
        return v;
    }

    Value combine(const Value& a, const Value& b, const Selector& first, const Selector& second) {
        if (!a.materialized() && !b.materialized())
            return {};
        if (a.materialized() != b.materialized() && (!first || !second))
            return {};
        if (a.token == b.token && a.definition == b.definition)
            return a;
        auto choices = std::make_shared<Addresses>();
        const auto add = [&](const Value& value, Selector arm) {
            if (value.choices)
                choices->insert(value.choices->begin(), value.choices->end());
            else if (value.source == Source::address)
                choices->emplace(value.definition, Arm{value.address, std::move(arm)});
            else
                choices->emplace(std::nullopt, Arm{{}, std::move(arm)});
        };
        add(a, first);
        add(b, second);
        auto result = fresh(Source::alternatives);
        result.choices = std::move(choices);
        return result;
    }

    void branch(Rva target, Rva site) {
        auto [it, first] = joins_.try_emplace(target);
        auto& path = it->second;
        path.private_homes &= private_homes_;
        if (first) {
            path.rsp = regs_[4].offset;
            path.frame = frame_;
            path.branch = site;
            path.selector = path_;
            for (unsigned i = 0; i < regs_.size(); ++i)
                if (regs_[i].materialized() || regs_[i].source == Source::loop_seed)
                    path.registers.emplace(i, regs_[i]);
            for (const auto& [offset, v] : homes_) {
                if (v.materialized() || v.source == Source::advanced) {
                    auto& saved = path.homes.emplace(offset, v).first->second;
                    if (saved.source == Source::alternatives) {
                        saved.definition = 0;
                        saved.spill.reset();
                    }
                }
            }
        } else {
            path.compatible &= path.rsp == regs_[4].offset && path.frame == frame_;
            // Keep each predecessor's actual conditional, not the jump to
            // the join. An else-if ladder can have several different tests.
            const bool split =
                path.selector && path_ &&
                (path.selector->site != path_->site || path.selector->taken != path_->taken);
            path.merged = true;
            if (!split)
                path.selector.reset();
            if (split) {
                for (unsigned i = 0; i < regs_.size(); ++i)
                    if (regs_[i].materialized())
                        path.registers.try_emplace(i);
                for (const auto& [offset, v] : homes_)
                    if (v.materialized())
                        path.homes.try_emplace(offset);
            }
            for (auto& [index, v] : path.registers)
                v = combine(v, regs_[index], path.selector, path_);
            for (auto& [offset, v] : path.homes) {
                const auto home = homes_.find(offset);
                v = combine(v, home == homes_.end() ? Value{} : home->second, path.selector, path_);
            }
        }
    }

    static bool stack_word(const cs_x86_op& op) {
        return op.type == X86_OP_MEM && op.size == 8 && op.mem.base == X86_REG_RSP &&
               !op.mem.index && !op.mem.segment;
    }

    // An unoptimized range loop jumps over a load/add/store of its stack
    // cursor. Do not interpret the skipped block as a second incoming frame.
    void stack_step(const cs_insn& insn, Rva site) {
        const auto& x = insn.detail->x86;
        const auto& dst = x.operands[0];
        const auto& src = x.operands[1];
        auto& i = increment_;
        if (insn.id == X86_INS_JMP && x.op_count == 1 && dst.type == X86_OP_IMM &&
            std::cmp_greater(dst.imm, insn.address + insn.size)) {
            i = {site + insn.size, static_cast<Rva>(dst.imm) - base_};
        } else if (i.start && site < i.header) {
            if (x.op_count == 2 && insn.id == X86_INS_MOV && site == i.start &&
                dst.type == X86_OP_REG && dst.size == 8 && dst.reg != X86_REG_RSP &&
                stack_word(src)) {
                i.reg = dst.reg;
                i.offset = src.mem.disp;
            } else if (x.op_count == 2 && i.reg && !i.step && insn.id == X86_INS_ADD &&
                       dst.type == X86_OP_REG && dst.reg == i.reg && src.type == X86_OP_IMM &&
                       src.imm > 0) {
                i.stride = static_cast<Rva>(src.imm);
                i.step = site;
            } else if (x.op_count == 2 && i.step && insn.id == X86_INS_MOV && stack_word(dst) &&
                       dst.mem.disp == i.offset && src.type == X86_OP_REG && src.reg == i.reg &&
                       site + insn.size == i.header) {
                i.stored = true;
            } else {
                i = {};
            }
        }
    }

    static bool range(Rva base, Rva end, Rva stride) {
        return base < end && stride && stride % 8 == 0 && (end - base) % stride == 0;
    }

    void loop(const cs_insn& insn, Rva site) {
        const auto& x = insn.detail->x86;
        const auto& dst = x.operands[0];
        const auto& src = x.operands[1];
        if (insn.id == X86_INS_CMP && x.op_count == 2 && dst.size == 8 && src.type == X86_OP_REG) {
            const auto end = reg(src.reg);
            if (dst.type == X86_OP_REG && end.source == Source::loop_seed &&
                end.induction_reg == viewer::cfg_norm_x86_gpr(src.reg)) {
                const auto cursor = reg(dst.reg);
                if (cursor.source == Source::advanced &&
                    cursor.induction_reg == viewer::cfg_norm_x86_gpr(dst.reg))
                    comparison_ = {site,        site + insn.size,
                                   end.address, cursor,
                                   0,           viewer::cfg_norm_x86_gpr(dst.reg)};
            } else if (increment_.stored && stack_word(dst) && dst.mem.disp == increment_.offset &&
                       end.source == Source::advanced) {
                const auto home = regs_[4].offset + dst.mem.disp;
                const auto it = homes_.find(home);
                if (it != homes_.end() && it->second.source == Source::loop_seed &&
                    it->second.address == end.from)
                    comparison_ = {site, site + insn.size, end.address, it->second, home};
            }
        }
        if (x.op_count != 1 || dst.type != X86_OP_IMM || std::cmp_less(dst.imm, base_))
            return;
        const auto target = static_cast<Rva>(dst.imm) - base_;
        const auto& cmp = comparison_;
        if (insn.id == X86_INS_JNE && site == cmp.next && cmp.cursor.source == Source::advanced &&
            target < cmp.cursor.definition) {
            const auto& v = cmp.cursor;
            const auto stride = static_cast<Rva>(v.offset);
            if (!range(v.from, cmp.end, stride))
                return;
            // Only exits from inside this loop that still hold the original
            // induction value can select a field in the array.
            for (auto& [exit, path] : joins_) {
                if (path.branch < target || path.branch >= v.definition || exit <= site)
                    continue;
                for (auto& [index, cursor] : path.registers) {
                    if (cursor.source != Source::loop_seed || cursor.token != v.receiver ||
                        !std::cmp_equal(index, cmp.reg) || cursor.from != target)
                        continue;
                    cursor.source = Source::iterator;
                    cursor.from = cmp.end;
                    cursor.sequence =
                        std::make_shared<Sequence>(Sequence{stride, v.definition, cmp.site, site});
                }
            }
        } else if (insn.id == X86_INS_JE && site == cmp.next && increment_.stored &&
                   target > site && cmp.cursor.source == Source::loop_seed &&
                   range(cmp.cursor.address, cmp.end, increment_.stride)) {
            const auto it = homes_.find(cmp.home);
            if (it == homes_.end() || it->second.token != cmp.cursor.token)
                return;
            auto& cursor = it->second;
            cursor.source = Source::iterator;
            cursor.from = cmp.end;
            cursor.sequence = std::make_shared<Sequence>(Sequence{
                increment_.stride, increment_.step, cmp.site, 0, increment_.start, target});
            increment_ = {};
        } else if (insn.id == X86_INS_JMP && target < site) {
            for (auto& p : pending_) {
                if (target == p.increment && site < p.exit) {
                    p.fact.backedge = site;
                    report_(p.fact);
                }
            }
            std::erase_if(pending_, [&](const Deferred& p) {
                return target == p.increment || site >= p.exit;
            });
        }
    }

    bool indexed(const x86_op_mem& mem, Value& v) {
        if (mem.segment || !mem.index || mem.scale != 8)
            return false;
        const auto base = reg(mem.base);
        const auto index = reg(mem.index);
        if (base.source != Source::address || index.source != Source::mask)
            return false;
        const auto begin = checked_apply_signed_displacement(base.address, mem.disp);
        if (!begin || *begin % 8 || !checked_add_u64(*begin, index.address * 8))
            return false;
        v = fresh(Source::table);
        v.address = *begin;
        v.from = *begin + index.address * 8;
        v.sequence = std::make_shared<Sequence>(Sequence{8, 0, index.definition});
        return true;
    }

    PointerFact fact(Rva site, std::string_view role) const {
        PointerFact result{};
        result.site = site;
        result.role = role;
        if (known_entry_)
            result.entry = entry_;
        return result;
    }

    void report_store(const cs_x86_op& dst, const Value& value, Rva site,
                      std::optional<Rva> global) {
        if (!report_ || dst.size != 8 || dst.mem.segment ||
            (value.source != Source::address && value.source != Source::argument))
            return;
        auto out = fact(site, "write");
        const auto p = reg(dst.mem.base);
        if (global) {
            out.kind = "global";
            out.base = out.last = global;
        } else if (dst.mem.index) {
            Value table;
            if (!indexed(dst.mem, table))
                return;
            out.kind = "table";
            out.base = table.address;
            out.last = table.from;
            out.stride = table.sequence->stride;
            out.bound_site = table.sequence->bound;
        } else if (p.source == Source::argument) {
            out.kind = "field";
            out.position = p.address;
            out.offset = dst.mem.disp;
        } else if (p.source == Source::frame && frame_ && value.source == Source::address) {
            out.kind = "frame";
            out.base = frame_;
            out.offset = p.offset + dst.mem.disp;
        } else {
            return;
        }
        out.definition = value.definition;
        if (value.source == Source::address)
            out.value = value.address;
        else
            out.source_position = value.address;
        report_(out);
    }

    void report_selection(PointerFact out, const Value& value) const {
        out.kind = "selection";
        for (const auto& [definition, arm] : *value.choices) {
            out.definition = definition;
            out.value = arm.address;
            out.selector = arm.selector;
            report_(out);
        }
    }

    void report_call(Rva site, const Value& value) {
        if (!report_)
            return;
        for (unsigned i = 0; i < argument_registers_.size(); ++i) {
            const auto& v = regs_[argument_registers_[i]];
            auto arg = fact(site, "argument");
            arg.position = i;
            if (v.source == Source::alternatives) {
                report_selection(arg, v);
                continue;
            } else if (v.source == Source::address) {
                arg.kind = "address";
                arg.value = v.address;
            } else if (v.source == Source::result && v.width == 8) {
                arg.kind = "return_value";
            } else if (v.source == Source::argument && v.address != i) {
                arg.kind = "parameter";
                arg.source_position = v.address;
            } else if (v.source == Source::frame && v.definition && frame_) {
                arg.kind = "frame";
                arg.base = frame_;
                arg.offset = v.offset;
            } else {
                continue;
            }
            arg.definition = v.definition;
            report_(arg);
        }
        auto out = fact(site, "source");
        out.definition = value.definition;
        if (value.source == Source::alternatives) {
            report_selection(out, value);
            return;
        }
        if (sysv_ && value.source == Source::address) {
            out.kind = "address";
            out.value = value.address;
        } else if (value.source == Source::result) {
            out.kind = "return_value";
        } else if (value.source == Source::argument) {
            out.kind = "parameter";
            out.position = value.address;
        } else if (value.source == Source::storage || value.source == Source::table) {
            out.kind = value.source == Source::storage ? "global" : "table";
            out.base = value.address;
            out.last = value.source == Source::storage ? value.address : value.from;
            if (value.sequence) {
                const auto& seq = *value.sequence;
                out.stride = seq.stride;
                out.bound_site = seq.bound;
                if (seq.step)
                    out.step_site = seq.step;
                if (seq.increment) {
                    if (site < seq.exit)
                        pending_.push_back({out, seq.increment, seq.exit});
                    return;
                }
                if (seq.backedge)
                    out.backedge = seq.backedge;
            }
        } else if (value.source == Source::load && !value.receiver && value.address) {
            out.kind = "field";
            out.position = value.address - 1;
            out.offset = value.offset;
        } else {
            return;
        }
        report_(out);
    }

    bool incoming_home(Offset offset, const Value& value) const {
        return private_homes_ && regs_[4].offset <= -32 && value.source == Source::argument &&
               value.width == 8 && offset == 8 + 8 * static_cast<Offset>(value.address);
    }

    void inputs(Transfer& row) const {
        const auto add = [&](const Value& v, std::string_view bank, Rva index,
                             std::optional<Rva> stack = {}) {
            AbiInput input{};
            input.bank = bank;
            input.index = index;
            input.stack_offset = stack;
            input.definition = v.definition;
            input.width = v.width;
            input.spill = v.spill;
            switch (v.source) {
            case Source::alternatives:
                // The reload is unconditional even when the value is not.
                if (!v.definition)
                    return;
                input.kind = "stack_load";
                input.displacement = v.offset;
                break;
            case Source::argument:
            case Source::scalar_argument:
            case Source::vector_argument:
                input.kind = "incoming";
                input.source_bank = v.source == Source::vector_argument ? "xmm" : "gpr";
                input.source_position = v.address;
                break;
            case Source::literal:
            case Source::address:
            case Source::storage:
                input.kind = v.source == Source::literal   ? "constant"
                             : v.source == Source::address ? "address"
                                                           : "global_load";
                input.value = v.address;
                break;
            case Source::frame:
                if (!v.definition)
                    return;
                input.kind = "frame_address";
                input.displacement = v.offset;
                break;
            case Source::load:
            case Source::scalar_load:
            case Source::stack_load:
            case Source::derived_address:
                input.kind = v.source == Source::stack_load        ? "stack_load"
                             : v.source == Source::derived_address ? "derived_address"
                                                                   : "memory_load";
                input.displacement = v.offset;
                if (v.address) {
                    input.source_bank = "gpr";
                    input.source_position = v.address - 1;
                }
                break;
            case Source::result:
                input.kind = "return_value";
                break;
            default:
                return;
            }
            row.inputs.push_back(input);
        };
        for (unsigned i = 0; i < argument_registers_.size(); ++i)
            add(regs_[argument_registers_[i]], "gpr", i);
        for (unsigned i = 0; i < (sysv_ ? 8u : 4u); ++i)
            add(vectors_[i], "xmm", i);
        const bool tail = row.kind == "tail_candidate" || row.kind == "indirect_tail_candidate";
        const Offset bias = (sysv_ ? 0 : 32) + (tail ? 8 : 0);
        const auto start = regs_[4].offset + bias;
        for (auto it = homes_.lower_bound(start); it != homes_.end(); ++it) {
            const auto& [offset, value] = *it;
            if (!value.spill || (offset - start) % 8 || incoming_home(offset, value))
                continue;
            const auto index = static_cast<Rva>(offset - start) / 8;
            add(value, "stack", index, static_cast<Rva>(offset - regs_[4].offset));
            if (report_ && value.source == Source::alternatives) {
                auto arm = fact(row.site, "stack_argument");
                arm.position = index;
                report_selection(arm, value);
            }
        }
    }

    Value load(const cs_x86_op& op, Rva site, std::optional<Rva> global, bool lea = false) {
        if (op.type == X86_OP_REG && op.size == 8) {
            auto v = reg(op.reg);
            if (op.reg == X86_REG_RSP) {
                v.token = effective(v, 0);
                v.definition = site;
            }
            return v;
        }
        if (op.type != X86_OP_MEM || op.size != 8 || op.mem.segment)
            return {};
        if (op.mem.index) {
            Value table;
            if (!lea && indexed(op.mem, table))
                table.definition = site;
            return table;
        }
        if (global) {
            auto v = fresh(lea ? Source::address : Source::storage);
            v.definition = site;
            v.address = *global;
            auto& id = globals_[*global];
            if (!id)
                id = ++token_;
            v.from = id;
            v.token = lea ? id : read(id);
            return v;
        }
        auto p = reg(op.mem.base);
        if (!p.token)
            return {};
        const auto disp = op.mem.disp;
        if (p.source == Source::frame) {
            const auto offset = p.offset + disp;
            if (lea) {
                auto v = fresh(Source::frame);
                v.offset = offset;
                v.definition = site;
                v.token = effective(p, disp);
                return v;
            }
            if (const auto it = homes_.find(offset);
                it != homes_.end() && it->second.token && it->second.width == 8) {
                auto word = it->second;
                if (word.source == Source::alternatives && !word.definition) {
                    word.definition = site;
                    word.offset = offset;
                    word.spill.reset();
                }
                return word;
            }
            auto word = fresh(Source::stack_load);
            word.from = effective(p, disp);
            word.offset = offset;
            word.definition = site;
            return homes_.insert_or_assign(offset, word).first->second;
        }
        if (lea) {
            if (!disp)
                return p;
            auto address = fresh(Source::derived_address);
            address.token = effective(p, disp);
            address.offset = disp;
            address.definition = site;
            if (p.source == Source::argument)
                address.address = p.address + 1;
            return address;
        }
        if (p.source == Source::iterator && disp >= 0 && disp % 8 == 0 &&
            static_cast<Rva>(disp) < p.sequence->stride) {
            auto v = fresh(Source::table);
            v.address = p.address + static_cast<Rva>(disp);
            v.from = p.from - p.sequence->stride + static_cast<Rva>(disp);
            v.definition = site;
            v.sequence = p.sequence;
            return v;
        }
        auto v = fresh(Source::load);
        v.from = effective(p, disp);
        v.token = read(v.from);
        v.definition = site;
        v.offset = disp;
        if (p.source == Source::argument)
            v.address = p.address + 1;
        if (p.width == 8 && (p.source == Source::load || p.source == Source::stack_load ||
                             p.source == Source::storage)) {
            v.receiver = p.from;
            v.vfptr = p.definition;
        }
        return v;
    }

    bool exposed(Offset relative, unsigned bytes) const {
        const auto it = exposed_.lower_bound(relative - 7);
        return frame_escaped_ || (it != exposed_.end() && *it < relative + bytes);
    }

    bool saved_dispatch(const Value& v, const Value& target, const Value& receiver, Rva site,
                        const CallBounds& bounds) const {
        const auto relative = v.offset - regs_[4].offset;
        if (exposed(relative, 8) || receiver.width != 8)
            return false;
        // A lower address can expose an entire aggregate, including a pointer
        // field at this offset. A mutable receiver reload likewise identifies
        // a location only. Neither establishes dispatch without a site type.
        bool needs_type = !exposed_.empty() && *exposed_.begin() <= relative;
        if (target.receiver != receiver.token) {
            if (receiver.source == Source::stack_load) {
                const auto home = receiver_homes_.find(receiver.offset);
                if (home == receiver_homes_.end() || home->second.origin != target.receiver)
                    return false;
                needs_type |= !home->second.private_word;
            } else if (receiver.source == Source::storage) {
                const auto global = global_origins_.find(receiver.address);
                if (global == global_origins_.end() || global->second != target.receiver)
                    return false;
                needs_type = true;
            } else {
                return false;
            }
        }
        if (!needs_type)
            return true;
        if (v.definition != site || v.spill || !procedure_ || !bounds)
            return false;
        const auto call = bounds(*procedure_, site, {});
        return call.frame_bytes == allocation_ && call.implicit_member_call;
    }

    void store(const cs_x86_op& to, Value value, Rva site) {
        const auto p = reg(to.mem.base);
        if (p.source != Source::frame || to.mem.index || to.mem.segment) {
            reads_.clear();
            global_origins_.clear();
            if (to.mem.base != X86_REG_RIP || to.mem.segment || to.mem.index) {
                homes_.clear();
                saved_slots_.clear();
                receiver_homes_.clear();
            }
            return;
        }
        const auto offset = p.offset + to.mem.disp;
        // Frame accesses use homes_, never the non-frame read cache. A store
        // to a private temporary cannot change a global or object field.
        const auto relative = offset - regs_[4].offset;
        if (sysv_ || to.mem.base != X86_REG_RSP || relative < 0 ||
            std::cmp_greater(relative + to.size, allocation_) || exposed(relative, to.size))
            reads_.clear();
        homes_.erase(homes_.lower_bound(offset - 7), homes_.lower_bound(offset + to.size));
        saved_slots_.erase(saved_slots_.lower_bound(offset - 7),
                           saved_slots_.lower_bound(offset + to.size));
        receiver_homes_.erase(receiver_homes_.lower_bound(offset - 7),
                              receiver_homes_.lower_bound(offset + to.size));
        if (to.size <= 8 && value.token && value.width <= to.size) {
            value.spill = site;
            homes_.emplace(offset, value);
        }
    }

    void nested_call(const cs_x86_op& dst, Rva site, const CallBounds& bounds) {
        const auto rsp = regs_[4].offset;
        std::optional<Win64CallBounds> layout;
        const auto area = [&]() -> const Win64CallBounds& {
            if (!layout) {
                std::optional<Rva> target;
                if (dst.type == X86_OP_IMM && std::cmp_greater_equal(dst.imm, base_))
                    target = static_cast<Rva>(dst.imm) - base_;
                layout =
                    bounds && procedure_ ? bounds(*procedure_, site, target) : Win64CallBounds{};
            }
            return *layout;
        };
        const auto private_word = [&](Offset offset) {
            const auto relative = offset - rsp;
            if (sysv_ || relative < 32 || relative % 8 || exposed(relative, 8))
                return false;
            const auto& b = area();
            if (!b.outgoing_bytes || relative < *b.outgoing_bytes)
                return false;
            // S_FRAMEPROC excludes saved-register pushes. Match the actual
            // allocation, not the displacement relative to an earlier origin.
            if (b.frame_bytes)
                return allocation_ == *b.frame_bytes && relative + 8 <= *b.frame_bytes;
            return frame_ == entry_ && offset <= -8 &&
                   std::cmp_less_equal(relative + 8, allocation_);
        };
        last_call_ = site;
        std::erase_if(saved_slots_, [&](const auto& h) { return !private_word(h.first); });
        for (const auto& [offset, v] : homes_)
            if (v.source == Source::load && v.receiver && v.spill && v.width == 8 &&
                v.offset >= 0 && v.offset % 8 == 0 && private_word(offset))
                saved_slots_.emplace(offset, v);
        if (saved_slots_.empty()) {
            receiver_homes_.clear();
            global_origins_.clear();
        } else {
            std::set<Rva> receivers;
            for (const auto& [offset, v] : saved_slots_)
                receivers.insert(v.receiver);
            const auto private_receiver = [&](Offset offset) {
                return private_word(offset) &&
                       (exposed_.empty() || *exposed_.begin() > offset - rsp);
            };
            std::erase_if(receiver_homes_, [&](const auto& h) {
                return !receivers.contains(h.second.origin) ||
                       h.first - rsp < *area().outgoing_bytes;
            });
            for (auto& [offset, home] : receiver_homes_)
                home.private_word &= private_receiver(offset);
            for (const auto& [offset, v] : homes_)
                if (v.width == 8 && receivers.contains(v.token) &&
                    offset - rsp >= *area().outgoing_bytes)
                    receiver_homes_[offset] = {v.token, private_receiver(offset)};
            std::erase_if(global_origins_,
                          [&](const auto& g) { return !receivers.contains(g.second); });
            for (const auto& [address, id] : globals_) {
                const auto it = reads_.find(id);
                if (it != reads_.end() && receivers.contains(it->second))
                    global_origins_[address] = it->second;
            }
        }
        std::erase_if(homes_, [&](const auto& h) {
            if (incoming_home(h.first, h.second))
                return false;
            return !private_homes_ || h.first > -8 || h.first < rsp + 32 ||
                   !h.second.materialized() || h.second.width != 8 || !area().register_only;
        });
        for (auto& [offset, v] : homes_)
            if (v.source == Source::alternatives) {
                v.definition = 0;
                v.spill.reset();
            }
    }

    static bool high_byte(x86_reg reg) {
        return reg == X86_REG_AH || reg == X86_REG_CH || reg == X86_REG_DH || reg == X86_REG_BH;
    }

    Value scalar(const cs_x86_op& src, unsigned width, Rva site, std::optional<Rva> memory) {
        Value v;
        if (src.type == X86_OP_IMM) {
            v = fresh(Source::literal);
            v.address = static_cast<Rva>(src.imm);
            v.definition = site;
        } else if (src.type == X86_OP_REG) {
            const int lane = x64_vector_index(src.reg);
            if (high_byte(src.reg))
                return {};
            v = lane >= 0 ? vectors_[static_cast<unsigned>(lane)] : reg(src.reg);
        } else if (src.type == X86_OP_MEM && !src.mem.segment && !src.mem.index) {
            const auto p = reg(src.mem.base);
            if (p.source == Source::frame) {
                const auto offset = p.offset + src.mem.disp;
                const auto it = homes_.find(offset);
                if (it != homes_.end() && it->second.width >= width)
                    v = it->second;
                else {
                    v = fresh(Source::stack_load);
                    v.offset = offset;
                    v.definition = site;
                }
            } else if (memory) {
                v = fresh(Source::storage);
                v.address = *memory;
                v.definition = site;
            } else if (p.token) {
                v = fresh(Source::scalar_load);
                v.definition = site;
                v.offset = src.mem.disp;
                if (p.source == Source::argument)
                    v.address = p.address + 1;
            }
        }
        if (!v.token || v.width < width)
            return {};
        if (width < 8) {
            // A low lane can describe a scalar, never a copy of a pointer.
            v.token = ++token_;
            if (v.source == Source::argument)
                v.source = Source::scalar_argument;
            else if (v.source == Source::load)
                v.source = Source::scalar_load;
            else if (v.source == Source::literal)
                v.address &= (Rva{1} << (8 * width)) - 1;
            else if (v.source != Source::scalar_argument && v.source != Source::vector_argument &&
                     v.source != Source::stack_load && v.source != Source::scalar_load &&
                     v.source != Source::storage && !(v.source == Source::mask && width == 4) &&
                     v.source != Source::result)
                return {};
        }
        v.width = width;
        return v;
    }

  public:
    X64OperandFlow(const IBinaryImage& image, const std::function<void(const PointerFact&)>& report)
        : base_(image.image_base()), report_(report), sysv_(image.format() == Format::ELF),
          argument_registers_(sysv_ ? std::span<const unsigned>(sysv_registers)
                                    : std::span<const unsigned>(windows_registers)) {
        const auto* cfg = sysv_ ? nullptr : image.pe_load_config_directory();
        if (cfg && cfg->size >= 0x80 && cfg->guard_cf_dispatch_function_pointer &&
            cfg->guard_cf_dispatch_function_pointer >= base_)
            guard_ = cfg->guard_cf_dispatch_function_pointer - base_;
        forget();
    }

    void begin(Rva site, bool entry, bool interrupted) {
        if (entry || interrupted) {
            joins_.clear();
            pending_.clear();
            increment_ = {};
            comparison_ = {};
            forget();
            exposed_.clear();
            allocation_ = probe_size_ = probe_return_ = last_call_ = 0;
            frame_escaped_ = !entry;
            procedure_ = entry ? std::optional{site} : std::nullopt;
            known_entry_ = entry;
            private_homes_ = entry && !sysv_;
            if (entry) {
                for (unsigned i = 0; i < argument_registers_.size(); ++i) {
                    auto& v = regs_[argument_registers_[i]];
                    v = fresh(Source::argument);
                    v.address = i;
                    v.definition = site;
                }
                for (unsigned i = 0; i < (sysv_ ? 8u : 4u); ++i) {
                    auto& v = vectors_[i];
                    v = fresh(Source::vector_argument);
                    v.address = i;
                    v.definition = site;
                }
                incoming_ = regs_[argument_registers_.front()].token;
                entry_ = site;
            }
        } else if (!joins_.empty() && joins_.begin()->first <= site) {
            const bool skipped = increment_.stored && site == increment_.header;
            if (falls_through_ && !skipped)
                branch(site, site);
            auto it = joins_.find(site);
            forget();
            if (it != joins_.end() && it->second.compatible && it == joins_.begin()) {
                regs_[4].offset = it->second.rsp;
                frame_ = it->second.frame;
                if (!it->second.merged)
                    path_ = std::move(it->second.selector);
                private_homes_ = it->second.private_homes;
                if (!skipped)
                    for (const auto& [index, value] : it->second.registers)
                        regs_[index] = value;
                homes_ = std::move(it->second.homes);
                if (skipped) {
                    const auto cursor = regs_[4].offset + increment_.offset;
                    std::erase_if(homes_, [&](const auto& home) {
                        return home.first != cursor && home.second.source != Source::advanced;
                    });
                    if (auto h = homes_.find(cursor);
                        h != homes_.end() && h->second.source == Source::address)
                        h->second.source = Source::loop_seed;
                }
            } else {
                known_entry_ = false;
            }
            joins_.erase(joins_.begin(), joins_.upper_bound(site));
        }
        if (!frame_)
            frame_ = site;
        falls_through_ = true;
    }

    void loop_header(Rva site, bool unique) {
        // Reaching values on the first iteration need not survive the backedge.
        // Only the induction recognizer can consume a pre-loop address seed.
        const auto before = regs_;
        forget();
        frame_ = site;
        if (!unique || !report_)
            return;
        for (unsigned i = 0; i < regs_.size(); ++i) {
            if (before[i].source != Source::address)
                continue;
            auto& seed = regs_[i];
            seed = before[i];
            seed.token = ++token_;
            seed.source = Source::loop_seed;
            seed.from = site;
            seed.induction_reg = static_cast<int>(i);
        }
    }

    IndirectOperand operand(const cs_insn& insn, Transfer& row, const CallBounds& bounds) {
        IndirectOperand out;
        const auto& receiver = regs_[argument_registers_.front()];
        if (incoming_ && incoming_ == receiver.token)
            out.receiver_entry = entry_;
        const auto& x = insn.detail->x86;
        auto v = x.addr_size == 8 || row.slot || x.operands[0].type == X86_OP_REG
                     ? load(x.operands[0], row.site, row.slot)
                     : Value{};
        // An adjacent MOV on just the fallthrough arm is not a binding.
        if (row.loaded_slot && (v.source != Source::storage || v.address != *row.loaded_slot))
            row.loaded_slot.reset();
        if (guard_ && v.source == Source::storage && v.width == 8 && v.address == *guard_) {
            out.guard_slot = guard_;
            v = reg(X86_REG_RAX);
        }
        if (v.width != 8)
            v = {};
        if (row.kind != "dispatch") {
            inputs(row);
            report_call(row.site, v);
        }
        // SysV register addresses are open pointer candidates, not direct bindings.
        if (!sysv_ && v.source == Source::address)
            out.address = v.address;
        if (v.source == Source::storage)
            out.storage = v.address;
        if (x.addr_size == 8 && v.source == Source::load && v.receiver &&
            v.receiver == receiver.token && v.offset >= 0 && v.offset % 8 == 0) {
            out.vfptr_load = v.vfptr;
            out.slot_load = v.definition;
            out.slot_offset = static_cast<Rva>(v.offset);
        }
        if (v.source != Source::opaque && v.source != Source::frame &&
            v.source != Source::loop_seed && v.source != Source::alternatives)
            out.definition = v.definition;
        out.spill = v.spill;
        if (v.source == Source::stack_load && v.definition > last_call_ && !saved_slots_.empty()) {
            const auto saved = saved_slots_.find(v.offset);
            if (saved != saved_slots_.end() &&
                saved_dispatch(v, saved->second, receiver, row.site, bounds)) {
                const auto& slot = saved->second;
                out.receiver_entry.reset();
                out.vfptr_load = slot.vfptr;
                out.slot_load = slot.definition;
                out.slot_offset = static_cast<Rva>(slot.offset);
                out.spill = slot.spill;
                out.definition = slot.definition;
            }
        }
        return out;
    }

    void step(const cs_insn& insn, std::optional<Rva> memory, const CallBounds& bounds) {
        const auto& detail = *insn.detail;
        const auto& x = detail.x86;
        const auto site = insn.address - base_;
        const auto& dst = x.operands[0];
        if (report_ && x.addr_size == 8) {
            stack_step(insn, site);
            loop(insn, site);
        }
        if (insn.id == X86_INS_CALL) {
            if (!sysv_ && !allocation_ && dst.type == X86_OP_IMM &&
                regs_[0].source == Source::literal && regs_[0].width >= 4 &&
                regs_[0].address >= 4096 && regs_[0].address <= INT32_MAX) {
                probe_size_ = regs_[0].address;
                probe_return_ = site + insn.size;
            }
            nested_call(dst, site, bounds);
            reads_.clear();
            vectors_.fill({});
            for (auto i : {0u, 1u, 2u, 8u, 9u, 10u, 11u})
                regs_[i] = {};
            if (sysv_) {
                regs_[6] = {};
                regs_[7] = {};
            }
            regs_[0] = fresh(Source::result);
            regs_[0].definition = site;
            return;
        }
        if (!sysv_ && !frame_escaped_ && x.op_count == 2) {
            const auto& src = x.operands[1];
            if (insn.id == X86_INS_LEA && src.type == X86_OP_MEM) {
                const auto base = reg(src.mem.base);
                if (src.mem.index && reg(src.mem.index).source == Source::frame)
                    frame_escaped_ = true;
                else if (base.source == Source::frame) {
                    if (src.mem.index || src.mem.segment || x.addr_size != 8)
                        frame_escaped_ = true;
                    else
                        exposed_.insert(base.offset + src.mem.disp - regs_[4].offset);
                }
            } else if (src.type == X86_OP_REG && src.reg == X86_REG_RSP && insn.id == X86_INS_MOV) {
                frame_escaped_ = true;
            } else if (dst.type == X86_OP_REG && dst.reg != X86_REG_RSP &&
                       (insn.id == X86_INS_ADD || insn.id == X86_INS_SUB) &&
                       reg(dst.reg).source == Source::frame) {
                frame_escaped_ = true;
            }
        }
        if (private_homes_) {
            for (unsigned i = 0; i < x.op_count; ++i) {
                const auto& op = x.operands[i];
                if ((op.type == X86_OP_REG && op.reg == X86_REG_RSP &&
                     !(i == 0 && (insn.id == X86_INS_SUB || insn.id == X86_INS_ADD))) ||
                    (insn.id == X86_INS_LEA && op.type == X86_OP_MEM && op.mem.base == X86_REG_RSP))
                    private_homes_ = false;
            }
        }
        if (insn.id == X86_INS_PUSH && x.op_count == 1 && dst.size == 8 && x.addr_size == 8) {
            if (allocation_ || !exposed_.empty())
                frame_escaped_ = true;
            auto value = dst.type == X86_OP_IMM ? scalar(dst, 8, site, {}) : load(dst, site, {});
            regs_[4].offset -= 8;
            regs_[4].token = ++token_;
            cs_x86_op word{};
            word.type = X86_OP_MEM;
            word.mem.base = X86_REG_RSP;
            word.size = 8;
            store(word, value, site);
            return;
        }
        if (insn.id == X86_INS_POP && x.op_count == 1 && dst.size == 8 && x.addr_size == 8 &&
            dst.type == X86_OP_REG && dst.reg != X86_REG_RSP) {
            frame_escaped_ = true;
            const auto index = viewer::cfg_norm_x86_gpr(dst.reg);
            const auto home = homes_.find(regs_[4].offset);
            if (index >= 0)
                regs_[static_cast<unsigned>(index)] =
                    home != homes_.end() && home->second.width == 8 ? home->second : Value{};
            regs_[4].offset += 8;
            regs_[4].token = ++token_;
            return;
        }
        if (insn.id == X86_INS_SYSCALL || insn.id == X86_INS_SYSENTER || insn.id == X86_INS_LCALL ||
            insn.id == X86_INS_VZEROALL) {
            forget();
            return;
        }
        if (report_ && insn.id == X86_INS_RET && regs_[0].width == 8 &&
            (regs_[0].source == Source::argument || regs_[0].source == Source::address ||
             regs_[0].source == Source::result)) {
            auto returned = fact(site, "return");
            if (regs_[0].source == Source::argument) {
                returned.kind = "parameter";
                returned.source_position = regs_[0].address;
            } else if (regs_[0].source == Source::address) {
                returned.kind = "address";
                returned.value = regs_[0].address;
            } else {
                returned.kind = "return_value";
            }
            returned.definition = regs_[0].definition;
            report_(returned);
        }
        if (insn.id == X86_INS_LOOP || insn.id == X86_INS_LOOPE || insn.id == X86_INS_LOOPNE ||
            insn.id == X86_INS_XBEGIN)
            forget();
        if (x.op_count == 1 && dst.type == X86_OP_IMM && std::cmp_greater(dst.imm, insn.address)) {
            for (unsigned i = 0; i < detail.groups_count; ++i) {
                if (detail.groups[i] == CS_GRP_JUMP || detail.groups[i] == CS_GRP_BRANCH_RELATIVE) {
                    const bool conditional = insn.id != X86_INS_JMP && insn.mnemonic[0] == 'j';
                    if (conditional)
                        path_ = PointerSelector{site, insn.mnemonic, true};
                    branch(static_cast<Rva>(dst.imm) - base_, site);
                    if (conditional)
                        path_->taken = false;
                    break;
                }
            }
        }
        if (insn.id == X86_INS_JMP || insn.id == X86_INS_RET || insn.id == X86_INS_INT3 ||
            insn.id == X86_INS_UD2) {
            forget();
            falls_through_ = false;
            return;
        }
        if (x.addr_size != 8) {
            forget();
            return;
        }
        if (insn.id == X86_INS_CDQE && regs_[0].source == Source::mask)
            return;
        if (x.op_count == 2) {
            const auto& src = x.operands[1];
            const auto index = dst.type == X86_OP_REG ? viewer::cfg_norm_x86_gpr(dst.reg) : -1;
            const auto lane = dst.type == X86_OP_REG ? x64_vector_index(dst.reg) : -1;
            if (index >= 0 && index != 4 && dst.size >= 4 && src.type == X86_OP_REG &&
                src.reg == dst.reg && (insn.id == X86_INS_XOR || insn.id == X86_INS_SUB)) {
                auto& v = regs_[static_cast<unsigned>(index)];
                v = fresh(Source::literal);
                v.definition = site;
                return;
            }
            if ((insn.id == X86_INS_MOVSS || insn.id == X86_INS_MOVSD ||
                 insn.id == X86_INS_MOVAPS || insn.id == X86_INS_MOVAPD ||
                 insn.id == X86_INS_MOVD || insn.id == X86_INS_MOVQ) &&
                (lane >= 0 || (src.type == X86_OP_REG && x64_vector_index(src.reg) >= 0))) {
                const auto width = insn.id == X86_INS_MOVSS || insn.id == X86_INS_MOVD ? 4u : 8u;
                auto v = scalar(src, width, site, memory);
                if (lane >= 0) {
                    vectors_[static_cast<unsigned>(lane)] = v;
                    return;
                }
                if (dst.type == X86_OP_MEM) {
                    store(dst, v, site);
                    return;
                }
                if (index >= 0 && index != 4) {
                    regs_[static_cast<unsigned>(index)] = v;
                    return;
                }
            }
            if (index >= 0 && index != 4 && dst.size == 8 && insn.id == X86_INS_ADD &&
                src.type == X86_OP_IMM && src.imm > 0) {
                auto& v = regs_[static_cast<unsigned>(index)];
                if (v.source == Source::address ||
                    (v.source == Source::loop_seed && v.induction_reg == index)) {
                    const auto end = checked_apply_signed_displacement(v.address, src.imm);
                    if (end) {
                        auto next = fresh(Source::advanced);
                        next.address = *end;
                        next.from = v.address;
                        next.receiver = v.token;
                        next.induction_reg = v.induction_reg;
                        next.offset = src.imm;
                        next.definition = site;
                        v = next;
                        return;
                    }
                }
            }
            if (index >= 0 && index != 4 && dst.size >= 4 && insn.id == X86_INS_AND &&
                src.type == X86_OP_IMM && src.imm >= 0 && std::in_range<std::int32_t>(src.imm) &&
                !(src.imm & (src.imm + 1))) {
                auto& v = regs_[static_cast<unsigned>(index)];
                v = fresh(Source::mask);
                v.address = static_cast<Rva>(src.imm);
                v.definition = site;
                return;
            }
            if (index >= 0 && index != 4 && dst.size == 8 &&
                std::string_view(insn.mnemonic).starts_with("cmov")) {
                auto& v = regs_[static_cast<unsigned>(index)];
                v = combine(v, load(src, site, memory), PointerSelector{site, insn.mnemonic, false},
                            PointerSelector{site, insn.mnemonic, true});
                return;
            }
            if ((insn.id == X86_INS_ADD || insn.id == X86_INS_SUB) && dst.type == X86_OP_REG &&
                dst.reg == X86_REG_RSP && src.type == X86_OP_IMM &&
                std::in_range<std::int32_t>(src.imm)) {
                if (allocation_ || !exposed_.empty() || insn.id != X86_INS_SUB || src.imm <= 0)
                    frame_escaped_ = true;
                else
                    allocation_ = static_cast<Rva>(src.imm);
                regs_[4].offset += insn.id == X86_INS_ADD ? src.imm : -src.imm;
                regs_[4].token = ++token_;
                return;
            }
            // Large MSVC frames use mov eax,size; call probe; sub rsp,rax.
            // Keep the post-probe RSP as the new coordinate origin. Require
            // an independent frame size before preserving any slot.
            if (insn.id == X86_INS_SUB && dst.type == X86_OP_REG && dst.reg == X86_REG_RSP &&
                src.type == X86_OP_REG && src.reg == X86_REG_RAX && probe_size_ &&
                site == probe_return_ && !allocation_ && exposed_.empty()) {
                allocation_ = probe_size_;
                forget();
                return;
            }
            if (insn.id == X86_INS_MOV || insn.id == X86_INS_MOVABS || insn.id == X86_INS_LEA) {
                auto value = insn.id != X86_INS_LEA && (dst.size < 8 || src.type == X86_OP_IMM)
                                 ? scalar(src, dst.size, site, memory)
                                 : load(src, site, memory, insn.id == X86_INS_LEA);
                if (dst.type == X86_OP_MEM) {
                    report_store(dst, value, site, memory);
                    store(dst, value, site);
                    return;
                }
                if (index >= 0 && index != 4) {
                    regs_[static_cast<unsigned>(index)] =
                        high_byte(dst.reg) || (dst.size != 8 && insn.id == X86_INS_LEA) ? Value{}
                                                                                        : value;
                    return;
                }
            }
        }
        const auto kill = [&](unsigned r) {
            if (const auto lane = x64_vector_index(r); lane >= 0)
                vectors_[static_cast<unsigned>(lane)] = {};
            const int i = viewer::cfg_norm_x86_gpr(r);
            if (i == 4) {
                frame_escaped_ = true;
                forget();
            } else if (i >= 0)
                regs_[static_cast<unsigned>(i)] = {};
        };
        for (unsigned i = 0; i < detail.regs_write_count; ++i)
            kill(detail.regs_write[i]);
        for (unsigned i = 0; i < x.op_count; ++i) {
            const auto& op = x.operands[i];
            if (!(op.access & CS_AC_WRITE))
                continue;
            if (op.type == X86_OP_REG)
                kill(op.reg);
            else if (op.type == X86_OP_MEM)
                store(op, {}, site);
        }
    }
};
} // namespace peelf::index
