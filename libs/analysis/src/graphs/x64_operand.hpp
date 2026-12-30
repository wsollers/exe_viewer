// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include "code_paths.hpp"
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
    // One witness per defining instruction, or per incoming argument, plus a
    // null key for an unknown arm. An argument arm has no address.
    using ArmKey = std::pair<std::optional<Rva>, std::optional<Rva>>;
    using Addresses = std::map<ArmKey, Arm>;
    static constexpr std::size_t max_choices = 16;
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
        // The pointer a load went through: an argument, an image slot or a
        // call result, and the offset of the load before it, if any.
        struct Path {
            Source root{};
            Rva object{};
            Offset first{}, bias{};
            unsigned depth{};
        } path{};
        std::shared_ptr<const Addresses> choices;
        std::shared_ptr<const Sequence> sequence;
        bool materialized() const {
            return source == Source::address || source == Source::alternatives;
        }
    };
    struct ReceiverHome {
        Rva origin;
        bool private_word;
    };
    // Virtual targets saved in the frame and the places their receivers came from.
    struct Saved {
        std::map<Offset, Value> slots;
        std::map<Offset, ReceiverHome> homes;
        std::map<Rva, Rva> globals;
    };
    struct Incoming {
        Offset rsp{};
        Rva frame{}, branch{};
        Saved saved;
        std::map<unsigned, Value> registers;
        std::map<Offset, Value> homes;
        Selector selector;
        bool compatible{true}, private_homes{true}, merged{};
    };
    static constexpr std::size_t max_joins = 4096, max_homes = 256, max_guarded = 64;

  public:
    // Values that reach a loop header along its backedges, found by a pass
    // that assumed nothing about them. Absent locations are unknown.
    struct Back {
        Offset rsp{};
        Rva frame{};
        std::map<unsigned, Value> registers;
        std::map<Offset, Value> homes;
        bool compatible{true};
    };
    using Backs = std::map<Rva, Back>;

  private:
    const CodePaths& paths_;
    const Backs* refined_{};
    Backs* collect_{};
    bool open_{}, reached_{};
    std::array<Value, 16> regs_{};
    std::array<Value, 16> vectors_{};
    std::map<Offset, Value> homes_;
    // A saved target can outlive the receiver read. These are source locations,
    // not permission to reuse a memory value or bind an incoming parameter.
    std::map<Offset, Value> saved_slots_;
    std::map<Offset, ReceiverHome> receiver_homes_;
    std::map<Rva, Rva> global_origins_;
    std::set<Offset> exposed_;
    std::optional<Rva> procedure_;
    Rva allocation_{}, probe_size_{}, probe_return_{}, last_call_{};
    bool frame_escaped_{};
    // An address in the frame was formed at an unknown distance from a known
    // offset, which exposed_ holds. It can reach any word, also below that one,
    // so what a word holds from then on is only possible.
    bool frame_indexed_{};
    // Address expressions survive stores; aliased read identities do not. Key zero
    // denotes the current frame, independent of RSP adjustments and RBP copies.
    std::map<std::pair<Rva, Offset>, Rva> addresses_;
    std::map<Rva, Rva> reads_;
    // In an indexed frame, any store to it can change what a pointer reads.
    // former_ holds the reads before such a store. A repeated one gets its own
    // identity, and origins_ the earlier read that it can equal.
    std::map<Rva, Rva> former_, origins_;
    std::map<Rva, Rva> globals_;
    std::map<Rva, Incoming> joins_;
    // Every value a stack home had inside code that an exception can leave.
    struct Guarded {
        Extent range;
        Offset rsp{};
        Rva frame{};
        std::map<Offset, Value> homes;
    };
    std::vector<Guarded> guarded_;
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
        Rva increment, exit, end;
    };
    std::vector<Deferred> pending_;
    // The stack cursors of open loops, by the increment that ends an iteration.
    // Any other write to its word ends the claim about every later iteration.
    std::map<Rva, Offset> walks_;
    // Stores of other values to the frame matter only if a callee receives the
    // address of their object, or a call later reads the word itself.
    struct Held {
        PointerFact fact;
        Rva block;
    };
    std::vector<Held> held_;
    std::set<Offset> written_;
    std::optional<Offset> passed_, kept_;
    Rva block_{};
    static constexpr std::size_t max_held = 256, max_contents = 16;
    static constexpr Offset object_window = 4096;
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
        forget_reads();
        globals_.clear();
        regs_.fill({});
        vectors_.fill({});
        regs_[4] = fresh(Source::frame);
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

    Value frame_address(const Value& from, Offset distance, Rva site) {
        auto v = fresh(Source::frame);
        v.offset = from.offset + distance;
        v.definition = site;
        v.token = effective(from, distance);
        return v;
    }

    Rva read(Rva address, std::optional<Rva> first = {}) {
        auto& id = reads_[address];
        if (!id) {
            id = ++token_;
            if (const auto it = former_.find(address); it != former_.end())
                first = it->second;
            if (first)
                origins_[id] = *first;
        }
        return id;
    }

    void forget_reads() {
        reads_.clear();
        former_.clear();
    }

    // The first read that this value can still equal. Not an identity.
    Rva origin(Rva token) const {
        const auto it = origins_.find(token);
        return it == origins_.end() ? token : it->second;
    }

    // The earlier read of the same place through an earlier read of its pointer.
    std::optional<Rva> former(const Value& p, Offset disp) const {
        auto address = origin(p.token);
        if (address == p.token)
            return {};
        if (disp) {
            const auto it = addresses_.find({address, disp});
            if (it == addresses_.end())
                return {};
            address = it->second;
        }
        return read_origin(address);
    }

    std::optional<Rva> read_origin(Rva address) const {
        if (const auto it = reads_.find(address); it != reads_.end())
            return origin(it->second);
        if (const auto it = former_.find(address); it != former_.end())
            return it->second;
        return {};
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

    static bool same(const Value& a, const Value& b) {
        return a.token && a.token == b.token && a.definition == b.definition &&
               a.source == b.source && a.width == b.width;
    }

    // Every justified arm survives, and any side without one stays an unknown
    // arm. An argument is an arm only beside another candidate. Otherwise each
    // partly overwritten register would look like a selection.
    Value combine(const Value& a, const Value& b, const Selector& first = {},
                  const Selector& second = {}) {
        if (same(a, b))
            return a;
        const auto argument = [](const Value& v) {
            return v.source == Source::argument && v.width == 8;
        };
        if (!a.materialized() && !b.materialized() &&
            !(argument(a) && argument(b) && a.address != b.address))
            return {};
        auto choices = std::make_shared<Addresses>();
        const auto add = [&](const Value& value, const Selector& arm) {
            if (value.choices)
                choices->insert(value.choices->begin(), value.choices->end());
            else if (value.source == Source::address)
                choices->emplace(ArmKey{value.definition, {}}, Arm{value.address, arm});
            else if (argument(value))
                choices->emplace(ArmKey{value.definition, value.address}, Arm{{}, arm});
            else
                choices->emplace(ArmKey{}, Arm{{}, arm});
        };
        add(a, first);
        const auto known = choices->size();
        add(b, second);
        if (choices->size() == known && a.materialized())
            return a;
        if (choices->size() > max_choices) {
            while (choices->size() >= max_choices)
                choices->erase(std::prev(choices->end()));
            choices->emplace(ArmKey{}, Arm{});
        }
        auto result = fresh(Source::alternatives);
        result.choices = std::move(choices);
        return result;
    }

    // Values worth keeping where paths meet. Scalars are not pointers, and a
    // stack_load home only names a location whose contents were never seen.
    static bool lasting(const Value& v) {
        switch (v.source) {
        case Source::address:
        case Source::alternatives:
        case Source::argument:
        case Source::result:
        case Source::load:
        case Source::storage:
        case Source::frame:
        case Source::derived_address:
        case Source::loop_seed:
        case Source::advanced:
        case Source::iterator:
            return v.token != 0;
        case Source::opaque:
            return v.token != 0 && v.width == 8;
        default:
            return false;
        }
    }

    // The reload of a stored selection is unconditional, but which store it
    // reads now depends on the path.
    static void unplace(Value& v) {
        if (v.source == Source::alternatives) {
            v.definition = 0;
            v.spill.reset();
        }
    }

    template <typename Map> static Value at(const Map& values, typename Map::key_type key) {
        const auto it = values.find(key);
        return it == values.end() ? Value{} : it->second;
    }

    template <typename State> void snapshot(State& out) const {
        for (unsigned i = 0; i < regs_.size(); ++i)
            if (i != 4 && (lasting(regs_[i]) ||
                           (regs_[i].source == Source::stack_load && regs_[i].width == 8)))
                out.registers.emplace(i, regs_[i]);
        for (const auto& [offset, v] : homes_) {
            if (out.homes.size() >= max_homes)
                break;
            if (lasting(v))
                unplace(out.homes.emplace(offset, v).first->second);
        }
    }

    template <typename State>
    void merge(State& out, const Selector& first = {}, const Selector& second = {}) {
        for (unsigned i = 0; i < regs_.size(); ++i)
            if (i != 4 && regs_[i].materialized())
                out.registers.try_emplace(i);
        for (const auto& [offset, v] : homes_)
            if (v.materialized() && out.homes.size() < max_homes)
                out.homes.try_emplace(offset);
        for (auto& [index, v] : out.registers)
            v = combine(v, regs_[index], first, second);
        for (auto& [offset, v] : out.homes)
            v = combine(v, at(homes_, offset), first, second);
        std::erase_if(out.registers, [](const auto& r) { return !r.second.token; });
        std::erase_if(out.homes, [](const auto& h) { return !h.second.token; });
    }

    static bool saved_slot(const Value& v) {
        return v.source == Source::load && v.receiver && v.spill && v.width == 8 && v.offset >= 0 &&
               v.offset % 8 == 0;
    }

    // Words this path knows, and those an earlier call left as locations only.
    Saved saved() const {
        Saved out{saved_slots_, receiver_homes_, global_origins_};
        for (const auto& [offset, v] : homes_)
            if (saved_slot(v) && out.slots.size() < max_homes)
                out.slots.emplace(offset, v);
        std::set<Rva> receivers;
        for (const auto& [offset, v] : out.slots)
            receivers.insert(origin(v.receiver));
        for (const auto& [offset, v] : homes_)
            if (v.width == 8 && receivers.contains(origin(v.token)))
                out.homes.insert_or_assign(offset, ReceiverHome{origin(v.token), true});
        for (const auto& [address, id] : globals_)
            if (const auto first = read_origin(id); first && receivers.contains(*first))
                out.globals.insert_or_assign(address, *first);
        return out;
    }

    // Only what every path into a join left the same.
    static void meet(Saved& out, const Saved& other) {
        std::erase_if(out.slots, [&](const auto& s) {
            const auto it = other.slots.find(s.first);
            return it == other.slots.end() || !same(s.second, it->second) ||
                   s.second.spill != it->second.spill;
        });
        std::erase_if(out.homes, [&](auto& h) {
            const auto it = other.homes.find(h.first);
            if (it == other.homes.end() || it->second.origin != h.second.origin)
                return true;
            h.second.private_word &= it->second.private_word;
            return false;
        });
        std::erase_if(out.globals, [&](const auto& g) {
            const auto it = other.globals.find(g.first);
            return it == other.globals.end() || it->second != g.second;
        });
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
            if (joins_.size() <= max_joins) {
                snapshot(path);
                path.saved = saved();
            }
            return;
        }
        path.compatible &= path.rsp == regs_[4].offset && path.frame == frame_;
        // Keep each predecessor's actual conditional, not the jump to
        // the join. An else-if ladder can have several different tests.
        const bool split =
            path.selector && path_ &&
            (path.selector->site != path_->site || path.selector->taken != path_->taken);
        path.merged = true;
        if (!split)
            path.selector.reset();
        merge(path, path.selector, split ? path_ : Selector{});
        meet(path.saved, saved());
    }

    void backedge(Rva target) {
        if (!collect_)
            return;
        auto [it, first] = collect_->try_emplace(target);
        auto& back = it->second;
        if (first) {
            back.rsp = regs_[4].offset;
            back.frame = frame_;
            snapshot(back);
            const auto other = [](const auto& v) { return !v.second.materialized(); };
            std::erase_if(back.registers, other);
            std::erase_if(back.homes, other);
        } else {
            back.compatible &= back.rsp == regs_[4].offset && back.frame == frame_;
            merge(back);
        }
    }

    void transfer_to(Rva target, Rva site) {
        if (target > site)
            branch(target, site);
        else
            backedge(target);
    }

    void resume() {
        path_.reset();
        saved_slots_.clear();
        receiver_homes_.clear();
        global_origins_.clear();
        forget_reads();
        vectors_.fill({});
    }

    // The value is one possibility beside others that are not known.
    Value possible(const Value& v) {
        if (v.source != Source::argument || v.width != 8)
            return combine(v, {});
        auto result = fresh(Source::alternatives);
        result.choices = std::make_shared<Addresses>(
            Addresses{{ArmKey{v.definition, v.address}, Arm{}}, {ArmKey{}, Arm{}}});
        return result;
    }

    void guard(Rva site, Rva next) {
        for (const auto& range : paths_.regions(site, next)) {
            if (guarded_.size() == max_guarded)
                return;
            auto& g = guarded_.emplace_back(range, regs_[4].offset, frame_);
            for (const auto& [offset, v] : homes_)
                if (g.homes.size() < max_homes)
                    if (auto word = possible(v); word.token)
                        g.homes.emplace(offset, std::move(word));
        }
    }

    // Some edge into this instruction has no known source, such as the return
    // from a catch handler. Known values stay possible but never complete.
    void unknown_predecessor(Rva site, Rva next) {
        resume();
        for (unsigned i = 0; i < regs_.size(); ++i)
            if (i != 4)
                regs_[i] = combine(regs_[i], {});
        for (auto& [offset, v] : homes_)
            v = possible(v);
        const auto* range = procedure_ ? paths_.guarded(site, next) : nullptr;
        const auto from = std::ranges::find_if(guarded_, [&](const Guarded& g) {
            return range && g.range.start == range->start && g.range.end == range->end;
        });
        if (from != guarded_.end()) {
            if (!reached_) {
                regs_[4].offset = from->rsp;
                regs_[4].token = ++token_;
                frame_ = from->frame;
                reached_ = true;
            }
            if (regs_[4].offset == from->rsp && frame_ == from->frame) {
                for (const auto& [offset, v] : from->homes)
                    if (auto& home = homes_[offset]; home.token)
                        home = combine(home, v);
                    else
                        home = v;
            }
        }
        for (auto& [offset, v] : homes_)
            unplace(v);
        std::erase_if(homes_, [](const auto& h) { return !h.second.token; });
        private_homes_ = false;
        // Only a handler that resumes here can have formed an address that a
        // later call writes through. Any other source leaves the frame open.
        if (!range || !paths_.handlers_complete())
            frame_escaped_ = true;
        if (!procedure_ || !reached_)
            return;
        paths_.handler_exposures(*procedure_,
                                 [&](const HandlerExposure& e) { exposed_.insert(e.offset); });
        paths_.handler_stores(*procedure_, [&](const HandlerStore& s) {
            auto v = fresh(Source::address);
            v.address = s.address;
            v.definition = s.definition;
            auto& home = homes_[regs_[4].offset + s.offset];
            home = combine(home.materialized() ? home : combine(v, {}), v);
        });
    }

    bool survives_call(Offset offset, const Value& v, bool register_only) const {
        if (incoming_home(offset, v))
            return true;
        return private_homes_ && offset <= -8 && offset >= regs_[4].offset + 32 &&
               v.materialized() && v.width == 8 && register_only;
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
        report_walks(site);
        if (insn.id == X86_INS_CMP && x.op_count == 2 && dst.size == 8 && src.type == X86_OP_REG) {
            const auto end = reg(src.reg);
            if (dst.type == X86_OP_REG &&
                (end.source == Source::address ||
                 (end.source == Source::loop_seed &&
                  end.induction_reg == viewer::cfg_norm_x86_gpr(src.reg)))) {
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
            walks_[increment_.start] = cmp.home;
            increment_ = {};
        } else if (insn.id == X86_INS_JMP && target < site) {
            for (auto& p : pending_)
                if (target == p.increment && site < p.exit && !p.fact.backedge)
                    p.fact.backedge = site;
            report_walks(site + insn.size);
            std::erase_if(pending_, [&](const Deferred& p) { return site >= p.exit; });
        }
    }

    // Code after an early backedge can still change the cursor, so a walk is
    // reported only once the whole loop has been seen.
    void report_walks(Rva site) {
        std::erase_if(pending_, [&](const Deferred& p) {
            if (!p.fact.backedge || site <= p.end)
                return false;
            if (walks_.contains(p.increment))
                report_(p.fact);
            return true;
        });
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

    // Where a value came from, for one that is neither an address, a choice
    // nor an argument.
    bool describe(const Value& v, PointerFact& out) const {
        if (v.width != 8)
            return false;
        switch (v.source) {
        case Source::storage:
            out.loaded_kind = "global";
            out.loaded_base = v.address;
            return true;
        case Source::result:
            out.loaded_kind = "return_value";
            return true;
        case Source::stack_load:
        case Source::frame:
            if (!frame_)
                return false;
            out.loaded_kind = v.source == Source::frame ? "frame_address" : "frame";
            out.loaded_base = frame_;
            out.loaded_offset = v.offset;
            return true;
        case Source::load:
            break;
        default:
            return false;
        }
        const auto& path = v.path;
        if (!path.depth)
            return false;
        if (path.root == Source::argument) {
            out.loaded_kind = "field";
            out.loaded_parameter = path.object;
        } else {
            out.loaded_kind = path.root == Source::storage ? "pointee" : "result_field";
            out.loaded_base = path.object;
        }
        out.loaded_offset = path.depth == 1 ? v.offset + path.bias : path.first;
        if (path.depth == 2)
            out.next = v.offset;
        return true;
    }

    static void locate(PointerFact& out, const PointerFact& from) {
        out.kind = from.loaded_kind;
        out.base = from.loaded_base;
        out.position = from.loaded_parameter;
        out.offset = from.loaded_offset;
        out.next = from.next;
    }

    // An object can extend upwards from the address, but a local one does not
    // reach the words above the return address.
    static bool inside(Offset object, Offset word) {
        return word >= object && word - object < object_window && (object >= 0 || word < 0);
    }

    // The address of an object stored elsewhere can be read at any later call.
    void release_source(const PointerFact& f) {
        if (f.loaded_kind == "frame_address") {
            release(*f.loaded_offset);
            if (f.kind != "frame")
                kept_ = std::min(kept_.value_or(*f.loaded_offset), *f.loaded_offset);
        } else if (f.loaded_kind == "frame") {
            release(*f.loaded_offset, true);
        }
    }

    void release(Offset object, bool word = false) {
        std::vector<PointerFact> reached;
        std::erase_if(held_, [&](const Held& h) {
            const auto offset = *h.fact.offset;
            if (h.fact.base != frame_ || (word ? offset != object : !inside(object, offset)))
                return false;
            report_(h.fact);
            written_.insert(offset);
            if (h.fact.loaded_offset)
                reached.push_back(h.fact);
            return true;
        });
        for (const auto& f : reached)
            release_source(f);
    }

    // A word that is known where its object is passed replaces every earlier
    // store to it. Name the one that counts if another could be mistaken for it.
    void report_contents(Rva site, Rva position, Offset object) {
        std::size_t count = 0;
        for (auto it = homes_.lower_bound(object); it != homes_.end() && count < max_contents;
             ++it) {
            const auto& [offset, v] = *it;
            if (!inside(object, offset))
                break;
            if (!v.spill || v.width != 8 ||
                (!written_.contains(offset) && !(passed_ && *passed_ <= offset)))
                continue;
            auto out = fact(site, "content");
            out.kind = "frame";
            out.position = position;
            out.base = frame_;
            out.offset = offset;
            out.definition = v.spill;
            report_(out);
            ++count;
        }
    }

    void report_store(const cs_x86_op& dst, const Value& value, Rva site,
                      std::optional<Rva> global) {
        if (!report_ || dst.size != 8 || dst.mem.segment)
            return;
        auto out = fact(site, "write");
        const auto p = reg(dst.mem.base);
        const bool frame = !global && !dst.mem.index && p.source == Source::frame && frame_;
        if (frame)
            std::erase_if(held_, [&](const Held& h) {
                return h.block == block_ && h.fact.base == frame_ &&
                       h.fact.offset == p.offset + dst.mem.disp;
            });
        if (!value.materialized() && value.source != Source::argument && !describe(value, out))
            return;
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
        } else if (p.source == Source::derived_address && p.address) {
            out.kind = "field";
            out.position = p.address - 1;
            out.offset = p.offset + dst.mem.disp;
        } else if ((p.source == Source::storage || p.source == Source::result) && p.width == 8) {
            out.kind = p.source == Source::storage ? "pointee" : "result_field";
            out.base = p.source == Source::storage ? p.address : p.definition;
            out.offset = dst.mem.disp;
        } else if (frame) {
            out.kind = "frame";
            out.base = frame_;
            out.offset = p.offset + dst.mem.disp;
        } else {
            return;
        }
        const auto report = [&](const PointerFact& f) {
            if (frame && value.source != Source::address && held_.size() < max_held) {
                held_.push_back({f, block_});
                return;
            }
            report_(f);
            if (frame)
                written_.insert(*f.offset);
            release_source(f);
        };
        if (value.source == Source::alternatives) {
            // Each known arm may be written. The unknown arm is not a writer.
            for (const auto& [key, arm] : *value.choices) {
                if (!key.first)
                    continue;
                out.definition = key.first;
                out.value = arm.address;
                out.source_position = key.second;
                report(out);
            }
            return;
        }
        out.definition = value.definition;
        if (value.source == Source::address)
            out.value = value.address;
        else if (value.source == Source::argument)
            out.source_position = value.address;
        report(out);
    }

    void report_selection(PointerFact out, const Value& value) const {
        out.kind = "selection";
        for (const auto& [key, arm] : *value.choices) {
            out.definition = key.first;
            out.source_position = key.second;
            out.value = arm.address;
            out.selector = arm.selector;
            report_(out);
        }
    }

    // An unresolved jump can enter anywhere in its function, so a linear value
    // there is a candidate, not the only one.
    Value reported(const Value& v) {
        return open_ && !sysv_ && v.source == Source::address ? combine(v, {}) : v;
    }

    void report_arguments(Rva site) {
        if (!report_)
            return;
        auto lowest = passed_;
        if (kept_)
            release(*kept_);
        for (unsigned i = 0; i < argument_registers_.size(); ++i) {
            const auto v = reported(regs_[argument_registers_[i]]);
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
                release(v.offset);
                report_contents(site, i, v.offset);
                lowest = std::min(lowest.value_or(v.offset), v.offset);
            } else if (v.source == Source::stack_load || (v.source == Source::load && !v.address)
                           ? describe(v, arg)
                           : false) {
                // The columns of a store say what was loaded. ABI inputs already
                // do for a global and for a field of a parameter.
                arg.kind = "loaded";
                release_source(arg);
            } else {
                continue;
            }
            arg.definition = v.definition;
            report_(arg);
        }
        passed_ = lowest;
    }

    void report_source(Rva site, const Value& value, bool dispatch) {
        if (!report_)
            return;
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
                    const auto loops = paths_.loops(seq.increment, seq.increment + 1);
                    if (site < seq.exit && !loops.empty())
                        pending_.push_back({out, seq.increment, seq.exit, loops.front().end});
                    return;
                }
                if (seq.backedge)
                    out.backedge = seq.backedge;
            }
        } else if (PointerFact from;
                   !dispatch && value.source != Source::frame && describe(value, from)) {
            // A table slot of an identified receiver is not a stored callback.
            locate(out, from);
            release_source(from);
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
            if (lea)
                return frame_address(p, disp, site);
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
        v.token = read(v.from, former(p, disp));
        v.definition = site;
        v.offset = disp;
        if (p.source == Source::argument)
            v.address = p.address + 1;
        if (p.width == 8) {
            if (p.source == Source::argument || p.source == Source::storage)
                v.path = {p.source, p.address, 0, 0, 1};
            else if (p.source == Source::result)
                v.path = {p.source, p.definition, 0, 0, 1};
            else if (p.source == Source::derived_address && p.address)
                v.path = {Source::argument, p.address - 1, 0, p.offset, 1};
            else if (p.source == Source::load && p.path.depth == 1)
                v.path = {p.path.root, p.path.object, p.offset + p.path.bias, 0, 2};
        }
        if (p.width == 8 && (p.source == Source::load || p.source == Source::stack_load ||
                             p.source == Source::storage)) {
            v.receiver = p.from;
            v.vfptr = p.definition;
        }
        return v;
    }

    // Whether the frame escaped, or code formed the address of this word itself.
    bool named(Offset relative, unsigned bytes) const {
        const auto it = exposed_.lower_bound(relative - 7);
        return frame_escaped_ || (it != exposed_.end() && *it < relative + bytes);
    }

    bool exposed(Offset relative, unsigned bytes) const {
        return frame_indexed_ || named(relative, bytes);
    }

    bool saved_dispatch(const Value& v, const Value& target, const Value& receiver, Rva site,
                        const CallBounds& bounds) const {
        const auto relative = v.offset - regs_[4].offset;
        if (named(relative, 8) || receiver.width != 8)
            return false;
        // A lower address can expose an entire aggregate, including a pointer
        // field at this offset, and an indexed one can reach any word. A mutable
        // receiver reload likewise identifies a location only. None of them
        // establishes dispatch without a site type.
        bool needs_type = frame_indexed_ || (!exposed_.empty() && *exposed_.begin() <= relative);
        const auto wanted = origin(target.receiver);
        if (wanted != origin(receiver.token)) {
            if (receiver.source == Source::stack_load) {
                const auto home = receiver_homes_.find(receiver.offset);
                if (home == receiver_homes_.end() || home->second.origin != wanted)
                    return false;
                needs_type |= !home->second.private_word;
            } else if (receiver.source == Source::storage) {
                const auto global = global_origins_.find(receiver.address);
                if (global == global_origins_.end() || global->second != wanted)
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
        return call.frame_bytes == allocation_ && call.member_call;
    }

    void store(const cs_x86_op& to, Value value, Rva site) {
        const auto p = reg(to.mem.base);
        if (p.source != Source::frame || to.mem.index || to.mem.segment || !to.size) {
            forget_reads();
            global_origins_.clear();
            if (to.mem.base != X86_REG_RIP || to.mem.segment || to.mem.index) {
                // Nothing can name a frame whose address was never formed. The
                // words above the register homes belong to the caller.
                std::erase_if(
                    homes_, [&](const auto& home) { return !private_homes_ || home.first >= 40; });
                saved_slots_.clear();
                receiver_homes_.clear();
            }
            if (p.source == Source::frame) {
                // An index can select any word of the frame, whether or not its
                // address was formed. What a word held stays only possible.
                walks_.clear();
                for (auto& [offset, v] : homes_)
                    v = possible(v);
                std::erase_if(homes_, [](const auto& h) { return !h.second.token; });
            }
            return;
        }
        const auto offset = p.offset + to.mem.disp;
        std::erase_if(walks_, [&](const auto& w) {
            return w.second < offset + to.size && offset < w.second + 8;
        });
        // Frame accesses use homes_, never the non-frame read cache. A store
        // to a private temporary cannot change a global or object field.
        const auto relative = offset - regs_[4].offset;
        if (sysv_ || to.mem.base != X86_REG_RSP || relative < 0 ||
            std::cmp_greater(relative + to.size, allocation_) || named(relative, to.size)) {
            forget_reads();
        } else if (frame_indexed_) {
            for (const auto& [address, id] : reads_)
                former_[address] = origin(id);
            reads_.clear();
        }
        homes_.erase(homes_.lower_bound(offset - 7), homes_.lower_bound(offset + to.size));
        saved_slots_.erase(saved_slots_.lower_bound(offset - 7),
                           saved_slots_.lower_bound(offset + to.size));
        receiver_homes_.erase(receiver_homes_.lower_bound(offset - 7),
                              receiver_homes_.lower_bound(offset + to.size));
        if (to.size <= 8 && value.token && value.width <= to.size) {
            value.spill = site;
            for (auto& g : guarded_)
                if (site < g.range.end && g.frame == frame_ && g.homes.size() < max_homes)
                    if (auto word = possible(value); word.token) {
                        auto& home = g.homes[offset];
                        home = home.token ? combine(home, word) : std::move(word);
                    }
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
            if (sysv_ || relative < 32 || relative % 8 || named(relative, 8))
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
        if (dst.type == X86_OP_IMM && std::cmp_greater_equal(dst.imm, base_) &&
            paths_.handler(static_cast<Rva>(dst.imm) - base_)) {
            // A termination handler runs on this frame and can write any of it.
            homes_.clear();
            saved_slots_.clear();
            receiver_homes_.clear();
            global_origins_.clear();
            return;
        }
        std::erase_if(saved_slots_, [&](const auto& h) { return !private_word(h.first); });
        for (const auto& [offset, v] : homes_)
            if (saved_slot(v) && private_word(offset))
                saved_slots_.emplace(offset, v);
        if (saved_slots_.empty()) {
            receiver_homes_.clear();
            global_origins_.clear();
        } else {
            std::set<Rva> receivers;
            for (const auto& [offset, v] : saved_slots_)
                receivers.insert(origin(v.receiver));
            const auto private_receiver = [&](Offset offset) {
                return private_word(offset) && !frame_indexed_ &&
                       (exposed_.empty() || *exposed_.begin() > offset - rsp);
            };
            std::erase_if(receiver_homes_, [&](const auto& h) {
                return !receivers.contains(h.second.origin) ||
                       h.first - rsp < *area().outgoing_bytes;
            });
            for (auto& [offset, home] : receiver_homes_)
                home.private_word &= private_receiver(offset);
            for (const auto& [offset, v] : homes_)
                if (v.width == 8 && receivers.contains(origin(v.token)) &&
                    offset - rsp >= *area().outgoing_bytes)
                    receiver_homes_[offset] = {origin(v.token), private_receiver(offset)};
            std::erase_if(global_origins_,
                          [&](const auto& g) { return !receivers.contains(g.second); });
            for (const auto& [address, id] : globals_)
                if (const auto first = read_origin(id); first && receivers.contains(*first))
                    global_origins_[address] = *first;
        }
        std::erase_if(homes_, [&](const auto& h) {
            return !survives_call(h.first, h.second, true) ||
                   (!incoming_home(h.first, h.second) && !area().register_only);
        });
        for (auto& [offset, v] : homes_)
            unplace(v);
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
    // refined holds the backedge values an earlier pass found through collect.
    X64OperandFlow(const IBinaryImage& image, const std::function<void(const PointerFact&)>& report,
                   const CodePaths& paths, const Backs* refined = {}, Backs* collect = {})
        : paths_(paths), refined_(refined), collect_(collect), base_(image.image_base()),
          report_(report), sysv_(image.format() == Format::ELF),
          argument_registers_(sysv_ ? std::span<const unsigned>(sysv_registers)
                                    : std::span<const unsigned>(windows_registers)) {
        const auto* cfg = sysv_ ? nullptr : image.pe_load_config_directory();
        if (cfg && cfg->size >= 0x80 && cfg->guard_cf_dispatch_function_pointer &&
            cfg->guard_cf_dispatch_function_pointer >= base_)
            guard_ = cfg->guard_cf_dispatch_function_pointer - base_;
        forget();
    }

    void begin(Rva site, Rva next, bool entry, bool interrupted) {
        if (entry || interrupted) {
            joins_.clear();
            guarded_.clear();
            pending_.clear();
            walks_.clear();
            held_.clear();
            written_.clear();
            passed_.reset();
            kept_.reset();
            block_ = site;
            increment_ = {};
            comparison_ = {};
            forget();
            incoming_ = 0;
            open_ = paths_.open(site);
            reached_ = true;
            exposed_.clear();
            origins_.clear();
            allocation_ = probe_size_ = probe_return_ = last_call_ = 0;
            frame_escaped_ = !entry;
            frame_indexed_ = false;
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
        } else {
            const bool joined = !joins_.empty() && joins_.begin()->first <= site;
            const bool labelled = paths_.labelled(site, next);
            reached_ = falls_through_ || joined;
            if (joined || labelled)
                block_ = site;
            if (joined)
                join(site);
            if (labelled)
                unknown_predecessor(site, next);
        }
        if (!frame_)
            frame_ = site;
        falls_through_ = true;
    }

    void join(Rva site) {
        const bool skipped = increment_.stored && site == increment_.header;
        const auto cursor = regs_[4].offset + increment_.offset;
        Value seed;
        auto it = joins_.find(site);
        if (skipped && it != joins_.end() && !it->second.merged &&
            it->second.rsp == regs_[4].offset)
            seed = at(it->second.homes, cursor);
        if (falls_through_)
            branch(site, site);
        it = joins_.find(site);
        if (it != joins_.end() && it->second.compatible && it == joins_.begin()) {
            auto& path = it->second;
            auto selector = path.merged ? Selector{} : std::move(path.selector);
            resume();
            path_ = std::move(selector);
            regs_[4].offset = path.rsp;
            regs_[4].token = ++token_;
            for (unsigned i = 0; i < regs_.size(); ++i)
                if (i != 4)
                    regs_[i] = at(path.registers, i);
            frame_ = path.frame;
            private_homes_ = path.private_homes;
            homes_ = std::move(path.homes);
            saved_slots_ = std::move(path.saved.slots);
            receiver_homes_ = std::move(path.saved.homes);
            global_origins_ = std::move(path.saved.globals);
            if (seed.source == Source::address && !paths_.code(seed.address) &&
                !exposed(increment_.offset, 8)) {
                seed.source = Source::loop_seed;
                homes_[cursor] = seed;
            }
        } else {
            forget();
            known_entry_ = false;
        }
        joins_.erase(joins_.begin(), joins_.upper_bound(site));
    }

    // A value survives a header only if no instruction of the loop can change
    // it, or as one arm beside what the backedges carry. Paths that enter the
    // loop below its header also reach the header along those backedges.
    void loop_header(Rva site, std::span<const CodeLoop> loops, const CallBounds& bounds) {
        block_ = site;
        const auto before = regs_;
        const auto old_homes = homes_;
        const auto& loop = loops.front();
        const bool exact = loops.size() == 1 && loop.header == site;
        const auto first = joins_.upper_bound(site), last = joins_.upper_bound(loop.end);
        if (!reached_ && first != last) {
            regs_[4].offset = first->second.rsp;
            frame_ = first->second.frame;
        }
        const auto rsp = regs_[4].offset;
        bool stable = exact && !loop.opaque && (reached_ || first != last);
        bool private_homes = private_homes_ || !reached_;
        for (auto it = first; it != last && stable; ++it) {
            const auto& path = it->second;
            stable = path.compatible && path.rsp == rsp && path.frame == frame_;
            private_homes &= path.private_homes;
        }
        if (!stable) {
            forget();
            frame_ = site;
        } else {
            resume();
            private_homes_ = private_homes;
            const auto killed = [&](unsigned i) { return ((loop.registers >> i) & 1u) != 0; };
            const auto placed = [&](const CodeLoop::Store& s) -> std::optional<Offset> {
                const auto base = static_cast<unsigned>(s.base);
                if (base == 4)
                    return rsp + s.offset;
                if (!reached_ || killed(base) || before[base].source != Source::frame)
                    return {};
                return before[base].offset + s.offset;
            };
            // The frame offsets a register can hold on the paths into the loop.
            const auto entered = [&](unsigned i) {
                std::vector<Offset> out;
                if (i == 4) // The jumps into the loop can have restored it.
                    out.push_back(rsp);
                else if (reached_ && before[i].source == Source::frame)
                    out.push_back(before[i].offset);
                for (auto it = first; i != 4 && it != last; ++it)
                    if (const auto v = at(it->second.registers, i); v.source == Source::frame)
                        out.push_back(v.offset);
                return out;
            };
            if (loop.exposes)
                private_homes_ = false;
            for (const auto& e : loop.frames) {
                if (e.base == 4)
                    private_homes_ = false;
                for (const auto offset : entered(static_cast<unsigned>(e.base)))
                    exposed_.insert(offset + e.offset - rsp);
            }
            frame_escaped_ |= loop.escapes;
            for (unsigned i = 0; i < regs_.size(); ++i)
                if ((((loop.indexes | loop.scales) >> i) & 1u) && !entered(i).empty()) {
                    frame_indexed_ = true;
                    frame_escaped_ |= ((loop.scales >> i) & 1u) != 0;
                }
            bool any_home = loop.aliased, register_only = true, handled = false;
            std::vector<Extent> written;
            for (const auto& s : loop.stores) {
                const auto offset = placed(s);
                any_home |= !offset;
                if (offset)
                    written.push_back({static_cast<Rva>(*offset), s.size});
            }
            for (const auto& call : loop.calls) {
                handled |= call.target && paths_.handler(*call.target);
                register_only &= bounds && procedure_ && call.target && private_homes_ &&
                                 bounds(*procedure_, call.site, call.target).register_only;
            }
            // The cursor or bound of a table walk names data, and its word is
            // above the area a callee owns. Only an exposed one can change.
            // An indexed store into the frame can change it as well.
            bool spans = (loop.spans >> 4) & 1u;
            for (unsigned i = 0; i < regs_.size(); ++i)
                spans |= ((loop.spans >> i) & 1u) &&
                         (before[i].source == Source::frame || (killed(i) && loop.exposes));
            const auto walks = [&](Offset offset, const Value& v) {
                return !spans &&
                       (v.source == Source::advanced ||
                        (v.source == Source::address && !paths_.code(v.address))) &&
                       offset - rsp >= 32 && !exposed(offset - rsp, 8);
            };
            const auto home_killed = [&](Offset offset, const Value& v) {
                if (handled ||
                    (!walks(offset, v) && (any_home || (!loop.calls.empty() &&
                                                        !survives_call(offset, v, register_only)))))
                    return true;
                return std::ranges::any_of(written, [&](const Extent& w) {
                    const auto at = static_cast<Offset>(w.start);
                    return offset < at + static_cast<Offset>(w.end) && at < offset + 8;
                });
            };
            const Back* back = nullptr;
            if (refined_)
                if (const auto it = refined_->find(site);
                    it != refined_->end() && it->second.compatible && it->second.rsp == rsp &&
                    it->second.frame == frame_)
                    back = &it->second;
            const bool label = paths_.labelled(site + 1, loop.end + 1);
            const auto meet = [&](const Value& direct, bool overwritten, const auto& carried,
                                  const auto& entering) {
                if (overwritten)
                    return reached_ ? combine(direct, carried()) : carried();
                auto v = reached_ ? direct : entering(first->second);
                for (auto it = first; it != last; ++it)
                    v = combine(v, entering(it->second));
                return label ? combine(v, {}) : v;
            };
            for (unsigned i = 0; i < regs_.size(); ++i) {
                if (i == 4)
                    continue;
                const auto entering = [&](const Incoming& path) { return at(path.registers, i); };
                const auto carried = [&] { return back ? at(back->registers, i) : Value{}; };
                regs_[i] = meet(before[i], killed(i), carried, entering);
            }
            std::set<Offset> offsets;
            const auto collect = [&](const auto& homes) {
                for (const auto& [offset, v] : homes)
                    if (offsets.size() < max_homes)
                        offsets.insert(offset);
            };
            collect(old_homes);
            for (auto it = first; it != last; ++it)
                collect(it->second.homes);
            if (back)
                collect(back->homes);
            homes_.clear();
            for (const auto offset : offsets) {
                const auto entering = [&](const Incoming& path) { return at(path.homes, offset); };
                const auto carried = [&] { return back ? at(back->homes, offset) : Value{}; };
                const auto direct = at(old_homes, offset);
                const auto& present = reached_ ? direct : entering(first->second);
                auto v = meet(direct, home_killed(offset, present), carried, entering);
                unplace(v);
                if (lasting(v))
                    homes_.emplace(offset, std::move(v));
            }
        }
        if (!exact || !loop.unique || !report_)
            return;
        // Only the induction recognizer can consume a pre-loop address seed.
        for (unsigned i = 0; i < regs_.size(); ++i) {
            if (before[i].source != Source::address || paths_.code(before[i].address) ||
                (stable && !((loop.registers >> i) & 1u)))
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
        if (incoming_ && incoming_ == receiver.token && !open_)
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
        v = reported(v);
        if (row.kind != "dispatch") {
            inputs(row);
            report_arguments(row.site);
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
        if (!out.slot_offset) {
            auto word = v;
            const std::pair<const Offset, Value>* saved = nullptr;
            const auto find = [&](const auto& slots, const auto& match) {
                if (const auto it = std::ranges::find_if(slots, match); it != slots.end())
                    saved = &*it;
            };
            if (v.source == Source::stack_load && v.definition > last_call_) {
                find(saved_slots_, [&](const auto& s) { return s.first == v.offset; });
            } else if (saved_slot(v)) {
                // The target is still known, but its receiver was read again.
                const auto kept = [&](const auto& s) {
                    return same(s.second, v) && s.second.spill == v.spill;
                };
                find(saved_slots_, kept);
                if (!saved && frame_indexed_)
                    find(homes_, kept);
                if (saved) {
                    word.offset = saved->first;
                    word.definition = x.operands[0].type == X86_OP_MEM ? row.site : v.definition;
                    word.spill.reset();
                }
            }
            if (saved && saved_dispatch(word, saved->second, receiver, row.site, bounds)) {
                const auto& slot = saved->second;
                out.receiver_entry.reset();
                out.vfptr_load = slot.vfptr;
                out.slot_load = slot.definition;
                out.slot_offset = static_cast<Rva>(slot.offset);
                out.spill = slot.spill;
                out.definition = slot.definition;
            }
        }
        if (row.kind != "dispatch")
            report_source(row.site, v, out.slot_offset.has_value());
        return out;
    }

    void step(const cs_insn& insn, std::optional<Rva> memory, const CallBounds& bounds) {
        const auto& detail = *insn.detail;
        const auto& x = detail.x86;
        const auto site = insn.address - base_;
        const auto& dst = x.operands[0];
        guard(site, site + insn.size);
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
            block_ = site;
            // The callee overwrites whatever lies below the stack pointer.
            std::erase_if(held_, [&](const Held& h) {
                return regs_[4].source == Source::frame && h.fact.base == frame_ &&
                       *h.fact.offset < regs_[4].offset;
            });
            nested_call(dst, site, bounds);
            forget_reads();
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
                const auto index = src.mem.index ? reg(src.mem.index) : Value{};
                const bool based = base.source == Source::frame;
                const bool indexed = index.source == Source::frame;
                if (based || indexed) {
                    if (src.mem.segment || x.addr_size != 8 ||
                        (indexed && (based || src.mem.scale != 1)))
                        frame_escaped_ = true;
                    else
                        exposed_.insert((based ? base : index).offset + src.mem.disp -
                                        regs_[4].offset);
                    frame_indexed_ |= src.mem.index != X86_REG_INVALID;
                }
            } else if (src.type == X86_OP_REG && src.reg == X86_REG_RSP && insn.id == X86_INS_MOV) {
                frame_escaped_ = true;
            }
        }
        // An addition moves the address of a frame word, as another LEA does.
        if (!sysv_ && x.op_count && dst.type == X86_OP_REG && dst.size == 8 &&
            dst.reg != X86_REG_RSP) {
            const auto address = reg(dst.reg);
            const auto step = x64_register_step(insn);
            if (address.source == Source::frame && step) {
                auto& v = regs_[static_cast<unsigned>(viewer::cfg_norm_x86_gpr(dst.reg))];
                v = frame_address(address, *step, site);
                exposed_.insert(v.offset - regs_[4].offset);
                return;
            }
            const auto more = insn.id == X86_INS_ADD && x.operands[1].type == X86_OP_REG
                                  ? reg(x.operands[1].reg)
                                  : Value{};
            for (const auto& v : {address, more})
                if ((insn.id == X86_INS_ADD || insn.id == X86_INS_SUB) &&
                    v.source == Source::frame) {
                    exposed_.insert(v.offset - regs_[4].offset);
                    frame_indexed_ = true;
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
            insn.id == X86_INS_VZEROALL || insn.id == X86_INS_ENTER || x64_hidden_store(insn)) {
            forget();
            return;
        }
        if (report_ && insn.id == X86_INS_RET && regs_[0].width == 8) {
            const auto& value = regs_[0];
            auto returned = fact(site, "return");
            PointerFact from;
            if (value.source == Source::argument) {
                returned.kind = "parameter";
                returned.source_position = value.address;
            } else if (value.source == Source::address) {
                returned.kind = "address";
                returned.value = value.address;
            } else if (value.source != Source::frame && describe(value, from)) {
                locate(returned, from);
                release_source(from);
            }
            returned.definition = value.definition;
            if (!returned.kind.empty())
                report_(returned);
        }
        if (insn.id == X86_INS_LOOP || insn.id == X86_INS_LOOPE || insn.id == X86_INS_LOOPNE ||
            insn.id == X86_INS_XBEGIN)
            forget();
        if (insn.id == X86_INS_JMP && dst.type != X86_OP_IMM)
            for (const auto target : paths_.targets(site))
                transfer_to(target, site);
        if (x.op_count == 1 && dst.type == X86_OP_IMM && std::cmp_greater_equal(dst.imm, base_)) {
            for (unsigned i = 0; i < detail.groups_count; ++i) {
                if (detail.groups[i] == CS_GRP_JUMP || detail.groups[i] == CS_GRP_BRANCH_RELATIVE) {
                    const bool conditional = insn.id != X86_INS_JMP && insn.mnemonic[0] == 'j';
                    block_ = site;
                    if (conditional)
                        path_ = PointerSelector{site, insn.mnemonic, true};
                    transfer_to(static_cast<Rva>(dst.imm) - base_, site);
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
        if (x64_hidden_rax(insn))
            kill(X86_REG_RAX);
        for (unsigned i = 0; i < x.op_count; ++i) {
            const auto& op = x.operands[i];
            if (op.type == X86_OP_REG && (op.access & CS_AC_WRITE))
                kill(op.reg);
            else if (const auto size = x64_written(insn, i)) {
                auto word = op;
                word.size = static_cast<std::uint8_t>(*size);
                store(word, {}, site);
            }
        }
    }
};
} // namespace peelf::index
