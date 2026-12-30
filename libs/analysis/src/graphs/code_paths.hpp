// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include "x86_register.hpp"

#include <peelf/analysis/graphs/transfers.hpp>
#include <peelf/foundation/endian_reader.hpp>
#include <peelf/images/common/image_layout.hpp>

#include <capstone/capstone.h>

#include <algorithm>
#include <array>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <tuple>
#include <utility>
#include <vector>

namespace peelf::index {

// What one natural or irreducible loop may change, over every instruction
// between its header and the last edge that can return to any label inside it.
struct CodeLoop {
    struct Store {
        int base{};
        std::int64_t offset{};
        unsigned size{};
    };
    struct Call {
        std::uint64_t site{};
        std::optional<std::uint64_t> target;
    };
    std::uint64_t header{}, end{};
    std::uint16_t registers{};
    std::uint16_t spans{}; // Registers that place a store at no known offset.
    bool unique{};         // One edge returns to the header.
    bool opaque{};         // The stack pointer moves, or a bound was reached.
    bool aliased{};        // A store that no frame offset bounds, or too many effects.
    bool exposes{};        // The stack pointer is copied or its address is formed.
    bool escapes{};        // The same, at no known offset.
    // Registers whose value at the start of the loop, plus an unknown distance,
    // is an address that the loop forms. A scaled one can be anywhere.
    std::uint16_t indexes{}, scales{};
    std::vector<Store> stores;
    // Addresses at a known distance from what a register holds at that start.
    std::vector<Store> frames;
    std::vector<Call> calls;
};

// A constant address a handler writes into the frame of the function it serves.
struct HandlerStore {
    std::uint64_t handler{}, definition{}, address{};
    std::int64_t offset{};
};

// A word of the protected function's frame whose address a handler forms.
struct HandlerExposure {
    std::uint64_t handler{};
    std::int64_t offset{};
};

// How many bytes an instruction may write through a memory operand. Zero means no
// known extent. Capstone labels many stores as reads, among them movups, fstp, rol
// and cmpxchg, so a first operand counts as written unless the instruction reads it.
[[nodiscard]] inline std::optional<unsigned> x64_written(const cs_insn& insn, unsigned operand) {
    const auto& x = insn.detail->x86;
    const auto& op = x.operands[operand];
    if (op.type != X86_OP_MEM)
        return {};
    if (!(op.access & CS_AC_WRITE)) {
        if (operand)
            return {};
        switch (insn.id) {
        case X86_INS_BT:
        case X86_INS_CALL:
        case X86_INS_CLDEMOTE:
        case X86_INS_CLFLUSH:
        case X86_INS_CLFLUSHOPT:
        case X86_INS_CLWB:
        case X86_INS_CMP:
        case X86_INS_CMPSB:
        case X86_INS_CMPSD:
        case X86_INS_CMPSQ:
        case X86_INS_CMPSW:
        case X86_INS_DIV:
        case X86_INS_FADD:
        case X86_INS_FBLD:
        case X86_INS_FCOM:
        case X86_INS_FCOMP:
        case X86_INS_FDIV:
        case X86_INS_FDIVR:
        case X86_INS_FIADD:
        case X86_INS_FICOM:
        case X86_INS_FICOMP:
        case X86_INS_FIDIV:
        case X86_INS_FIDIVR:
        case X86_INS_FILD:
        case X86_INS_FIMUL:
        case X86_INS_FISUB:
        case X86_INS_FISUBR:
        case X86_INS_FLD:
        case X86_INS_FLDCW:
        case X86_INS_FLDENV:
        case X86_INS_FMUL:
        case X86_INS_FRSTOR:
        case X86_INS_FSUB:
        case X86_INS_FSUBR:
        case X86_INS_FXRSTOR:
        case X86_INS_FXRSTOR64:
        case X86_INS_IDIV:
        case X86_INS_IMUL:
        case X86_INS_JMP:
        case X86_INS_LCALL:
        case X86_INS_LDMXCSR:
        case X86_INS_LJMP:
        case X86_INS_MUL:
        case X86_INS_NOP:
        case X86_INS_PREFETCH:
        case X86_INS_PREFETCHNTA:
        case X86_INS_PREFETCHT0:
        case X86_INS_PREFETCHT1:
        case X86_INS_PREFETCHT2:
        case X86_INS_PREFETCHW:
        case X86_INS_PREFETCHWT1:
        case X86_INS_PTWRITE:
        case X86_INS_PUSH:
        case X86_INS_TEST:
        case X86_INS_VLDMXCSR:
        case X86_INS_XRSTOR:
        case X86_INS_XRSTOR64:
            return {};
        default:
            break;
        }
    }
    switch (insn.id) {
    case X86_INS_BTC:
    case X86_INS_BTR:
    case X86_INS_BTS: // A bit number in a register can select another word.
        return x.operands[1].type == X86_OP_REG ? 0u : unsigned{op.size};
    case X86_INS_FNSAVE:
    case X86_INS_FXSAVE:
    case X86_INS_FXSAVE64:
    case X86_INS_XSAVE:
    case X86_INS_XSAVE64:
    case X86_INS_XSAVEC:
    case X86_INS_XSAVEC64:
    case X86_INS_XSAVEOPT:
    case X86_INS_XSAVEOPT64:
    case X86_INS_XSAVES:
    case X86_INS_XSAVES64: // Capstone gives these the size of one word.
        return 0u;
    default:
        return unsigned{op.size};
    }
}

// Stores whose address is not a memory operand.
[[nodiscard]] inline bool x64_hidden_store(const cs_insn& insn) {
    return insn.id == X86_INS_MASKMOVDQU || insn.id == X86_INS_VMASKMOVDQU ||
           insn.id == X86_INS_MASKMOVQ || insn.id == X86_INS_CLZERO || insn.id == X86_INS_MOVDIR64B;
}

// Capstone does not list RAX among the registers these write.
[[nodiscard]] inline bool x64_hidden_rax(const cs_insn& insn) {
    return insn.id == X86_INS_CMPXCHG || insn.id == X86_INS_XLATB;
}

// How far an instruction moves the address in its register operand.
[[nodiscard]] inline std::optional<std::int64_t> x64_register_step(const cs_insn& insn) {
    const auto& x = insn.detail->x86;
    if (!x.op_count || x.operands[0].type != X86_OP_REG || x.operands[0].size != 8)
        return {};
    if (insn.id == X86_INS_INC || insn.id == X86_INS_DEC)
        return insn.id == X86_INS_INC ? 1 : -1;
    if (x.op_count != 2 || x.operands[1].type != X86_OP_IMM ||
        !std::in_range<std::int32_t>(x.operands[1].imm))
        return {};
    if (insn.id == X86_INS_ADD)
        return x.operands[1].imm;
    if (insn.id == X86_INS_SUB)
        return -x.operands[1].imm;
    return {};
}

// One instruction that writes a counted run of memory.
[[nodiscard]] inline bool x64_repeated_store(const cs_insn& insn) {
    const auto& x = insn.detail->x86;
    switch (insn.id) {
    case X86_INS_STOSB:
    case X86_INS_STOSW:
    case X86_INS_STOSD:
    case X86_INS_STOSQ:
    case X86_INS_INSB:
    case X86_INS_INSW:
    case X86_INS_INSD:
    case X86_INS_MOVSB:
    case X86_INS_MOVSW:
    case X86_INS_MOVSQ:
        break;
    case X86_INS_MOVSD: // Also a vector move.
        if (x.op_count == 2 && x.operands[0].type == X86_OP_MEM && x.operands[1].type == X86_OP_MEM)
            break;
        return false;
    default:
        return false;
    }
    return x.prefix[0] == X86_PREFIX_REP || x.prefix[0] == X86_PREFIX_REPNE;
}

// Control flow that a linear decode cannot know when it reaches an instruction:
// loops, switch targets, and labels with predecessors outside the visible edges.
// The first pass keeps branches and written locations of one run at a time, not
// instructions. A run is code between two resets of the operand flow. One body can
// hold several runs, for instance around bytes that do not decode.
class CodePaths {
    using Rva = std::uint64_t;
    static constexpr std::size_t max_run = 1u << 18;
    static constexpr std::size_t max_work = 1u << 22;
    static constexpr std::size_t max_entries = 1u << 14;
    static constexpr std::size_t max_stores = 1024, max_calls = 16;

    struct Edge {
        Rva site{}, target{};
    };
    struct Effect {
        Rva site{};
        std::uint16_t registers{}, spans{};
        bool stack{}, exposes{}, escapes{}, aliased{}, stores{}, call{};
        CodeLoop::Store store;
        std::optional<Rva> target;
        // A register that receives the value of another plus this distance, and
        // plus an unknown one if the address is indexed.
        int to{-1}, from{-1}, index{-1};
        std::int64_t distance{};
        bool forms{}, indexed{}, scaled{};
    };
    // What a register can hold inside a loop: values that registers had at its
    // start, each at a known distance, or at an unknown one for a loose base.
    // A base with too many known distances can be anywhere.
    struct Origins {
        struct Known {
            int base{};
            std::int64_t distance{};
            // Where it was last formed from a register that the loop never
            // changes, and the first label that a later round took it to since.
            Rva formed{}, carried{~Rva{}};
        };
        std::array<Known, 4> known{};
        unsigned count{};
        std::uint16_t bases{}, loose{}, anywhere{};

        // True if this adds a value, or a fresher source of one.
        bool add(const Known& value) {
            const auto bit = static_cast<std::uint16_t>(1u << value.base);
            const auto end = known.begin() + count;
            bases |= bit;
            const auto it = std::find_if(known.begin(), end, [&](const Known& k) {
                return k.base == value.base && k.distance == value.distance;
            });
            if (it != end) {
                const bool fresher = it->formed < value.formed || it->carried < value.carried;
                it->formed = std::max(it->formed, value.formed);
                it->carried = std::max(it->carried, value.carried);
                return fresher;
            }
            if (count < known.size()) {
                known[count++] = value;
                return true;
            }
            const bool grown = !(anywhere & bit);
            loose |= bit;
            anywhere |= bit;
            return grown;
        }
        void add(const Origins& other) {
            for (unsigned i = 0; i < other.count; ++i)
                add(other.known[i]);
            bases |= other.bases;
            loose |= other.loose;
            anywhere |= other.anywhere;
        }
        // An earlier label sees the value again after any number of rounds. One
        // that this round formed, or that this register did not have, keeps its
        // distance. One that moved in the round can be anywhere further on.
        bool repeat(const Origins& other, Rva label) {
            bool grown = false;
            auto more = other.loose;
            for (unsigned i = 0; i < other.count; ++i) {
                auto value = other.known[i];
                const auto end = known.begin() + count;
                const auto same = [&](const Known& k) { return k.base == value.base; };
                const auto held = [&](const Known& k) {
                    return same(k) && k.distance == value.distance;
                };
                const bool moved = (value.carried <= label || value.formed < label) &&
                                   std::any_of(known.begin(), end, same);
                if (moved && std::none_of(known.begin(), end, held)) {
                    more |= static_cast<std::uint16_t>(1u << value.base);
                } else if (!moved) {
                    value.carried = std::min(value.carried, label);
                    grown |= add(value);
                }
            }
            grown |= (more & ~loose) != 0 || (other.anywhere & ~anywhere) != 0;
            bases |= more;
            loose |= more;
            anywhere |= other.anywhere;
            return grown;
        }
    };
    using Held = std::array<Origins, 16>;
    enum class Kind { value, base, entry, target, frame, constant };
    struct Cell {
        Kind kind{};
        Rva token{};  // Identity of the value.
        Rva rva{};    // Known base, table or constant address.
        Rva origin{}; // Base token of a loaded entry, or the defining instruction.
        Rva count{}, guard{};
        std::int64_t offset{};
        unsigned width{};
        // The value is the zero or sign extension of this many low bytes, which
        // are the ones it shares with every other cell of the same token.
        unsigned low{8};
        unsigned stored{8}; // Bytes of a stack word that hold it.
        // The first copy of the value, and the instruction from which this copy
        // is the bounded value only on straight-line code.
        Rva shared{}, since{~Rva{}};
        Rva formed{}; // The LEA of a base, and the register it was formed in.
        int place{-1};
        bool known{}, sign{};
        Extent narrow{}; // Byte or word table that chose the entry.
    };
    struct Limit {
        Rva max{}, site{};
        unsigned width{}; // Low bytes of the value that the bound covers.
        Extent table{};   // Byte or word table the value came from.
        Rva base{};       // Token of the base of that table, if it is not known.
    };
    // A register, or a word of the frame.
    using Place = std::pair<int, std::int64_t>;
    struct Switch {
        Rva site{}, guard{};
        Rva formed{}; // The base of its table, as in a cell.
        int place{-1};
        std::vector<Rva> targets;
        bool resolved{};
        std::vector<Extent> carried{}; // Code that the base passes through.
    };
    struct Base {
        Rva site{}, rva{};
        int place{-1};
    };
    static constexpr std::string_view unresolved = "unresolved_switch";

  public:
    using Entry = std::function<bool(Rva)>;

    CodePaths(const IBinaryImage& image, std::span<const std::uint8_t> bytes, bool sysv,
              std::span<const Extent> bodies, const ControlHints& hints, Entry entry)
        : image_(image), bytes_(bytes), base_(image.image_base()), sysv_(sysv), bodies_(bodies),
          hints_(hints), entry_(std::move(entry)), labels_(hints.labels), guarded_(hints.guarded) {}

    void visit(const cs_insn& insn, Rva site, bool reset) {
        if (reset || !started_)
            restart(site);
        end_ = site + insn.size;
        const auto effect = effects(insn, site);
        if (const auto target = jump(insn)) {
            if (*target > site)
                pending_ = std::max(pending_, *target);
            if (edges_.size() < max_run)
                edges_.push_back({site, *target});
            else {
                overflow_ = true;
                labels_.push_back(*target);
            }
        }
        if (effect.registers || effect.stack || effect.exposes || effect.aliased || effect.stores ||
            effect.forms || effect.call) {
            if (effects_.size() < max_run)
                effects_.push_back(effect);
            else
                overflow_ = true;
        }
        if (insn.id == X86_INS_JMP || insn.id == X86_INS_RET || insn.id == X86_INS_INT3 ||
            insn.id == X86_INS_UD2)
            stops_.push_back(site);
        track(insn, site, effect);
    }

    void finish() {
        close();
        std::ranges::sort(labels_);
        labels_.erase(std::ranges::unique(labels_).begin(), labels_.end());
        const auto key = [](const Extent& e) { return std::pair{e.start, e.end}; };
        for (const auto& [label, range] : guarded_)
            if (!handler(label))
                regions_.push_back(range);
        std::ranges::sort(regions_, {}, key);
        regions_.erase(std::ranges::unique(regions_, {}, key).begin(), regions_.end());
        for (const auto& s : switches_)
            // A path that enters between the bound and the jump has no bound, and
            // one that enters where the base is carried may have another base.
            if (s.resolved && (labelled(s.guard + 1, s.site + 1) ||
                               std::ranges::any_of(s.carried, [&](const Extent& e) {
                                   return labelled(e.start, e.end);
                               }))) {
                const auto extent = run(s.site);
                open_.push_back({extent.start, extent.end, unresolved});
            }
        open_functions();
        std::ranges::sort(stores_, {}, &HandlerStore::handler);
        std::ranges::sort(exposures_, {}, &HandlerExposure::handler);
    }

    [[nodiscard]] std::span<const CodeLoop> loops(Rva begin, Rva end) const {
        const auto first = std::ranges::lower_bound(loops_, begin, {}, &CodeLoop::header);
        return {first, std::ranges::lower_bound(first, loops_.end(), end, {}, &CodeLoop::header)};
    }
    [[nodiscard]] bool labelled(Rva begin, Rva end) const {
        const auto it = std::ranges::lower_bound(labels_, begin);
        return it != labels_.end() && *it < end;
    }
    // The code an exception can leave to resume at a label in this range.
    [[nodiscard]] const Extent* guarded(Rva begin, Rva end) const {
        const auto it = guarded_.lower_bound(begin);
        return it != guarded_.end() && it->first < end ? &it->second : nullptr;
    }
    [[nodiscard]] std::span<const Extent> regions(Rva begin, Rva end) const {
        const auto first = std::ranges::lower_bound(regions_, begin, {}, &Extent::start);
        return {first, std::ranges::lower_bound(first, regions_.end(), end, {}, &Extent::start)};
    }
    [[nodiscard]] std::span<const Rva> targets(Rva site) const {
        const auto it = std::ranges::lower_bound(switches_, site, {}, &Switch::site);
        if (it == switches_.end() || it->site != site || !it->resolved)
            return {};
        return it->targets;
    }
    // Some jump in this run has targets that no table or operand describes.
    [[nodiscard]] bool open(Rva site) const {
        const auto it = std::ranges::upper_bound(open_, site, {}, &OpenFlow::start);
        return it != open_.begin() && site < std::prev(it)->end;
    }
    [[nodiscard]] std::span<const OpenFlow> open_runs() const { return open_; }
    [[nodiscard]] bool code(Rva rva) const { return executable(rva); }
    // A run whose loops can be refined by an unreported pass.
    [[nodiscard]] std::optional<Extent> looping(Rva start) const {
        const auto it = std::ranges::lower_bound(looping_, start, {}, &Extent::start);
        return it != looping_.end() && it->start == start ? std::optional{*it} : std::nullopt;
    }
    [[nodiscard]] bool fragment(Rva start) const { return hints_.fragments.contains(start); }
    [[nodiscard]] bool handler(Rva start) const { return hints_.handlers.contains(start); }
    template <typename Visit> void handler_stores(Rva procedure, Visit visit) const {
        handled(stores_, &HandlerStore::handler, procedure, visit);
    }
    template <typename Visit> void handler_exposures(Rva procedure, Visit visit) const {
        handled(exposures_, &HandlerExposure::handler, procedure, visit);
    }
    // The handler lists were not cut short.
    [[nodiscard]] bool handlers_complete() const {
        return stores_.size() < max_run && exposures_.size() < max_run;
    }

  private:
    template <typename Row, typename Visit>
    void handled(const std::vector<Row>& rows, Rva Row::* handler, Rva procedure,
                 Visit& visit) const {
        const auto it = hints_.functions.find(procedure);
        if (it == hints_.functions.end())
            return;
        for (const auto h : it->second)
            for (const auto& row : std::ranges::equal_range(rows, h, {}, handler))
                visit(row);
    }

    // An unresolved jump can enter any part of its function: every run of each
    // body that contains it, and the separated parts of that function.
    void open_functions() {
        std::ranges::sort(open_, {}, &OpenFlow::start);
        std::map<Rva, std::string_view> functions;
        for (const auto& o : open_)
            functions.emplace(primary(o.start), o.reason);
        for (const auto& body : bodies_) {
            const auto it = std::ranges::lower_bound(open_, body.start, {}, &OpenFlow::start);
            if (it != open_.end() && it->start < body.end)
                functions.emplace(primary(body.start), it->reason);
            else if (hints_.opaque.contains(body.start))
                functions.emplace(primary(body.start), "exception_handler");
        }
        open_.clear();
        std::ranges::sort(runs_, {}, &Extent::start);
        auto body = bodies_.begin();
        Rva end = 0;
        std::string_view reason;
        for (const auto& r : runs_) {
            for (; body != bodies_.end() && body->start <= r.start; ++body)
                if (const auto it = functions.find(primary(body->start));
                    it != functions.end() && body->end > end) {
                    end = body->end;
                    reason = it->second;
                }
            if (const auto it = functions.find(primary(r.start)); it != functions.end())
                open_.push_back({r.start, r.end, it->second});
            else if (r.start < end)
                open_.push_back({r.start, r.end, reason});
        }
    }

    const IBinaryImage& image_;
    std::span<const std::uint8_t> bytes_;
    Rva base_{};
    bool sysv_{}, started_{}, overflow_{}, forms_code_{};
    std::span<const Extent> bodies_;
    const ControlHints& hints_;
    Entry entry_;
    std::vector<Rva> labels_;
    std::map<Rva, Extent> guarded_;
    std::vector<Extent> regions_; // Every range in guarded_, ordered by start.
    std::vector<CodeLoop> loops_;
    std::vector<Switch> switches_;
    std::vector<OpenFlow> open_;
    std::vector<Extent> looping_, runs_;
    std::vector<HandlerStore> stores_;
    std::vector<HandlerExposure> exposures_;

    Rva start_{}, end_{}, pending_{}, token_{};
    std::vector<Edge> edges_;
    std::vector<Effect> effects_;
    std::vector<Rva> stops_;     // Instructions that do not continue to the next one.
    std::vector<Base> bases_;    // Known addresses formed in a register.
    std::vector<Extent> tables_; // Read as data, although a linear decode reaches them.
    std::size_t first_switch_{};
    std::array<Cell, 16> cells_{};
    std::map<Place, Cell> homes_;
    std::map<Rva, Limit> limits_;
    struct {
        Rva token{}, max{}, site{};
        unsigned width{};
        std::optional<Place> place;
    } compare_;
    static constexpr int register_place = 16;

    [[nodiscard]] static int gpr(unsigned reg) { return viewer::cfg_norm_x86_gpr(reg); }

    [[nodiscard]] Rva primary(Rva start) const {
        const auto it = hints_.fragments.find(start);
        return it == hints_.fragments.end() ? start : it->second;
    }

    [[nodiscard]] Extent run(Rva site) const {
        const auto it = std::ranges::upper_bound(runs_, site, {}, &Extent::start);
        return it == runs_.begin() ? Extent{} : *std::prev(it);
    }

    [[nodiscard]] const Section* section(Rva rva) const {
        for (const auto& s : image_.sections()) {
            const auto size = s.virtual_size ? s.virtual_size : s.file_size;
            if (s.virtual_address >= base_ && rva >= s.virtual_address - base_ &&
                rva - (s.virtual_address - base_) < size)
                return &s;
        }
        return nullptr;
    }
    [[nodiscard]] bool executable(Rva rva) const {
        const auto* s = section(rva);
        return s && s->executable;
    }
    [[nodiscard]] std::span<const std::uint8_t> read(Rva rva, std::size_t size) const {
        const auto* s = section(rva);
        if (!s)
            return {};
        const auto delta = rva - (s->virtual_address - base_);
        if (delta > s->file_size || size > s->file_size - delta ||
            !peelf::detail::fits_range(s->file_offset + delta, size, bytes_.size()))
            return {};
        return bytes_.subspan(static_cast<std::size_t>(s->file_offset + delta), size);
    }

    [[nodiscard]] std::optional<Rva> jump(const cs_insn& insn) const {
        const auto& x = insn.detail->x86;
        if (x.op_count != 1 || x.operands[0].type != X86_OP_IMM || insn.id == X86_INS_CALL ||
            std::cmp_less(x.operands[0].imm, base_))
            return {};
        for (unsigned i = 0; i < insn.detail->groups_count; ++i)
            if (insn.detail->groups[i] == CS_GRP_JUMP ||
                insn.detail->groups[i] == CS_GRP_BRANCH_RELATIVE)
                return static_cast<Rva>(x.operands[0].imm) - base_;
        return {};
    }

    [[nodiscard]] Effect effects(const cs_insn& insn, Rva site) const {
        const auto& detail = *insn.detail;
        const auto& x = detail.x86;
        Effect out;
        out.site = site;
        const auto write = [&](unsigned r) {
            if (const int i = gpr(r); i >= 0)
                out.registers |= static_cast<std::uint16_t>(1u << i);
        };
        if (insn.id == X86_INS_CALL || insn.id == X86_INS_LCALL) {
            out.call = true;
            for (const auto r : {0u, 1u, 2u, 8u, 9u, 10u, 11u})
                out.registers |= static_cast<std::uint16_t>(1u << r);
            if (sysv_)
                out.registers |= 0xc0;
            if (x.op_count && x.operands[0].type == X86_OP_IMM &&
                std::cmp_greater_equal(x.operands[0].imm, base_))
                out.target = static_cast<Rva>(x.operands[0].imm) - base_;
            return out;
        }
        for (unsigned i = 0; i < detail.regs_write_count; ++i)
            write(detail.regs_write[i]);
        if (x64_hidden_rax(insn))
            write(X86_REG_RAX);
        if (x64_hidden_store(insn)) {
            out.aliased = true;
            out.spans = 0xffff;
        }
        const bool reads = insn.id == X86_INS_CMP || insn.id == X86_INS_TEST ||
                           insn.id == X86_INS_PUSH || insn.id == X86_INS_NOP ||
                           insn.id == X86_INS_JMP;
        for (unsigned i = 0; i < x.op_count; ++i) {
            const auto& op = x.operands[i];
            if (op.type == X86_OP_REG) {
                if ((op.access & CS_AC_WRITE) || (!op.access && !i && !reads))
                    write(op.reg);
                else if (gpr(op.reg) == 4)
                    out.exposes = out.escapes = true;
                continue;
            }
            if (op.type != X86_OP_MEM)
                continue;
            if (insn.id == X86_INS_LEA) {
                const int from = gpr(op.mem.base);
                const bool stack = from == 4 || gpr(op.mem.index) == 4;
                out.exposes |= stack;
                if (op.mem.segment || x.addr_size != 8)
                    out.escapes |= stack;
                else if (const int index = gpr(op.mem.index); from >= 0 || index >= 0) {
                    out.to = gpr(x.operands[0].reg);
                    out.from = from >= 0 ? from : index;
                    out.index = index;
                    out.distance = op.mem.disp;
                    out.forms = true;
                    out.indexed = op.mem.index != X86_REG_INVALID;
                    out.scaled = op.mem.scale != 1;
                }
                continue;
            }
            const auto size = x64_written(insn, i);
            if (!size || op.mem.base == X86_REG_RIP)
                continue;
            const int base = gpr(op.mem.base), index = gpr(op.mem.index);
            const bool spans = op.mem.index || !*size || x64_repeated_store(insn);
            if (spans) {
                if (base >= 0)
                    out.spans |= static_cast<std::uint16_t>(1u << base);
                if (index >= 0)
                    out.spans |= static_cast<std::uint16_t>(1u << index);
            }
            if (base < 0 || spans || op.mem.segment || x.addr_size != 8 || out.stores)
                out.aliased = true;
            else {
                out.stores = true;
                out.store = {base, op.mem.disp, *size};
            }
        }
        if (x.op_count && x.operands[0].type == X86_OP_REG && x.operands[0].size == 8 &&
            gpr(x.operands[0].reg) >= 0 && gpr(x.operands[0].reg) != 4) {
            const auto step = x64_register_step(insn);
            const bool adds = insn.id == X86_INS_ADD || insn.id == X86_INS_SUB;
            const int source =
                x.op_count == 2 && x.operands[1].type == X86_OP_REG ? gpr(x.operands[1].reg) : -1;
            if (step || adds) {
                out.to = out.from = gpr(x.operands[0].reg);
                out.index = insn.id == X86_INS_ADD ? source : -1;
                out.distance = step.value_or(0);
                out.forms = true;
                out.indexed = !step;
            } else if (insn.id == X86_INS_MOV && source >= 0) {
                out.to = gpr(x.operands[0].reg);
                out.from = source;
            }
        }
        out.stack = (out.registers & (1u << 4)) != 0 || insn.id == X86_INS_PUSH ||
                    insn.id == X86_INS_POP || insn.id == X86_INS_ENTER ||
                    insn.id == X86_INS_LEAVE || insn.id == X86_INS_SYSCALL ||
                    insn.id == X86_INS_SYSENTER;
        return out;
    }

    void restart(Rva site) {
        close();
        started_ = true;
        overflow_ = forms_code_ = false;
        start_ = end_ = site;
        pending_ = 0;
        first_switch_ = switches_.size();
        edges_.clear();
        effects_.clear();
        stops_.clear();
        bases_.clear();
        tables_.clear();
        forget();
        if (handler(site) && !sysv_) {
            cells_[2] = fresh(Kind::frame);
            cells_[2].known = true;
        }
    }

    void close() {
        if (!started_)
            return;
        started_ = false;
        const Extent extent{start_, end_};
        const bool opaque = hints_.opaque.contains(start_);
        bool open = opaque;
        const auto inside = [&](Rva r) { return r >= start_ && r < end_; };
        const auto listed = [&](Rva site) {
            const auto it = std::ranges::upper_bound(tables_, site, {}, &Extent::start);
            return it != tables_.begin() && site < std::prev(it)->end;
        };
        const auto data = [&](const auto& item) { return listed(item.site); };
        if (!tables_.empty()) {
            std::ranges::sort(tables_, {}, &Extent::start);
            for (std::size_t i = 1; i < tables_.size(); ++i)
                tables_[i].end = std::max(tables_[i].end, tables_[i - 1].end);
            std::erase_if(edges_, data);
            std::erase_if(effects_, data);
            std::erase_if(stops_, listed);
            switches_.erase(
                std::remove_if(switches_.begin() + static_cast<std::ptrdiff_t>(first_switch_),
                               switches_.end(), data),
                switches_.end());
        }
        for (auto i = first_switch_; i < switches_.size(); ++i) {
            auto& s = switches_[i];
            s.resolved &= std::ranges::any_of(s.targets, inside) &&
                          std::ranges::none_of(edges_, [&](const Edge& e) {
                              return e.target > s.guard && e.target <= s.site;
                          });
            open |= !s.resolved;
        }
        for (auto i = first_switch_; i < switches_.size(); ++i)
            if (switches_[i].resolved)
                for (const auto target : switches_[i].targets)
                    edges_.push_back({switches_[i].site, target});
        std::ranges::sort(edges_, {}, &Edge::target);
        std::size_t work = 0;
        for (auto i = first_switch_; i < switches_.size(); ++i)
            if (auto& s = switches_[i]; s.resolved && !same_base(s, work)) {
                s.resolved = false;
                open = true;
            }
        std::map<Rva, std::pair<Rva, unsigned>> headers;
        for (const auto& e : edges_) {
            if (!inside(e.target)) {
                if (!entry_(e.target))
                    labels_.push_back(e.target);
            } else if (e.target <= e.site) {
                auto& h = headers[e.target];
                h.first = std::max(h.first, e.site);
                ++h.second;
            }
        }
        runs_.push_back(extent);
        if (open)
            open_.push_back({start_, end_, opaque ? "exception_handler" : unresolved});
        if (headers.empty())
            return;
        work = 0;
        for (auto it = headers.begin(); it != headers.end(); ++it) {
            CodeLoop loop;
            loop.header = it->first;
            loop.end = it->second.first;
            loop.unique = it->second.second == 1;
            // An edge back to any label inside the loop extends it.
            for (auto next = std::next(it); next != headers.end() && next->first <= loop.end;
                 ++next) {
                loop.end = std::max(loop.end, next->second.first);
                if (++work > max_work)
                    break;
            }
            loop.opaque = overflow_ || work > max_work;
            if (!loop.opaque)
                summarize(loop, work);
            loops_.push_back(std::move(loop));
        }
        if (!overflow_ && forms_code_ && end_ - start_ <= max_run)
            looping_.push_back(extent);
    }

    // Compilers form the base of a table before the loop that contains the switch,
    // or once on each path to it. It holds if, on every path back from the switch,
    // the last write of its register forms the same address.
    [[nodiscard]] bool same_base(Switch& s, std::size_t& work) const {
        const auto formed = std::ranges::lower_bound(bases_, s.formed, {}, &Base::site);
        if (const auto edge = std::ranges::upper_bound(edges_, s.formed, {}, &Edge::target);
            edge == edges_.end() || edge->target > s.site) {
            s.carried.push_back({s.formed + 1, s.site + 1});
            return true;
        }
        if (overflow_ || s.place < 0 || formed == bases_.end() || formed->site != s.formed)
            return false;
        // The code between the first use of the base and the jump has no edges
        // and does not write it, except to add the entry it selected.
        std::vector<Rva> open{std::max(s.guard, s.formed) + 1};
        std::set<Rva> seen{open.front()};
        while (!open.empty()) {
            const auto from = open.back();
            open.pop_back();
            const auto stop = std::ranges::lower_bound(stops_, from);
            const Rva first = stop == stops_.begin() ? start_ : *std::prev(stop) + 1;
            auto writer = std::ranges::lower_bound(effects_, from, {}, &Effect::site);
            Rva begin = first;
            bool written = false;
            while (writer != effects_.begin() && (--writer)->site >= first) {
                if (++work > max_work)
                    return false;
                if (((writer->registers >> s.place) & 1u) == 0)
                    continue;
                const auto base = std::ranges::lower_bound(bases_, writer->site, {}, &Base::site);
                if (base == bases_.end() || base->site != writer->site || base->place != s.place ||
                    base->rva != formed->rva)
                    return false;
                begin = writer->site + 1;
                written = true;
                break;
            }
            if (!written && stop == stops_.begin())
                return false;
            s.carried.push_back({begin, from + 1});
            for (auto edge = std::ranges::upper_bound(edges_, from, {}, &Edge::target);
                 edge != edges_.begin() && (--edge)->target >= begin;) {
                if (++work > max_work)
                    return false;
                if (seen.insert(edge->site).second)
                    open.push_back(edge->site);
            }
        }
        return true;
    }

    void summarize(CodeLoop& loop, std::size_t& work) const {
        std::set<std::tuple<int, std::int64_t, unsigned>> stored;
        bool forms = false;
        for (auto it = std::ranges::lower_bound(effects_, loop.header, {}, &Effect::site);
             it != effects_.end() && it->site <= loop.end; ++it) {
            if (++work > max_work) {
                loop.opaque = true;
                return;
            }
            loop.registers |= it->registers;
            loop.spans |= it->spans;
            loop.opaque |= it->stack;
            loop.exposes |= it->exposes;
            loop.escapes |= it->escapes;
            loop.aliased |= it->aliased;
            if (it->stores &&
                stored.emplace(it->store.base, it->store.offset, it->store.size).second) {
                if (loop.stores.size() < max_stores)
                    loop.stores.push_back(it->store);
                else
                    loop.aliased = true;
            }
            forms |= it->forms;
            if (it->call) {
                if (loop.calls.size() < max_calls)
                    loop.calls.push_back({it->site, it->target});
                else
                    loop.aliased = true;
            }
        }
        if (forms && !loop.opaque && !addresses(loop, work))
            loop.exposes = loop.escapes = true;
    }

    // The addresses that a loop can form, from what its registers held at the
    // start. False if there are too many paths or addresses to follow.
    [[nodiscard]] bool addresses(CodeLoop& loop, std::size_t& work) const {
        const auto last = std::ranges::upper_bound(edges_, loop.end, {}, &Edge::target);
        std::vector<Edge> leaves;
        std::map<Rva, Held> labels;
        for (auto i = 0u; i < 16; ++i)
            labels[loop.header][i].add(Origins::Known{static_cast<int>(i), 0});
        for (auto e = std::ranges::lower_bound(edges_, loop.header, {}, &Edge::target); e != last;
             ++e)
            if (e->site >= loop.header && e->site <= loop.end) {
                leaves.push_back(*e);
                labels.try_emplace(e->target);
            }
        std::ranges::sort(leaves, {}, &Edge::site);
        std::set<std::pair<int, std::int64_t>> formed;
        for (bool again = true; again;) {
            again = false;
            Held now;
            auto label = labels.begin();
            auto leave = leaves.begin();
            auto stop = std::ranges::lower_bound(stops_, loop.header);
            // Follows the labels, jumps and stops before an instruction.
            const auto advance = [&](Rva site) {
                while (true) {
                    const auto enter = label != labels.end() ? label->first : ~Rva{};
                    const auto jump = leave != leaves.end() ? leave->site : ~Rva{};
                    const auto halt = stop != stops_.end() ? *stop : ~Rva{};
                    if (enter <= site && enter <= jump && enter <= halt) {
                        for (unsigned i = 0; i < now.size(); ++i) {
                            label->second[i].add(now[i]);
                            now[i] = label->second[i];
                        }
                        ++label;
                    } else if (jump < site && jump <= halt) {
                        auto& held = labels.at(leave->target);
                        for (unsigned i = 0; i < now.size(); ++i)
                            if (leave->target > leave->site)
                                held[i].add(now[i]);
                            else
                                again |= held[i].repeat(now[i], leave->target);
                        ++leave;
                    } else if (halt < site) {
                        now = {};
                        ++stop;
                    } else {
                        return;
                    }
                    ++work;
                }
            };
            for (auto it = std::ranges::lower_bound(effects_, loop.header, {}, &Effect::site);
                 it != effects_.end() && it->site <= loop.end; ++it) {
                advance(it->site);
                if (++work > max_work)
                    return false;
                Origins next;
                if (it->to >= 0) {
                    next = now[static_cast<unsigned>(it->from)];
                    const bool fixed = it->from == 4 || !((loop.registers >> it->from) & 1u);
                    for (unsigned i = 0; i < next.count; ++i) {
                        auto& value = next.known[i];
                        value.distance += it->distance;
                        if (fixed) {
                            value.formed = it->site;
                            value.carried = ~Rva{};
                        }
                    }
                }
                for (unsigned i = 0; it->forms && i < next.count; ++i)
                    if (const auto [base, distance] =
                            std::pair{next.known[i].base, next.known[i].distance};
                        formed.emplace(base, distance).second) {
                        if (loop.frames.size() == max_stores)
                            return false;
                        loop.frames.push_back({base, distance, 0});
                    }
                if (it->indexed) {
                    if (it->index >= 0) {
                        const auto bases = now[static_cast<unsigned>(it->index)].bases;
                        if (it->scaled)
                            loop.scales |= bases;
                        next.bases |= bases;
                    }
                    next.loose = next.bases;
                    next.anywhere = 0;
                    next.count = 0;
                }
                if (it->forms) {
                    loop.indexes |= next.loose;
                    loop.scales |= next.anywhere;
                }
                for (unsigned i = 0; i < now.size(); ++i)
                    if (i != 4 && ((it->registers >> i) & 1u))
                        now[i] = {};
                if (it->to >= 0)
                    now[static_cast<unsigned>(it->to)] = next;
            }
            advance(loop.end + 1);
        }
        return true;
    }

    Cell fresh(Kind kind = Kind::value, unsigned low = 8) {
        Cell c;
        c.kind = kind;
        c.token = ++token_;
        c.low = low;
        return c;
    }
    // The part of a value that a move of these many bytes leaves in a register.
    // A narrower destination keeps bytes of the value it had.
    Cell moved(Cell& from, unsigned bytes, unsigned destination, Rva site) {
        if (destination < 4)
            return fresh();
        if (bytes > from.stored || (bytes < 8 && from.kind != Kind::value))
            return fresh(Kind::value, bytes);
        if (!from.shared)
            from.shared = site;
        auto c = from;
        c.low = std::min(c.low, bytes);
        c.stored = 8;
        return c;
    }
    [[nodiscard]] static bool high_byte(x86_reg r) {
        return r == X86_REG_AH || r == X86_REG_BH || r == X86_REG_CH || r == X86_REG_DH;
    }
    // A value whose low bytes are bounded is a bounded index only if nothing
    // else in the register can differ from their extension.
    [[nodiscard]] std::map<Rva, Limit>::const_iterator bound(int index) {
        const auto& c = cell(index);
        const auto it = limits_.find(c.token);
        return it != limits_.end() && c.low <= it->second.width ? it : limits_.end();
    }
    void forget() {
        cells_.fill({});
        homes_.clear();
        limits_.clear();
        compare_ = {};
    }
    Cell& cell(int i) {
        auto& c = cells_[static_cast<unsigned>(i)];
        if (!c.token)
            c = fresh();
        return c;
    }
    // The compared place holds the bounded value from here on. Any other copy
    // does so only if no edge separates it from the first one.
    void limit(Rva max) {
        limits_[compare_.token] = {max, compare_.site, compare_.width, {}, 0};
        const auto since = [&](const Place& place, Cell& c) {
            if (c.token == compare_.token)
                c.since = compare_.place == place ? ~Rva{} : c.shared;
        };
        for (int i = 0; i < 16; ++i)
            since({register_place + i, 0}, cells_[static_cast<unsigned>(i)]);
        for (auto& [place, c] : homes_)
            since(place, c);
    }
    [[nodiscard]] static bool frame(const cs_x86& x, const cs_x86_op& op) {
        return x.addr_size == 8 && op.type == X86_OP_MEM && !op.mem.index && !op.mem.segment &&
               (op.mem.base == X86_REG_RSP || op.mem.base == X86_REG_RBP);
    }
    Cell& home(const cs_x86_op& op) {
        auto& c = homes_[{gpr(op.mem.base), op.mem.disp}];
        if (!c.token)
            c = fresh();
        return c;
    }
    void erase(const CodeLoop::Store& s) {
        std::erase_if(homes_, [&](const auto& h) {
            const auto disp = h.first.second;
            return h.first.first != s.base || (disp < s.offset + s.size && s.offset < disp + 8);
        });
    }

    [[nodiscard]] std::optional<Rva> address(const cs_insn& insn, const x86_op_mem& mem) const {
        if (mem.base != X86_REG_RIP || mem.index || mem.segment)
            return {};
        const auto va = checked_apply_signed_displacement(insn.address + insn.size, mem.disp);
        return va && *va >= base_ ? std::optional{*va - base_} : std::nullopt;
    }

    // Read one bounded table through [base + index*scale + disp]. The base of
    // an MSVC table is the image itself. An unseen base is accepted as such
    // only if the same register is later added and every entry is code. Until a
    // jump confirms that, no byte of the table is taken for data.
    std::optional<Cell> lookup(const cs_x86& x, const cs_x86_op& op) {
        const auto& mem = op.mem;
        const auto scale = static_cast<unsigned>(mem.scale);
        if (x.addr_size != 8 || mem.segment || !mem.index || op.size != scale)
            return {};
        int index = gpr(mem.index), base = gpr(mem.base);
        if (index < 0)
            return {};
        auto limit = bound(index);
        if (limit == limits_.end() && scale == 1 && base >= 0) {
            std::swap(index, base);
            limit = bound(index);
        }
        if (limit == limits_.end() || limit->second.max >= max_entries ||
            (base >= 0 && cell(base).low != 8))
            return {};
        Cell out = fresh(Kind::entry);
        out.count = limit->second.max + 1;
        out.guard = std::min(limit->second.site, cell(index).since);
        out.width = scale;
        Rva start = 0;
        if (base >= 0) {
            const auto& b = cell(base);
            out.known = b.kind == Kind::base;
            out.origin = b.token;
            start = out.known ? b.rva : 0;
            out.formed = b.formed;
            out.place = b.place == base ? base : -1;
        } else if (mem.base != X86_REG_INVALID) {
            return {};
        } else {
            if (mem.disp < 0 || static_cast<Rva>(mem.disp) < base_)
                return {};
            out.known = true;
            out.rva = static_cast<Rva>(mem.disp) - base_;
            return out;
        }
        const auto table = checked_apply_signed_displacement(start, mem.disp);
        if (!table)
            return {};
        out.rva = *table;
        out.origin = cell(base).token;
        // Two tables of one switch share their base.
        if (limit->second.base && (scale < 4 || limit->second.base != out.origin))
            return {};
        out.narrow = limit->second.table;
        if (scale < 4) {
            const auto data = read(out.rva, static_cast<std::size_t>(out.count * scale));
            if (data.empty())
                return {};
            Rva max = 0;
            for (std::size_t i = 0; i < data.size(); i += scale)
                max = std::max<Rva>(max, scale == 1 ? data[i] : detail::rd16(data, i, false));
            auto selected = fresh();
            limits_[selected.token] = {max,
                                       out.guard,
                                       scale,
                                       {out.rva, out.rva + data.size()},
                                       out.known ? 0 : out.origin};
            return selected;
        }
        return out;
    }

    std::vector<Rva> entries(const Cell& c, Rva relative) {
        std::vector<Rva> out;
        const auto data = read(c.rva, static_cast<std::size_t>(c.count * c.width));
        for (std::size_t i = 0; i < data.size(); i += c.width) {
            Rva target{};
            if (c.width == 8) {
                const auto va = detail::rd64(data, i, false);
                if (va < base_)
                    return {};
                target = va - base_;
            } else {
                const auto entry = detail::rd32(data, i, false);
                target = relative + (c.sign ? static_cast<Rva>(static_cast<std::int64_t>(
                                                  static_cast<std::int32_t>(entry)))
                                            : Rva{entry});
            }
            if (!executable(target))
                return {};
            out.push_back(target);
        }
        if (!data.empty()) {
            tables_.push_back({c.rva, c.rva + data.size()});
            if (c.narrow.end)
                tables_.push_back(c.narrow);
        }
        std::ranges::sort(out);
        out.erase(std::ranges::unique(out).begin(), out.end());
        return out;
    }

    void indirect(const cs_insn& insn, Rva site) {
        const auto& x = insn.detail->x86;
        const auto& op = x.operands[0];
        Switch out{site, site, site, -1, {}, false, {}};
        bool indexed = false;
        const auto read = [&](const Cell& c, Rva relative) {
            out.targets = entries(c, relative);
            out.guard = c.guard;
            if (c.formed) {
                out.formed = c.formed;
                out.place = c.place;
            }
        };
        if (op.type == X86_OP_REG && gpr(op.reg) >= 0) {
            const auto& c = cell(gpr(op.reg));
            if (c.kind == Kind::target || (c.kind == Kind::entry && c.width == 8)) {
                indexed = true;
                read(c, c.kind == Kind::target ? c.origin : 0);
            }
        } else if (op.type == X86_OP_MEM && op.mem.index) {
            indexed = true;
            if (const auto c = lookup(x, op); c && c->width == 8)
                read(*c, 0);
        }
        out.resolved = !out.targets.empty();
        if (!out.resolved && !indexed && leaves(insn))
            return;
        switches_.push_back(std::move(out));
    }

    // On Windows, a REX.W register or memory jump is the documented epilogue
    // form that leaves the function; a switch does not use it. Elsewhere, only
    // a jump at the end of its run, or through a fixed slot, is taken to leave.
    [[nodiscard]] bool leaves(const cs_insn& insn) const {
        const auto& x = insn.detail->x86;
        const auto& op = x.operands[0];
        if (op.type == X86_OP_MEM && (op.mem.base == X86_REG_RIP || op.mem.base == X86_REG_INVALID))
            return true;
        if (!sysv_)
            return (x.rex & 8) != 0;
        return pending_ <= insn.address - base_;
    }

    void track(const cs_insn& insn, Rva site, const Effect& effect) {
        const auto& x = insn.detail->x86;
        const auto& dst = x.operands[0];
        if (x.op_count == 2 && insn.id == X86_INS_LEA)
            if (const auto rva = address(insn, x.operands[1].mem); rva && executable(*rva)) {
                forms_code_ = true;
                if (!entry_(*rva)) {
                    labels_.push_back(*rva);
                    // A catch funclet returns the label its function resumes at.
                    if (const auto it = hints_.guarded.find(start_);
                        it != hints_.guarded.end() && handler(start_)) {
                        const auto [at, first] = guarded_.try_emplace(*rva, it->second);
                        if (!first) {
                            at->second.start = std::min(at->second.start, it->second.start);
                            at->second.end = std::max(at->second.end, it->second.end);
                        }
                    }
                }
            }
        if (insn.id == X86_INS_JMP && x.op_count == 1 && dst.type != X86_OP_IMM) {
            indirect(insn, site);
            forget();
            return;
        }
        if (insn.id == X86_INS_CALL) {
            for (unsigned i = 0; i < 16; ++i)
                if (effect.registers & (1u << i))
                    cells_[i] = {};
            std::erase_if(homes_, [](const auto& h) { return h.second.kind != Kind::frame; });
            limits_.clear();
            compare_ = {};
            return;
        }
        if (insn.id == X86_INS_JMP || insn.id == X86_INS_RET || insn.id == X86_INS_INT3) {
            limits_.clear();
            compare_ = {};
            homes_.clear();
            // Other code reaches the next instruction. A base is checked later.
            for (auto& c : cells_)
                if (c.kind == Kind::value)
                    c = {};
            return;
        }
        if (insn.id == X86_INS_JA || insn.id == X86_INS_JAE) {
            const bool equal = insn.id == X86_INS_JA;
            if (compare_.token && (equal || compare_.max))
                limit(compare_.max - (equal ? 0 : 1));
            return;
        }
        if (effect.registers & (1u << 5))
            std::erase_if(homes_, [](const auto& h) { return h.first.first == 5; });
        if (compare_.place &&
            (compare_.place->first < register_place
                 ? effect.stores || effect.aliased
                 : ((effect.registers >> (compare_.place->first - register_place)) & 1u) != 0))
            compare_.place.reset();
        const int to = dst.type == X86_OP_REG && x.op_count ? gpr(dst.reg) : -1;
        if (x.op_count == 2) {
            const auto& src = x.operands[1];
            if (insn.id == X86_INS_CMP) {
                compare_ = {};
                const bool word = frame(x, dst);
                if (src.type != X86_OP_IMM || src.imm < 0 ||
                    (!word && (dst.type != X86_OP_REG || gpr(dst.reg) < 0 || high_byte(dst.reg))))
                    return;
                if (const auto& c = word ? home(dst) : cell(gpr(dst.reg)); dst.size <= c.stored)
                    compare_ = {c.token, static_cast<Rva>(src.imm), site,
                                std::min<unsigned>(c.low, dst.size),
                                word ? Place{gpr(dst.mem.base), dst.mem.disp}
                                     : Place{register_place + gpr(dst.reg), 0}};
                return;
            }
            const bool copy =
                insn.id == X86_INS_MOV || insn.id == X86_INS_MOVSXD || insn.id == X86_INS_MOVZX;
            if (copy && dst.type == X86_OP_MEM && effect.stores) {
                auto value = fresh();
                if (src.type == X86_OP_REG && gpr(src.reg) >= 0 && !high_byte(src.reg))
                    if (auto& from = cell(gpr(src.reg));
                        dst.size == 8 || from.kind == Kind::value) {
                        if (!from.shared)
                            from.shared = site;
                        value = from;
                    }
                value.stored = dst.size;
                handler_store(value, dst);
                if (frame(x, dst)) {
                    erase(effect.store);
                    homes_[{effect.store.base, dst.mem.disp}] = value;
                    return;
                }
            }
            if (copy && to >= 0 && to != 4) {
                if (src.type == X86_OP_REG && gpr(src.reg) >= 0 && gpr(src.reg) != 4) {
                    set(to, high_byte(src.reg) || high_byte(dst.reg)
                                ? fresh()
                                : moved(cell(gpr(src.reg)), src.size, dst.size, site));
                    return;
                }
                if (frame(x, src)) {
                    set(to,
                        high_byte(dst.reg) ? fresh() : moved(home(src), src.size, dst.size, site));
                    return;
                }
                if (src.type == X86_OP_MEM && src.mem.index) {
                    auto value = high_byte(dst.reg) ? std::nullopt : lookup(x, src);
                    if (!value)
                        value = fresh();
                    value->low = dst.size < 4 ? 8 : src.size;
                    value->sign = insn.id == X86_INS_MOVSXD && dst.size == 8;
                    set(to, *value);
                    return;
                }
            }
            if (insn.id == X86_INS_LEA && to >= 0 && to != 4) {
                Cell value = fresh(Kind::value, dst.size == 4 ? 4 : 8);
                const auto from = gpr(src.mem.base);
                if (dst.size != 8 || x.addr_size != 8) {
                } else if (const auto rva = address(insn, src.mem)) {
                    value.kind = Kind::base;
                    value.rva = *rva;
                    value.origin = value.formed = site;
                    value.place = to;
                    bases_.push_back({site, *rva, to});
                } else if (from >= 0 && !src.mem.index && cell(from).kind == Kind::frame) {
                    value.kind = Kind::frame;
                    value.offset = cell(from).offset + src.mem.disp;
                }
                set(to, value);
                return;
            }
            if (insn.id == X86_INS_AND && to >= 0 && to != 4 && src.type == X86_OP_IMM &&
                src.imm >= 0 && std::cmp_less(src.imm, max_entries) && !high_byte(dst.reg)) {
                compare_ = {};
                set(to, fresh(Kind::value, dst.size < 4 ? 8 : src.imm < 0x100 ? 1 : 2));
                limits_[cell(to).token] = {static_cast<Rva>(src.imm), site, dst.size, {}, 0};
                return;
            }
            if (insn.id == X86_INS_ADD && to >= 0 && to != 4 && dst.size == 8 &&
                src.type == X86_OP_REG && gpr(src.reg) >= 0) {
                auto a = cell(to), b = cell(gpr(src.reg));
                if (b.kind == Kind::entry)
                    std::swap(a, b);
                if (a.kind == Kind::entry && a.width == 4 && a.origin == b.token && b.low == 8) {
                    compare_ = {};
                    a.low = 8;
                    a.kind = Kind::target;
                    a.origin = a.known ? b.rva : 0;
                    a.token = ++token_;
                    set(to, a);
                    return;
                }
            }
        }
        if (insn.id == X86_INS_CDQE) {
            auto& c = cell(0);
            if (c.kind == Kind::entry && c.width == 4)
                c.sign = true;
            else
                c = moved(c, 4, 8, site);
            return;
        }
        for (unsigned i = 0; i < 16; ++i)
            if (effect.registers & (1u << i))
                cells_[i] = {};
        if (to >= 0 && to != 4 && (effect.registers & (1u << to)))
            if (const auto low = extended(insn); low < 8)
                cells_[static_cast<unsigned>(to)] = fresh(Kind::value, low);
        if (effect.stack || effect.aliased)
            homes_.clear();
        else if (effect.stores)
            erase(effect.store);
        if (insn.id != X86_INS_NOP && !(x.op_count == 2 && insn.id == X86_INS_LEA))
            for (unsigned i = 0; i < insn.detail->regs_write_count; ++i)
                if (insn.detail->regs_write[i] == X86_REG_EFLAGS)
                    compare_ = {};
    }

    // The low bytes whose extension an instruction leaves in its destination.
    // A 32-bit result clears the upper half of the register.
    [[nodiscard]] static unsigned extended(const cs_insn& insn) {
        const auto& x = insn.detail->x86;
        const auto& src = x.operands[x.op_count - 1];
        if (x.operands[0].size < 4)
            return 8;
        switch (insn.id) {
        case X86_INS_MOVZX:
        case X86_INS_MOVSXD:
            return src.size;
        case X86_INS_SHR: { // Fewer bits remain, and zeros replace the others.
            const unsigned bits = x.operands[0].size * 8u;
            if (src.type != X86_OP_IMM)
                return 8;
            return (bits - (static_cast<unsigned>(src.imm) & (bits - 1)) + 7) / 8;
        }
        case X86_INS_SHL:
        case X86_INS_SAR:
            if (src.type != X86_OP_IMM)
                return 8;
            [[fallthrough]];
        case X86_INS_MOV:
        case X86_INS_MOVSX:
        case X86_INS_ADD:
        case X86_INS_SUB:
        case X86_INS_AND:
        case X86_INS_OR:
        case X86_INS_XOR:
        case X86_INS_INC:
        case X86_INS_DEC:
        case X86_INS_NEG:
        case X86_INS_NOT:
        case X86_INS_IMUL:
            return x.operands[0].size;
        default:
            return 8;
        }
    }

    void set(int to, Cell value) {
        // RBP holds the protected frame itself while a handler runs.
        if (value.kind == Kind::frame && value.token && to != 5 && exposures_.size() < max_run &&
            handler(start_))
            exposures_.push_back({start_, value.offset});
        cells_[static_cast<unsigned>(to)] = value;
    }

    void handler_store(const Cell& value, const cs_x86_op& dst) {
        const auto& pointer = cells_[static_cast<unsigned>(gpr(dst.mem.base))];
        if (pointer.kind == Kind::frame && pointer.token && value.kind == Kind::base &&
            dst.size == 8 && executable(value.rva) && stores_.size() < max_run)
            stores_.push_back({start_, value.origin, value.rva, pointer.offset + dst.mem.disp});
    }
};
} // namespace peelf::index
