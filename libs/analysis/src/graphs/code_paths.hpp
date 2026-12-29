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
    bool unique{};  // One edge returns to the header.
    bool opaque{};  // The stack pointer moves, or a bound was reached.
    bool aliased{}; // A store that no frame offset bounds, or too many effects.
    bool exposes{}; // The stack pointer is copied or its address is formed.
    bool escapes{}; // The same, at no single known offset.
    std::vector<Store> stores;
    std::vector<Store> frames; // Addresses formed from a register plus an offset.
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
        std::uint16_t registers{};
        bool stack{}, exposes{}, escapes{}, aliased{}, stores{}, forms{}, call{};
        CodeLoop::Store store;
        std::optional<Rva> target;
    };
    enum class Kind { value, base, entry, target, frame, constant };
    struct Cell {
        Kind kind{};
        Rva token{};  // Identity of the value.
        Rva rva{};    // Known base, table or constant address.
        Rva origin{}; // Base token of a loaded entry, or the defining instruction.
        Rva count{}, guard{};
        std::int64_t offset{};
        unsigned width{};
        bool known{}, sign{};
        Extent narrow{}; // Byte or word table that chose the entry.
    };
    struct Limit {
        Rva max{}, site{};
        Extent table{}; // Byte or word table the value came from.
        Rva base{};     // Token of the base of that table, if it is not known.
    };
    struct Switch {
        Rva site{}, guard{};
        std::vector<Rva> targets;
        bool resolved{};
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
            // A path that enters between the bound and the jump has no bound.
            if (s.resolved && labelled(s.guard + 1, s.site + 1)) {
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
    std::vector<Extent> tables_; // Read as data, although a linear decode reaches them.
    std::size_t first_switch_{};
    std::array<Cell, 16> cells_{};
    std::map<std::pair<int, std::int64_t>, Cell> homes_;
    std::map<Rva, Limit> limits_;
    struct {
        Rva token{}, max{}, site{};
    } compare_;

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
        const bool reads = insn.id == X86_INS_CMP || insn.id == X86_INS_TEST ||
                           insn.id == X86_INS_PUSH || insn.id == X86_INS_NOP ||
                           insn.id == X86_INS_JMP;
        for (unsigned i = 0; i < x.op_count; ++i) {
            const auto& op = x.operands[i];
            const bool written = (op.access & CS_AC_WRITE) || (!op.access && !i && !reads);
            if (op.type == X86_OP_REG) {
                if (written)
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
                if (op.mem.index || op.mem.segment || x.addr_size != 8)
                    out.escapes |= stack;
                else if (from >= 0) {
                    out.forms = true;
                    out.store = {from, op.mem.disp, 0};
                }
                continue;
            }
            if (!written || op.mem.base == X86_REG_RIP)
                continue;
            const int base = gpr(op.mem.base);
            if (base < 0 || op.mem.index || op.mem.segment || x.addr_size != 8 || out.stores)
                out.aliased = true;
            else {
                out.stores = true;
                out.store = {base, op.mem.disp, op.size ? op.size : 64u};
            }
        }
        out.stack = (out.registers & (1u << 4)) != 0 || insn.id == X86_INS_PUSH ||
                    insn.id == X86_INS_POP || insn.id == X86_INS_LEAVE ||
                    insn.id == X86_INS_SYSCALL || insn.id == X86_INS_SYSENTER;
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
        const auto data = [&](const auto& item) {
            const auto it = std::ranges::upper_bound(tables_, item.site, {}, &Extent::start);
            return it != tables_.begin() && item.site < std::prev(it)->end;
        };
        if (!tables_.empty()) {
            std::ranges::sort(tables_, {}, &Extent::start);
            for (std::size_t i = 1; i < tables_.size(); ++i)
                tables_[i].end = std::max(tables_[i].end, tables_[i - 1].end);
            std::erase_if(edges_, data);
            std::erase_if(effects_, data);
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
        std::size_t work = 0;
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

    void summarize(CodeLoop& loop, std::size_t& work) const {
        std::set<std::tuple<int, std::int64_t, unsigned>> stored, formed;
        const auto fresh_row = [](auto& seen, const CodeLoop::Store& s) {
            return seen.emplace(s.base, s.offset, s.size).second;
        };
        for (auto it = std::ranges::lower_bound(effects_, loop.header, {}, &Effect::site);
             it != effects_.end() && it->site <= loop.end; ++it) {
            if (++work > max_work) {
                loop.opaque = true;
                return;
            }
            loop.registers |= it->registers;
            loop.opaque |= it->stack;
            loop.exposes |= it->exposes;
            loop.escapes |= it->escapes;
            loop.aliased |= it->aliased;
            if (it->stores && fresh_row(stored, it->store)) {
                if (loop.stores.size() < max_stores)
                    loop.stores.push_back(it->store);
                else
                    loop.aliased = true;
            }
            if (it->forms && fresh_row(formed, it->store)) {
                if (loop.frames.size() < max_stores)
                    loop.frames.push_back(it->store);
                else
                    loop.exposes = loop.escapes = true;
            }
            if (it->call) {
                if (loop.calls.size() < max_calls)
                    loop.calls.push_back({it->site, it->target});
                else
                    loop.aliased = true;
            }
        }
    }

    Cell fresh(Kind kind = Kind::value) {
        Cell c;
        c.kind = kind;
        c.token = ++token_;
        return c;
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
    [[nodiscard]] static bool frame(const cs_x86_op& op) {
        return op.type == X86_OP_MEM && !op.mem.index && !op.mem.segment &&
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
    std::optional<Cell> lookup(const cs_x86_op& op) {
        const auto& mem = op.mem;
        const auto scale = static_cast<unsigned>(mem.scale);
        if (mem.segment || !mem.index || op.size != scale)
            return {};
        int index = gpr(mem.index), base = gpr(mem.base);
        if (index < 0)
            return {};
        auto limit = limits_.find(cell(index).token);
        if (limit == limits_.end() && scale == 1 && base >= 0) {
            std::swap(index, base);
            limit = limits_.find(cell(index).token);
        }
        if (limit == limits_.end() || limit->second.max >= max_entries)
            return {};
        Cell out = fresh(Kind::entry);
        out.count = limit->second.max + 1;
        out.guard = limit->second.site;
        out.width = scale;
        Rva start = 0;
        if (base >= 0) {
            const auto& b = cell(base);
            out.known = b.kind == Kind::base;
            out.origin = b.token;
            start = out.known ? b.rva : 0;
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
            limits_[selected.token] = {
                max, out.guard, {out.rva, out.rva + data.size()}, out.known ? 0 : out.origin};
            return selected;
        }
        return out;
    }

    std::vector<Rva> entries(const Cell& c, Rva relative) {
        std::vector<Rva> out;
        const auto data = read(c.rva, static_cast<std::size_t>(c.count * c.width));
        for (std::size_t i = 0; i < data.size(); i += c.width) {
            Rva target;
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
        Switch out{site, site, {}, false};
        bool indexed = false;
        if (op.type == X86_OP_REG && gpr(op.reg) >= 0) {
            const auto& c = cell(gpr(op.reg));
            if (c.kind == Kind::target || (c.kind == Kind::entry && c.width == 8)) {
                indexed = true;
                out.targets = entries(c, c.kind == Kind::target ? c.origin : 0);
                out.guard = c.guard;
            }
        } else if (op.type == X86_OP_MEM && op.mem.index) {
            indexed = true;
            if (const auto c = lookup(op); c && c->width == 8) {
                out.targets = entries(*c, 0);
                out.guard = c->guard;
            }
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
            return;
        }
        if (insn.id == X86_INS_JA || insn.id == X86_INS_JAE) {
            const bool equal = insn.id == X86_INS_JA;
            if (compare_.token && (equal || compare_.max))
                limits_[compare_.token] = {compare_.max - (equal ? 0 : 1), compare_.site, {}, 0};
            return;
        }
        const int to = dst.type == X86_OP_REG && x.op_count ? gpr(dst.reg) : -1;
        if (x.op_count == 2) {
            const auto& src = x.operands[1];
            if (insn.id == X86_INS_CMP) {
                compare_ = {};
                if (src.type == X86_OP_IMM && src.imm >= 0 &&
                    ((dst.type == X86_OP_REG && gpr(dst.reg) >= 0) || frame(dst)))
                    compare_ = {frame(dst) ? home(dst).token : cell(gpr(dst.reg)).token,
                                static_cast<Rva>(src.imm), site};
                return;
            }
            const bool copy =
                insn.id == X86_INS_MOV || insn.id == X86_INS_MOVSXD || insn.id == X86_INS_MOVZX;
            if (copy && dst.type == X86_OP_MEM && effect.stores) {
                const auto value =
                    src.type == X86_OP_REG && gpr(src.reg) >= 0 ? cell(gpr(src.reg)) : fresh();
                handler_store(value, dst);
                if (frame(dst)) {
                    erase(effect.store);
                    homes_[{effect.store.base, dst.mem.disp}] = value;
                    return;
                }
            }
            if (copy && to >= 0 && to != 4) {
                if (src.type == X86_OP_REG && gpr(src.reg) >= 0 && gpr(src.reg) != 4) {
                    set(to, cell(gpr(src.reg)));
                    return;
                }
                if (frame(src)) {
                    set(to, home(src));
                    return;
                }
                if (src.type == X86_OP_MEM && src.mem.index) {
                    auto value = lookup(src);
                    if (value)
                        value->sign = insn.id == X86_INS_MOVSXD;
                    set(to, value ? *value : fresh());
                    return;
                }
            }
            if (insn.id == X86_INS_LEA && to >= 0 && to != 4) {
                Cell value = fresh();
                const auto from = gpr(src.mem.base);
                if (const auto rva = address(insn, src.mem)) {
                    value.kind = Kind::base;
                    value.rva = *rva;
                    value.origin = site;
                } else if (from >= 0 && !src.mem.index && cell(from).kind == Kind::frame) {
                    value.kind = Kind::frame;
                    value.offset = cell(from).offset + src.mem.disp;
                }
                set(to, value);
                return;
            }
            if (insn.id == X86_INS_AND && to >= 0 && to != 4 && src.type == X86_OP_IMM &&
                src.imm >= 0 && std::cmp_less(src.imm, max_entries)) {
                set(to, fresh());
                limits_[cell(to).token] = {static_cast<Rva>(src.imm), site, {}, 0};
                return;
            }
            if (insn.id == X86_INS_ADD && to >= 0 && to != 4 && src.type == X86_OP_REG &&
                gpr(src.reg) >= 0) {
                auto a = cell(to), b = cell(gpr(src.reg));
                if (b.kind == Kind::entry)
                    std::swap(a, b);
                if (a.kind == Kind::entry && a.width == 4 && a.origin == b.token) {
                    a.kind = Kind::target;
                    a.origin = a.known ? b.rva : 0;
                    a.token = ++token_;
                    set(to, a);
                    return;
                }
            }
        }
        if (insn.id == X86_INS_CDQE)
            return;
        for (unsigned i = 0; i < 16; ++i)
            if (effect.registers & (1u << i))
                cells_[i] = {};
        if (effect.stack || effect.aliased)
            homes_.clear();
        else if (effect.stores)
            erase(effect.store);
        if (insn.id != X86_INS_NOP && !(x.op_count == 2 && insn.id == X86_INS_LEA))
            for (unsigned i = 0; i < insn.detail->regs_write_count; ++i)
                if (insn.detail->regs_write[i] == X86_REG_EFLAGS)
                    compare_ = {};
    }

    void set(int to, Cell value) {
        // RBP holds the protected frame itself while a handler runs.
        if (value.kind == Kind::frame && value.token && to != 5 && exposures_.size() < max_run &&
            handler(start_))
            exposures_.push_back({start_, value.offset});
        cells_[static_cast<unsigned>(to)] = std::move(value);
    }

    void handler_store(const Cell& value, const cs_x86_op& dst) {
        const auto& pointer = cells_[static_cast<unsigned>(gpr(dst.mem.base))];
        if (pointer.kind == Kind::frame && pointer.token && value.kind == Kind::base &&
            dst.size == 8 && executable(value.rva) && stores_.size() < max_run)
            stores_.push_back({start_, value.origin, value.rva, pointer.offset + dst.mem.disp});
    }
};
} // namespace peelf::index
