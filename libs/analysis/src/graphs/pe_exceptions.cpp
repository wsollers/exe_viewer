// SPDX-License-Identifier: BSD-2-Clause
#include <peelf/analysis/graphs/pe_exceptions.hpp>

#include <peelf/foundation/parse_budget.hpp>
#include <peelf/images/common/image_layout.hpp>

#include <algorithm>
#include <bit>
#include <cstddef>
#include <iterator>
#include <map>
#include <set>
#include <tuple>
#include <utility>

namespace peelf::index {
namespace {

using Rva = std::uint64_t;
using Bytes = std::span<const std::uint8_t>;
using detail::fits_range;

struct Region {
    Rva start{}, end{}, offset{}, backed{};
    bool executable{};
};

// A cursor over mapped bytes. Reading past the end fails every later read.
struct Cursor {
    Bytes data;
    std::size_t at{};
    bool ok{true};

    bool need(std::size_t n) {
        ok = ok && fits_range(at, n, data.size());
        return ok;
    }
    std::uint32_t u32() {
        if (!need(4))
            return 0;
        const auto v = detail::rd32(data, at, false);
        at += 4;
        return v;
    }
    std::uint8_t u8() { return need(1) ? data[at++] : std::uint8_t{}; }
    // The low bits of the first byte give the length, 1 to 5 bytes.
    std::uint32_t packed() {
        if (!need(1))
            return 0;
        const auto length = static_cast<unsigned>(std::countr_one(data[at])) + 1;
        if (length > 4) {
            ++at;
            return u32();
        }
        if (!need(length))
            return 0;
        std::uint32_t v = 0;
        for (unsigned i = 0; i < length; ++i)
            v |= std::uint32_t{data[at + i]} << (8 * i);
        at += length;
        return v >> length;
    }
};

struct State {
    Rva ip{};
    std::int64_t state{};
};
struct Catch {
    Rva handler{}, metadata{};
    std::optional<Rva> type;
    std::vector<Rva> labels;
};
struct Try {
    std::int64_t low{}, high{};
    std::vector<Catch> catches;
};
struct Action {
    Rva target{}, metadata{};
    std::int64_t next{-1}; // The state around this one.
    bool destructor{};
};
struct FuncInfo {
    std::vector<Action> actions;
    std::vector<Try> tries;
    std::vector<State> states;
};

class Reader {
  public:
    Reader(const IBinaryImage& image, Bytes bytes)
        : image_(image), bytes_(bytes), base_(image.image_base()),
          budget_(detail::scaled_parse_limit(bytes.size(), 65536, 16, limit)) {
        if (const auto* pe = image.pe_header(); pe && pe->size_of_headers)
            regions_.push_back({0, pe->size_of_headers, 0,
                                std::min<Rva>(pe->size_of_headers, bytes.size()), false});
        for (const auto& s : image.sections()) {
            const auto size = s.virtual_size ? s.virtual_size : s.file_size;
            if (!size || s.virtual_address < base_)
                continue;
            const auto start = s.virtual_address - base_;
            const auto present =
                s.file_offset < bytes.size() ? bytes.size() - s.file_offset : Rva{};
            regions_.push_back({start, start + size, s.file_offset,
                                std::min({size, s.file_size, present}), s.executable});
        }
        std::ranges::sort(regions_, {}, &Region::start);
    }

    ExceptionFlow run() {
        for (const auto& f : image_.pe_runtime_functions())
            if (f.begin_address_rva < f.end_address_rva)
                ranges_.emplace(f.begin_address_rva, f.end_address_rva);
        for (const auto& f : image_.pe_runtime_functions())
            if (f.begin_address_rva < f.end_address_rva)
                function(f);
        for (const auto& [handler, users] : handlers_)
            classify(users);
        for (const auto& [rva, users] : shared_)
            shared(rva, users);
        descend();
        auto& labels = out_.hints.labels;
        std::ranges::sort(labels);
        labels.erase(std::ranges::unique(labels).begin(), labels.end());
        return std::move(out_);
    }

  private:
    static constexpr std::uint64_t limit = 1u << 30;
    static constexpr std::uint32_t max_records = 1u << 20;

    struct Unwind {
        std::uint8_t flags{};
        Rva data{};  // First field after the unwind codes.
        Rva frame{}; // Pushed registers and fixed allocation.
        bool valid{};
    };
    struct User {
        Rva function{}, data{}, frame{};
    };
    // One C scope record. A target of zero marks a termination handler.
    struct Scope {
        Rva start{}, end{}, handler{}, target{}, metadata{};
    };
    struct Span {
        Rva start{}, end{};
        std::uint64_t count{};
        void add(const Span& o) {
            if (!o.count)
                return;
            start = count ? std::min(start, o.start) : o.start;
            end = count ? std::max(end, o.end) : o.end;
            count += o.count;
        }
    };

    const IBinaryImage& image_;
    Bytes bytes_;
    Rva base_{};
    detail::ParseBudget budget_;
    std::vector<Region> regions_;
    std::map<Rva, Rva> ranges_;                 // Runtime function start to end.
    std::map<Rva, std::vector<Rva>> fragments_; // Function to its separated parts.
    std::map<Rva, std::vector<User>> handlers_; // Language handler to its functions.
    std::map<Rva, std::vector<Rva>> shared_;    // FH3 data to the functions that use it.
    ExceptionFlow out_;

    const Region* region(Rva rva) const {
        const auto it = std::ranges::upper_bound(regions_, rva, {}, &Region::start);
        return it != regions_.begin() && rva < std::prev(it)->end ? &*std::prev(it) : nullptr;
    }
    Cursor at(Rva rva) const {
        const auto* r = region(rva);
        if (!r || rva - r->start >= r->backed)
            return {{}, 0, false};
        const auto delta = rva - r->start;
        return {bytes_.subspan(static_cast<std::size_t>(r->offset + delta),
                               static_cast<std::size_t>(r->backed - delta))};
    }
    // The start of the runtime function that contains an address.
    std::optional<Rva> owner(Rva rva) const {
        const auto it = ranges_.upper_bound(rva);
        if (it == ranges_.begin() || rva >= std::prev(it)->second)
            return {};
        return std::prev(it)->first;
    }
    Rva primary(Rva start) const {
        const auto it = out_.hints.fragments.find(start);
        return it == out_.hints.fragments.end() ? start : it->second;
    }
    // A leaf funclet needs no unwind data, so it may be outside every range.
    bool entry(Rva rva) const {
        const auto* r = region(rva);
        if (!r || !r->executable || rva - r->start >= r->backed)
            return false;
        const auto in = owner(rva);
        return !in || *in == rva;
    }
    bool within(Rva function, Rva rva) const {
        const auto in = owner(rva);
        return in && primary(*in) == function;
    }

    void lose(Rva function, Rva metadata, std::string_view reason, bool handled = true) {
        out_.losses.push_back({function, metadata, reason, handled});
        out_.hints.opaque.insert(function);
    }

    Unwind unwind(Rva rva) const {
        auto c = at(rva);
        const auto header = c.u32();
        const auto version = header & 7;
        const std::size_t slots = (header >> 16) & 255;
        if (!c.ok || (version != 1 && version != 2) || !c.need(slots * 2))
            return {};
        Unwind out{static_cast<std::uint8_t>((header >> 3) & 31), rva + 4 + (slots + 1) / 2 * 4, 0,
                   true};
        const auto slot = [&](std::size_t i) -> Rva {
            return i < slots ? detail::rd16(c.data, c.at + 2 * i, false) : 0;
        };
        for (std::size_t i = 0; i < slots;) {
            const auto operation = (slot(i) >> 8) & 15, info = slot(i) >> 12;
            switch (operation) {
            case 0: // Push of one register.
                out.frame += 8;
                ++i;
                break;
            case 1: // Allocation in the next one or two slots.
                out.frame += info ? slot(i + 1) | (slot(i + 2) << 16) : slot(i + 1) * 8;
                i += info ? 3 : 2;
                break;
            case 2: // Allocation in the operation itself.
                out.frame += info * 8 + 8;
                ++i;
                break;
            case 4:
            case 8:
                i += 2;
                break;
            case 5:
            case 9:
                i += 3;
                break;
            default:
                ++i;
            }
        }
        return out;
    }

    void function(const PeRuntimeFunction& f) {
        const Rva start = f.begin_address_rva;
        Rva parent = start, record = f.unwind_info_rva;
        Unwind info;
        // A separated part names the runtime function whose unwind data it extends,
        // either directly or at the end of its own unwind data.
        for (unsigned depth = 0;; ++depth) {
            Rva link = record & ~Rva{1};
            if (!(record & 1)) {
                info = unwind(record);
                if (!info.valid)
                    return lose(start, record, "unsupported_unwind_data", false);
                if (!(info.flags & 4))
                    break;
                link = info.data;
            }
            auto c = at(link);
            parent = c.u32();
            c.u32();
            record = c.u32();
            if (!c.ok || depth == 32 || !ranges_.contains(parent))
                return lose(start, link, "invalid_chained_unwind", false);
        }
        if (parent != start) {
            out_.hints.fragments.emplace(start, parent);
            return;
        }
        if (!(info.flags & 3))
            return;
        ++out_.functions;
        auto c = at(info.data);
        const auto handler = c.u32();
        if (!c.ok)
            return lose(start, info.data, "truncated_handler_data");
        handlers_[handler].push_back({start, info.data + 4, info.frame});
    }

    // The handler routine fixes the format of its data, but a stripped image does
    // not name it. Choose the format that fits most of its functions, and treat
    // the functions it does not fit as unknown.
    void classify(const std::vector<User>& users) {
        std::vector<std::vector<Scope>> scopes(users.size());
        std::vector<std::optional<FuncInfo>> packed(users.size());
        std::vector<Rva> fixed(users.size());
        std::vector<char> scoped(users.size()), cookie(users.size());
        std::uint64_t counts[4]{};
        for (std::size_t i = 0; i < users.size(); ++i) {
            const auto& u = users[i];
            if (const auto info = at(u.data).u32(); info) {
                auto c = at(info);
                const auto magic = c.u32() & 0x1fff'ffffu;
                if (c.ok && magic >= 0x1993'0520u && magic <= 0x1993'0522u)
                    fixed[i] = info;
                else
                    packed[i] = packed_info(u.function, info);
            }
            scoped[i] = scope_table(u, scopes[i]);
            cookie[i] = guards_cookie(u);
            counts[0] += fixed[i] != 0;
            counts[1] += scoped[i];
            counts[2] += packed[i].has_value();
            counts[3] += cookie[i];
        }
        const auto best = std::ranges::max_element(counts) - counts;
        for (std::size_t i = 0; i < users.size(); ++i) {
            const auto& u = users[i];
            if (best == 0 && fixed[i])
                shared_[fixed[i]].push_back(u.function);
            else if (best == 1 && scoped[i])
                emit(u.function, scopes[i]);
            else if (best == 2 && packed[i])
                emit(u.function, *packed[i], "fh4");
            else if (best != 3 || !cookie[i])
                lose(u.function, u.data, "unsupported_handler_data");
        }
    }

    // __GSHandlerCheck data is the cookie's frame offset and three flags. The
    // function itself must also mix the cookie with its stack or frame pointer.
    bool guards_cookie(const User& u) const {
        auto c = at(u.data);
        const auto value = c.u32();
        if (!c.ok || (value & ~7u) >= u.frame)
            return false;
        if (value & 4) {
            c.u32();
            const auto alignment = c.u32();
            if (!c.ok || !std::has_single_bit(alignment))
                return false;
        }
        const auto code = at(u.function);
        const auto size =
            std::min<Rva>({ranges_.at(u.function) - u.function, code.data.size(), 65536});
        for (std::size_t i = 0; i + 3 <= size; ++i) {
            const auto rex = code.data[i], opcode = code.data[i + 1], operands = code.data[i + 2];
            if ((opcode == 0x33 && (rex & 0xfb) == 0x48 && (operands & 0xc6) == 0xc4) ||
                (opcode == 0x31 && (rex & 0xfe) == 0x48 && (operands & 0xf0) == 0xe0))
                return true;
        }
        return false;
    }

    bool scope_table(const User& u, std::vector<Scope>& out) {
        auto c = at(u.data);
        const auto count = c.u32();
        if (!c.ok || count > max_records || !c.need(std::size_t{count} * 16) ||
            !budget_.charge(std::uint64_t{count} * 16))
            return false;
        out.reserve(count);
        for (std::uint32_t i = 0; i < count; ++i) {
            const auto record = u.data + 4 + Rva{i} * 16;
            const Rva start = c.u32(), end = c.u32(), handler = c.u32(), target = c.u32();
            if (start >= end || !within(u.function, start) || !within(u.function, end - 1) ||
                (target ? !within(u.function, target) : handler == 1) ||
                (handler != 1 && !entry(handler)))
                return false;
            out.push_back({start, end, handler, target, record});
        }
        return true;
    }

    void add(ExceptionEdge edge, const Span& span) {
        if (span.count) {
            edge.start = span.start;
            edge.end = span.end;
            edge.ranges = span.count;
        }
        if (edge.kind != "destructor" && edge.kind != "except") {
            out_.hints.handlers.insert(edge.handler);
            out_.hints.functions[edge.function].push_back(edge.handler);
        }
        out_.edges.push_back(std::move(edge));
    }

    void guard(Rva resumed, const Span& span) {
        auto [it, first] = out_.hints.guarded.try_emplace(resumed, span.start, span.end);
        if (!first) {
            it->second.start = std::min(it->second.start, span.start);
            it->second.end = std::max(it->second.end, span.end);
        }
    }

    void emit(Rva function, const std::vector<Scope>& scopes) {
        for (const auto& s : scopes) {
            const Span span{s.start, s.end, 1};
            if (!s.target) {
                add({function, s.handler, "finally", "c_scope", s.metadata}, span);
                continue;
            }
            if (s.handler != 1)
                add({function, s.handler, "filter", "c_scope", s.metadata}, span);
            add({function, s.target, "except", "c_scope", s.metadata}, span);
            out_.hints.labels.push_back(s.target);
            guard(s.target, span);
        }
    }

    // The table is sorted by address. Each entry holds until the next one, or
    // until the runtime function that contains it ends.
    using StateSpans = std::map<std::int64_t, Span>;
    std::map<Rva, StateSpans> state_spans(const FuncInfo& info) const {
        std::map<Rva, StateSpans> out;
        for (std::size_t i = 0; i < info.states.size(); ++i) {
            const auto& s = info.states[i];
            const auto in = owner(s.ip);
            if (s.state < 0 || !in)
                continue;
            auto end = ranges_.at(*in);
            if (i + 1 < info.states.size())
                end = std::min(end, info.states[i + 1].ip);
            out[primary(*in)][s.state].add({s.ip, end, 1});
        }
        return out;
    }

    void emit(Rva function, const FuncInfo& info, std::string_view provider) {
        // FH3 funclets share the data of their function, so one table can protect
        // code in several of them. Few inputs can then describe many edges.
        constexpr std::uint64_t edge_cost = 32;
        for (auto& [source, spans] : state_spans(info)) {
            for (const auto& t : info.tries) {
                Span span;
                std::uint64_t work = 1;
                for (auto s = spans.lower_bound(t.low); s != spans.end() && s->first <= t.high;
                     ++s, ++work)
                    span.add(s->second);
                if (span.count)
                    for (const auto& c : t.catches)
                        work += edge_cost + c.labels.size();
                if (!budget_.charge(work))
                    return lose(function, 0, "handler_data_limit");
                if (!span.count)
                    continue;
                for (const auto& c : t.catches) {
                    add({source, c.handler, "catch", provider, c.metadata, c.type}, span);
                    guard(c.handler, span);
                    for (const auto label : c.labels)
                        guard(label, span);
                }
            }
            // Leaving a state also leaves every state around it. An outer state
            // always has a smaller number, so adding it leaves it to be visited.
            for (auto s = spans.end(); s != spans.begin();) {
                --s;
                const auto& action = info.actions[static_cast<std::size_t>(s->first)];
                if (!budget_.charge(edge_cost))
                    return lose(function, 0, "handler_data_limit");
                if (action.target)
                    add({source, action.target, action.destructor ? "destructor" : "unwind",
                         provider, action.metadata},
                        s->second);
                if (action.next >= 0)
                    spans[action.next].add(s->second);
            }
        }
        // An action or catch without protected code still runs on this frame if it runs.
        const auto keep = [&](Rva handler) {
            if (out_.hints.handlers.insert(handler).second)
                out_.hints.functions[function].push_back(handler);
        };
        for (const auto& action : info.actions)
            if (action.target && !action.destructor)
                keep(action.target);
        for (const auto& t : info.tries)
            for (const auto& c : t.catches) {
                keep(c.handler);
                out_.hints.labels.insert(out_.hints.labels.end(), c.labels.begin(), c.labels.end());
            }
    }

    bool states_fit(const FuncInfo& info) const {
        const auto count = static_cast<std::int64_t>(info.actions.size());
        for (std::int64_t i = 0; i < count; ++i) {
            const auto& action = info.actions[static_cast<std::size_t>(i)];
            if (action.next < -1 || action.next >= i ||
                (action.target && !action.destructor && !entry(action.target)))
                return false;
        }
        for (const auto& t : info.tries)
            if (t.low < 0 || t.low > t.high || t.high >= count)
                return false;
        Rva previous{};
        for (const auto& s : info.states) {
            if (s.ip < previous || s.state < -1 || s.state >= count)
                return false;
            previous = s.ip;
        }
        return true;
    }

    std::optional<FuncInfo> fixed_info(Rva rva) {
        auto c = at(rva);
        c.u32();
        const auto states = c.u32(), actions = c.u32(), tries = c.u32(), blocks = c.u32(),
                   ips = c.u32(), map = c.u32();
        if (!c.ok || states > max_records || tries > max_records || ips > max_records ||
            !budget_.charge(std::uint64_t{states} * 8 + std::uint64_t{tries} * 20 +
                            std::uint64_t{ips} * 8))
            return {};
        FuncInfo out;
        auto a = at(actions);
        for (std::uint32_t i = 0; i < states; ++i) {
            const auto next = static_cast<std::int32_t>(a.u32());
            const Rva target = a.u32();
            if (!a.ok)
                return {};
            out.actions.push_back({target, actions + Rva{i} * 8, next});
        }
        auto b = at(blocks);
        for (std::uint32_t i = 0; i < tries; ++i) {
            Try block;
            block.low = static_cast<std::int32_t>(b.u32());
            block.high = static_cast<std::int32_t>(b.u32());
            b.u32();
            const auto count = b.u32(), handlers = b.u32();
            if (!b.ok || count > max_records || !budget_.charge(std::uint64_t{count} * 20))
                return {};
            auto h = at(handlers);
            for (std::uint32_t n = 0; n < count; ++n) {
                Catch row;
                row.metadata = handlers + Rva{n} * 20;
                h.u32();
                const auto type = h.u32();
                h.u32();
                row.handler = h.u32();
                h.u32();
                if (!h.ok || !entry(row.handler) || (type && !region(type)))
                    return {};
                if (type)
                    row.type = type;
                block.catches.push_back(std::move(row));
            }
            out.tries.push_back(std::move(block));
        }
        auto m = at(map);
        for (std::uint32_t i = 0; i < ips; ++i) {
            const Rva ip = m.u32();
            const auto state = static_cast<std::int32_t>(m.u32());
            if (!m.ok || !owner(ip))
                return {};
            out.states.push_back({ip, state});
        }
        if (!states_fit(out))
            return {};
        return out;
    }

    bool packed_states(Rva start, Rva map, FuncInfo& out) {
        auto c = at(map);
        const auto count = c.packed();
        if (!c.ok || count > max_records || !budget_.charge(std::uint64_t{count} * 2))
            return false;
        auto ip = start;
        for (std::uint32_t i = 0; i < count; ++i) {
            ip += c.packed();
            const auto state = static_cast<std::int64_t>(c.packed()) - 1;
            if (!c.ok || !within(primary(start), ip))
                return false;
            out.states.push_back({ip, state});
        }
        return true;
    }

    std::optional<FuncInfo> packed_info(Rva function, Rva rva) {
        auto c = at(rva);
        const auto header = c.u8();
        if (!c.ok || (header & 0x80))
            return {};
        if (header & 4)
            c.packed();
        const auto actions = header & 8 ? c.u32() : 0;
        const auto tries = header & 16 ? c.u32() : 0;
        const auto map = c.u32();
        if (header & 1)
            c.packed();
        if (!c.ok)
            return {};
        FuncInfo out;
        if (actions && !packed_actions(actions, out))
            return {};
        if (tries && !packed_tries(function, tries, out))
            return {};
        if (header & 2) {
            auto s = at(map);
            const auto count = s.packed();
            if (!s.ok || count > max_records || !budget_.charge(std::uint64_t{count} * 8))
                return {};
            for (std::uint32_t i = 0; i < count; ++i) {
                const Rva start = s.u32();
                const auto states = s.u32();
                if (!s.ok || !within(function, start) || !packed_states(start, states, out))
                    return {};
            }
            std::ranges::stable_sort(out.states, {}, &State::ip);
        } else if (!packed_states(function, map, out)) {
            return {};
        }
        if (!states_fit(out))
            return {};
        return out;
    }

    bool packed_actions(Rva map, FuncInfo& out) {
        auto c = at(map);
        const auto count = c.packed();
        if (!c.ok || count > max_records || !budget_.charge(std::uint64_t{count} * 2))
            return false;
        std::map<std::size_t, std::int64_t> index; // Record offset to its state.
        for (std::uint32_t i = 0; i < count; ++i) {
            const auto begin = c.at;
            const auto first = c.packed();
            Action row{0, map + begin};
            if (const auto kind = first & 3) {
                row.target = c.u32();
                row.destructor = kind != 3;
                if (row.destructor)
                    c.packed();
                if (!c.ok || !region(row.target) || !region(row.target)->executable)
                    return false;
            }
            const std::size_t back = first >> 2;
            if (!c.ok || !back)
                return false;
            const auto outer = back <= begin ? index.find(begin - back) : index.end();
            if (outer != index.end())
                row.next = outer->second;
            index.emplace(begin, i);
            out.actions.push_back(row);
        }
        return true;
    }

    bool packed_tries(Rva function, Rva map, FuncInfo& out) {
        auto c = at(map);
        const auto count = c.packed();
        if (!c.ok || !count || count > max_records || !budget_.charge(std::uint64_t{count} * 7))
            return false;
        for (std::uint32_t i = 0; i < count; ++i) {
            Try block;
            block.low = c.packed();
            block.high = c.packed();
            c.packed();
            const auto handlers = c.u32();
            auto h = at(handlers);
            const auto catches = h.packed();
            if (!c.ok || !h.ok || !catches || catches > max_records ||
                !budget_.charge(std::uint64_t{catches} * 5))
                return false;
            for (std::uint32_t n = 0; n < catches; ++n) {
                Catch row;
                row.metadata = handlers + h.at;
                const auto fields = h.u8();
                if (fields & 1)
                    h.packed();
                if (fields & 2)
                    if (const auto type = h.u32())
                        row.type = type;
                if (fields & 4)
                    h.packed();
                row.handler = h.u32();
                const unsigned labels = (fields >> 4) & 3;
                for (unsigned l = 0; l < labels && h.ok; ++l) {
                    const auto label = fields & 8 ? Rva{h.u32()} : function + h.packed();
                    row.labels.push_back(label);
                }
                if (!h.ok || (fields & 0xc0) || labels == 3 || !entry(row.handler) ||
                    (row.type && !region(*row.type)) ||
                    !std::ranges::all_of(row.labels, [&](Rva l) { return owner(l).has_value(); }))
                    return false;
                block.catches.push_back(std::move(row));
            }
            out.tries.push_back(std::move(block));
        }
        return true;
    }

    // FH3 data belongs to one function. Its funclets name the same data.
    void shared(Rva rva, const std::vector<Rva>& users) {
        const auto info = fixed_info(rva);
        if (!info) {
            for (const auto user : users)
                lose(user, rva, "unsupported_handler_data");
            return;
        }
        std::set<Rva> funclets;
        for (const auto& action : info->actions)
            funclets.insert(action.target);
        for (const auto& t : info->tries)
            for (const auto& c : t.catches)
                funclets.insert(c.handler);
        std::vector<Rva> parents;
        std::ranges::copy_if(users, std::back_inserter(parents),
                             [&](Rva user) { return !funclets.contains(user); });
        if (parents.size() != 1) {
            for (const auto user : users)
                lose(user, rva, "ambiguous_handler_owner");
            return;
        }
        emit(parents.front(), *info, "fh3");
    }

    // A funclet nested in another one still runs on the outermost frame.
    void descend() {
        const auto direct = std::move(out_.hints.functions);
        out_.hints.functions.clear();
        for (const auto& [function, first] : direct) {
            if (out_.hints.handlers.contains(function))
                continue;
            std::set<Rva> seen;
            auto pending = first;
            while (!pending.empty()) {
                const auto handler = pending.back();
                pending.pop_back();
                if (!budget_.charge(1)) {
                    lose(function, 0, "handler_data_limit");
                    break;
                }
                if (!seen.insert(handler).second)
                    continue;
                if (out_.hints.opaque.contains(handler))
                    out_.hints.opaque.insert(function);
                if (const auto next = direct.find(handler); next != direct.end())
                    pending.insert(pending.end(), next->second.begin(), next->second.end());
            }
            out_.hints.functions.emplace(function, std::vector<Rva>(seen.begin(), seen.end()));
        }
        const auto key = [](const ExceptionEdge& e) {
            return std::tie(e.function, e.metadata, e.kind, e.handler);
        };
        std::ranges::sort(out_.edges, {}, key);
        const auto extra = std::ranges::unique(out_.edges, {}, key);
        out_.edges.erase(extra.begin(), extra.end());
        std::ranges::sort(out_.losses, {}, [](const ExceptionLoss& l) {
            return std::tie(l.function, l.metadata, l.reason);
        });
    }
};

} // namespace

ExceptionFlow pe_exceptions(const IBinaryImage& image, Bytes bytes) {
    if (image.format() != Format::PE || image.architecture() != Architecture::X86_64)
        return {};
    return Reader(image, bytes).run();
}

} // namespace peelf::index
