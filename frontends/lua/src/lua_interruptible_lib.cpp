// Interruptible versions of the Lua 5.4 `string` and `table` functions that can run for an
// unbounded time inside one C call.
//
// The matcher and the table functions are adapted from `lstrlib.c` and `ltablib.c` of
// Lua 5.4.7 and keep their behaviour and error messages. Every loop whose length a script
// controls also charges a `StepBudget`, which polls the host each time it runs out.
//
// Lua 5.4.7 is Copyright (C) 1994-2024 Lua.org, PUC-Rio. Permission is hereby granted, free
// of charge, to any person obtaining a copy of this software and associated documentation
// files (the "Software"), to deal in the Software without restriction, including without
// limitation the rights to use, copy, modify, merge, publish, distribute, sublicense,
// and/or sell copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions: The above copyright notice and
// this permission notice shall be included in all copies or substantial portions of the
// Software. THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
// PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
// BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
// TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
// OTHER DEALINGS IN THE SOFTWARE.
//
// Lua raises errors with `longjmp`, so every local here must be trivially destructible.

#include "lua_interruptible_lib.hpp"

extern "C" {
#include <lauxlib.h>
#include <lua.h>
#include <lualib.h>
}

#include <array>
#include <cctype>
#include <climits>
#include <cstddef>
#include <cstring>
#include <new>
#include <type_traits>

namespace peelf::detail {
namespace {

/// Work units between two polls. One unit is roughly one byte or one table element.
constexpr std::size_t kStepsPerPoll = 4096u;

class StepBudget {
public:
    StepBudget() noexcept = default;
    explicit StepBudget(LuaInterruptPoll poll) noexcept : poll_(poll) {}

    /// Raises a Lua error through the host poll when the script must stop.
    void charge(lua_State* L, std::size_t steps = 1u) {
        if (steps < remaining_) {
            remaining_ -= steps;
            return;
        }
        remaining_ = kStepsPerPoll;
        poll_(L);
    }

private:
    LuaInterruptPoll poll_{nullptr};
    std::size_t remaining_{kStepsPerPoll};
};

/// Every function below is a closure whose first upvalue is a userdata holding the poll.
struct PollHolder {
    LuaInterruptPoll poll{nullptr};
};

[[nodiscard]] StepBudget make_budget(lua_State* L) noexcept {
    const auto* holder =
        static_cast<const PollHolder*>(lua_touserdata(L, lua_upvalueindex(1)));
    return StepBudget{holder->poll};
}

// ---------------------------------------------------------------------------
// Pattern matching
// ---------------------------------------------------------------------------

constexpr std::ptrdiff_t kCaptureUnfinished = -1;
constexpr std::ptrdiff_t kCapturePosition = -2;
constexpr int kMaxCaptures = 32;
constexpr int kMaxMatchDepth = 200;
constexpr char kEscape = '%';

struct Capture {
    const char* init{nullptr};
    std::ptrdiff_t len{0};
};

struct MatchState {
    const char* src_init{nullptr};
    const char* src_end{nullptr};
    const char* p_end{nullptr};
    lua_State* L{nullptr};
    StepBudget budget{};
    int depth_left{kMaxMatchDepth};
    int level{0};
    std::array<Capture, kMaxCaptures> capture{};

    void charge(std::size_t steps = 1u) { budget.charge(L, steps); }

    void restart() noexcept {
        level = 0;
        depth_left = kMaxMatchDepth;
    }
};

struct GMatchState {
    const char* src{nullptr};
    const char* pattern{nullptr};
    const char* last_match{nullptr};
    MatchState ms{};
};

static_assert(std::is_trivially_destructible_v<GMatchState>);

const char* do_match(MatchState& ms, const char* s, const char* p);

[[nodiscard]] int to_uchar(char c) noexcept {
    return static_cast<unsigned char>(c);
}

[[nodiscard]] std::size_t distance(const char* first, const char* last) noexcept {
    return static_cast<std::size_t>(last - first);
}

/// Translates a relative start position (negative counts from the end) into [1, inf).
[[nodiscard]] std::size_t start_position(lua_Integer pos, std::size_t len) noexcept {
    if (pos > 0) {
        return static_cast<std::size_t>(pos);
    }
    if (pos == 0 || pos < -static_cast<lua_Integer>(len)) {
        return 1u;
    }
    return len + static_cast<std::size_t>(pos) + 1u;
}

[[nodiscard]] int check_capture(const MatchState& ms, int digit) {
    const int index = digit - '1';
    if (index < 0 || index >= ms.level ||
        ms.capture[static_cast<std::size_t>(index)].len == kCaptureUnfinished) {
        return luaL_error(ms.L, "invalid capture index %%%d", index + 1);
    }
    return index;
}

[[nodiscard]] int capture_to_close(const MatchState& ms) {
    for (int level = ms.level - 1; level >= 0; --level) {
        if (ms.capture[static_cast<std::size_t>(level)].len == kCaptureUnfinished) {
            return level;
        }
    }
    return luaL_error(ms.L, "invalid pattern capture");
}

/// Returns the end of the single-character class that starts at `p`.
[[nodiscard]] const char* class_end(MatchState& ms, const char* p) {
    const char first = *p++;
    if (first == kEscape) {
        if (p == ms.p_end) {
            luaL_error(ms.L, "malformed pattern (ends with '%%')");
        }
        return p + 1;
    }
    if (first == '[') {
        if (*p == '^') {
            ++p;
        }
        do { // look for a ']'
            ms.charge();
            if (p == ms.p_end) {
                luaL_error(ms.L, "malformed pattern (missing ']')");
            }
            if (*(p++) == kEscape && p < ms.p_end) {
                ++p; // skip escapes (e.g. '%]')
            }
        } while (*p != ']');
        return p + 1;
    }
    return p;
}

[[nodiscard]] bool match_class(int c, int cl) noexcept {
    bool res = false;
    switch (std::tolower(cl)) {
        case 'a': res = std::isalpha(c) != 0; break;
        case 'c': res = std::iscntrl(c) != 0; break;
        case 'd': res = std::isdigit(c) != 0; break;
        case 'g': res = std::isgraph(c) != 0; break;
        case 'l': res = std::islower(c) != 0; break;
        case 'p': res = std::ispunct(c) != 0; break;
        case 's': res = std::isspace(c) != 0; break;
        case 'u': res = std::isupper(c) != 0; break;
        case 'w': res = std::isalnum(c) != 0; break;
        case 'x': res = std::isxdigit(c) != 0; break;
        case 'z': res = (c == 0); break;
        default: return cl == c;
    }
    return (std::islower(cl) != 0) ? res : !res;
}

/// `p` points at the '[' and `ec` at the matching ']'.
[[nodiscard]] bool match_bracket_class(MatchState& ms, int c, const char* p, const char* ec) {
    bool sig = true;
    if (*(p + 1) == '^') {
        sig = false;
        ++p;
    }
    while (++p < ec) {
        ms.charge();
        if (*p == kEscape) {
            ++p;
            if (match_class(c, to_uchar(*p))) {
                return sig;
            }
        } else if (*(p + 1) == '-' && (p + 2 < ec)) {
            p += 2;
            if (to_uchar(*(p - 2)) <= c && c <= to_uchar(*p)) {
                return sig;
            }
        } else if (to_uchar(*p) == c) {
            return sig;
        }
    }
    return !sig;
}

[[nodiscard]] bool single_match(MatchState& ms, const char* s, const char* p, const char* ep) {
    ms.charge();
    if (s >= ms.src_end) {
        return false;
    }
    const int c = to_uchar(*s);
    switch (*p) {
        case '.': return true;
        case kEscape: return match_class(c, to_uchar(*(p + 1)));
        case '[': return match_bracket_class(ms, c, p, ep - 1);
        default: return to_uchar(*p) == c;
    }
}

[[nodiscard]] const char* match_balance(MatchState& ms, const char* s, const char* p) {
    if (p >= ms.p_end - 1) {
        luaL_error(ms.L, "malformed pattern (missing arguments to '%%b')");
    }
    if (*s != *p) {
        return nullptr;
    }
    const char open = *p;
    const char close = *(p + 1);
    std::size_t nesting = 1u;
    while (++s < ms.src_end) {
        ms.charge();
        if (*s == close) {
            if (--nesting == 0u) {
                return s + 1;
            }
        } else if (*s == open) {
            ++nesting;
        }
    }
    return nullptr;
}

[[nodiscard]] const char* max_expand(MatchState& ms,
                                     const char* s,
                                     const char* p,
                                     const char* ep) {
    std::ptrdiff_t i = 0;
    while (single_match(ms, s + i, p, ep)) {
        ++i;
    }
    // Keep trying to match the rest with one repetition fewer each time.
    for (; i >= 0; --i) {
        if (const char* res = do_match(ms, s + i, ep + 1); res != nullptr) {
            return res;
        }
    }
    return nullptr;
}

[[nodiscard]] const char* min_expand(MatchState& ms,
                                     const char* s,
                                     const char* p,
                                     const char* ep) {
    while (true) {
        if (const char* res = do_match(ms, s, ep + 1); res != nullptr) {
            return res;
        }
        if (!single_match(ms, s, p, ep)) {
            return nullptr;
        }
        ++s;
    }
}

[[nodiscard]] const char* start_capture(MatchState& ms,
                                        const char* s,
                                        const char* p,
                                        std::ptrdiff_t what) {
    if (ms.level >= kMaxCaptures) {
        luaL_error(ms.L, "too many captures");
    }
    ms.capture[static_cast<std::size_t>(ms.level)] = Capture{.init = s, .len = what};
    ++ms.level;
    const char* res = do_match(ms, s, p);
    if (res == nullptr) {
        --ms.level; // undo capture
    }
    return res;
}

[[nodiscard]] const char* end_capture(MatchState& ms, const char* s, const char* p) {
    Capture& cap = ms.capture[static_cast<std::size_t>(capture_to_close(ms))];
    cap.len = s - cap.init;
    const char* res = do_match(ms, s, p);
    if (res == nullptr) {
        cap.len = kCaptureUnfinished; // undo capture
    }
    return res;
}

[[nodiscard]] const char* match_back_reference(MatchState& ms, const char* s, int digit) {
    const Capture& cap = ms.capture[static_cast<std::size_t>(check_capture(ms, digit))];
    // A position capture has a negative length, which becomes too large to match.
    const auto len = static_cast<std::size_t>(cap.len);
    if (distance(s, ms.src_end) < len) {
        return nullptr;
    }
    ms.charge(len);
    return (std::memcmp(cap.init, s, len) == 0) ? s + len : nullptr;
}

/// Matches one character class and its optional suffix at `p`. Returns true when matching
/// continues from the updated `s` and `p`, false when `s` already holds the final result.
[[nodiscard]] bool match_item(MatchState& ms, const char*& s, const char*& p) {
    const char* const ep = class_end(ms, p);
    const char suffix = *ep;
    if (!single_match(ms, s, p, ep)) {
        if (suffix == '*' || suffix == '?' || suffix == '-') { // accept empty?
            p = ep + 1;
            return true;
        }
        s = nullptr;
        return false;
    }
    switch (suffix) {
        case '?':
            if (const char* res = do_match(ms, s + 1, ep + 1); res != nullptr) {
                s = res;
                return false;
            }
            p = ep + 1;
            return true;
        case '+':
            s = max_expand(ms, s + 1, p, ep); // 1 match already done
            return false;
        case '*':
            s = max_expand(ms, s, p, ep);
            return false;
        case '-':
            s = min_expand(ms, s, p, ep);
            return false;
        default:
            ++s;
            p = ep;
            return true;
    }
}

/// Matches `%f[set]` at `p`, which points at the '%'.
[[nodiscard]] bool match_frontier(MatchState& ms, const char* s, const char*& p) {
    const char* const set = p + 2;
    if (*set != '[') {
        luaL_error(ms.L, "missing '[' after '%%f' in pattern");
    }
    const char* const ep = class_end(ms, set);
    const char previous = (s == ms.src_init) ? '\0' : *(s - 1);
    if (match_bracket_class(ms, to_uchar(previous), set, ep - 1) ||
        !match_bracket_class(ms, to_uchar(*s), set, ep - 1)) {
        return false;
    }
    p = ep;
    return true;
}

/// Returns the end of the match of pattern `p` at `s`, or null.
const char* do_match(MatchState& ms, const char* s, const char* p) {
    if (ms.depth_left-- == 0) {
        luaL_error(ms.L, "pattern too complex");
    }
    bool more = true;
    while (more && p != ms.p_end) {
        ms.charge();
        const char next = (*p == kEscape) ? *(p + 1) : '\0';
        if (*p == '(') {
            s = (*(p + 1) == ')') ? start_capture(ms, s, p + 2, kCapturePosition)
                                  : start_capture(ms, s, p + 1, kCaptureUnfinished);
            more = false;
        } else if (*p == ')') {
            s = end_capture(ms, s, p + 1);
            more = false;
        } else if (*p == '$' && (p + 1) == ms.p_end) {
            s = (s == ms.src_end) ? s : nullptr;
            more = false;
        } else if (next == 'b') {
            s = match_balance(ms, s, p + 2);
            p += 4;
            more = (s != nullptr);
        } else if (next == 'f') {
            more = match_frontier(ms, s, p);
            if (!more) {
                s = nullptr;
            }
        } else if (next >= '0' && next <= '9') {
            s = match_back_reference(ms, s, next);
            p += 2;
            more = (s != nullptr);
        } else {
            more = match_item(ms, s, p);
        }
    }
    ++ms.depth_left;
    return s;
}

/// Plain substring search.
[[nodiscard]] const char* find_plain(lua_State* L,
                                     StepBudget& budget,
                                     const char* s1,
                                     std::size_t l1,
                                     const char* s2,
                                     std::size_t l2) {
    if (l2 == 0u) {
        return s1;
    }
    if (l2 > l1) {
        return nullptr;
    }
    const std::size_t tail = l2 - 1u; // the first char is checked by `memchr`
    std::size_t left = l1 - tail;     // `s2` cannot start after that
    while (left > 0u) {
        const auto* hit = static_cast<const char*>(std::memchr(s1, *s2, left));
        if (hit == nullptr) {
            return nullptr;
        }
        const std::size_t advanced = distance(s1, hit) + 1u;
        budget.charge(L, advanced + tail);
        if (std::memcmp(hit + 1, s2 + 1, tail) == 0) {
            return hit;
        }
        left -= advanced;
        s1 = hit + 1;
    }
    return nullptr;
}

/// Gets capture `i`, or the whole match `[s, e)` when there are none and `i` is 0. For a
/// position capture this pushes the position and returns `kCapturePosition`.
[[nodiscard]] std::ptrdiff_t get_capture(const MatchState& ms,
                                         int i,
                                         const char* s,
                                         const char* e,
                                         const char** cap) {
    if (i < 0 || i >= ms.level) {
        if (i != 0) {
            luaL_error(ms.L, "invalid capture index %%%d", i + 1);
        }
        *cap = s;
        return e - s;
    }
    const Capture& found = ms.capture[static_cast<std::size_t>(i)];
    *cap = found.init;
    if (found.len == kCaptureUnfinished) {
        luaL_error(ms.L, "unfinished capture");
    } else if (found.len == kCapturePosition) {
        lua_pushinteger(ms.L, (found.init - ms.src_init) + 1);
    }
    return found.len;
}

void push_capture(const MatchState& ms, int i, const char* s, const char* e) {
    const char* cap = nullptr;
    const std::ptrdiff_t len = get_capture(ms, i, s, e, &cap);
    if (len != kCapturePosition) {
        lua_pushlstring(ms.L, cap, static_cast<std::size_t>(len));
    }
}

/// Pushes all captures. Without captures it pushes the whole match, unless `s` is null.
[[nodiscard]] int push_captures(const MatchState& ms, const char* s, const char* e) {
    const int count = (ms.level == 0 && s != nullptr) ? 1 : ms.level;
    luaL_checkstack(ms.L, count, "too many captures");
    for (int i = 0; i < count; ++i) {
        push_capture(ms, i, s, e);
    }
    return count;
}

[[nodiscard]] bool has_no_specials(const char* p, std::size_t len) noexcept {
    std::size_t upto = 0u;
    do {
        if (std::strpbrk(p + upto, "^$*+?.([%-") != nullptr) {
            return false;
        }
        upto += std::strlen(p + upto) + 1u; // may have more after '\0'
    } while (upto <= len);
    return true;
}

[[nodiscard]] MatchState make_match_state(lua_State* L,
                                          const char* s,
                                          std::size_t ls,
                                          const char* p,
                                          std::size_t lp) noexcept {
    MatchState ms{};
    ms.src_init = s;
    ms.src_end = s + ls;
    ms.p_end = p + lp;
    ms.L = L;
    ms.budget = make_budget(L);
    return ms;
}

int find_or_match(lua_State* L, bool find) {
    std::size_t ls = 0u;
    std::size_t lp = 0u;
    const char* s = luaL_checklstring(L, 1, &ls);
    const char* p = luaL_checklstring(L, 2, &lp);
    const std::size_t init = start_position(luaL_optinteger(L, 3, 1), ls) - 1u;
    if (init > ls) { // start after the end of the string?
        lua_pushnil(L);
        return 1;
    }
    if (find && (lua_toboolean(L, 4) != 0 || has_no_specials(p, lp))) {
        StepBudget budget = make_budget(L);
        const char* hit = find_plain(L, budget, s + init, ls - init, p, lp);
        if (hit != nullptr) {
            const auto start = static_cast<lua_Integer>(hit - s);
            lua_pushinteger(L, start + 1);
            lua_pushinteger(L, start + static_cast<lua_Integer>(lp));
            return 2;
        }
        lua_pushnil(L);
        return 1;
    }

    const bool anchor = (*p == '^');
    if (anchor) {
        ++p;
        --lp;
    }
    MatchState ms = make_match_state(L, s, ls, p, lp);
    const char* s1 = s + init;
    while (true) {
        ms.restart();
        if (const char* e = do_match(ms, s1, p); e != nullptr) {
            if (!find) {
                return push_captures(ms, s1, e);
            }
            lua_pushinteger(L, (s1 - s) + 1);
            lua_pushinteger(L, e - s);
            return push_captures(ms, nullptr, nullptr) + 2;
        }
        if (anchor || s1 == ms.src_end) {
            break;
        }
        ++s1;
    }
    lua_pushnil(L);
    return 1;
}

int string_find(lua_State* L) {
    return find_or_match(L, true);
}

int string_match(lua_State* L) {
    return find_or_match(L, false);
}

int gmatch_next(lua_State* L) {
    auto* gm = static_cast<GMatchState*>(lua_touserdata(L, lua_upvalueindex(3)));
    gm->ms.L = L;
    while (gm->src != nullptr) {
        const char* const start = gm->src;
        gm->ms.restart();
        const char* e = do_match(gm->ms, start, gm->pattern);
        if (e != nullptr && e != gm->last_match) {
            gm->src = e;
            gm->last_match = e;
            return push_captures(gm->ms, start, e);
        }
        gm->src = (start < gm->ms.src_end) ? start + 1 : nullptr;
    }
    return 0;
}

int string_gmatch(lua_State* L) {
    std::size_t ls = 0u;
    std::size_t lp = 0u;
    const char* s = luaL_checklstring(L, 1, &ls);
    const char* p = luaL_checklstring(L, 2, &lp);
    const std::size_t init = start_position(luaL_optinteger(L, 3, 1), ls) - 1u;
    lua_settop(L, 2); // keep both strings in the closure so they are not collected
    void* storage = lua_newuserdatauv(L, sizeof(GMatchState), 0);
    auto* gm = ::new (storage) GMatchState{};
    gm->ms = make_match_state(L, s, ls, p, lp);
    gm->src = (init <= ls) ? s + init : nullptr;
    gm->pattern = p;
    lua_pushcclosure(L, &gmatch_next, 3);
    return 1;
}

/// Adds the replacement string (argument 3) to `b`, expanding `%0` to `%9` and `%%`.
void add_replacement_string(MatchState& ms, luaL_Buffer* b, const char* s, const char* e) {
    lua_State* L = ms.L;
    std::size_t left = 0u;
    const char* news = lua_tolstring(L, 3, &left);
    while (true) {
        const auto* p = static_cast<const char*>(std::memchr(news, kEscape, left));
        if (p == nullptr) {
            break;
        }
        ms.charge();
        luaL_addlstring(b, news, distance(news, p));
        ++p;
        if (*p == kEscape) {
            luaL_addchar(b, *p);
        } else if (*p == '0') {
            luaL_addlstring(b, s, distance(s, e));
        } else if (std::isdigit(to_uchar(*p)) != 0) {
            const char* cap = nullptr;
            const std::ptrdiff_t len = get_capture(ms, *p - '1', s, e, &cap);
            if (len == kCapturePosition) {
                luaL_addvalue(b);
            } else {
                luaL_addlstring(b, cap, static_cast<std::size_t>(len));
            }
        } else {
            luaL_error(L, "invalid use of '%c' in replacement string", kEscape);
        }
        left -= distance(news, p + 1);
        news = p + 1;
    }
    luaL_addlstring(b, news, left);
}

/// Adds the replacement for the match `[s, e)`. Returns whether the text was replaced.
[[nodiscard]] bool add_replacement(MatchState& ms,
                                   luaL_Buffer* b,
                                   const char* s,
                                   const char* e,
                                   int replacement_type) {
    lua_State* L = ms.L;
    if (replacement_type == LUA_TFUNCTION) {
        lua_pushvalue(L, 3);
        const int count = push_captures(ms, s, e);
        lua_call(L, count, 1);
    } else if (replacement_type == LUA_TTABLE) {
        push_capture(ms, 0, s, e);
        lua_gettable(L, 3);
    } else {
        add_replacement_string(ms, b, s, e);
        return true;
    }
    if (lua_toboolean(L, -1) == 0) {
        lua_pop(L, 1);
        luaL_addlstring(b, s, distance(s, e)); // keep the original text
        return false;
    }
    if (lua_isstring(L, -1) == 0) {
        luaL_error(L, "invalid replacement value (a %s)", luaL_typename(L, -1));
    }
    luaL_addvalue(b);
    return true;
}

int string_gsub(lua_State* L) {
    std::size_t ls = 0u;
    std::size_t lp = 0u;
    const char* src = luaL_checklstring(L, 1, &ls);
    const char* p = luaL_checklstring(L, 2, &lp);
    const int replacement_type = lua_type(L, 3);
    const lua_Integer max_count = luaL_optinteger(L, 4, static_cast<lua_Integer>(ls) + 1);
    luaL_argexpected(L,
                     replacement_type == LUA_TNUMBER || replacement_type == LUA_TSTRING ||
                         replacement_type == LUA_TFUNCTION || replacement_type == LUA_TTABLE,
                     3,
                     "string/function/table");
    const bool anchor = (*p == '^');
    if (anchor) {
        ++p;
        --lp;
    }
    MatchState ms = make_match_state(L, src, ls, p, lp);
    const char* last_match = nullptr;
    lua_Integer count = 0;
    bool changed = false;
    luaL_Buffer b;
    luaL_buffinit(L, &b);
    while (count < max_count) {
        ms.restart();
        const char* e = do_match(ms, src, p);
        if (e != nullptr && e != last_match) {
            ++count;
            changed = add_replacement(ms, &b, src, e, replacement_type) || changed;
            src = e;
            last_match = e;
        } else if (src < ms.src_end) { // otherwise, skip one character
            luaL_addchar(&b, *src);
            ++src;
        } else {
            break;
        }
        if (anchor) {
            break;
        }
    }
    if (changed) {
        luaL_addlstring(&b, src, distance(src, ms.src_end));
        luaL_pushresult(&b);
    } else {
        lua_pushvalue(L, 1);
    }
    lua_pushinteger(L, count);
    return 2;
}

/// The stock function loops `n` times even when every copy is empty. All other calls are
/// bounded by the memory quota, so they go to the original (upvalue 2).
int string_rep(lua_State* L) {
    std::size_t len = 0u;
    std::size_t separator_len = 0u;
    luaL_checklstring(L, 1, &len);
    luaL_checkinteger(L, 2);
    luaL_optlstring(L, 3, "", &separator_len);
    if (len == 0u && separator_len == 0u) {
        lua_pushliteral(L, "");
        return 1;
    }
    lua_settop(L, 3);
    lua_pushvalue(L, lua_upvalueindex(2));
    lua_insert(L, 1);
    lua_call(L, 3, 1);
    return 1;
}

// ---------------------------------------------------------------------------
// Table functions. A `__len` metamethod can report any length, and each element access can
// walk a long `__index` chain, so every element is charged.
// ---------------------------------------------------------------------------

[[nodiscard]] lua_Integer checked_table_length(lua_State* L) {
    luaL_checktype(L, 1, LUA_TTABLE);
    return luaL_len(L, 1);
}

void move_element(lua_State* L,
                  StepBudget& budget,
                  lua_Integer from,
                  int to_table,
                  lua_Integer to) {
    budget.charge(L);
    lua_geti(L, 1, from);
    lua_seti(L, to_table, to);
}

int table_insert(lua_State* L) {
    StepBudget budget = make_budget(L);
    const lua_Integer end = luaL_intop(+, checked_table_length(L), 1); // first empty element
    lua_Integer pos = end;
    const int argument_count = lua_gettop(L);
    if (argument_count == 3) {
        pos = luaL_checkinteger(L, 2);
        luaL_argcheck(L,
                      static_cast<lua_Unsigned>(pos) - 1u < static_cast<lua_Unsigned>(end),
                      2,
                      "position out of bounds");
        for (lua_Integer i = end; i > pos; --i) {
            move_element(L, budget, i - 1, 1, i);
        }
    } else if (argument_count != 2) {
        return luaL_error(L, "wrong number of arguments to 'insert'");
    }
    lua_seti(L, 1, pos);
    return 0;
}

int table_remove(lua_State* L) {
    StepBudget budget = make_budget(L);
    const lua_Integer size = checked_table_length(L);
    lua_Integer pos = luaL_optinteger(L, 2, size);
    if (pos != size) {
        luaL_argcheck(L,
                      static_cast<lua_Unsigned>(pos) - 1u <= static_cast<lua_Unsigned>(size),
                      2,
                      "position out of bounds");
    }
    lua_geti(L, 1, pos); // result
    for (; pos < size; ++pos) {
        move_element(L, budget, pos + 1, 1, pos);
    }
    lua_pushnil(L);
    lua_seti(L, 1, pos);
    return 1;
}

int table_move(lua_State* L) {
    StepBudget budget = make_budget(L);
    const lua_Integer first = luaL_checkinteger(L, 2);
    const lua_Integer last = luaL_checkinteger(L, 3);
    const lua_Integer to = luaL_checkinteger(L, 4);
    const int target = lua_isnoneornil(L, 5) ? 1 : 5;
    luaL_checktype(L, 1, LUA_TTABLE);
    luaL_checktype(L, target, LUA_TTABLE);
    if (last >= first) {
        luaL_argcheck(L,
                      first > 0 || last < LUA_MAXINTEGER + first,
                      3,
                      "too many elements to move");
        const lua_Integer count = last - first + 1;
        luaL_argcheck(L, to <= LUA_MAXINTEGER - count + 1, 4, "destination wrap around");
        if (to > last || to <= first ||
            (target != 1 && lua_compare(L, 1, target, LUA_OPEQ) == 0)) {
            for (lua_Integer i = 0; i < count; ++i) {
                move_element(L, budget, first + i, target, to + i);
            }
        } else {
            for (lua_Integer i = count - 1; i >= 0; --i) {
                move_element(L, budget, first + i, target, to + i);
            }
        }
    }
    lua_pushvalue(L, target);
    return 1;
}

void add_element(lua_State* L, StepBudget& budget, luaL_Buffer* b, lua_Integer i) {
    budget.charge(L);
    lua_geti(L, 1, i);
    if (lua_isstring(L, -1) == 0) {
        luaL_error(L,
                   "invalid value (%s) at index %I in table for 'concat'",
                   luaL_typename(L, -1),
                   static_cast<LUAI_UACINT>(i));
    }
    luaL_addvalue(b);
}

int table_concat(lua_State* L) {
    StepBudget budget = make_budget(L);
    const lua_Integer length = checked_table_length(L);
    std::size_t separator_len = 0u;
    const char* separator = luaL_optlstring(L, 2, "", &separator_len);
    lua_Integer i = luaL_optinteger(L, 3, 1);
    const lua_Integer last = luaL_optinteger(L, 4, length);
    luaL_Buffer b;
    luaL_buffinit(L, &b);
    for (; i < last; ++i) {
        add_element(L, budget, &b, i);
        luaL_addlstring(&b, separator, separator_len);
    }
    if (i == last) { // the last value has no separator after it
        add_element(L, budget, &b, i);
    }
    luaL_pushresult(&b);
    return 1;
}

int table_unpack(lua_State* L) {
    StepBudget budget = make_budget(L);
    lua_Integer i = luaL_optinteger(L, 2, 1);
    const lua_Integer last =
        lua_isnoneornil(L, 3) ? luaL_len(L, 1) : luaL_checkinteger(L, 3);
    if (i > last) {
        return 0;
    }
    // Number of elements minus 1, which cannot overflow.
    const lua_Unsigned extra = static_cast<lua_Unsigned>(last) - static_cast<lua_Unsigned>(i);
    if (extra >= static_cast<lua_Unsigned>(INT_MAX) ||
        lua_checkstack(L, static_cast<int>(extra) + 1) == 0) {
        return luaL_error(L, "too many results to unpack");
    }
    for (; i < last; ++i) {
        budget.charge(L);
        lua_geti(L, 1, i);
    }
    lua_geti(L, 1, last);
    return static_cast<int>(extra) + 1;
}

int less_than(lua_State* L) {
    lua_pushboolean(L, lua_compare(L, 1, 2, LUA_OPLT));
    return 1;
}

/// Calls the stock sort (upvalue 2), always with a comparison function. The script's call
/// hook then runs before every comparison, so the time limit applies inside the sort.
int table_sort(lua_State* L) {
    luaL_checktype(L, 1, LUA_TTABLE);
    if (lua_isnoneornil(L, 2)) {
        lua_settop(L, 1);
        lua_pushcfunction(L, &less_than);
    } else {
        lua_settop(L, 2);
    }
    lua_pushvalue(L, lua_upvalueindex(2));
    lua_insert(L, 1);
    lua_call(L, 2, 0);
    return 0;
}

struct Replacement {
    const char* library;
    const char* name;
    lua_CFunction function;
};

constexpr std::array kReplacements{
    Replacement{LUA_STRLIBNAME, "find", &string_find},
    Replacement{LUA_STRLIBNAME, "gmatch", &string_gmatch},
    Replacement{LUA_STRLIBNAME, "gsub", &string_gsub},
    Replacement{LUA_STRLIBNAME, "match", &string_match},
    Replacement{LUA_STRLIBNAME, "rep", &string_rep},
    Replacement{LUA_TABLIBNAME, "concat", &table_concat},
    Replacement{LUA_TABLIBNAME, "insert", &table_insert},
    Replacement{LUA_TABLIBNAME, "move", &table_move},
    Replacement{LUA_TABLIBNAME, "remove", &table_remove},
    Replacement{LUA_TABLIBNAME, "sort", &table_sort},
    Replacement{LUA_TABLIBNAME, "unpack", &table_unpack},
};

} // namespace

void install_interruptible_lua_functions(lua_State* L, LuaInterruptPoll poll) {
    void* storage = lua_newuserdatauv(L, sizeof(PollHolder), 0);
    ::new (storage) PollHolder{.poll = poll};
    for (const Replacement& entry : kReplacements) {
        lua_getglobal(L, entry.library);
        lua_pushvalue(L, -2);               // upvalue 1: poll
        lua_getfield(L, -2, entry.name);    // upvalue 2: stock function
        lua_pushcclosure(L, entry.function, 2);
        lua_setfield(L, -2, entry.name);
        lua_pop(L, 1);
    }
    lua_pop(L, 1);
}

} // namespace peelf::detail
