#include "lua_monitor_lib.hpp"

#include <peelf/application/operations/monitor/autostart_list.hpp>
#include <peelf/application/operations/monitor/detail_table.hpp>
#include <peelf/application/operations/monitor/problem.hpp>
#include <peelf/application/operations/monitor/resource_search.hpp>
#include <peelf/monitoring/history.hpp>
#include <peelf/monitoring/query.hpp>
#include <peelf/runtime/processes/common/resource_match.hpp>

extern "C" {
#include <lauxlib.h>
#include <lua.h>
}

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <concepts>
#include <cstdint>
#include <format>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

// Lua errors unwind with `longjmp`, so this file keeps to the contract in scripting.cpp. The
// `lua_CFunction`s own only trivial locals. All C++ work happens in `noexcept` calls that read
// their arguments from, and leave their result in, `LuaMonitor::Impl`.

namespace peelf::detail {
namespace {

using namespace monitoring;

/// One named entry of a table. A template so that `Node` can hold a vector of them while it is
/// still being defined.
template <typename Value>
struct BasicMember {
    std::string key{};
    Value value{};
};

/// A value on its way into or out of Lua.
struct Node {
    std::variant<std::monostate, bool, lua_Integer, double, std::string, std::vector<Node>,
                 std::vector<BasicMember<Node>>>
        value{};

    Node() = default;
    Node(bool flag) : value(flag) {}
    Node(double number) : value(number) {}
    Node(std::string text) : value(std::move(text)) {}
    Node(std::string_view text) : value(std::string{text}) {}
    Node(const char* text) : value(std::string{text}) {}
    Node(std::vector<Node> list) : value(std::move(list)) {}
    Node(std::vector<BasicMember<Node>> members) : value(std::move(members)) {}
    template <std::integral T>
    Node(T number) {
        if (std::in_range<lua_Integer>(number)) {
            value = static_cast<lua_Integer>(number);
        } else {
            value = std::to_string(number);  // Never a wrapped or rounded number.
        }
    }
};

using Member = BasicMember<Node>;
using List = std::vector<Node>;
using Table = std::vector<Member>;

constexpr std::size_t kMaxArguments = 3;
constexpr std::size_t kMaxItems = 256;
constexpr std::string_view kNoFrame = "there is no sample yet, call next on a subscription first";

/// Copies strings, numbers, flags and short tables of them. Uses only Lua calls that neither
/// allocate nor raise.
[[nodiscard]] bool read_value(lua_State* L, int index, Node& out, int depth) {
    switch (lua_type(L, index)) {
    case LUA_TNONE:
    case LUA_TNIL:
        return true;
    case LUA_TBOOLEAN:
        out = lua_toboolean(L, index) != 0;
        return true;
    case LUA_TNUMBER:
        if (lua_isinteger(L, index) != 0) {
            out = lua_tointegerx(L, index, nullptr);
        } else {
            out = static_cast<double>(lua_tonumberx(L, index, nullptr));
        }
        return true;
    case LUA_TSTRING: {
        std::size_t size = 0;
        const char* text = lua_tolstring(L, index, &size);
        if (size > 4096) {
            return false;
        }
        out = std::string{text, size};
        return true;
    }
    case LUA_TTABLE:
        break;
    default:
        return false;
    }
    if (depth == 0 || lua_checkstack(L, 4) == 0) {
        return false;
    }
    const auto length = lua_rawlen(L, index);
    if (length > kMaxItems) {
        return false;
    }
    if (length > 0) {
        List list(static_cast<std::size_t>(length));
        for (std::size_t i = 0; i < list.size(); ++i) {
            lua_rawgeti(L, index, static_cast<lua_Integer>(i + 1));
            const bool ok = read_value(L, lua_gettop(L), list[i], depth - 1);
            lua_settop(L, -2);
            if (!ok) {
                return false;
            }
        }
        out = std::move(list);
        return true;
    }
    Table table;
    lua_pushnil(L);
    while (lua_next(L, index) != 0) {
        const int top = lua_gettop(L);
        std::size_t size = 0;
        const char* key = lua_type(L, top - 1) == LUA_TSTRING ? lua_tolstring(L, top - 1, &size)
                                                              : nullptr;
        Member member{.key = key != nullptr ? std::string{key, size} : std::string{}};
        if (key == nullptr || table.size() == kMaxItems ||
            !read_value(L, top, member.value, depth - 1)) {
            lua_settop(L, top - 2);
            return false;
        }
        table.push_back(std::move(member));
        lua_settop(L, top - 1);
    }
    out = std::move(table);
    return true;
}

/// Leaves one Lua value on the stack. May raise, and owns nothing.
void push_value(lua_State* L, const Node& node) {
    luaL_checkstack(L, 4, nullptr);
    if (const auto* flag = std::get_if<bool>(&node.value)) {
        lua_pushboolean(L, *flag ? 1 : 0);
    } else if (const auto* integer = std::get_if<lua_Integer>(&node.value)) {
        lua_pushinteger(L, *integer);
    } else if (const auto* number = std::get_if<double>(&node.value)) {
        lua_pushnumber(L, *number);
    } else if (const auto* text = std::get_if<std::string>(&node.value)) {
        lua_pushlstring(L, text->data(), text->size());
    } else if (const auto* list = std::get_if<List>(&node.value)) {
        lua_createtable(L, static_cast<int>(list->size()), 0);
        for (std::size_t i = 0; i < list->size(); ++i) {
            push_value(L, (*list)[i]);
            lua_rawseti(L, -2, static_cast<lua_Integer>(i + 1));
        }
    } else if (const auto* table = std::get_if<Table>(&node.value)) {
        lua_createtable(L, 0, static_cast<int>(table->size()));
        for (std::size_t i = 0; i < table->size(); ++i) {
            const Member& member = (*table)[i];
            lua_pushlstring(L, member.key.data(), member.key.size());
            push_value(L, member.value);
            lua_rawset(L, -3);
        }
    } else {
        lua_pushnil(L);
    }
}

/// The named options of one call. `finish` rejects names that nothing asked for.
class Options {
public:
    static Result<Options> from(Node& node) {
        if (std::holds_alternative<std::monostate>(node.value)) {
            return Options{};
        }
        if (auto* table = std::get_if<Table>(&node.value)) {
            return Options{std::move(*table)};
        }
        return make_error("options must be a table with named entries");
    }

    [[nodiscard]] Node take(std::string_view name) {
        const auto it = std::ranges::find(table_, name, &Member::key);
        if (it == table_.end()) {
            return {};
        }
        auto value = std::move(it->value);
        table_.erase(it);
        return value;
    }
    [[nodiscard]] Result<void> finish() const {
        if (table_.empty()) {
            return {};
        }
        return make_error(std::format("unknown option '{}'", printable(table_.front().key)));
    }

private:
    Options() = default;
    explicit Options(Table table) : table_(std::move(table)) {}
    Table table_{};
};

[[nodiscard]] bool absent(const Node& node) noexcept {
    return std::holds_alternative<std::monostate>(node.value);
}

[[nodiscard]] Result<std::string> as_text(const Node& node, std::string_view what) {
    if (const auto* text = std::get_if<std::string>(&node.value)) {
        return *text;
    }
    return make_error(std::format("{} must be a string", what));
}

[[nodiscard]] Result<std::uint64_t> as_count(const Node& node, std::string_view what,
                                             std::uint64_t maximum) {
    const auto* integer = std::get_if<lua_Integer>(&node.value);
    if (integer == nullptr || *integer < 1 || static_cast<std::uint64_t>(*integer) > maximum) {
        return make_error(std::format("{} must be an integer from 1 to {}", what, maximum));
    }
    return static_cast<std::uint64_t>(*integer);
}

[[nodiscard]] Result<bool> as_flag(const Node& node, std::string_view what) {
    if (absent(node)) {
        return false;
    }
    if (const auto* flag = std::get_if<bool>(&node.value)) {
        return *flag;
    }
    return make_error(std::format("{} must be true or false", what));
}

/// A string stands for a list with one entry.
[[nodiscard]] Result<std::vector<std::string>> as_texts(const Node& node, std::string_view what) {
    std::vector<std::string> out;
    if (absent(node)) {
        return out;
    }
    if (const auto* text = std::get_if<std::string>(&node.value)) {
        out.push_back(*text);
        return out;
    }
    if (const auto* list = std::get_if<List>(&node.value)) {
        for (const auto& item : *list) {
            auto text = as_text(item, what);
            if (!text) {
                return std::unexpected(std::move(text.error()));
            }
            out.push_back(std::move(*text));
        }
        return out;
    }
    if (const auto* table = std::get_if<Table>(&node.value); table != nullptr && table->empty()) {
        return out;
    }
    return make_error(std::format("{} must be a string or a list of strings", what));
}

[[nodiscard]] Result<FieldScope> as_scope(const Node& node) {
    if (absent(node)) {
        return FieldScope::Process;
    }
    const auto* text = std::get_if<std::string>(&node.value);
    const std::string_view name = text != nullptr ? std::string_view{*text} : std::string_view{};
    return parse_scope(name);
}

[[nodiscard]] Result<std::chrono::nanoseconds> as_duration(const Node& node, std::string_view what,
                                                           std::chrono::nanoseconds fallback) {
    if (absent(node)) {
        return fallback;
    }
    double seconds = std::numeric_limits<double>::quiet_NaN();
    if (const auto* integer = std::get_if<lua_Integer>(&node.value)) {
        seconds = static_cast<double>(*integer);
    } else if (const auto* number = std::get_if<double>(&node.value)) {
        seconds = *number;
    }
    if (!(seconds >= 0.0 && seconds <= 1e6)) {
        return make_error(std::format("{} must be a number of seconds", what));
    }
    return std::chrono::nanoseconds{static_cast<std::int64_t>(seconds * 1e9)};
}

[[nodiscard]] Result<Query> as_query(Options& options) {
    Query query;
    const auto scope = as_scope(options.take("scope"));
    auto fields = as_texts(options.take("fields"), "fields");
    const auto where = as_texts(options.take("where"), "where");
    const auto sort = as_texts(options.take("sort"), "sort");
    const auto tree = as_flag(options.take("tree"), "tree");
    if (!scope) {
        return std::unexpected(scope.error());
    }
    if (!fields || !where || !sort || !tree) {
        return std::unexpected(!fields  ? fields.error()
                               : !where ? where.error()
                               : !sort  ? sort.error()
                                        : tree.error());
    }
    query.scope = *scope;
    query.fields = std::move(*fields);
    query.tree = *tree;
    for (const auto& text : *where) {
        auto predicate = parse_predicate(text);
        if (!predicate) {
            return std::unexpected(std::move(predicate.error()));
        }
        query.where.push_back(std::move(*predicate));
    }
    for (const auto& text : *sort) {
        auto key = parse_sort(text);
        if (!key) {
            return std::unexpected(std::move(key.error()));
        }
        query.sort.push_back(std::move(*key));
    }
    if (const auto group = options.take("group_by"); !absent(group)) {
        auto text = as_text(group, "group_by");
        if (!text) {
            return std::unexpected(std::move(text.error()));
        }
        query.group_by = std::move(*text);
    }
    if (const auto limit = options.take("limit"); !absent(limit)) {
        const auto count = as_count(limit, "limit", 10'000);
        if (!count) {
            return std::unexpected(count.error());
        }
        query.limit = static_cast<std::size_t>(*count);
    }
    if (const auto valid = options.finish(); !valid) {
        return std::unexpected(valid.error());
    }
    if (const auto valid = validate(query); !valid) {
        return std::unexpected(valid.error());
    }
    return query;
}

[[nodiscard]] std::uint64_t frame_time(const SampleFrame& frame) noexcept {
    return frame.counters.collection.end_ns;
}

[[nodiscard]] Table describe_frame(const SampleFrame& frame, std::uint64_t lost) {
    return {{"sequence", frame.sequence},
            {"generation", frame.generation},
            {"time_ns", frame_time(frame)},
            {"interval_ns", frame.interval.count()},
            {"missed", frame.missed_before},
            {"lost", lost},
            {"processes", frame.counters.rows.size()}};
}

/// A missing value has no entry in `values`, so it reads as nil, and its reason is in `missing`.
[[nodiscard]] Node describe_result(const SampleFrame& frame, const QueryResult& result) {
    List columns;
    for (const auto* column : result.columns) {
        columns.emplace_back(column->name);
    }
    List rows;
    rows.reserve(result.rows.size());
    for (const auto& row : result.rows) {
        Table values, missing, known;
        for (std::size_t i = 0; i < row.cells.size(); ++i) {
            const std::string name{result.columns[i]->name};
            if (const auto& value = row.cells[i].value) {
                values.push_back({name, std::visit([](const auto& v) { return Node{v}; }, *value)});
            } else {
                missing.push_back({name, to_string(row.cells[i].reason)});
            }
            if (i < row.known.size()) {
                known.push_back({name, row.known[i]});
            }
        }
        Table entry{{"values", std::move(values)}, {"missing", std::move(missing)}};
        if (result.grouped) {
            entry.push_back({"members", row.members});
            entry.push_back({"known", std::move(known)});
        } else if (row.pid != 0 || row.instance) {
            entry.push_back({"pid", row.pid});
            entry.push_back({"depth", row.depth});
        }
        if (row.instance) {
            entry.push_back({"creation", row.instance->creation.value});
        }
        rows.emplace_back(std::move(entry));
    }
    auto table = describe_frame(frame, 0);
    table.push_back({"columns", std::move(columns)});
    table.push_back({"rows", std::move(rows)});
    table.push_back({"matched", result.matched});
    table.push_back({"partial", result.partial});
    return table;
}

[[nodiscard]] List rows_of(viewer::monitor::DetailTable table) {
    List rows;
    for (auto& row : table.rows) {
        Table cells;
        for (std::size_t i = 0; i < row.size(); ++i) {
            cells.push_back({std::string{table.columns[i]}, std::move(row[i])});
        }
        rows.emplace_back(std::move(cells));
    }
    return rows;
}

} // namespace

struct LuaMonitor::Impl {
    using Clock = std::chrono::steady_clock;

    IFrameSource& source;
    std::stop_token stop;
    LuaInterruptPoll poll{};

    std::array<Node, kMaxArguments> arguments{};
    Node result{};
    std::string error{};
    bool waiting{};

    std::optional<Subscription> subscription{};
    History history{{.max_frames = 300, .max_bytes = std::size_t{8} << 20u}};
    std::optional<Cursor> pin{};

    /// The one-shot request of `inventory`, which leaves the script's own subscription alone.
    std::optional<Subscription> once{};
    Query once_query{};
    FrameRef once_frame{};
    std::uint64_t once_count{};
    Clock::time_point since{};

    /// The source outlives this object, which cancels and awaits its search when it ends.
    viewer::monitor::BackgroundSearch search{
        std::shared_ptr<IFrameSource>{std::shared_ptr<IFrameSource>{}, &source}};
    viewer::monitor::BackgroundTask<Autostarts> autostart_list{};

    // --- Steps. Each sets `result`, or `waiting` when it must be called again. ---

    [[nodiscard]] Result<void> start_inventory() {
        auto options = Options::from(arguments[0]);
        if (!options) {
            return std::unexpected(options.error());
        }
        const auto interval =
            as_duration(options->take("interval"), "interval", std::chrono::seconds{1});
        if (!interval) {
            return std::unexpected(interval.error());
        }
        auto query = as_query(*options);
        if (!query) {
            return std::unexpected(query.error());
        }
        auto opened =
            source.subscribe({.groups = required_groups(*query), .interval = *interval}, 1);
        if (!opened) {
            return std::unexpected(opened.error());
        }
        once = std::move(*opened);
        once_query = std::move(*query);
        once_frame.reset();
        once_count = 0;
        since = Clock::now();
        waiting = true;
        return {};
    }

    /// Follows `run_snapshot`: rates take a second frame, and a finite source gives its last one.
    [[nodiscard]] Result<void> continue_inventory() {
        const bool live = source.status().kind == SourceKind::Live;
        while (auto delivery = once->try_next()) {
            once_frame = std::move(delivery->frame);
            ++once_count;
            if (live && (once_count > 1 || !needs_second_frame(once_query))) {
                return finish_inventory();
            }
        }
        if (once->finished() && once_frame) {
            return finish_inventory();
        }
        if (auto failure = check_failure(*once)) {
            once.reset();
            return std::unexpected(std::move(*failure));
        }
        waiting = true;
        return {};
    }

    [[nodiscard]] Result<void> finish_inventory() {
        once.reset();
        const auto frame = std::exchange(once_frame, nullptr);
        const auto rows = run_query(*frame, once_query);
        if (!rows) {
            return std::unexpected(rows.error());
        }
        result = describe_result(*frame, *rows);
        return {};
    }

    /// A live source retries by itself, so an error counts only when it lasts or is final.
    [[nodiscard]] std::optional<Error> check_failure(const Subscription& from) const {
        auto failure = from.last_error();
        if (from.finished()) {
            return failure ? std::move(failure) : Error{"the source ended before the first sample"};
        }
        return failure && Clock::now() - since > std::chrono::seconds{2} ? std::move(failure)
                                                                          : std::nullopt;
    }

    [[nodiscard]] Result<void> subscribe() {
        auto options = Options::from(arguments[0]);
        if (!options) {
            return std::unexpected(options.error());
        }
        const auto interval =
            as_duration(options->take("interval"), "interval", std::chrono::seconds{1});
        if (!interval) {
            return std::unexpected(interval.error());
        }
        if (const auto valid = options->finish(); !valid) {
            return valid;
        }
        if (subscription) {
            return make_error("close the current subscription first");
        }
        auto opened = source.subscribe({.groups = peelf::kAllMetricGroups, .interval = *interval}, 4);
        if (!opened) {
            return std::unexpected(opened.error());
        }
        subscription = std::move(*opened);
        history.clear();
        pin.reset();
        return {};
    }

    [[nodiscard]] Result<void> start_next() {
        if (!subscription) {
            return make_error("the subscription is closed");
        }
        since = Clock::now();
        return continue_next();
    }

    [[nodiscard]] Result<void> continue_next() {
        if (auto delivery = subscription->try_next()) {
            result = describe_frame(*delivery->frame, delivery->coalesced);
            history.push(std::move(delivery->frame));
            return {};
        }
        if (subscription->finished() && !subscription->last_error()) {
            return {};  // Nil ends the loop of the script.
        }
        if (auto failure = check_failure(*subscription)) {
            return std::unexpected(std::move(*failure));
        }
        waiting = true;
        return {};
    }

    [[nodiscard]] Result<void> close() {
        subscription.reset();
        return {};
    }

    [[nodiscard]] Result<FrameRef> latest() const {
        if (auto frame = history.latest()) {
            return frame;
        }
        return make_error(std::string{kNoFrame});
    }

    [[nodiscard]] Result<std::pair<FrameRef, QueryResult>> evaluate() {
        auto frame = latest();
        if (!frame) {
            return std::unexpected(frame.error());
        }
        auto options = Options::from(arguments[0]);
        if (!options) {
            return std::unexpected(options.error());
        }
        const auto query = as_query(*options);
        if (!query) {
            return std::unexpected(query.error());
        }
        auto rows = run_query(**frame, *query);
        if (!rows) {
            return std::unexpected(rows.error());
        }
        return std::pair{std::move(*frame), std::move(*rows)};
    }

    [[nodiscard]] Result<void> query() {
        const auto found = evaluate();
        if (!found) {
            return std::unexpected(found.error());
        }
        result = describe_result(*found->first, found->second);
        return {};
    }

    [[nodiscard]] Result<void> export_text() {
        const auto name = as_text(arguments[1], "format");
        if (!name) {
            return std::unexpected(name.error());
        }
        const auto format = parse_output_format(*name);
        if (!format) {
            return std::unexpected(format.error());
        }
        const auto found = evaluate();
        if (!found) {
            return std::unexpected(found.error());
        }
        result = format_result(*found->first, found->second, *format);
        return {};
    }

    [[nodiscard]] Result<InstanceInScope> instance(const Node& node) const {
        const auto pid = as_count(node, "pid", std::numeric_limits<ProcessId>::max());
        if (!pid) {
            return std::unexpected(pid.error());
        }
        const auto frame = latest();
        if (!frame) {
            return std::unexpected(frame.error());
        }
        const auto& rows = (*frame)->counters.rows;
        const auto row = std::ranges::find(rows, static_cast<ProcessId>(*pid), &ProcessCounters::pid);
        if (row == rows.end() || !row->creation) {
            return make_error(std::format("process {} is not in the current sample", *pid));
        }
        return InstanceInScope{row->pid, *row->creation};
    }

    [[nodiscard]] Result<void> range() {
        const auto field = as_text(arguments[0], "field");
        if (!field) {
            return std::unexpected(field.error());
        }
        const auto frame = latest();
        if (!frame) {
            return std::unexpected(frame.error());
        }
        auto options = Options::from(arguments[1]);
        if (!options) {
            return std::unexpected(options.error());
        }
        std::optional<InstanceInScope> target;
        if (const auto pid = options->take("pid"); !absent(pid)) {
            const auto found = instance(pid);
            if (!found) {
                return std::unexpected(found.error());
            }
            target = *found;
        }
        const auto begin = frame_time(*history.oldest());
        const auto all = std::chrono::nanoseconds{frame_time(**frame) - begin + 1};
        const auto from = as_duration(options->take("from"), "from", {});
        const auto to = as_duration(options->take("to"), "to", all);
        if (!from || !to) {
            return std::unexpected(!from ? from.error() : to.error());
        }
        if (const auto valid = options->finish(); !valid) {
            return valid;
        }
        const auto summary =
            history.summarize(*field, begin + static_cast<std::uint64_t>(from->count()),
                              begin + static_cast<std::uint64_t>(to->count()), target);
        if (!summary) {
            return std::unexpected(summary.error());
        }
        const auto show = [](const std::optional<double>& value) {
            return value ? Node{*value} : Node{};
        };
        result = Table{{"minimum", show(summary->minimum)},
                       {"mean", show(summary->mean)},
                       {"maximum", show(summary->maximum)},
                       {"covered_ns", summary->covered.count()},
                       {"missing_ns", summary->missing.count()},
                       {"samples", summary->samples}};
        return {};
    }

    [[nodiscard]] Result<void> set_pin() {
        const auto frame = latest();
        if (!frame) {
            return std::unexpected(frame.error());
        }
        pin = Cursor{(*frame)->generation, (*frame)->sequence};
        result = pin->sequence;
        return {};
    }

    /// Compares the pinned sample with the newest one.
    template <class Compare>
    [[nodiscard]] auto since_pin(const Node& limit_argument, Compare compare)
        -> std::invoke_result_t<Compare, Cursor, std::size_t> {
        const auto limit = absent(limit_argument) ? Result<std::uint64_t>{10}
                                                  : as_count(limit_argument, "limit", 10'000);
        if (!limit) {
            return std::unexpected(limit.error());
        }
        const auto frame = latest();
        if (!frame) {
            return std::unexpected(frame.error());
        }
        if (!pin) {
            return make_error("pin a sample first");
        }
        return compare(Cursor{(*frame)->generation, (*frame)->sequence},
                       static_cast<std::size_t>(*limit));
    }

    [[nodiscard]] Result<void> growth() {
        const auto field = as_text(arguments[0], "field");
        if (!field) {
            return std::unexpected(field.error());
        }
        const auto rows = since_pin(arguments[1], [&](Cursor now, std::size_t limit) {
            return history.growth(*field, *pin, now, limit);
        });
        if (!rows) {
            return std::unexpected(rows.error());
        }
        List list;
        for (const auto& row : *rows) {
            list.emplace_back(Table{{"pid", row.instance.pid},
                                    {"creation", row.instance.creation.value},
                                    {"name", row.name},
                                    {"change", row.change},
                                    {"before", row.before},
                                    {"after", row.after}});
        }
        result = std::move(list);
        return {};
    }

    [[nodiscard]] Result<void> changes() {
        const auto rows = since_pin(arguments[0], [&](Cursor now, std::size_t limit) {
            return history.churn(*pin, now, limit);
        });
        if (!rows) {
            return std::unexpected(rows.error());
        }
        List list;
        for (const auto& row : *rows) {
            list.emplace_back(Table{{"pid", row.instance.pid},
                                    {"creation", row.instance.creation.value},
                                    {"name", row.name},
                                    {"started", row.started}});
        }
        result = std::move(list);
        return {};
    }

    [[nodiscard]] Result<void> details() {
        const auto target = instance(arguments[0]);
        if (!target) {
            return std::unexpected(target.error());
        }
        const auto name = as_text(arguments[1], "kind");
        if (!name) {
            return std::unexpected(name.error());
        }
        const auto kind = viewer::monitor::parse_detail_kind(*name);
        if (!kind) {
            return std::unexpected(kind.error());
        }
        const auto found = source.detail(
            {.target = {history.latest()->counters.scope, *target},
             .kind = *kind,
             .deadline = std::chrono::steady_clock::now() + kLongestDetail},
            stop);
        if (!found) {
            return std::unexpected(found.error());
        }
        auto table = viewer::monitor::make_detail_table(*found);
        List columns;
        for (const auto column : table.columns) {
            columns.emplace_back(column);
        }
        auto status = table.status;
        result = Table{{"availability", to_string(status.availability)},
                       {"source", std::move(status.source)},
                       {"note", std::move(status.detail)},
                       {"columns", std::move(columns)},
                       {"rows", rows_of(std::move(table))}};
        return {};
    }

    /// `who(target, {pid=, kind=, listening=, limit=})`.
    [[nodiscard]] Result<void> start_who() {
        ResourceQuery query;
        if (!absent(arguments[0])) {
            const auto target = as_text(arguments[0], "target");
            if (!target) {
                return std::unexpected(target.error());
            }
            auto parsed = viewer::monitor::parse_resource_target(*target);
            if (!parsed) {
                return std::unexpected(parsed.error());
            }
            query = *std::move(parsed);
        }
        auto options = Options::from(arguments[1]);
        if (!options) {
            return std::unexpected(options.error());
        }
        if (const auto pid = options->take("pid"); !absent(pid)) {
            const auto value = as_count(pid, "pid", std::numeric_limits<ProcessId>::max());
            if (!value) {
                return std::unexpected(value.error());
            }
            query.pid = static_cast<ProcessId>(*value);
        }
        if (const auto limit = options->take("limit"); !absent(limit)) {
            const auto value = as_count(limit, "limit", 10'000);
            if (!value) {
                return std::unexpected(value.error());
            }
            query.max_rows = static_cast<std::size_t>(*value);
        }
        if (const auto kind = options->take("kind"); !absent(kind)) {
            const auto text = as_text(kind, "kind");
            const auto kinds = text ? viewer::monitor::parse_use_kinds(*text)
                                    : std::unexpected(text.error());
            if (!kinds) {
                return std::unexpected(kinds.error());
            }
            query.kinds = *kinds;
        }
        const auto listening = as_flag(options->take("listening"), "listening");
        if (!listening) {
            return std::unexpected(listening.error());
        }
        query.listening = query.listening || *listening;
        if (const auto valid = options->finish(); !valid) {
            return valid;
        }
        if (const auto valid = validate(query); !valid) {
            return valid;
        }
        search.start(std::move(query));
        waiting = true;
        return {};
    }

    [[nodiscard]] Result<void> continue_who() {
        if (!search.poll()) {
            waiting = true;
            return {};
        }
        const auto& found = *search.result();
        if (!found) {
            return std::unexpected(found.error());
        }
        auto table = viewer::monitor::make_use_table(*found, false);
        auto note = std::move(table.status.detail);
        result = Table{{"complete", found->complete()},
                       {"note", std::move(note)},
                       {"rows", rows_of(std::move(table))}};
        search.clear();
        return {};
    }

    /// `autostart({text=, kind=, third_party=, signatures=, limit=})`.
    [[nodiscard]] Result<void> start_autostart() {
        auto options = Options::from(arguments[0]);
        if (!options) {
            return std::unexpected(options.error());
        }
        AutostartQuery query;
        if (const auto text = options->take("text"); !absent(text)) {
            auto value = as_text(text, "text");
            if (!value) {
                return std::unexpected(std::move(value.error()));
            }
            query.text = *std::move(value);
        }
        if (const auto kind = options->take("kind"); !absent(kind)) {
            const auto text = as_text(kind, "kind");
            const auto kinds = text ? viewer::monitor::parse_autostart_kinds(*text)
                                    : std::unexpected(text.error());
            if (!kinds) {
                return std::unexpected(kinds.error());
            }
            query.kinds = *kinds;
        }
        const auto third_party = as_flag(options->take("third_party"), "third_party");
        if (!third_party) {
            return std::unexpected(third_party.error());
        }
        query.third_party = *third_party;
        if (const auto signatures = options->take("signatures"); !absent(signatures)) {
            const auto value = as_flag(signatures, "signatures");
            if (!value) {
                return std::unexpected(value.error());
            }
            query.check_trust = *value;
        }
        if (const auto limit = options->take("limit"); !absent(limit)) {
            const auto value = as_count(limit, "limit", 10'000);
            if (!value) {
                return std::unexpected(value.error());
            }
            query.max_rows = static_cast<std::size_t>(*value);
        }
        if (const auto valid = options->finish(); !valid) {
            return valid;
        }
        if (const auto valid = validate_autostart(query); !valid) {
            return valid;
        }
        autostart_list.start([this, query = std::move(query)](std::stop_token cancel) {
            return source.autostarts(query, std::move(cancel));
        });
        waiting = true;
        return {};
    }

    [[nodiscard]] Result<void> continue_autostart() {
        if (!autostart_list.poll()) {
            waiting = true;
            return {};
        }
        const auto& found = *autostart_list.result();
        if (!found) {
            return std::unexpected(found.error());
        }
        result =
            Table{{"complete", found->complete()},
                  {"note", viewer::monitor::autostart_gaps(*found)},
                  {"rows", rows_of(viewer::monitor::make_autostart_table(found->rows, false))}};
        autostart_list.clear();
        return {};
    }

    [[nodiscard]] Result<void> fields() {
        const auto scope = as_scope(arguments[0]);
        if (!scope) {
            return std::unexpected(scope.error());
        }
        List list;
        for (const auto& field : field_catalog()) {
            if (field.scope == *scope) {
                list.emplace_back(Table{{"name", field.name},
                                        {"title", field.title},
                                        {"unit", field.unit},
                                        {"needs_rate", field.needs_rate}});
            }
        }
        result = std::move(list);
        return {};
    }

    [[nodiscard]] Result<void> describe_source() {
        const auto status = source.status();
        constexpr std::array<std::string_view, 3> kKinds{"live", "recording", "stream"};
        result = Table{{"kind", kKinds[std::to_underlying(status.kind)]},
                       {"label", status.label},
                       {"finished", status.finished},
                       {"published", status.published},
                       {"skipped", status.missed},
                       {"failed", status.failed}};
        return {};
    }

    // --- Boundary to the C functions. ---

    using Step = Result<void> (Impl::*)();

    [[nodiscard]] bool read_arguments(lua_State* L) noexcept {
        try {
            for (std::size_t i = 0; i < arguments.size(); ++i) {
                arguments[i] = {};
                if (!read_value(L, static_cast<int>(i + 1), arguments[i], 2)) {
                    error = std::format("bad argument #{} (text, numbers or a small table of them "
                                        "expected)",
                                        i + 1);
                    return false;
                }
            }
            return true;
        } catch (...) {
            error.clear();
            return false;
        }
    }

    [[nodiscard]] bool perform(Step step) noexcept {
        waiting = false;
        result = {};
        try {
            auto done = (this->*step)();
            if (!done) {
                error = viewer::monitor::problem_text(done.error());
                return false;
            }
            return true;
        } catch (...) {
            error.clear();
            return false;
        }
    }

    [[nodiscard]] static Impl* from(lua_State* L) noexcept {
        return static_cast<Impl*>(lua_touserdata(L, lua_upvalueindex(1)));
    }

    [[noreturn]] static void raise(lua_State* L, const Impl* self) {
        if (self->error.empty()) {
            lua_pushliteral(L, "monitor: out of host memory");
        } else {
            lua_pushliteral(L, "monitor: ");
            lua_pushlstring(L, self->error.data(), self->error.size());
            lua_concat(L, 2);
        }
        lua_error(L);
        std::unreachable();
    }

    static void pause() noexcept { std::this_thread::sleep_for(std::chrono::milliseconds{5}); }

    /// `Again` repeats while a step waits. The poll in between enforces the script's limits.
    template <Step First, Step Again = nullptr>
    static int call(lua_State* L) {
        return finish<First, Again>(L, from(L)->read_arguments(L));
    }

    /// For `next` and `close`, where `s:next()` passes the subscription table itself.
    template <Step First, Step Again = nullptr>
    static int method(lua_State* L) {
        return finish<First, Again>(L, true);
    }

    template <Step First, Step Again>
    static int finish(lua_State* L, bool ok) {
        Impl* self = from(L);
        ok = ok && self->perform(First);
        if constexpr (Again != nullptr) {
            while (ok && self->waiting) {
                self->poll(L);
                pause();
                ok = self->perform(Again);
            }
        }
        if (!ok) {
            raise(L, self);
        }
        push_value(L, self->result);
        return 1;
    }

    static void set(lua_State* L, Impl* self, const char* name, lua_CFunction function) {
        lua_pushlightuserdata(L, self);
        lua_pushcclosure(L, function, 1);
        lua_setfield(L, -2, name);
    }

    static int open_subscription(lua_State* L) {
        Impl* self = from(L);
        if (!self->read_arguments(L) || !self->perform(&Impl::subscribe)) {
            raise(L, self);
        }
        lua_createtable(L, 0, 2);
        set(L, self, "next", &method<&Impl::start_next, &Impl::continue_next>);
        set(L, self, "close", &method<&Impl::close>);
        return 1;
    }

    static void install(lua_State* L, Impl* self) {
        lua_createtable(L, 0, 12);
        set(L, self, "fields", &call<&Impl::fields>);
        set(L, self, "source", &call<&Impl::describe_source>);
        set(L, self, "inventory", &call<&Impl::start_inventory, &Impl::continue_inventory>);
        set(L, self, "subscribe", &open_subscription);
        set(L, self, "query", &call<&Impl::query>);
        set(L, self, "export", &call<&Impl::export_text>);
        set(L, self, "range", &call<&Impl::range>);
        set(L, self, "pin", &call<&Impl::set_pin>);
        set(L, self, "growth", &call<&Impl::growth>);
        set(L, self, "changes", &call<&Impl::changes>);
        set(L, self, "details", &call<&Impl::details>);
        set(L, self, "who", &call<&Impl::start_who, &Impl::continue_who>);
        set(L, self, "autostart", &call<&Impl::start_autostart, &Impl::continue_autostart>);
        lua_setglobal(L, "monitor");
    }
};

LuaMonitor::LuaMonitor(IFrameSource& source, std::stop_token stop)
    : impl_(new Impl{.source = source, .stop = std::move(stop)}) {}
LuaMonitor::~LuaMonitor() = default;

void LuaMonitor::install(lua_State* L, LuaInterruptPoll poll) {
    impl_->poll = poll;
    Impl::install(L, impl_.get());
}

} // namespace peelf::detail
