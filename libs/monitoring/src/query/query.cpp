#include "access.hpp"
#include "text.hpp"

#include <algorithm>
#include <array>
#include <format>
#include <iterator>
#include <limits>
#include <map>
#include <tuple>
#include <utility>

namespace peelf::monitoring {
namespace {

using detail::FieldId;
using detail::Measure;
using detail::Operand;
using detail::Scale;
using detail::Sum;
using detail::Table;

constexpr std::size_t kMaxRows = 10'000;
constexpr auto kNoRow = static_cast<std::size_t>(-1);

[[nodiscard]] std::string_view trim(std::string_view text) noexcept {
    constexpr std::string_view kBlank = " \t";
    const auto begin = text.find_first_not_of(kBlank);
    return begin == std::string_view::npos
               ? std::string_view{}
               : text.substr(begin, text.find_last_not_of(kBlank) - begin + 1);
}

[[nodiscard]] std::string visible(std::string_view text) {
    std::string out;
    detail::append_visible(out, text.substr(0, 64));
    return out;
}

[[nodiscard]] std::vector<std::string_view> default_fields(FieldScope scope, bool grouped) {
    switch (scope) {
    case FieldScope::Process:
        return grouped ? std::vector<std::string_view>{"host_cpu_percent", "rss_bytes", "read_rate",
                                                       "write_rate", "threads"}
                       : std::vector<std::string_view>{
                             "pid",       "name",      "owner",      "host_cpu_percent",
                             "rss_bytes", "read_rate", "write_rate", "threads"};
    case FieldScope::Host:
        return {"host_cpu_percent",
                "logical_cpus",
                "memory_total_bytes",
                "memory_available_bytes",
                "memory_used_percent",
                "swap_used_bytes",
                "load_1m",
                "disk_read_rate",
                "disk_write_rate",
                "net_receive_rate",
                "net_transmit_rate",
                "uptime_ns",
                "processes",
                "threads"};
    case FieldScope::Device:
        return {"name", "read_rate", "write_rate", "read_bytes", "write_bytes"};
    case FieldScope::Core:
        return {"core", "cpu_percent"};
    case FieldScope::Filesystem:
        return {"name", "type", "total_bytes", "used_bytes", "available_bytes", "used_percent"};
    case FieldScope::Interface:
        return {"name", "receive_rate", "transmit_rate", "receive_bytes", "transmit_bytes"};
    }
    return {};
}

/// The columns of a result. A group is meaningless without its key, so the key leads the
/// row unless the caller placed it.
[[nodiscard]] std::vector<std::string_view> selected_fields(const Query& query) {
    auto names = query.fields.empty()
                     ? default_fields(query.scope, query.group_by.has_value())
                     : std::vector<std::string_view>(query.fields.begin(), query.fields.end());
    if (query.group_by && std::ranges::find(names, *query.group_by) == names.end()) {
        names.insert(names.begin(), *query.group_by);
    }
    return names;
}

/// Checks that an operator and operand suit the type of a field.
[[nodiscard]] Result<void> check_operand(const FieldInfo& field, const Predicate& predicate) {
    if (predicate.known) {
        return {};
    }
    if (field.type != ValueType::Text) {
        if (predicate.op == Compare::Contains) {
            return make_error(
                std::format("{} is a number, and ~ searches only in text", field.name));
        }
        const auto operand = detail::parse_operand(field, predicate.operand);
        return operand ? Result<void>{} : std::unexpected(operand.error());
    }
    constexpr auto kStates = std::to_array<std::string_view>({"running", "exited"});
    constexpr auto kQualities =
        std::to_array<std::string_view>({"complete", "partial", "stale", "unavailable"});
    std::span<const std::string_view> choices;
    if (field.name == "state") {
        choices = kStates;
    } else if (field.name == "quality") {
        choices = kQualities;
    }
    if (choices.empty() || predicate.op == Compare::Contains ||
        std::ranges::find(choices, predicate.operand) != choices.end()) {
        return {};
    }
    std::string list;
    for (const auto choice : choices) {
        list += list.empty() ? "" : ", ";
        list += choice;
    }
    return make_error(std::format("{} cannot be \"{}\". It is one of: {}.", field.name,
                                  visible(predicate.operand), list));
}

[[nodiscard]] constexpr char lower(char ch) noexcept {
    return ch >= 'A' && ch <= 'Z' ? static_cast<char>(ch - 'A' + 'a') : ch;
}

[[nodiscard]] bool contains_text(std::string_view text, std::string_view part) {
    return !std::ranges::search(text, part, {}, lower, lower).empty() || part.empty();
}

[[nodiscard]] bool satisfies(std::strong_ordering order, Compare op) noexcept {
    switch (op) {
    case Compare::Equal:
        return order == 0;
    case Compare::NotEqual:
        return order != 0;
    case Compare::Less:
        return order < 0;
    case Compare::LessEqual:
        return order <= 0;
    case Compare::Greater:
        return order > 0;
    case Compare::GreaterEqual:
        return order >= 0;
    case Compare::Contains:
        return false;
    }
    return false;
}

struct Filter {
    const Predicate* predicate;
    FieldId field;
    bool text;
    Operand operand;
    Scale scale;

    [[nodiscard]] bool accepts(const Measure& value) const {
        if (predicate->known) {
            return value.known == *predicate->known;
        }
        if (!value.known) {
            return false;
        }
        if (!text) {
            return satisfies(detail::compare_value(value, scale, operand), predicate->op);
        }
        return predicate->op == Compare::Contains
                   ? contains_text(value.text, predicate->operand)
                   : satisfies(value.text <=> std::string_view{predicate->operand}, predicate->op);
    }
};

/// Orders two readings of one field in one frame. Unknown readings come last either way.
[[nodiscard]] int compare_measures(const Measure& a, const Measure& b, bool descending) noexcept {
    if (a.known != b.known) {
        return a.known ? -1 : 1;
    }
    if (!a.known) {
        return 0;
    }
    // Text has equal amounts and numbers have empty text, so one comparison serves both.
    auto order = a.divisor == b.divisor ? a.amount <=> b.amount
                                        : detail::multiply(a.amount, b.divisor) <=>
                                              detail::multiply(b.amount, a.divisor);
    if (order == 0) {
        order = a.text <=> b.text;
    }
    return order == 0 ? 0 : ((order < 0) != descending ? -1 : 1);
}

struct ProcessGroup {
    Measure key{};
    std::uint64_t members{};
    std::vector<Sum> sums{};
};

struct Column {
    const FieldInfo* info;
    FieldId id;
};

[[nodiscard]] std::vector<Column> resolve(const std::vector<std::string_view>& names,
                                          FieldScope scope) {
    std::vector<Column> columns;
    columns.reserve(names.size());
    for (const auto name : names) {
        const auto* info = find_field(name, scope);
        columns.push_back({info, detail::id_of(*info)});
    }
    return columns;
}

[[nodiscard]] std::vector<std::size_t> filter_rows(const Table& table, const Query& query) {
    std::vector<Filter> filters;
    for (const auto& predicate : query.where) {
        const auto* info = find_field(predicate.field, query.scope);
        const auto id = detail::id_of(*info);
        const bool text = info->type == ValueType::Text;
        const auto operand = text || predicate.known
                                 ? Result<Operand>{}
                                 : detail::parse_operand(*info, predicate.operand);
        filters.push_back({&predicate, id, text, operand.value_or(Operand{}), table.scale(id)});
    }
    std::vector<std::size_t> rows;
    rows.reserve(table.size());
    for (std::size_t row = 0; row < table.size(); ++row) {
        if (std::ranges::all_of(filters, [&](const Filter& filter) {
                return filter.accepts(table.measure(filter.field, row));
            })) {
            rows.push_back(row);
        }
    }
    return rows;
}

void sort_rows(const Table& table, const Query& query, std::vector<std::size_t>& rows) {
    std::vector<std::vector<Measure>> keys;
    for (const auto& key : query.sort) {
        const auto id = detail::id_of(*find_field(key.field, query.scope));
        auto& values = keys.emplace_back(table.size());
        for (const auto row : rows) {
            values[row] = table.measure(id, row);
        }
    }
    std::ranges::sort(rows, [&](std::size_t a, std::size_t b) {
        for (std::size_t i = 0; i < keys.size(); ++i) {
            if (const auto order =
                    compare_measures(keys[i][a], keys[i][b], query.sort[i].descending)) {
                return order < 0;
            }
        }
        const auto order = table.tie_order(a, b);
        return order == 0 ? a < b : order < 0;
    });
}

/// The position in `rows` of each row's parent. A PID is only a number at read time, so the
/// newest holder that is not younger than the child is the parent.
[[nodiscard]] std::vector<std::size_t> find_parents(const CounterFrame& frame,
                                                    const std::vector<std::size_t>& rows) {
    using Holder = std::tuple<ProcessId, std::optional<CreationStamp>, std::size_t>;
    std::vector<Holder> holders;
    holders.reserve(rows.size());
    for (std::size_t i = 0; i < rows.size(); ++i) {
        const auto& row = frame.rows[rows[i]];
        holders.emplace_back(row.pid, row.creation, i);
    }
    std::ranges::sort(holders);
    std::vector<std::size_t> parents(rows.size(), kNoRow);
    for (std::size_t i = 0; i < rows.size(); ++i) {
        const auto& child = frame.rows[rows[i]];
        // Any holder may be the parent of a child whose own age is unknown.
        constexpr CreationStamp kNewest{std::numeric_limits<std::uint64_t>::max(),
                                        CreationUnit::Windows100nsSince1601};
        auto it = std::ranges::upper_bound(
            holders, Holder{child.parent_pid, child.creation.value_or(kNewest), kNoRow});
        while (it != holders.begin()) {
            --it;
            if (std::get<0>(*it) != child.parent_pid) {
                break;
            }
            if (std::get<2>(*it) != i) {
                parents[i] = std::get<2>(*it);
                break;
            }
        }
    }
    return parents;
}

struct Branch {
    std::size_t row{};
    std::uint32_t depth{};
};

/// Parents before children, siblings in the order of `rows`. Every row appears once.
[[nodiscard]] std::vector<Branch> family_order(const CounterFrame& frame,
                                               const std::vector<std::size_t>& rows) {
    auto parents = find_parents(frame, rows);
    // Contradictory parent numbers can form a loop. Cut each one above its first member.
    std::vector<std::size_t> visit(rows.size(), kNoRow);
    for (std::size_t start = 0; start < rows.size(); ++start) {
        auto at = start;
        while (at != kNoRow && visit[at] == kNoRow) {
            visit[at] = start;
            at = parents[at];
        }
        if (at == kNoRow || visit[at] != start) {
            continue;
        }
        auto first = at;
        for (auto member = parents[at]; member != at; member = parents[member]) {
            first = std::min(first, member);
        }
        parents[first] = kNoRow;
    }
    std::vector<std::vector<std::size_t>> children(rows.size());
    std::vector<Branch> pending;
    for (std::size_t i = rows.size(); i-- > 0;) {
        if (parents[i] == kNoRow) {
            pending.push_back({i, 0});
        } else {
            children[parents[i]].push_back(i);
        }
    }
    std::vector<Branch> ordered;
    ordered.reserve(rows.size());
    while (!pending.empty()) {
        const auto next = pending.back();
        pending.pop_back();
        ordered.push_back({rows[next.row], next.depth});
        for (const auto child : children[next.row]) {
            pending.push_back({child, next.depth + 1});
        }
    }
    return ordered;
}

[[nodiscard]] std::vector<ProcessGroup> group_rows(const Table& table, FieldId key_field,
                                                   const std::vector<Column>& columns,
                                                   const std::vector<std::size_t>& rows) {
    std::vector<ProcessGroup> groups;
    std::map<std::pair<std::string_view, std::uint64_t>, std::size_t> known;
    auto unknown = kNoRow;
    Sum unknown_keys;
    for (const auto row : rows) {
        const auto key = table.measure(key_field, row);
        auto at = unknown;
        if (key.known) {
            at = known.try_emplace({key.text, key.amount}, groups.size()).first->second;
        } else {
            at = unknown = unknown == kNoRow ? groups.size() : unknown;
            unknown_keys.add(key, false);
        }
        if (at == groups.size()) {
            groups.push_back({.key = key, .sums = std::vector<Sum>(columns.size())});
        }
        auto& group = groups[at];
        ++group.members;
        for (std::size_t i = 0; i < columns.size(); ++i) {
            if (columns[i].info->additive) {
                group.sums[i].add(table.measure(columns[i].id, row),
                                  columns[i].info->type == ValueType::Real);
            }
        }
    }
    if (unknown != kNoRow) {
        groups[unknown].key = unknown_keys.measure();
    }
    return groups;
}

[[nodiscard]] QueryResult run_grouped(const Table& table, const Query& query,
                                      const std::vector<Column>& columns,
                                      const std::vector<std::size_t>& rows) {
    // Sort keys that are not shown still need their sums, so they follow the shown columns.
    auto needed = columns;
    std::vector<std::size_t> sort_columns;
    for (const auto& key : query.sort) {
        auto it = std::ranges::find(needed, key.field,
                                    [](const Column& column) { return column.info->name; });
        if (it == needed.end()) {
            const auto* info = find_field(key.field, query.scope);
            it = needed.insert(needed.end(), {info, detail::id_of(*info)});
        }
        sort_columns.push_back(static_cast<std::size_t>(it - needed.begin()));
    }
    const auto key_field = detail::id_of(*find_field(*query.group_by, query.scope));
    auto groups = group_rows(table, key_field, needed, rows);
    std::ranges::sort(groups, [&](const ProcessGroup& a, const ProcessGroup& b) {
        for (std::size_t i = 0; i < query.sort.size(); ++i) {
            const auto column = sort_columns[i];
            const bool descending = query.sort[i].descending;
            const auto order = needed[column].id == key_field
                                   ? compare_measures(a.key, b.key, descending)
                                   : Sum::compare(a.sums[column], b.sums[column], descending);
            if (order != 0) {
                return order < 0;
            }
        }
        return compare_measures(a.key, b.key, false) < 0;
    });

    QueryResult result;
    result.matched = groups.size();
    groups.resize(std::min(groups.size(), query.limit));
    for (const auto& group : groups) {
        auto& row = result.rows.emplace_back();
        row.members = group.members;
        for (std::size_t i = 0; i < columns.size(); ++i) {
            const auto& [info, id] = columns[i];
            if (id == key_field) {
                row.cells.push_back(detail::to_cell(*info, group.key, {}));
                row.known.push_back(group.key.known ? group.members : 0);
            } else if (info->additive) {
                row.cells.push_back(group.sums[i].cell(*info, table.scale(id)));
                row.known.push_back(group.sums[i].known());
            } else {
                row.cells.push_back(
                    detail::to_cell(*info, Measure::missing(ReadingReason::Unsupported), {}));
                row.known.push_back(0);
            }
        }
    }
    return result;
}

[[nodiscard]] QueryResult run_rows(const SampleFrame& frame, const Table& table, const Query& query,
                                   const std::vector<Column>& columns,
                                   std::vector<std::size_t> rows) {
    sort_rows(table, query, rows);
    std::vector<Branch> ordered;
    if (query.tree) {
        ordered = family_order(frame.counters, rows);
    } else {
        ordered.reserve(rows.size());
        std::ranges::transform(rows, std::back_inserter(ordered),
                               [](std::size_t row) { return Branch{row, 0}; });
    }

    QueryResult result;
    result.matched = ordered.size();
    ordered.resize(std::min(ordered.size(), query.limit));
    std::vector<Scale> scales;
    std::ranges::transform(columns, std::back_inserter(scales),
                           [&](const Column& column) { return table.scale(column.id); });
    result.rows.reserve(ordered.size());
    for (const auto& [index, depth] : ordered) {
        auto& row = result.rows.emplace_back();
        row.instance = table.instance(index);
        row.pid = query.scope == FieldScope::Process ? frame.counters.rows[index].pid : 0;
        row.depth = depth;
        row.cells.reserve(columns.size());
        for (std::size_t i = 0; i < columns.size(); ++i) {
            row.cells.push_back(
                detail::to_cell(*columns[i].info, table.measure(columns[i].id, index), scales[i]));
        }
    }
    return result;
}

} // namespace

Result<Predicate> parse_predicate(std::string_view text) {
    const auto body = trim(text);
    constexpr std::string_view kNameCharacters =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_";
    const auto end = std::min(body.find_first_not_of(kNameCharacters), body.size());
    const auto name = body.substr(0, end);
    const auto rest = trim(body.substr(end));
    if (name.empty()) {
        return make_error(std::format(
            "The filter \"{}\" must start with a field name, for example rss_bytes>1MiB",
            visible(text)));
    }
    const auto field = detail::resolve_field(name);
    if (!field) {
        return std::unexpected(field.error());
    }
    Predicate out{.field = std::string{name}};
    if (rest == "?" || rest == "!?") {
        out.known = rest == "?";
        return out;
    }
    // Longer operators first, so that >= is not read as > with an operand of "=".
    constexpr auto kOperators = std::to_array<std::pair<std::string_view, Compare>>({
        {">=", Compare::GreaterEqual},
        {"<=", Compare::LessEqual},
        {"!=", Compare::NotEqual},
        {">", Compare::Greater},
        {"<", Compare::Less},
        {"=", Compare::Equal},
        {"~", Compare::Contains},
    });
    const auto it = std::ranges::find_if(
        kOperators, [&](const auto& entry) { return rest.starts_with(entry.first); });
    if (it == kOperators.end()) {
        return make_error(std::format("The filter on {} needs an operator: = != < <= > >= ~ for "
                                      "text, ? for known or !? for unknown",
                                      name));
    }
    out.op = it->second;
    out.operand = trim(rest.substr(it->first.size()));
    if (auto valid = check_operand(**field, out); !valid) {
        return std::unexpected(valid.error());
    }
    return out;
}

Result<SortKey> parse_sort(std::string_view text) {
    const auto body = trim(text);
    const auto colon = body.find(':');
    const auto name = trim(body.substr(0, colon));
    const auto direction =
        colon == std::string_view::npos ? std::string_view{"asc"} : trim(body.substr(colon + 1));
    const auto field = detail::resolve_field(name);
    if (!field) {
        return std::unexpected(field.error());
    }
    if (direction != "asc" && direction != "desc") {
        return make_error(std::format("The sort direction of {} must be asc or desc, not \"{}\"",
                                      name, visible(direction)));
    }
    return SortKey{std::string{name}, direction == "desc"};
}

Result<void> validate(const Query& query) {
    if (query.limit == 0 || query.limit > kMaxRows) {
        return make_error(std::format("The limit must be between 1 and {}", kMaxRows));
    }
    for (std::size_t i = 0; i < query.fields.size(); ++i) {
        if (const auto field = detail::resolve_field(query.fields[i], query.scope); !field) {
            return std::unexpected(field.error());
        }
        const auto earlier = std::span{query.fields}.first(i);
        if (std::ranges::find(earlier, query.fields[i]) != earlier.end()) {
            return make_error(std::format("The field {} is listed twice", query.fields[i]));
        }
    }
    for (const auto& predicate : query.where) {
        const auto field = detail::resolve_field(predicate.field, query.scope);
        if (!field) {
            return std::unexpected(field.error());
        }
        if (auto valid = check_operand(**field, predicate); !valid) {
            return valid;
        }
    }
    if (query.group_by) {
        const auto field = detail::resolve_field(*query.group_by, query.scope);
        if (!field) {
            return std::unexpected(field.error());
        }
        if (!(*field)->groupable) {
            std::string choices;
            for (const auto& entry : field_catalog()) {
                if (entry.scope == query.scope && entry.groupable) {
                    choices += choices.empty() ? " Use one of: " : ", ";
                    choices += entry.name;
                }
            }
            return make_error(std::format("Rows of the {} table cannot be grouped by {}.{}",
                                          detail::scope_name(query.scope), *query.group_by,
                                          choices));
        }
        if (query.tree) {
            return make_error(
                "A tree shows single processes, so it cannot be combined with groups");
        }
    }
    if (query.tree && query.scope != FieldScope::Process) {
        return make_error("Only the process table can be shown as a tree");
    }
    for (const auto& key : query.sort) {
        const auto field = detail::resolve_field(key.field, query.scope);
        if (!field) {
            return std::unexpected(field.error());
        }
        if (query.group_by && !(*field)->additive && key.field != *query.group_by) {
            return make_error(std::format(
                "Groups cannot be sorted by {}, because it has no total for a group", key.field));
        }
    }
    return {};
}

bool needs_second_frame(const Query& query) {
    const auto is_rate = [&](const std::string& name) {
        const auto* field = find_field(name, query.scope);
        return field != nullptr && field->needs_rate;
    };
    // Without a list of fields the default columns apply, and those include rates.
    return query.fields.empty() || std::ranges::any_of(query.fields, is_rate) ||
           std::ranges::any_of(query.where, is_rate, &Predicate::field) ||
           std::ranges::any_of(query.sort, is_rate, &SortKey::field);
}

std::uint32_t required_groups(const Query& query) {
    auto groups = metric_mask(MetricGroup::Identity);
    const auto add = [&](std::string_view name) {
        if (const auto* field = find_field(name, query.scope)) {
            groups |= metric_mask(field->group);
        }
    };
    std::ranges::for_each(selected_fields(query), add);
    std::ranges::for_each(query.where, add, &Predicate::field);
    std::ranges::for_each(query.sort, add, &SortKey::field);
    return groups;
}

Result<QueryResult> run_query(const SampleFrame& frame, const Query& query) {
    if (auto valid = validate(query); !valid) {
        return std::unexpected(valid.error());
    }
    if (frame.rates.size() != frame.counters.rows.size()) {
        return make_error("The frame is incomplete: its counters and rates do not match");
    }
    const Table table{frame, query.scope};
    const auto columns = resolve(selected_fields(query), query.scope);
    auto rows = filter_rows(table, query);
    auto result = query.group_by ? run_grouped(table, query, columns, rows)
                                 : run_rows(frame, table, query, columns, std::move(rows));
    std::ranges::transform(columns, std::back_inserter(result.columns), &Column::info);
    result.grouped = query.group_by.has_value();
    const auto left_out = [](const Cell& cell) {
        return cell.reason == ReadingReason::Denied || cell.reason == ReadingReason::SourceCapped ||
               cell.reason == ReadingReason::SourceFailed;
    };
    result.incomplete = frame.counters.rows_capped || table.reason() != ReadingReason::None ||
                        std::ranges::any_of(result.rows, [&](const ResultRow& row) {
                            return std::ranges::any_of(row.cells, left_out);
                        });
    result.partial = result.incomplete || result.matched > result.rows.size();
    return result;
}

} // namespace peelf::monitoring
