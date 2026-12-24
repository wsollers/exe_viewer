#include <peelf/application/operations/monitor/catalog.hpp>

#include <peelf/foundation/json.hpp>
#include <peelf/storage/output.hpp>

#include <algorithm>
#include <array>
#include <format>
#include <fstream>
#include <set>
#include <span>
#include <string>
#include <utility>

namespace viewer::monitor {
namespace {

using peelf::JsonValue;
using peelf::make_error;
using peelf::Result;
using peelf::monitoring::Compare;
using peelf::monitoring::FieldScope;
using peelf::monitoring::Predicate;
using peelf::monitoring::Query;
using enum peelf::monitoring::FieldScope;

constexpr std::uint64_t kLayoutVersion = 1;
constexpr std::string_view kLayoutFormat = "peelf-monitor-layout";

[[nodiscard]] Query ranked(std::string field, std::vector<std::string> fields, std::size_t limit) {
    return {.fields = std::move(fields), .sort = {{std::move(field), true}}, .limit = limit};
}

[[nodiscard]] Query process_table() {
    return ranked("host_cpu_percent",
                  {"name", "pid", "owner", "host_cpu_percent", "rss_bytes", "read_rate",
                   "write_rate", "threads"},
                  10'000);
}

// The names written to a layout file, in the order of Compare.
constexpr std::array<std::string_view, 7> kOperators{"=", "!=", "<", "<=", ">", ">=", "~"};

[[nodiscard]] const JsonValue& member(const JsonValue::Object& object, std::string_view key) {
    static const JsonValue kNull;
    const auto* found = peelf::find_field(object, key);
    return found != nullptr ? *found : kNull;
}

[[nodiscard]] Result<std::vector<std::string>> names(const JsonValue& value,
                                                     std::string_view what) {
    std::vector<std::string> out;
    const auto* items = value.as_array();
    if (items == nullptr || items->size() > 64) {
        return make_error(std::format("The layout has no valid list of {}", what));
    }
    for (const auto& item : *items) {
        const auto* text = item.as_string();
        if (text == nullptr) {
            return make_error(std::format("The layout's list of {} holds something else", what));
        }
        out.push_back(*text);
    }
    return out;
}

void append_names(std::string& out, std::span<const std::string> items) {
    out += '[';
    for (std::size_t i = 0; i < items.size(); ++i) {
        out += i == 0 ? "" : ",";
        peelf::append_json_escaped(out, items[i]);
    }
    out += ']';
}

[[nodiscard]] std::string predicate_text(const Predicate& part) {
    return part.known ? part.field + (*part.known ? "?" : "!?")
                      : part.field + std::string{kOperators[static_cast<std::size_t>(part.op)]} +
                            part.operand;
}

} // namespace

std::span<const Widget> widget_catalog() {
    using enum WidgetKind;
    static const std::array<Widget, 13> kWidgets{{
        {"cpu", "Processor", Trend, {"host_cpu_percent"},
         {.scope = Host,
          .fields = {"host_cpu_percent", "load_1m", "load_5m", "load_15m", "logical_cpus",
                     "processes", "threads", "uptime_ns"}}},
        {"cores", "Processor cores", Rank, {"cpu_percent"},
         {.scope = Core, .fields = {"core", "cpu_percent"}}},
        {"memory", "Memory", Trend, {"memory_used_percent"},
         {.scope = Host,
          .fields = {"memory_used_percent", "memory_available_bytes", "memory_total_bytes",
                     "swap_used_bytes", "swap_total_bytes", "commit_used_bytes",
                     "commit_limit_bytes"}}},
        {"pressure", "Waiting for resources", Trend,
         {"cpu_pressure_percent", "memory_pressure_percent", "io_pressure_percent"},
         {.scope = Host,
          .fields = {"cpu_pressure_percent", "memory_pressure_percent", "memory_stall_percent",
                     "io_pressure_percent", "io_stall_percent"}}},
        {"storage", "Storage", Trend, {"disk_read_rate", "disk_write_rate"},
         {.scope = Device,
          .fields = {"name", "read_rate", "write_rate", "read_bytes", "write_bytes"},
          .sort = {{"read_rate", true}, {"write_rate", true}}}},
        {"volumes", "Volumes", Rank, {"used_percent"},
         {.scope = Filesystem,
          .fields = {"name", "type", "used_percent", "used_bytes", "available_bytes",
                     "total_bytes"},
          .sort = {{"used_percent", true}}}},
        {"network", "Network", Trend, {"net_receive_rate", "net_transmit_rate"},
         {.scope = Interface,
          .fields = {"name", "receive_rate", "transmit_rate", "receive_bytes", "transmit_bytes"},
          .sort = {{"receive_rate", true}, {"transmit_rate", true}}}},
        {"processes", "Processes", Rank, {"rss_bytes"}, process_table()},
        {"services", "Services", Rank, {"rss_bytes"},
         {.fields = {"service", "host_cpu_percent", "rss_bytes", "read_rate", "write_rate",
                     "threads"},
          .group_by = "service",
          .sort = {{"host_cpu_percent", true}, {"rss_bytes", true}},
          .limit = 20}},
        {"threads", "Threads", Detail, {"threads"},
         ranked("threads", {"name", "pid", "threads", "host_cpu_percent"}, 10),
         peelf::DetailKind::Threads},
        {"growth", "Memory growth", Growth, {"private_commit_bytes"},
         ranked("private_commit_bytes", {"name", "pid", "private_commit_bytes", "rss_bytes"}, 10)},
        {"changes", "Started and ended", Churn, {"processes"},
         {.scope = Host, .fields = {"processes"}}},
        {"resources", "Open objects", Detail, {"objects"},
         ranked("objects", {"name", "pid", "objects"}, 10), peelf::DetailKind::Objects},
    }};
    return kWidgets;
}

const Widget* find_widget(std::string_view id) {
    const auto widgets = widget_catalog();
    const auto it = std::ranges::find(widgets, id, &Widget::id);
    return it == widgets.end() ? nullptr : &*it;
}

std::span<const Layout> built_in_layouts() {
    static const std::array<Layout, 7> kLayouts{{
        {"overview",
         {"cpu", "cores", "memory", "storage", "network", "processes"},
         process_table()},
        {"cpu",
         {"cpu", "cores", "pressure", "processes", "threads"},
         ranked("host_cpu_percent",
                {"name", "pid", "host_cpu_percent", "cpu_percent", "cpu_time_ns", "threads"},
                10'000)},
        {"memory",
         {"memory", "pressure", "growth", "changes", "processes"},
         ranked("rss_bytes", {"name", "pid", "owner", "rss_bytes", "private_commit_bytes"},
                10'000)},
        {"storage",
         {"storage", "volumes", "processes"},
         ranked("write_rate",
                {"name", "pid", "read_rate", "write_rate", "read_bytes", "write_bytes"}, 10'000)},
        {"network", {"network", "processes"}, process_table()},
        {"services",
         {"services", "changes", "processes"},
         ranked("host_cpu_percent",
                {"name", "pid", "service", "cgroup", "job", "host_cpu_percent", "rss_bytes"},
                10'000)},
        {"compact",
         {"processes"},
         ranked("host_cpu_percent", {"name", "pid", "host_cpu_percent", "rss_bytes"}, 10'000)},
    }};
    return kLayouts;
}

Result<Layout> find_layout(std::string_view name) {
    std::string known;
    for (const auto& layout : built_in_layouts()) {
        if (layout.name == name) {
            return layout;
        }
        known += (known.empty() ? "" : ", ") + layout.name;
    }
    return make_error(std::format("There is no layout \"{}\". Use one of: {}.",
                                  peelf::monitoring::printable(name), known));
}

std::string filter_text(const std::vector<Predicate>& where) {
    std::string out;
    for (const auto& part : where) {
        out += (out.empty() ? "" : " ") + predicate_text(part);
    }
    return out;
}

std::string encode_layout(const Layout& layout) {
    std::string out =
        std::format("{{\"format\":\"{}\",\"version\":{},\"name\":", kLayoutFormat, kLayoutVersion);
    peelf::append_json_escaped(out, layout.name);
    out += ",\"widgets\":";
    append_names(out, layout.widgets);
    const auto& table = layout.table;
    out += ",\"fields\":";
    append_names(out, table.fields);
    out += ",\"filter\":[";
    for (std::size_t i = 0; i < table.where.size(); ++i) {
        out += i == 0 ? "" : ",";
        peelf::append_json_escaped(out, predicate_text(table.where[i]));
    }
    out += "],\"sort\":[";
    for (std::size_t i = 0; i < table.sort.size(); ++i) {
        out += i == 0 ? "" : ",";
        peelf::append_json_escaped(out,
                                   table.sort[i].field + (table.sort[i].descending ? ":desc" : ""));
    }
    out += "],\"group_by\":";
    if (table.group_by) {
        peelf::append_json_escaped(out, *table.group_by);
    } else {
        out += "null";
    }
    out += std::format(",\"tree\":{},\"limit\":{}}}\n", table.tree, table.limit);
    return out;
}

Result<Layout> decode_layout(std::string_view json) {
    const auto document = peelf::parse_json(json);
    if (!document) {
        return std::unexpected(document.error());
    }
    const auto* object = document->as_object();
    const auto* format = object ? member(*object, "format").as_string() : nullptr;
    if (format == nullptr || *format != kLayoutFormat) {
        return make_error("This is not a monitor layout");
    }
    if (member(*object, "version").as_u64() != kLayoutVersion) {
        return make_error("The layout was written by a version this program does not support");
    }
    Layout out;
    if (const auto* name = member(*object, "name").as_string()) {
        out.name = *name;
    }
    auto widgets = names(member(*object, "widgets"), "widgets");
    auto fields = names(member(*object, "fields"), "fields");
    const auto filter = names(member(*object, "filter"), "filters");
    const auto sort = names(member(*object, "sort"), "sort keys");
    for (const auto* list : {&widgets, &fields}) {
        if (!*list) {
            return std::unexpected(list->error());
        }
    }
    for (const auto* list : {&filter, &sort}) {
        if (!*list) {
            return std::unexpected(list->error());
        }
    }
    std::set<std::string_view> seen;
    for (const auto& id : *widgets) {
        if (find_widget(id) == nullptr || !seen.insert(id).second) {
            return make_error(std::format("The layout names an unknown or repeated widget \"{}\"",
                                          peelf::monitoring::printable(id)));
        }
    }
    out.widgets = std::move(*widgets);
    out.table.fields = std::move(*fields);
    for (const auto& text : *filter) {
        auto part = peelf::monitoring::parse_predicate(text);
        if (!part) {
            return std::unexpected(part.error());
        }
        out.table.where.push_back(std::move(*part));
    }
    for (const auto& text : *sort) {
        auto key = peelf::monitoring::parse_sort(text);
        if (!key) {
            return std::unexpected(key.error());
        }
        out.table.sort.push_back(std::move(*key));
    }
    if (const auto* group = member(*object, "group_by").as_string()) {
        out.table.group_by = *group;
    }
    const auto* tree = std::get_if<bool>(&member(*object, "tree").data);
    out.table.tree = tree != nullptr && *tree;
    out.table.limit = member(*object, "limit").as_u64().value_or(0);
    if (auto valid = validate(out.table); !valid) {
        return std::unexpected(valid.error());
    }
    return out;
}

Result<std::vector<Predicate>> parse_filter(std::string_view text) {
    std::vector<Predicate> out;
    while (true) {
        const auto begin = text.find_first_not_of(" \t");
        if (begin == std::string_view::npos) {
            return out;
        }
        text.remove_prefix(begin);
        const auto word = text.substr(0, text.find_first_of(" \t"));
        text.remove_prefix(word.size());
        if (word.find_first_of("=<>~?!") != std::string_view::npos) {
            auto part = peelf::monitoring::parse_predicate(word);
            if (!part) {
                return std::unexpected(part.error());
            }
            out.push_back(std::move(*part));
        } else if (word.find_first_not_of("0123456789") == std::string_view::npos) {
            auto part = peelf::monitoring::parse_predicate(std::format("pid={}", word));
            if (!part) {
                return std::unexpected(part.error());
            }
            out.push_back(std::move(*part));
        } else {
            out.push_back({.field = "name", .op = Compare::Contains, .operand = std::string{word}});
        }
    }
}

peelf::Result<void> save_layout(const Layout& layout, const std::filesystem::path& path) {
    std::error_code ignored;
    if (std::filesystem::exists(path, ignored) && !load_layout(path)) {
        return make_error("That file exists and is not a layout. Choose another name.");
    }
    return peelf::storage::save_file(path, encode_layout(layout), peelf::storage::report_output);
}

Result<Layout> load_layout(const std::filesystem::path& path) {
    constexpr std::size_t kMaxBytes = 64u << 10u;
    std::ifstream in{path, std::ios::binary};
    if (!in) {
        return make_error("The layout file could not be opened");
    }
    std::string json(kMaxBytes + 1, '\0');
    in.read(json.data(), static_cast<std::streamsize>(json.size()));
    json.resize(static_cast<std::size_t>(in.gcount()));
    if (json.size() > kMaxBytes) {
        return make_error("The layout file is too large");
    }
    return decode_layout(json);
}

} // namespace viewer::monitor
