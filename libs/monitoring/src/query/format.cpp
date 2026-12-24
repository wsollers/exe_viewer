#include "access.hpp"
#include "text.hpp"

#include <peelf/foundation/endian_reader.hpp>
#include <peelf/foundation/json.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <format>
#include <iterator>
#include <utility>

namespace peelf::monitoring {
namespace detail {
namespace {

/// Characters that act on a display instead of appearing on it.
[[nodiscard]] constexpr bool is_active(std::uint32_t code) noexcept {
    return code < 0x20 || (code >= 0x7f && code <= 0x9f) || code == 0xad || code == 0x61c ||
           code == 0x180e || (code >= 0x200b && code <= 0x200f) ||
           (code >= 0x2028 && code <= 0x202e) || (code >= 0x2060 && code <= 0x206f) ||
           code == 0xfeff || (code >= 0xfff9 && code <= 0xfffb) ||
           (code >= 0xe0000 && code <= 0xe007f);
}

} // namespace

CodePoint decode_utf8(std::string_view text) noexcept {
    const auto byte = [&](std::size_t i) { return static_cast<unsigned char>(text[i]); };
    const std::uint32_t lead = byte(0);
    if (lead < 0x80) {
        return {lead, 1, true};
    }
    const std::size_t size = lead >= 0xf0 ? 4 : lead >= 0xe0 ? 3 : 2;
    constexpr std::array<std::uint32_t, 5> kSmallest{0, 0, 0x80, 0x800, 0x10000};
    if (lead < 0xc2 || lead > 0xf4 || text.size() < size) {
        return {lead, 1, false};
    }
    auto value = lead & (0x7fu >> size);
    for (std::size_t i = 1; i < size; ++i) {
        if ((byte(i) & 0xc0u) != 0x80u) {
            return {lead, 1, false};
        }
        value = (value << 6u) | (byte(i) & 0x3fu);
    }
    if (value < kSmallest[size] || value > 0x10ffff || (value >= 0xd800 && value <= 0xdfff)) {
        return {lead, 1, false};
    }
    return {value, size, true};
}

bool is_utf8(std::string_view text) noexcept {
    while (!text.empty()) {
        const auto next = decode_utf8(text);
        if (!next.valid) {
            return false;
        }
        text.remove_prefix(next.size);
    }
    return true;
}

void append_visible(std::string& out, std::string_view text) {
    while (!text.empty()) {
        const auto next = decode_utf8(text);
        if (!next.valid || next.value < 0x20 || next.value == 0x7f) {
            std::format_to(std::back_inserter(out), "\\x{:02x}", next.value);
        } else if (is_active(next.value)) {
            std::format_to(std::back_inserter(out), "\\u{{{:x}}}", next.value);
        } else {
            out += text.substr(0, next.size);
        }
        text.remove_prefix(next.size);
    }
}

void append_json_text(std::string& out, std::string_view text) {
    std::string safe;
    bool active = false;
    while (!text.empty()) {
        const auto next = decode_utf8(text);
        safe += next.valid ? text.substr(0, next.size) : std::string_view{"\xef\xbf\xbd"};
        active = active || (next.valid && next.value >= 0x7f && is_active(next.value));
        text.remove_prefix(next.size);
    }
    if (!active) {
        append_json_escaped(out, safe);
        return;
    }
    // JSON allows these characters unescaped, but a line printed to a terminal must be inert.
    std::string escaped;
    append_json_escaped(escaped, safe);
    for (std::string_view rest = escaped; !rest.empty();) {
        const auto next = decode_utf8(rest);
        if (next.value < 0x7f || !is_active(next.value)) {
            out += rest.substr(0, next.size);
        } else if (next.value < 0x10000) {
            std::format_to(std::back_inserter(out), "\\u{:04x}", next.value);
        } else {
            const auto offset = next.value - 0x10000;
            std::format_to(std::back_inserter(out), "\\u{:04x}\\u{:04x}", 0xd800 + (offset >> 10u),
                           0xdc00 + (offset & 0x3ffu));
        }
        rest.remove_prefix(next.size);
    }
}

void append_number(std::string& out, std::uint64_t value) {
    std::array<char, 20> digits{};
    const auto end = std::to_chars(digits.data(), digits.data() + digits.size(), value).ptr;
    out.append(digits.data(), end);
}

} // namespace detail

namespace {

using detail::append_json_text;
using detail::append_number;
using detail::append_visible;

[[nodiscard]] std::string_view availability_name(CaptureAvailability availability) noexcept {
    switch (availability) {
    case CaptureAvailability::Complete:
        return "complete";
    case CaptureAvailability::Partial:
        return "partial";
    case CaptureAvailability::Stale:
        return "stale";
    case CaptureAvailability::Unavailable:
        return "unavailable";
    case CaptureAvailability::Redacted:
        return "redacted";
    }
    return {};
}

/// The machine form of a value: digits, three decimals, or the original text.
[[nodiscard]] std::string raw_value(const Value& value) {
    if (const auto* text = std::get_if<std::string>(&value)) {
        return *text;
    }
    if (const auto* real = std::get_if<double>(&value)) {
        return std::format("{:.3f}", *real);
    }
    if (const auto* number = std::get_if<std::int64_t>(&value)) {
        return std::to_string(*number);
    }
    return std::to_string(std::get<std::uint64_t>(value));
}

[[nodiscard]] std::string human_bytes(double value, std::string_view suffix) {
    constexpr auto kUnits =
        std::to_array<std::string_view>({"B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"});
    std::size_t unit = 0;
    // 1023.95 would print as 1024.0 of the smaller unit.
    while (value >= (unit == 0 ? 1024.0 : 1023.95) && unit + 1 < kUnits.size()) {
        value /= 1024.0;
        ++unit;
    }
    return std::format("{:.1f} {}{}", value, kUnits[unit], suffix);
}

[[nodiscard]] std::string human_duration(std::uint64_t ns) {
    const auto milliseconds = ns / 1'000'000;
    const auto seconds = milliseconds / 1000;
    if (seconds < 60) {
        return std::format("{}.{:03} s", seconds, milliseconds % 1000);
    }
    const auto clock =
        std::format("{:02}:{:02}:{:02}", seconds / 3600 % 24, seconds / 60 % 60, seconds % 60);
    return seconds < 86'400 ? clock : std::format("{}d {}", seconds / 86'400, clock);
}

[[nodiscard]] std::string human_value(const FieldInfo& field, const Value& value) {
    if (const auto* text = std::get_if<std::string>(&value)) {
        std::string out;
        append_visible(out, *text);
        return out;
    }
    if (const auto* number = std::get_if<std::uint64_t>(&value)) {
        if (field.unit == "bytes") {
            return *number < 1024 ? std::format("{} B", *number)
                                  : human_bytes(static_cast<double>(*number), "");
        }
        if (field.unit == "ns") {
            return human_duration(*number);
        }
    }
    if (const auto* real = std::get_if<double>(&value)) {
        if (field.unit == "bytes" || field.unit == "bytes/s") {
            return human_bytes(*real, field.unit == "bytes" ? "" : "/s");
        }
        return std::format("{:.{}f}", *real, field.unit == "percent" ? 1 : 2);
    }
    return raw_value(value);
}

} // namespace

std::size_t display_width(std::string_view text) noexcept {
    std::size_t width = 0;
    while (!text.empty()) {
        const auto next = detail::decode_utf8(text);
        const auto code = next.value;
        const bool combining =
            (code >= 0x300 && code <= 0x36f) || (code >= 0xfe00 && code <= 0xfe0f);
        const bool wide =
            (code >= 0x1100 && code <= 0x115f) || (code >= 0x2e80 && code <= 0xa4cf) ||
            (code >= 0xac00 && code <= 0xd7a3) || (code >= 0xf900 && code <= 0xfaff) ||
            (code >= 0xfe30 && code <= 0xfe6f) || (code >= 0xff00 && code <= 0xff60) ||
            (code >= 0xffe0 && code <= 0xffe6) || (code >= 0x1f300 && code <= 0x1faff) ||
            (code >= 0x20000 && code <= 0x3fffd);
        width += combining ? 0u : wide ? 2u : 1u;
        text.remove_prefix(next.size);
    }
    return width;
}

std::string printable(std::string_view text) {
    std::string out;
    append_visible(out, text);
    return out;
}

namespace {

[[nodiscard]] FieldScope scope_of(const QueryResult& result) noexcept {
    return result.columns.empty() ? FieldScope::Process : result.columns.front()->scope;
}

/// Why a host list such as the devices has no rows.
[[nodiscard]] ReadingReason list_reason(const SampleFrame& frame,
                                        const QueryResult& result) noexcept {
    return detail::Table{frame, scope_of(result)}.reason();
}

/// Pads every column to its widest cell. `left` tells which columns hold text.
template <typename Left>
[[nodiscard]] std::string align(std::span<const std::vector<std::string>> lines,
                                std::size_t columns, const Left& left_aligned) {
    std::vector<std::size_t> widths(columns);
    for (const auto& line : lines) {
        for (std::size_t i = 0; i < line.size(); ++i) {
            widths[i] = std::max(widths[i], display_width(line[i]));
        }
    }
    std::string out;
    for (const auto& line : lines) {
        for (std::size_t i = 0; i < line.size(); ++i) {
            const bool left = left_aligned(i);
            const std::string padding(widths[i] - display_width(line[i]), ' ');
            out += i == 0 ? "" : "  ";
            if (!left) {
                out += padding;
            }
            out += line[i];
            if (left && i + 1 < line.size()) {
                out += padding;
            }
        }
        out += '\n';
    }
    return out;
}

[[nodiscard]] std::string format_text(const SampleFrame& frame, const QueryResult& result,
                                      bool header) {
    constexpr std::uint32_t kDeepestIndent = 32;
    const bool grouped = result.grouped;
    const std::size_t extra = grouped ? 1 : 0;
    const auto width_count = result.columns.size() + extra;
    std::vector<std::vector<std::string>> lines;
    lines.reserve(result.rows.size() + 1);
    if (header) {
        auto& line = lines.emplace_back();
        line.reserve(width_count);
        if (grouped) {
            line.emplace_back("Members");
        }
        for (const auto* column : result.columns) {
            line.emplace_back(column->title);
        }
    }
    for (const auto& row : result.rows) {
        auto& line = lines.emplace_back();
        line.reserve(width_count);
        if (grouped) {
            line.push_back(std::to_string(row.members));
        }
        for (std::size_t i = 0; i < row.cells.size(); ++i) {
            const auto& column = *result.columns[i];
            const auto& cell = row.cells[i];
            if (grouped && cell.value && row.known[i] < row.members) {
                line.push_back(std::format("{} ({} of {})", human_value(column, *cell.value),
                                           row.known[i], row.members));
            } else if (row.depth != 0 && column.name == "name") {
                line.push_back(
                    std::string(std::size_t{2} * std::min(row.depth, kDeepestIndent), ' ') +
                    display_cell(column, cell));
            } else {
                line.push_back(display_cell(column, cell));
            }
        }
    }
    auto out = align(lines, width_count, [&](std::size_t i) {
        return i >= extra && result.columns[i - extra]->type == ValueType::Text;
    });
    if (const auto reason = list_reason(frame, result); reason != ReadingReason::None) {
        out += std::format("({})\n", to_string(reason));
    }
    return out;
}

void append_csv_text(std::string& out, std::string_view text) {
    std::string safe;
    // A spreadsheet would run text that starts like a formula.
    if (!text.empty() && std::string_view{"=+-@"}.contains(text.front())) {
        safe += '\'';
    }
    append_visible(safe, text);
    const bool quote = safe.find_first_of(",;\"") != std::string::npos || safe.starts_with(' ') ||
                       safe.ends_with(' ');
    if (!quote) {
        out += safe;
        return;
    }
    out += '"';
    for (const char ch : safe) {
        out += ch;
        if (ch == '"') {
            out += '"';
        }
    }
    out += '"';
}

void append_quality(std::string& out, const Cell& cell) {
    out += availability_name(cell.availability);
    if (cell.availability != CaptureAvailability::Complete) {
        out += ':';
        out += to_string(cell.reason);
    }
}

[[nodiscard]] std::string format_csv(const SampleFrame& frame, const QueryResult& result,
                                     bool header) {
    const bool grouped = result.grouped;
    std::string out;
    const auto moment = std::format("{},{},", frame.sequence,
                                    frame.counters.collection.end_ns);
    if (header) {
        out += grouped ? "sequence,time_ns,members," : "sequence,time_ns,";
        for (std::size_t i = 0; i < result.columns.size(); ++i) {
            const auto name = result.columns[i]->name;
            out += std::format("{}{},{}_quality", i == 0 ? "" : ",", name, name);
            if (grouped) {
                out += std::format(",{}_known", name);
            }
        }
        out += "\r\n";
    }
    for (const auto& row : result.rows) {
        out += moment;
        if (grouped) {
            append_number(out, row.members);
            out += ',';
        }
        for (std::size_t i = 0; i < row.cells.size(); ++i) {
            const auto& cell = row.cells[i];
            out += i == 0 ? "" : ",";
            if (!cell.value) {
                out += std::format("({})", to_string(cell.reason));
            } else if (const auto* text = std::get_if<std::string>(&*cell.value)) {
                append_csv_text(out, *text);
            } else {
                out += raw_value(*cell.value);
            }
            out += ',';
            append_quality(out, cell);
            if (grouped) {
                out += ',';
                append_number(out, row.known[i]);
            }
        }
        out += "\r\n";
    }
    return out;
}

/// Writes one JSON object and keeps track of its commas.
class JsonObject {
  public:
    explicit JsonObject(std::string& out) : out_(&out) { *out_ += '{'; }
    ~JsonObject() = default;
    JsonObject(const JsonObject&) = delete;
    JsonObject& operator=(const JsonObject&) = delete;
    JsonObject(JsonObject&&) = delete;
    JsonObject& operator=(JsonObject&&) = delete;

    std::string& key(std::string_view name) {
        *out_ += std::exchange(first_, false) ? "\"" : ",\"";
        *out_ += name;
        *out_ += "\":";
        return *out_;
    }
    void text(std::string_view name, std::string_view value) { append_json_text(key(name), value); }
    /// 64-bit integers are strings because many JSON readers keep only 53 bits.
    void wide(std::string_view name, std::uint64_t value) {
        auto& out = key(name);
        out += '"';
        append_number(out, value);
        out += '"';
    }
    void flag(std::string_view name, bool value) { key(name) += value ? "true" : "false"; }
    void close() { *out_ += '}'; }

  private:
    std::string* out_;
    bool first_{true};
};

void append_names(std::string& out, const std::vector<std::string_view>& names) {
    out += '[';
    for (std::size_t i = 0; i < names.size(); ++i) {
        out += i == 0 ? "" : ",";
        append_json_text(out, names[i]);
    }
    out += ']';
}

[[nodiscard]] std::vector<std::string_view> group_names(std::uint32_t groups) {
    constexpr auto kNames = std::to_array<std::pair<MetricGroup, std::string_view>>({
        {MetricGroup::Identity, "identity"},
        {MetricGroup::Cpu, "cpu"},
        {MetricGroup::Memory, "memory"},
        {MetricGroup::Threads, "threads"},
        {MetricGroup::Io, "io"},
        {MetricGroup::Objects, "objects"},
        {MetricGroup::Owner, "owner"},
        {MetricGroup::Placement, "placement"},
        {MetricGroup::Host, "host"},
    });
    std::vector<std::string_view> names;
    for (const auto& [group, name] : kNames) {
        if ((groups & metric_mask(group)) != 0) {
            names.push_back(name);
        }
    }
    return names;
}

void append_scope(std::string& out, const IdentityScope& scope) {
    JsonObject object{out};
    if (const auto* host = std::get_if<HostScope>(&scope)) {
        object.text("kind", "host");
        object.text("host_id", host->host_id);
        object.text("boot_id", host->boot_id);
        if (host->pid_namespace) {
            object.wide("pid_namespace", *host->pid_namespace);
        } else {
            object.key("pid_namespace") += "null";
        }
    } else {
        object.text("kind", "capture");
        object.text("capture_id", std::get<CaptureScope>(scope).capture_id);
    }
    object.close();
}

void append_columns(std::string& out, const QueryResult& result) {
    constexpr auto kTypes = std::to_array<std::string_view>({"unsigned", "signed", "real", "text"});
    out += '[';
    for (std::size_t i = 0; i < result.columns.size(); ++i) {
        const auto& column = *result.columns[i];
        out += i == 0 ? "" : ",";
        JsonObject object{out};
        object.text("name", column.name);
        if (!column.metric_id.empty()) {
            object.text("metric_id", column.metric_id);
        }
        object.text("type", kTypes[static_cast<std::size_t>(column.type)]);
        object.text("unit", column.unit);
        object.close();
    }
    out += ']';
}

void append_row(std::string& out, const QueryResult& result, const ResultRow& row, bool grouped) {
    JsonObject object{out};
    if (grouped) {
        object.wide("members", row.members);
    } else if (scope_of(result) == FieldScope::Process) {
        auto& target = object.key("instance");
        if (row.instance) {
            JsonObject instance{target};
            append_number(instance.key("pid"), row.instance->pid);
            instance.wide("creation", row.instance->creation.value);
            instance.text("creation_unit",
                          row.instance->creation.unit == CreationUnit::LinuxTicksSinceBoot
                              ? "linux_ticks_since_boot"
                              : "windows_100ns_since_1601");
            instance.close();
        } else {
            target += "null";
        }
        append_number(object.key("pid"), row.pid);
        append_number(object.key("depth"), row.depth);
    }
    JsonObject values{object.key("values")};
    bool all_complete = true;
    for (std::size_t i = 0; i < row.cells.size(); ++i) {
        const auto& cell = row.cells[i];
        all_complete = all_complete && cell.availability == CaptureAvailability::Complete;
        if (cell.value) {
            values.text(result.columns[i]->name, raw_value(*cell.value));
        } else {
            values.key(result.columns[i]->name) += "null";
        }
    }
    values.close();
    if (!all_complete) {
        JsonObject quality{object.key("quality")};
        for (std::size_t i = 0; i < row.cells.size(); ++i) {
            const auto& cell = row.cells[i];
            if (cell.availability != CaptureAvailability::Complete) {
                quality.text(result.columns[i]->name, availability_name(cell.availability));
            }
        }
        quality.close();
        JsonObject reasons{object.key("reasons")};
        for (std::size_t i = 0; i < row.cells.size(); ++i) {
            const auto& cell = row.cells[i];
            if (cell.availability != CaptureAvailability::Complete) {
                reasons.text(result.columns[i]->name, to_string(cell.reason));
            }
        }
        reasons.close();
    }
    if (grouped) {
        JsonObject known{object.key("known")};
        for (std::size_t i = 0; i < row.known.size(); ++i) {
            known.wide(result.columns[i]->name, row.known[i]);
        }
        known.close();
    }
    object.close();
}

[[nodiscard]] std::string format_json(const SampleFrame& frame, const QueryResult& result,
                                      bool one_line) {
    const auto& counters = frame.counters;
    const auto reason = list_reason(frame, result);
    std::vector<std::string_view> diagnostics;
    if (counters.rows_capped) {
        diagnostics.emplace_back("rows_capped");
    }
    if (result.matched > result.rows.size()) {
        diagnostics.emplace_back("limit_reached");
    }
    if (reason != ReadingReason::None) {
        diagnostics.push_back(to_string(reason));
    }

    std::string out;
    JsonObject envelope{out};
    append_number(envelope.key("schema_version"), 1);
    append_scope(envelope.key("source_scope"), counters.scope);
    envelope.wide("generation", frame.generation);
    envelope.wide("sequence", frame.sequence);
    envelope.wide("monotonic_begin_ns", counters.collection.begin_ns);
    envelope.wide("monotonic_end_ns", counters.collection.end_ns);
    envelope.wide("captured_unix_ms", frame.captured_unix_ms);
    envelope.wide("interval_ns",
                  static_cast<std::uint64_t>(std::max<std::int64_t>(frame.interval.count(), 0)));
    envelope.wide("missed_intervals", frame.missed_before);
    envelope.text("quality", result.partial ? "partial" : "complete");
    JsonObject coverage{envelope.key("coverage")};
    append_names(coverage.key("requested"), group_names(frame.requested_groups));
    coverage.flag("rows_capped", counters.rows_capped);
    coverage.wide("matched", result.matched);
    coverage.wide("returned", result.rows.size());
    coverage.close();
    append_names(envelope.key("diagnostics"), diagnostics);
    envelope.text("table", detail::scope_name(scope_of(result)));
    append_columns(envelope.key("columns"), result);
    envelope.key("rows") += '[';
    const bool grouped = result.grouped;
    for (std::size_t i = 0; i < result.rows.size(); ++i) {
        out += i == 0 ? "" : ",";
        out += one_line ? "" : "\n";
        append_row(out, result, result.rows[i], grouped);
    }
    out += ']';
    envelope.close();
    out += '\n';
    return out;
}

} // namespace

Result<FieldScope> parse_scope(std::string_view text) {
    constexpr auto kScopes = std::to_array<std::pair<std::string_view, FieldScope>>(
        {{"process", FieldScope::Process},
         {"host", FieldScope::Host},
         {"core", FieldScope::Core},
         {"device", FieldScope::Device},
         {"filesystem", FieldScope::Filesystem},
         {"interface", FieldScope::Interface}});
    const auto it =
        std::ranges::find(kScopes, text, &std::pair<std::string_view, FieldScope>::first);
    if (it == kScopes.end()) {
        return make_error("The scope must be process, host, core, device, filesystem or interface");
    }
    return it->second;
}

Result<OutputFormat> parse_output_format(std::string_view text) {
    constexpr auto kFormats = std::to_array<std::pair<std::string_view, OutputFormat>>(
        {{"text", OutputFormat::Text},
         {"csv", OutputFormat::Csv},
         {"json", OutputFormat::Json},
         {"ndjson", OutputFormat::Ndjson}});
    const auto it =
        std::ranges::find(kFormats, text, &std::pair<std::string_view, OutputFormat>::first);
    if (it != kFormats.end()) {
        return it->second;
    }
    std::string shown;
    append_visible(shown, text.substr(0, 64));
    return make_error(
        std::format("Unknown output format \"{}\". Use text, csv, json or ndjson.", shown));
}

std::string display_cell(const FieldInfo& field, const Cell& cell) {
    if (!cell.value) {
        return std::format("({})", to_string(cell.reason));
    }
    auto out = human_value(field, *cell.value);
    if (cell.availability != CaptureAvailability::Complete) {
        out += std::format(" ({})", availability_name(cell.availability));
    }
    return out;
}

std::string format_table(std::span<const std::string_view> columns,
                         std::span<const std::vector<std::string>> rows, OutputFormat format,
                         bool header) {
    std::string out;
    if (format == OutputFormat::Text) {
        std::vector<std::vector<std::string>> lines;
        lines.reserve(rows.size() + 1);
        if (header) {
            lines.emplace_back(columns.begin(), columns.end());
        }
        for (const auto& row : rows) {
            auto& line = lines.emplace_back();
            std::ranges::transform(row, std::back_inserter(line), printable);
        }
        return align(lines, columns.size(), [](std::size_t) { return true; });
    }
    if (format == OutputFormat::Csv) {
        const auto line = [&](const auto& cells) {
            for (std::size_t i = 0; i < cells.size(); ++i) {
                out += i == 0 ? "" : ",";
                append_csv_text(out, cells[i]);
            }
            out += "\r\n";
        };
        if (header) {
            line(columns);
        }
        std::ranges::for_each(rows, line);
        return out;
    }
    const bool lines = format == OutputFormat::Ndjson;
    out += lines ? "" : "[";
    for (std::size_t i = 0; i < rows.size(); ++i) {
        out += lines ? "" : i == 0 ? "\n" : ",\n";
        JsonObject object{out};
        for (std::size_t cell = 0; cell < columns.size(); ++cell) {
            object.text(columns[cell], rows[i][cell]);
        }
        object.close();
        out += lines ? "\n" : "";
    }
    out += lines ? "" : "\n]\n";
    return out;
}

std::string format_result(const SampleFrame& frame, const QueryResult& result, OutputFormat format,
                          bool header) {
    switch (format) {
    case OutputFormat::Text:
        return format_text(frame, result, header);
    case OutputFormat::Csv:
        return format_csv(frame, result, header);
    case OutputFormat::Json:
        return format_json(frame, result, false);
    case OutputFormat::Ndjson:
        return format_json(frame, result, true);
    }
    return {};
}

} // namespace peelf::monitoring
