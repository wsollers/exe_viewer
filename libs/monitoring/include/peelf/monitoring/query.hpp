#pragma once

#include <peelf/foundation/error.hpp>
#include <peelf/monitoring/process_sampler.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace peelf::monitoring {

enum class ValueType : std::uint8_t { Unsigned, Signed, Real, Text };
enum class FieldScope : std::uint8_t {
    Process, Host, Device, Interface, Core, Filesystem,
};

/// One queryable column. The same table drives every interface, so names and units agree.
struct FieldInfo {
    std::string_view name;       ///< "rss_bytes". Stable, used by commands, scripts and layouts.
    std::string_view metric_id;  ///< Row in the field catalog, for example "mem.resident".
    std::string_view title;      ///< Column heading for people.
    std::string_view unit;       ///< "bytes", "percent", "bytes/s", "count" or empty.
    ValueType type;
    FieldScope scope;
    MetricGroup group;           ///< What a request must collect for this field.
    bool needs_rate;             ///< Needs two samples.
    bool groupable;
    bool additive;               ///< Whether a group may show its sum.
};

[[nodiscard]] std::span<const FieldInfo> field_catalog() noexcept;
[[nodiscard]] const FieldInfo* find_field(std::string_view name, FieldScope scope) noexcept;

using Value = std::variant<std::uint64_t, std::int64_t, double, std::string>;

/// A cell holds a value exactly when that value is usable, otherwise the reason it is not.
struct Cell {
    std::optional<Value> value{};
    CaptureAvailability availability{CaptureAvailability::Unavailable};
    ReadingReason reason{ReadingReason::NotRequested};
};

enum class Compare : std::uint8_t { Equal, NotEqual, Less, LessEqual, Greater, GreaterEqual, Contains };

/// Unknown values never satisfy a comparison. Ask for them with `known`.
struct Predicate {
    std::string field{};
    Compare op{Compare::Equal};
    std::string operand{};
    std::optional<bool> known{};  ///< Set: match on whether a value exists and ignore `op`.
    bool operator==(const Predicate&) const = default;
};

struct SortKey {
    std::string field{};
    bool descending{};
    bool operator==(const SortKey&) const = default;
};

struct Query {
    FieldScope scope{FieldScope::Process};
    std::vector<std::string> fields{};
    std::vector<Predicate> where{};
    std::optional<std::string> group_by{};
    std::vector<SortKey> sort{};
    std::size_t limit{10'000};
    bool tree{};  ///< Order process rows as a family tree and fill `depth`.
    bool operator==(const Query&) const = default;
};

struct ResultRow {
    std::optional<InstanceInScope> instance{};  ///< Absent for groups and unproven processes.
    ProcessId pid{};
    std::uint32_t depth{};
    std::uint64_t members{1};  ///< Processes in a group.
    std::vector<Cell> cells{};
    std::vector<std::uint64_t> known{};  ///< Per cell for groups: members that had a value.
};

struct QueryResult {
    std::vector<const FieldInfo*> columns{};
    std::vector<ResultRow> rows{};
    std::uint64_t matched{};  ///< Rows before the limit.
    bool grouped{};
    bool incomplete{};  ///< The source left something out: rows, a group, or a shown value that
                        ///< was denied, cut or failed. Unsupported values do not count.
    bool partial{};     ///< Incomplete, or the limit cut rows.
};

/// Parses `cpu_percent>10`, `name~chrome`, `owner=1000`, `rss_bytes?` (known), `rss_bytes!?`.
[[nodiscard]] Result<Predicate> parse_predicate(std::string_view text);
/// Parses `rss_bytes:desc`.
[[nodiscard]] Result<SortKey> parse_sort(std::string_view text);

/// Checks names, types and combinations before anything is collected.
[[nodiscard]] Result<void> validate(const Query& query);
[[nodiscard]] std::uint32_t required_groups(const Query& query);
/// Whether a value of the query is a rate, which needs an earlier frame as its baseline.
[[nodiscard]] bool needs_second_frame(const Query& query);

/// Order is filter, group, aggregate, sort, limit, project. Unknown values sort last in both
/// directions, and ties are broken by instance so equal input always gives equal output.
[[nodiscard]] Result<QueryResult> run_query(const SampleFrame& frame, const Query& query);

enum class OutputFormat : std::uint8_t { Text, Csv, Json, Ndjson };
/// `process`, `host`, `core`, `device`, `filesystem` or `interface`.
[[nodiscard]] Result<FieldScope> parse_scope(std::string_view text);
[[nodiscard]] Result<OutputFormat> parse_output_format(std::string_view text);

/// Text and CSV carry the reason of a missing value in the cell. Every CSV line starts with the
/// frame's sequence and time, so results of several frames can be joined. JSON writes null with
/// a reason beside it, and 64-bit integers as decimal strings.
[[nodiscard]] std::string format_result(const SampleFrame& frame, const QueryResult& result,
                                        OutputFormat format, bool header = true);
/// A table of texts in the same style. Text columns are left-aligned. JSON holds an array of
/// objects, with one object per line for NDJSON.
[[nodiscard]] std::string format_table(std::span<const std::string_view> columns,
                                       std::span<const std::vector<std::string>> rows,
                                       OutputFormat format, bool header = true);
/// Untrusted text on one line. Control and invisible characters become escapes, so a process
/// name cannot drive a terminal.
[[nodiscard]] std::string printable(std::string_view text);
/// The columns a terminal needs for `printable` text.
[[nodiscard]] std::size_t display_width(std::string_view printable_text) noexcept;
/// A value for people: 12.3 MiB, 74.850, 1.2 MiB/s, or the reason in parentheses.
[[nodiscard]] std::string display_cell(const FieldInfo& field, const Cell& cell);

}  // namespace peelf::monitoring
