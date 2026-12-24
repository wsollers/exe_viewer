#pragma once

#include <peelf/foundation/error.hpp>
#include <peelf/monitoring/query.hpp>

#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace viewer::monitor {

/// How a widget shows its data. Every widget also has a table, so none depends on graphics.
enum class WidgetKind : std::uint8_t {
    Trend,   ///< Host `metrics` over time, with the table of `query` below them.
    Rank,    ///< Rows of `query`, one of which can be selected.
    Growth,  ///< Change of the metric between the pinned and the shown frame.
    Churn,   ///< Processes that started or ended since the pinned frame.
    Detail,  ///< Rows of `detail` for the selected process.
};

struct Widget {
    std::string_view id;
    std::string_view title;
    WidgetKind kind;
    std::vector<std::string_view> metrics;  ///< The first one is what the widget is about.
    peelf::monitoring::Query query;
    peelf::DetailKind detail{};
};

[[nodiscard]] std::span<const Widget> widget_catalog();
[[nodiscard]] const Widget* find_widget(std::string_view id);

/// What a saved dashboard contains. Loading one only selects known widgets and fields.
struct Layout {
    std::string name{};
    std::vector<std::string> widgets{};
    peelf::monitoring::Query table{};  ///< Columns, filter, order and grouping of process rows.
    bool operator==(const Layout&) const = default;
};

[[nodiscard]] std::span<const Layout> built_in_layouts();
/// A built-in name such as `overview`.
[[nodiscard]] peelf::Result<Layout> find_layout(std::string_view name);
[[nodiscard]] std::string encode_layout(const Layout& layout);
/// Rejects unknown widgets, fields, combinations and versions.
[[nodiscard]] peelf::Result<Layout> decode_layout(std::string_view json);
/// Replaces an existing layout, and refuses to replace any other file.
[[nodiscard]] peelf::Result<void> save_layout(const Layout& layout,
                                              const std::filesystem::path& path);
[[nodiscard]] peelf::Result<Layout> load_layout(const std::filesystem::path& path);

/// Parses what a person types into a filter: predicates such as `rss_bytes>1000000`, a number
/// for a PID, or any other word for a part of the name. All parts must match.
[[nodiscard]] peelf::Result<std::vector<peelf::monitoring::Predicate>> parse_filter(
    std::string_view text);
/// The same predicates as text, to show and edit them.
[[nodiscard]] std::string filter_text(const std::vector<peelf::monitoring::Predicate>& where);

} // namespace viewer::monitor
