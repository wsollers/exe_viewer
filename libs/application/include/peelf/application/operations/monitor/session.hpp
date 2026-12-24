#pragma once

#include <peelf/application/operations/monitor/catalog.hpp>
#include <peelf/application/operations/monitor/detail_fetcher.hpp>
#include <peelf/monitoring/history.hpp>
#include <peelf/monitoring/query.hpp>
#include <peelf/monitoring/process_sampler.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace viewer::monitor {

/// The state behind one dashboard: history, the shown moment, table query, selection, pin and
/// details. The terminal and desktop dashboards draw it and keep no process state themselves.
/// Not synchronized. Use it from the interface thread.
class MonitorSession {
public:
    MonitorSession(std::shared_ptr<peelf::IFrameSource> source, Layout layout,
                   std::chrono::nanoseconds interval = std::chrono::seconds{1},
                   peelf::monitoring::HistoryLimits retention = {});

    /// Moves waiting frames and details in. Returns whether anything visible changed.
    bool poll();

    [[nodiscard]] peelf::SourceStatus status() const { return source_->status(); }
    [[nodiscard]] std::optional<peelf::Error> problem() const;
    [[nodiscard]] const peelf::monitoring::History& history() const noexcept { return history_; }
    /// The held frame, otherwise the latest one. Null before the first.
    [[nodiscard]] peelf::monitoring::FrameRef shown() const noexcept;
    [[nodiscard]] std::uint64_t lost_frames() const noexcept { return lost_; }

    [[nodiscard]] std::chrono::nanoseconds interval() const noexcept { return interval_; }
    /// Samples at another interval from now on. Readings at different intervals do not form one
    /// series, so the history starts again.
    void set_interval(std::chrono::nanoseconds interval);
    /// How much history to keep. The newest frames stay.
    void set_retention(peelf::monitoring::HistoryLimits limits);

    /// Holding stops the display and never the collection.
    void hold(bool on);
    [[nodiscard]] bool held() const noexcept { return held_ != nullptr; }
    /// Holds a frame `steps` before or after the shown one, within the retained history.
    void step(std::ptrdiff_t steps);
    void show(std::size_t history_index);

    [[nodiscard]] const Layout& layout() const noexcept { return layout_; }
    /// Keeps the shown moment and the selection.
    void set_layout(Layout layout);
    [[nodiscard]] peelf::Result<void> set_filter(std::string_view text);
    [[nodiscard]] peelf::Result<void> set_sort(std::string field, bool descending);
    [[nodiscard]] peelf::Result<void> set_group(std::optional<std::string> field);
    void set_tree(bool on);

    /// Process rows of the shown frame for the layout's table query.
    [[nodiscard]] const peelf::Result<peelf::monitoring::QueryResult>& table();
    /// Any catalog query over the shown frame.
    [[nodiscard]] peelf::Result<peelf::monitoring::QueryResult> run(
        const peelf::monitoring::Query& query) const;

    void select(std::optional<peelf::InstanceInScope> instance);
    void move_selection(std::ptrdiff_t rows);
    [[nodiscard]] const std::optional<peelf::InstanceInScope>& selected() const noexcept {
        return selected_;
    }
    /// Position of the selection in `table`, if it is there.
    [[nodiscard]] std::optional<std::size_t> selected_row();

    /// Marks the shown frame as the start of a comparison.
    void pin();
    void unpin() noexcept { pin_.reset(); }
    [[nodiscard]] const std::optional<peelf::monitoring::Cursor>& pinned() const noexcept {
        return pin_;
    }
    /// An error when nothing is pinned or when the pinned frame has left the history.
    [[nodiscard]] peelf::Result<std::vector<peelf::monitoring::GrowthRow>> growth(
        std::string_view field, std::size_t limit) const;

    /// Processes that started or ended since the pinned moment.
    [[nodiscard]] peelf::Result<std::vector<peelf::monitoring::ChurnRow>> churn(
        std::size_t limit) const;

    /// Asks for one kind of detail about the selection. `detail` is empty until it arrives.
    void request_detail(peelf::DetailKind kind);
    [[nodiscard]] const std::optional<peelf::Result<peelf::ProcessDetail>>& detail() const noexcept {
        return detail_;
    }
    [[nodiscard]] std::optional<peelf::DetailKind> detail_kind() const noexcept { return wanted_; }

private:
    void subscribe();
    /// The pinned and the shown moment, or why they cannot be compared.
    [[nodiscard]] peelf::Result<peelf::monitoring::Cursor> compared() const;
    [[nodiscard]] peelf::Result<void> change_query(peelf::monitoring::Query query);

    std::shared_ptr<peelf::IFrameSource> source_;
    std::chrono::nanoseconds interval_;
    std::optional<peelf::Subscription> subscription_{};
    std::optional<peelf::Error> refused_{};
    peelf::monitoring::History history_{};
    peelf::monitoring::FrameRef held_{};
    std::uint64_t lost_{};
    Layout layout_;
    std::optional<peelf::Result<peelf::monitoring::QueryResult>> table_{};
    peelf::monitoring::FrameRef table_frame_{};
    std::optional<peelf::InstanceInScope> selected_{};
    std::optional<peelf::monitoring::Cursor> pin_{};
    std::optional<peelf::DetailKind> wanted_{};
    std::optional<peelf::Result<peelf::ProcessDetail>> detail_{};
    DetailFetcher fetcher_;
};

} // namespace viewer::monitor
