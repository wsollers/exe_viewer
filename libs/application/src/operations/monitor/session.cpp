#include <peelf/application/operations/monitor/session.hpp>

#include <algorithm>
#include <utility>

namespace viewer::monitor {

using namespace peelf::monitoring;
using peelf::IFrameSource;

MonitorSession::MonitorSession(std::shared_ptr<IFrameSource> source, Layout layout,
                               std::chrono::nanoseconds interval, HistoryLimits retention)
    : source_(std::move(source)), interval_(interval), history_(retention),
      layout_(std::move(layout)), fetcher_(source_) {
    subscribe();
}

void MonitorSession::subscribe() {
    refused_.reset();
    subscription_.reset();
    auto subscription =
        source_->subscribe({.groups = peelf::kAllMetricGroups, .interval = interval_}, 4);
    if (subscription) {
        subscription_ = std::move(*subscription);
    } else {
        refused_ = std::move(subscription.error());
    }
}

void MonitorSession::set_interval(std::chrono::nanoseconds interval) {
    if (interval != std::exchange(interval_, interval)) {
        subscribe();
        history_.clear();
        held_.reset();
        pin_.reset();
    }
}

void MonitorSession::set_retention(HistoryLimits limits) {
    History kept{limits};
    for (std::size_t i = 0; i < history_.size(); ++i) {
        kept.push(history_.at(i));
    }
    history_ = std::move(kept);
}

bool MonitorSession::poll() {
    bool changed = false;
    while (subscription_) {
        auto delivery = subscription_->try_next();
        if (!delivery) {
            break;
        }
        lost_ += delivery->coalesced;
        history_.push(std::move(delivery->frame));
        changed = true;
    }
    while (auto detail = fetcher_.take()) {
        detail_ = std::move(detail->result);
        changed = true;
    }
    return changed;
}

std::optional<peelf::Error> MonitorSession::problem() const {
    return subscription_ ? subscription_->last_error() : refused_;
}

FrameRef MonitorSession::shown() const noexcept { return held_ ? held_ : history_.latest(); }

void MonitorSession::hold(bool on) { held_ = on ? shown() : nullptr; }

void MonitorSession::step(std::ptrdiff_t steps) {
    const auto frame = shown();
    if (!frame) {
        return;
    }
    std::ptrdiff_t index = 0;  // Where an evicted frame would be: before the oldest.
    for (std::size_t i = 0; i < history_.size(); ++i) {
        if (history_.at(i) == frame) {
            index = static_cast<std::ptrdiff_t>(i);
        }
    }
    const auto last = static_cast<std::ptrdiff_t>(history_.size()) - 1;
    held_ = history_.at(static_cast<std::size_t>(std::clamp(index + steps, std::ptrdiff_t{}, last)));
}

void MonitorSession::show(std::size_t history_index) {
    if (history_index < history_.size()) {
        held_ = history_.at(history_index);
    }
}

void MonitorSession::set_layout(Layout layout) {
    layout_ = std::move(layout);
    table_.reset();
}

peelf::Result<void> MonitorSession::change_query(Query query) {
    if (auto valid = validate(query); !valid) {
        return valid;
    }
    layout_.table = std::move(query);
    table_.reset();
    return {};
}

peelf::Result<void> MonitorSession::set_filter(std::string_view text) {
    auto where = parse_filter(text);
    if (!where) {
        return std::unexpected(std::move(where.error()));
    }
    auto query = layout_.table;
    query.where = std::move(*where);
    return change_query(std::move(query));
}

peelf::Result<void> MonitorSession::set_sort(std::string field, bool descending) {
    auto query = layout_.table;
    query.sort = {{std::move(field), descending}};
    return change_query(std::move(query));
}

peelf::Result<void> MonitorSession::set_group(std::optional<std::string> field) {
    auto query = layout_.table;
    query.group_by = std::move(field);
    if (query.group_by) {
        query.tree = false;
        // A group has no single PID, so only its key and sums can stay.
        const auto fits = [&](const std::string& name) {
            const auto* info = find_field(name, query.scope);
            return info != nullptr && (info->additive || name == *query.group_by);
        };
        std::erase_if(query.fields, [&](const auto& name) { return !fits(name); });
        std::erase_if(query.sort, [&](const auto& key) { return !fits(key.field); });
        if (!std::ranges::contains(query.fields, *query.group_by)) {
            query.fields.insert(query.fields.begin(), *query.group_by);
        }
    } else {
        query.fields = built_in_layouts().front().table.fields;
    }
    return change_query(std::move(query));
}

void MonitorSession::set_tree(bool on) {
    if (!on || !layout_.table.group_by) {
        layout_.table.tree = on;
        table_.reset();
    }
}

const peelf::Result<QueryResult>& MonitorSession::table() {
    if (const auto frame = shown(); !table_ || frame != table_frame_) {
        table_frame_ = frame;
        table_ = run(layout_.table);
    }
    return *table_;
}

peelf::Result<QueryResult> MonitorSession::run(const Query& query) const {
    const auto frame = shown();
    return frame ? run_query(*frame, query) : peelf::make_error("Waiting for the first sample");
}

void MonitorSession::select(std::optional<peelf::InstanceInScope> instance) {
    if (instance == selected_) {
        return;
    }
    selected_ = instance;
    fetcher_.clear();
    detail_.reset();
    if (wanted_) {
        request_detail(*wanted_);
    }
}

std::optional<std::size_t> MonitorSession::selected_row() {
    if (const auto& rows = table(); rows && selected_) {
        const auto it = std::ranges::find(rows->rows, selected_, &ResultRow::instance);
        if (it != rows->rows.end()) {
            return static_cast<std::size_t>(it - rows->rows.begin());
        }
    }
    return std::nullopt;
}

void MonitorSession::move_selection(std::ptrdiff_t rows) {
    const auto& result = table();
    if (!result || result->rows.empty()) {
        return;
    }
    const auto last = static_cast<std::ptrdiff_t>(result->rows.size()) - 1;
    const auto current = selected_row();
    // Without a selection the movement starts above the first row.
    auto index = (current ? static_cast<std::ptrdiff_t>(*current) : -1) + rows;
    index = std::clamp(index, std::ptrdiff_t{}, last);
    // Rows of unproven processes cannot be selected, so continue past them.
    const std::ptrdiff_t direction = rows < 0 ? -1 : 1;
    while (index >= 0 && index <= last &&
           !result->rows[static_cast<std::size_t>(index)].instance) {
        index += direction;
    }
    if (index >= 0 && index <= last) {
        select(result->rows[static_cast<std::size_t>(index)].instance);
    }
}

void MonitorSession::pin() {
    if (const auto frame = shown()) {
        pin_ = Cursor{frame->generation, frame->sequence};
    }
}

peelf::Result<Cursor> MonitorSession::compared() const {
    const auto frame = shown();
    if (!pin_ || !frame) {
        return peelf::make_error("Pin a moment first to compare with it");
    }
    if (!history_.find(*pin_)) {
        return peelf::make_error("The pinned moment has expired");
    }
    return Cursor{frame->generation, frame->sequence};
}

peelf::Result<std::vector<GrowthRow>> MonitorSession::growth(std::string_view field,
                                                             std::size_t limit) const {
    return compared().and_then(
        [&](Cursor now) { return history_.growth(field, *pin_, now, limit); });
}

peelf::Result<std::vector<ChurnRow>> MonitorSession::churn(std::size_t limit) const {
    return compared().and_then([&](Cursor now) { return history_.churn(*pin_, now, limit); });
}

void MonitorSession::request_detail(peelf::DetailKind kind) {
    wanted_ = kind;
    detail_.reset();
    fetcher_.clear();
    if (const auto frame = shown(); frame && selected_) {
        fetcher_.request({.target = {frame->counters.scope, *selected_}, .kind = kind});
    }
}

} // namespace viewer::monitor
