#include <peelf/monitoring/history.hpp>

#include "../query/access.hpp"

#include <algorithm>
#include <format>
#include <limits>
#include <map>
#include <string>
#include <utility>

namespace peelf::monitoring {
namespace {

constexpr auto kLongestSpan = static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());

/// Heap bytes only. Short strings live inside the object that owns them.
[[nodiscard]] std::size_t heap_bytes(const std::string& text) noexcept {
    return text.capacity() > std::string{}.capacity() ? text.capacity() + 1 : 0;
}

template <typename T> [[nodiscard]] std::size_t heap_bytes(const std::vector<T>& items) noexcept {
    return items.capacity() * sizeof(T);
}

[[nodiscard]] std::size_t heap_bytes(const IdentityScope& scope) noexcept {
    if (const auto* host = std::get_if<HostScope>(&scope)) {
        return heap_bytes(host->host_id) + heap_bytes(host->boot_id);
    }
    const auto* capture = std::get_if<CaptureScope>(&scope);
    return capture ? heap_bytes(capture->capture_id) : 0;
}

[[nodiscard]] std::size_t counter_bytes(const CounterFrame& frame) noexcept {
    auto bytes = heap_bytes(frame.scope) + heap_bytes(frame.rows) +
                 heap_bytes(frame.labels);
    for (const auto& row : frame.rows) {
        bytes += heap_bytes(row.name);
    }
    for (const auto& label : frame.labels) {
        bytes += heap_bytes(label);
    }
    if (frame.host) {
        bytes += heap_bytes(frame.host->cores) + heap_bytes(frame.host->devices) +
                 heap_bytes(frame.host->interfaces) + heap_bytes(frame.host->filesystems);
        for (const auto& device : frame.host->devices) {
            bytes += heap_bytes(device.name);
        }
        for (const auto& link : frame.host->interfaces) {
            bytes += heap_bytes(link.name);
        }
        for (const auto& volume : frame.host->filesystems) {
            bytes += heap_bytes(volume.name) + heap_bytes(volume.type);
        }
    }
    return bytes;
}

[[nodiscard]] std::uint64_t time_of(const SampleFrame& frame) noexcept {
    return frame.counters.collection.end_ns;
}

[[nodiscard]] std::uint64_t interval_of(const SampleFrame& frame) noexcept {
    return static_cast<std::uint64_t>(std::max<std::int64_t>(frame.interval.count(), 0));
}

[[nodiscard]] std::uint64_t later(std::uint64_t time, std::uint64_t span) noexcept {
    return span > std::numeric_limits<std::uint64_t>::max() - time
               ? std::numeric_limits<std::uint64_t>::max()
               : time + span;
}

/// More than one and a half intervals means that at least one expected reading is absent.
[[nodiscard]] bool has_gap(const SampleFrame& before, const SampleFrame& after) noexcept {
    const auto interval = interval_of(after);
    return after.missed_before != 0 ||
           time_of(after) > later(time_of(before), later(interval, interval / 2));
}

struct Window {
    std::uint64_t begin{};
    std::uint64_t end{};
};

[[nodiscard]] std::uint64_t host_time(const SampleFrame& frame) noexcept {
    return frame.counters.host ? frame.counters.host->read.end_ns : 0;
}

/// Reads one numeric field of one row, or of the host, from successive frames.
class Track {
  public:
    [[nodiscard]] static Result<Track> open(std::string_view name,
                                            const std::optional<InstanceInScope>& instance) {
        const auto scope = instance ? FieldScope::Process : FieldScope::Host;
        const auto field = detail::resolve_field(name, scope);
        if (!field) {
            return std::unexpected(field.error());
        }
        if ((*field)->type == ValueType::Text) {
            return make_error(std::format("{} is text and has no numeric history", name));
        }
        return Track{**field, instance};
    }

    [[nodiscard]] const FieldInfo& field() const noexcept { return *field_; }

    [[nodiscard]] SeriesPoint read(const SampleFrame& frame) {
        const auto measure = find(frame);
        divisor_ = measure.divisor;
        SeriesPoint point{.time_ns = time_of(frame), .reason = measure.reason};
        if (measure.known) {
            const detail::Table table{frame, field_->scope};
            point.value = detail::to_double(measure, table.scale(detail::id_of(*field_)));
        }
        return point;
    }

    /// The time that the rate last read was measured over. A process rate carries its length. A
    /// host share divides by processor time, so its baseline is the frame before it.
    [[nodiscard]] Window rate_window(const SampleFrame& frame,
                                     const SampleFrame* previous) const noexcept {
        if (instance_) {
            return {read_end_ - std::min(divisor_, read_end_), read_end_};
        }
        const auto interval = interval_of(frame);
        const auto end = host_time(frame);
        const auto baseline = previous ? host_time(*previous) : 0;
        // Rates are never derived across more than 2.5 intervals.
        const bool usable = baseline != 0 && baseline <= end &&
                            end <= later(baseline, later(later(interval, interval), interval / 2));
        return {usable ? baseline : end - std::min(interval, end), end};
    }

  private:
    Track(const FieldInfo& field, const std::optional<InstanceInScope>& instance) noexcept
        : field_(&field), instance_(instance) {}

    [[nodiscard]] detail::Measure find(const SampleFrame& frame) {
        const detail::Table table{frame, field_->scope};
        const auto id = detail::id_of(*field_);
        if (!instance_) {
            return table.measure(id, 0);
        }
        const auto& rows = frame.counters.rows;
        const auto key = std::pair{instance_->pid, std::optional{instance_->creation}};
        const auto it = std::ranges::lower_bound(rows, key, {}, [](const ProcessCounters& row) {
            return std::pair{row.pid, row.creation};
        });
        if (it != rows.end() && it->pid == key.first && it->creation == key.second) {
            seen_ = true;
            read_end_ = it->read.end_ns;
            return table.measure(id, static_cast<std::size_t>(it - rows.begin()));
        }
        // A capped list proves neither that the process ended nor that it had not started.
        return detail::Measure::missing(frame.counters.rows_capped ? ReadingReason::SourceCapped
                                        : seen_                     ? ReadingReason::Exited
                                                                    : ReadingReason::NotCaptured);
    }

    const FieldInfo* field_;
    std::optional<InstanceInScope> instance_;
    std::uint64_t divisor_{1};
    std::uint64_t read_end_{};
    bool seen_{};
};

using ValueMap = std::map<InstanceInScope, std::pair<std::uint64_t, std::string_view>>;

[[nodiscard]] ValueMap complete_values(const SampleFrame& frame, const FieldInfo& field) {
    ValueMap values;
    const detail::Table table{frame, FieldScope::Process};
    for (std::size_t i = 0; i < table.size(); ++i) {
        const auto& row = frame.counters.rows[i];
        const auto instance = table.instance(i);
        const auto measure = table.measure(detail::id_of(field), i);
        // The difference of two lower bounds is not a change.
        if (instance && row.lifecycle == Lifecycle::Running &&
            measure.availability == CaptureAvailability::Complete) {
            values.emplace(*instance, std::pair{measure.amount, std::string_view{row.name}});
        }
    }
    return values;
}

/// after - before, or nothing when it does not fit in 64 signed bits.
[[nodiscard]] std::optional<std::int64_t> signed_change(std::uint64_t before,
                                                        std::uint64_t after) noexcept {
    const auto size = after >= before ? after - before : before - after;
    if (size > kLongestSpan) {
        return std::nullopt;
    }
    const auto change = static_cast<std::int64_t>(size);
    return after >= before ? change : -change;
}

} // namespace

std::size_t frame_bytes(const SampleFrame& frame) noexcept {
    return sizeof(SampleFrame) + counter_bytes(frame.counters) + heap_bytes(frame.rates) +
           heap_bytes(frame.host_rates.cores) + heap_bytes(frame.host_rates.devices) +
           heap_bytes(frame.host_rates.interfaces);
}

void History::push(FrameRef frame) {
    if (!frame || frame->rates.size() != frame->counters.rows.size()) {
        return;
    }
    if (!frames_.empty()) {
        const auto& last = *frames_.back();
        // Times and cursors of another source, or of an earlier point after a seek, do not
        // continue this line of frames.
        if (frame->sequence <= last.sequence || frame->generation < last.generation ||
            time_of(*frame) < time_of(last) || frame->counters.scope != last.counters.scope) {
            evicted_ += frames_.size();
            clear();
        }
    }
    bytes_ += frame_bytes(*frame);
    frames_.push_back(std::move(frame));
    // The newest frame stays even when it alone exceeds the byte limit. Its consumer is
    // showing it, so dropping it here would free nothing and leave no history at all.
    while (frames_.size() > limits_.max_frames ||
           (bytes_ > limits_.max_bytes && frames_.size() > 1)) {
        bytes_ -= frame_bytes(*frames_.front());
        frames_.pop_front();
        ++evicted_;
    }
}

void History::clear() noexcept {
    frames_.clear();
    bytes_ = 0;
}

FrameRef History::latest() const noexcept { return frames_.empty() ? nullptr : frames_.back(); }

FrameRef History::oldest() const noexcept { return at(0); }

FrameRef History::at(std::size_t index) const noexcept {
    return index < frames_.size() ? frames_[index] : nullptr;
}

FrameRef History::find(Cursor cursor) const noexcept {
    const auto it = std::ranges::lower_bound(frames_, cursor.sequence, {},
                                             [](const FrameRef& frame) { return frame->sequence; });
    return it != frames_.end() && Cursor{(*it)->generation, (*it)->sequence} == cursor ? *it
                                                                                       : nullptr;
}

Result<std::vector<SeriesPoint>>
History::series(std::string_view field, const std::optional<InstanceInScope>& instance) const {
    auto track = Track::open(field, instance);
    if (!track) {
        return std::unexpected(track.error());
    }
    std::vector<SeriesPoint> points;
    points.reserve(frames_.size());
    const SampleFrame* previous = nullptr;
    for (const auto& frame : frames_) {
        if (previous && has_gap(*previous, *frame)) {
            // An empty point between the two readings keeps a plot from joining them.
            const auto begin = time_of(*previous);
            const auto middle = begin + (time_of(*frame) - begin) / 2;
            points.push_back({.time_ns = std::min(later(begin, interval_of(*frame)), middle),
                              .reason = ReadingReason::MissingInterval});
        }
        points.push_back(track->read(*frame));
        previous = frame.get();
    }
    return points;
}

Result<RangeSummary> History::summarize(std::string_view field, std::uint64_t begin_ns,
                                        std::uint64_t end_ns,
                                        const std::optional<InstanceInScope>& instance) const {
    if (begin_ns >= end_ns || end_ns - begin_ns > kLongestSpan) {
        return make_error("The time range must end after it begins");
    }
    auto track = Track::open(field, instance);
    if (!track) {
        return std::unexpected(track.error());
    }
    RangeSummary summary;
    std::uint64_t covered = 0;
    auto free_from = begin_ns; // No moment counts twice, whatever the source claims.
    double mean = 0.0;
    for (std::size_t i = 0; i < frames_.size(); ++i) {
        const auto& frame = *frames_[i];
        const auto point = track->read(frame);
        if (!point.value) {
            continue;
        }
        // A rate describes the time before its reading. A level holds until the next reading,
        // or for one interval when the next one is absent.
        Window window{point.time_ns, point.time_ns};
        if (track->field().needs_rate) {
            window = track->rate_window(frame, i == 0 ? nullptr : frames_[i - 1].get());
        } else {
            const auto* next = i + 1 < frames_.size() ? frames_[i + 1].get() : nullptr;
            window.end = later(point.time_ns, interval_of(frame));
            if (next) {
                window.end =
                    has_gap(frame, *next) ? std::min(window.end, time_of(*next)) : time_of(*next);
            }
        }
        window.begin = std::max(window.begin, free_from);
        window.end = std::min(window.end, end_ns);
        if (window.begin >= window.end) {
            continue;
        }
        const auto span = window.end - window.begin;
        free_from = window.end;
        covered += span;
        ++summary.samples;
        const auto value = *point.value;
        summary.minimum = std::min(summary.minimum.value_or(value), value);
        summary.maximum = std::max(summary.maximum.value_or(value), value);
        mean += (value - mean) * (static_cast<double>(span) / static_cast<double>(covered));
    }
    if (summary.samples != 0) {
        summary.mean = mean;
    }
    summary.covered = std::chrono::nanoseconds{static_cast<std::int64_t>(covered)};
    summary.missing =
        std::chrono::nanoseconds{static_cast<std::int64_t>(end_ns - begin_ns - covered)};
    return summary;
}

Result<std::vector<GrowthRow>> History::growth(std::string_view field, Cursor before, Cursor after,
                                               std::size_t limit) const {
    const auto info = detail::resolve_field(field, FieldScope::Process);
    if (!info) {
        return std::unexpected(info.error());
    }
    if ((*info)->type != ValueType::Unsigned || !(*info)->additive) {
        return make_error(std::format("{} is not an amount, so it has no growth", field));
    }
    if (limit == 0) {
        return make_error("The limit must be at least 1");
    }
    const auto first = find(before);
    const auto second = find(after);
    if (!first || !second) {
        const auto lost = first ? after : before;
        return make_error(std::format("Frame {} of generation {} is no longer in the history",
                                      lost.sequence, lost.generation));
    }
    const auto old_values = complete_values(*first, **info);
    std::vector<GrowthRow> rows;
    for (const auto& [instance, now] : complete_values(*second, **info)) {
        const auto old = old_values.find(instance);
        if (old == old_values.end()) {
            continue;
        }
        if (const auto change = signed_change(old->second.first, now.first)) {
            rows.push_back(
                {instance, std::string{now.second}, *change, old->second.first, now.first});
        }
    }
    std::ranges::stable_sort(rows, std::ranges::greater{}, [](const GrowthRow& row) {
        return row.change < 0 ? -row.change : row.change;
    });
    rows.resize(std::min(rows.size(), limit));
    return rows;
}

Result<std::vector<ChurnRow>> History::churn(Cursor before, Cursor after,
                                             std::size_t limit) const {
    const auto first = find(before);
    const auto second = find(after);
    if (!first || !second) {
        return make_error("The compared moment is no longer in the history");
    }
    if (first->counters.rows_capped || second->counters.rows_capped) {
        return make_error("The process list was not complete, so changes are unknown");
    }
    const auto running = [](const SampleFrame& frame) {
        std::map<InstanceInScope, std::string_view> out;
        const detail::Table table{frame, FieldScope::Process};
        for (std::size_t i = 0; i < table.size(); ++i) {
            const auto& row = frame.counters.rows[i];
            if (const auto instance = table.instance(i);
                instance && row.lifecycle == Lifecycle::Running) {
                out.emplace(*instance, row.name);
            }
        }
        return out;
    };
    const auto old_rows = running(*first);
    const auto new_rows = running(*second);
    std::vector<ChurnRow> out;
    for (const auto& [instance, name] : new_rows) {
        if (!old_rows.contains(instance)) {
            out.push_back({instance, std::string{name}, true});
        }
    }
    for (const auto& [instance, name] : old_rows) {
        if (!new_rows.contains(instance)) {
            out.push_back({instance, std::string{name}, false});
        }
    }
    std::ranges::stable_sort(out, {}, &ChurnRow::instance);
    out.resize(std::min(out.size(), limit));
    return out;
}

} // namespace peelf::monitoring
