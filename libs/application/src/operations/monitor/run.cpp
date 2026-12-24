#include <peelf/application/operations/monitor/run.hpp>

#include <peelf/application/operations/monitor/detail_table.hpp>
#include <peelf/application/operations/monitor/problem.hpp>
#include <peelf/monitoring/history.hpp>
#include <peelf/storage/paths.hpp>

#include <algorithm>
#include <charconv>
#include <array>
#include <format>
#include <iostream>
#include <istream>
#include <ostream>
#include <thread>
#include <utility>

namespace viewer::monitor {
namespace {

using namespace peelf::monitoring;
using peelf::MetricGroup;
using peelf::IFrameSource;
using peelf::RecordingStatus;
using peelf::SampleFrame;
using peelf::SourceKind;
using peelf::Subscription;
using peelf::Result;

/// Mailboxes of an operation that wants every frame. A stream can deliver many at once after a
/// pause on the network. Frames beyond the mailbox are counted and reported.
constexpr std::size_t kMailbox = 4;
constexpr std::size_t kStreamMailbox = 64;

enum class End : std::uint8_t { Range, Source, Lost, Cancelled };

[[nodiscard]] std::uint64_t frame_time(const SampleFrame& frame) noexcept {
    return frame.counters.collection.end_ns;
}

[[nodiscard]] std::uint64_t nanoseconds(std::chrono::nanoseconds value) noexcept {
    return value.count() > 0 ? static_cast<std::uint64_t>(value.count()) : 0;
}

/// Takes the frames of a range out of any source, in order.
class FrameWalk {
public:
    [[nodiscard]] static Result<FrameWalk> start(IFrameSource& source, std::uint32_t groups,
                                                 const Range& range, std::stop_token stop) {
        const bool stream = source.status().kind == SourceKind::Stream;
        auto subscription = source.subscribe({.groups = groups, .interval = range.interval},
                                             stream ? kStreamMailbox : kMailbox);
        if (!subscription) {
            return std::unexpected(std::move(subscription.error()));
        }
        return FrameWalk{std::move(*subscription), range, std::move(stop)};
    }

    /// The next frame in the range, or null when `end` says why there is none.
    [[nodiscard]] std::optional<peelf::Delivery> next() {
        while (true) {
            if (range_.count && taken_ >= *range_.count) {
                return finish(End::Range);
            }
            auto delivery = receive();
            if (!delivery) {
                return std::nullopt;
            }
            const auto time = frame_time(*delivery->frame);
            first_ = first_.value_or(time);
            const auto offset = time - std::min(*first_, time);
            if (offset < nanoseconds(range_.from)) {
                continue;
            }
            started_ = started_.value_or(offset);
            if ((range_.to && offset >= nanoseconds(*range_.to)) ||
                (range_.duration && offset - *started_ >= nanoseconds(*range_.duration))) {
                return finish(End::Range);
            }
            ++taken_;
            return delivery;
        }
    }

    [[nodiscard]] End end() const noexcept { return end_; }
    [[nodiscard]] const std::string& why() const noexcept { return why_; }
    [[nodiscard]] std::uint64_t taken() const noexcept { return taken_; }
    /// Frames that this operation was too slow to receive.
    [[nodiscard]] std::uint64_t dropped() const noexcept { return dropped_; }
    [[nodiscard]] std::optional<std::uint64_t> first_time() const noexcept { return first_; }

private:
    FrameWalk(Subscription subscription, const Range& range, std::stop_token stop)
        : subscription_(std::move(subscription)), range_(range), stop_(std::move(stop)) {}

    [[nodiscard]] std::optional<peelf::Delivery> finish(End end, std::string why = {}) {
        end_ = end;
        why_ = std::move(why);
        return std::nullopt;
    }

    [[nodiscard]] std::optional<peelf::Delivery> receive() {
        // A failing source keeps trying, so give it several intervals before giving up.
        const auto patience =
            std::max<std::chrono::nanoseconds>(3 * range_.interval, std::chrono::seconds{2});
        const auto begin = std::chrono::steady_clock::now();
        while (true) {
            if (stop_.stop_requested()) {
                return finish(End::Cancelled, "Cancelled");
            }
            if (auto delivery = subscription_.try_next()) {
                dropped_ += delivery->coalesced;
                return delivery;
            }
            const auto error = subscription_.last_error();
            if (subscription_.finished()) {
                return error ? finish(End::Lost, problem_text(*error)) : finish(End::Source);
            }
            if (error && std::chrono::steady_clock::now() - begin > patience) {
                return finish(End::Lost, problem_text(*error));
            }
            std::this_thread::sleep_for(std::chrono::milliseconds{5});
        }
    }

    Subscription subscription_;
    Range range_;
    std::stop_token stop_;
    std::optional<std::uint64_t> first_{}, started_{};
    std::uint64_t taken_{}, dropped_{};
    End end_{End::Range};
    std::string why_{};
};

[[nodiscard]] const peelf::ProcessCounters* find_process(const SampleFrame& frame,
                                                         peelf::ProcessId pid) noexcept {
    const auto& rows = frame.counters.rows;
    const auto it = std::ranges::find(rows, pid, &peelf::ProcessCounters::pid);
    return it == rows.end() ? nullptr : &*it;
}

[[nodiscard]] Outcome fail(std::ostream& diagnostics, Outcome outcome, std::string_view message) {
    diagnostics << "Error: " << message << '\n';
    return outcome;
}

/// The outcome of a walk that ran until its range or source ended.
[[nodiscard]] Outcome conclude(const FrameWalk& walk, bool partial, std::ostream& diagnostics) {
    if (walk.dropped() > 0) {
        diagnostics << "Warning: " << walk.dropped() << " samples were lost on the way\n";
        partial = true;
    }
    switch (walk.end()) {
    case End::Cancelled:
        return Outcome::Cancelled;
    case End::Lost:
        diagnostics << "Error: " << walk.why() << '\n';
        return walk.taken() == 0 ? Outcome::Failed : Outcome::Partial;
    case End::Range:
    case End::Source:
        break;
    }
    if (walk.taken() == 0) {
        return fail(diagnostics, Outcome::Failed, "There are no samples in this range");
    }
    return partial ? Outcome::Partial : Outcome::Complete;
}

[[nodiscard]] std::string_view status_name(Outcome outcome) noexcept {
    switch (outcome) {
    case Outcome::Complete:
        return "complete";
    case Outcome::Partial:
        return "partial";
    case Outcome::Cancelled:
        return "cancelled";
    case Outcome::InvalidQuery:
    case Outcome::Failed:
        break;
    }
    return "failed";
}

} // namespace

Result<std::shared_ptr<IFrameSource>> open_source(const SourceChoice& choice) {
    if (const auto* recorded = std::get_if<RecordedSource>(&choice)) {
        auto recording = peelf::ProcessRecording::load(recorded->path);
        if (!recording) {
            return std::unexpected(std::move(recording.error()));
        }
        return std::make_shared<ReplaySource>(
            std::move(*recording), peelf::storage::path_label(recorded->path.filename()).text, recorded->pace);
    }
    if (std::holds_alternative<StandardInputSource>(choice)) {
        return std::make_shared<StreamSource>(StandardInput{}, "standard input");
    }
    return std::make_shared<peelf::ProcessSampler>();
}

Result<std::chrono::nanoseconds> parse_duration(std::string_view text) {
    std::int64_t value = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    const std::string_view unit{end, text.data() + text.size()};
    constexpr auto kUnits = std::to_array<std::pair<std::string_view, std::int64_t>>(
        {{"ms", 1}, {"s", 1'000}, {"m", 60'000}, {"h", 3'600'000}});
    const auto scale =
        std::ranges::find(kUnits, unit, &std::pair<std::string_view, std::int64_t>::first);
    if (error != std::errc{} || scale == kUnits.end() || value < 0 || value > 1'000'000) {
        return peelf::make_error("A time looks like 500ms, 90s, 5m or 1h");
    }
    return std::chrono::milliseconds{value * scale->second};
}

Outcome run_snapshot(IFrameSource& source, const QueryOutput& output, const Range& range,
                     std::ostream& out, std::ostream& diagnostics, std::stop_token stop) {
    if (const auto valid = validate(output.query); !valid) {
        return fail(diagnostics, Outcome::InvalidQuery, problem_text(valid.error()));
    }
    auto walk = FrameWalk::start(source, required_groups(output.query), range, std::move(stop));
    if (!walk) {
        return fail(diagnostics, Outcome::Failed, problem_text(walk.error()));
    }
    const bool finite = source.status().kind != SourceKind::Live;
    FrameRef frame;
    while (auto next = walk->next()) {
        const bool baseline = frame != nullptr;
        frame = std::move(next->frame);
        if (!finite && (baseline || !needs_second_frame(output.query))) {
            break;
        }
    }
    if (!frame || walk->end() == End::Cancelled) {
        return conclude(*walk, false, diagnostics);
    }
    const auto result = run_query(*frame, output.query);
    if (!result) {
        return fail(diagnostics, Outcome::Failed, problem_text(result.error()));
    }
    out << format_result(*frame, *result, output.format) << std::flush;
    if (!out) {
        return fail(diagnostics, Outcome::Failed, "The output could not be written");
    }
    if (walk->end() == End::Lost) {
        return conclude(*walk, true, diagnostics);
    }
    // A result cut only by the limit of the request is complete.
    return result->incomplete ? Outcome::Partial : Outcome::Complete;
}

Outcome run_series(IFrameSource& source, const QueryOutput& output, const Range& range,
                   std::ostream& out, std::ostream& diagnostics, std::stop_token stop) {
    if (const auto valid = validate(output.query); !valid) {
        return fail(diagnostics, Outcome::InvalidQuery, problem_text(valid.error()));
    }
    auto walk = FrameWalk::start(source, required_groups(output.query), range, std::move(stop));
    if (!walk) {
        return fail(diagnostics, Outcome::Failed, problem_text(walk.error()));
    }
    bool partial = false;
    out << (output.format == OutputFormat::Json ? "[" : "");
    while (const auto delivery = walk->next()) {
        const auto& frame = delivery->frame;
        const auto result = run_query(*frame, output.query);
        if (!result) {
            return fail(diagnostics, Outcome::Failed, problem_text(result.error()));
        }
        partial = partial || result->incomplete || frame->missed_before > 0;
        const bool first = walk->taken() == 1;
        if (output.format == OutputFormat::Text) {
            out << (first ? "" : "\n")
                << std::format("Sample {} at {:.3f} s\n", frame->sequence,
                               static_cast<double>(frame_time(*frame) - *walk->first_time()) / 1e9);
        } else if (output.format == OutputFormat::Json) {
            out << (first ? "\n" : ",\n");
        }
        out << format_result(*frame, *result, output.format,
                             first || output.format == OutputFormat::Text)
            << std::flush;
        if (!out) {
            return fail(diagnostics, Outcome::Failed, "The output could not be written");
        }
    }
    const auto outcome = conclude(*walk, partial, diagnostics);
    if (output.format == OutputFormat::Json) {
        out << "]\n";
    } else if (output.format == OutputFormat::Ndjson) {
        out << std::format("{{\"type\":\"status\",\"status\":\"{}\",\"frames\":\"{}\"}}\n",
                           status_name(outcome), walk->taken());
    }
    out << std::flush;
    return out ? outcome : fail(diagnostics, Outcome::Failed, "The output could not be written");
}

Outcome run_summary(IFrameSource& source, const std::vector<std::string>& fields,
                    std::optional<peelf::ProcessId> pid, OutputFormat format, const Range& range,
                    std::ostream& out, std::ostream& diagnostics, std::stop_token stop) {
    Query query{.scope = pid ? FieldScope::Process : FieldScope::Host, .fields = fields};
    if (pid) {
        query.where.push_back({.field = "pid", .operand = std::to_string(*pid)});
    }
    if (const auto valid = validate(query); !valid) {
        return fail(diagnostics, Outcome::InvalidQuery, problem_text(valid.error()));
    }
    auto walk = FrameWalk::start(source, required_groups(query), range, std::move(stop));
    if (!walk) {
        return fail(diagnostics, Outcome::Failed, problem_text(walk.error()));
    }
    History history{{.max_frames = 100'000, .max_bytes = std::size_t{1} << 30u}};
    std::optional<peelf::InstanceInScope> instance;
    bool partial = false;
    while (auto delivery = walk->next()) {
        auto& frame = delivery->frame;
        if (pid && !instance) {
            const auto* row = find_process(*frame, *pid);
            if (row != nullptr && row->creation) {
                instance = peelf::InstanceInScope{*pid, *row->creation};
            }
        }
        const auto shown = run_query(*frame, query);
        partial = partial || frame->missed_before > 0 || !shown || shown->incomplete;
        history.push(std::move(frame));
    }
    if (walk->end() == End::Cancelled || history.size() == 0) {
        return conclude(*walk, partial, diagnostics);
    }
    if (pid && !instance) {
        return fail(diagnostics, Outcome::Failed,
                    std::format("No process with PID {} was seen in this range", *pid));
    }
    constexpr std::array<std::string_view, 7> kColumns{"field",      "minimum",    "mean", "maximum",
                                                       "covered_ns", "missing_ns", "samples"};
    const auto show = [](const std::optional<double>& value) {
        return value ? std::format("{:.3f}", *value) : std::string{"unknown"};
    };
    std::vector<std::vector<std::string>> rows;
    for (const auto& field : fields) {
        const auto summary = history.summarize(field, frame_time(*history.oldest()),
                                               frame_time(*history.latest()) + 1, instance);
        if (!summary) {
            return fail(diagnostics, Outcome::InvalidQuery, problem_text(summary.error()));
        }
        rows.push_back({field, show(summary->minimum), show(summary->mean), show(summary->maximum),
                        std::to_string(summary->covered.count()),
                        std::to_string(summary->missing.count()),
                        std::to_string(summary->samples)});
    }
    out << format_table(kColumns, rows, format) << std::flush;
    if (!out) {
        return fail(diagnostics, Outcome::Failed, "The output could not be written");
    }
    return conclude(*walk, partial || history.evicted() > 0, diagnostics);
}

Outcome run_record(IFrameSource& source, const RecordTarget& target, const Range& range,
                   std::ostream& diagnostics, std::stop_token stop) {
    std::error_code ignored;
    if (!target.overwrite && std::filesystem::exists(target.path, ignored)) {
        return fail(diagnostics, Outcome::Failed,
                    "The recording exists already. Choose another name or allow overwriting.");
    }
    auto writer = peelf::RecordingWriter::create(
        target.path, target.options,
        target.overwrite ? peelf::storage::Publish::replace_existing
                         : peelf::storage::Publish::create_new);
    if (!writer) {
        return fail(diagnostics, Outcome::Failed, problem_text(writer.error()));
    }
    auto walk = FrameWalk::start(source, peelf::kAllMetricGroups, range, std::move(stop));
    if (!walk) {
        return fail(diagnostics, Outcome::Failed, problem_text(walk.error()));
    }
    std::string note;
    while (const auto delivery = walk->next()) {
        if (walk->dropped() > 0) {
            note = "Samples were lost because writing was too slow";
            break;
        }
        const auto written = writer->append(*delivery);
        if (!written) {
            return fail(diagnostics, Outcome::Failed, problem_text(written.error()));
        }
        if (!*written) {
            note = "The size limit was reached";
            break;
        }
    }
    if (note.empty() && walk->end() == End::Lost) {
        note = walk->why();
    }
    if (writer->frames() == 0) {
        return conclude(*walk, true, diagnostics);
    }
    // Without a planned end, stopping is how a person finishes a recording.
    const bool open_ended = !range.count && !range.duration && !range.to;
    const bool cancelled = note.empty() && walk->end() == End::Cancelled && !open_ended;
    if (cancelled) {
        note = "Stopped before the planned end";
    }
    const auto saved = writer->commit(
        {note.empty() ? RecordingStatus::Complete : RecordingStatus::Partial, note});
    if (!saved) {
        return fail(diagnostics, Outcome::Failed, problem_text(saved.error()));
    }
    diagnostics << "Recorded " << writer->frames() << " samples to "
                << peelf::storage::path_label(target.path).text << '\n';
    if (!note.empty()) {
        diagnostics << "Warning: " << printable(note) << '\n';
    }
    return cancelled        ? Outcome::Cancelled
           : !note.empty() ? Outcome::Partial
                           : Outcome::Complete;
}

Outcome run_stream(IFrameSource& source, const peelf::RecordingOptions& options, const Range& range,
                   std::ostream& out, std::ostream& diagnostics, std::stop_token stop) {
    auto walk = FrameWalk::start(source, peelf::kAllMetricGroups, range, std::move(stop));
    if (!walk) {
        return fail(diagnostics, Outcome::Failed, problem_text(walk.error()));
    }
    std::optional<peelf::SampleEncoder> encoder;
    while (const auto delivery = walk->next()) {
        Result<std::string> text{std::string{}};
        if (!encoder) {
            encoder.emplace(delivery->frame->interval, options);
            text = encoder->header();
        }
        if (text) {
            const auto record = encoder->frame(*delivery);
            text = record ? Result<std::string>{*text + *record} : std::unexpected(record.error());
        }
        if (!text) {
            return fail(diagnostics, Outcome::Failed, problem_text(text.error()));
        }
        out << *text << std::flush;
        if (!out) {
            return fail(diagnostics, Outcome::Failed, "The receiver is gone");
        }
    }
    const bool complete = walk->end() != End::Lost && walk->dropped() == 0;
    if (encoder) {
        out << encoder->finish(
                   {complete ? RecordingStatus::Complete : RecordingStatus::Partial, walk->why()})
            << std::flush;
    }
    return conclude(*walk, false, diagnostics);
}

Outcome run_detail(IFrameSource& source, peelf::ProcessId pid, peelf::DetailKind kind,
                   OutputFormat format, std::ostream& out, std::ostream& diagnostics,
                   std::stop_token stop) {
    auto walk = FrameWalk::start(source, peelf::metric_mask(MetricGroup::Identity), {.count = 1}, stop);
    if (!walk) {
        return fail(diagnostics, Outcome::Failed, problem_text(walk.error()));
    }
    const auto delivery = walk->next();
    if (!delivery) {
        return conclude(*walk, false, diagnostics);
    }
    const auto& frame = *delivery->frame;
    const auto* row = find_process(frame, pid);
    if (row == nullptr || !row->creation) {
        return fail(diagnostics, Outcome::Failed,
                    row == nullptr
                        ? std::format("No process with PID {}", pid)
                        : std::format("Process {} could not be identified", pid));
    }
    const auto detail =
        source.detail({.target = {frame.counters.scope, {pid, *row->creation}},
                       .kind = kind,
                       .deadline = std::chrono::steady_clock::now() + peelf::kLongestDetail},
                      stop);
    if (stop.stop_requested()) {
        return Outcome::Cancelled;
    }
    const auto table = make_detail_table(detail);
    if (!detail) {
        return fail(diagnostics, Outcome::Failed, problem_text(detail.error()));
    }
    if (!table.columns.empty()) {
        out << format_table(table.columns, table.rows, format) << std::flush;
        if (!out) {
            return fail(diagnostics, Outcome::Failed, "The output could not be written");
        }
    }
    if (const auto missing = missing_text(table); !missing.empty()) {
        diagnostics << "Warning: " << missing << '\n';
        return Outcome::Partial;
    }
    return Outcome::Complete;
}

} // namespace viewer::monitor
