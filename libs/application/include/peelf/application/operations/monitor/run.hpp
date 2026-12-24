#pragma once

#include <peelf/foundation/error.hpp>
#include <peelf/monitoring/query.hpp>
#include <peelf/monitoring/recording.hpp>
#include <peelf/monitoring/sources.hpp>
#include <peelf/monitoring/process_sampler.hpp>

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <iosfwd>
#include <memory>
#include <optional>
#include <stop_token>
#include <string>
#include <variant>
#include <vector>

namespace viewer::monitor {

/// Where frames come from. No choice falls back to another one.
struct LocalSource {};
struct RecordedSource {
    std::filesystem::path path{};
    peelf::monitoring::ReplaySource::Pace pace{peelf::monitoring::ReplaySource::Pace::Immediate};
};
struct StandardInputSource {};  ///< Records written by `monitor --stream` on another machine.
using SourceChoice = std::variant<LocalSource, RecordedSource, StandardInputSource>;

[[nodiscard]] peelf::Result<std::shared_ptr<peelf::IFrameSource>> open_source(
    const SourceChoice& choice);

/// Process exit codes, shared by every command.
enum class Outcome : std::uint8_t {
    Complete = 0,
    InvalidQuery = 2,
    Partial = 3,
    Failed = 4,
    Cancelled = 130,
};

/// A time such as `500ms`, `90s`, `5m` or `1h`.
[[nodiscard]] peelf::Result<std::chrono::nanoseconds> parse_duration(std::string_view text);

/// How many frames an operation takes, and which. Times count from the first frame.
struct Range {
    std::chrono::nanoseconds interval{std::chrono::seconds{1}};
    std::optional<std::uint64_t> count{};
    std::optional<std::chrono::nanoseconds> duration{};
    std::chrono::nanoseconds from{};
    std::optional<std::chrono::nanoseconds> to{};  ///< Not included.
};

struct QueryOutput {
    peelf::monitoring::Query query{};
    peelf::monitoring::OutputFormat format{peelf::monitoring::OutputFormat::Text};
};

/// One frame. Rates need a baseline, so a query with rates waits for the second frame. A
/// recording or a stream that ends is answered with its last frame.
[[nodiscard]] Outcome run_snapshot(peelf::IFrameSource& source,
                                   const QueryOutput& output, const Range& range,
                                   std::ostream& out, std::ostream& diagnostics,
                                   std::stop_token stop);
/// One result per frame. NDJSON and streams end with a status line.
[[nodiscard]] Outcome run_series(peelf::IFrameSource& source,
                                 const QueryOutput& output, const Range& range, std::ostream& out,
                                 std::ostream& diagnostics, std::stop_token stop);
/// Minimum, mean and maximum of host fields, or of one process, over the range.
[[nodiscard]] Outcome run_summary(peelf::IFrameSource& source,
                                  const std::vector<std::string>& fields,
                                  std::optional<peelf::ProcessId> pid,
                                  peelf::monitoring::OutputFormat format, const Range& range,
                                  std::ostream& out, std::ostream& diagnostics,
                                  std::stop_token stop);

struct RecordTarget {
    std::filesystem::path path{};
    bool overwrite{};
    peelf::RecordingOptions options{};
};
/// A recording that stops at a limit or loses a frame is kept and marked as partial.
[[nodiscard]] Outcome run_record(peelf::IFrameSource& source,
                                 const RecordTarget& target, const Range& range,
                                 std::ostream& diagnostics, std::stop_token stop);
/// Writes the recording format as it goes, for another machine to read.
[[nodiscard]] Outcome run_stream(peelf::IFrameSource& source,
                                 const peelf::RecordingOptions& options,
                                 const Range& range, std::ostream& out, std::ostream& diagnostics,
                                 std::stop_token stop);
/// Details of the process that has this PID in the current frame.
[[nodiscard]] Outcome run_detail(peelf::IFrameSource& source, peelf::ProcessId pid,
                                 peelf::DetailKind kind, peelf::monitoring::OutputFormat format,
                                 std::ostream& out, std::ostream& diagnostics,
                                 std::stop_token stop);

} // namespace viewer::monitor
