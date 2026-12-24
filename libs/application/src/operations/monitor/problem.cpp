#include <peelf/application/operations/monitor/problem.hpp>

#include <peelf/monitoring/query.hpp>

#include <algorithm>
#include <array>
#include <string_view>
#include <utility>

namespace viewer::monitor {

std::string problem_text(const peelf::Error& error) {
    constexpr std::string_view kPrefix = "process.";
    constexpr auto kSentences = std::to_array<std::pair<std::string_view, std::string_view>>({
        {"cancelled", "The request was cancelled or ran out of time"},
        {"clock_unavailable", "The system clock could not be read"},
        {"closed", "The source has ended"},
        {"denied", "The system denied access"},
        {"detail_busy", "Other details are still being read. Try again in a moment."},
        {"detail_failed", "The details could not be read"},
        {"detail_launch_failed",
         "The details could not be read, because no thread could be started"},
        {"duplicate_pid", "A PID was given twice"},
        {"empty_recording", "No sample was recorded, so there is nothing to save"},
        {"enumeration_failed", "The process list could not be read"},
        {"instance_changed",
         "That process has ended, and its PID may belong to another one now"},
        {"invalid_interval", "The interval is not valid"},
        {"invalid_limit", "The row limit is not valid"},
        {"invalid_position", "The recording has no sample at that position"},
        {"invalid_recording", "This is not a recording, or it is damaged"},
        {"invalid_request", "The interval, row limit or queue length is out of range"},
        {"no_frame", "There is no sample to record"},
        {"not_captured", "A recording or stream does not contain these details"},
        {"proc_unavailable", "The /proc file system is not available"},
        {"publisher_failed", "Sampling stopped unexpectedly"},
        {"recording_closed", "The recording is closed"},
        {"recording_limit", "The size limit was reached"},
        {"recording_partial", "The recording stopped early"},
        {"recording_truncated", "The recording was cut off"},
        {"recording_version", "The recording was made by another version of this program"},
        {"source_capped", "A limit was reached before everything was read"},
        {"stream_cut", "The stream ended in the middle of a sample"},
        {"stream_ended", "The stream ended without a final status"},
        {"stream_failed", "The stream could not be read"},
        {"subscription_unavailable", "Sampling has ended or has too many readers"},
        {"unavailable", "The process could not be read"},
        {"unsupported", "This system does not provide it"},
    });
    const std::string_view text{error.message};
    if (text.starts_with(kPrefix)) {
        const auto it = std::ranges::find(kSentences, text.substr(kPrefix.size()),
                                          &std::pair<std::string_view, std::string_view>::first);
        if (it != kSentences.end()) {
            return std::string{it->second};
        }
    }
    return peelf::monitoring::printable(text);
}

} // namespace viewer::monitor
