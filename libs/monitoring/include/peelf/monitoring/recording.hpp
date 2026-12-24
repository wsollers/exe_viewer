#pragma once
#include <peelf/monitoring/process_sampler.hpp>

namespace peelf {

/// Portable raw observations. A delivery gap always breaks replay continuity.
struct RecordedSample {
    std::uint64_t sequence{}, generation{}, missed_before{}, captured_unix_ms{};
    std::uint32_t requested_groups{};
    CounterFrame counters{};
};

class ProcessRecording {
public:
    explicit ProcessRecording(std::chrono::nanoseconds interval) : interval_(interval) {}
    [[nodiscard]] Result<void> append(const Delivery& delivery);
    [[nodiscard]] Result<void> save(const std::filesystem::path& path) const;
    [[nodiscard]] static Result<ProcessRecording> load(const std::filesystem::path& path);
    [[nodiscard]] std::size_t size() const noexcept { return samples_.size(); }
    [[nodiscard]] std::chrono::nanoseconds interval() const noexcept { return interval_; }
    [[nodiscard]] const RecordedSample& at(std::size_t index) const { return samples_.at(index); }
private:
    std::chrono::nanoseconds interval_;
    std::vector<RecordedSample> samples_{};
    std::size_t rows_{};
};

/// No collector, PID lookup, local clock or CPU count is available to this source.
class ProcessReplay {
public:
    explicit ProcessReplay(ProcessRecording recording) : recording_(std::move(recording)) {}
    [[nodiscard]] std::optional<Delivery> next();
    [[nodiscard]] bool seek(std::size_t index) noexcept;
private:
    ProcessRecording recording_;
    SampleHistory history_;
    std::size_t cursor_{};
};
} // namespace peelf
