#pragma once
#include <peelf/monitoring/process_sampler.hpp>
#include <peelf/storage/output.hpp>

#include <filesystem>
#include <string_view>

namespace peelf {

/// Portable raw observations. Rates are derived again on replay and never stored.
struct RecordedSample {
    std::uint64_t sequence{}, generation{};
    std::uint64_t missed_before{}; ///< Starts the source skipped. Live rates continue across them.
    std::uint64_t lost_before{};   ///< Frames the recorder did not receive. These break continuity.
    std::uint64_t captured_unix_ms{};
    std::uint32_t requested_groups{};
    CounterFrame counters{};
};

struct RecordingOptions {
    /// Accounts and the control groups and services named after them identify people. They are
    /// written as `redacted` unless asked for.
    bool include_owners{};
    std::uint64_t max_bytes{256u << 20u};
};

enum class RecordingStatus : std::uint8_t {
    Complete,  ///< Stopped on request.
    Partial,   ///< Stopped at a limit, a lost frame or a source failure. The note says which.
    Truncated, ///< No final record: the file was cut or the stream was lost.
};
struct RecordingEnd {
    RecordingStatus status{RecordingStatus::Complete};
    std::string note{};
};

/// Format `PEELF-SAMPLES/2`: a header, one length-prefixed record per frame and a final
/// status record. The same bytes serve as a file and as a stream between machines.
class SampleEncoder {
public:
    explicit SampleEncoder(std::chrono::nanoseconds interval, RecordingOptions options = {}) noexcept
        : interval_(interval), options_(options) {}
    [[nodiscard]] Result<std::string> header() const;
    /// Checks the frame and its place after the previous one.
    [[nodiscard]] Result<std::string> frame(const Delivery& delivery);
    [[nodiscard]] std::string finish(const RecordingEnd& end) const;
    [[nodiscard]] std::uint64_t frames() const noexcept { return frames_; }
private:
    std::chrono::nanoseconds interval_;
    RecordingOptions options_;
    std::uint64_t frames_{}, last_sequence_{};
};

/// Decodes from pieces of any size. Lengths and counts are checked before anything is
/// allocated. Another version fails with `process.recording_version`.
class SampleDecoder {
public:
    void feed(std::string_view bytes) { buffer_.append(bytes); }
    /// Empty when more bytes are needed or the end was read.
    [[nodiscard]] Result<std::optional<RecordedSample>> next();
    [[nodiscard]] const std::optional<RecordingEnd>& end() const noexcept { return end_; }
    [[nodiscard]] std::chrono::nanoseconds interval() const noexcept { return interval_; }
    /// True when a cut here would lose nothing but the final record.
    [[nodiscard]] bool at_boundary() const noexcept { return offset_ == buffer_.size(); }
private:
    std::string buffer_{};
    std::size_t offset_{};
    std::chrono::nanoseconds interval_{};
    std::uint64_t frames_{}, last_sequence_{};
    std::optional<RecordingEnd> end_{};
};

/// A recording in memory. It keeps the encoded records, so its size is the size of the file,
/// and decodes a frame when it is asked for.
class ProcessRecording {
public:
    explicit ProcessRecording(std::chrono::nanoseconds interval, RecordingOptions options = {})
        : encoder_(interval, options), options_(options), interval_(interval) {}
    [[nodiscard]] Result<void> append(const Delivery& delivery);
    void finish(RecordingEnd end) { end_ = std::move(end); }
    [[nodiscard]] Result<void> save(const std::filesystem::path& path,
                                    storage::Publish publish = storage::Publish::create_new) const;
    [[nodiscard]] static Result<ProcessRecording> load(const std::filesystem::path& path);
    [[nodiscard]] std::size_t size() const noexcept { return samples_.size(); }
    [[nodiscard]] std::chrono::nanoseconds interval() const noexcept { return interval_; }
    [[nodiscard]] RecordedSample at(std::size_t index) const;
    [[nodiscard]] const RecordingEnd& end() const noexcept { return end_; }
private:
    struct Span { std::size_t offset{}, size{}; };
    SampleEncoder encoder_;
    RecordingOptions options_;
    std::chrono::nanoseconds interval_;
    std::string data_{};
    std::vector<Span> samples_{};
    RecordingEnd end_{};
};

/// Writes a recording of any length to a sibling temporary file. The destination appears only
/// on `commit`, and an existing file survives every failure.
class RecordingWriter {
public:
    [[nodiscard]] static Result<RecordingWriter> create(
        const std::filesystem::path& destination, RecordingOptions options = {},
        storage::Publish publish = storage::Publish::create_new);
    /// Returns false once the size limit is reached. The commit then says Partial.
    [[nodiscard]] Result<bool> append(const Delivery& delivery);
    /// Ends the writer, whether or not the file could be published.
    [[nodiscard]] Result<void> commit(RecordingEnd end);
    [[nodiscard]] std::uint64_t frames() const noexcept { return encoder_ ? encoder_->frames() : 0; }
private:
    enum class State : std::uint8_t { Open, Full, Closed };
    RecordingWriter(storage::StagedOutput file, RecordingOptions options) noexcept
        : file_(std::move(file)), options_(options) {}
    [[nodiscard]] Result<void> write(std::string_view text);
    storage::StagedOutput file_;
    RecordingOptions options_;
    std::optional<SampleEncoder> encoder_{};
    std::uint64_t bytes_{};
    State state_{State::Open};
};

/// Turns raw observations back into frames with the live rate rules. Feed it in order.
class SampleBuilder {
public:
    [[nodiscard]] std::shared_ptr<const SampleFrame> build(RecordedSample sample,
                                                           std::chrono::nanoseconds interval);
    void reset() noexcept { history_.reset(); last_sequence_ = 0; }
private:
    SampleHistory history_{};
    std::uint64_t last_sequence_{};
};

/// No collector, PID lookup, local clock or CPU count is available to this source.
class ProcessReplay {
public:
    explicit ProcessReplay(ProcessRecording recording) : recording_(std::move(recording)) {}
    [[nodiscard]] std::optional<Delivery> next();
    [[nodiscard]] bool seek(std::size_t index) noexcept;
    [[nodiscard]] std::size_t size() const noexcept { return recording_.size(); }
    /// The index that `next` returns.
    [[nodiscard]] std::size_t position() const noexcept { return cursor_; }
    [[nodiscard]] const RecordingEnd& end() const noexcept { return recording_.end(); }
private:
    ProcessRecording recording_;
    SampleBuilder builder_{};
    std::size_t cursor_{};
};
} // namespace peelf
