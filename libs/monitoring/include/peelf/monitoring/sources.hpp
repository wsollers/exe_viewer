#pragma once
#include <peelf/monitoring/recording.hpp>

#include <iosfwd>

namespace peelf::monitoring {

/// A recording behind the live calls. It holds no observer, so it cannot query this machine.
class ReplaySource final : public IFrameSource {
public:
    enum class Pace : std::uint8_t { Recorded, Immediate };

    ReplaySource(ProcessRecording recording, std::string label, Pace pace = Pace::Recorded);
    ~ReplaySource() override;

    /// Publication starts with `play`, or with the first subscriber when the pace is Immediate.
    /// An Immediate replay waits for room in every mailbox instead of dropping frames, and
    /// starts again for a subscriber that comes after all others have left.
    [[nodiscard]] Result<Subscription> subscribe(SampleRequest request,
                                                 std::size_t capacity = 1) override;
    [[nodiscard]] Result<ProcessDetail> detail(DetailRequest request, std::stop_token stop) override;
    [[nodiscard]] SourceStatus status() const override;

    void play();
    void pause();
    [[nodiscard]] bool playing() const;
    [[nodiscard]] std::size_t size() const noexcept;
    [[nodiscard]] std::size_t position() const noexcept;
    /// Publishes the frame at `index` and continues from there. Moving anywhere but one step
    /// forward clears the baselines, so that frame has no rates.
    [[nodiscard]] Result<void> seek(std::size_t index);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

/// Selects the input of this program. Reading it can be interrupted while it waits.
struct StandardInput {};

/// Frames arriving as recording bytes from another machine, for example the output of
/// `peelf_viewer monitor --stream` over ssh. Transport and trust stay with that connection.
/// When the input ends without a final record the last frame stays available, the source is
/// finished and subscriptions report the loss.
class StreamSource final : public IFrameSource {
public:
    StreamSource(std::unique_ptr<std::istream> input, std::string label);
    StreamSource(StandardInput input, std::string label);
    ~StreamSource() override;

    [[nodiscard]] Result<Subscription> subscribe(SampleRequest request,
                                                 std::size_t capacity = 1) override;
    [[nodiscard]] Result<ProcessDetail> detail(DetailRequest request, std::stop_token stop) override;
    [[nodiscard]] SourceStatus status() const override;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

/// Lets standard output carry recording bytes. Windows would translate their line ends.
void use_binary_standard_output();

}  // namespace peelf::monitoring
