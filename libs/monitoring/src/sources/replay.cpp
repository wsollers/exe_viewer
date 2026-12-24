#include "../publisher.hpp"

#include <peelf/monitoring/sources.hpp>

#include <algorithm>
#include <chrono>
#include <optional>
#include <thread>
#include <utility>

namespace peelf::monitoring {
namespace {

using Clock = std::chrono::steady_clock;

/// How long the recording took from one frame to the next. A gap is shown as a gap by the
/// frame after it, so nobody has to sit through more of it than the continuity limit.
[[nodiscard]] std::chrono::nanoseconds recorded_pause(const SampleFrame& before,
                                                      const SampleFrame& after) noexcept {
    const auto begin = before.counters.collection.end_ns;
    const auto end = after.counters.collection.end_ns;
    if (end <= begin) {
        return after.interval;
    }
    const auto limit = after.interval * 5 / 2;
    return end - begin < static_cast<std::uint64_t>(limit.count())
               ? std::chrono::nanoseconds{static_cast<std::int64_t>(end - begin)}
               : limit;
}

[[nodiscard]] std::optional<Error> loss(const RecordingEnd& end) {
    switch (end.status) {
    case RecordingStatus::Complete:
        return std::nullopt;
    case RecordingStatus::Partial:
        return Error{end.note.empty() ? "process.recording_partial" : end.note};
    case RecordingStatus::Truncated:
        break;
    }
    return Error{"process.recording_truncated"};
}

}  // namespace

/// Everything but the player thread is guarded by the publisher's mutex. Frames are decoded
/// under it too, which keeps a seek and the player from interleaving.
struct ReplaySource::Impl {
    Impl(ProcessRecording recording, std::string label, Pace chosen)
        : replay(std::move(recording)), pace(chosen) {
        state->status.kind = SourceKind::Recording;
        state->status.label = std::move(label);
        if (replay.size() == 0) {
            finish();
        }
        player = std::jthread([this](std::stop_token stop) { run(stop); });
    }
    Impl(const Impl&) = delete;
    Impl& operator=(const Impl&) = delete;
    Impl(Impl&&) = delete;
    Impl& operator=(Impl&&) = delete;
    ~Impl() {
        const std::scoped_lock lock(state->mutex);
        if (!state->closed) {
            state->end({}, false);
        }
    }

    void finish() {
        auto why = loss(replay.end());
        const bool lost = why.has_value();
        state->end(std::move(why), lost);
    }

    [[nodiscard]] bool ready() const {
        return play.value_or(false) && !state->closed && (upcoming || replay.position() < replay.size()) &&
               (pace == Pace::Recorded ||
                (!state->clients.empty() &&
                 std::ranges::all_of(state->clients, [](const auto& client) {
                     return client.second.frames.size() < client.second.capacity;
                 })));
    }

    void prepare() {
        if (!upcoming) {
            upcoming = replay.next()->frame;
        }
    }

    void show() {
        prepare();
        current = replay.position() - 1;
        ++state->status.collections;
        state->latest = std::exchange(upcoming, nullptr);
        state->publish(state->latest);
        shown_at = Clock::now();
        if (replay.position() == replay.size()) {
            finish();
        }
    }

    void rewind(std::size_t index) {
        static_cast<void>(replay.seek(index));
        upcoming.reset();
    }

    void resume() {
        state->closed = state->lost = false;
        state->error.reset();
    }

    void run(const std::stop_token& stop) {
        try {
            std::unique_lock lock(state->mutex);
            // A wait that was asked to stop still reports a condition that holds, so ask again.
            while (state->changed.wait(lock, stop, [&] { return ready(); }) &&
                   !stop.stop_requested()) {
                if (pace == Pace::Recorded && current) {
                    prepare();
                    const auto due = shown_at + recorded_pause(*state->latest, *upcoming);
                    const auto seen = jumps;
                    state->changed.wait_until(lock, stop, due,
                                              [&] { return !*play || jumps != seen; });
                    if (stop.stop_requested() || !*play || jumps != seen || Clock::now() < due) {
                        continue;
                    }
                }
                show();
            }
        } catch (...) {
            state->close(Error{"process.publisher_failed"}, true);
        }
    }

    std::shared_ptr<PublisherState> state = std::make_shared<PublisherState>();
    ProcessReplay replay;
    const Pace pace;
    FramePtr upcoming{};                   ///< Decoded early, to know how long to wait for it.
    std::optional<std::size_t> current{};  ///< The frame published last.
    std::optional<bool> play{};            ///< Empty until something decided it.
    std::uint64_t jumps{};
    Clock::time_point shown_at{};
    std::jthread player{};
};

ReplaySource::ReplaySource(ProcessRecording recording, std::string label, Pace pace)
    : impl_(std::make_unique<Impl>(std::move(recording), std::move(label), pace)) {}
ReplaySource::~ReplaySource() = default;

Result<Subscription> ReplaySource::subscribe(SampleRequest request, std::size_t capacity) {
    auto& state = *impl_->state;
    if (impl_->pace == Pace::Immediate) {
        const std::scoped_lock lock(state.mutex);
        if (state.closed && state.clients.empty() && impl_->replay.size() != 0) {
            impl_->rewind(0);
            impl_->current.reset();
            state.latest.reset();
            impl_->resume();
        }
    }
    auto subscription = read_recorded(impl_->state, std::move(request), capacity);
    if (subscription && impl_->pace == Pace::Immediate) {
        const std::scoped_lock lock(state.mutex);
        // Only the first subscriber starts it. A later one must not undo a pause.
        impl_->play = impl_->play.value_or(true);
        state.changed.notify_all();
    }
    return subscription;
}

Result<ProcessDetail> ReplaySource::detail(DetailRequest, std::stop_token) {
    return make_error("process.not_captured");
}

SourceStatus ReplaySource::status() const { return status_of(*impl_->state); }

void ReplaySource::play() {
    const std::scoped_lock lock(impl_->state->mutex);
    impl_->play = true;
    impl_->state->changed.notify_all();
}

void ReplaySource::pause() {
    const std::scoped_lock lock(impl_->state->mutex);
    impl_->play = false;
    impl_->state->changed.notify_all();
}

bool ReplaySource::playing() const {
    const std::scoped_lock lock(impl_->state->mutex);
    return impl_->play.value_or(false) && !impl_->state->closed;
}

std::size_t ReplaySource::size() const noexcept { return impl_->replay.size(); }

std::size_t ReplaySource::position() const noexcept {
    const std::scoped_lock lock(impl_->state->mutex);
    return impl_->current.value_or(0);
}

Result<void> ReplaySource::seek(std::size_t index) {
    if (index >= impl_->replay.size()) {
        return make_error("process.invalid_position");
    }
    const std::scoped_lock lock(impl_->state->mutex);
    if (index != (impl_->current ? *impl_->current + 1 : 0)) {
        impl_->rewind(index);
    }
    impl_->resume();
    ++impl_->jumps;
    impl_->show();
    return {};
}

}  // namespace peelf::monitoring
