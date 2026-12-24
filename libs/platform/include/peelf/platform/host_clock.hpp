// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <algorithm>
#include <chrono>
#include <ratio>

namespace peelf::platform {

// Implementations must be nonblocking and safe for concurrent readers.
// Use monotonic time for durations and wall time only for timestamps.
class IHostClock {
  public:
    virtual ~IHostClock() = default;
    [[nodiscard]] virtual std::chrono::steady_clock::time_point monotonic_now() const noexcept = 0;
    [[nodiscard]] virtual std::chrono::system_clock::time_point wall_now() const noexcept = 0;
};

class NativeHostClock final : public IHostClock {
  public:
    [[nodiscard]] std::chrono::steady_clock::time_point monotonic_now() const noexcept override {
        return std::chrono::steady_clock::now();
    }
    [[nodiscard]] std::chrono::system_clock::time_point wall_now() const noexcept override {
        return std::chrono::system_clock::now();
    }
};

// A value in a single monotonic clock domain. The caller supplies readings
// from that domain, so a simulated epoch never reaches a native wait API.
class MonotonicDeadline {
    using Clock = std::chrono::steady_clock;
    using Milliseconds = std::chrono::milliseconds;
    static_assert(std::ratio_less_equal_v<Clock::period, std::milli>);

  public:
    constexpr MonotonicDeadline(Clock::time_point start, Milliseconds timeout) noexcept
        : start_(start) {
        using std::chrono::duration_cast;
        const auto cap = duration_cast<Milliseconds>(Clock::duration::max());
        const auto delta = duration_cast<Clock::duration>(std::clamp(timeout, Milliseconds::zero(), cap));
        const auto latest = Clock::time_point::max();
        end_ = start > latest - delta ? latest : start + delta;
    }

    // A reading before the start cannot expand the original budget. Round a
    // positive fractional millisecond up so poll never spins on a zero timeout.
    [[nodiscard]] constexpr Milliseconds remaining(Clock::time_point now) const noexcept {
        return std::chrono::ceil<Milliseconds>(end_ - std::clamp(now, start_, end_));
    }

  private:
    Clock::time_point start_;
    Clock::time_point end_{};
};

} // namespace peelf::platform
