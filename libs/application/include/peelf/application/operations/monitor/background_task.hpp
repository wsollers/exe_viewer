#pragma once

#include <peelf/foundation/error.hpp>

#include <chrono>
#include <future>
#include <optional>
#include <stop_token>
#include <utility>

namespace viewer::monitor {

/// One question at a time beside an interface that keeps drawing. Destruction cancels it and
/// waits, so `ask` may use what outlives this object.
template <class T>
class BackgroundTask {
public:
    BackgroundTask() = default;
    ~BackgroundTask() { cancel(); }
    BackgroundTask(const BackgroundTask&) = delete;
    BackgroundTask& operator=(const BackgroundTask&) = delete;
    BackgroundTask(BackgroundTask&&) = delete;
    BackgroundTask& operator=(BackgroundTask&&) = delete;

    /// Starts over. `ask` takes a stop token and returns a `Result<T>`.
    template <class Ask>
    void start(Ask ask) {
        clear();
        stop_ = {};
        pending_ = std::async(std::launch::async, std::move(ask), stop_.get_token());
    }
    void finish(peelf::Result<T> result) {
        clear();
        result_ = std::move(result);
    }
    void clear() {
        cancel();
        result_.reset();
    }
    /// Returns whether a result arrived.
    bool poll() {
        if (!pending_.valid() ||
            pending_.wait_for(std::chrono::seconds{0}) != std::future_status::ready) {
            return false;
        }
        result_ = pending_.get();
        return true;
    }
    [[nodiscard]] bool running() const noexcept { return pending_.valid(); }
    [[nodiscard]] const std::optional<peelf::Result<T>>& result() const noexcept { return result_; }

private:
    void cancel() {
        stop_.request_stop();
        if (pending_.valid()) {
            pending_.wait();
            pending_ = {};
        }
    }

    std::stop_source stop_{};
    std::optional<peelf::Result<T>> result_{};
    std::future<peelf::Result<T>> pending_{};
};

} // namespace viewer::monitor
