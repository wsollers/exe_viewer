#pragma once

#include <peelf/application/operations/monitor/run.hpp>

#include <future>
#include <memory>
#include <optional>
#include <stop_token>
#include <string>

namespace viewer::monitor {

/// One recording that runs beside a dashboard. Destruction stops it and waits until the file
/// is complete.
class BackgroundRecorder {
public:
    BackgroundRecorder(std::shared_ptr<peelf::IFrameSource> source,
                       RecordTarget target);
    ~BackgroundRecorder();
    BackgroundRecorder(const BackgroundRecorder&) = delete;
    BackgroundRecorder& operator=(const BackgroundRecorder&) = delete;
    BackgroundRecorder(BackgroundRecorder&&) = delete;
    BackgroundRecorder& operator=(BackgroundRecorder&&) = delete;

    void stop() { stop_.request_stop(); }
    /// One line for people, once, when the recording has ended.
    [[nodiscard]] std::optional<std::string> finished();

private:
    std::stop_source stop_{};
    std::future<std::string> result_;
};

} // namespace viewer::monitor
