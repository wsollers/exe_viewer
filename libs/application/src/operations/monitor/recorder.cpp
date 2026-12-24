#include <peelf/application/operations/monitor/recorder.hpp>

#include <algorithm>
#include <chrono>
#include <sstream>
#include <utility>

namespace viewer::monitor {

BackgroundRecorder::BackgroundRecorder(std::shared_ptr<peelf::IFrameSource> source,
                                       RecordTarget target)
    : result_(std::async(std::launch::async, [source = std::move(source),
                                              target = std::move(target),
                                              stop = stop_.get_token()] {
          std::ostringstream messages;
          static_cast<void>(run_record(*source, target, {}, messages, stop));
          auto text = std::move(messages).str();
          if (text.ends_with('\n')) {
              text.pop_back();
          }
          std::ranges::replace(text, '\n', ' ');
          return text;
      })) {}

BackgroundRecorder::~BackgroundRecorder() { stop_.request_stop(); }

std::optional<std::string> BackgroundRecorder::finished() {
    if (!result_.valid() ||
        result_.wait_for(std::chrono::seconds{0}) != std::future_status::ready) {
        return std::nullopt;
    }
    return result_.get();
}

} // namespace viewer::monitor
