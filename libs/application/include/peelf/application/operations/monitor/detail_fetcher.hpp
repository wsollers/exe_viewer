#pragma once

#include <peelf/foundation/error.hpp>
#include <peelf/monitoring/process_sampler.hpp>

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>
#include <utility>

namespace viewer::monitor {

struct FetchedDetail {
    peelf::DetailRequest request{};
    peelf::Result<peelf::ProcessDetail> result;
};

/// Runs blocking detail requests away from the interface thread, one after the other.
class DetailFetcher {
public:
    explicit DetailFetcher(std::shared_ptr<peelf::IFrameSource> source);

    /// The time that the request allows starts when its turn comes.
    void request(peelf::DetailRequest request,
                 std::chrono::milliseconds allowed = peelf::kLongestDetail);
    /// Drops requests that have not started and results that were not taken.
    void clear();
    /// A finished request in the order of asking, or nothing yet.
    [[nodiscard]] std::optional<FetchedDetail> take();

private:
    void run(const std::stop_token& stop);

    std::shared_ptr<peelf::IFrameSource> source_;
    std::mutex mutex_{};
    std::condition_variable_any changed_{};
    std::deque<std::pair<peelf::DetailRequest, std::chrono::milliseconds>> waiting_{};
    std::deque<FetchedDetail> finished_{};
    std::uint64_t epoch_{};
    std::jthread worker_;  ///< Last, so that it stops before anything it uses is destroyed.
};

} // namespace viewer::monitor
