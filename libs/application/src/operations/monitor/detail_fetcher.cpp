#include <peelf/application/operations/monitor/detail_fetcher.hpp>

#include <utility>

namespace viewer::monitor {

DetailFetcher::DetailFetcher(std::shared_ptr<peelf::IFrameSource> source)
    : source_(std::move(source)), worker_([this](const std::stop_token& stop) { run(stop); }) {}

void DetailFetcher::request(peelf::DetailRequest request, std::chrono::milliseconds allowed) {
    {
        const std::scoped_lock lock(mutex_);
        waiting_.emplace_back(std::move(request), allowed);
    }
    changed_.notify_one();
}

void DetailFetcher::clear() {
    const std::scoped_lock lock(mutex_);
    waiting_.clear();
    finished_.clear();
    ++epoch_;
}

std::optional<FetchedDetail> DetailFetcher::take() {
    const std::scoped_lock lock(mutex_);
    if (finished_.empty()) {
        return std::nullopt;
    }
    std::optional detail{std::move(finished_.front())};
    finished_.pop_front();
    return detail;
}

void DetailFetcher::run(const std::stop_token& stop) {
    std::unique_lock lock(mutex_);
    while (changed_.wait(lock, stop, [&] { return !waiting_.empty(); })) {
        auto [request, allowed] = std::move(waiting_.front());
        waiting_.pop_front();
        const auto epoch = epoch_;
        lock.unlock();
        request.deadline = std::chrono::steady_clock::now() + allowed;
        auto result = source_->detail(request, stop);
        lock.lock();
        if (epoch == epoch_ && !stop.stop_requested()) {
            finished_.push_back({std::move(request), std::move(result)});
        }
    }
}

} // namespace viewer::monitor
