#pragma once
#include <peelf/runtime/contracts/process_observer.hpp>

#include <map>

namespace peelf {

struct SampleFrame {
    std::uint64_t sequence{};
    std::uint64_t generation{};
    std::uint64_t missed_before{};
    std::uint64_t captured_unix_ms{};
    std::uint32_t requested_groups{};
    CounterFrame counters{};
    std::vector<ProcessRates> rates{};
};
struct Delivery {
    std::shared_ptr<const SampleFrame> frame;
    std::uint64_t coalesced{};
};
struct SamplerLimits {
    std::size_t max_rows{10000};
    std::size_t max_subscribers{64};
    std::size_t max_mailbox{64};
    std::size_t max_concurrent_details{2};
    std::chrono::nanoseconds min_interval{std::chrono::milliseconds{250}};
};

/// One history per cadence. Recording playback uses exactly the same reducer.
class SampleHistory {
public:
    void apply(SampleFrame& frame, std::chrono::nanoseconds interval);
    void reset() noexcept { previous_.clear(); }
private:
    struct Baseline {
        ProcessCounters row;
        std::uint64_t sequence{};
        Reading<std::uint32_t> cpus{};
        std::uint64_t units{};
    };
    IdentityScope scope_{};
    std::map<ProcessId, Baseline> previous_{};
};

struct PublisherState;
class Subscription {
public:
    Subscription(const Subscription&) = delete;
    Subscription& operator=(const Subscription&) = delete;
    Subscription(Subscription&&) noexcept;
    Subscription& operator=(Subscription&&) noexcept;
    ~Subscription();
    [[nodiscard]] std::optional<Delivery> try_next();
    [[nodiscard]] std::optional<Error> failure() const;
    [[nodiscard]] Result<Delivery> wait_next(std::stop_token stop = {});
private:
    friend class ProcessSampler;
    struct Impl;
    explicit Subscription(std::unique_ptr<Impl> impl) noexcept;
    std::unique_ptr<Impl> impl_;
};

class ProcessSampler {
public:
    explicit ProcessSampler(std::unique_ptr<IProcessObserver> observer = create_native_process_observer(),
                            SamplerLimits limits = {});
    ~ProcessSampler();
    ProcessSampler(const ProcessSampler&) = delete;
    ProcessSampler& operator=(const ProcessSampler&) = delete;
    [[nodiscard]] Result<Subscription> subscribe(SampleRequest request = {}, std::size_t capacity = 1);
    [[nodiscard]] Result<ProcessDetail> detail(DetailRequest request, std::stop_token stop = {});
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

[[nodiscard]] std::vector<ProcessInventoryRow> inventory_rows(const SampleFrame& frame);
} // namespace peelf
