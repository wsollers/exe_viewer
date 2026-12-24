#pragma once
#include <peelf/runtime/contracts/autostart.hpp>
#include <peelf/runtime/contracts/process_observer.hpp>

#include <map>
#include <string>

namespace peelf {

struct SampleFrame {
    std::uint64_t sequence{};
    std::uint64_t generation{};
    std::uint64_t missed_before{};
    std::uint64_t captured_unix_ms{};
    std::uint32_t requested_groups{};
    CounterFrame counters{};
    std::vector<ProcessRates> rates{};
    HostRates host_rates{};
    std::chrono::nanoseconds interval{std::chrono::seconds{1}};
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
    std::size_t max_failures{5}; ///< Failed reads in a row before the source closes.
};

enum class SourceKind : std::uint8_t { Live, Recording, Stream };
struct SourceStatus {
    SourceKind kind{SourceKind::Live};
    std::string label{};          ///< "This machine", a file name or a stream name.
    bool finished{};
    std::uint64_t collections{};  ///< Native reads started, or recorded frames taken.
    std::uint64_t published{};
    std::uint64_t missed{};       ///< Starts skipped because the previous read overran.
    std::uint64_t discarded{};    ///< Late results dropped after a change of request.
    std::uint64_t failed{};
    std::size_t subscribers{};
    std::chrono::nanoseconds last_collection{};
};

/// One history per cadence. Recording playback uses exactly the same reducer.
class SampleHistory {
public:
    void apply(SampleFrame& frame, std::chrono::nanoseconds interval);
    void reset() noexcept { previous_.clear(); host_.reset(); }
private:
    struct Baseline {
        ProcessCounters row;
        std::uint64_t sequence{};
        Reading<std::uint32_t> cpus{};
        std::uint64_t units{};
    };
    IdentityScope scope_{};
    std::map<ProcessId, Baseline> previous_{};
    std::optional<HostSample> host_{};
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
    /// The latest failed read or the loss that ended the source. A later success clears it.
    [[nodiscard]] std::optional<Error> last_error() const;
    /// True once the source has ended and every frame was taken.
    [[nodiscard]] bool finished() const;

    struct Impl;
    explicit Subscription(std::unique_ptr<Impl> impl) noexcept;
private:
    std::unique_ptr<Impl> impl_;
};

/// What an interface consumes. Live sampling, a recording and a stream answer the same calls.
class IFrameSource {
public:
    IFrameSource() = default;
    IFrameSource(const IFrameSource&) = delete;
    IFrameSource& operator=(const IFrameSource&) = delete;
    IFrameSource(IFrameSource&&) = delete;
    IFrameSource& operator=(IFrameSource&&) = delete;
    virtual ~IFrameSource() = default;
    [[nodiscard]] virtual Result<Subscription> subscribe(SampleRequest request = {},
                                                         std::size_t capacity = 1) = 0;
    /// Blocks the caller, never the publisher. Recorded and streamed sources fail with
    /// `process.not_captured` and never consult the local machine.
    [[nodiscard]] virtual Result<ProcessDetail> detail(DetailRequest request,
                                                       std::stop_token stop = {}) = 0;
    /// Searches all processes for users of a file, port or other resource. Blocks the caller.
    /// Only a live source can answer. The others never consult the local machine.
    [[nodiscard]] virtual Result<ResourceUses> find_uses(ResourceQuery, std::stop_token = {}) {
        return make_error("process.not_captured");
    }
    /// Lists what the machine starts by itself. Blocks the caller. Only a live source can answer.
    [[nodiscard]] virtual Result<Autostarts> autostarts(AutostartQuery, std::stop_token = {}) {
        return make_error("process.not_captured");
    }
    [[nodiscard]] virtual SourceStatus status() const = 0;
};

class ProcessSampler final : public IFrameSource {
public:
    explicit ProcessSampler(std::unique_ptr<IProcessObserver> observer = create_native_process_observer(),
                            SamplerLimits limits = {});
    ~ProcessSampler() override;
    [[nodiscard]] Result<Subscription> subscribe(SampleRequest request = {},
                                                 std::size_t capacity = 1) override;
    /// Returns at the deadline even when a native call is still running. That call keeps its
    /// place among the concurrent details until it ends.
    [[nodiscard]] Result<ProcessDetail> detail(DetailRequest request, std::stop_token stop = {}) override;
    /// One at a time. Returns soon after the time limit even when a native call hangs.
    [[nodiscard]] Result<ResourceUses> find_uses(ResourceQuery query, std::stop_token stop = {}) override;
    [[nodiscard]] Result<Autostarts> autostarts(AutostartQuery query,
                                                std::stop_token stop = {}) override;
    [[nodiscard]] SourceStatus status() const override;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

[[nodiscard]] std::vector<ProcessInventoryRow> inventory_rows(const SampleFrame& frame);
} // namespace peelf
