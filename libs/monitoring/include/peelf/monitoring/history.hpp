#pragma once

#include <peelf/foundation/error.hpp>
#include <peelf/monitoring/query.hpp>
#include <peelf/monitoring/process_sampler.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace peelf::monitoring {

using FrameRef = std::shared_ptr<const SampleFrame>;

struct HistoryLimits {
    std::size_t max_frames{300};
    std::size_t max_bytes{32u << 20u};
};

/// A fixed point in a stream. It names a publication and never a position, so it cannot
/// silently refer to something else after older frames are evicted.
struct Cursor {
    std::uint64_t generation{};
    std::uint64_t sequence{};
    bool operator==(const Cursor&) const = default;
};

/// One plotted reading. `value` is empty in a gap, and plots must leave it blank.
struct SeriesPoint {
    std::uint64_t time_ns{};  ///< End of the collection on the source's monotonic clock.
    std::optional<double> value{};
    ReadingReason reason{ReadingReason::None};
};

/// Statistics over a half-open range, weighted by how long each reading covered.
struct RangeSummary {
    std::optional<double> minimum{}, maximum{}, mean{};
    std::chrono::nanoseconds covered{};
    std::chrono::nanoseconds missing{};
    std::uint64_t samples{};
};

/// Change of one instance between two frames. Compares identical instances only.
struct GrowthRow {
    InstanceInScope instance{};
    std::string name{};
    std::int64_t change{};
    std::uint64_t before{}, after{};
};

/// A process that exists in one of two frames and not in the other.
struct ChurnRow {
    InstanceInScope instance{};
    std::string name{};
    bool started{};  ///< Otherwise it ended.
};

/// A bounded ring owned by one consumer. It is not synchronized. The frames are immutable and
/// shared with every other reader.
class History {
public:
    explicit History(HistoryLimits limits = {}) : limits_(limits) {}

    void push(FrameRef frame);
    void clear() noexcept;

    [[nodiscard]] std::size_t size() const noexcept { return frames_.size(); }
    [[nodiscard]] std::size_t bytes() const noexcept { return bytes_; }
    [[nodiscard]] std::uint64_t evicted() const noexcept { return evicted_; }
    [[nodiscard]] FrameRef latest() const noexcept;
    [[nodiscard]] FrameRef oldest() const noexcept;
    [[nodiscard]] FrameRef at(std::size_t index) const noexcept;  ///< 0 is the oldest.
    /// Empty when the frame was evicted. Offer `oldest` instead.
    [[nodiscard]] FrameRef find(Cursor cursor) const noexcept;

    /// A numeric process field for one instance, or a host field when `instance` is empty.
    [[nodiscard]] Result<std::vector<SeriesPoint>> series(
        std::string_view field, const std::optional<InstanceInScope>& instance = {}) const;
    [[nodiscard]] Result<RangeSummary> summarize(
        std::string_view field, std::uint64_t begin_ns, std::uint64_t end_ns,
        const std::optional<InstanceInScope>& instance = {}) const;
    /// Largest absolute change first. Processes that started, ended or were unreadable at
    /// either end are left out.
    [[nodiscard]] Result<std::vector<GrowthRow>> growth(std::string_view field, Cursor before,
                                                        Cursor after, std::size_t limit) const;

    /// Processes that started or ended between two frames, by PID. A capped process list proves
    /// neither, so it is an error.
    [[nodiscard]] Result<std::vector<ChurnRow>> churn(Cursor before, Cursor after,
                                                      std::size_t limit) const;

private:
    HistoryLimits limits_{};
    std::deque<FrameRef> frames_{};
    std::size_t bytes_{};
    std::uint64_t evicted_{};
};

/// Heap and inline bytes held by a frame's own data.
[[nodiscard]] std::size_t frame_bytes(const SampleFrame& frame) noexcept;

}  // namespace peelf::monitoring
