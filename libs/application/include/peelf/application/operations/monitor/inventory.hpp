#pragma once

#include <peelf/application/operations/monitor/detail_fetcher.hpp>
#include <peelf/monitoring/process_sampler.hpp>

#include <map>
#include <memory>
#include <optional>
#include <span>
#include <vector>

namespace viewer::monitor {

/// The process list behind the attach dialogs. It follows a shared source while it exists.
/// Paths, command line, account, architecture and access are private and slower to read, so
/// each process is described once and in the background.
class ProcessInventory {
public:
    explicit ProcessInventory(std::shared_ptr<peelf::IFrameSource> source);

    /// Takes over new frames and descriptions. Returns whether the rows changed.
    bool poll();
    /// Reads every description again.
    void refresh();
    [[nodiscard]] std::span<const peelf::ProcessInventoryRow> rows() const noexcept { return rows_; }
    /// Empty when nothing proves later that a PID still means this process.
    [[nodiscard]] std::optional<peelf::ProcessInstanceKey> key(
        const peelf::ProcessInventoryRow& row) const;
    [[nodiscard]] const peelf::ProcessInventoryRow* find(
        const peelf::ProcessInstanceKey& key) const;
    [[nodiscard]] const std::optional<peelf::Error>& error() const noexcept { return error_; }

private:
    void rebuild();

    std::shared_ptr<peelf::IFrameSource> source_;
    std::optional<peelf::Subscription> subscription_{};
    std::shared_ptr<const peelf::SampleFrame> frame_{};
    std::vector<peelf::ProcessInventoryRow> rows_{};
    /// Empty while the request is on its way.
    std::map<peelf::ProcessInstanceKey, std::optional<peelf::ProcessInfo>> descriptions_{};
    std::optional<peelf::Error> error_{};
    DetailFetcher fetcher_;
};

/// Whether an attached session could read the process.
[[nodiscard]] bool can_inspect(const peelf::ProcessInventoryRow& row) noexcept;

} // namespace viewer::monitor
