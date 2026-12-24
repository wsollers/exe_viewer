#pragma once

#include <peelf/runtime/processes/common/process_internals.hpp>
#include <peelf/runtime/contracts/provenance.hpp>

#include <stop_token>

namespace peelf {

enum class MetricGroup : std::uint32_t {
    Identity = 1, Cpu = 2, Memory = 4, Threads = 8, Io = 16, Objects = 32,
};
struct SampleRequest {
    std::vector<ProcessInstanceKey> targets{}; // empty means all visible
    std::uint32_t groups{63};
    std::chrono::nanoseconds interval{std::chrono::seconds{1}};
    std::size_t max_rows{10'000};

    [[nodiscard]] bool wants(MetricGroup group) const noexcept {
        return (groups & static_cast<std::uint32_t>(group)) != 0;
    }
};

enum class DetailKind : std::uint8_t {
    Threads, MemoryTotals, Regions, Objects, Endpoints, Modules, CommandLine,
};
struct DetailRequest {
    ProcessInstanceKey target;
    DetailKind kind{};
    std::chrono::steady_clock::time_point deadline{
        std::chrono::steady_clock::now() + std::chrono::milliseconds{250}};
    std::size_t max_rows{4096};
    std::size_t max_bytes{8u << 20u};
};
struct ProcessDetail {
    ProcessInstanceKey target;
    DetailKind kind{};
    ReadInterval read{};
    std::size_t covered{};
    std::optional<std::size_t> total{};
    SubsystemStatus status{};
    std::variant<std::vector<ThreadInfo>, ProcessMemorySummary, std::vector<MemoryRegion>,
                 std::vector<ProcessHandleEntry>, std::vector<ProcessSocketEntry>,
                 std::vector<ModuleInfo>, std::string> data{};
};

class IProcessObserver {
public:
    IProcessObserver() = default;
    IProcessObserver(const IProcessObserver&) = delete;
    IProcessObserver& operator=(const IProcessObserver&) = delete;
    virtual ~IProcessObserver() = default;
    [[nodiscard]] virtual Result<CounterFrame> collect(const SampleRequest&, std::stop_token) = 0;
    [[nodiscard]] virtual Result<ProcessDetail> detail(const DetailRequest&, std::stop_token) = 0;
};

[[nodiscard]] std::unique_ptr<IProcessObserver> create_native_process_observer();
[[nodiscard]] Result<CounterFrame> sample_native_process(const ProcessInstanceKey& key);
[[nodiscard]] std::string_view to_string(ReadingReason reason) noexcept;

} // namespace peelf
