#pragma once
#include <peelf/monitoring/process_sampler.hpp>

namespace peelf {
/// A projection for terminal, JSON and script consumers. All 64-bit values are decimal strings.
struct SampleTable {
    using Field = std::pair<std::string, std::string>;
    std::vector<Field> metadata;
    std::vector<std::vector<Field>> rows;
};
struct SampleAge {
    std::uint64_t age_ns{};
    bool stale{};
};
/// Both timestamps must come from the same source, including during replay.
[[nodiscard]] std::optional<SampleAge> sample_age(std::uint64_t read_end_ns,
    std::uint64_t source_now_ns, std::chrono::nanoseconds interval) noexcept;
[[nodiscard]] SampleTable project_sample(const Delivery& sample);
} // namespace peelf
