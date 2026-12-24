#pragma once

#include <gtest/gtest.h>

#include <peelf/foundation/json.hpp>
#include <peelf/monitoring/process_sampler.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

/// Hand-built frames for the query, history and recording tests. No sampler, clock or
/// operating system is involved.
namespace monitoring_test {

using Counter = peelf::Reading<std::uint64_t>;
using Rate = peelf::Reading<peelf::Ratio>;
using Reason = peelf::ReadingReason;
inline constexpr std::uint64_t kSecond = 1'000'000'000;

inline peelf::CreationStamp ticks(std::uint64_t value) {
    return {value, peelf::CreationUnit::LinuxTicksSinceBoot};
}

inline peelf::ProcessCounters process(peelf::ProcessId pid, std::uint64_t creation,
                                      std::string name, Counter resident = {}) {
    peelf::ProcessCounters row;
    row.pid = pid;
    row.creation = ticks(creation);
    row.name = std::move(name);
    row.resident_bytes = resident;
    return row;
}

inline peelf::CounterFrame counters(std::uint64_t end_ns = kSecond) {
    peelf::CounterFrame frame;
    frame.scope = peelf::HostScope{"host:lab", "boot-a", 4026531836u};
    frame.cpu_units_per_second = 100;
    frame.logical_cpus = peelf::Reading<std::uint32_t>::complete(8);
    frame.collection = {end_ns - 1000, end_ns};
    return frame;
}

/// A publication with unmeasured rates, which a test then fills in.
inline peelf::SampleFrame sample(peelf::CounterFrame data, std::uint64_t sequence = 1) {
    peelf::SampleFrame frame;
    frame.sequence = sequence;
    frame.generation = 1;
    frame.requested_groups = peelf::kAllMetricGroups;
    frame.rates.resize(data.rows.size());
    frame.counters = std::move(data);
    return frame;
}

inline peelf::JsonValue load_document(std::string_view relative) {
    const auto path =
        std::filesystem::path{PEELF_TEST_FIXTURES_DIR} / "../../docs/architecture" / relative;
    std::ifstream in{path, std::ios::binary};
    const std::string text{std::istreambuf_iterator<char>{in}, {}};
    auto value = peelf::parse_json(text);
    EXPECT_TRUE(value) << path << ": " << (value ? "" : value.error().message);
    return value ? std::move(*value) : peelf::JsonValue{};
}

/// Object member, or null when it is absent.
inline const peelf::JsonValue& member(const peelf::JsonValue& value, std::string_view key) {
    static const peelf::JsonValue kNull;
    const auto* object = value.as_object();
    const auto* found = object ? peelf::find_field(*object, key) : nullptr;
    return found ? *found : kNull;
}

inline const peelf::JsonValue::Array& elements(const peelf::JsonValue& value) {
    static const peelf::JsonValue::Array kNone;
    const auto* found = value.as_array();
    return found ? *found : kNone;
}

inline std::string as_text(const peelf::JsonValue& value) {
    const auto* found = value.as_string();
    return found ? *found : std::string{"<not text>"};
}

/// The frames of docs/architecture/system-monitor/recording.json. That fixture orders ties by
/// instance label and this module by PID, so PID 7 becomes 70 to keep "old" behind "b".
inline std::vector<peelf::SampleFrame> reference_frames() {
    const auto recording = load_document("system-monitor/recording.json");
    std::vector<peelf::SampleFrame> frames;
    std::uint64_t previous = 0;
    for (const auto& source : elements(member(recording, "frames"))) {
        const auto time = member(source, "at_ms").as_u64().value_or(0) * 1'000'000;
        auto data = counters(time);
        for (const auto& row : elements(member(source, "rows"))) {
            const auto label = as_text(member(row, "instance"));
            const auto pid = static_cast<peelf::ProcessId>(member(row, "pid").as_u64().value_or(0));
            const auto quality = as_text(member(row, "quality"));
            const auto value = member(row, "rss_bytes").as_u64();
            auto process_row =
                process(pid == 7 ? 70 : pid, label == "new" ? 300 : 100, label,
                        quality == "measured" && value ? Counter::complete(*value)
                        : quality == "denied"          ? Counter::missing(Reason::Denied)
                        : quality == "stale" ? Counter::missing(Reason::PreviouslyObserved)
                                             : Counter::missing(Reason::Unsupported));
            const auto user = as_text(member(row, "user"));
            const auto owner = std::ranges::find(data.labels, user) - data.labels.begin();
            process_row.owner =
                peelf::Reading<std::uint32_t>::complete(static_cast<std::uint32_t>(owner));
            if (owner == std::ssize(data.labels)) {
                data.labels.push_back(user);
            }
            data.rows.push_back(std::move(process_row));
        }
        std::ranges::sort(data.rows, {}, &peelf::ProcessCounters::pid);
        auto frame = sample(std::move(data), member(source, "seq").as_u64().value_or(0));
        frame.generation = member(recording, "generation").as_u64().value_or(0);
        frame.missed_before = frame.sequence - previous - 1;
        previous = frame.sequence;
        frames.push_back(std::move(frame));
    }
    return frames;
}

} // namespace monitoring_test
