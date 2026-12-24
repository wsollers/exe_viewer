#include "unit/monitoring_test_frames.hpp"

#include <peelf/monitoring/history.hpp>

#include <limits>
#include <optional>
#include <vector>

namespace {

using peelf::SampleFrame;

using namespace monitoring_test;
using namespace peelf::monitoring;
using namespace std::chrono_literals;

FrameRef share(SampleFrame frame) { return std::make_shared<const SampleFrame>(std::move(frame)); }

/// One process whose resident size is `value`, read at `at` seconds.
FrameRef level(std::uint64_t sequence, std::uint64_t at, Counter value) {
    auto data = counters(at * kSecond);
    data.rows = {process(1, 5, "a", value)};
    return share(sample(std::move(data), sequence));
}

constexpr peelf::InstanceInScope kFirst{1, {5, peelf::CreationUnit::LinuxTicksSinceBoot}};

std::vector<std::optional<double>> values(const std::vector<SeriesPoint>& points) {
    std::vector<std::optional<double>> out;
    std::ranges::transform(points, std::back_inserter(out), &SeriesPoint::value);
    return out;
}

TEST(MonitoringHistoryTest, ReferenceRecordingKeepsExpectedFramesGapsAndPins) {
    const auto expected = load_document("system-monitor/expected.json");
    History ring{{.max_frames = 2}};
    History all;
    std::vector<std::uint64_t> lost;
    for (auto& frame : reference_frames()) {
        for (auto missed = frame.missed_before; missed > 0; --missed) {
            lost.push_back(frame.sequence - missed);
        }
        const auto ref = share(std::move(frame));
        ring.push(ref);
        all.push(ref);
    }
    const auto numbers = [&](std::string_view key) {
        std::vector<std::uint64_t> out;
        for (const auto& item : elements(member(expected, key))) {
            out.push_back(item.as_u64().value_or(0));
        }
        return out;
    };
    ASSERT_EQ(ring.size(), 2u);
    EXPECT_EQ((std::vector{ring.at(0)->sequence, ring.at(1)->sequence}), numbers("retained"));
    EXPECT_EQ(lost, numbers("lost"));
    EXPECT_EQ(ring.evicted(), 1u);
    EXPECT_EQ(ring.find({3, 1}), nullptr);
    EXPECT_EQ(ring.find({3, 3}), nullptr);
    EXPECT_EQ(ring.find({2, 2}), nullptr);
    EXPECT_EQ(ring.find({3, 2}), ring.oldest());
    EXPECT_EQ(ring.find({3, 4}), ring.latest());

    // The pin names the first process with this PID, so its successor must not fill it.
    const auto points = all.series("rss_bytes", peelf::InstanceInScope{70, ticks(100)});
    ASSERT_TRUE(points);
    EXPECT_EQ(values(*points),
              (std::vector<std::optional<double>>{10.0, 18.0, std::nullopt, std::nullopt}));
    const auto& pins = elements(member(expected, "pinned"));
    ASSERT_EQ(pins.size(), 3u);
    EXPECT_EQ((*points)[0].value.has_value(), !pins[0].is_null());
    EXPECT_EQ((*points)[1].value.has_value(), !pins[1].is_null());
    EXPECT_EQ((*points)[3].value.has_value(), !pins[2].is_null());
    EXPECT_EQ((*points)[2].reason, Reason::MissingInterval);
    EXPECT_EQ((*points)[3].reason, Reason::Exited);
}

TEST(MonitoringHistoryTest, FrameBytesCountHeapStringsAndVectors) {
    const auto empty = sample(counters());
    const auto base = frame_bytes(empty);
    EXPECT_GE(base, sizeof(SampleFrame));
    auto data = counters();
    data.rows.reserve(10);
    const auto rows = frame_bytes(sample(data));
    data = counters();
    data.labels.emplace_back(1000, 'x');
    EXPECT_GE(frame_bytes(sample(data)), base + 1000 + sizeof(std::string));
    data = counters();
    data.rows.push_back(process(1, 1, std::string(500, 'n')));
    data.rows.shrink_to_fit();
    const auto named = frame_bytes(sample(data));
    EXPECT_GE(named, base + 500 + sizeof(peelf::ProcessCounters) + sizeof(peelf::ProcessRates));
    EXPECT_LE(named, base + 600 + sizeof(peelf::ProcessCounters) + sizeof(peelf::ProcessRates));
    EXPECT_GE(rows, base);
    auto& host = data.host.emplace();
    host.devices.push_back({.name = std::string(300, 'd')});
    EXPECT_GE(frame_bytes(sample(data)), named + 300 + sizeof(peelf::DeviceCounters));
    EXPECT_EQ(frame_bytes(SampleFrame{}), sizeof(SampleFrame));
}

TEST(MonitoringHistoryTest, EvictsOldestByBytesAndKeepsAnOversizedNewestFrame) {
    const auto unit = frame_bytes(*level(1, 1, {}));
    History history{{.max_frames = 100, .max_bytes = 3 * unit + unit / 2}};
    for (std::uint64_t i = 1; i <= 10; ++i) {
        history.push(level(i, i, Counter::complete(i)));
        EXPECT_LE(history.bytes(), 3 * unit + unit / 2);
    }
    EXPECT_EQ(history.size(), 3u);
    EXPECT_EQ(history.oldest()->sequence, 8u);
    EXPECT_EQ(history.evicted(), 7u);

    auto data = counters(11 * kSecond);
    data.rows = {process(1, 5, std::string(10 * unit, 'x'))};
    history.push(share(sample(std::move(data), 11)));
    EXPECT_EQ(history.size(), 1u);
    EXPECT_EQ(history.latest()->sequence, 11u);
    EXPECT_GT(history.bytes(), 3 * unit + unit / 2);
    history.push(level(12, 12, {}));
    EXPECT_EQ(history.size(), 1u);
    EXPECT_EQ(history.latest()->sequence, 12u);
    EXPECT_EQ(history.bytes(), unit);

    History none{{.max_frames = 0}};
    none.push(level(1, 1, {}));
    EXPECT_EQ(none.size(), 0u);
    EXPECT_EQ(none.bytes(), 0u);
}

TEST(MonitoringHistoryTest, AnotherSourceOrAnEarlierFrameStartsANewLine) {
    History history;
    history.push(nullptr);
    history.push(level(5, 5, {}));
    history.push(level(6, 6, {}));
    history.push(level(3, 3, {})); // A replay went back.
    EXPECT_EQ(history.size(), 1u);
    EXPECT_EQ(history.find({1, 6}), nullptr);
    EXPECT_EQ(history.evicted(), 2u);
    auto other = counters(9 * kSecond);
    other.scope = peelf::HostScope{"host:other", "boot-a", std::nullopt};
    history.push(share(sample(std::move(other), 9)));
    EXPECT_EQ(history.size(), 1u);
}

TEST(MonitoringHistoryTest, LevelsAreWeightedByTheTimeTheyHold) {
    History history;
    history.push(level(1, 10, Counter::complete(100)));
    history.push(level(2, 11, Counter::complete(400)));
    history.push(level(3, 12, Counter::missing(Reason::Denied)));
    history.push(level(4, 13, Counter::complete(10)));
    history.push(level(5, 18, Counter::complete(70))); // Four readings are absent.

    const auto range = [&](std::uint64_t begin_tenths, std::uint64_t end_tenths) {
        const auto summary = history.summarize("rss_bytes", begin_tenths * kSecond / 10,
                                               end_tenths * kSecond / 10, kFirst);
        EXPECT_TRUE(summary);
        return summary.value_or(RangeSummary{});
    };
    // Half a second at 100, then one second at 400.
    const auto part = range(105, 120);
    EXPECT_EQ(part.samples, 2u);
    EXPECT_EQ(part.covered, 1500ms);
    EXPECT_EQ(part.missing, 0ns);
    EXPECT_DOUBLE_EQ(*part.mean, 300.0);
    EXPECT_EQ(part.minimum, 100.0);
    EXPECT_EQ(part.maximum, 400.0);
    // The denied second and the gap count as missing, never as zero.
    const auto all = range(100, 200);
    EXPECT_EQ(all.samples, 4u);
    EXPECT_EQ(all.covered, 4s);
    EXPECT_EQ(all.missing, 6s);
    EXPECT_DOUBLE_EQ(*all.mean, 145.0);
    EXPECT_EQ(all.minimum, 10.0);
    // The end is exclusive, the beginning is not.
    EXPECT_EQ(range(100, 110).maximum, 100.0);
    EXPECT_EQ(range(110, 111).maximum, 400.0);
    const auto nothing = range(120, 130);
    EXPECT_EQ(nothing.samples, 0u);
    EXPECT_FALSE(nothing.mean);
    EXPECT_FALSE(nothing.minimum);
    EXPECT_EQ(nothing.missing, 1s);

    EXPECT_FALSE(history.summarize("rss_bytes", 5, 5, kFirst));
    EXPECT_FALSE(
        history.summarize("rss_bytes", 0, std::numeric_limits<std::uint64_t>::max(), kFirst));
    EXPECT_FALSE(history.summarize("rss_bytes", 0, 5));
    EXPECT_FALSE(history.summarize("name", 0, 5, kFirst));
}

TEST(MonitoringHistoryTest, RatesCoverTheTimeBeforeTheirReading) {
    History history;
    const auto push = [&](std::uint64_t sequence, std::uint64_t at_ms, Rate rate) {
        auto data = counters(at_ms * 1'000'000);
        data.rows = {process(1, 5, "a")};
        data.rows[0].read = {at_ms * 1'000'000, at_ms * 1'000'000};
        auto frame = sample(std::move(data), sequence);
        frame.rates[0].io_read = rate;
        history.push(share(std::move(frame)));
    };
    push(1, 1000, Rate::missing(Reason::FirstSample));
    push(2, 2000, Rate::complete({100, kSecond}));
    push(3, 2500, Rate::complete({200, kSecond / 2}));
    const auto summary = history.summarize("read_rate", 0, 3 * kSecond, kFirst);
    ASSERT_TRUE(summary);
    EXPECT_EQ(summary->samples, 2u);
    EXPECT_EQ(summary->covered, 1500ms);
    EXPECT_EQ(summary->missing, 1500ms);
    EXPECT_DOUBLE_EQ(*summary->mean, 200.0); // 300 bytes in 1.5 s, not the plain average of 250.
    const auto clipped = history.summarize("read_rate", 1'750'000'000, 2 * kSecond, kFirst);
    ASSERT_TRUE(clipped);
    EXPECT_EQ(clipped->covered, 250ms);
    EXPECT_DOUBLE_EQ(*clipped->mean, 100.0);
}

TEST(MonitoringHistoryTest, OverlappingRatesNeverCoverAMomentTwice) {
    History history;
    for (const std::uint64_t half_seconds : {4u, 5u}) {
        const auto end = half_seconds * kSecond / 2;
        auto data = counters(end);
        data.rows = {process(1, 5, "a")};
        data.rows[0].read = {end, end};
        auto frame = sample(std::move(data), half_seconds);
        frame.rates[0].io_read = Rate::complete({half_seconds, kSecond});
        history.push(share(std::move(frame)));
    }
    const auto summary = history.summarize("read_rate", kSecond, 5 * kSecond / 2, kFirst);
    ASSERT_TRUE(summary);
    EXPECT_EQ(summary->covered, 1500ms);
    EXPECT_EQ(summary->missing, 0ns);
    EXPECT_NEAR(*summary->mean, (4.0 + 5.0 * 0.5) / 1.5, 1e-9);
}

TEST(MonitoringHistoryTest, AReportedMissedStartIsAGapEvenWhenTheClockLooksRegular) {
    History history;
    history.push(level(1, 1, Counter::complete(1)));
    auto late = *level(3, 2, Counter::complete(2));
    late.missed_before = 1;
    history.push(share(std::move(late)));
    const auto points = history.series("rss_bytes", kFirst);
    ASSERT_TRUE(points);
    EXPECT_EQ(values(*points), (std::vector<std::optional<double>>{1.0, std::nullopt, 2.0}));
    EXPECT_GT((*points)[1].time_ns, (*points)[0].time_ns);
    EXPECT_LT((*points)[1].time_ns, (*points)[2].time_ns);
}

TEST(MonitoringHistoryTest, HostSharesUseTheFrameBeforeThemAsBaseline) {
    History history;
    for (std::uint64_t i = 1; i <= 3; ++i) {
        auto data = counters(i * kSecond);
        data.host.emplace().read = data.collection;
        auto frame = sample(std::move(data), i);
        frame.host_rates.cpu = i == 1 ? peelf::Reading<peelf::Share>::missing(Reason::FirstSample)
                                      : peelf::Reading<peelf::Share>::complete({i, 10});
        history.push(share(std::move(frame)));
    }
    const auto summary = history.summarize("host_cpu_percent", kSecond, 3 * kSecond);
    ASSERT_TRUE(summary);
    EXPECT_EQ(summary->covered, 2s);
    EXPECT_DOUBLE_EQ(*summary->mean, 25.0);
    const auto points = history.series("host_cpu_percent");
    ASSERT_TRUE(points);
    EXPECT_EQ(values(*points), (std::vector<std::optional<double>>{std::nullopt, 20.0, 30.0}));
    EXPECT_EQ((*points)[0].reason, Reason::FirstSample);
    EXPECT_FALSE(history.series("rss_bytes"));
}

TEST(MonitoringHistoryTest, GrowthComparesIdenticalInstancesOnly) {
    constexpr auto kMax = std::numeric_limits<std::uint64_t>::max();
    const auto build = [](std::uint64_t sequence, std::vector<peelf::ProcessCounters> rows) {
        auto data = counters(sequence * kSecond);
        data.rows = std::move(rows);
        return share(sample(std::move(data), sequence));
    };
    auto ended = process(9, 1, "ended", Counter::complete(99'999));
    History history;
    history.push(build(1, {process(1, 1, "grew", Counter::complete(100)),
                           process(2, 1, "shrank", Counter::complete(1000)),
                           process(3, 1, "reused", Counter::complete(1)),
                           process(4, 1, "denied", Counter::complete(1)),
                           process(5, 1, "bound", Counter::complete(1)),
                           process(6, 1, "same", Counter::complete(5)),
                           process(7, 1, "huge", Counter::complete(0)),
                           process(8, 1, "also", Counter::complete(0)), ended}));
    ended.resident_bytes = Counter::complete(0);
    ended.lifecycle = peelf::Lifecycle::Exited;
    history.push(build(2, {process(1, 1, "grew", Counter::complete(150)),
                           process(2, 1, "shrank", Counter::complete(300)),
                           process(3, 2, "reused", Counter::complete(90'000)),
                           process(4, 1, "denied", Counter::missing(Reason::Denied)),
                           process(5, 1, "bound", Counter::lower_bound(90'000)),
                           process(6, 1, "same", Counter::complete(5)),
                           process(7, 1, "huge", Counter::complete(kMax)),
                           process(8, 1, "also", Counter::complete(50)), ended}));
    const auto rows = history.growth("rss_bytes", {1, 1}, {1, 2}, 10);
    ASSERT_TRUE(rows);
    std::vector<std::pair<std::string, std::int64_t>> changes;
    for (const auto& row : *rows) {
        changes.emplace_back(row.name, row.change);
    }
    EXPECT_EQ(changes, (std::vector<std::pair<std::string, std::int64_t>>{
                           {"shrank", -700}, {"grew", 50}, {"also", 50}, {"same", 0}}));
    EXPECT_EQ((*rows)[0].before, 1000u);
    EXPECT_EQ((*rows)[0].after, 300u);
    const auto limited = history.growth("rss_bytes", {1, 1}, {1, 2}, 1);
    ASSERT_TRUE(limited);
    EXPECT_EQ(limited->size(), 1u);

    EXPECT_NE(history.growth("rss_bytes", {1, 7}, {1, 2}, 1).error().message.find("Frame 7"),
              std::string::npos);
    EXPECT_FALSE(history.growth("cpu_percent", {1, 1}, {1, 2}, 1));
    EXPECT_FALSE(history.growth("pid", {1, 1}, {1, 2}, 1));
    EXPECT_FALSE(history.growth("rss_bytes", {1, 1}, {1, 2}, 0));
}

} // namespace
