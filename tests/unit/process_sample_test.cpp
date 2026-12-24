#include <gtest/gtest.h>

#include <peelf/monitoring/process_sampler.hpp>

#include <array>
#include <chrono>
#include <cstdint>
#include <format>
#include <limits>
#include <optional>

namespace {

using namespace std::chrono_literals;
using Counter = peelf::Reading<std::uint64_t>;
using Reason = peelf::ReadingReason;
using Capacity = peelf::Reading<std::uint32_t>;
constexpr std::uint64_t kSecond = 1'000'000'000;
constexpr auto kMax = std::numeric_limits<std::uint64_t>::max();
constexpr peelf::CreationStamp kStart{4200, peelf::CreationUnit::LinuxTicksSinceBoot};
constexpr peelf::CreationStamp kWindowsStart{133800000000000000ULL,
                                              peelf::CreationUnit::Windows100nsSince1601};

// Native counter inputs from docs/architecture/process-sampling/cases.json.
// No host API supplies a clock, rate or identity to the replay tests.
peelf::CounterFrame linux_frame() {
    return {.scope = peelf::HostScope{"host:lab-linux", "boot-a", 4026531836u},
            .cpu_units_per_second = 100,
            .logical_cpus = Capacity::complete(8)};
}

peelf::CounterFrame windows_frame() {
    return {.scope = peelf::HostScope{"host:lab-windows", "boot-w", std::nullopt},
            .cpu_units_per_second = 10'000'000,
            .logical_cpus = Capacity::complete(16)};
}

peelf::ProcessCounters sample(std::uint64_t end_ns, std::uint64_t user, std::uint64_t kernel,
                              peelf::CreationStamp creation = kStart) {
    return {.pid = creation == kWindowsStart ? 4312u : 977u,
            .creation = creation,
            .read = {end_ns, end_ns},
            .cpu_user = Counter::complete(user),
            .cpu_kernel = Counter::complete(kernel)};
}

TEST(ProcessSampleTest, FirstSampleIsMissingAndMeasuredZeroIsComplete) {
    const auto frame = linux_frame();
    const auto one = sample(kSecond, 1250, 400);
    const auto first = peelf::derive_rates(frame, {}, frame, one, 1s);
    EXPECT_FALSE(first.cpu.value());
    EXPECT_EQ(first.cpu.reason(), Reason::FirstSample);
    EXPECT_EQ(first.host_share, Reason::FirstSample);

    const auto two = sample(2 * kSecond, 1250, 400);
    const auto zero = peelf::derive_rates(frame, one, frame, two, 1s);
    EXPECT_EQ(zero.cpu.availability(), peelf::CaptureAvailability::Complete);
    EXPECT_EQ(zero.cpu.value(), (peelf::Ratio{0, kSecond}));
    EXPECT_EQ(zero.host_percent(frame), 0.0);
}

TEST(ProcessSampleTest, LinuxTicksAndWindowsMultiCoreRetainExactRatios) {
    const auto linux_source = linux_frame();
    const auto lin = peelf::derive_rates(linux_source, sample(kSecond, 1250, 400), linux_source,
                                         sample(2'002'000'000, 1310, 415), 1s);
    EXPECT_EQ(lin.cpu.value(), (peelf::Ratio{75, 1'002'000'000}));
    ASSERT_TRUE(lin.host_percent(linux_source));
    EXPECT_EQ(std::format("{:.3f}", *lin.one_core_percent(100)), "74.850");
    EXPECT_EQ(std::format("{:.3f}", *lin.host_percent(linux_source)), "9.356");

    const auto win_source = windows_frame();
    const auto win = peelf::derive_rates(win_source, sample(kSecond, 140625000, 31250000, kWindowsStart),
                                         win_source, sample(2'015'000'000, 162500000, 33593750, kWindowsStart),
                                         1s);
    EXPECT_EQ(win.cpu.value(), (peelf::Ratio{24'218'750, 1'015'000'000}));
    ASSERT_TRUE(win.host_percent(win_source));
    EXPECT_EQ(std::format("{:.3f}", *win.one_core_percent(10'000'000)), "238.608");
    EXPECT_EQ(std::format("{:.3f}", *win.host_percent(win_source)), "14.913");
}

TEST(ProcessSampleTest, CounterAvailabilityIsIndependentAndStaleRetainsOnlyOldEvidence) {
    const auto frame = linux_frame();
    auto one = sample(kSecond, 10, 5);
    auto two = sample(2 * kSecond, 20, 5);
    one.io_read_bytes = two.io_read_bytes = Counter::missing(Reason::Denied);
    const auto result = peelf::derive_rates(frame, one, frame, two, 1s);
    EXPECT_EQ(result.one_core_percent(100), 10.0);
    EXPECT_FALSE(result.io_read.value());
    EXPECT_EQ(result.io_read.reason(), Reason::Denied);
    EXPECT_EQ(Counter::missing(Reason::Redacted).availability(), peelf::CaptureAvailability::Redacted);
    EXPECT_EQ(Counter::lower_bound(0).availability(), peelf::CaptureAvailability::Partial);
    EXPECT_EQ(Counter::missing(Reason::Denied).as_stale().reason(), Reason::Denied);
    two.cpu_user = two.cpu_user.as_stale();
    EXPECT_EQ(two.cpu_user.value(), 20u);
    EXPECT_EQ(peelf::derive_rates(frame, one, frame, two, 1s).cpu.reason(), Reason::PreviouslyObserved);
    two.cpu_user = Counter::missing(Reason::InstanceChanged);
    EXPECT_EQ(peelf::derive_rates(frame, one, frame, two, 1s).cpu.reason(), Reason::InstanceChanged);
    two.cpu_user = Counter::complete(30);
    two.lifecycle = peelf::Lifecycle::Exited;
    two.resident_bytes = Counter::missing(Reason::Exited);
    EXPECT_EQ(peelf::derive_rates(frame, one, frame, two, 1s).one_core_percent(100), 20.0);
    EXPECT_EQ(peelf::derive_rates(frame, two, frame, sample(3 * kSecond, 40, 5), 1s).cpu.reason(),
              Reason::FirstSample);
}

TEST(ProcessSampleTest, LowerCounterEvenWithIncreasingSumIsNeverAZeroOrWrappedDelta) {
    const auto frame = linux_frame();
    const auto first = sample(kSecond, 500, 100);
    const auto reset = sample(2 * kSecond, 300, 100);
    EXPECT_EQ(peelf::derive_rates(frame, first, frame, reset, 1s).cpu.reason(), Reason::CounterDecreased);
    EXPECT_EQ(peelf::derive_rates(frame, first, frame, sample(2 * kSecond, 700, 99), 1s).cpu.reason(),
              Reason::CounterDecreased);
    EXPECT_EQ(peelf::derive_rates(frame, reset, frame, sample(3 * kSecond, 350, 100), 1s)
                  .one_core_percent(100), 50.0);
    EXPECT_EQ(peelf::derive_rates(frame, first, frame, sample(kSecond, 510, 100), 1s).cpu.reason(),
              Reason::NonpositiveInterval);
}

TEST(ProcessSampleTest, ContinuityCutoffAndIndependentHostCapacity) {
    const auto frame = linux_frame();
    const auto first = sample(kSecond, 500, 100);
    const auto late = sample(5 * kSecond, 900, 100);
    EXPECT_EQ(peelf::derive_rates(frame, first, frame, late, 1s).cpu.reason(), Reason::MissingInterval);
    EXPECT_EQ(peelf::derive_rates(frame, late, frame, sample(6 * kSecond, 925, 100), 1s)
                  .one_core_percent(100), 25.0);
    EXPECT_TRUE(peelf::derive_rates(frame, first, frame, sample(3'500'000'000, 510, 100), 1s)
                    .cpu.value());
    EXPECT_FALSE(peelf::derive_rates(frame, first, frame, sample(3'500'000'001, 510, 100), 1s)
                     .cpu.value());
    EXPECT_TRUE(peelf::derive_rates(frame, first, frame, sample(kMax, 510, 100),
                                    std::chrono::nanoseconds::max()).cpu.value());

    auto fewer = frame;
    fewer.logical_cpus = Capacity::complete(4);
    const auto result = peelf::derive_rates(frame, first, fewer, sample(2 * kSecond, 600, 100), 1s);
    EXPECT_EQ(result.one_core_percent(100), 100.0);
    EXPECT_EQ(result.host_share, Reason::CapacityChanged);
    EXPECT_FALSE(result.host_percent(fewer));
}

TEST(ProcessSampleTest, ReuseAndScopeChangesInvalidateEvenIncreasingCounters) {
    const auto frame = linux_frame();
    const auto first = sample(kSecond, 500, 100);
    auto second = sample(2 * kSecond, 560, 110);
    for (const peelf::IdentityScope& scope : std::array<peelf::IdentityScope, 4>{
             peelf::HostScope{"host:lab-linux", "boot-b", 4026531836u},
             peelf::HostScope{"host:other", "boot-a", 4026531836u},
             peelf::HostScope{"host:lab-linux", "boot-a", 2u}, peelf::CaptureScope{"capture:abc"}}) {
        auto other = frame;
        other.scope = scope;
        EXPECT_EQ(peelf::derive_rates(frame, first, other, second, 1s).cpu.reason(), Reason::InstanceChanged);
    }
    second.creation->value = 9100;
    EXPECT_EQ(peelf::derive_rates(frame, first, frame, second, 1s).cpu.reason(), Reason::InstanceChanged);
    second.creation.reset();
    EXPECT_EQ(peelf::derive_rates(frame, first, frame, second, 1s).cpu.reason(), Reason::IdentityUnproven);
}

TEST(ProcessSampleTest, FullWidthCountersSubtractBeforeConversionAndOverflowIsExplicit) {
    const auto frame = windows_frame();
    auto one = sample(kSecond, kMax - 5, kMax - 4, kWindowsStart);
    auto two = sample(2 * kSecond, kMax, kMax, kWindowsStart);
    one.io_read_bytes = Counter::complete(18446744073709550000ULL);
    two.io_read_bytes = Counter::complete(18446744073709551001ULL);
    const auto rates = peelf::derive_rates(frame, one, frame, two, 1s);
    EXPECT_EQ(rates.io_read.value(), (peelf::Ratio{1001, kSecond}));
    EXPECT_EQ(rates.cpu.value(), (peelf::Ratio{9, kSecond}));
    one.cpu_user = one.cpu_kernel = Counter::complete(0);
    EXPECT_EQ(peelf::derive_rates(frame, one, frame, two, 1s).cpu.reason(), Reason::Overflow);
    EXPECT_FALSE((peelf::CpuObservation{kMax, 1, 100, 0}).total_ns());
    EXPECT_FALSE((peelf::CpuObservation{kMax, 0, 100, 0}).total_ns());
    EXPECT_EQ((peelf::CpuObservation{1250, 400, 100, 0}).total_ns(), 16'500'000'000ULL);
}

TEST(ProcessSampleTest, ReplayUsesSourceUnitsAndCannotFillMissingValuesFromLocalHost) {
    auto win = windows_frame();
    win.scope = peelf::CaptureScope{"capture:win-ledger"};
    auto recorded = sample(2 * kSecond, 12500000, 2156250, kWindowsStart);
    recorded.io_read_bytes = Counter::missing(Reason::NotCaptured);
    const auto rates = peelf::derive_rates(win, sample(kSecond, 10000000, 2000000, kWindowsStart),
                                           win, recorded, 1s);
    ASSERT_TRUE(rates.cpu.value());
    EXPECT_EQ(std::format("{:.3f}", *rates.one_core_percent(win.cpu_units_per_second)), "26.562");
    EXPECT_EQ(rates.io_read.reason(), Reason::NotCaptured);
    auto lin = linux_frame();
    lin.scope = peelf::CaptureScope{"capture:linux-meter"};
    EXPECT_EQ(peelf::derive_rates(lin, sample(kSecond, 120, 30), lin, sample(2 * kSecond, 150, 31),
                                  1s).one_core_percent(lin.cpu_units_per_second), 31.0);
}

TEST(ProcessSampleTest, ConsumerRetainsOnlyAcceptedBaselinesAndNeverTransfersAcrossPidReuse) {
    peelf::SampleHistory baselines;
    auto row = sample(kSecond, 0, 0);
    const auto read = [&](std::uint64_t end, std::uint64_t user) {
        row.read.end_ns = end;
        row.cpu_user = Counter::complete(user);
        peelf::SampleFrame frame{.counters = linux_frame()};
        frame.counters.rows.push_back(row);
        baselines.apply(frame, 1s);
        return frame.rates.front().one_core_percent(100);
    };
    EXPECT_FALSE(read(kSecond, 500));
    EXPECT_FALSE(read(kSecond, 510));
    EXPECT_EQ(read(2 * kSecond, 550), 50.0);
    row.creation->value = 9100;
    EXPECT_FALSE(read(3 * kSecond, 560));
    EXPECT_EQ(read(4 * kSecond, 570), 10.0);
    baselines.reset();
    EXPECT_FALSE(read(kSecond, 500));
    // Cancelled or stale work never reaches the consumer. Compare accepted end times.
    EXPECT_EQ(read(3 * kSecond, 600), 50.0);
    baselines.reset();
    EXPECT_FALSE(read(kSecond, 500));
    const auto percent = read(2'100'000'000, 560);
    ASSERT_TRUE(percent);
    EXPECT_EQ(std::format("{:.3f}", *percent), "54.545");
    row.creation.reset();
    EXPECT_FALSE(read(3 * kSecond, 570));
}

TEST(ProcessSampleTest, ThreadRatesRequireParentAndThreadCreationAndPreserveValidZero) {
    peelf::CpuBaselines baselines;
    peelf::ProcessInstanceKey process{linux_frame().scope, {977, kStart}};
    std::array<peelf::ThreadInfo, 1> threads{};
    auto& row = threads.front();
    row.tid = 981;
    row.creation = peelf::CreationStamp{4300, peelf::CreationUnit::LinuxTicksSinceBoot};
    row.cpu_observation = peelf::CpuObservation{50, 10, 100, kSecond};
    baselines.update(threads, process, 1s);
    EXPECT_FALSE(row.cpu_percent);
    row.creation->value = 9200;
    row.cpu_observation = peelf::CpuObservation{80, 12, 100, 2 * kSecond};
    baselines.update(threads, process, 1s);
    EXPECT_FALSE(row.cpu_percent);
    row.cpu_observation = peelf::CpuObservation{180, 12, 100, 3 * kSecond};
    baselines.update(threads, process, 1s);
    EXPECT_EQ(row.cpu_percent, 100.0);
    EXPECT_EQ(row.kernel_share, 0.0);
    row.cpu_observation = peelf::CpuObservation{180, 12, 100, 4 * kSecond};
    baselines.update(threads, process, 1s);
    EXPECT_EQ(row.cpu_percent, 0.0);
    EXPECT_FALSE(row.kernel_share);
    row.cpu_observation = peelf::CpuObservation{200, 17, 100, 5 * kSecond};
    baselines.update(threads, process, 1s);
    EXPECT_EQ(row.cpu_percent, 25.0);
    EXPECT_EQ(row.kernel_share, 0.2);
    ++process.instance.creation.value;
    row.cpu_observation->read_end_ns += kSecond;
    baselines.update(threads, process, 1s);
    EXPECT_FALSE(row.cpu_percent);
    row.cpu_observation->read_end_ns += kSecond;
    baselines.update(threads, std::nullopt, 1s);
    EXPECT_FALSE(row.cpu_percent);
    EXPECT_FALSE(row.kernel_share);
}

}  // namespace
