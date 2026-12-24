#include <peelf/monitoring/recording.hpp>
#include <peelf/monitoring/sample_table.hpp>
#include <peelf/cli/headless_cli.hpp>
#include <peelf/storage/output.hpp>
#include "test_temp_dir.hpp"

#include <gtest/gtest.h>
#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <sstream>
#include <thread>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#elif defined(__linux__)
#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace {
using namespace peelf;
using namespace std::chrono_literals;
using Count = Reading<std::uint64_t>;

CounterFrame example(std::uint64_t n) {
    const auto time = n * 1000000000;
    CounterFrame frame{.scope = CaptureScope{"capture:example"}, .cpu_units_per_second = 100,
                       .logical_cpus = Reading<std::uint32_t>::complete(4),
                       .collection = {time - 1, time}};
    frame.rows.push_back({.pid = 42, .name = "demo",
        .creation = CreationStamp{17, CreationUnit::LinuxTicksSinceBoot},
        .read = frame.collection, .cpu_user = Count::complete(30 * n),
        .cpu_kernel = Count::complete(0), .resident_bytes = Count::complete(0),
        .io_read_bytes = Count::complete(UINT64_MAX - 4 + n), .object_count = Count::missing(ReadingReason::Denied)});
    return frame;
}

class Observer final : public IProcessObserver {
public:
    std::atomic<unsigned> calls{};
    std::mutex mutex;
    std::condition_variable_any cv;
    bool hold{true};
    bool entered{};
    bool fail{};
    Result<CounterFrame> collect(const SampleRequest&, std::stop_token stop) override {
        std::unique_lock lock(mutex);
        const auto n = ++calls;
        entered = true;
        cv.notify_all();
        cv.wait(lock, stop, [&] { return !hold; });
        if (fail) { throw std::runtime_error("failed"); }
        auto frame = example(n);
        frame.collection = {n * 20000000ULL - 1, n * 20000000ULL};
        frame.rows[0].read = frame.collection;
        return frame;
    }
    Result<ProcessDetail> detail(const DetailRequest&, std::stop_token) override {
        return make_error("unexpected local query");
    }
    void release() {
        std::lock_guard lock(mutex);
        hold = false;
        cv.notify_all();
    }
};

TEST(ProcessSamplerTest, DropsLateGenerationAndSharesOneCollectionWithoutWaitingForSlowReaders) {
    auto observer = std::make_unique<Observer>();
    auto* gate = observer.get();
    ProcessSampler sampler(std::move(observer), {.min_interval = 1ms});
    SampleRequest request{.interval = 20ms};
    auto a = sampler.subscribe(request, 4);
    ASSERT_TRUE(a);
    {
        std::unique_lock lock(gate->mutex);
        ASSERT_TRUE(gate->cv.wait_for(lock, 3s, [&] { return gate->entered; }));
    }
    auto b = sampler.subscribe(request, 4);
    auto slow = sampler.subscribe(request);
    ASSERT_TRUE(b && slow);
    gate->release();
    auto one = a->wait_next();
    auto two = b->wait_next();
    ASSERT_TRUE(one && two);
    EXPECT_EQ(one->frame, two->frame);
    EXPECT_EQ(one->frame->sequence, 2u);
    EXPECT_EQ(one->frame->missed_before, 1u);
    EXPECT_EQ(one->frame->rates.front().cpu.reason(), ReadingReason::FirstSample);
    ASSERT_TRUE(a->wait_next());
    ASSERT_TRUE(a->wait_next());
    auto latest = slow->try_next();
    ASSERT_TRUE(latest);
    EXPECT_GE(latest->coalesced, 2u);
    EXPECT_TRUE(latest->frame->rates.front().cpu.value());
    std::stop_source cancelled;
    cancelled.request_stop();
    EXPECT_FALSE(a->wait_next(cancelled.get_token()));
}

TEST(ProcessSamplerTest, AgeUsesOnlyTheSourceClockAndRetainsTheMeasuredValue) {
    EXPECT_FALSE(sample_age(100, 99, 10ns));
    ASSERT_TRUE(sample_age(100, 125, 10ns));
    EXPECT_FALSE(sample_age(100, 125, 10ns)->stale);
    const auto age = sample_age(100, 126, 10ns);
    ASSERT_TRUE(age);
    EXPECT_TRUE(age->stale);
    EXPECT_EQ(age->age_ns, 26u);
    EXPECT_EQ(Count::complete(0).as_stale().value(), 0u);
}

TEST(ProcessSamplerTest, ProjectionRoundsHalfEvenWithoutDroppingFullWidthBits) {
    auto frame = std::make_shared<SampleFrame>();
    frame->counters = example(1);
    auto& rate = frame->rates.emplace_back();
    rate.cpu = Reading<Ratio>::complete({17, 640000000}); // 26.5625
    rate.io_read = Reading<Ratio>::complete({UINT64_MAX, 1000000000});
    rate.io_write = Reading<Ratio>::complete({3, 2000000000000}); // 0.0015
    auto table = project_sample({frame, 0});
    EXPECT_EQ(table.rows.front()[2].second, "26.562");
    EXPECT_EQ(table.rows.front()[7].second, "18446744073709551615.000");
    EXPECT_EQ(table.rows.front()[8].second, "0.002");
    rate.io_read = Reading<Ratio>::complete({UINT64_MAX - 1, UINT64_MAX});
    table = project_sample({frame, 0});
    EXPECT_EQ(table.rows.front()[7].second, "1000000000.000");
}

TEST(ProcessSamplerTest, LimitsFailureAndShutdownWakeWaiters) {
    std::optional<Subscription> kept;
    {
        auto observer = std::make_unique<Observer>();
        ProcessSampler sampler(std::move(observer), {.max_subscribers = 1});
        EXPECT_FALSE(sampler.subscribe({.interval = 1ms}));
        EXPECT_FALSE(sampler.subscribe({}, 65));
        auto sub = sampler.subscribe();
        ASSERT_TRUE(sub);
        EXPECT_FALSE(sampler.subscribe());
        kept.emplace(std::move(*sub));
    }
    EXPECT_FALSE(kept->wait_next());
    auto observer = std::make_unique<Observer>();
    observer->fail = true;
    observer->hold = false;
    ProcessSampler sampler(std::move(observer));
    auto sub = sampler.subscribe();
    ASSERT_TRUE(sub);
    EXPECT_FALSE(sub->wait_next());
}

TEST(ProcessSamplerTest, AReadThatFailsAfterASuccessIsRetriedAndFiveInARowEndTheSource) {
    class Flaky final : public IProcessObserver {
    public:
        std::atomic<unsigned> calls{};
        Result<CounterFrame> collect(const SampleRequest&, std::stop_token) override {
            const auto n = ++calls;
            if (n == 2 || n > 3) { return make_error("process.proc_unavailable"); }
            return example(n);
        }
        Result<ProcessDetail> detail(const DetailRequest&, std::stop_token) override {
            return make_error("unexpected");
        }
    };
    auto observer = std::make_unique<Flaky>();
    auto* counted = observer.get();
    ProcessSampler sampler(std::move(observer), {.min_interval = 1ms});
    auto reader = sampler.subscribe({.interval = 2ms}, 8);
    ASSERT_TRUE(reader);
    EXPECT_TRUE(reader->wait_next());
    EXPECT_TRUE(reader->wait_next()) << "The second read failed and the third did not";
    const auto ended = reader->wait_next();
    ASSERT_FALSE(ended);
    EXPECT_EQ(ended.error().message, "process.proc_unavailable");
    EXPECT_TRUE(reader->finished());
    EXPECT_EQ(counted->calls, 8u);
    EXPECT_EQ(sampler.status().failed, 6u);
}

TEST(ProcessSamplerTest, ADetailThatHangsReturnsAtItsDeadlineAndKeepsItsPlace) {
    class Hanging final : public IProcessObserver {
    public:
        std::mutex mutex;
        std::condition_variable cv;
        bool hold{true};
        std::atomic<unsigned> calls{};
        Result<CounterFrame> collect(const SampleRequest&, std::stop_token) override {
            return example(1);
        }
        Result<ProcessDetail> detail(const DetailRequest& request, std::stop_token) override {
            ++calls;
            std::unique_lock lock(mutex);
            cv.wait(lock, [&] { return !hold; });  // A system call that ignores cancellation.
            return ProcessDetail{.target = request.target, .kind = request.kind};
        }
    };
    auto observer = std::make_unique<Hanging>();
    auto* hanging = observer.get();
    ProcessSampler sampler(std::move(observer), {.max_concurrent_details = 1});
    const auto ask = [&](ProcessId pid) {
        return sampler.detail({.target = {CaptureScope{"capture:example"},
                                          {pid, {17, CreationUnit::LinuxTicksSinceBoot}}},
                               .deadline = std::chrono::steady_clock::now() + 30ms});
    };
    const auto begin = std::chrono::steady_clock::now();
    EXPECT_FALSE(ask(1));
    EXPECT_FALSE(ask(2));  // The first call still runs, so this one never starts.
    EXPECT_LT(std::chrono::steady_clock::now() - begin, 5s);
    EXPECT_EQ(hanging->calls, 1u);
    {
        const std::lock_guard lock(hanging->mutex);
        hanging->hold = false;
    }
    hanging->cv.notify_all();
}

TEST(ProcessSamplerTest, RecordingRecomputesRatesPreservesCountersAndBreaksAtSeekAndGap) {
    peelf_test::ScopedTempDir tmp("peelf_sampling");
    const auto path = tmp / "sample.pfs";
    ProcessRecording recording(1s);
    for (unsigned i = 1; i <= 3; ++i) {
        auto frame = std::make_shared<SampleFrame>();
        frame->sequence = i;
        frame->counters = example(i);
        ASSERT_TRUE(recording.append({frame, i == 3 ? 1u : 0u}));
    }
    ASSERT_TRUE(recording.save(path));
    EXPECT_FALSE(recording.save(path));
    auto loaded = ProcessRecording::load(path);
    ASSERT_TRUE(loaded);
    ProcessReplay replay(std::move(*loaded));
    auto first = replay.next();
    ASSERT_TRUE(first);
    EXPECT_EQ(first->frame->rates.front().cpu.reason(), ReadingReason::FirstSample);
    const auto& row = first->frame->counters.rows.front();
    EXPECT_EQ(row.resident_bytes.value(), 0u);
    EXPECT_EQ(row.io_read_bytes.value(), UINT64_MAX - 3);
    EXPECT_EQ(row.object_count.reason(), ReadingReason::Denied);
    EXPECT_EQ(row.io_write_ops.reason(), ReadingReason::NotCaptured);
    auto second = replay.next();
    ASSERT_TRUE(second);
    EXPECT_EQ(second->frame->rates.front().one_core_percent(100), 30.0);
    EXPECT_EQ(second->frame->rates.front().host_percent(second->frame->counters), 7.5);
    EXPECT_EQ(inventory_rows(*second->frame).front().cpu_percent, 30.0);
    auto third = replay.next();
    ASSERT_TRUE(third);
    EXPECT_FALSE(third->frame->rates.front().cpu.value());
    EXPECT_FALSE(replay.next());
    ASSERT_TRUE(replay.seek(1));
    EXPECT_FALSE(replay.next()->frame->rates.front().cpu.value());
    EXPECT_FALSE(replay.seek(3));

    const std::string name = path.string();
    const auto script = tmp / "sample.lua";
    ASSERT_TRUE(storage::save_file(script, "local s=peelf.process_sample(); print(s.rows[1].cpu_one_core_percent, s.rows[1].objects)", storage::report_output));
    const std::string script_name = script.string();
    for (std::string_view format : {"json", "csv", "text", "tui", "lua"}) {
        const bool lua = format == "lua";
        const std::array<std::string_view, 6> args{"--processes", "--replay", name, "--rates",
            lua ? "--script" : "--format", lua ? std::string_view(script_name) : format};
        std::ostringstream output, errors;
        std::istringstream input("q\n");
        EXPECT_EQ(viewer::run_process_cli(args, input, output, errors), 0) << errors.str();
        EXPECT_NE(output.str().find("30.000"), std::string::npos) << format;
        EXPECT_NE(output.str().find("denied"), std::string::npos) << format;
    }
    ASSERT_TRUE(storage::save_file(path, "PEELF-SAMPLES/1\n1000 18446744073709551615 ", storage::report_output));
    EXPECT_FALSE(ProcessRecording::load(path));
}

#if defined(_WIN32) || defined(__linux__)
TEST(ProcessObserverTest, HostTotalsDescribeThisMachineAndMovingCountersNeverRunBackwards) {
    const auto observer = create_native_process_observer();
    const SampleRequest request{.groups = kAllMetricGroups};
    const auto first = observer->collect(request, {});
    std::this_thread::sleep_for(100ms);
    const auto second = observer->collect(request, {});
    ASSERT_TRUE(first);
    ASSERT_TRUE(second);
    ASSERT_TRUE(first->host);
    ASSERT_TRUE(second->host);
    const auto& host = *second->host;
    EXPECT_EQ(host.cores.size(), second->logical_cpus.value().value_or(0));
    EXPECT_GT(host.memory_total_bytes.value().value_or(0), 0u);
    EXPECT_LE(host.memory_available_bytes.value().value_or(0), *host.memory_total_bytes.value());
    EXPECT_GE(host.uptime_ns.value().value_or(0), first->host->uptime_ns.value().value_or(0));
    EXPECT_GT(host.cpu.total.value().value_or(0), first->host->cpu.total.value().value_or(0));
    EXPECT_GE(host.cpu.busy.value().value_or(0), first->host->cpu.busy.value().value_or(0));
    EXPECT_LE(host.cpu.busy.value().value_or(0), host.cpu.total.value().value_or(0));
    EXPECT_EQ(host.filesystems_reason, ReadingReason::None);
    for (const auto& volume : host.filesystems) {
        if (volume.total_bytes.value() && volume.available_bytes.value()) {
            EXPECT_LE(*volume.available_bytes.value(), *volume.total_bytes.value()) << volume.name;
        }
    }
    // Windows denies the times of protected processes, but its process list counts their threads.
    for (const auto& row : second->rows) {
        if (row.name == "System") { EXPECT_GT(row.thread_count.value().value_or(0), 0u); }
    }
}

TEST(ProcessObserverTest, SelfHasFreshPinnedCountersAndBoundedIdentityCheckedDetails) {
    auto session = create_native_process_backend()->open_process(current_process_id());
    ASSERT_TRUE(session);
    const auto key = (*session)->process_key();
    ASSERT_TRUE(key);
    auto first = (*session)->sample_counters();
    ASSERT_TRUE(first);
    std::jthread worker([](std::stop_token stop) {
        while (!stop.stop_requested()) { std::this_thread::sleep_for(2ms); }
    });
    auto next = (*session)->sample_counters();
    ASSERT_TRUE(next);
    const auto& row = next->rows.front();
    EXPECT_EQ(row.creation, key->instance.creation);
    EXPECT_GE(row.read.end_ns, first->rows.front().read.end_ns);
    EXPECT_GT(row.thread_count.value(), first->rows.front().thread_count.value());
    EXPECT_TRUE(row.io_read_bytes.value());
    EXPECT_TRUE(row.io_write_ops.value());
    ProcessSampler sampler;
    // Isolate the row budget from scheduling delays on a busy CI host.
    auto detail = sampler.detail({.target = *key, .kind = DetailKind::Threads,
                                  .deadline = std::chrono::steady_clock::now() + 2s, .max_rows = 1});
    ASSERT_TRUE(detail) << detail.error().message;
    EXPECT_EQ(detail->covered, 1u);
    auto expired = sampler.detail({.target = *key, .deadline = std::chrono::steady_clock::now() - 1s});
    ASSERT_FALSE(expired);
    EXPECT_EQ(expired.error().message, "process.cancelled");
    EXPECT_EQ(detail->status.availability, Availability::Partial);
    auto bad = *key;
    ++bad.instance.creation.value;
    EXPECT_FALSE(sampler.detail({.target = bad}));
    auto mismatch = create_native_process_observer()->collect({.targets = {bad}}, {});
    ASSERT_TRUE(mismatch);
    ASSERT_EQ(mismatch->rows.size(), 1u);
    EXPECT_EQ(mismatch->rows.front().cpu_user.reason(), ReadingReason::InstanceChanged);
    bad.scope = CaptureScope{"capture:other"};
    EXPECT_FALSE(sampler.detail({.target = bad}));
    std::stop_source cancel;
    cancel.request_stop();
    EXPECT_FALSE(sampler.detail({.target = *key}, cancel.get_token()));
}
#endif

#if defined(__linux__)
TEST(LinuxProcessObserverTest, DescriptorCapDegradesSocketAttribution) {
    struct Files {
        std::vector<int> fds;
        Files() = default;
        Files(const Files&) = delete;
        Files& operator=(const Files&) = delete;
        Files(Files&&) = delete;
        Files& operator=(Files&&) = delete;
        ~Files() { for (int fd : fds) { ::close(fd); } }
    } files;
    files.fds.reserve(4100);
    for (int i{}; i < 4100; ++i) {
        const int fd = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (fd < 0) { GTEST_SKIP() << "descriptor limit below 4100"; }
        files.fds.push_back(fd);
    }
    auto session = create_native_process_backend()->open_process(current_process_id());
    ASSERT_TRUE(session);
    auto detail = inspect_process_internals(**session);
    EXPECT_EQ(detail.handles.status.availability, Availability::Partial);
    EXPECT_FALSE(detail.sockets.status.ok());
}

TEST(LinuxProcessObserverTest, ExitInvalidatesThePinnedDirectoryAndRetainedKey) {
    int channel[2]{};
    ASSERT_EQ(::pipe(channel), 0);
    const auto pid = ::fork();
    if (!pid) {
        ::close(channel[1]);
        char byte{};
        (void)::read(channel[0], &byte, 1);
        ::_exit(0);
    }
    ::close(channel[0]);
    if (pid < 0) {
        ::close(channel[1]);
        FAIL() << "fork failed";
    }
    const auto id = static_cast<ProcessId>(pid);
    const auto birth = query_process_creation_identity(id);
    const auto root = "/proc/" + std::to_string(id);
    const int pin = ::open(root.c_str(), O_DIRECTORY | O_RDONLY | O_CLOEXEC);
    ::close(channel[1]);
    int status{};
    const auto reaped = ::waitpid(pid, &status, 0);
    EXPECT_EQ(reaped, pid);
    ASSERT_GE(pin, 0);
    const int file = ::openat(pin, "stat", O_RDONLY | O_CLOEXEC);
    ::close(pin);
    if (file >= 0) { ::close(file); }
    EXPECT_LT(file, 0);
    ASSERT_TRUE(birth);
    const ProcessInstanceKey key{local_observation_scope(), {id, {*birth, CreationUnit::LinuxTicksSinceBoot}}};
    EXPECT_FALSE(sample_native_process(key));
    EXPECT_FALSE(create_native_process_observer()->detail({.target = key}, {}));
}
#endif

#ifdef _WIN32
TEST(Win32ProcessObserverTest, SelfInspectionNeverSuspendsAnotherInspectorThread) {
    auto session = create_native_process_backend()->open_process(current_process_id());
    ASSERT_TRUE(session);
    std::atomic<ThreadId> peer{};
    std::jthread worker([&](std::stop_token stop) {
        peer.store(::GetCurrentThreadId());
        peer.notify_all();
        while (!stop.stop_requested()) { std::this_thread::sleep_for(1ms); }
    });
    peer.wait(0);
    auto blocked = (*session)->thread_context(peer.load());
    EXPECT_EQ(blocked.status.source, "self_inspection");
    EXPECT_FALSE(blocked.status.has_data());
    EXPECT_FALSE((*session)->is_suspended());
    auto self = (*session)->thread_context(::GetCurrentThreadId());
    EXPECT_TRUE(self.status.has_data());
    EXPECT_NE(self.instruction_pointer, 0u);
}

TEST(Win32ProcessObserverTest, CountsTouchedTailOfLargeCommitWithoutCallingItDirty) {
    constexpr std::size_t mib = 1024 * 1024;
    auto* address = static_cast<unsigned char*>(VirtualAlloc(nullptr, 24 * mib,
        MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    ASSERT_NE(address, nullptr);
    const auto release = [](void* ptr) { VirtualFree(ptr, 0, MEM_RELEASE); };
    const std::unique_ptr<void, decltype(release)> memory(address, release);
    for (std::size_t i = 16 * mib; i < 24 * mib; i += 4096) { address[i] = 1; }
    auto session = create_native_process_backend()->open_process(current_process_id());
    ASSERT_TRUE(session);
    auto regions = (*session)->memory_regions();
    ASSERT_TRUE(regions);
    auto it = std::ranges::find_if(*regions, [&](const auto& r) {
        return r.contains(reinterpret_cast<std::uintptr_t>(address));
    });
    ASSERT_NE(it, regions->end());
    ASSERT_TRUE(it->usage.private_resident_bytes);
    EXPECT_GE(*it->usage.private_resident_bytes, 8 * mib);
    EXPECT_FALSE(it->usage.private_dirty_bytes);
    auto totals = (*session)->memory_summary(*regions);
    ASSERT_TRUE(totals.value);
    EXPECT_TRUE(totals.value->private_commit_bytes);
    EXPECT_FALSE(totals.value->private_dirty_bytes);
}
#endif
} // namespace
