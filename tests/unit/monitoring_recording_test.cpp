#include <peelf/monitoring/sources.hpp>

#include "monitoring_test_frames.hpp"
#include "test_temp_dir.hpp"

#include <peelf/storage/output.hpp>

#include <fstream>
#include <optional>
#include <random>
#include <sstream>
#include <thread>

#ifndef _WIN32
#include <unistd.h>
#endif

namespace {

using namespace std::chrono_literals;
using namespace monitoring_test;
using namespace peelf;
using peelf::monitoring::ReplaySource;
using peelf::monitoring::StandardInput;
using peelf::monitoring::StreamSource;

/// One process that adds ten ticks a second, and a host with one of everything.
std::shared_ptr<SampleFrame> frame_at(std::uint64_t sequence, std::uint64_t end_ns) {
    auto data = counters(end_ns);
    data.labels = {"1000", "/user.slice/user-1000.slice", "in a job", ""};
    auto row = process(977, 4200, "meter", Counter::complete(8'388'608));
    row.read = {end_ns - 500, end_ns - 400};
    row.cpu_user = Counter::complete(end_ns / 100'000'000);
    row.cpu_kernel = Counter::complete(0);
    row.io_read_bytes = Counter::missing(Reason::Denied);
    row.thread_count = Counter::lower_bound(3);
    row.object_count = Counter::complete(9).as_stale();
    using Label = Reading<std::uint32_t>;
    row.owner = Label::complete(0);
    row.cgroup = Label::complete(1);
    row.service = Label::complete(3);
    row.job = Label::complete(2);
    data.rows.push_back(row);
    HostCounters host;
    host.read = {end_ns - 900, end_ns - 800};
    host.cpu = {Counter::complete(end_ns / 40'000'000), Counter::complete(end_ns / 10'000'000)};
    host.cores = {{.id = 5, .time = {Counter::complete(1), Counter::complete(2)}}};
    host.cores_reason = Reason::None;
    host.load_1m = Counter::complete(1250);
    host.commit_used_bytes = Counter::complete(77);
    host.pressure.io_full = Counter::complete(12);
    host.devices = {{.name = "nvme0n1", .read_bytes = Counter::complete(4 * end_ns / kSecond)}};
    host.devices_reason = Reason::None;
    host.interfaces = {{.name = "lo\n", .loopback = true, .receive_bytes = Counter::complete(5)}};
    host.interfaces_reason = Reason::None;
    host.filesystems = {{.name = "/", .type = "ext4", .total_bytes = Counter::complete(10),
                         .available_bytes = Counter::complete(4)}};
    host.filesystems_reason = Reason::Denied;
    data.host = std::move(host);
    return std::make_shared<SampleFrame>(sample(std::move(data), sequence));
}

ProcessRecording steady(std::uint64_t count, RecordingEnd end = {}) {
    ProcessRecording out(1s);
    for (std::uint64_t i = 1; i <= count; ++i) {
        EXPECT_TRUE(out.append({frame_at(i, i * kSecond), 0}));
    }
    out.finish(std::move(end));
    return out;
}

std::string stream_text(std::uint64_t count, std::optional<RecordingEnd> end) {
    SampleEncoder encoder(1s);
    auto text = encoder.header().value();
    for (std::uint64_t i = 1; i <= count; ++i) {
        text += encoder.frame({frame_at(i, i * kSecond), 0}).value();
    }
    return end ? text + encoder.finish(*end) : text;
}

std::string cpu_percent(const SampleFrame& frame) {
    const auto percent = frame.rates.at(0).one_core_percent(frame.counters.cpu_units_per_second);
    return percent ? std::format("{:.3f}", *percent)
                   : std::string{to_string(frame.rates.at(0).cpu.reason())};
}

Subscription subscribe(IFrameSource& source, std::size_t capacity = 1) {
    auto out = source.subscribe({}, capacity);
    if (!out) { throw std::runtime_error(out.error().message); }
    return std::move(*out);
}
std::shared_ptr<const SampleFrame> next(Subscription& subscription) {
    auto delivery = subscription.wait_next();
    if (!delivery) { throw std::runtime_error(delivery.error().message); }
    return delivery->frame;
}

// Recording

TEST(MonitoringRecordingTest, EveryFieldSurvivesAndAPieceOfAnySizeDecodes) {
    SampleEncoder encoder(1s, {.include_owners = true});
    const auto original = frame_at(4, 4 * kSecond);
    const auto text = encoder.header().value() + encoder.frame({original, 0}).value();
    SampleDecoder decoder;
    std::optional<RecordedSample> found;
    for (const char byte : text) {
        decoder.feed({&byte, 1});
        auto sample = decoder.next();
        ASSERT_TRUE(sample) << sample.error().message;
        if (*sample) { found = std::move(**sample); }
    }
    ASSERT_TRUE(found);
    EXPECT_TRUE(decoder.at_boundary());
    EXPECT_FALSE(decoder.end());
    // A second encoding is equal only when nothing was lost.
    auto again = std::make_shared<SampleFrame>(*original);
    again->counters = found->counters;
    SampleEncoder second(1s, {.include_owners = true});
    auto expected = text;
    for (auto at = expected.find(" -11 "); at != std::string::npos; at = expected.find(" -11 ")) {
        expected.replace(at, 5, " -12 ");  // What nobody asked for is "not captured" to a reader.
    }
    EXPECT_EQ(second.header().value() + second.frame({again, 0}).value(), expected);
    EXPECT_EQ(found->counters.host->interfaces.at(0).name, "lo\n");
    EXPECT_EQ(found->counters.host->cores.at(0).id, 5u);
    EXPECT_EQ(found->counters.host->filesystems_reason, Reason::Denied);
    EXPECT_EQ(found->counters.rows.at(0).thread_count.availability(), CaptureAvailability::Partial);
    EXPECT_EQ(found->counters.rows.at(0).object_count.availability(), CaptureAvailability::Stale);
    EXPECT_EQ(found->counters.rows.at(0).io_write_ops.reason(), Reason::NotCaptured);
}

TEST(MonitoringRecordingTest, AccountsAreRedactedUnlessAskedFor) {
    const auto text = stream_text(1, RecordingEnd{});
    EXPECT_EQ(text.find("1000.slice"), std::string::npos);
    const auto row = steady(1).at(0).counters.rows.at(0);
    EXPECT_EQ(row.owner.availability(), CaptureAvailability::Redacted);
    EXPECT_EQ(row.cgroup.reason(), Reason::Redacted);
    EXPECT_EQ(steady(1).at(0).counters.labels.at(*row.job.value()), "in a job");
}

TEST(MonitoringRecordingTest, ReplayGivesTheLiveRatesForProcessesAndHost) {
    SampleHistory live;
    ProcessReplay replay(steady(3));
    for (std::uint64_t i = 1; i <= 3; ++i) {
        auto frame = frame_at(i, i * kSecond);
        live.apply(*frame, 1s);
        const auto played = replay.next();
        ASSERT_TRUE(played);
        EXPECT_EQ(cpu_percent(*played->frame), i == 1 ? "first_sample" : "10.000");
        EXPECT_EQ(cpu_percent(*played->frame), cpu_percent(*frame));
        EXPECT_EQ(played->frame->host_rates.cpu.value(), frame->host_rates.cpu.value());
        EXPECT_EQ(played->frame->host_rates.devices.at(0).read.value(),
                  frame->host_rates.devices.at(0).read.value());
    }
}

TEST(MonitoringRecordingTest, SkippedStartsContinueAndLostFramesBreakTheRates) {
    SampleBuilder builder;
    const auto build = [&](std::uint64_t sequence, std::uint64_t second, std::uint64_t missed,
                           std::uint64_t lost) {
        RecordedSample sample{.sequence = sequence, .missed_before = missed, .lost_before = lost,
                              .counters = frame_at(sequence, second * kSecond)->counters};
        return cpu_percent(*builder.build(std::move(sample), 1s));
    };
    EXPECT_EQ(build(1, 1, 0, 0), "first_sample");
    EXPECT_EQ(build(3, 3, 1, 0), "10.000");
    EXPECT_EQ(build(5, 5, 0, 0), "first_sample");
    EXPECT_EQ(build(6, 6, 0, 1), "first_sample");
    EXPECT_EQ(build(7, 7, 0, 0), "10.000");
    EXPECT_EQ(build(10, 10, 2, 0), "missing_interval");
}

TEST(MonitoringRecordingTest, EveryCutKeepsWholeFramesAndEveryChangeIsSafe) {
    peelf_test::ScopedTempDir dir("peelf_recording");
    const auto text = stream_text(3, RecordingEnd{});
    std::size_t next_file = 0;
    const auto load = [&](std::string_view bytes) {
        const auto path = dir / std::format("cut-{}.pfs", next_file++);
        const auto saved = storage::save_file(path, bytes, storage::report_output);
        if (!saved) {
            throw std::runtime_error(saved.error().message);
        }
        return ProcessRecording::load(path);
    };
    for (std::size_t size = 0; size < text.size(); size += 37) {
        const auto cut = load(std::string_view{text}.substr(0, size));
        if (cut) {
            EXPECT_EQ(cut->end().status, RecordingStatus::Truncated);
            EXPECT_GE(cut->size(), 1u);
        } else {
            EXPECT_EQ(cut.error().message, "process.invalid_recording");
        }
    }
    const auto whole = load(text);
    ASSERT_TRUE(whole);
    EXPECT_EQ(whole->end().status, RecordingStatus::Complete);
    EXPECT_FALSE(load(text + "x"));
    std::mt19937 random(7);
    for (int i = 0; i < 400; ++i) {
        auto changed = text;
        changed[random() % changed.size()] = static_cast<char>(random() % 256);
        if (const auto loaded = load(changed)) {
            for (std::size_t at = 0; at < loaded->size(); ++at) {
                const auto sample = loaded->at(at);
                for (const auto& row : sample.counters.rows) {
                    EXPECT_LT(row.job.value().value_or(0), sample.counters.labels.size());
                }
            }
        }
    }
    const auto old = load("PEELF-SAMPLES/1\n1000 ");
    ASSERT_FALSE(old);
    EXPECT_EQ(old.error().message, "process.recording_version");
}

TEST(MonitoringRecordingTest, WriterKeepsExistingFilesAndEndsAsPartialAtItsLimit) {
    peelf_test::ScopedTempDir dir("peelf_recording");
    const auto path = dir / "long.pfs";
    {
        auto writer = RecordingWriter::create(path);
        ASSERT_TRUE(writer);
        EXPECT_FALSE(writer->commit({}));
        ASSERT_TRUE(writer->append({frame_at(1, kSecond), 0}));
        EXPECT_FALSE(writer->append({frame_at(1, 2 * kSecond), 0})); // Not after the last one.
    }
    EXPECT_FALSE(std::filesystem::exists(path)); // Abandoned without a commit.

    auto writer = RecordingWriter::create(path, {.max_bytes = 12'000});
    ASSERT_TRUE(writer);
    std::uint64_t kept = 0;
    while (writer->append({frame_at(kept + 1, (kept + 1) * kSecond), 0}).value()) { ++kept; }
    EXPECT_GT(kept, 2u);
    EXPECT_EQ(writer->frames(), kept);
    ASSERT_TRUE(writer->commit({RecordingStatus::Complete, "full"}));
    EXPECT_LE(std::filesystem::file_size(path), 12'000u);
    const auto loaded = ProcessRecording::load(path);
    ASSERT_TRUE(loaded);
    EXPECT_EQ(loaded->size(), kept);
    EXPECT_EQ(loaded->end().status, RecordingStatus::Partial);
    EXPECT_EQ(loaded->end().note, "full");

    auto second = RecordingWriter::create(path);
    EXPECT_FALSE(second && second->append({frame_at(1, kSecond), 0}) && second->commit({}));
    EXPECT_EQ(ProcessRecording::load(path)->size(), kept);
}

// ReplaySource

TEST(MonitoringReplayTest, ImmediateReplayWaitsForRoomAndLosesNothing) {
    ReplaySource source(steady(50), "test.pfs", ReplaySource::Pace::Immediate);
    EXPECT_EQ(source.status().published, 0u);
    for (int pass = 0; pass < 2; ++pass) { // It starts again once every reader has left.
        auto reader = subscribe(source);
        for (std::uint64_t i = 1; i <= 50; ++i) {
            const auto delivery = reader.wait_next();
            ASSERT_TRUE(delivery);
            EXPECT_EQ(delivery->frame->sequence, i);
            EXPECT_EQ(delivery->coalesced, 0u);
            EXPECT_EQ(cpu_percent(*delivery->frame), i == 1 ? "first_sample" : "10.000");
        }
        EXPECT_FALSE(reader.wait_next());
        EXPECT_TRUE(reader.finished());
        EXPECT_FALSE(reader.last_error());
        auto late = subscribe(source);
        EXPECT_EQ(next(late)->sequence, 50u);
    }
    const auto status = source.status();
    EXPECT_EQ(status.kind, SourceKind::Recording);
    EXPECT_EQ(status.label, "test.pfs");
    EXPECT_TRUE(status.finished);
    EXPECT_EQ(status.published, 100u);
}

TEST(MonitoringReplayTest, SubscriberThatLeavesDoesNotHoldUpAnother) {
    ReplaySource source(steady(5), "r", ReplaySource::Pace::Immediate);
    std::optional idle = subscribe(source);
    auto reader = subscribe(source);
    static_cast<void>(next(reader));
    idle.reset();
    while (next(reader)->sequence != 5) {}
    EXPECT_FALSE(reader.wait_next());
}

TEST(MonitoringReplayTest, SeekPublishesOneFrameAndOnlyAStepForwardKeepsTheBaseline) {
    ReplaySource source(steady(5), "r");
    auto reader = subscribe(source, 8);
    const auto go = [&](std::size_t index) {
        EXPECT_TRUE(source.seek(index));
        EXPECT_EQ(source.position(), index);
        const auto delivery = reader.try_next();
        EXPECT_EQ(delivery ? delivery->frame->sequence : 0, index + 1);
        return delivery ? cpu_percent(*delivery->frame) : std::string{"nothing"};
    };
    EXPECT_FALSE(reader.try_next());
    EXPECT_EQ(go(1), "first_sample");
    EXPECT_EQ(go(2), "10.000");
    EXPECT_EQ(go(2), "first_sample");
    EXPECT_EQ(go(0), "first_sample");
    EXPECT_EQ(go(3), "first_sample");
    EXPECT_FALSE(source.status().finished);
    EXPECT_EQ(go(4), "10.000");
    EXPECT_TRUE(reader.finished());
    EXPECT_EQ(go(3), "first_sample"); // Going back reopens the same subscription.
    EXPECT_FALSE(reader.finished());
    EXPECT_FALSE(source.seek(5));
    auto late = subscribe(source);
    EXPECT_EQ(next(late)->sequence, 4u); // A paused replay shows where it stands.
}

TEST(MonitoringReplayTest, RecordedPaceStartsWithPlayPausesAndCloses) {
    ProcessRecording recording(1s);
    for (std::uint64_t i = 1; i <= 3; ++i) {
        ASSERT_TRUE(recording.append({frame_at(i, kSecond + i * 20'000'000), 0}));
    }
    std::optional<ReplaySource> source;
    source.emplace(std::move(recording), "r");
    auto reader = subscribe(*source, 4);
    const auto begin = std::chrono::steady_clock::now();
    source->play();
    EXPECT_EQ(next(reader)->sequence, 1u);
    EXPECT_EQ(next(reader)->sequence, 2u);
    EXPECT_GE(std::chrono::steady_clock::now() - begin, 20ms);
    source->pause();
    EXPECT_FALSE(source->playing());
    EXPECT_TRUE(source->seek(1));
    EXPECT_EQ(source->position(), 1u);
    source.reset();
    while (reader.try_next()) {}
    EXPECT_TRUE(reader.finished());
}

TEST(MonitoringReplayTest, CutRecordingReportsItsLossAndDetailsNeverAskThisMachine) {
    ReplaySource source(steady(1, {RecordingStatus::Truncated, {}}), "r",
                        ReplaySource::Pace::Immediate);
    auto reader = subscribe(source);
    static_cast<void>(next(reader));
    EXPECT_EQ(reader.wait_next().error().message, "process.recording_truncated");
    EXPECT_TRUE(reader.last_error());
    const auto detail = source.detail({.target = {counters().scope, {977, ticks(4200)}}}, {});
    ASSERT_FALSE(detail);
    EXPECT_EQ(detail.error().message, "process.not_captured");
}

// StreamSource

std::unique_ptr<std::istream> input(std::string text) {
    return std::make_unique<std::istringstream>(std::move(text));
}

TEST(MonitoringStreamTest, FramesArriveWithRatesUntilTheFinalRecord) {
    StreamSource source(input(stream_text(20, RecordingEnd{}) + "whatever follows"), "lab");
    EXPECT_EQ(source.status().published, 0u);
    auto reader = subscribe(source, 32);
    for (std::uint64_t i = 1; i <= 20; ++i) {
        const auto frame = next(reader);
        EXPECT_EQ(frame->sequence, i);
        EXPECT_EQ(cpu_percent(*frame), i == 1 ? "first_sample" : "10.000");
    }
    EXPECT_FALSE(reader.wait_next());
    EXPECT_FALSE(reader.last_error());
    EXPECT_EQ(source.status().failed, 0u);
}

TEST(MonitoringStreamTest, LostStreamKeepsItsLastFrameAndReportsTheLoss) {
    for (const auto* tail : {"", "S 500 1", "not a record\n"}) {
        StreamSource source(input(stream_text(3, {}) + tail), "lab");
        auto reader = subscribe(source, 8);
        for (std::uint64_t i = 1; i <= 3; ++i) { EXPECT_EQ(next(reader)->sequence, i); }
        EXPECT_FALSE(reader.wait_next());
        EXPECT_TRUE(reader.last_error()) << tail;
        EXPECT_EQ(source.status().failed, 1u);
        auto late = subscribe(source);
        EXPECT_EQ(next(late)->sequence, 3u);
        EXPECT_TRUE(late.finished());
    }
}

#ifndef _WIN32
TEST(MonitoringStreamTest, ClosingInterruptsABlockedReadOfStandardInput) {
    std::array<int, 2> ends{};
    ASSERT_EQ(::pipe(ends.data()), 0);
    const int saved = ::dup(STDIN_FILENO);
    ASSERT_GE(::dup2(ends[0], STDIN_FILENO), 0);
    ::close(ends[0]);
    {
        std::optional<StreamSource> source;
        source.emplace(StandardInput{}, "stdin");
        auto reader = subscribe(*source, 4);
        const auto text = stream_text(1, {});
        EXPECT_EQ(::write(ends[1], text.data(), text.size()), static_cast<ssize_t>(text.size()));
        EXPECT_EQ(next(reader)->sequence, 1u);
        source.reset(); // The writer is still connected and silent.
        EXPECT_TRUE(reader.finished());
        EXPECT_FALSE(reader.last_error());
    }
    ::close(ends[1]);
    if (saved >= 0) {
        ::dup2(saved, STDIN_FILENO);
        ::close(saved);
    } else {
        ::close(STDIN_FILENO);
    }
}
#endif

} // namespace
