// SPDX-License-Identifier: BSD-2-Clause
#include "fake_endpoint.hpp"
#include "test_temp_dir.hpp"

#include <peelf/remote_client/subscription.hpp>
#include <gtest/gtest.h>

#include <limits>
#include <stdexcept>

namespace peelf::remote {
namespace {

using fixture::FakeEndpoint;

TEST(RemoteSession, RequiresExplicitTrustMonitorAndCompatibleVersions) {
    Request request{.rows = 10, .inspect = true};
    auto offer = fixture::offer_for(Platform::Linux);
    offer.trusted = false;
    EXPECT_EQ(negotiate(request, offer), std::unexpected(Failure::Denied));
    offer.trusted = true;
    offer.monitor = false;
    EXPECT_EQ(negotiate(request, offer), std::unexpected(Failure::Denied));
    offer.monitor = true;
    offer.version.major = 2;
    EXPECT_EQ(negotiate(request, offer), std::unexpected(Failure::Incompatible));
    offer.version = {1, 2, 3};
    EXPECT_EQ(negotiate(request, offer), std::unexpected(Failure::Incompatible));
    offer.version = {1, 0, 0};
    offer.rows = 2;
    offer.inspect = false;
    const auto agreed = negotiate(request, offer);
    ASSERT_TRUE(agreed);
    EXPECT_EQ(agreed->minor, 0u);
    EXPECT_EQ(agreed->rows, 2u);
    EXPECT_FALSE(agreed->inspect);
    offer.host.boot = 0;
    EXPECT_EQ(negotiate(request, offer), std::unexpected(Failure::Invalid));
}

TEST(RemoteSession, IndependentGrantsAndBoundedOverview) {
    auto session = Subscription::start(std::make_unique<FakeEndpoint>(), Request{.rows = 1}).value();
    EXPECT_EQ(session->select(101), std::unexpected(Failure::Stale));
    const auto delivery = session->next().value();
    ASSERT_EQ(delivery.frame->counters.rows.size(), 1u);
    EXPECT_TRUE(delivery.frame->counters.rows_capped);
    const auto key = session->select(101).value();
    EXPECT_EQ(session->inspect(key), std::unexpected(Failure::Denied));
    EXPECT_EQ(session->select(202), std::unexpected(Failure::Stale));
    EXPECT_TRUE(session->next());
}

TEST(RemoteSession, ChecksInstanceAndGrantsAtEachInspection) {
    auto endpoint = std::make_unique<FakeEndpoint>();
    auto* fixture = endpoint.get();
    fixture->frames[1].rows[0].instance.created++;
    auto session = Subscription::start(std::move(endpoint), Request{.inspect = true}).value();
    ASSERT_TRUE(session->next());
    const auto original = session->select(101).value();
    auto foreign = original;
    std::get<HostScope>(foreign.scope).pid_namespace = 10;
    EXPECT_EQ(session->inspect(foreign), std::unexpected(Failure::Stale));
    EXPECT_EQ(session->inspect(session->select(202).value()), std::unexpected(Failure::Denied));
    const auto partial = session->inspect(original).value();
    EXPECT_EQ(partial.threads, 3u);
    EXPECT_FALSE(partial.objects);
    fixture->offer.inspect = false;
    EXPECT_EQ(session->inspect(original), std::unexpected(Failure::Denied));
    fixture->offer.inspect = true;
    ASSERT_TRUE(session->next());
    EXPECT_EQ(session->inspect(original), std::unexpected(Failure::Stale));
    EXPECT_EQ(session->inspect(session->select(101).value()), std::unexpected(Failure::Denied));
    EXPECT_FALSE(session->last()->rates.at(0).cpu.value());
    fixture->offer.monitor = false;
    EXPECT_EQ(session->next(), std::unexpected(Failure::Denied));
    EXPECT_TRUE(session->stale());
    EXPECT_EQ(session->finish().value().size(), 2u);
}

TEST(RemoteSession, DropsLateFramesAndResetsRatesAfterLoss) {
    auto endpoint = std::make_unique<FakeEndpoint>();
    endpoint->frames.insert(endpoint->frames.begin() + 1, fixture::sample(endpoint->offer, 1));
    auto session = Subscription::start(std::move(endpoint)).value();
    ASSERT_TRUE(session->next());
    EXPECT_EQ(session->next(), std::unexpected(Failure::Stale));
    EXPECT_FALSE(session->interruption());
    const auto second = session->next().value();
    EXPECT_EQ(second.frame->rates.at(0).baseline_sequence, 1u);
    EXPECT_EQ(second.frame->rates.at(0).one_core_percent(100), 25.0);
    const auto fourth = session->next().value();
    EXPECT_EQ(fourth.coalesced, 1u);
    EXPECT_FALSE(fourth.frame->rates.at(0).cpu.value());
    const auto recording = session->finish().value();
    EXPECT_EQ(recording.end().status, RecordingStatus::Partial);
    EXPECT_EQ(recording.at(2).lost_before, 1u);
}

TEST(RemoteSession, OfflineRecordingSurvivesDisconnectAndPreservesTargetUnits) {
    for (const auto platform : {Platform::Linux, Platform::Windows}) {
        SCOPED_TRACE(static_cast<unsigned>(platform));
        auto endpoint = std::make_unique<FakeEndpoint>(platform);
        endpoint->frames.front().rows.front().resident_bytes = 0;
        auto session = Subscription::start(std::move(endpoint), Request{.inspect = true}).value();
        ASSERT_TRUE(session->next());
        const auto key = session->select(101).value();
        const auto unit = platform == Platform::Linux ? CreationUnit::LinuxTicksSinceBoot
                                                      : CreationUnit::Windows100nsSince1601;
        EXPECT_EQ(key.instance.creation.unit, unit);
        ASSERT_TRUE(session->next());
        ASSERT_TRUE(session->next());
        EXPECT_EQ(session->next(), std::unexpected(Failure::Interrupted));
        EXPECT_TRUE(session->stale());
        EXPECT_EQ(session->last()->sequence, 4u);
        EXPECT_EQ(session->inspect(key), std::unexpected(Failure::Closed));
        EXPECT_EQ(session->next(), std::unexpected(Failure::Closed));
        auto recorded = session->finish().value();
        EXPECT_EQ(session->finish(), std::unexpected(Failure::Closed));
        session.reset();

        peelf_test::ScopedTempDir temp("remote_recording");
        const auto path = temp.path() / "offline.samples";
        ASSERT_TRUE(recorded.save(path));
        auto loaded = ProcessRecording::load(path);
        ASSERT_TRUE(loaded) << loaded.error().message;
        ProcessReplay replay(std::move(*loaded));
        EXPECT_EQ(replay.end().status, RecordingStatus::Partial);
        const auto first = replay.next().value().frame;
        EXPECT_EQ(first->counters.scope, key.scope);
        EXPECT_EQ(first->counters.rows.at(0).resident_bytes.value(), 0u);
        EXPECT_EQ(first->counters.rows.at(1).resident_bytes.reason(), ReadingReason::Denied);
        EXPECT_TRUE(first->counters.labels.empty());
        EXPECT_TRUE(first->counters.rows.at(0).name.empty());
        EXPECT_EQ(first->counters.host->memory_available_bytes.value(), 3ULL << 30);
        const auto second = replay.next().value().frame;
        EXPECT_EQ(second->rates.at(0).one_core_percent(second->counters.cpu_units_per_second), 25.0);
        const auto gap = replay.next().value().frame;
        EXPECT_EQ(gap->missed_before, 1u);
        EXPECT_FALSE(gap->rates.at(0).cpu.value());
        EXPECT_FALSE(replay.next());
        ASSERT_TRUE(replay.seek(1));
        EXPECT_FALSE(replay.next()->frame->rates.at(0).cpu.value());
    }
}

TEST(RemoteSession, RejectsRebootsAndMalformedOrExhaustedFramesBeforePublication) {
    for (unsigned scenario = 0; scenario < 6; ++scenario) {
        SCOPED_TRACE(scenario);
        auto endpoint = std::make_unique<FakeEndpoint>();
        auto& next = endpoint->frames[1];
        switch (scenario) {
            case 0: ++next.host.boot; break;
            case 1: ++next.session; break;
            case 2: next.rows[1].instance.pid = next.rows[0].instance.pid; break;
            case 3: next.memory_available_bytes = next.memory_total_bytes + 1; break;
            case 4: next.sequence = std::numeric_limits<std::uint64_t>::max(); break;
            case 5: next.end_ns = next.begin_ns - 1; break;
        }
        auto session = Subscription::start(std::move(endpoint)).value();
        ASSERT_TRUE(session->next());
        EXPECT_FALSE(session->next());
        EXPECT_TRUE(session->stale());
        EXPECT_EQ(session->last()->sequence, 1u);
        EXPECT_EQ(session->finish().value().size(), 1u);
    }
}

TEST(RemoteSession, CancellationBeforeReadDoesNotConsumeAndExpiryTerminates) {
    auto endpoint = std::make_unique<FakeEndpoint>();
    auto* fixture = endpoint.get();
    auto session = Subscription::start(std::move(endpoint)).value();
    std::stop_source stop;
    stop.request_stop();
    EXPECT_EQ(session->next(stop.get_token()), std::unexpected(Failure::Cancelled));
    EXPECT_EQ(session->next().value().frame->sequence, 1u);
    fixture->expired = true;
    EXPECT_EQ(session->next(), std::unexpected(Failure::Expired));
    EXPECT_EQ(session->interruption(), Failure::Expired);
    EXPECT_EQ(session->finish().value().end().status, RecordingStatus::Partial);
}

class UnreliableEndpoint final : public Endpoint {
  public:
    explicit UnreliableEndpoint(std::stop_source* cancel = nullptr) : cancel_(cancel) {}
    Reply<Offer> subscribe(const Request&) override { return offer_; }
    Reply<Overview> next(std::stop_token) override {
        if (read_) throw std::runtime_error("fixture disconnected");
        read_ = true;
        if (cancel_) cancel_->request_stop();
        return fixture::sample(offer_, 1);
    }
    Reply<Inspection> inspect(Selection target, std::stop_token) override {
        ++target.instance.created;
        return Inspection{target, offer_.host, 1, 0};
    }
    void close() noexcept override {}

  private:
    Offer offer_{fixture::offer_for(Platform::Linux)};
    std::stop_source* cancel_;
    bool read_{};
};

TEST(RemoteSession, ContainsProviderExceptionsAndDiscardsCancelledOrMisdirectedReplies) {
    std::stop_source source;
    auto cancelled = Subscription::start(std::make_unique<UnreliableEndpoint>(&source)).value();
    EXPECT_EQ(cancelled->next(source.get_token()), std::unexpected(Failure::Cancelled));
    EXPECT_FALSE(cancelled->last());
    EXPECT_EQ(cancelled->finish().value().size(), 0u);

    auto broken = Subscription::start(std::make_unique<UnreliableEndpoint>()).value();
    ASSERT_TRUE(broken->next());
    EXPECT_EQ(broken->next(), std::unexpected(Failure::Failed));
    EXPECT_TRUE(broken->stale());

    auto stale = Subscription::start(std::make_unique<UnreliableEndpoint>(), Request{.inspect = true}).value();
    ASSERT_TRUE(stale->next());
    EXPECT_EQ(stale->inspect(stale->select(101).value()), std::unexpected(Failure::Stale));
    EXPECT_TRUE(stale->stale());
}

} // namespace
} // namespace peelf::remote
