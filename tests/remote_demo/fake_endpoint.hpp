// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <peelf/remote_contracts/session.hpp>

#include <memory>
#include <utility>

namespace peelf::remote::fixture {

inline Offer offer_for(Platform platform) {
    Host host{.platform = platform, .id = 17, .boot = 29, .logical_cpus = 4};
    if (platform == Platform::Linux) {
        host.pid_namespace = 42;
        host.cpu_units_per_second = 100;
    } else {
        host.cpu_units_per_second = 10'000'000;
    }
    return {.trusted = true, .monitor = true, .inspect = true, .session = 7, .host = host};
}

inline Overview sample(const Offer& offer, std::uint64_t sequence) {
    const auto end = sequence * 1'000'000'000;
    const auto unit = offer.host.cpu_units_per_second;
    return {.session = offer.session, .sequence = sequence, .host = offer.host,
            .begin_ns = end - 1000, .end_ns = end, .unix_ms = 1'700'000'000'000 + sequence * 1000,
            .memory_total_bytes = 8ULL << 30, .memory_available_bytes = 3ULL << 30,
            .rows = {{{101, 7001}, sequence * unit / 4, 0, 64u << 20},
                     {{202, 7002}, 0, 0, std::nullopt}}};
}

// Test-only script. Exhaustion models a dropped connection, never a host lookup.
class FakeEndpoint final : public Endpoint {
  public:
    explicit FakeEndpoint(Platform platform = Platform::Linux)
        : offer(offer_for(platform)), frames{sample(offer, 1), sample(offer, 2), sample(offer, 4)} {}

    Reply<Offer> subscribe(const Request& request) override {
        if (active_ || closed_) return std::unexpected(Failure::Closed);
        auto agreed = negotiate(request, offer);
        if (!agreed) return std::unexpected(agreed.error());
        agreement_ = *agreed;
        active_ = true;
        return offer;
    }

    Reply<Overview> next(std::stop_token stop) override {
        if (!active_) return std::unexpected(Failure::Closed);
        if (!offer.trusted || !offer.monitor) return std::unexpected(Failure::Denied);
        if (expired) return std::unexpected(Failure::Expired);
        if (stop.stop_requested()) return std::unexpected(Failure::Cancelled);
        if (cursor_ == frames.size()) return std::unexpected(Failure::Interrupted);
        auto& frame = frames.at(cursor_++);
        if (frame.rows.size() > agreement_.rows) {
            frame.rows.resize(agreement_.rows);
            frame.capped = true;
        }
        return frame;
    }

    Reply<Inspection> inspect(Selection target, std::stop_token stop) override {
        if (!active_) return std::unexpected(Failure::Closed);
        if (!offer.trusted || !offer.inspect || !agreement_.inspect || target.instance != permitted)
            return std::unexpected(Failure::Denied);
        if (expired) return std::unexpected(Failure::Expired);
        if (stop.stop_requested()) return std::unexpected(Failure::Cancelled);
        if (!cursor_ || target.session != agreement_.session ||
            target.sequence != frames.at(cursor_ - 1).sequence)
            return std::unexpected(Failure::Stale);
        for (const auto& row : frames.at(cursor_ - 1).rows) {
            if (row.instance == target.instance)
                return Inspection{target, offer.host, 3, std::nullopt};
        }
        return std::unexpected(Failure::Stale);
    }

    void close() noexcept override {
        active_ = false;
        closed_ = true;
    }

    Offer offer;
    std::vector<Overview> frames;
    Instance permitted{101, 7001};
    bool expired{};

  private:
    Agreement agreement_{};
    std::size_t cursor_{};
    bool active_{}, closed_{};
};

} // namespace peelf::remote::fixture
