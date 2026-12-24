// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <cstdint>
#include <expected>
#include <optional>
#include <stop_token>
#include <vector>

namespace peelf::remote {

// Semantic values for the in-memory monitor/inspect demonstration. No wire ABI.
enum class Platform : std::uint8_t { Linux, Windows };
enum class Failure : std::uint8_t {
    Denied, Incompatible, Invalid, Limit, Stale, Expired, Cancelled, Interrupted, Closed, Failed
};

template<class T>
using Reply = std::expected<T, Failure>;

struct VersionRange {
    std::uint16_t major{1}, minimum{0}, maximum{1};
};

struct Request {
    VersionRange version{};
    std::uint32_t rows{250};
    bool inspect{};
};

struct Host {
    Platform platform{};
    std::uint64_t id{}, boot{};
    std::optional<std::uint64_t> pid_namespace{};
    std::uint32_t logical_cpus{};
    std::uint64_t cpu_units_per_second{};
    bool operator==(const Host&) const = default;
};

// Trust is a precondition supplied by the test harness. This is not an authentication mechanism.
struct Offer {
    bool trusted{}, monitor{}, inspect{};
    VersionRange version{};
    std::uint32_t rows{250};
    std::uint64_t session{};
    Host host{};
};

struct Agreement {
    std::uint64_t session{};
    std::uint16_t minor{};
    std::uint32_t rows{};
    bool inspect{};
    Host host{};
};

[[nodiscard]] Reply<Agreement> negotiate(const Request&, const Offer&) noexcept;

struct Instance {
    std::uint32_t pid{};
    std::uint64_t created{};
    bool operator==(const Instance&) const = default;
};

// Only counters. No paths, user labels, arguments, environment or native handles.
struct Row {
    Instance instance{};
    std::uint64_t user{}, kernel{};
    std::optional<std::uint64_t> resident_bytes{};
};

struct Overview {
    std::uint64_t session{}, sequence{};
    Host host{};
    std::uint64_t begin_ns{}, end_ns{}, unix_ms{};
    std::uint64_t memory_total_bytes{}, memory_available_bytes{};
    bool capped{};
    std::vector<Row> rows{};
};

struct Selection {
    std::uint64_t session{}, sequence{};
    Instance instance{};
    bool operator==(const Selection&) const = default;
};

struct Inspection {
    Selection target{};
    Host host{};
    std::uint64_t threads{};
    std::optional<std::uint64_t> objects{}; // absent when denied, zero is a measurement
};

// Single consumer, one outstanding operation. The producer enforces its own
// grants on every delivery and bounds rows before constructing an overview.
class Endpoint {
  public:
    virtual ~Endpoint() = default;
    [[nodiscard]] virtual Reply<Offer> subscribe(const Request&) = 0;
    [[nodiscard]] virtual Reply<Overview> next(std::stop_token) = 0;
    [[nodiscard]] virtual Reply<Inspection> inspect(Selection, std::stop_token) = 0;
    virtual void close() noexcept = 0;
};

} // namespace peelf::remote
