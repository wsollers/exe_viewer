#pragma once

#include <peelf/runtime/contracts/autostart.hpp>

#include <chrono>
#include <stop_token>

namespace peelf::autostart {

/// When to stop reading.
struct Limits {
    std::stop_token stop{};
    std::chrono::steady_clock::time_point deadline{};

    [[nodiscard]] bool late() const { return std::chrono::steady_clock::now() >= deadline; }
    [[nodiscard]] bool over() const { return stop.stop_requested() || late(); }
};

/// Fills `out` with entries of the wanted kinds. The caller filters, sorts and caps them.
void collect_native(Autostarts& out, const AutostartQuery& query, const Limits& limits);

}  // namespace peelf::autostart
