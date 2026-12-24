// SPDX-License-Identifier: BSD-2-Clause
#include <peelf/remote_contracts/session.hpp>

#include <algorithm>

namespace peelf::remote {

Reply<Agreement> negotiate(const Request& request, const Offer& offer) noexcept {
    if (!offer.trusted || !offer.monitor) return std::unexpected(Failure::Denied);
    constexpr VersionRange supported{};
    const auto minimum = std::max(request.version.minimum, offer.version.minimum);
    const auto maximum = std::min({supported.maximum, request.version.maximum, offer.version.maximum});
    if (request.version.major != supported.major || offer.version.major != supported.major ||
        minimum > maximum) return std::unexpected(Failure::Incompatible);

    const auto& host = offer.host;
    const auto rows = std::min({request.rows, offer.rows, std::uint32_t{250}});
    if (!offer.session || !rows || !host.id || !host.boot || !host.logical_cpus ||
        !host.cpu_units_per_second) return std::unexpected(Failure::Invalid);
    switch (host.platform) {
        case Platform::Linux: break;
        case Platform::Windows:
            if (host.pid_namespace || host.cpu_units_per_second != 10'000'000)
                return std::unexpected(Failure::Invalid);
            break;
        default: return std::unexpected(Failure::Invalid);
    }
    return Agreement{offer.session, maximum, rows, request.inspect && offer.inspect, host};
}

} // namespace peelf::remote
