#pragma once

#include <algorithm>
#include <cstdint>

namespace peelf::detail {

/// Upper bound on the output (or work) one parse may produce from untrusted input.
///
/// File formats let many small records point at one large string, table or type, so output can
/// grow far beyond the file that describes it. Charge the budget before each copy; once a charge
/// is refused every later one is too, which keeps partial results a clean prefix.
class ParseBudget {
public:
    constexpr explicit ParseBudget(std::uint64_t limit) noexcept : limit_(limit), remaining_(limit) {}

    [[nodiscard]] constexpr bool charge(std::uint64_t amount) noexcept {
        if (exhausted_ || amount > remaining_) {
            exhausted_ = true;
            return false;
        }
        remaining_ -= amount;
        return true;
    }

    [[nodiscard]] constexpr bool exhausted() const noexcept { return exhausted_; }
    [[nodiscard]] constexpr std::uint64_t used() const noexcept { return limit_ - remaining_; }

private:
    std::uint64_t limit_;
    std::uint64_t remaining_;
    bool exhausted_ = false;
};

/// Output limit for a file of `input_bytes`: `floor` plus `per_byte` for each input byte, up to
/// `ceiling`. Lets large genuine files through while a small hostile file stays cheap.
[[nodiscard]] constexpr std::uint64_t scaled_parse_limit(std::uint64_t input_bytes,
                                                         std::uint64_t floor,
                                                         std::uint64_t per_byte,
                                                         std::uint64_t ceiling) noexcept {
    const std::uint64_t headroom = ceiling > floor ? ceiling - floor : 0u;
    if (per_byte != 0u && input_bytes > headroom / per_byte) {
        return std::max(floor, ceiling);
    }
    return floor + input_bytes * per_byte;
}

} // namespace peelf::detail
