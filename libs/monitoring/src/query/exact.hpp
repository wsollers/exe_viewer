#pragma once

#include <array>
#include <bit>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <initializer_list>

namespace peelf::monitoring::detail {

/// 128-bit product or dividend. MSVC has no native 128-bit integer.
struct Product {
    std::uint64_t high{};
    std::uint64_t low{};
    auto operator<=>(const Product&) const = default;
};

[[nodiscard]] constexpr Product multiply(std::uint64_t a, std::uint64_t b) noexcept {
    constexpr std::uint64_t kLow = 0xffff'ffffu;
    const auto low = (a & kLow) * (b & kLow);
    const auto left = (a >> 32u) * (b & kLow);
    const auto right = (a & kLow) * (b >> 32u);
    const auto middle = (low >> 32u) + (left & kLow) + (right & kLow);
    return {(a >> 32u) * (b >> 32u) + (left >> 32u) + (right >> 32u) + (middle >> 32u),
            (middle << 32u) | (low & kLow)};
}

struct Division {
    std::uint64_t quotient{};
    std::uint64_t remainder{};
};

/// Requires `value.high < divisor`, which is what makes the quotient fit in 64 bits.
[[nodiscard]] constexpr Division divide(Product value, std::uint64_t divisor) noexcept {
    if (value.high == 0) {
        return {value.low / divisor, value.low % divisor};
    }
    // Long division in base 2^32. With the divisor's top bit set, an estimated digit is at
    // most two too large.
    constexpr std::uint64_t kLow = 0xffff'ffffu;
    const auto shift = static_cast<unsigned>(std::countl_zero(divisor));
    const auto scaled = divisor << shift;
    auto remainder = shift == 0 ? value.high : (value.high << shift) | (value.low >> (64u - shift));
    const auto low = value.low << shift;
    std::uint64_t quotient = 0;
    for (const auto next : {low >> 32u, low & kLow}) {
        auto digit = remainder / (scaled >> 32u);
        auto rest = remainder % (scaled >> 32u);
        while (rest <= kLow && (digit > kLow || digit * (scaled & kLow) > ((rest << 32u) | next))) {
            --digit;
            rest += scaled >> 32u;
        }
        // Higher bits cancel, so unsigned wraparound leaves the exact remainder.
        remainder = ((remainder << 32u) | next) - digit * scaled;
        quotient = (quotient << 32u) | digit;
    }
    return {quotient, remainder >> shift};
}

/// Unsigned 256-bit integer for exact comparison of scaled ratios. The largest product in
/// this module is a 160-bit denominator times a 64-bit operand, so it cannot overflow.
class Wide {
  public:
    constexpr explicit Wide(std::uint64_t value = 0) noexcept : limbs_{0, 0, 0, value} {}

    [[nodiscard]] constexpr Wide times(std::uint64_t factor) const noexcept {
        Wide out;
        std::uint64_t carry = 0;
        for (std::size_t i = limbs_.size(); i-- > 0;) {
            const auto part = multiply(limbs_[i], factor);
            out.limbs_[i] = part.low + carry;
            carry = part.high + (out.limbs_[i] < carry ? 1u : 0u);
        }
        return out;
    }
    [[nodiscard]] constexpr Wide plus(std::uint64_t value) const noexcept {
        Wide out = *this;
        for (std::size_t i = out.limbs_.size(); i-- > 0 && value != 0;) {
            out.limbs_[i] += value;
            value = out.limbs_[i] < value ? 1u : 0u;
        }
        return out;
    }
    auto operator<=>(const Wide&) const = default;

  private:
    std::array<std::uint64_t, 4> limbs_{}; // Most significant first, so ordering is lexicographic.
};

static_assert(divide({5, 7}, 9).quotient == 0x8e38e38e38e38e39u &&
              divide({5, 7}, 9).remainder == 6u);

} // namespace peelf::monitoring::detail
