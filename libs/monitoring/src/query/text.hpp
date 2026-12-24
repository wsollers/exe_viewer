#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace peelf::monitoring::detail {

struct CodePoint {
    std::uint32_t value{};
    std::size_t size{1};
    bool valid{};
};

/// Decodes the first character of a non-empty text. Overlong forms, surrogates and cut
/// sequences are invalid and one byte long, so a caller always makes progress.
[[nodiscard]] CodePoint decode_utf8(std::string_view text) noexcept;
[[nodiscard]] bool is_utf8(std::string_view text) noexcept;

/// Shows text on one line. Control characters, bidirectional overrides, invisible characters
/// and invalid bytes become escapes, so a process name cannot drive a terminal. A backslash
/// stays as it is, because Windows paths are full of them.
void append_visible(std::string& out, std::string_view text);

/// A JSON string that is always valid UTF-8 and safe to print. The parsed value is the
/// original text, except that invalid bytes become U+FFFD.
void append_json_text(std::string& out, std::string_view text);

void append_number(std::string& out, std::uint64_t value);

} // namespace peelf::monitoring::detail
