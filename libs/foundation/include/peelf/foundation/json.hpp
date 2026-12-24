#pragma once

#include <peelf/foundation/error.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace peelf {

/// Appends `text` as a quoted JSON string.
void append_json_escaped(std::string& out, std::string_view text);

/// Strict RFC 8259 document tree. Numbers are 64-bit integers. Fractions are rejected.
struct JsonValue {
    using Object = std::map<std::string, JsonValue, std::less<>>;
    using Array = std::vector<JsonValue>;

    std::variant<std::monostate, bool, std::uint64_t, std::int64_t, std::string, Array, Object> data{};

    [[nodiscard]] bool is_null() const noexcept { return std::holds_alternative<std::monostate>(data); }
    [[nodiscard]] const Object* as_object() const noexcept { return std::get_if<Object>(&data); }
    [[nodiscard]] const Array* as_array() const noexcept { return std::get_if<Array>(&data); }
    [[nodiscard]] const std::string* as_string() const noexcept { return std::get_if<std::string>(&data); }

    [[nodiscard]] std::optional<std::uint64_t> as_u64() const noexcept {
        if (const auto* u = std::get_if<std::uint64_t>(&data)) {
            return *u;
        }
        if (const auto* i = std::get_if<std::int64_t>(&data); i != nullptr && *i >= 0) {
            return static_cast<std::uint64_t>(*i);
        }
        return std::nullopt;
    }

    [[nodiscard]] std::optional<std::int64_t> as_i64() const noexcept {
        if (const auto* i = std::get_if<std::int64_t>(&data)) {
            return *i;
        }
        if (const auto* u = std::get_if<std::uint64_t>(&data);
            u != nullptr &&
            *u <= static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
            return static_cast<std::int64_t>(*u);
        }
        return std::nullopt;
    }
};

/// Parses one complete document. Nesting is limited to 32 levels.
[[nodiscard]] Result<JsonValue> parse_json(std::string_view text);

[[nodiscard]] const JsonValue* find_field(const JsonValue::Object& object, std::string_view key) noexcept;

} // namespace peelf
