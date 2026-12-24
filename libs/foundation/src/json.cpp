#include <peelf/foundation/json.hpp>

#include <cctype>
#include <charconv>
#include <format>
#include <system_error>

namespace peelf {
namespace {

class JsonParser {
public:
    explicit JsonParser(std::string_view text) : text_(text) {}

    [[nodiscard]] Result<JsonValue> parse_document() {
        skip_ws();
        auto val = parse_value(0);
        if (!val.has_value()) {
            return val;
        }
        skip_ws();
        if (pos_ != text_.size()) {
            return make_error(std::format("Unexpected trailing JSON content at byte {}", pos_));
        }
        return val;
    }

private:
    static constexpr std::uint32_t kMaxDepth = 32u;

    void skip_ws() noexcept {
        while (pos_ < text_.size()) {
            const char ch = text_[pos_];
            if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    [[nodiscard]] Result<JsonValue> parse_value(std::uint32_t depth) {
        if (depth > kMaxDepth) {
            return make_error("JSON nesting depth exceeded maximum");
        }
        skip_ws();
        if (pos_ >= text_.size()) {
            return make_error("Unexpected end of JSON input");
        }
        const char ch = text_[pos_];
        if (ch == '{') return parse_object(depth + 1u);
        if (ch == '[') return parse_array(depth + 1u);
        if (ch == '"') {
            auto s = parse_string();
            if (!s.has_value()) return std::unexpected(s.error());
            return JsonValue{.data = std::move(*s)};
        }
        if (ch == 't') {
            if (text_.substr(pos_).starts_with("true")) {
                pos_ += 4u;
                return JsonValue{.data = true};
            }
            return make_error("Invalid JSON literal starting with 't'");
        }
        if (ch == 'f') {
            if (text_.substr(pos_).starts_with("false")) {
                pos_ += 5u;
                return JsonValue{.data = false};
            }
            return make_error("Invalid JSON literal starting with 'f'");
        }
        if (ch == 'n') {
            if (text_.substr(pos_).starts_with("null")) {
                pos_ += 4u;
                return JsonValue{.data = std::monostate{}};
            }
            return make_error("Invalid JSON literal starting with 'n'");
        }
        if (ch == '-' || (ch >= '0' && ch <= '9')) {
            return parse_number();
        }
        return make_error(std::format("Unexpected character '{}' at JSON offset {}", ch, pos_));
    }

    [[nodiscard]] Result<std::string> parse_string() {
        if (pos_ >= text_.size() || text_[pos_] != '"') {
            return make_error("Expected '\"' at start of JSON string");
        }
        ++pos_;
        std::string out;
        while (pos_ < text_.size()) {
            const unsigned char ch = static_cast<unsigned char>(text_[pos_++]);
            if (ch == '"') {
                return out;
            }
            if (ch < 0x20u) {
                return make_error("Unescaped control character in JSON string");
            }
            if (ch != '\\') {
                out.push_back(static_cast<char>(ch));
                continue;
            }
            if (pos_ >= text_.size()) {
                return make_error("Unterminated escape sequence in JSON string");
            }
            const char esc = text_[pos_++];
            switch (esc) {
                case '"':  out.push_back('"');  break;
                case '\\': out.push_back('\\'); break;
                case '/':  out.push_back('/');  break;
                case 'b':  out.push_back('\b'); break;
                case 'f':  out.push_back('\f'); break;
                case 'n':  out.push_back('\n'); break;
                case 'r':  out.push_back('\r'); break;
                case 't':  out.push_back('\t'); break;
                case 'u': {
                    auto parse_hex4 = [this]() -> Result<std::uint32_t> {
                        if (pos_ + 4u > text_.size()) {
                            return make_error("Incomplete \\uXXXX escape in JSON string");
                        }
                        std::uint32_t unit = 0;
                        for (std::size_t i = 0; i < 4u; ++i) {
                            const char hc = text_[pos_++];
                            unit <<= 4u;
                            if (hc >= '0' && hc <= '9') {
                                unit |= static_cast<std::uint32_t>(hc - '0');
                            } else if (hc >= 'a' && hc <= 'f') {
                                unit |= static_cast<std::uint32_t>(10 + (hc - 'a'));
                            } else if (hc >= 'A' && hc <= 'F') {
                                unit |= static_cast<std::uint32_t>(10 + (hc - 'A'));
                            } else {
                                return make_error("Invalid hex digit in \\uXXXX JSON escape");
                            }
                        }
                        return unit;
                    };

                    const auto first = parse_hex4();
                    if (!first) {
                        return std::unexpected(first.error());
                    }
                    std::uint32_t codepoint = *first;
                    if (codepoint >= 0xD800u && codepoint <= 0xDBFFu) {
                        if (pos_ + 2u > text_.size() || text_[pos_] != '\\' || text_[pos_ + 1u] != 'u') {
                            return make_error("Unpaired UTF-16 high surrogate in JSON string");
                        }
                        pos_ += 2u;
                        const auto low = parse_hex4();
                        if (!low) {
                            return std::unexpected(low.error());
                        }
                        if (*low < 0xDC00u || *low > 0xDFFFu) {
                            return make_error("Invalid UTF-16 low surrogate following high surrogate in JSON string");
                        }
                        codepoint = 0x10000u + (((codepoint - 0xD800u) << 10u) | (*low - 0xDC00u));
                    } else if (codepoint >= 0xDC00u && codepoint <= 0xDFFFu) {
                        return make_error("Unpaired UTF-16 low surrogate in JSON string");
                    }

                    if (codepoint <= 0x7Fu) {
                        out.push_back(static_cast<char>(codepoint));
                    } else if (codepoint <= 0x7FFu) {
                        out.push_back(static_cast<char>(0xC0u | ((codepoint >> 6u) & 0x1Fu)));
                        out.push_back(static_cast<char>(0x80u | (codepoint & 0x3Fu)));
                    } else if (codepoint <= 0xFFFFu) {
                        out.push_back(static_cast<char>(0xE0u | ((codepoint >> 12u) & 0x0Fu)));
                        out.push_back(static_cast<char>(0x80u | ((codepoint >> 6u) & 0x3Fu)));
                        out.push_back(static_cast<char>(0x80u | (codepoint & 0x3Fu)));
                    } else {
                        out.push_back(static_cast<char>(0xF0u | ((codepoint >> 18u) & 0x07u)));
                        out.push_back(static_cast<char>(0x80u | ((codepoint >> 12u) & 0x3Fu)));
                        out.push_back(static_cast<char>(0x80u | ((codepoint >> 6u) & 0x3Fu)));
                        out.push_back(static_cast<char>(0x80u | (codepoint & 0x3Fu)));
                    }
                    break;
                }
                default:
                    return make_error(std::format("Invalid JSON escape '\\{}'", esc));
            }
        }
        return make_error("Unterminated JSON string");
    }

    [[nodiscard]] Result<JsonValue> parse_number() {
        const std::size_t start = pos_;
        const bool negative = (text_[pos_] == '-');
        if (negative) {
            ++pos_;
        }
        if (pos_ >= text_.size() || !std::isdigit(static_cast<unsigned char>(text_[pos_]))) {
            return make_error("Invalid JSON number");
        }
        while (pos_ < text_.size() && std::isdigit(static_cast<unsigned char>(text_[pos_]))) {
            ++pos_;
        }
        if (pos_ < text_.size() && (text_[pos_] == '.' || text_[pos_] == 'e' || text_[pos_] == 'E')) {
            return make_error("Fractional and exponent numbers are not supported");
        }
        const std::string_view token = text_.substr(start, pos_ - start);
        if (negative) {
            std::int64_t val = 0;
            const auto [ptr, ec] = std::from_chars(token.data(), token.data() + token.size(), val);
            if (ec != std::errc{} || ptr != token.data() + token.size()) {
                return make_error(std::format("JSON integer out of range: '{}'", token));
            }
            return JsonValue{.data = val};
        }
        std::uint64_t uval = 0;
        const auto [ptr, ec] = std::from_chars(token.data(), token.data() + token.size(), uval);
        if (ec != std::errc{} || ptr != token.data() + token.size()) {
            return make_error(std::format("JSON unsigned integer out of range: '{}'", token));
        }
        return JsonValue{.data = uval};
    }

    [[nodiscard]] Result<JsonValue> parse_array(std::uint32_t depth) {
        ++pos_; // '['
        JsonValue::Array arr;
        skip_ws();
        if (pos_ < text_.size() && text_[pos_] == ']') {
            ++pos_;
            return JsonValue{.data = std::move(arr)};
        }
        for (;;) {
            auto elem = parse_value(depth);
            if (!elem.has_value()) {
                return elem;
            }
            arr.push_back(std::move(*elem));
            skip_ws();
            if (pos_ >= text_.size()) {
                return make_error("Unterminated JSON array");
            }
            if (text_[pos_] == ']') {
                ++pos_;
                return JsonValue{.data = std::move(arr)};
            }
            if (text_[pos_] != ',') {
                return make_error("Expected ',' or ']' in JSON array");
            }
            ++pos_;
        }
    }

    [[nodiscard]] Result<JsonValue> parse_object(std::uint32_t depth) {
        ++pos_; // '{'
        JsonValue::Object obj;
        skip_ws();
        if (pos_ < text_.size() && text_[pos_] == '}') {
            ++pos_;
            return JsonValue{.data = std::move(obj)};
        }
        for (;;) {
            skip_ws();
            auto key = parse_string();
            if (!key.has_value()) {
                return std::unexpected(key.error());
            }
            skip_ws();
            if (pos_ >= text_.size() || text_[pos_] != ':') {
                return make_error("Expected ':' after JSON object key");
            }
            ++pos_;
            auto val = parse_value(depth);
            if (!val.has_value()) {
                return val;
            }
            obj[*key] = std::move(*val);
            skip_ws();
            if (pos_ >= text_.size()) {
                return make_error("Unterminated JSON object");
            }
            if (text_[pos_] == '}') {
                ++pos_;
                return JsonValue{.data = std::move(obj)};
            }
            if (text_[pos_] != ',') {
                return make_error("Expected ',' or '}' in JSON object");
            }
            ++pos_;
        }
    }

    std::string_view text_{};
    std::size_t pos_{0};
};

} // namespace

void append_json_escaped(std::string& out, std::string_view text) {
    out.push_back('"');
    for (const char raw_ch : text) {
        const auto c = static_cast<unsigned char>(raw_ch);
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20u) {
                    out += std::format("\\u{:04x}", static_cast<unsigned int>(c));
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    out.push_back('"');
}

Result<JsonValue> parse_json(std::string_view text) { return JsonParser(text).parse_document(); }

const JsonValue* find_field(const JsonValue::Object& object, std::string_view key) noexcept {
    const auto it = object.find(key);
    return it == object.end() ? nullptr : &it->second;
}

} // namespace peelf
