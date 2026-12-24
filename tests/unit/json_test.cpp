#include <peelf/foundation/json.hpp>

#include <gtest/gtest.h>

#include <limits>
#include <string>

namespace {

TEST(Json, RoundTripsStringsAndFullWidthIntegers) {
    std::string text = "{\"key\":";
    peelf::append_json_escaped(text, "a\"b\\\n\x01\xc3\xa9");
    text += ",\"n\":18446744073709551615,\"m\":-9223372036854775808}";
    const auto parsed = peelf::parse_json(text);
    ASSERT_TRUE(parsed) << parsed.error().message;
    const auto* object = parsed->as_object();
    ASSERT_NE(object, nullptr);
    EXPECT_EQ(*peelf::find_field(*object, "key")->as_string(), "a\"b\\\n\x01\xc3\xa9");
    EXPECT_EQ(peelf::find_field(*object, "n")->as_u64(), std::numeric_limits<std::uint64_t>::max());
    EXPECT_EQ(peelf::find_field(*object, "m")->as_i64(), std::numeric_limits<std::int64_t>::min());
    EXPECT_EQ(peelf::find_field(*object, "missing"), nullptr);
}

TEST(Json, RejectsMalformedDocuments) {
    for (const auto* text : {"", "{", "[1,]", "{\"a\" 1}", "1 2", "\"\\ud800\"", "1.5", "tru",
                             "18446744073709551616", "\"\x01\""}) {
        EXPECT_FALSE(peelf::parse_json(text)) << text;
    }
    EXPECT_FALSE(peelf::parse_json(std::string(64, '[') + std::string(64, ']')));
}

}  // namespace
