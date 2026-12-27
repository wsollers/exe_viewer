// SPDX-License-Identifier: BSD-2-Clause
#include <peelf/symbols/index/records.hpp>

#include "../debug_elf_builder.hpp"
#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using peelf_test::Bytes;
using peelf_test::make_debug_elf;
using peelf_test::put;
using peelf_test::put_text;
namespace idx = peelf::index;

struct Records final : idx::Sink {
    std::vector<idx::Function> functions;
    std::vector<idx::Line> lines;
    std::vector<idx::Counts> totals;
    std::vector<idx::Loss> losses;
    bool stop{};

    void function(const idx::Function& fn) override { functions.push_back(fn); }
    void line(const idx::Line& row) override {
        if (stop)
            throw std::runtime_error("sink stopped");
        lines.push_back(row);
    }
    void counts(const idx::Counts& counts) override { totals.push_back(counts); }
    void gap(const idx::Loss& loss) override { losses.push_back(loss); }

    bool lost(const std::string& code) const {
        return std::ranges::find(losses, code, &idx::Loss::code) != losses.end();
    }
    const idx::Counts& family(const std::string& name) const {
        const auto it = std::ranges::find(totals, name, &idx::Counts::family);
        if (it == totals.end())
            throw std::runtime_error("missing counters: " + name);
        return *it;
    }
};

Bytes contribution(const Bytes& payload) {
    Bytes out;
    put(out, static_cast<std::uint32_t>(payload.size()));
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

void set_address(Bytes& program, std::uint64_t address) {
    program.insert(program.end(), {0, 9, 2});
    put(program, address);
}

Bytes line_program(const Bytes& code, bool v5 = false) {
    Bytes header{1, 1, 1, 0xfb, 14, 13, 0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1};
    if (v5) {
        header.insert(header.end(), {1, 1, 8, 1}); // One directory, DW_LNCT_path.
        put_text(header, "/build");
        header.insert(header.end(), {3, 1, 8, 2, 0x0b, 5, 0x1e, 1}); // Path, directory, MD5.
        put_text(header, "unit.cc");
        header.push_back(0);
        for (std::uint8_t i = 0; i < 16; ++i)
            header.push_back(i);
    } else {
        header.push_back(0);
        put_text(header, "unit.cc");
        header.insert(header.end(), {0, 0, 0, 0});
    }
    Bytes unit = v5 ? Bytes{5, 0, 8, 0} : Bytes{4, 0};
    put(unit, static_cast<std::uint32_t>(header.size()));
    unit.insert(unit.end(), header.begin(), header.end());
    unit.insert(unit.end(), code.begin(), code.end());
    return contribution(unit);
}

TEST(IndexDwarf, UsesOriginalBasePreservesAliasesAndClosesRowsWithinEachSequence) {
    constexpr std::uint64_t pc = 0x401000;
    const Bytes abbrev{
        1,    0x11, 1, 3, 8,    0x1b, 8,    0x10, 0x17, 0x11, 1,    0,    0, // CU
        2,    0x2e, 1, 3, 8,    0x6e, 8,    0x11, 1,    0x12, 6,    0x3a, 0x0b, 0x3b,
        0x0b, 0,    0, 3, 0x1d, 0,    0x31, 0x13, 0x55, 0x17, 0,    0, // Inline origin, ranges
        4,    0x2e, 0, 3, 8,    0x3a, 0x0b, 0x3b, 0x0b, 0x3c, 0x19, 0,    0,    0};
    Bytes info{4, 0, 0, 0, 0, 0, 8, 1};
    put_text(info, "unit.cc");
    put_text(info, "/src");
    put<std::uint32_t>(info, 0);
    put(info, pc);
    const auto outer = [&] {
        info.push_back(2);
        put_text(info, "outer");
        put_text(info, "_Z5outerv");
        put(info, pc + 4);
        put<std::uint32_t>(info, 40);
        info.insert(info.end(), {1, 7});
    };
    outer();
    info.push_back(3);
    put(info, static_cast<std::uint32_t>(info.size() + 4 + 4 + 4 + 1));
    put<std::uint32_t>(info, 0);
    info.insert(info.end(), {0, 4});
    put_text(info, "inner");
    info.insert(info.end(), {1, 22});
    outer();
    info.insert(info.end(), {0, 0});
    Bytes ranges;
    for (const auto n : {4u, 8u, 32u, 36u, 0u, 0u})
        put<std::uint64_t>(ranges, n);
    Bytes code;
    set_address(code, pc + 4);
    code.insert(code.end(), {1, 5, 4, 0, 2, 4, 7, 1, 2, 4, 1, 2, 4, 0, 1, 1});
    set_address(code, pc + 32);
    code.insert(code.end(), {1, 2, 4, 0, 1, 1});
    const auto debug =
        make_debug_elf({.sections = {{.name = ".debug_info", .data = contribution(info)},
                                     {.name = ".debug_abbrev", .data = abbrev},
                                     {.name = ".debug_ranges", .data = ranges},
                                     {.name = ".debug_line", .data = line_program(code)}}});
    auto image = make_debug_elf({});
    // Rebase both PT_LOAD headers of the original; the companion still has base zero.
    image[64 + 16 + 2] = 0x40;
    image[64 + 56 + 16 + 2] = 0x40;
    const auto original = peelf::parse_image(image);
    const auto companion = peelf::parse_image(debug);
    ASSERT_TRUE(original);
    ASSERT_TRUE(companion);
    ASSERT_EQ((*original)->image_base(), 0x400000u);
    Records records;
    ASSERT_TRUE(idx::visit_dwarf(debug, **companion, **original, records));
    ASSERT_EQ(records.functions.size(), 5u);
    const auto& fn = records.functions[0];
    EXPECT_EQ(fn.start, 0x1004u);
    EXPECT_EQ(fn.size, 40u);
    EXPECT_EQ(fn.linkage, "_Z5outerv");
    EXPECT_EQ(fn.source, "/src/unit.cc");
    EXPECT_EQ(fn.line, 7u);
    EXPECT_NE(fn.locator, records.functions[4].locator);
    EXPECT_EQ(records.functions[1].name, "inner");
    EXPECT_EQ(records.functions[1].line, 22u);
    EXPECT_EQ(records.functions[1].kind, "inline");
    EXPECT_EQ(records.functions[2].parent, fn.locator);
    EXPECT_EQ(records.functions[2].start, 0x1020u);
    EXPECT_NE(records.functions[1].locator, records.functions[2].locator);
    EXPECT_EQ(records.functions[1].compiler_id, records.functions[2].compiler_id);
    EXPECT_EQ(records.functions[1].compiler_id, records.functions[3].locator);
    EXPECT_EQ(records.functions[3].kind, "declaration");
    EXPECT_EQ(records.family("dwarf.subprogram").read, 3u);
    EXPECT_EQ(records.family("dwarf.subprogram").emitted, 3u);
    EXPECT_EQ(records.family("dwarf.inline").emitted, 1u);
    EXPECT_EQ(records.family("dwarf.ranges").emitted, 4u);
    ASSERT_EQ(records.lines.size(), 4u);
    EXPECT_EQ(records.lines[0].unit, fn.unit);
    EXPECT_EQ(records.lines[0].start, 0x1004u);
    EXPECT_NE(records.lines[0].locator, records.lines[1].locator);
    EXPECT_FALSE(records.lines[0].end);
    EXPECT_TRUE(records.lost("zero-width-line"));
    EXPECT_EQ(records.lines[1].discriminator, 7u);
    EXPECT_EQ(records.lines[1].column, 4u);
    EXPECT_EQ(records.lines[1].end, 0x1008u);
    EXPECT_EQ(records.lines[2].discriminator, 0u);
    EXPECT_EQ(records.lines[2].end, 0x100cu);
    EXPECT_EQ(records.lines[3].end, 0x1024u);
}

TEST(IndexDwarf, ResolvesVersionFiveIndexedRangesAndSourceChecksumsWithoutTruncatingNames) {
    const Bytes abbrev{1,    0x11, 1,    3,    0x25, 0x72, 0x17, 0x73, 0x17, 0x74, 0x17,
                       0x10, 0x17, 0,    0,    2,    0x2e, 1,    3,    0x25, 0x55, 0x23,
                       0x3a, 0x0b, 0x3b, 0x0b, 0,    0,    3,    0x1d, 0,    3,    8,
                       0x11, 0x29, 0x12, 0x0b, 0x3a, 0x0b, 0x3b, 0x0b, 0,    0,    0};
    Bytes info{5, 0, 1, 8, 0, 0, 0, 0, 1, 0};
    for (const auto n : {8u, 8u, 12u, 0u})
        put<std::uint32_t>(info, n);
    info.insert(info.end(), {2, 1, 0, 0, 1, 3});
    put_text(info, "nested");
    info.insert(info.end(), {1, 2, 0, 2, 0, 0});
    Bytes strings;
    put_text(strings, "unit.cc");
    const std::string long_name(4200, 'f');
    put_text(strings, long_name);
    Bytes addresses{5, 0, 8, 0};
    put<std::uint64_t>(addresses, 0x1010);
    put<std::uint64_t>(addresses, 0x1040);
    const Bytes rnglists{5, 0, 8, 0, 1, 0, 0, 0, 4, 0, 0, 0, 1, 0, 4, 0, 4, 3, 1, 3, 0};
    Bytes code;
    set_address(code, 0x1010);
    code.insert(code.end(), {4, 0, 1, 2, 4, 0, 1, 1});
    const auto bytes =
        make_debug_elf({.sections = {{.name = ".debug_info", .data = contribution(info)},
                                     {.name = ".debug_abbrev", .data = abbrev},
                                     {.name = ".debug_str", .data = strings},
                                     {.name = ".debug_str_offsets",
                                      .data = contribution({5, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0})},
                                     {.name = ".debug_addr", .data = contribution(addresses)},
                                     {.name = ".debug_rnglists", .data = contribution(rnglists)},
                                     {.name = ".debug_line", .data = line_program(code, true)}}});
    const auto image = peelf::parse_image(bytes);
    ASSERT_TRUE(image);
    Records records;
    ASSERT_TRUE(idx::visit_dwarf(bytes, **image, **image, records));
    ASSERT_EQ(records.functions.size(), 3u);
    EXPECT_EQ(records.functions[0].name, long_name);
    EXPECT_EQ(records.functions[0].start, 0x1010u);
    EXPECT_EQ(records.functions[0].size, 4u);
    EXPECT_EQ(records.functions[1].kind, "fragment");
    EXPECT_EQ(records.functions[1].parent, records.functions[0].locator);
    EXPECT_EQ(records.functions[1].start, 0x1040u);
    EXPECT_EQ(records.functions[1].size, 3u);
    EXPECT_EQ(records.functions[2].kind, "inline");
    EXPECT_EQ(records.functions[2].parent, records.functions[1].locator);
    ASSERT_EQ(records.lines.size(), 1u);
    EXPECT_EQ(records.lines[0].source, "/build/unit.cc");
    EXPECT_EQ(records.lines[0].source_digest, "md5:000102030405060708090a0b0c0d0e0f");
    EXPECT_EQ(records.functions[0].source_digest, records.lines[0].source_digest);
    EXPECT_TRUE(records.losses.empty());
}

TEST(IndexDwarf, DoesNotReadIndexedAddressesFromAnotherContributionOrGuessMissingRanges) {
    const Bytes abbrev{1, 0x11, 1,    0x73, 0x17, 0, 0,    2, 0x2e, 0, 3,
                       8, 0x11, 0x29, 0x12, 0x0b, 0, 0,    3, 0x2e, 0, 3,
                       8, 0x55, 0x17, 0,    0,    4, 0x1d, 0, 0,    0, 0};
    Bytes info{5, 0, 1, 8, 0, 0, 0, 0, 1, 8, 0, 0, 0, 2};
    put_text(info, "valid");
    info.insert(info.end(), {0, 4, 2});
    put_text(info, "wrong-table");
    info.insert(info.end(), {2, 4, 3});
    put_text(info, "unreadable-ranges");
    info.insert(info.end(), {12, 0, 0, 0, 4, 0});
    Bytes addresses;
    for (const auto pc : {0x1100u, 0x1200u}) {
        Bytes table{5, 0, 8, 0};
        put<std::uint64_t>(table, pc);
        const auto part = contribution(table);
        addresses.insert(addresses.end(), part.begin(), part.end());
    }
    const auto bytes =
        make_debug_elf({.sections = {{.name = ".debug_info", .data = contribution(info)},
                                     {.name = ".debug_abbrev", .data = abbrev},
                                     {.name = ".debug_addr", .data = addresses},
                                     {.name = ".debug_rnglists",
                                      .data = contribution({5, 0, 8, 0, 0, 0, 0, 0, 0xfe})}}});
    const auto image = peelf::parse_image(bytes);
    ASSERT_TRUE(image);
    Records records;
    ASSERT_TRUE(idx::visit_dwarf(bytes, **image, **image, records));
    ASSERT_EQ(records.functions.size(), 1u);
    EXPECT_EQ(records.functions[0].start, 0x1100u);
    EXPECT_EQ(records.family("dwarf.subprogram").read, 3u);
    EXPECT_EQ(records.family("dwarf.subprogram").malformed, 1u);
    EXPECT_EQ(records.family("dwarf.subprogram").unsupported, 1u);
    EXPECT_EQ(records.family("dwarf.inline").skipped, 1u);
    EXPECT_TRUE(records.lost("invalid-address"));
    EXPECT_TRUE(records.lost("unsupported-range-opcode"));
    EXPECT_TRUE(records.lost("missing-line-info"));
}

TEST(IndexDwarf, ReportsUnsupportedAndMalformedUnitsAndPropagatesSinkExceptions) {
    Bytes info = contribution({6, 0});
    info.insert(info.end(), {0x80, 0, 0, 0, 0});
    Bytes code;
    set_address(code, 0x1010);
    code.insert(code.end(), {1, 2, 0x80}); // Missing operand and sequence end.
    const auto bytes =
        make_debug_elf({.sections = {{.name = ".debug_info", .data = info},
                                     {.name = ".debug_line", .data = line_program(code)},
                                     {.name = ".gnu_debugaltlink", .data = {1, 0}}}});
    const auto image = peelf::parse_image(bytes);
    ASSERT_TRUE(image);
    Records records;
    ASSERT_TRUE(idx::visit_dwarf(bytes, **image, **image, records));
    EXPECT_TRUE(records.lost("missing-function-info"));
    EXPECT_TRUE(records.lost("unsupported-debug-section"));
    EXPECT_TRUE(records.lost("invalid-unit-length"));
    EXPECT_EQ(records.family("dwarf.units").unsupported, 1u);
    EXPECT_EQ(records.family("dwarf.units").malformed, 1u);
    EXPECT_EQ(records.family("dwarf.line_units").malformed, 1u);
    EXPECT_TRUE(records.lost("unowned-line-program"));
    ASSERT_EQ(records.lines.size(), 1u);
    EXPECT_FALSE(records.lines.front().end);
    EXPECT_TRUE(records.lost("unknown-line-end"));
    records.stop = true;
    EXPECT_THROW((void)idx::visit_dwarf(bytes, **image, **image, records), std::runtime_error);
}

TEST(IndexDwarf, NeverIndexesAValidPrefixOfAnOutOfBoundsSection) {
    Bytes code;
    set_address(code, 0x1010);
    code.insert(code.end(), {1, 2, 4, 0, 1, 1});
    auto lines = line_program(code);
    lines.push_back(0);
    const auto bytes =
        make_debug_elf({.sections = {{.name = ".debug_info", .flags = 0x800, .data = {1, 0, 0, 0}},
                                     {.name = ".debug_line", .data = lines}}});
    const auto image = peelf::parse_image(bytes);
    ASSERT_TRUE(image);
    const auto& sections = (*image)->sections();
    const auto it = std::ranges::find(sections, ".debug_line", &peelf::Section::name);
    ASSERT_NE(it, sections.end());
    const auto prefix =
        std::span(bytes).first(static_cast<std::size_t>(it->file_offset + it->file_size - 1));
    Records records;
    ASSERT_TRUE(idx::visit_dwarf(prefix, **image, **image, records));
    EXPECT_TRUE(records.lines.empty());
    EXPECT_TRUE(records.lost("invalid-section-bounds"));
    EXPECT_TRUE(records.lost("invalid-compressed-section"));
    EXPECT_EQ(records.family("dwarf.sections").malformed, 2u);
}

} // namespace
