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

struct Records final : idx::Sink, idx::CallRecordSink {
    std::vector<idx::Function> functions;
    std::vector<idx::FunctionType> types;
    std::vector<idx::DebugCallSite> sites;
    std::vector<idx::Line> lines;
    std::vector<idx::Counts> totals;
    std::vector<idx::Loss> losses;
    bool stop{}, collect_calls{};

    idx::CallRecordSink* calls() noexcept override { return collect_calls ? this : nullptr; }
    void function_type(const idx::FunctionType& type) override { types.push_back(type); }
    void call_site(const idx::DebugCallSite& site) override {
        if (stop)
            throw std::runtime_error("call sink stopped");
        sites.push_back(site);
    }
    void compiler_relation(const idx::CompilerRelation&) override {}
    void thunk(const idx::DebugThunk&) override {}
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

std::uint32_t die_offset(const Bytes& payload) {
    return static_cast<std::uint32_t>(payload.size() + 4);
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

TEST(IndexDwarf, KeepsInstructionAndReturnPcsDistinctAndResolvesInlineMethodTypes) {
    constexpr std::uint64_t pc = 0x401000;
    const Bytes abbrev{
        1,  0x11, 1, 0x73, 0x17, 0,    0, // CU with addr_base
        2,  0x24, 0, 3,    8,    0,    0, // base type
        3,  2,    1, 3,    8,    0,    0, // class
        4,  0x0f, 0, 0x49, 0x13, 0,    0, // pointer
        5,  0x2e, 1, 3,    8,    0x3c, 0x19, 0x49, 0x13, 0x36, 0x0b, 0x64, 0x13, 0,    0, // method
        6,  5,    0, 0x34, 0x19, 0x49, 0x13, 3,    8,    0,    0, // artificial object
        7,  5,    0, 0x49, 0x13, 3,    8,    0,    0,             // parameter
        8,  0x18, 0, 0,    0,                                     // variadic
        9,  0x2e, 1, 0x47, 0x13, 0x11, 1,    0x12, 0x0b, 0,    0, // concrete method
        10, 0x1d, 1, 0x31, 0x13, 0x11, 1,    0x12, 0x0b, 0,    0, // inline
        11, 0x48, 0, 0x81, 1,    0x29, 0x7d, 1,    0x82, 1,    0x0c, 0x7f, 0x13, 0,    0, // call
        12, 0x48, 0, 0x7d, 1,    0x7f, 0x13, 0,    0, // return address only
        13, 0x15, 0, 0x49, 0x13, 0x27, 0x19, 0,    0, // prototype with no parameters
        14, 0x48, 0, 0x81, 1,    1,    0x49, 0x13, 0x83, 1,    0x18, 0x82, 1,    0x19, 0,
        0,                                       // typed tail
        15, 0x0b, 1, 0,    0,                    // lexical block
        16, 0x39, 1, 3,    8,    0,    0,    0}; // namespace
    Bytes info{5, 0, 1, 8, 0, 0, 0, 0, 1, 8, 0, 0, 0};
    const auto integer = die_offset(info);
    info.push_back(2);
    put_text(info, "int");
    info.push_back(16);
    put_text(info, "api");
    const auto widget = die_offset(info);
    info.push_back(3);
    put_text(info, "Widget");
    const auto pointer = die_offset(info);
    info.push_back(4);
    put(info, widget);
    const auto method = die_offset(info);
    info.push_back(5);
    put_text(info, "run");
    put(info, integer);
    info.push_back(1);
    put(info, die_offset(info) + 4u);
    info.push_back(6);
    put(info, pointer);
    put_text(info, "self");
    info.push_back(7);
    put(info, integer);
    put_text(info, "count");
    info.insert(info.end(), {8, 0, 0, 0});
    const auto prototype = die_offset(info);
    info.push_back(13);
    put(info, integer);
    const auto callback = die_offset(info);
    info.push_back(4);
    put(info, prototype);
    info.push_back(9);
    put(info, method);
    put(info, pc);
    info.insert(info.end(), {64, 10});
    put(info, method);
    put(info, pc + 8);
    info.insert(info.end(), {16, 15, 11, 0});
    put(info, pc + 17);
    info.push_back(0);
    put(info, method);
    info.insert(info.end(), {0, 0, 12});
    put(info, pc + 25);
    put(info, method);
    info.push_back(14);
    put(info, pc + 32);
    put(info, callback);
    info.insert(info.end(), {1, 0x50, 0, 0});
    Bytes addresses{5, 0, 8, 0};
    put(addresses, pc + 12);
    const auto debug =
        make_debug_elf({.sections = {{.name = ".debug_info", .data = contribution(info)},
                                     {.name = ".debug_abbrev", .data = abbrev},
                                     {.name = ".debug_addr", .data = contribution(addresses)}}});
    auto image = make_debug_elf({});
    image[64 + 16 + 2] = 0x40;
    image[64 + 56 + 16 + 2] = 0x40;
    const auto original = peelf::parse_image(image);
    const auto companion = peelf::parse_image(debug);
    ASSERT_TRUE(original);
    ASSERT_TRUE(companion);
    Records records;
    records.collect_calls = true;
    ASSERT_TRUE(idx::visit_dwarf(debug, **companion, **original, records));
    ASSERT_EQ(records.functions.size(), 3u);
    ASSERT_EQ(records.types.size(), 2u);
    ASSERT_EQ(records.sites.size(), 3u);
    const auto& declaration = records.functions[0];
    const auto& physical = records.functions[1];
    const auto& inlined = records.functions[2];
    EXPECT_EQ(records.types[0].function, physical.locator);
    EXPECT_EQ(records.types[1].function, inlined.locator);
    EXPECT_NE(records.types[0].locator, records.types[1].locator);
    const auto& direct = records.sites[0];
    EXPECT_EQ(direct.unit, inlined.unit);
    EXPECT_EQ(direct.function, inlined.locator);
    EXPECT_EQ(direct.origin, declaration.locator);
    EXPECT_EQ(direct.site, 0x100cu);
    EXPECT_EQ(direct.return_site, 0x1011u);
    ASSERT_TRUE(direct.tail.has_value());
    EXPECT_FALSE(*direct.tail);
    const auto& continuation = records.sites[1];
    EXPECT_NE(continuation.locator, direct.locator);
    EXPECT_EQ(continuation.function, physical.locator);
    EXPECT_FALSE(continuation.site);
    EXPECT_FALSE(continuation.tail);
    EXPECT_EQ(continuation.return_site, 0x1019u);
    EXPECT_TRUE(records.lost("missing-call-pc"));
    for (const auto* signature : {&records.types[0].signature, &records.types[1].signature,
                                  &records.sites[0].signature, &records.sites[1].signature}) {
        EXPECT_EQ(signature->type_id, declaration.locator);
        EXPECT_EQ(signature->convention, "DW_CC_normal");
        EXPECT_EQ(signature->return_type, "int");
        EXPECT_TRUE(signature->member);
        EXPECT_EQ(signature->class_name, "Widget");
        EXPECT_EQ(signature->class_unique_name, "N3api6WidgetE");
        EXPECT_TRUE(signature->implicit_receiver);
        EXPECT_EQ(signature->object_name, "self");
        EXPECT_TRUE(signature->variadic);
        EXPECT_EQ(signature->parameter_count, 1u);
        EXPECT_EQ(signature->parameters, std::vector<std::string>{"int"});
        EXPECT_EQ(signature->parameter_names, std::vector<std::string>{"count"});
    }
    const auto& indirect = records.sites[2];
    EXPECT_EQ(indirect.function, physical.locator);
    EXPECT_EQ(indirect.site, 0x1020u);
    EXPECT_EQ(indirect.tail, true);
    EXPECT_FALSE(indirect.return_site);
    EXPECT_TRUE(indirect.origin.empty());
    EXPECT_TRUE(indirect.signature.pointer);
    EXPECT_EQ(indirect.signature.return_type, "int");
    EXPECT_EQ(indirect.signature.parameter_count, 0u);
    EXPECT_TRUE(indirect.signature.parameter_names.empty());
    EXPECT_TRUE(indirect.signature.object_name.empty());
    EXPECT_TRUE(records.lost("unsupported-call-target-expression"));
    EXPECT_EQ(records.family("dwarf.function_type").emitted, 2u);
    EXPECT_EQ(records.family("dwarf.call_site").emitted, 3u);
    EXPECT_EQ(records.family("dwarf.call_signature").emitted, 3u);
    records.stop = true;
    EXPECT_THROW((void)idx::visit_dwarf(debug, **companion, **original, records),
                 std::runtime_error);
}

TEST(IndexDwarf, RetainsUnnamedSlotsAndDoesNotShiftSurvivingInlineFormals) {
    const Bytes abbrev{1, 0x11, 1, 0,    0,                                  // CU
                       2, 0x24, 0, 3,    8,    0,    0,                      // base type
                       3, 0x2e, 1, 3,    8,    0x3c, 0x19, 0,    0,          // declaration
                       4, 5,    0, 0x49, 0x13, 0,    0,                      // unnamed formal
                       5, 5,    0, 0x49, 0x13, 3,    8,    0,    0,          // named formal
                       6, 0x2e, 1, 0x47, 0x13, 0x11, 1,    0x12, 0x0b, 0, 0, // definition
                       7, 0x1d, 1, 0x31, 0x13, 0x11, 1,    0x12, 0x0b, 0, 0, // inline
                       0};
    Bytes info{5, 0, 1, 8, 0, 0, 0, 0, 1};
    const auto integer = die_offset(info);
    info.push_back(2);
    put_text(info, "int");
    const auto declaration = die_offset(info);
    info.push_back(3);
    put_text(info, "work");
    info.push_back(4);
    put(info, integer);
    info.push_back(4);
    put(info, integer);
    info.push_back(5);
    put(info, integer);
    put_text(info, "last");
    info.insert(info.end(), {0, 6});
    put(info, declaration);
    put<std::uint64_t>(info, 0x1000);
    info.insert(info.end(), {64, 4});
    put(info, integer);
    info.push_back(5);
    put(info, integer);
    put_text(info, "middle");
    info.push_back(4);
    put(info, integer);
    info.push_back(7);
    put(info, declaration);
    put<std::uint64_t>(info, 0x1010);
    info.insert(info.end(), {16, 5});
    put(info, integer);
    put_text(info, "survivor");
    info.insert(info.end(), {0, 0, 0});
    const auto bytes =
        make_debug_elf({.sections = {{.name = ".debug_info", .data = contribution(info)},
                                     {.name = ".debug_abbrev", .data = abbrev}}});
    const auto image = peelf::parse_image(bytes);
    ASSERT_TRUE(image);
    Records records;
    records.collect_calls = true;
    ASSERT_TRUE(idx::visit_dwarf(bytes, **image, **image, records));
    ASSERT_EQ(records.types.size(), 2u);
    EXPECT_EQ(records.types[0].signature.parameter_names,
              (std::vector<std::string>{"", "middle", "last"}));
    EXPECT_EQ(records.types[1].signature.parameter_names,
              (std::vector<std::string>{"", "", "last"}));
}

TEST(IndexDwarf, KeepsGnuLowPcAsAContinuationAndDoesNotInventAnEmptyParameterList) {
    const Bytes abbrev{1,    0x11, 1, 0, 0, 2,    0x2e, 1, 3, 8,    0x11, 1,    0x12, 0x0b,
                       0x49, 0x13, 0, 0, 3, 0x89, 0x82, 1, 0, 0x11, 1,    0x31, 0x13, 0x95,
                       0x42, 0x19, 0, 0, 4, 0x24, 0,    3, 8, 0,    0,    0};
    Bytes info{4, 0, 0, 0, 0, 0, 8, 1};
    const auto fn = die_offset(info);
    info.push_back(2);
    put_text(info, "recursive");
    put<std::uint64_t>(info, 0x2ff0);
    info.push_back(16);
    put(info, die_offset(info) + 4u + 1u + 8u + 4u + 1u);
    info.push_back(3);
    put<std::uint64_t>(info, 0x3000);
    put(info, fn);
    info.insert(info.end(), {0, 4});
    put_text(info, "long");
    info.push_back(0);
    const auto bytes =
        make_debug_elf({.sections = {{.name = ".debug_info", .data = contribution(info)},
                                     {.name = ".debug_abbrev", .data = abbrev}}});
    const auto image = peelf::parse_image(bytes);
    ASSERT_TRUE(image);
    Records records;
    ASSERT_TRUE(idx::visit_dwarf(bytes, **image, **image, records));
    ASSERT_EQ(records.functions.size(), 1u);
    EXPECT_TRUE(records.sites.empty());
    EXPECT_TRUE(records.types.empty());
    EXPECT_FALSE(records.lost("missing-call-pc"));
    records = {};
    records.collect_calls = true;
    ASSERT_TRUE(idx::visit_dwarf(bytes, **image, **image, records));
    ASSERT_EQ(records.functions.size(), 1u);
    ASSERT_EQ(records.types.size(), 1u);
    ASSERT_EQ(records.sites.size(), 1u);
    const auto& site = records.sites[0];
    EXPECT_EQ(site.function, records.functions[0].locator);
    EXPECT_EQ(site.origin, records.functions[0].locator);
    EXPECT_FALSE(site.site);
    EXPECT_EQ(site.return_site, 0x3000u);
    EXPECT_EQ(site.tail, true);
    EXPECT_EQ(site.signature.return_type, "long");
    EXPECT_FALSE(site.signature.parameter_count);
    EXPECT_TRUE(site.signature.parameter_names.empty());
    EXPECT_TRUE(records.lost("missing-parameter-list"));
}

TEST(IndexDwarf, AssociatesColdInstancesOnlyWithExactPcsAndBoundsIncompleteSignatures) {
    const Bytes abbrev{1,    0x11, 1,    0,    0,    2,    0x2e, 1,    3,    8,
                       0x55, 0x17, 0x49, 0x13, 0,    0,                         // split subprogram
                       3,    0x48, 0,    0x81, 1,    1,    0x7f, 0x13, 0,    0, // call pc + origin
                       4,    0x48, 0,    0x7d, 1,    0x49, 0x13, 0,    0,       // return pc + type
                       5,    0x24, 0,    3,    8,    0,    0,    6,    0x0f, 0,
                       0x49, 0x13, 0,    0,    7,    5,    0,    0x49, 0x13, 0,
                       0,    8,    0x15, 1,    0x49, 0x13, 0,    0,    0};
    Bytes info{5, 0, 1, 8, 0, 0, 0, 0, 1};
    const auto integer = die_offset(info);
    info.push_back(5);
    put_text(info, "int");
    const auto cycle = die_offset(info);
    info.push_back(6);
    put(info, cycle);
    const auto oversized = die_offset(info);
    info.push_back(8);
    put(info, integer);
    for (unsigned i = 0; i < 1500; ++i) {
        info.push_back(7);
        put(info, integer);
    }
    info.push_back(0);
    const auto fn = die_offset(info);
    info.push_back(2);
    put_text(info, "split");
    put<std::uint32_t>(info, 12);
    put(info, integer);
    info.push_back(7);
    put(info, cycle);
    info.push_back(3);
    put<std::uint64_t>(info, 0x1027);
    put(info, fn);
    info.push_back(4);
    put<std::uint64_t>(info, 0x1026);
    put(info, oversized);
    info.push_back(3);
    put<std::uint64_t>(info, UINT64_MAX);
    put<std::uint32_t>(info, UINT32_MAX);
    info.push_back(3);
    put<std::uint64_t>(info, 0x1025);
    put(info, fn);
    info.insert(info.end(), {0, 3, 0}); // truncated call DIE
    Bytes ranges{5, 0, 8, 0, 0, 0, 0, 0};
    for (const auto start : {0x1000u, 0x1020u}) {
        ranges.push_back(7); // DW_RLE_start_length
        put<std::uint64_t>(ranges, start);
        ranges.push_back(8);
    }
    ranges.push_back(7);
    put<std::uint64_t>(ranges, 0x1024);
    ranges.insert(ranges.end(), {2, 0}); // Overlap only part of the cold extent.
    const auto bytes =
        make_debug_elf({.sections = {{.name = ".debug_info", .data = contribution(info)},
                                     {.name = ".debug_abbrev", .data = abbrev},
                                     {.name = ".debug_rnglists", .data = contribution(ranges)}}});
    const auto image = peelf::parse_image(bytes);
    ASSERT_TRUE(image);
    Records records;
    records.collect_calls = true;
    ASSERT_TRUE(idx::visit_dwarf(bytes, **image, **image, records));
    ASSERT_EQ(records.functions.size(), 3u);
    ASSERT_EQ(records.types.size(), 3u);
    ASSERT_EQ(records.sites.size(), 4u);
    const auto& cold = records.functions[1];
    EXPECT_EQ(cold.kind, "fragment");
    EXPECT_EQ(records.types[1].function, cold.locator);
    EXPECT_EQ(records.sites[0].function, cold.locator);
    EXPECT_EQ(records.sites[0].signature.parameters, std::vector<std::string>{"?"});
    EXPECT_TRUE(records.lost("unresolved-signature-type"));
    EXPECT_TRUE(records.sites[1].function.empty());
    EXPECT_FALSE(records.sites[1].site);
    EXPECT_EQ(records.sites[1].return_site, 0x1026u);
    EXPECT_TRUE(records.lost("unresolved-call-owner"));
    EXPECT_FALSE(records.sites[1].signature.parameter_count);
    EXPECT_TRUE(records.sites[1].signature.parameters.empty());
    EXPECT_TRUE(records.sites[1].signature.parameter_names.empty());
    EXPECT_TRUE(records.lost("oversized-signature"));
    EXPECT_FALSE(records.sites[2].site);
    EXPECT_TRUE(records.sites[2].origin.empty());
    EXPECT_TRUE(records.lost("invalid-call-pc"));
    EXPECT_TRUE(records.lost("unresolved-call-origin"));
    EXPECT_EQ(records.sites[3].site, 0x1025u);
    EXPECT_TRUE(records.sites[3].function.empty());
    EXPECT_EQ(records.family("dwarf.call_site").read, 5u);
    EXPECT_EQ(records.family("dwarf.call_site").malformed, 1u);
    EXPECT_EQ(records.family("dwarf.call_signature").unsupported, 1u);
}

} // namespace
