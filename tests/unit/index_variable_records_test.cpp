// SPDX-License-Identifier: BSD-2-Clause
#include <peelf/symbols/index/variable_records.hpp>

#include "pdb_builder.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <initializer_list>
#include <limits>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace {
using namespace peelf_test::pdb;
namespace idx = peelf::index;

constexpr std::uint32_t base = 0x150;

std::optional<std::uint64_t> map_code(std::uint16_t section, std::uint32_t offset,
                                      std::uint32_t length) {
    if (section != 1 || offset > 0x100 || length > 0x100 - offset)
        return {};
    return 0x1000u + offset;
}

ByteWriter words(std::initializer_list<std::uint32_t> values) {
    ByteWriter body;
    for (auto value : values)
        body.u32(value);
    return body;
}

struct Packet {
    std::vector<std::uint8_t> bytes = make_proc32_sym(0x110f, 1, 0x20, 0x80, 0x1002, "outer");

    std::uint32_t add(std::uint16_t kind, const ByteWriter& body = {}) {
        const auto offset = base + static_cast<std::uint32_t>(bytes.size());
        const auto record = make_cv_record(kind, body.data());
        bytes.insert(bytes.end(), record.begin(), record.end());
        return offset;
    }

    void close(std::uint32_t scope = base, std::uint16_t end = 0x0006) {
        const auto offset = add(end);
        write_u32_at(bytes, scope - base + 8u, offset);
    }

    std::uint32_t local(std::string_view name, std::uint16_t flags = 0) {
        auto body = words({0x1024});
        body.u16(flags);
        body.cstr(name);
        return add(0x113e, body);
    }

    std::uint32_t block(std::uint32_t parent = base) {
        auto body = words({parent, 0, 0x20, 0x40});
        body.u16(1);
        body.cstr("inner");
        return add(0x1103, body);
    }
};

bool has_loss(const idx::VariableRecords& result, std::uint32_t offset, std::string_view code,
              std::optional<std::uint32_t> variable = {}, std::uint32_t scope = base) {
    return std::ranges::any_of(result.losses, [&](const auto& loss) {
        return loss.offset == offset && loss.code == code && loss.scope == scope &&
               loss.variable == variable && !loss.needed.empty();
    });
}

TEST(IndexVariableRecords, KeepsPhysicalFrameRecordsDistinctFromMalformedAndNestedSymbols) {
    Packet p;
    auto frame = words({80, 0, 0, 8, 0});
    frame.u16(0);
    frame.u32(0x14100);
    const auto first = p.add(0x1012, frame);
    const auto cookie = p.add(0x113a, words({0xfffffff0, 0x0102014e}));
    const auto block = p.block();
    const auto nested = p.add(0x113a, words({8, 0x0001014f}));
    p.close(block);
    const auto truncated = p.add(0x113a, words({4}));
    const auto second = p.add(0x1012, frame);
    const auto partial = p.add(0x1012, words({64}));
    p.close();

    const auto result = idx::read_variable_records(p.bytes, base, map_code);
    ASSERT_TRUE(result);
    EXPECT_FALSE(result->rsp_frame);
    ASSERT_EQ(result->procedure_frames.size(), 2u);
    EXPECT_EQ(result->procedure_frames[0].offset, first);
    EXPECT_EQ(result->procedure_frames[1].offset, second);
    EXPECT_EQ(result->procedure_frames[0].saved_register_bytes, 8u);
    ASSERT_EQ(result->frame_cookies.size(), 1u);
    const auto& location = result->frame_cookies.front();
    EXPECT_EQ(location.offset, cookie);
    EXPECT_EQ(location.displacement, -16);
    EXPECT_EQ(location.register_id, 334);
    EXPECT_EQ(location.kind, 2);
    EXPECT_EQ(location.flags, 1);
    EXPECT_TRUE(has_loss(*result, nested, "misplaced-cookie", {}, block));
    EXPECT_TRUE(has_loss(*result, truncated, "malformed-cookie"));
    EXPECT_TRUE(has_loss(*result, partial, "malformed-frame"));
}

TEST(IndexVariableRecords, PreservesRegisterAndFrameHomesAndSubtractsExplicitHoles) {
    Packet p;
    const auto param = p.local("x", 0x41); // fIsParam | fIsAlias, not fIsOptimizedOut
    const auto reg = p.add(0x1141, words({0x00010148, 0x20, 0x00200001, 0x00040004, 0x00080010}));
    const auto frame = p.add(0x1142, words({0xfffffff0, 0x24, 0x00040001}));
    p.local("unused", 0x0100);
    p.close();

    const auto result = idx::read_variable_records(p.bytes, base, map_code);
    ASSERT_TRUE(result);
    EXPECT_TRUE(result->losses.empty());
    ASSERT_EQ(result->variables.size(), 2u);
    const auto& x = result->variables[0];
    EXPECT_EQ(x.offset, param);
    EXPECT_EQ(x.kind, "parameter");
    EXPECT_EQ(x.type_id, 0x1024u);
    EXPECT_EQ(x.flags, 0x41u);
    EXPECT_FALSE(x.optimized_out);
    ASSERT_EQ(x.locations.size(), 2u);
    const auto& r = x.locations[0];
    EXPECT_EQ(r.offset, reg);
    EXPECT_EQ(r.register_id, 328u);
    EXPECT_EQ(r.attributes, 1u);
    ASSERT_TRUE(r.range);
    EXPECT_EQ(r.range->start, 0x1020u);
    EXPECT_EQ(r.range->end, 0x1040u);
    ASSERT_EQ(r.gaps.size(), 2u);
    EXPECT_EQ(r.gaps[0].start, 0x1024u);
    EXPECT_EQ(r.gaps[0].end, 0x1028u);
    EXPECT_EQ(r.gaps[1].start, 0x1030u);
    EXPECT_EQ(r.gaps[1].end, 0x1038u);
    EXPECT_EQ(x.locations[1].offset, frame);
    EXPECT_EQ(x.locations[1].displacement, -16);
    EXPECT_TRUE(result->variables[1].optimized_out);
    EXPECT_EQ(result->variables[1].kind, "local");
    EXPECT_TRUE(result->variables[1].locations.empty());
}

TEST(IndexVariableRecords, DistinguishesPiecesFromAmbiguousSimultaneousHomes) {
    Packet p;
    const auto x = p.local("pair");
    p.add(0x1145, words({0x0081014f, 0xffffffe0, 0x20, 0x00100001}));
    p.add(0x1143, words({0x0148, 0, 0x23, 0x00080001}));
    const auto collision = p.add(0x1143, words({0x0149, 8, 0x28, 0x00080001}));
    p.close();

    const auto result = idx::read_variable_records(p.bytes, base, map_code);
    ASSERT_TRUE(result);
    ASSERT_EQ(result->variables.size(), 1u);
    const auto& locations = result->variables[0].locations;
    ASSERT_EQ(locations.size(), 3u);
    EXPECT_EQ(locations[0].kind, "register_relative");
    EXPECT_EQ(locations[0].register_id, 335u);
    EXPECT_EQ(locations[0].displacement, -32);
    EXPECT_EQ(locations[0].subfield_offset, 8u);
    EXPECT_EQ(locations[1].kind, "subfield_register");
    EXPECT_EQ(locations[1].subfield_offset, 0u);
    EXPECT_EQ(result->losses.size(), 1u);
    EXPECT_TRUE(has_loss(*result, collision, "overlapping-locations", x));
}

TEST(IndexVariableRecords, KeepsContradictoryRecordsRatherThanChoosingAHome) {
    Packet p;
    const auto x = p.local("x", 0x100);
    const auto whole = p.add(0x1144, words({0xfffffff8}));
    const auto piece = p.add(0x1143, words({0x0148, 0, 0x20, 0x00080001}));
    p.close();

    const auto result = idx::read_variable_records(p.bytes, base, map_code);
    ASSERT_TRUE(result);
    ASSERT_EQ(result->variables.size(), 1u);
    EXPECT_TRUE(result->variables[0].optimized_out);
    EXPECT_EQ(result->variables[0].locations.size(), 2u);
    EXPECT_TRUE(has_loss(*result, whole, "conflicting-location", x));
    EXPECT_TRUE(has_loss(*result, piece, "conflicting-location", x));
    EXPECT_TRUE(has_loss(*result, piece, "overlapping-locations", x));
}

TEST(IndexVariableRecords, KeepsShadowedNamesAndUsesOnlyExplicitFullScopeRanges) {
    Packet p;
    const auto outer = p.local("x");
    const auto block = p.block();
    p.local("x");
    p.add(0x1144, words({0xfffffffc}));
    const auto site = p.add(0x114d, words({block, 0, 0x2222}));
    const auto shadow = p.local("x");
    const auto full = p.add(0x1144, words({4}));
    p.close(site, 0x114e);
    const auto orphan = p.add(0x1144, words({8}));
    p.close(block);
    const auto sibling = p.add(0x115d, words({base, 0, 0x2222, 6}));
    p.local("x", 0x101);
    p.close(sibling, 0x114e);
    p.close(base, 0x114f);

    const auto result = idx::read_variable_records(p.bytes, base, map_code);
    ASSERT_TRUE(result);
    ASSERT_EQ(result->scopes.size(), 4u);
    ASSERT_EQ(result->variables.size(), 4u);
    EXPECT_EQ(result->scopes[0].name, "outer");
    EXPECT_EQ(result->scopes[1].name, "inner");
    EXPECT_EQ(result->scopes[2].parent, block);
    EXPECT_EQ(result->scopes[2].inlinee, 0x2222u);
    EXPECT_FALSE(result->scopes[2].range);
    EXPECT_EQ(result->scopes[3].parent, base);
    EXPECT_EQ(result->variables[3].scope, sibling);
    EXPECT_EQ(result->variables[3].kind, "parameter");
    EXPECT_TRUE(result->variables[0].locations.empty());
    EXPECT_TRUE(has_loss(*result, outer, "missing-location", outer));
    const auto& homes = result->variables[1].locations;
    ASSERT_EQ(homes.size(), 1u);
    ASSERT_TRUE(homes[0].range);
    EXPECT_EQ(homes[0].range->start, 0x1040u);
    EXPECT_EQ(homes[0].range->end, 0x1060u);
    EXPECT_EQ(homes[0].displacement, -4);
    ASSERT_EQ(result->variables[2].locations.size(), 1u);
    EXPECT_FALSE(result->variables[2].locations[0].range);
    EXPECT_TRUE(has_loss(*result, full, "unknown-full-scope", shadow, site));
    EXPECT_TRUE(has_loss(*result, orphan, "orphan-location", {}, block));
}

TEST(IndexVariableRecords, LegacyHomesDoNotImplyParameterStatusOrLiveness) {
    Packet p;
    auto bp = words({8, 0x1020});
    bp.cstr("a");
    p.add(0x110b, bp);
    auto rel = words({0x80000000, 0x1021});
    rel.u16(335);
    rel.cstr("b");
    p.add(0x1111, rel);
    auto reg = words({0x1022});
    reg.u16(17);
    reg.cstr("c");
    p.add(0x1106, reg);
    const auto orphan = p.add(0x1144, words({0}));
    p.close();

    const auto result = idx::read_variable_records(p.bytes, base, map_code);
    ASSERT_TRUE(result);
    ASSERT_EQ(result->variables.size(), 3u);
    for (const auto& var : result->variables) {
        EXPECT_EQ(var.kind, "unknown");
        EXPECT_FALSE(var.flags);
        ASSERT_EQ(var.locations.size(), 1u);
        EXPECT_FALSE(var.locations[0].range);
        EXPECT_EQ(var.offset, var.locations[0].offset);
    }
    EXPECT_EQ(result->variables[0].locations[0].displacement, 8);
    EXPECT_EQ(result->variables[1].type_id, 0x1021u);
    EXPECT_EQ(result->variables[1].locations[0].displacement,
              std::numeric_limits<std::int32_t>::min());
    EXPECT_EQ(result->variables[2].locations[0].register_id, 17u);
    EXPECT_TRUE(has_loss(*result, orphan, "orphan-location"));
}

TEST(IndexVariableRecords, ReportsMalformedAndUnrelatedRecordsWithoutLeakingOwnership) {
    Packet p;
    const auto x = p.local("x");
    const auto unsupported = p.add(0x113f, words({0}));
    const auto short_record = p.add(0x1143, words({1, 2, 3}));
    const auto crossing = p.add(0x1142, words({0, 0x20, 0x00100001, 0x0008000a}));
    const auto overlapping = p.add(0x1142, words({0, 0x20, 0x00100001, 0x00040000, 0x00040003}));
    p.add(0x1144, words({8}));
    const auto unknown = p.add(0x7fff);
    const auto orphan = p.add(0x1144, words({0}));
    const auto bad_name = p.add(0x113e, words({0x1000, 0x41410001}));
    const auto dangling = p.add(0x1144, words({0}));
    p.close();

    const auto result = idx::read_variable_records(p.bytes, base, map_code);
    ASSERT_TRUE(result);
    ASSERT_EQ(result->variables.size(), 1u);
    EXPECT_EQ(result->variables[0].locations.size(), 1u);
    EXPECT_TRUE(has_loss(*result, unsupported, "unsupported-location", x));
    EXPECT_TRUE(has_loss(*result, short_record, "malformed-location", x));
    EXPECT_TRUE(has_loss(*result, crossing, "invalid-location-gaps", x));
    EXPECT_TRUE(has_loss(*result, overlapping, "invalid-location-gaps", x));
    EXPECT_TRUE(has_loss(*result, unknown, "unsupported-record"));
    EXPECT_TRUE(has_loss(*result, orphan, "orphan-location"));
    EXPECT_TRUE(has_loss(*result, bad_name, "malformed-variable"));
    EXPECT_TRUE(has_loss(*result, dangling, "orphan-location"));
}

TEST(IndexVariableRecords, DoesNotWrapOrExtendLiveRangesBeyondTheirScope) {
    Packet p;
    const auto block = p.block();
    const auto x = p.local("x");
    const auto outside = p.add(0x1142, words({0, 0x5f, 0x00020001}));
    const auto missing = p.add(0x1142, words({0, 0x40, 0x00010003}));
    const auto wrapped = p.add(0x1142, words({0, 0x40, 0x00020002}));
    p.close(block);
    p.close();

    const auto result =
        idx::read_variable_records(p.bytes, base,
                                   [](std::uint16_t section, std::uint32_t offset,
                                      std::uint32_t length) -> std::optional<std::uint64_t> {
                                       if (section == 2)
                                           return std::numeric_limits<std::uint64_t>::max();
                                       return map_code(section, offset, length);
                                   });
    ASSERT_TRUE(result);
    ASSERT_EQ(result->variables.size(), 1u);
    ASSERT_EQ(result->variables[0].locations.size(), 3u);
    for (const auto& home : result->variables[0].locations)
        EXPECT_FALSE(home.range);
    for (auto offset : {outside, missing, wrapped})
        EXPECT_TRUE(has_loss(*result, offset, "unmapped-location", x, block));
}

TEST(IndexVariableRecords, SkipsDisownedScopesAndRejectsBrokenFraming) {
    Packet p;
    const auto block = p.block(base + 1);
    p.local("not-outer");
    p.close(block);
    p.local("outer", 0x100);
    p.close();
    const auto result = idx::read_variable_records(p.bytes, base, map_code);
    ASSERT_TRUE(result);
    ASSERT_EQ(result->variables.size(), 1u);
    EXPECT_EQ(result->variables[0].name, "outer");
    EXPECT_TRUE(has_loss(*result, block, "invalid-scope-parent"));

    for (std::size_t n = 0; n < p.bytes.size(); ++n)
        EXPECT_FALSE(idx::read_variable_records(std::span(p.bytes).first(n), base, map_code));
    EXPECT_FALSE(idx::read_variable_records(p.bytes, 0xfffffff0, map_code));
    write_u16_at(p.bytes, p.bytes.size() - 2, 0x114e);
    EXPECT_FALSE(idx::read_variable_records(p.bytes, base, map_code));
    write_u16_at(p.bytes, p.bytes.size() - 2, 0x0006);
    write_u16_at(p.bytes, block - base, 1);
    EXPECT_FALSE(idx::read_variable_records(p.bytes, base, map_code));
}

TEST(IndexVariableRecords, RejectsExcessiveNestingWithoutRecursion) {
    Packet p;
    std::vector<std::uint32_t> scopes;
    for (unsigned i = 0; i < 300; ++i)
        scopes.push_back(p.block(scopes.empty() ? base : scopes.back()));
    while (!scopes.empty()) {
        p.close(scopes.back());
        scopes.pop_back();
    }
    p.close();
    EXPECT_FALSE(idx::read_variable_records(p.bytes, base, map_code));
}
} // namespace
