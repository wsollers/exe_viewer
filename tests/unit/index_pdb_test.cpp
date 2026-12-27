// SPDX-License-Identifier: BSD-2-Clause
#include <peelf/symbols/index/records.hpp>
#include <peelf/symbols/pdb/pdb.hpp>

#include "pdb_builder.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {
using namespace peelf_test::pdb;
namespace idx = peelf::index;
constexpr std::array<std::uint8_t, 16> guid{0x5au};

struct Output : idx::Sink {
    std::vector<idx::Function> functions;
    std::vector<idx::Line> lines;
    std::vector<idx::Counts> coverage;
    std::vector<idx::Loss> gaps;

    void function(const idx::Function& value) override { functions.push_back(value); }
    void line(const idx::Line& value) override { lines.push_back(value); }
    void counts(const idx::Counts& value) override { coverage.push_back(value); }
    void gap(const idx::Loss& value) override { gaps.push_back(value); }

    [[nodiscard]] idx::Counts find(std::string_view family, std::string_view unit) const {
        for (const auto& c : coverage) {
            if (c.unit == unit && c.family == family)
                return c;
        }
        ADD_FAILURE() << "No coverage for " << family << " in " << unit;
        return {};
    }

    [[nodiscard]] bool loss(std::string_view code, std::string_view unit) const {
        return std::ranges::any_of(gaps, [&](const auto& gap) {
            return gap.code == code && gap.unit == unit && !gap.locator.empty() &&
                   !gap.needed.empty();
        });
    }
};

peelf::Result<void> visit(const Msf7Builder& msf, idx::Sink& sink) {
    const auto pe = make_pe64_with_rsds_and_text(guid, 1u, "test.pdb");
    const auto image = peelf::parse_image(pe);
    if (!image)
        return std::unexpected(image.error());
    return idx::visit_pdb(msf.build(), **image, sink);
}

ModInfoSpec module(Msf7Builder& msf, std::uint16_t stream, ByteWriter symbols,
                   const ByteWriter& c13 = {}) {
    const auto size = static_cast<std::uint32_t>(symbols.size());
    symbols.bytes(c13.data());
    msf.set_stream(stream, symbols.take());
    return {stream, size, static_cast<std::uint32_t>(c13.size()), "engine.obj", "engine.LIB"};
}

void subsection(ByteWriter& c13, std::uint32_t kind, const ByteWriter& payload) {
    c13.u32(kind);
    c13.u32(static_cast<std::uint32_t>(payload.size()));
    c13.bytes(payload.data());
    c13.align4_zero();
}

void files(Msf7Builder& msf, ByteWriter& c13) {
    const auto names = make_names_stream(std::array<std::string_view, 1>{"src\\engine.cpp"});
    msf.set_stream(5u, names.stream_bytes);
    msf.set_stream(1u, make_pdb_info_stream(guid, 1u, 5u));
    ByteWriter checksum;
    checksum.u32(names.name_offsets[0]);
    checksum.u8(16u);
    checksum.u8(1u);
    for (std::uint8_t i = 0u; i < 16u; ++i)
        checksum.u8(i);
    checksum.align4_zero();
    subsection(c13, 0xf4u, checksum);
}

TEST(IndexPdb, PreservesAliasesAndPerModuleC13EvidenceAcrossFragmentedStreams) {
    Msf7Builder msf(512u);
    ByteWriter globals;
    globals.bytes(make_pub32_sym(2u, 1u, 0x20u, std::string(600u, 'a')));
    globals.bytes(make_pub32_sym(2u, 1u, 0x20u, "_alias"));
    globals.bytes(make_pub32_sym(0u, 2u, 0x80u, "data"));
    msf.set_stream(4u, globals.take());

    ByteWriter symbols;
    symbols.u32(4u);
    symbols.bytes(make_proc32_sym(0x1110u, 1u, 0x20u, 0x30u, 0u, "outer"));
    symbols.bytes(make_proc32_sym(0x1146u, 1u, 0x80u, 0x10u, 0x1000u, "local"));
    symbols.bytes(make_cv_record(0xf000u, std::vector<std::uint8_t>(360u)));
    ByteWriter lines;
    lines.u32(0x20u);
    lines.u16(1u);
    lines.u16(1u); // columns
    lines.u32(0x30u);
    lines.u32(0u);
    lines.u32(2u);
    lines.u32(36u);
    lines.u32(0u);
    lines.u32(0x8200'002au);
    lines.u32(0x10u);
    lines.u32(47u);
    lines.u16(5u);
    lines.u16(20u);
    lines.u16(9u);
    lines.u16(30u);
    // Another block interleaves the first; an identical address is not a zero-length row.
    lines.u32(0u);
    lines.u32(2u);
    lines.u32(36u);
    lines.u32(8u);
    lines.u32(46u);
    lines.u32(0x10u);
    lines.u32(48u);
    lines.u64(0u);
    ByteWriter c13;
    subsection(c13, 0xf2u, lines);
    files(msf, c13);
    const std::array modules{module(msf, 6u, symbols, c13), module(msf, 7u, symbols, c13)};
    msf.set_stream(3u, make_dbi_stream(1u, 4u, modules));

    Output out;
    const auto result = visit(msf, out);
    ASSERT_TRUE(result) << result.error().message;
    ASSERT_EQ(out.functions.size(), 6u);
    ASSERT_EQ(out.lines.size(), 8u);
    EXPECT_EQ(out.functions[0].name, std::string(600u, 'a'));
    EXPECT_EQ(out.functions[0].start, 0x1020u);
    EXPECT_EQ(out.functions[1].linkage, "_alias");
    EXPECT_EQ(out.functions[1].size, 0u);
    EXPECT_EQ(out.find("pdb.public", "pdb:4").read, 3u);
    EXPECT_EQ(out.find("pdb.public", "pdb:4").skipped, 1u);
    const auto& fn = out.functions[2];
    EXPECT_EQ(fn.locator, "pdb:6:4");
    EXPECT_EQ(fn.object, "engine.obj");
    EXPECT_EQ(fn.library, "engine.LIB");
    EXPECT_EQ(fn.source, "src\\engine.cpp");
    EXPECT_EQ(fn.source_digest, "md5:000102030405060708090a0b0c0d0e0f");
    EXPECT_EQ(fn.line, 42u);
    EXPECT_EQ(fn.column, 5u);
    EXPECT_EQ(fn.size, 0x30u);
    EXPECT_EQ(out.functions[3].compiler_id, "ipi:4096");
    EXPECT_EQ(out.lines[0].function, fn.locator);
    EXPECT_EQ(out.lines[0].unit, fn.unit);
    EXPECT_EQ(out.lines[0].source_digest, fn.source_digest);
    EXPECT_EQ(out.lines[0].end_line, 44u);
    EXPECT_EQ(out.lines[0].end_column, 20u);
    EXPECT_EQ(out.lines[0].end, 0x1028u);
    EXPECT_EQ(out.lines[1].end, 0x1050u);
    EXPECT_EQ(out.lines[2].end, 0x1030u);
    EXPECT_EQ(out.lines[3].end, 0x1050u);
    EXPECT_EQ(out.lines[4].function, out.functions[4].locator);
    EXPECT_EQ(out.find("pdb.line", "pdb:7").expected, 4u);
    EXPECT_EQ(out.find("pdb.proc", "pdb:6").emitted, 2u);
    std::set<std::string> locators;
    for (const auto& f : out.functions)
        EXPECT_TRUE(locators.insert(f.locator).second);
    for (const auto& l : out.lines)
        EXPECT_TRUE(locators.insert(l.locator).second);

    struct Stop : Output {
        void function(const idx::Function&) override { throw std::runtime_error("cancel"); }
    } stop;
    EXPECT_THROW(static_cast<void>(visit(msf, stop)), std::runtime_error);
}

TEST(IndexPdb, SyntheticMarkersBoundSortedLineSpansButAreNotSourceRows) {
    Msf7Builder msf;
    ByteWriter symbols;
    symbols.u32(4u);
    symbols.bytes(make_proc32_sym(0x1147u, 1u, 0x20u, 0x20u, 0u, "one"));
    ByteWriter c13;
    files(msf, c13);
    ByteWriter lines;
    lines.u32(0x20u);
    lines.u16(1u);
    lines.u16(0u);
    lines.u32(0x20u);
    lines.u32(0u);
    lines.u32(4u);
    lines.u32(44u);
    lines.u32(0u);
    lines.u32(8u);
    lines.u32(4u);
    lines.u32(0x00fe'efeeu);
    lines.u32(8u);
    lines.u32(9u);
    lines.u32(0x40u); // past cbCon
    lines.u32(10u);
    subsection(c13, 0xf2u, lines);
    const std::array modules{module(msf, 6u, symbols, c13)};
    msf.set_stream(3u, make_dbi_stream(1u, 0xffffu, modules));
    Output out;
    ASSERT_TRUE(visit(msf, out));
    ASSERT_EQ(out.lines.size(), 2u);
    EXPECT_EQ(out.lines[0].end, 0x1024u);
    EXPECT_EQ(out.lines[1].start, 0x1028u);
    EXPECT_EQ(out.lines[1].end, 0x1040u);
    const auto counts = out.find("pdb.line", "pdb:6");
    EXPECT_EQ(counts.read, 4u);
    EXPECT_EQ(counts.skipped, 1u);
    EXPECT_EQ(counts.malformed, 1u);
    EXPECT_TRUE(out.loss("line-marker", "pdb:6"));
    EXPECT_TRUE(out.loss("invalid-line-offset", "pdb:6"));
}

TEST(IndexPdb, AttributesOnlyExplicitNestedInlineExtentsWithValidParentsAndIpiNames) {
    Msf7Builder msf;
    std::vector<std::vector<std::uint8_t>> ids;
    ByteWriter declarations;
    declarations.u32(0u);
    for (const auto* name : {"middle", "leaf"}) {
        ByteWriter id;
        id.u32(0u);
        id.u32(0x1000u);
        id.cstr(name);
        const auto n = static_cast<std::uint32_t>(ids.size());
        ids.push_back(make_cv_record(0x1601u, id.data()));
        declarations.u32(0x1000u + n);
        declarations.u32(0u);
        declarations.u32(32u + n);
    }
    msf.set_stream(4u, make_tpi_stream(ids));
    ByteWriter c13;
    files(msf, c13);
    subsection(c13, 0xf6u, declarations);

    ByteWriter symbols;
    symbols.u32(4u);
    symbols.bytes(make_proc32_sym(0x1110u, 1u, 0x20u, 0x20u, 0u, "outer"));
    const auto site = [&](std::uint32_t parent, std::uint32_t id, std::uint8_t start,
                          std::uint8_t length) {
        ByteWriter body;
        body.u32(parent);
        body.u32(0u);
        body.u32(id);
        body.u8(3u); // ChangeCodeOffset
        body.u8(start);
        body.u8(4u); // ChangeCodeLength
        body.u8(length);
        const auto off = static_cast<std::uint32_t>(symbols.size());
        symbols.bytes(make_cv_record(0x114du, body.data()));
        return off;
    };
    const auto middle = site(4u, 0x1000u, 4u, 16u);
    const auto leaf = site(middle, 0x1001u, 8u, 4u);
    const auto leaf_end = static_cast<std::uint32_t>(symbols.size());
    symbols.bytes(make_cv_record(0x114eu, {}));
    const auto middle_end = static_cast<std::uint32_t>(symbols.size());
    symbols.bytes(make_cv_record(0x114eu, {}));
    const auto cold = site(4u, 0x1001u, 0x50u, 4u); // Possibly based in separated code.
    const auto cold_end = static_cast<std::uint32_t>(symbols.size());
    symbols.bytes(make_cv_record(0x114eu, {}));
    const auto outer_end = static_cast<std::uint32_t>(symbols.size());
    symbols.bytes(make_cv_record(6u, {}));
    auto bytes = symbols.take();
    write_u32_at(bytes, 4u + 8u, outer_end);
    write_u32_at(bytes, middle + 8u, middle_end);
    write_u32_at(bytes, leaf + 8u, leaf_end);
    write_u32_at(bytes, cold + 8u, cold_end);
    ByteWriter patched;
    patched.bytes(bytes);
    const std::array modules{module(msf, 6u, patched, c13), module(msf, 7u, patched, c13)};
    msf.set_stream(3u, make_dbi_stream(1u, 0xffffu, modules));
    Output out;
    ASSERT_TRUE(visit(msf, out));
    ASSERT_EQ(out.functions.size(), 6u);
    EXPECT_EQ(out.functions[1].parent, out.functions[0].locator);
    EXPECT_EQ(out.functions[1].kind, "inline");
    EXPECT_EQ(out.functions[2].parent, out.functions[1].locator);
    EXPECT_EQ(out.functions[2].name, "leaf");
    EXPECT_EQ(out.functions[2].source, "src\\engine.cpp");
    EXPECT_EQ(out.functions[2].line, 33u);
    EXPECT_EQ(out.functions[2].start, 0x1028u);
    EXPECT_EQ(out.functions[2].size, 4u);
    EXPECT_EQ(out.functions[5].parent, out.functions[4].locator);
    EXPECT_EQ(out.functions[5].compiler_id, out.functions[2].compiler_id);
    EXPECT_NE(out.functions[5].locator, out.functions[2].locator);
    EXPECT_NE(out.functions[5].parent, out.functions[2].parent);
    const auto sites = out.find("pdb.inline", "pdb:6");
    EXPECT_EQ(sites.read, 3u);
    EXPECT_EQ(sites.emitted, 2u);
    EXPECT_EQ(sites.unsupported, 1u);
    EXPECT_EQ(sites.malformed, 0u);
    EXPECT_TRUE(out.loss("inline-outside-parent", "pdb:6"));

    // Framing still counts a truncated LF_FUNC_ID payload. No name or parent is invented.
    ids.back() = make_cv_record(0x1601u, {});
    msf.set_stream(4u, make_tpi_stream(ids));
    Output unnamed;
    ASSERT_TRUE(visit(msf, unnamed));
    EXPECT_EQ(unnamed.functions.size(), 4u);
    EXPECT_EQ(unnamed.find("pdb.ipi", "pdb:4").read, 2u);
    EXPECT_TRUE(unnamed.loss("missing-inlinee", "pdb:6"));
    EXPECT_TRUE(unnamed.loss("missing-inlinee", "pdb:7"));
}

TEST(IndexPdb, SeparatedCodeRequiresBothParentRecordAndParentAddress) {
    Msf7Builder msf;
    msf.set_stream(1u, make_pdb_info_stream(guid, 1u));
    ByteWriter symbols;
    symbols.u32(4u);
    symbols.bytes(make_proc32_sym(0x1110u, 1u, 0x20u, 0x10u, 0u, "hot"));
    const auto fragment = [&](std::uint32_t parent, std::uint32_t parent_offset) {
        ByteWriter body;
        body.u32(parent);
        body.u32(0u);
        body.u32(8u);
        body.u32(0u);
        body.u32(0x90u);
        body.u32(parent_offset);
        body.u16(1u);
        body.u16(1u);
        symbols.bytes(make_cv_record(0x1132u, body.data()));
    };
    const auto off = symbols.size();
    fragment(4u, 0x20u);
    fragment(4u, 0x28u);
    fragment(8u, 0x20u);
    symbols.bytes(make_cv_record(6u, {}));
    const std::array modules{module(msf, 6u, symbols)};
    msf.set_stream(3u, make_dbi_stream(1u, 0xffffu, modules));
    Output out;
    ASSERT_TRUE(visit(msf, out));
    ASSERT_EQ(out.functions.size(), 2u);
    const auto& cold = out.functions.back();
    EXPECT_EQ(cold.kind, "fragment");
    EXPECT_EQ(cold.name, "hot");
    EXPECT_EQ(cold.locator, "pdb:6:" + std::to_string(off));
    EXPECT_EQ(cold.parent, out.functions.front().locator);
    EXPECT_EQ(cold.start, 0x1090u);
    EXPECT_EQ(cold.size, 8u);
    EXPECT_EQ(out.find("pdb.fragment", "pdb:6").unsupported, 2u);
    EXPECT_TRUE(out.loss("unresolved-separated-code", "pdb:6"));
}

TEST(IndexPdb, IndependentPhysicalTypeCensusExceedsViewerTypeExpansionLimit) {
    for (const auto count : {1'000'001u, 2'999'999u, 4'000'001u}) {
        SCOPED_TRACE(count);
        Msf7Builder msf;
        msf.set_stream(1u, make_pdb_info_stream(guid, 1u));
        msf.set_stream(3u, make_dbi_stream(1u, 0xffffu, {}));
        auto types = make_tpi_stream({});
        write_u32_at(types, 12u, 0x1000u + count);
        write_u32_at(types, 16u, count * 4u);
        types.resize(56u + count * 4u);
        for (std::uint32_t i = 0u; i < count; ++i) {
            write_u32_at(types, 56u + i * 4u, 0xfffe'0002u); // unknown but framed leaf
        }
        msf.set_stream(2u, std::move(types));
        Output out;
        ASSERT_TRUE(visit(msf, out));
        const auto records = out.find("pdb.tpi", "pdb:2");
        EXPECT_EQ(records.expected, count);
        EXPECT_EQ(records.read, count);
        EXPECT_EQ(records.unsupported, count);
        EXPECT_TRUE(out.loss("type-layout-not-indexed", "pdb:2"));
    }
}

TEST(IndexPdb, DirectoryResourceLimitIsNotMalformedDebugData) {
    Msf7Builder msf;
    msf.set_stream(1u, make_pdb_info_stream(guid, 1u));
    msf.set_stream(262'144u, {});
    Output out;
    ASSERT_TRUE(visit(msf, out));
    EXPECT_TRUE(out.loss("resource-limit", ""));
    const auto records = out.find("pdb.msf", "");
    EXPECT_EQ(records.unsupported, 1u);
    EXPECT_EQ(records.malformed, 0u);
}

TEST(IndexPdb, IdentityAndC13UseWindowsBeyondTheViewerMaterializationCap) {
    constexpr std::uint32_t block = 8192u;
    constexpr std::uint32_t skip = 2u << 30u;
    Msf7Builder msf(block);
    ByteWriter symbols;
    symbols.u32(4u);
    symbols.bytes(make_proc32_sym(0x1110u, 1u, 0x20u, 0x10u, 0u, "large"));
    const auto prefix = static_cast<std::uint32_t>(symbols.size());
    ByteWriter suffix;
    files(msf, suffix);
    ByteWriter lines;
    lines.u32(0x20u);
    lines.u16(1u);
    lines.u16(0u);
    lines.u32(0x10u);
    lines.u32(0u);
    lines.u32(1u);
    lines.u32(20u);
    lines.u32(0u);
    lines.u32(42u);
    subsection(suffix, 0xf2u, lines);

    // Exercise a 2 GiB ignored subsection without allocating a 2 GiB fixture.
    // Its never-read interior pages share the first backing block in this synthetic MSF.
    ByteWriter payload;
    payload.bytes(symbols.data());
    payload.u32(0x8000'0001u);
    payload.u32(skip - 8u);
    payload.bytes(std::vector<std::uint8_t>(block - 8u));
    payload.bytes(suffix.data());
    msf.set_stream(6u, payload.take());
    const auto length = skip + static_cast<std::uint32_t>(suffix.size());
    const ModInfoSpec mod{6u, prefix, length, "large.obj", "large.lib"};
    msf.set_stream(3u, make_dbi_stream(1u, 0xffffu, std::array{mod, mod}));
    auto bytes = msf.build(false);
    const auto u32 = [&](std::size_t off) {
        return static_cast<std::uint32_t>(bytes[off]) |
               (static_cast<std::uint32_t>(bytes[off + 1u]) << 8u) |
               (static_cast<std::uint32_t>(bytes[off + 2u]) << 16u) |
               (static_cast<std::uint32_t>(bytes[off + 3u]) << 24u);
    };
    const auto map = u32(52u) * block;
    const auto old = u32(map) * block;
    const auto size = u32(44u);
    const auto first = u32(old + size - 8u);
    const auto last = u32(old + size - 4u);
    ByteWriter directory;
    directory.bytes(std::span{bytes}.subspan(old, size - 8u));
    for (std::uint32_t i = 0u; i < skip / block; ++i)
        directory.u32(first);
    directory.u32(last);
    auto expanded = directory.take();
    write_u32_at(expanded, 4u + 6u * 4u, prefix + length);
    const auto start = u32(40u);
    const auto pages = (static_cast<std::uint32_t>(expanded.size()) + block - 1u) / block;
    bytes.resize((start + pages) * block);
    write_u32_at(bytes, 40u, start + pages);
    write_u32_at(bytes, 44u, static_cast<std::uint32_t>(expanded.size()));
    for (std::uint32_t i = 0u; i < pages; ++i)
        write_u32_at(bytes, map + i * 4u, start + i);
    std::ranges::copy(expanded, bytes.begin() + static_cast<std::ptrdiff_t>(start * block));

    const auto pe = make_pe64_with_rsds_and_text(guid, 1u, "test.pdb");
    const auto image = peelf::parse_image(pe);
    ASSERT_TRUE(image);
    const auto identity = peelf::read_pdb_identity(bytes);
    ASSERT_TRUE(identity) << identity.error().message;
    EXPECT_EQ(identity->guid, guid);
    EXPECT_FALSE(peelf::parse_pdb_bytes(bytes)); // Viewer limits are unchanged.
    Output out;
    const auto status = idx::visit_pdb(bytes, **image, out);
    ASSERT_TRUE(status) << status.error().message;
    ASSERT_EQ(out.functions.size(), 1u);
    ASSERT_EQ(out.lines.size(), 1u);
    EXPECT_EQ(out.lines.front().function, out.functions.front().locator);
    EXPECT_EQ(out.lines.front().line, 42u);
    EXPECT_EQ(out.lines.front().locator, "pdb:6:" + std::to_string(prefix + skip + 32u + 32u));
    EXPECT_TRUE(
        out.loss("invalid-module-stream", "pdb:3")); // Duplicate DBI entry, no duplicate IDs.
    EXPECT_EQ(out.find("pdb.line", "pdb:6").malformed, 0u);

    // Reject out-of-bounds page references even when the referenced content is ignored.
    write_u32_at(bytes, start * block + size - 4u, start + pages);
    EXPECT_FALSE(peelf::read_pdb_identity(bytes));
    EXPECT_FALSE(idx::visit_pdb(bytes, **image, out));
}

TEST(IndexPdb, OversizedSourcePathsAreResourceGapsNotMalformedRecords) {
    Msf7Builder msf;
    ByteWriter c13;
    files(msf, c13);
    const std::string path(65537u, 'a');
    msf.set_stream(5u, make_names_stream(std::array<std::string_view, 1>{path}).stream_bytes);
    ByteWriter lines;
    lines.u32(0x20u);
    lines.u16(1u);
    lines.u16(0u);
    lines.u32(0x10u);
    lines.u32(0u);
    lines.u32(1u);
    lines.u32(20u);
    lines.u32(0u);
    lines.u32(1u);
    subsection(c13, 0xf2u, lines);
    ByteWriter symbols;
    symbols.u32(4u);
    symbols.bytes(make_proc32_sym(0x1110u, 1u, 0x20u, 0x10u, 0u, "valid"));
    const std::array modules{module(msf, 6u, symbols, c13)};
    msf.set_stream(3u, make_dbi_stream(1u, 0xffffu, modules));
    Output out;
    ASSERT_TRUE(visit(msf, out));
    EXPECT_EQ(out.functions.size(), 1u);
    EXPECT_TRUE(out.lines.empty());
    EXPECT_TRUE(out.loss("resource-limit", "pdb:6"));
    const auto count = out.find("pdb.line", "pdb:6");
    EXPECT_EQ(count.unsupported, 1u);
    EXPECT_EQ(count.malformed, 0u);
}

TEST(IndexPdb, MalformedModuleAndTypeFramingDoNotSuppressLaterRecordsOrHideOmap) {
    Msf7Builder msf;
    msf.set_stream(1u, make_pdb_info_stream(guid, 1u));
    const std::vector<std::vector<std::uint8_t>> types{{0x10u, 0u, 0u, 0u}};
    msf.set_stream(2u, make_tpi_stream(types));
    ByteWriter invalid;
    invalid.u32(4u);
    invalid.u16(300u);
    invalid.u16(0x1110u);
    ByteWriter lines;
    lines.u32(0xf2u);
    lines.u32(28u);
    ByteWriter valid;
    valid.u32(4u);
    valid.bytes(make_proc32_sym(0x110fu, 1u, 0x20u, 0x10u, 0u, "later"));
    valid.bytes(make_proc32_sym(0x110fu, 9u, 0x20u, 0x10u, 0u, "invalid"));
    const std::array modules{module(msf, 6u, invalid, lines), module(msf, 7u, valid)};
    msf.set_stream(3u, make_dbi_stream(1u, 0xffffu, modules));
    Output out;
    ASSERT_TRUE(visit(msf, out));
    ASSERT_EQ(out.functions.size(), 1u);
    EXPECT_EQ(out.functions[0].name, "later");
    EXPECT_TRUE(out.loss("truncated-type-record", "pdb:2"));
    EXPECT_TRUE(out.loss("truncated-symbol-stream", "pdb:6"));
    EXPECT_TRUE(out.loss("truncated-c13-subsection", "pdb:6"));
    EXPECT_TRUE(out.loss("invalid-symbol-rva", "pdb:7"));

    msf.set_stream(8u, std::vector<std::uint8_t>(8u));
    msf.set_stream(3u, make_dbi_stream(1u, 0xffffu, modules, 0xffffu, 8u));
    Output mapped;
    ASSERT_TRUE(visit(msf, mapped));
    EXPECT_TRUE(mapped.functions.empty());
    EXPECT_TRUE(mapped.loss("omap-present", "pdb:3"));
    EXPECT_EQ(mapped.find("pdb.proc", "pdb:7").unsupported, 2u);
}
} // namespace
