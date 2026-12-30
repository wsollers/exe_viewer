// SPDX-License-Identifier: BSD-2-Clause
#include <peelf/symbols/index/records.hpp>
#include <peelf/symbols/index/variable_records.hpp>
#include <peelf/symbols/pdb/pdb.hpp>

#include "pdb_builder.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <initializer_list>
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

struct CallOutput : Output, idx::CallRecordSink {
    std::vector<idx::FunctionType> types;
    std::vector<idx::DebugCallSite> sites;
    std::vector<idx::CompilerRelation> relations;
    std::vector<idx::DebugThunk> thunks;

    idx::CallRecordSink* calls() noexcept override { return this; }
    void function_type(const idx::FunctionType& value) override { types.push_back(value); }
    void call_site(const idx::DebugCallSite& value) override { sites.push_back(value); }
    void compiler_relation(const idx::CompilerRelation& value) override {
        relations.push_back(value);
    }
    void thunk(const idx::DebugThunk& value) override { thunks.push_back(value); }
};

std::vector<std::uint8_t> words(std::uint16_t kind, std::initializer_list<std::uint32_t> fields) {
    ByteWriter body;
    for (auto field : fields)
        body.u32(field);
    return make_cv_record(kind, body.data());
}

std::vector<std::uint8_t> function_id(std::uint32_t type, std::string_view name,
                                      std::uint32_t parent = 0u) {
    ByteWriter id;
    id.u32(parent);
    id.u32(type);
    id.cstr(name);
    const auto kind = static_cast<std::uint16_t>(parent ? 0x1602u : 0x1601u);
    return make_cv_record(kind, id.data());
}

std::vector<std::uint8_t> local(std::uint32_t type, std::string_view name,
                                std::uint16_t flags = 1u) {
    ByteWriter body;
    body.u32(type);
    body.u16(flags);
    body.cstr(name);
    return make_cv_record(0x113eu, body.data());
}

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

TEST(IndexPdb, SeparatesPrivateSymbolAvailabilityFromMatchingIdentity) {
    for (const bool stripped : {false, true}) {
        Msf7Builder msf;
        auto dbi = make_dbi_stream(1u, 0xffffu, {});
        dbi[56] = stripped ? 2u : 1u;
        msf.set_stream(3u, std::move(dbi));
        auto info = make_pdb_info_stream(guid, 1u, 5u);
        if (!stripped)
            info.insert(info.end(), {'M', 'I', 'N', 'I'});
        msf.set_stream(1u, std::move(info));
        Output out;
        const auto result = visit(msf, out);
        ASSERT_TRUE(result) << result.error().message;
        EXPECT_TRUE(
            out.loss(stripped ? "stripped-pdb" : "minimal-pdb", stripped ? "pdb:3" : "pdb:1"));
    }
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

TEST(IndexPdb, RetainsAlternateVftableSymbolsWithTheirOwnStreamAndAddress) {
    struct Tables : Output {
        std::vector<std::uint64_t> points;
        std::vector<std::string> names, records;
        bool wants_vtable_points() const noexcept override { return true; }
        void vtable_point(std::uint64_t rva, std::string name, std::string locator) override {
            points.push_back(rva);
            names.push_back(std::move(name));
            records.push_back(std::move(locator));
        }
    } out;
    Msf7Builder msf;
    msf.set_stream(1u, make_pdb_info_stream(guid, 1u, 5u));
    ByteWriter globals;
    globals.bytes(make_pub32_sym(0u, 2u, 0x80u, "??_SLocal@@6B@"));
    globals.bytes(make_pub32_sym(0u, 2u, 0x88u, "??_R0?AVLocal@@@8"));
    msf.set_stream(4u, globals.take());
    ByteWriter symbols;
    symbols.u32(4u);
    symbols.bytes(make_data32_sym(0x110cu, 2u, 0x90u, 0x1003u, "Hidden::`vftable'"));
    symbols.bytes(make_data32_sym(0x110du, 2u, 0xa0u, 0x1003u, "Other::`vftable'"));
    symbols.bytes(make_data32_sym(0x110du, 2u, 0xb0u, 0x1003u, "Other::`vftable' suffix"));
    symbols.bytes(make_data32_sym(0x110cu, 3u, 0x10u, 0x1003u, "Invalid::`vftable'"));
    const std::array modules{module(msf, 6u, symbols)};
    msf.set_stream(3u, make_dbi_stream(1u, 4u, modules));
    const auto result = visit(msf, out);
    ASSERT_TRUE(result) << result.error().message;
    EXPECT_TRUE(out.functions.empty());
    EXPECT_EQ(out.points, (std::vector<std::uint64_t>{0x2080, 0x2090, 0x20a0}));
    EXPECT_EQ(out.names, (std::vector<std::string>{"??_SLocal@@6B@", "Hidden::`vftable'",
                                                   "Other::`vftable'"}));
    ASSERT_EQ(out.records.size(), 3u);
    EXPECT_EQ(out.records[0], "pdb:4:0");
    EXPECT_EQ(out.records[1], "pdb:6:4");
    EXPECT_TRUE(out.loss("invalid-symbol-rva", "pdb:6"));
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

TEST(IndexPdb, AttributesNestedInlineExtentsWithValidParentsAndIpiNames) {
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
        body.u8(6u); // Advance from declaration to the inline statement.
        body.u8(4u);
        body.u8(9u);
        body.u8(7u);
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
    ASSERT_EQ(out.lines.size(), 4u);
    EXPECT_EQ(out.lines[0].function, out.functions[1].locator);
    EXPECT_EQ(out.lines[0].line, 34u);
    EXPECT_EQ(out.lines[1].function, out.functions[2].locator);
    EXPECT_EQ(out.lines[1].line, 35u);
    EXPECT_EQ(out.lines[1].column, 7u);
    EXPECT_EQ(out.lines[1].start, 0x1028u);
    EXPECT_EQ(out.lines[1].end, 0x102cu);
    const auto sites = out.find("pdb.inline", "pdb:6");
    EXPECT_EQ(sites.read, 3u);
    EXPECT_EQ(sites.emitted, 2u);
    EXPECT_EQ(sites.unsupported, 1u);
    EXPECT_EQ(sites.malformed, 0u);
    EXPECT_TRUE(out.loss("inline-outside-parent", "pdb:6"));

    const std::array types{words(0x1008u, {3u, 0u, 0x1001u}), words(0x1201u, {0u})};
    msf.set_stream(2u, make_tpi_stream(types));
    CallOutput typed;
    ASSERT_TRUE(visit(msf, typed));
    ASSERT_EQ(typed.types.size(), 4u);
    EXPECT_EQ(typed.types[0].function, out.functions[1].locator);
    EXPECT_EQ(typed.types[3].function, out.functions[5].locator);
    EXPECT_EQ(typed.types[3].signature.parameter_count, 0u);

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

struct InlineSymbols {
    std::vector<std::uint8_t> bytes{4u, 0u, 0u, 0u};

    InlineSymbols() { append(make_proc32_sym(0x1110u, 1u, 0x20u, 0x190u, 0x1001u, "outer")); }

    std::uint32_t append(const std::vector<std::uint8_t>& record) {
        const auto offset = static_cast<std::uint32_t>(bytes.size());
        bytes.insert(bytes.end(), record.begin(), record.end());
        return offset;
    }

    std::uint32_t site(std::uint32_t parent, std::uint32_t id,
                       const std::vector<std::uint8_t>& program, bool extended = false) {
        ByteWriter body;
        body.u32(parent);
        body.u32(0u);
        body.u32(id);
        if (extended)
            body.u32(0x1234'5678u); // S_INLINESITE2 invocation count, not an annotation.
        body.bytes(program);
        const auto kind = static_cast<std::uint16_t>(extended ? 0x115du : 0x114du);
        return append(make_cv_record(kind, body.data()));
    }

    void close(std::uint32_t offset) {
        write_u32_at(bytes, offset + 8u, static_cast<std::uint32_t>(bytes.size()));
        const auto kind = static_cast<std::uint16_t>(offset == 4u ? 6u : 0x114eu);
        append(make_cv_record(kind, {}));
    }

    Msf7Builder finish() {
        close(4u);
        Msf7Builder msf;
        msf.set_stream(1u, make_pdb_info_stream(guid, 1u));
        const std::array types{words(0x1201u, {0u}), words(0x1008u, {3u, 0u, 0x1000u})};
        msf.set_stream(2u, make_tpi_stream(types));
        const std::array ids{function_id(0x1001u, "middle"), function_id(0x1001u, "leaf")};
        msf.set_stream(4u, make_tpi_stream(ids));
        ByteWriter symbols;
        symbols.bytes(bytes);
        const std::array modules{module(msf, 6u, symbols)};
        msf.set_stream(3u, make_dbi_stream(1u, 0xffffu, modules));
        return msf;
    }
};

TEST(IndexPdb, LazyProcedureUsesRecordedOffsetsWithoutScanningOtherSymbolsOrTypeBuckets) {
    InlineSymbols symbols;
    symbols.append(local(0x1001u, "header"));
    const auto child = symbols.site(4u, 0x1000u, {12, 4, 8, 12, 5, 19});
    symbols.append(local(0x75u, "omitted", 0x100u));
    symbols.close(child);
    auto msf = symbols.finish();
    const auto pe = make_pe64_with_rsds_and_text(guid, 1u, "test.pdb");
    const auto image = peelf::parse_image(pe);
    ASSERT_TRUE(image);
    // Deliberately break framing before the selected PROC and before its type
    // bucket. An eager visitor cannot recover either by scanning from byte zero.
    const auto child_end = static_cast<std::uint32_t>(symbols.bytes.size() - 4u);
    symbols.bytes.insert(symbols.bytes.begin() + 4, 4u, 0xffu);
    write_u32_at(symbols.bytes, 16u, static_cast<std::uint32_t>(symbols.bytes.size() - 4u));
    write_u32_at(symbols.bytes, child + 8u, 8u);
    write_u32_at(symbols.bytes, child + 12u, child_end);
    ByteWriter module_data;
    module_data.bytes(symbols.bytes);
    const std::array modules{module(msf, 6u, module_data)};
    msf.set_stream(3u, make_dbi_stream(1u, 0xffffu, modules));
    const std::array types{std::vector<std::uint8_t>(4u, 0xffu), words(0x1002u, {0x75u, 0u})};
    auto tpi = make_tpi_stream(types);
    write_u16_at(tpi, 20u, 7u);
    write_u32_at(tpi, 44u, 16u);
    msf.set_stream(2u, tpi);
    ByteWriter anchors;
    for (auto field : {0x1000u, 0u, 0x1001u, 4u})
        anchors.u32(field);
    msf.set_stream(7u, anchors.take());
    const auto pdb = msf.build();
    constexpr idx::VariableRange extent{0x1020u, 0x11b0u};
    auto result = idx::read_pdb_variables(pdb, **image, 6u, 8u, extent);
    ASSERT_TRUE(result) << result.error().message;
    ASSERT_EQ(result->variables.size(), 2u);
    EXPECT_EQ(result->variables.front().type_name, "uint32_t*");
    EXPECT_EQ(result->variables.front().pointer, true);
    EXPECT_TRUE(result->variables.back().optimized_out);
    ASSERT_EQ(result->scopes.size(), 2u);
    ASSERT_EQ(result->scopes.back().extents.size(), 2u);
    EXPECT_EQ(result->scopes.back().extents.front().start, 0x1028u);
    EXPECT_EQ(result->scopes.back().extents.back().end, 0x1040u);
    EXPECT_FALSE(idx::read_pdb_variables(pdb, **image, 6u, 4u, extent));
    EXPECT_FALSE(idx::read_pdb_variables(pdb, **image, 6u, 8u, {0x1021u, 0x11b0u}));
    EXPECT_FALSE(idx::read_pdb_variables(pdb, **image, 7u, 8u, extent));
    write_u32_at(tpi, 44u, 15u);
    msf.set_stream(2u, std::move(tpi));
    result = idx::read_pdb_variables(msf.build(), **image, 6u, 8u, extent, "header");
    ASSERT_TRUE(result);
    EXPECT_TRUE(result->variables.front().type_name.empty());
    EXPECT_FALSE(result->variables.front().pointer.has_value());
    EXPECT_TRUE(std::ranges::any_of(result->losses, [](const auto& loss) {
        return loss.code == "unavailable-type" && loss.variable && !loss.needed.empty();
    }));
}

TEST(IndexPdb, DisjointInlineInstancesPreserveParentContainmentAndPhysicalRecordCounts) {
    InlineSymbols symbols;
    // [4,16) from adjacent line rows, then [24,32) and [37,39). ChangeCodeLength
    // advances the PC; ChangeCodeLengthAndCodeOffset leaves it at the new row's start.
    const auto middle = symbols.site(
        4u, 0x1000u, {2, 0, 6, 2, 3, 4, 11, 0x24, 5, 0, 3, 4, 4, 4, 3, 8, 12, 3, 5, 12, 2, 8},
        true);
    const auto leaf = symbols.site(middle, 0x1001u, {12, 4, 8, 12, 5, 19, 12, 2, 10});
    for (const auto offset : {0x3fu, 0x40u, 0x45u})
        symbols.append(words(0x1139u, {offset, 1u, 0x1001u}));
    symbols.append(words(0x115au, {1u, 0x1000u}));
    symbols.close(leaf);
    // The second extent crosses a hole. Do not publish even a valid-looking prefix.
    symbols.close(symbols.site(middle, 0x1001u, {12, 2, 6, 12, 15, 6}));
    symbols.close(middle);
    symbols.close(symbols.site(4u, 0x1001u, {3, 0x80, 0x80, 6, 0, 4, 4}));
    const auto msf = symbols.finish();
    CallOutput out;
    ASSERT_TRUE(visit(msf, out));
    ASSERT_EQ(out.functions.size(), 8u);
    EXPECT_EQ(out.functions[1].inline_copy, out.functions[3].inline_copy);
    EXPECT_EQ(out.functions[4].inline_copy, out.functions[6].inline_copy);
    EXPECT_NE(out.functions[4].inline_copy, out.functions[7].inline_copy);
    const auto pe = make_pe64_with_rsds_and_text(guid, 1u, "test.pdb");
    const auto image = peelf::parse_image(pe);
    ASSERT_TRUE(image);
    const auto detail = idx::read_pdb_variables(msf.build(), **image, 6u, 4u, {0x1020u, 0x11b0u});
    ASSERT_TRUE(detail) << detail.error().message;
    ASSERT_EQ(detail->scopes.size(), 5u);
    EXPECT_EQ(detail->scopes[2].extents.size(), 3u);
    EXPECT_TRUE(detail->scopes[3].extents.empty());
    EXPECT_TRUE(std::ranges::any_of(detail->losses, [&](const auto& loss) {
        return loss.code == "unknown-inline-range" && loss.scope == detail->scopes[3].offset;
    }));
    ASSERT_EQ(out.types.size(), out.functions.size());
    constexpr std::array starts{0x1024u, 0x1038u, 0x1045u, 0x1028u, 0x103bu, 0x1045u, 0x10a0u};
    constexpr std::array sizes{12u, 8u, 2u, 4u, 5u, 2u, 4u};
    std::set<std::string> locators;
    for (std::size_t i = 0; i < starts.size(); ++i) {
        const auto& fn = out.functions[i + 1u];
        EXPECT_TRUE(locators.insert(fn.locator).second);
        EXPECT_EQ(fn.start, starts[i]);
        EXPECT_EQ(fn.size, sizes[i]);
        EXPECT_EQ(fn.compiler_id, i < 3u ? "ipi:4096" : "ipi:4097");
        const auto parent = i >= 3u && i < 6u ? i - 2u : 0u;
        EXPECT_EQ(fn.parent, out.functions[parent].locator);
        EXPECT_EQ(out.types[i + 1u].function, fn.locator);
    }
    ASSERT_EQ(out.sites.size(), 3u);
    EXPECT_EQ(out.sites[0].function, out.functions[5].locator);
    EXPECT_TRUE(out.sites[1].function.empty()); // Exactly at the previous extent's exclusive end.
    EXPECT_EQ(out.sites[2].function, out.functions[6].locator);
    ASSERT_EQ(out.relations.size(), 1u);
    EXPECT_TRUE(out.relations[0].function.empty()); // A list does not identify one instance.
    EXPECT_EQ(out.relations[0].owner_compiler_id, out.functions[5].compiler_id);
    EXPECT_FALSE(out.loss("missing-relation-owner", "pdb:6"));
    EXPECT_TRUE(out.loss("inline-outside-parent", "pdb:6"));
    const auto sites = out.find("pdb.inline", "pdb:6");
    EXPECT_EQ(sites.read, 4u);
    EXPECT_EQ(sites.emitted, 3u);
    EXPECT_EQ(sites.unsupported, 1u);
    EXPECT_EQ(out.find("pdb.inline_extent", "pdb:6").emitted, 7u);
    EXPECT_EQ(out.find("pdb.symbol", "pdb:6").read, 14u);
    EXPECT_EQ(out.find("pdb.symbol", "pdb:6").emitted, 8u);
    Output plain;
    ASSERT_TRUE(visit(msf, plain));
    EXPECT_EQ(plain.functions.size(), out.functions.size());
    EXPECT_EQ(plain.find("pdb.symbol", "pdb:6").emitted, 4u);
}

TEST(IndexPdb, MatchesOnlyCompleteTypedParameterListsWithinEachPhysicalScope) {
    InlineSymbols symbols;
    symbols.append(local(0x74u, "first"));
    symbols.append(local(0x74u, "ordinary_local", 0u));
    symbols.append(local(0x74u, "second"));
    const auto split = symbols.site(4u, 0x1000u, {12, 4, 8, 12, 5, 19});
    symbols.append(local(0x74u, "", 0x101u)); // Optimized out, but the slot is recorded.
    symbols.append(local(0x74u, "right"));
    symbols.close(split);
    const auto partial = symbols.site(4u, 0x1000u, {3, 36, 4, 4});
    symbols.append(local(0x74u, "survivor")); // No way to tell which int survived.
    symbols.close(partial);
    const auto inconsistent = symbols.site(4u, 0x1000u, {3, 48, 4, 4});
    symbols.append(local(0x75u, "wrong_type"));
    symbols.append(local(0x74u, "other"));
    symbols.close(inconsistent);
    const auto truncated = symbols.site(4u, 0x1000u, {3, 56, 4, 4});
    symbols.append(local(0x74u, "valid"));
    symbols.append(local(0x74u, "prefix"));
    symbols.append(words(0x113eu, {0x74u})); // Missing S_LOCAL flags and name.
    symbols.close(truncated);
    symbols.append(words(0x1139u, {0x24u, 1u, 0x1001u}));
    auto msf = symbols.finish();
    const std::array types{words(0x1201u, {3u, 0x74u, 0x74u, 0u}),
                           words(0x1008u, {3u, 0x0003'0000u, 0x1000u})};
    msf.set_stream(2u, make_tpi_stream(types));
    CallOutput out;
    ASSERT_TRUE(visit(msf, out));
    ASSERT_EQ(out.types.size(), 6u);
    for (const auto& type : out.types) {
        EXPECT_EQ(type.signature.parameter_count, 2u);
        EXPECT_TRUE(type.signature.variadic);
        EXPECT_TRUE(type.signature.object_name.empty());
    }
    EXPECT_EQ(out.types[0].signature.parameter_names,
              (std::vector<std::string>{"first", "second"}));
    for (const auto n : {1u, 2u})
        EXPECT_EQ(out.types[n].signature.parameter_names, (std::vector<std::string>{"", "right"}));
    EXPECT_TRUE(out.types[3].signature.parameter_names.empty());
    EXPECT_TRUE(out.types[4].signature.parameter_names.empty());
    EXPECT_TRUE(out.types[5].signature.parameter_names.empty());
    ASSERT_EQ(out.sites.size(), 1u);
    EXPECT_TRUE(out.sites.front().signature.parameter_names.empty());
    EXPECT_EQ(out.find("pdb.symbol", "pdb:6").read, 22u);
    EXPECT_EQ(out.find("pdb.symbol", "pdb:6").emitted, 6u);
}

TEST(IndexPdb, MatchesCompleteX64FrameHomesButNotLocalsOrConflictingSlots) {
    const auto decode = [](std::uint32_t second) {
        InlineSymbols symbols;
        ByteWriter frame;
        frame.u32(56u);
        frame.u64(0u);
        frame.u64(0u);
        frame.u16(0u);
        frame.u32(0x114200u);
        symbols.append(make_cv_record(0x1012u, frame.data()));
        for (auto offset : {second, 32u, 64u}) {
            ByteWriter reg;
            reg.u32(offset);
            reg.u32(0x74u);
            reg.u16(335u);
            reg.cstr(offset == 64u ? "first" : "second");
            symbols.append(make_cv_record(0x1111u, reg.data()));
        }
        auto msf = symbols.finish();
        const std::array types{words(0x1201u, {2u, 0x74u, 0x74u}),
                               words(0x1008u, {3u, 0x0002'0000u, 0x1000u})};
        msf.set_stream(2u, make_tpi_stream(types));
        CallOutput out;
        EXPECT_TRUE(visit(msf, out));
        return out.types.at(0).signature;
    };
    const auto ok = decode(72u);
    EXPECT_EQ(ok.parameter_names, (std::vector<std::string>{"first", "second"}));
    EXPECT_EQ(ok.parameter_name_basis, "S_REGREL32:x64_home");
    for (const auto offset : {32u, 64u, 68u, 80u})
        EXPECT_TRUE(decode(offset).parameter_names.empty());
}

TEST(IndexPdb, SeparatesRecordedThisFromExplicitArgumentsAndNeverInfersItAtASite) {
    InlineSymbols symbols;
    symbols.append(local(0x1002u, "this", 5u));
    symbols.append(local(0x74u, "amount"));
    symbols.append(words(0x1139u, {0x24u, 1u, 0x1001u}));
    auto msf = symbols.finish();
    ByteWriter widget;
    widget.u32(0x0280'0000u); // Forward declaration with a unique name.
    widget.u32(0u);
    widget.u64(0u);
    widget.u16(0u);
    widget.cstr("ns::Widget<int>");
    widget.cstr(".?AU?$Widget@H@ns@@");
    widget.align4_cv_pad();
    std::array types{words(0x1201u, {1u, 0x74u}),
                     words(0x1009u, {3u, 0x1003u, 0x1002u, 0x0001'000bu, 0x1000u, 0u}),
                     words(0x1002u, {0x1003u, 0x1000cu}), make_cv_record(0x1505u, widget.data())};
    msf.set_stream(2u, make_tpi_stream(types));
    CallOutput out;
    ASSERT_TRUE(visit(msf, out));
    ASSERT_EQ(out.types.size(), 1u);
    const auto& sig = out.types.front().signature;
    EXPECT_EQ(sig.type_id, "tpi:4097");
    EXPECT_EQ(sig.class_name, "ns::Widget<int>");
    EXPECT_EQ(sig.class_unique_name, ".?AU?$Widget@H@ns@@");
    EXPECT_EQ(sig.class_type_id, "tpi:4099");
    EXPECT_TRUE(sig.implicit_receiver);
    EXPECT_EQ(sig.receiver_adjustment, 0);
    EXPECT_EQ(sig.object_name, "this");
    EXPECT_EQ(sig.parameter_count, 1u);
    EXPECT_EQ(sig.parameters, std::vector<std::string>{"int32_t"});
    EXPECT_EQ(sig.parameter_names, std::vector<std::string>{"amount"});
    ASSERT_EQ(out.sites.size(), 1u);
    EXPECT_EQ(out.sites.front().signature.class_unique_name, sig.class_unique_name);
    EXPECT_TRUE(out.sites.front().signature.object_name.empty());
    EXPECT_TRUE(out.sites.front().signature.parameter_names.empty());

    // The override of a secondary base's virtual receives a pointer to that base.
    types[1] = words(0x1009u, {3u, 0x1003u, 0x1002u, 0x0001'000bu, 0x1000u, 16u});
    msf.set_stream(2u, make_tpi_stream(types));
    CallOutput adjusted;
    ASSERT_TRUE(visit(msf, adjusted));
    ASSERT_EQ(adjusted.sites.size(), 1u);
    EXPECT_EQ(adjusted.sites.front().signature.class_unique_name, sig.class_unique_name);
    EXPECT_EQ(adjusted.sites.front().signature.receiver_adjustment, 16);
    EXPECT_FALSE(adjusted.sites.front().signature.implicit_receiver);
}

TEST(IndexPdb, UsesOnlyTheRecordedClassIdentityForIdenticalAnonymousScopeNames) {
    static constexpr std::string_view display = "`anonymous namespace'::Handler";
    constexpr auto first = ".?AVHandler@?A0x12345678@@";
    constexpr auto second = ".?AVHandler@?A0x87654321@@";
    const auto owner = [](std::uint16_t properties, std::string_view unique,
                          bool terminated = true) {
        ByteWriter body;
        body.u16(0u);
        body.u16(properties);
        body.u32(0u);
        body.u64(0u);
        body.u16((properties & 0x80u) ? 0u : 1u);
        body.cstr(display);
        body.fixed_ascii(unique, unique.size());
        if (terminated)
            body.u8(0u);
        body.align4_cv_pad();
        return make_cv_record(0x1504u, body.data());
    };
    const auto method = [](std::uint32_t id) {
        return words(0x1009u, {3u, id, 0u, 0u, 0x1000u, 0u});
    };
    const std::array types{
        words(0x1201u, {0u}),
        method(0x1002u),
        owner(0x0200u, first),
        method(0x1004u),
        owner(0x0200u, second),
        method(0x1006u),
        owner(0x0080u, first), // Unflagged tail, ambiguous display name.
        method(0x1008u),
        owner(0x0280u, second, false),
        method(0x100au),
        owner(0x0280u, ""),
        words(0x1008u, {0x1002u, 0u, 0x1000u}), // Free function returning a Handler.
        words(0x1002u, {0x1004u, 0x1000cu}),
        words(0x1201u, {1u, 0x100cu}),
        words(0x1008u, {0x74u, 0x10000u, 0x100du}), // Handler* in the first parameter.
        words(0x1002u, {0x100cu, 0x1000cu}),
        words(0x1201u, {1u, 0x100fu}),
        words(0x1008u, {0x74u, 0x10000u, 0x1010u}), // Handler** is not Handler*.
        words(0x1002u, {0x1004u, 0x1002cu}),
        words(0x1201u, {1u, 0x1012u}),
        words(0x1008u, {0x74u, 0x10000u, 0x1013u})}; // Handler&.
    InlineSymbols symbols;
    for (const auto id : {0x1003u, 0x1005u, 0x1007u, 0x1009u, 0x100bu, 0x100eu, 0x1011u, 0x1014u})
        symbols.append(words(0x1139u, {0x24u, 1u, id}));
    auto msf = symbols.finish();
    msf.set_stream(2u, make_tpi_stream(types));
    CallOutput out;
    ASSERT_TRUE(visit(msf, out));
    ASSERT_EQ(out.types.size(), 1u);
    ASSERT_EQ(out.sites.size(), 8u);
    EXPECT_EQ(out.types.front().signature.class_name, display);
    EXPECT_EQ(out.types.front().signature.class_unique_name, first);
    EXPECT_FALSE(out.types.front().signature.implicit_receiver);
    EXPECT_EQ(out.sites[0].signature.class_name, display);
    EXPECT_EQ(out.sites[0].signature.class_unique_name, second);
    for (const auto i : {1u, 2u, 3u}) {
        EXPECT_EQ(out.sites[i].signature.class_name, display);
        EXPECT_TRUE(out.sites[i].signature.class_unique_name.empty());
    }
    EXPECT_EQ(out.sites[4].signature.return_type, display);
    EXPECT_TRUE(out.sites[4].signature.class_unique_name.empty());
    EXPECT_TRUE(out.sites[4].signature.first_pointee_unique_name.empty());
    const auto& receiver = out.sites[5].signature;
    EXPECT_TRUE(receiver.class_unique_name.empty());
    EXPECT_EQ(receiver.first_pointee_name, display);
    EXPECT_EQ(receiver.first_pointee_unique_name, second);
    EXPECT_EQ(receiver.first_pointee_type_id, "tpi:4100");
    EXPECT_TRUE(out.sites[6].signature.first_pointee_unique_name.empty());
    EXPECT_EQ(out.sites[7].signature.first_pointee_unique_name, second);
}

TEST(IndexPdb, RequiresNativeShapeAndACompleteInBoundsFixedBase) {
    struct Layouts final : Output {
        std::vector<idx::PdbClassLayout> rows;
        bool wants_vtable_points() const noexcept override { return true; }
        void pdb_class(const idx::PdbClassLayout& cls, std::string) override {
            rows.push_back(cls);
        }
    };
    const auto tag = [](bool forward) {
        ByteWriter body;
        body.u32(forward ? 0x0280'0000u : 0x0200'0001u);
        body.u32(forward ? 0u : 0x1002u);
        body.u32(0u);
        body.u32(forward ? 0u : 0x1001u);
        body.u16(forward ? 0u : 16u);
        body.cstr(forward ? "Base" : "Derived");
        body.cstr(forward ? ".?AUBase@api@@" : ".?AUDerived@api@@");
        body.align4_cv_pad();
        return make_cv_record(0x1505u, body.data());
    };
    for (const auto variant : {0, 1, 2, 3}) {
        ByteWriter list;
        list.u32(0x0003'1400u); // LF_BCLASS, public.
        list.u32(0x1000u);
        if (variant != 1) {
            list.u16(variant == 2 ? 16u : 8u);
            list.align4_cv_pad();
        }
        const std::array types{tag(true), words(0x000au, {variant == 3 ? 0x220002u : 0x550002u}),
                               make_cv_record(0x1203u, list.data()), tag(false)};
        auto msf = InlineSymbols{}.finish();
        msf.set_stream(2u, make_tpi_stream(types));
        Layouts out;
        ASSERT_TRUE(visit(msf, out));
        if (variant) {
            EXPECT_TRUE(out.rows.empty());
            EXPECT_TRUE(
                out.loss(variant == 3 ? "unsupported-vtshape" : "invalid-fixed-base", "pdb:2"));
            continue;
        }
        ASSERT_EQ(out.rows.size(), 1u);
        EXPECT_EQ(out.rows[0].slots, 2u);
        ASSERT_EQ(out.rows[0].bases.size(), 1u);
        EXPECT_EQ(out.rows[0].bases[0].unique_name, ".?AUBase@api@@");
        EXPECT_EQ(out.rows[0].bases[0].object_offset, 8u);
    }
}

TEST(IndexPdb, InlineProgramsRejectUnprovedEndsSeparatedBasesOverflowAndMalformedTails) {
    InlineSymbols symbols;
    const auto incomplete = symbols.site(4u, 0x1000u, {3, 8, 3, 4});
    symbols.append(words(0x1139u, {0x29u, 1u, 0x1001u}));
    symbols.append(words(0x115au, {1u, 0x1000u}));
    symbols.close(incomplete);
    symbols.append(words(0x1139u, {0x30u, 1u, 0x1001u}));
    symbols.close(symbols.site(4u, 0x1000u, {2, 1, 3, 2, 4, 8}));
    symbols.close(symbols.site(4u, 0x1000u, {12, 4, 3, 14, 2}));
    symbols.close(symbols.site(4u, 0x1000u, {3, 8, 4, 3, 3, 0xc0}));
    symbols.close(symbols.site(4u, 0x1000u, {12, 3, 4, 0, 3, 8, 4, 5}));
    // Eight maximal deltas leave only seven more bytes of 32-bit offset space.
    std::vector<std::uint8_t> overflow;
    for (unsigned i = 0; i < 8u; ++i)
        overflow.insert(overflow.end(), {3, 0xdf, 0xff, 0xff, 0xff});
    overflow.insert(overflow.end(), {4, 8});
    symbols.close(symbols.site(4u, 0x1000u, overflow));
    symbols.close(symbols.site(4u, 0x1001u, {1, 24, 6, 1, 4, 8}));
    CallOutput out;
    ASSERT_TRUE(visit(symbols.finish(), out));
    ASSERT_EQ(out.functions.size(), 2u);
    EXPECT_EQ(out.functions.back().start, 0x1038u);
    EXPECT_EQ(out.functions.back().size, 8u);
    ASSERT_EQ(out.sites.size(), 2u);
    EXPECT_TRUE(out.sites.front().function.empty());
    EXPECT_EQ(out.sites.back().function, out.functions.front().locator);
    ASSERT_EQ(out.relations.size(), 1u);
    EXPECT_TRUE(out.relations.front().function.empty());
    const auto sites = out.find("pdb.inline", "pdb:6");
    EXPECT_EQ(sites.read, 7u);
    EXPECT_EQ(sites.emitted, 1u);
    EXPECT_EQ(sites.unsupported, 3u);
    EXPECT_EQ(sites.malformed, 3u);
    EXPECT_TRUE(out.loss("incomplete-inline-annotations", "pdb:6"));
    EXPECT_TRUE(out.loss("separated-inline-base", "pdb:6"));
    EXPECT_TRUE(out.loss("unsupported-inline-annotations", "pdb:6"));
    EXPECT_TRUE(out.loss("invalid-inline-annotations", "pdb:6"));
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

TEST(IndexPdb, CallSitesPreserveRawTypesAndDoNotTurnCompilerListsIntoTargets) {
    Msf7Builder msf(512u);
    msf.set_stream(1u, make_pdb_info_stream(guid, 1u));
    ByteWriter widget;
    widget.u32(0x0080'0000u); // Forward declaration.
    widget.u32(0u);
    widget.u64(0u);
    widget.u16(0u);
    widget.cstr("Widget");
    const std::array types{words(0x1201u, {1u, 0x74u}),                    // 1000: (int32_t)
                           words(0x1008u, {0x74u, 0x0001'0000u, 0x1000u}), // 1001: free function
                           words(0x1002u, {0x1001u, 0x1000cu}),            // 1002: pointer
                           make_cv_record(0x1505u, widget.data()),         // 1003: Widget
                           words(0x1009u, {3u, 0x1003u, 0x603u, 0x0001'000bu, 0x1000u, 0u}),
                           words(0x1001u, {0x1002u, 1u}),     // 1005: qualified pointer
                           words(0x1201u, {0u}),              // 1006: ()
                           words(0x1008u, {3u, 0u, 0x1006u}), // 1007: outer
                           words(0x1201u, {2u, 0x1002u, 0u}), // 1008: callback, ...
                           words(0x1008u, {3u, 0x0002'0000u, 0x1008u})};
    msf.set_stream(2u, make_tpi_stream(types));
    const std::array ids{function_id(0x1007u, "outer"), function_id(0x1001u, "free"),
                         function_id(0x1004u, "consume", 0x1003u)};
    msf.set_stream(4u, make_tpi_stream(ids));

    ByteWriter body;
    body.bytes(words(0x1139u, {0x24u, 1u, 0x1002u}));
    body.bytes(words(0x1139u, {0x2au, 1u, 0x1004u}));
    body.bytes(words(0x1139u, {0x30u, 1u, 0x1005u}));
    body.bytes(words(0x1139u, {0x24u, 1u, 0x1005u})); // Another type at the same site.
    body.bytes(words(0x115bu, {2u, 0x1001u, 0x1001u, 0u}));
    body.bytes(words(0x115au, {1u, 0x1002u, 7u}));
    ByteWriter symbols;
    symbols.u32(4u);
    auto outer = make_proc32_sym(0x1147u, 1u, 0x20u, 0x30u, 0x1000u, "outer");
    write_u32_at(outer, 8u, static_cast<std::uint32_t>(4u + outer.size() + body.size()));
    symbols.bytes(outer);
    symbols.bytes(body.data());
    symbols.bytes(make_cv_record(0x114fu, {}));
    symbols.bytes(make_proc32_sym(0x110fu, 1u, 0x20u, 0x30u, 0x1009u, "alias"));
    const std::array modules{module(msf, 6u, symbols)};
    msf.set_stream(3u, make_dbi_stream(1u, 0xffffu, modules));

    CallOutput out;
    ASSERT_TRUE(visit(msf, out));
    ASSERT_EQ(out.functions.size(), 2u);
    ASSERT_EQ(out.types.size(), 2u);
    EXPECT_EQ(out.types[0].function, out.functions[0].locator);
    EXPECT_EQ(out.functions[0].compiler_id, "ipi:4096");
    EXPECT_EQ(out.types[0].signature.type_id, "tpi:4103");
    EXPECT_EQ(out.types[0].signature.parameter_count, 0u);
    EXPECT_TRUE(out.types[0].signature.parameter_names.empty());
    EXPECT_EQ(out.types[1].function, out.functions[1].locator);
    EXPECT_EQ(out.types[1].signature.parameter_count, 1u);
    EXPECT_TRUE(out.types[1].signature.variadic);
    EXPECT_EQ(out.types[1].signature.parameters, std::vector<std::string>{"int32_t(int32_t)*"});

    ASSERT_EQ(out.sites.size(), 4u);
    EXPECT_EQ(out.sites[0].site, 0x1024u);
    const auto& pointer = out.sites[0].signature;
    EXPECT_EQ(pointer.type_id, "tpi:4098");
    EXPECT_TRUE(pointer.pointer);
    EXPECT_FALSE(pointer.member);
    EXPECT_EQ(pointer.parameter_count, 1u);
    EXPECT_EQ(pointer.convention, "__cdecl");
    EXPECT_EQ(pointer.return_type, "int32_t");
    EXPECT_EQ(pointer.parameters, std::vector<std::string>{"int32_t"});
    EXPECT_EQ(out.sites[1].site, 0x102au);
    const auto& member = out.sites[1].signature;
    EXPECT_TRUE(member.member);
    EXPECT_FALSE(member.pointer);
    EXPECT_EQ(member.class_name, "Widget");
    EXPECT_TRUE(member.class_unique_name.empty());
    EXPECT_EQ(member.convention, "__thiscall");
    EXPECT_EQ(member.return_type, "void");
    EXPECT_EQ(member.parameter_count, 1u); // The separate `this` field is not a parameter.
    EXPECT_EQ(member.parameters, std::vector<std::string>{"int32_t"});
    EXPECT_EQ(out.sites[2].site, 0x1030u);
    EXPECT_TRUE(out.sites[2].signature.pointer);
    EXPECT_EQ(out.sites[2].signature.type_id, "tpi:4101");
    EXPECT_EQ(out.sites[3].site, out.sites[0].site);
    std::set<std::string> locators;
    for (const auto& site : out.sites) {
        EXPECT_EQ(site.function, out.functions[0].locator);
        EXPECT_FALSE(site.return_site);
        EXPECT_TRUE(site.origin.empty());
        EXPECT_FALSE(site.tail);
        EXPECT_TRUE(locators.insert(site.locator).second);
    }
    ASSERT_EQ(out.relations.size(), 3u);
    for (const auto& relation : out.relations) {
        EXPECT_EQ(relation.function, out.functions[0].locator);
        EXPECT_TRUE(locators.insert(relation.locator).second);
    }
    EXPECT_EQ(out.relations[0].kind, "callers");
    EXPECT_EQ(out.relations[0].name, "free");
    EXPECT_EQ(out.relations[0].invocations, 0u);
    EXPECT_FALSE(out.relations[1].invocations);
    EXPECT_EQ(out.relations[2].kind, "callees");
    EXPECT_EQ(out.relations[2].type_id, "ipi:4098");
    EXPECT_EQ(out.relations[2].name, "consume");
    EXPECT_EQ(out.relations[2].invocations, 7u);
    EXPECT_EQ(out.find("pdb.callers", "pdb:6").emitted, 2u);
    EXPECT_EQ(out.find("pdb.callees", "pdb:6").emitted, 1u);
    EXPECT_EQ(out.find("pdb.signature", "pdb:6").emitted, 6u);

    struct Stop : CallOutput {
        void call_site(const idx::DebugCallSite&) override { throw std::runtime_error("stop"); }
    } stop;
    EXPECT_THROW(static_cast<void>(visit(msf, stop)), std::runtime_error);
}

TEST(IndexPdb, OnlyExplicitTrampolineTargetsAreReported) {
    Msf7Builder msf;
    msf.set_stream(1u, make_pdb_info_stream(guid, 1u));
    ByteWriter thunk;
    thunk.u64(0u);
    thunk.u32(0u);
    thunk.u32(0x80u);
    thunk.u16(1u);
    thunk.u16(5u);
    thunk.u8(0u);
    thunk.cstr("@ILT+0(func)");
    ByteWriter symbols;
    symbols.u32(4u);
    symbols.bytes(make_cv_record(0x1102u, thunk.data()));
    symbols.bytes(words(0x112cu, {0x0005'0000u, 0x90u, 0x20u, 0x0001'0001u}));
    symbols.bytes(words(0x112cu, {0x0005'0001u, 0xa0u, 0x20u, 0x0009'0001u}));
    symbols.bytes(words(0x112cu, {0x0005'0000u, 0x1ffu, 0x20u, 0x0001'0001u}));
    const std::array modules{module(msf, 6u, symbols)};
    msf.set_stream(3u, make_dbi_stream(1u, 0xffffu, modules));
    CallOutput out;
    ASSERT_TRUE(visit(msf, out));
    ASSERT_EQ(out.thunks.size(), 3u);
    EXPECT_EQ(out.thunks[0].name, "@ILT+0(func)");
    EXPECT_EQ(out.thunks[0].start, 0x1080u);
    EXPECT_FALSE(out.thunks[0].target);
    EXPECT_EQ(out.thunks[1].kind, "incremental");
    EXPECT_EQ(out.thunks[1].start, 0x1090u);
    EXPECT_EQ(out.thunks[1].size, 5u);
    EXPECT_EQ(out.thunks[1].target, 0x1020u);
    EXPECT_FALSE(out.thunks[2].target);
    EXPECT_TRUE(out.loss("invalid-trampoline-target", "pdb:6"));
    EXPECT_TRUE(out.loss("invalid-thunk-rva", "pdb:6"));
    EXPECT_EQ(out.find("pdb.thunk", "pdb:6").read, 4u);

    Output original;
    ASSERT_TRUE(visit(msf, original));
    EXPECT_TRUE(original.loss("unsupported-code-fragment", "pdb:6"));
    EXPECT_EQ(original.find("pdb.symbol", "pdb:6").unsupported, 1u);
}

TEST(IndexPdb, IncrementalPublicsMapUsesRecordedSectionBasesNotTargetRvas) {
    Msf7Builder msf;
    msf.set_stream(1u, make_pdb_info_stream(guid, 1u));
    auto dbi = make_dbi_stream(1u, 0xffffu, {});
    write_u16_at(dbi, 16u, 6u);
    msf.set_stream(3u, std::move(dbi));
    ByteWriter psi;
    psi.u32(16u); // Hash bytes.
    psi.u32(4u);  // Address map bytes.
    psi.u32(3u);  // Three five-byte ILT slots at 1:80.
    psi.u32(5u);
    psi.u32(1u);
    psi.u32(0x80u);
    psi.u32(2u); // Two section offsets.
    psi.bytes(std::vector<std::uint8_t>(20u));
    psi.u32(0x4420u);
    psi.u32(0u);
    psi.u32(0x4440u);
    psi.u32(0x4000u);
    psi.u32(2u);
    psi.u32(0x4400u);
    psi.u32(1u);
    msf.set_stream(6u, psi.data());
    CallOutput out;
    ASSERT_TRUE(visit(msf, out));
    ASSERT_EQ(out.thunks.size(), 2u);
    EXPECT_EQ(out.thunks[0].kind, "incremental");
    EXPECT_EQ(out.thunks[0].start, 0x1080u);
    EXPECT_EQ(out.thunks[0].target, 0x1020u);
    EXPECT_EQ(out.thunks[1].start, 0x108au);
    EXPECT_EQ(out.thunks[1].target, 0x1040u);
    EXPECT_EQ(out.find("pdb.ilt", "pdb:6").expected, 3u);
    EXPECT_TRUE(out.loss("unmapped-ilt-target", "pdb:6"));

    auto malformed = psi.take();
    write_u32_at(malformed, 8u, 0xffff'ffffu);
    msf.set_stream(6u, std::move(malformed));
    CallOutput bad;
    ASSERT_TRUE(visit(msf, bad));
    EXPECT_TRUE(bad.thunks.empty());
    EXPECT_TRUE(bad.loss("invalid-ilt-map", "pdb:6"));
}

TEST(IndexPdb, MissingMalformedAndRecursiveSignaturesAreNotEmptyPrototypes) {
    Msf7Builder msf;
    msf.set_stream(1u, make_pdb_info_stream(guid, 1u));
    const std::array types{words(0x1002u, {0x1000u, 0x1000cu}), // Circular pointer.
                           words(0x1008u, {3u, 0u, 0x9000u}),   // Missing LF_ARGLIST.
                           words(0x1201u, {2u, 0x74u}),         // Truncated LF_ARGLIST.
                           words(0x1008u, {3u, 0x0002'0000u, 0x1002u})};
    msf.set_stream(2u, make_tpi_stream(types));
    ByteWriter symbols;
    symbols.u32(4u);
    auto proc = make_proc32_sym(0x1110u, 1u, 0x20u, 0x30u, 0u, "untyped");
    write_u32_at(proc, 8u, static_cast<std::uint32_t>(4u + proc.size()));
    symbols.bytes(proc);
    symbols.bytes(make_cv_record(6u, {}));
    for (auto type : {0x1000u, 0x1001u, 0x1003u, 0x9000u})
        symbols.bytes(words(0x1139u, {0x21u, 1u, type}));
    symbols.bytes(words(0x1139u, {0x30u, 1u}));
    symbols.bytes(words(0x1139u, {0x30u, 3u, 0x1000u}));
    symbols.bytes(words(0x115bu, {0xffff'ffffu}));
    symbols.bytes(words(0x115au, {1u, 0x9000u}));
    const std::array modules{module(msf, 6u, symbols)};
    msf.set_stream(3u, make_dbi_stream(1u, 0xffffu, modules));
    CallOutput out;
    ASSERT_TRUE(visit(msf, out));
    EXPECT_TRUE(out.types.empty());
    ASSERT_EQ(out.sites.size(), 4u);
    for (const auto& site : out.sites) {
        EXPECT_TRUE(site.function.empty()); // Past S_END, even though the RVA overlaps.
        EXPECT_FALSE(site.signature.parameter_count);
        EXPECT_TRUE(site.signature.parameters.empty());
        EXPECT_TRUE(site.signature.parameter_names.empty());
        EXPECT_FALSE(site.signature.type_id.empty());
    }
    ASSERT_EQ(out.relations.size(), 1u);
    EXPECT_TRUE(out.relations.front().function.empty());
    EXPECT_TRUE(out.relations.front().name.empty());
    EXPECT_EQ(out.relations.front().type_id, "ipi:36864");
    EXPECT_EQ(out.find("pdb.signature", "pdb:6").unsupported, 3u);
    EXPECT_EQ(out.find("pdb.signature", "pdb:6").malformed, 1u);
    EXPECT_EQ(out.find("pdb.callsite", "pdb:6").malformed, 2u);
    EXPECT_TRUE(out.loss("resource-limit", "pdb:6"));
    EXPECT_TRUE(out.loss("missing-call-type", "pdb:6"));
    EXPECT_TRUE(out.loss("missing-call-owner", "pdb:6"));
    EXPECT_TRUE(out.loss("invalid-function-list", "pdb:6"));
    EXPECT_TRUE(out.loss("missing-relation-name", "pdb:6"));
}

TEST(IndexPdb, ResolvesSplitIpiAndTpiRecordsBeyondTwoMillionLeaves) {
    Msf7Builder msf(4096u);
    msf.set_stream(1u, make_pdb_info_stream(guid, 1u));
    // Both the LF_FUNC_ID and LF_ARGLIST begin eight bytes before an MSF page boundary.
    constexpr auto prefix = 2'097'152u - 16u;
    constexpr auto first = 0x1000u + prefix;
    auto stream = make_tpi_stream({});
    stream.resize(56u + prefix * 4u);
    for (std::uint32_t i = 0; i < prefix; ++i)
        write_u32_at(stream, 56u + i * 4u, 0xfffe'0002u);
    auto ipi = stream;
    const auto append = [](auto& bytes, const auto& record) {
        bytes.insert(bytes.end(), record.begin(), record.end());
        write_u32_at(bytes, 16u, static_cast<std::uint32_t>(bytes.size() - 56u));
    };
    ByteWriter args;
    args.u32(80u);
    for (unsigned i = 0; i < 80u; ++i)
        args.u32(i == 79u ? 0x603u : 0x74u);
    append(stream, make_cv_record(0x1201u, args.data()));
    append(stream, words(0x1008u, {0x74u, 0x0050'0007u, first}));
    write_u32_at(stream, 12u, first + 2u);
    msf.set_stream(2u, std::move(stream));
    append(ipi, function_id(first + 1u, "many"));
    write_u32_at(ipi, 12u, first + 1u);
    msf.set_stream(4u, std::move(ipi));
    ByteWriter symbols;
    symbols.u32(4u);
    symbols.bytes(make_proc32_sym(0x1146u, 1u, 0x20u, 0x20u, first, "many"));
    const std::array modules{module(msf, 6u, symbols)};
    msf.set_stream(3u, make_dbi_stream(1u, 0xffffu, modules));
    CallOutput out;
    ASSERT_TRUE(visit(msf, out));
    ASSERT_EQ(out.types.size(), 1u);
    const auto& sig = out.types.front().signature;
    EXPECT_EQ(sig.convention, "__stdcall");
    EXPECT_EQ(sig.parameter_count, 80u);
    ASSERT_EQ(sig.parameters.size(), 80u);
    EXPECT_EQ(sig.parameters.back(), "void*");
    EXPECT_EQ(out.find("pdb.tpi", "pdb:2").read, prefix + 2u);
    EXPECT_EQ(out.find("pdb.ipi", "pdb:4").read, prefix + 1u);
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
