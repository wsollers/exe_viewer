// SPDX-License-Identifier: BSD-2-Clause
#include <peelf/symbols/index/type_detail.hpp>

#include "pdb_builder.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {
using namespace peelf_test::pdb;
using peelf::index::PdbTypeReader;
using Bytes = std::vector<std::uint8_t>;
using Records = std::vector<Bytes>;

Bytes leaf(std::uint16_t kind, auto emit) {
    ByteWriter w;
    emit(w);
    w.align4_cv_pad();
    return make_cv_record(kind, w.data());
}

Bytes tag(std::string_view name, std::string_view unique, bool forward, std::uint32_t fields = 0,
          std::uint16_t size = 0, std::uint32_t shape = 0) {
    return leaf(0x1505, [&](ByteWriter& w) {
        w.u16(fields ? 1 : 0);
        w.u16(static_cast<std::uint16_t>((forward ? 0x80 : 0) | (unique.empty() ? 0 : 0x200)));
        w.u32(fields);
        w.u32(0);
        w.u32(shape);
        w.u16(size);
        w.cstr(name);
        if (!unique.empty())
            w.cstr(unique);
    });
}

Bytes pointer(std::uint32_t target) {
    return leaf(0x1002, [&](ByteWriter& w) {
        w.u32(target);
        w.u32(0x1000c);
    });
}

Bytes database(Bytes tpi, Bytes ipi = {}, Bytes anchors = {}) {
    Msf7Builder msf(tpi.size() + ipi.size() > (1u << 20) ? 4096u : 512u);
    auto names = make_names_stream(std::array<std::string_view, 1>{"from_names.hpp"});
    msf.set_stream(1, make_pdb_info_stream({}, 1, 5));
    msf.set_stream(2, std::move(tpi));
    msf.set_stream(4, std::move(ipi));
    msf.set_stream(5, std::move(names.stream_bytes));
    msf.set_stream(6, std::move(anchors));
    msf.set_stream(7, Bytes(2048));
    return msf.build();
}

void field(ByteWriter& w, std::uint16_t kind, std::uint16_t attr, std::uint32_t target) {
    w.u16(kind);
    w.u16(attr);
    w.u32(target);
}

void member(ByteWriter& w, std::uint32_t target, std::uint16_t offset, std::string_view name) {
    field(w, 0x150d, 3, target);
    w.u16(offset);
    w.cstr(name);
    w.align4_cv_pad();
}

Bytes source(std::uint32_t owner, std::uint32_t file, std::uint32_t line, bool module = false) {
    return leaf(module ? 0x1607 : 0x1606, [&](ByteWriter& w) {
        w.u32(owner);
        w.u32(file);
        w.u32(line);
        if (module)
            w.u16(7);
    });
}

Bytes layouts() {
    constexpr auto name = "ns::Node<int>";
    constexpr auto unique = ".?AU?$Node@H@ns@@";
    const Records tpi{
        tag(name, unique, true), // 1000
        pointer(0x1000),
        leaf(0x1001,
             [](ByteWriter& w) {
                 w.u32(0x1001);
                 w.u16(1);
             }),
        tag("Base", "", true),
        tag("Base", "", false, 0, 8),
        tag("Other", "", false, 0, 4),
        leaf(0x1201,
             [](ByteWriter& w) {
                 w.u32(1);
                 w.u32(0x74);
             }),
        leaf(0x1009,
             [](ByteWriter& w) {
                 w.u32(3);
                 w.u32(0x1000);
                 w.u32(0x1001);
                 w.u8(0x0b);
                 w.u8(0);
                 w.u16(1);
                 w.u32(0x1006);
                 w.i32(-8);
             }),
        leaf(0x1206,
             [](ByteWriter& w) {
                 field(w, 0x13, 0, 0x1007);
                 w.i32(16);
                 field(w, 7, 0, 0x1007);
             }),
        leaf(0x000a,
             [](ByteWriter& w) {
                 w.u16(3);
                 w.u8(0x52);
                 w.u8(0x60);
             }),
        pointer(0x1009), // 100a
        leaf(0x1205,
             [](ByteWriter& w) {
                 w.u32(0x75);
                 w.u8(5);
                 w.u8(3);
             }),
        leaf(0x1203,
             [](ByteWriter& w) {
                 field(w, 0x1400, 3, 0x1003);
                 w.u16(0);
                 w.align4_cv_pad();
                 field(w, 0x1400, 1, 0x1005);
                 w.u16(8);
                 w.align4_cv_pad();
                 for (const auto kind : {0x1401u, 0x1402u}) {
                     field(w, static_cast<std::uint16_t>(kind), 2, 0x1003);
                     w.u32(0x674);
                     w.u16(24);
                     w.u16(2);
                 }
                 field(w, 0x1409, 0, 0x100a);
                 field(w, 0x140c, 0, 0x100a);
                 w.i32(8);
                 member(w, 0x1001, 32, "next");
                 member(w, 0x100b, 40, "flags");
                 field(w, 0x150e, 3, 0x74);
                 w.cstr(std::string(520, 's')); // Cross an interleaved MSF block.
                 w.align4_cv_pad();
                 field(w, 0x1404, 0, 0x100d);
             }),
        leaf(0x1203,
             [](ByteWriter& w) {
                 field(w, 0x150f, 2, 0x1008);
                 w.cstr("run");
                 w.align4_cv_pad();
                 field(w, 0x1511, 0x1b, 0x1007);
                 w.i32(0);
                 w.cstr("reset");
                 w.align4_cv_pad();
                 field(w, 0x1512, 3, 0x1004);
                 w.cstr("Nested");
             }),
        tag(name, unique, false, 0x100c, 48, 0x1009), // 100e
        tag(name, unique, false, 0, 64),
        tag(name, "different", false, 0, 128),
    };
    const Records ipi{leaf(0x1605,
                           [](ByteWriter& w) {
                               w.u32(0);
                               w.cstr("src\\");
                           }),
                      leaf(0x1604,
                           [](ByteWriter& w) {
                               w.u32(1);
                               w.u32(0x1000);
                           }),
                      leaf(0x1605,
                           [](ByteWriter& w) {
                               w.u32(0x1001);
                               w.cstr("node.hpp");
                           }),
                      source(0x100e, 0x1002, 17),
                      source(0x100e, 1, 28, true),
                      source(0x1000, 0x1002, 6)};
    return database(make_tpi_stream(tpi), make_tpi_stream(ipi));
}

TEST(PdbTypeDetail, SeparatesCompetingDefinitionsFromDeclarationsAndTracksSourceOwnership) {
    const auto bytes = layouts();
    const auto reader = PdbTypeReader::open(bytes);
    ASSERT_TRUE(reader);
    const auto match = reader->find(0x1002);
    ASSERT_TRUE(match.losses.empty()) << match.losses.front().code;
    EXPECT_TRUE(match.search_complete);
    EXPECT_TRUE(match.sources_complete);
    ASSERT_EQ(match.path.size(), 2u);
    EXPECT_EQ(match.path[1].target_id, 0x1000u);
    ASSERT_EQ(match.declarations.size(), 1u);
    EXPECT_FALSE(match.declarations.front().byte_size);
    ASSERT_EQ(match.declarations.front().sources.size(), 1u);
    EXPECT_EQ(match.declarations.front().sources.front().line, 6u);
    ASSERT_EQ(match.definitions.size(), 2u);
    EXPECT_EQ(match.definitions[0].type_id, 0x100eu);
    EXPECT_EQ(match.definitions[1].byte_size, 64u);
    EXPECT_TRUE(match.definitions[1].sources.empty());
    const auto& sources = match.definitions[0].sources;
    ASSERT_EQ(sources.size(), 2u);
    EXPECT_EQ(sources[0].record.id, 0x1003u);
    EXPECT_EQ(sources[0].path, "src\\node.hpp");
    EXPECT_EQ(sources[0].line, 17u);
    EXPECT_EQ(sources[1].path, "from_names.hpp");
    EXPECT_EQ(sources[1].module, 7u);
    EXPECT_EQ(sources[1].line, 28u);
    EXPECT_EQ(reader->find("ns::Node<int>", false).definitions.size(), 3u);
    EXPECT_TRUE(reader->find("Node<int>", false).definitions.empty());
    EXPECT_TRUE(reader->find("ns::Node", false).definitions.empty());
}

TEST(PdbTypeDetail, PreservesVirtualDisplacementsAndOverloadSlotsAcrossContinuations) {
    const auto bytes = layouts();
    const auto reader = PdbTypeReader::open(bytes);
    ASSERT_TRUE(reader);
    const auto result = reader->find(0x100e, false);
    ASSERT_TRUE(result.losses.empty()) << result.losses.front().code;
    ASSERT_EQ(result.definitions.size(), 1u);
    const auto& type = result.definitions.front();
    EXPECT_EQ(type.name, "ns::Node<int>");
    EXPECT_EQ(type.byte_size, 48u);
    ASSERT_EQ(type.bases.size(), 4u);
    EXPECT_EQ(type.bases[0].offset, 0u);
    EXPECT_EQ(type.bases[1].offset, 8u);
    EXPECT_FALSE(type.bases[2].offset);
    EXPECT_TRUE(type.bases[2].is_virtual);
    EXPECT_FALSE(type.bases[2].indirect);
    EXPECT_TRUE(type.bases[3].indirect);
    EXPECT_EQ(type.bases[3].vbptr_offset, 24u);
    EXPECT_EQ(type.bases[3].vbtable_displacement, 2u);
    ASSERT_TRUE(type.bases[3].vbptr);
    EXPECT_EQ(type.bases[3].vbptr->type_id, 0x674u);
    const auto base = reader->find(type.bases[0].type.type_id, false);
    ASSERT_EQ(base.definitions.size(), 1u);
    EXPECT_EQ(base.definitions[0].type_id, 0x1004u);
    ASSERT_EQ(type.fields.size(), 4u);
    EXPECT_EQ(type.fields[0].type.target_id, 0x1000u);
    EXPECT_EQ(type.fields[0].type.name, "ns::Node<int>*");
    EXPECT_EQ(type.fields[0].offset, 32u);
    EXPECT_EQ(type.fields[1].type.byte_size, 4u);
    EXPECT_EQ(type.fields[1].bit_size, 5u);
    EXPECT_EQ(type.fields[1].bit_offset, 3u);
    EXPECT_FALSE(type.fields[2].offset);
    EXPECT_EQ(type.fields[2].name.size(), 520u);
    EXPECT_EQ(type.fields[3].kind, "nested");
    ASSERT_EQ(type.shapes.size(), 1u);
    EXPECT_EQ(type.shapes[0].descriptors, (Bytes{5, 2, 6}));
    ASSERT_EQ(type.vfptrs.size(), 2u);
    EXPECT_FALSE(type.vfptrs[0].offset);
    EXPECT_EQ(type.vfptrs[1].offset, 8);
    EXPECT_EQ(type.vfptrs[1].shape_id, 0x1009u);
    ASSERT_EQ(type.methods.size(), 3u);
    const auto& method = type.methods[0];
    EXPECT_EQ(method.record.id, 0x100du);
    EXPECT_EQ(method.property, "introducing");
    EXPECT_EQ(method.slot_offset, 16);
    EXPECT_EQ(method.this_adjustment, -8);
    EXPECT_EQ(method.argument_list_id, 0x1006u);
    EXPECT_EQ(method.return_type_id, 3u);
    ASSERT_TRUE(method.signature);
    EXPECT_EQ(method.signature->parameters, (std::vector<std::string>{"int32_t"}));
    EXPECT_EQ(method.signature->class_name, type.name);
    ASSERT_TRUE(type.methods[1].overload);
    EXPECT_EQ(type.methods[1].overload->offset, 12u);
    EXPECT_FALSE(type.methods[1].slot_offset);
    EXPECT_EQ(type.methods[2].property, "pure_introducing");
    EXPECT_EQ(type.methods[2].slot_offset, 0);
    const auto direct = reader->find(method.type_id, false);
    ASSERT_EQ(direct.definitions.size(), 1u);
    ASSERT_TRUE(direct.definitions[0].signature);
    EXPECT_EQ(direct.definitions[0].signature->parameters, method.signature->parameters);
}

TEST(PdbTypeDetail, ChargesBothCopiesOfAnOverloadedMethodsPointeeName) {
    constexpr std::uint16_t overloads = 400;
    const std::string name(12000, 'P');
    const Records tpi{tag(name, "unique", false),
                      pointer(0x1000),
                      leaf(0x1201,
                           [](ByteWriter& w) {
                               w.u32(1);
                               w.u32(0x1001);
                           }),
                      leaf(0x1008,
                           [](ByteWriter& w) {
                               w.u32(3);
                               w.u16(0);
                               w.u16(1);
                               w.u32(0x1002);
                           }),
                      leaf(0x1206,
                           [](ByteWriter& w) {
                               for (unsigned i = 0; i < overloads; ++i)
                                   field(w, 11, 0, 0x1003);
                           }),
                      leaf(0x1203,
                           [](ByteWriter& w) {
                               field(w, 0x150f, overloads, 0x1004);
                               w.cstr("run");
                           }),
                      tag("Owner", "", false, 0x1005)};
    const auto bytes = database(make_tpi_stream(tpi));
    const auto reader = PdbTypeReader::open(bytes);
    ASSERT_TRUE(reader);
    const auto details = reader->find(0x1006, false);
    ASSERT_EQ(details.definitions.size(), 1u);
    const auto& methods = details.definitions.front().methods;
    ASSERT_FALSE(methods.empty());
    ASSERT_TRUE(methods.front().signature);
    EXPECT_EQ(methods.front().signature->first_pointee_name, name);
    EXPECT_EQ(methods.front().signature->first_pointee_type_id, "tpi:4096");
    EXPECT_LT(methods.size(), overloads);
    ASSERT_FALSE(details.losses.empty());
    EXPECT_EQ(details.losses.front().code, "resource-limit");
    EXPECT_EQ(details.losses.front().scope, "signature");
}

TEST(PdbTypeDetail, DirectBucketCanBeIndependentOfAnIncompleteNameSearch) {
    auto tpi = make_tpi_stream(Records{pointer(0x1001), tag("Tail", "", false, 0, 24)});
    ByteWriter anchors;
    anchors.u32(0x1000);
    anchors.u32(0);
    anchors.u32(0x1001);
    anchors.u32(12);
    write_u16_at(tpi, 20, 6);
    write_u32_at(tpi, 44, 16);
    write_u16_at(tpi, 56, 0xfffe);
    const auto bytes = database(std::move(tpi), {}, anchors.take());
    const auto reader = PdbTypeReader::open(bytes);
    ASSERT_TRUE(reader);
    const auto direct = reader->find(0x1001, false);
    ASSERT_EQ(direct.definitions.size(), 1u);
    EXPECT_EQ(direct.definitions.front().byte_size, 24u);
    EXPECT_TRUE(direct.search_complete);
    const auto by_name = reader->find("Tail", false);
    EXPECT_FALSE(by_name.search_complete);
    ASSERT_FALSE(by_name.losses.empty());
    EXPECT_EQ(by_name.losses.front().record.id, 0x1000u);
}

TEST(PdbTypeDetail, BoundedListsRejectCyclesAndRetainEvidenceBeforeAnUnsupportedField) {
    const Records tpi{pointer(0x1001),
                      pointer(0x1000),
                      leaf(0x1203,
                           [](ByteWriter& w) {
                               member(w, 0x74, 4, "before");
                               field(w, 0x1404, 0, 0x1002);
                           }),
                      tag("Cycle", "", false, 0x1002),
                      leaf(0x1203,
                           [](ByteWriter& w) {
                               member(w, 0x74, 8, "first");
                               field(w, 0x157f, 0, 0);
                               member(w, 0x74, 12, "not reachable");
                           }),
                      tag("Partial", "", false, 0x1004)};
    const auto bytes = database(make_tpi_stream(tpi));
    const auto reader = PdbTypeReader::open(bytes);
    ASSERT_TRUE(reader);
    EXPECT_FALSE(reader->find(0x1000, false).search_complete);
    const auto cycle = reader->find("Cycle", false);
    ASSERT_FALSE(cycle.losses.empty());
    EXPECT_EQ(cycle.losses.front().code, "field-list-cycle");
    const auto partial = reader->find("Partial", false);
    ASSERT_EQ(partial.definitions.size(), 1u);
    ASSERT_EQ(partial.definitions[0].fields.size(), 1u);
    EXPECT_EQ(partial.definitions[0].fields[0].name, "first");
    ASSERT_EQ(partial.losses.size(), 1u);
    EXPECT_EQ(partial.losses[0].record.leaf, 0x157fu);
    EXPECT_EQ(partial.losses[0].owner_id, 0x1005u);
    EXPECT_EQ(partial.losses[0].record.id, 0x1004u);
}

TEST(PdbTypeDetail, DoesNotTreatMemberPointersOrReservedPrimitivesAsClassDefinitions) {
    const Records types{tag("Object", "", false, 0, 16), leaf(0x1002, [](ByteWriter& w) {
                            w.u32(0x1000);
                            w.u32(0x1004c);
                        })};
    const auto bytes = database(make_tpi_stream(types));
    const auto reader = PdbTypeReader::open(bytes);
    ASSERT_TRUE(reader);
    for (auto id : {0x1001u, 0xfffu}) {
        const auto result = reader->find(id, false);
        EXPECT_FALSE(result.search_complete);
        EXPECT_TRUE(result.definitions.empty());
        EXPECT_FALSE(result.losses.empty());
    }
}

TEST(PdbTypeDetail, RecoversLargeUnindexedStreamsWithoutUsingEagerTableLimits) {
    constexpr std::uint32_t count = 1'000'003u;
    constexpr auto id = 0x1000u + count;
    const auto large = [](std::uint16_t filler, const Bytes& last) {
        auto bytes = make_tpi_stream({});
        bytes.resize(56u + 8u * count);
        for (std::size_t pos = 56u; pos < bytes.size(); pos += 8u) {
            write_u16_at(bytes, pos, 6u);
            write_u16_at(bytes, pos + 2u, filler);
        }
        bytes.insert(bytes.end(), last.begin(), last.end());
        write_u32_at(bytes, 12, id + 1u);
        write_u32_at(bytes, 16, static_cast<std::uint32_t>(bytes.size() - 56u));
        return bytes;
    };
    const auto bytes = database(large(0x000a, tag("Late", "", false, 0, 80)),
                                large(0x1604, source(id, 1, 72, true)));
    const auto reader = PdbTypeReader::open(bytes);
    ASSERT_TRUE(reader) << reader.error().message;
    const auto by_name = reader->find("Late");
    ASSERT_TRUE(by_name.losses.empty()) << by_name.losses.front().code;
    ASSERT_EQ(by_name.definitions.size(), 1u);
    EXPECT_EQ(by_name.definitions[0].type_id, id);
    ASSERT_EQ(by_name.definitions[0].sources.size(), 1u);
    EXPECT_EQ(by_name.definitions[0].sources.front().line, 72u);
    const auto by_id = reader->find(id, false);
    ASSERT_EQ(by_id.definitions.size(), 1u);
    EXPECT_EQ(by_id.definitions[0].byte_size, 80u);
}

TEST(PdbTypeDetail, ReportsTruncatedResultSetsAndUnresolvableSourcePaths) {
    const Records records(100, tag("T", "", false));
    const auto bytes =
        database(make_tpi_stream(records), make_tpi_stream(Records{source(0x1000, 0xfffe, 9)}));
    const auto reader = PdbTypeReader::open(bytes);
    ASSERT_TRUE(reader);
    const auto result = reader->find("T");
    EXPECT_FALSE(result.search_complete);
    EXPECT_LT(result.definitions.size(), records.size());
    EXPECT_FALSE(result.sources_complete);
    ASSERT_FALSE(result.definitions.empty());
    ASSERT_EQ(result.definitions.front().sources.size(), 1u);
    EXPECT_EQ(result.definitions.front().sources[0].line, 9u);
    EXPECT_TRUE(result.definitions.front().sources[0].path.empty());
    EXPECT_TRUE(std::ranges::any_of(result.losses, [](const auto& loss) {
        return loss.ipi && loss.record.id == 0x1000u && loss.code == "unresolved-filename";
    }));
}

TEST(PdbTypeDetail, DoesNotPromoteANameCollisionOrUseUnrelatedDeclarationSources) {
    const Records types{tag("Collision", "wanted", true), tag("Collision", "other", false, 0, 12)};
    const auto bytes =
        database(make_tpi_stream(types), make_tpi_stream(Records{source(0x1001, 1, 34, true)}));
    const auto reader = PdbTypeReader::open(bytes);
    ASSERT_TRUE(reader);
    const auto result = reader->find(0x1000);
    EXPECT_TRUE(result.search_complete);
    EXPECT_TRUE(result.definitions.empty());
    ASSERT_EQ(result.declarations.size(), 1u);
    EXPECT_TRUE(result.declarations[0].sources.empty());
    ASSERT_FALSE(result.losses.empty());
    EXPECT_EQ(result.losses[0].code, "unresolved-forward");
}

TEST(PdbTypeDetail, PreservesSignedEnumeratorsAndArrayStorageWithoutExpandingElements) {
    const Records types{
        leaf(0x1203,
             [](ByteWriter& w) {
                 w.u16(0x1502);
                 w.u16(3);
                 w.u16(0x8000);
                 w.u8(0xff);
                 w.cstr("Invalid");
             }),
        leaf(0x1507,
             [](ByteWriter& w) {
                 w.u16(1);
                 w.u16(0);
                 w.u32(0x74);
                 w.u32(0x1000);
                 w.cstr("Result");
             }),
        leaf(0x1503,
             [](ByteWriter& w) {
                 w.u32(0x1001);
                 w.u32(0x75);
                 w.u16(0x8004);
                 w.u32(0x12000);
                 w.cstr("");
             }),
    };
    const auto bytes = database(make_tpi_stream(types));
    const auto reader = PdbTypeReader::open(bytes);
    ASSERT_TRUE(reader);
    const auto result = reader->find("Result", false);
    ASSERT_EQ(result.definitions.size(), 1u);
    const auto& def = result.definitions[0];
    EXPECT_EQ(def.byte_size, 4u);
    ASSERT_EQ(def.enumerators.size(), 1u);
    EXPECT_TRUE(def.enumerators[0].is_signed);
    EXPECT_EQ(static_cast<std::int64_t>(def.enumerators[0].value), -1);
    const auto array = reader->find(0x1002, false);
    ASSERT_EQ(array.definitions.size(), 1u);
    EXPECT_EQ(array.definitions.front().byte_size, 0x12000u);
    ASSERT_TRUE(array.definitions.front().underlying);
    EXPECT_EQ(array.definitions.front().underlying->type_id, 0x1001u);
}
} // namespace
