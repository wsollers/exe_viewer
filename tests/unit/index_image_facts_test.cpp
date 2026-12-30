#include <peelf/analysis/graphs/image_facts.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <map>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace {
using namespace peelf::index;
using peelf::Result;
using U64 = std::uint64_t;

struct File {
    std::vector<std::uint8_t> b;
    bool big{};

    void put(U64 off, U64 value, U64 width = 4) {
        for (U64 i = 0; i < width; ++i)
            b.at(off + (big ? width - 1 - i : i)) = static_cast<std::uint8_t>(value >> (8 * i));
    }
    void str(U64 off, std::string_view text) {
        for (const char c : text)
            b.at(off++) = static_cast<std::uint8_t>(c);
    }
};

struct Pe : File {
    static constexpr U64 base = 0x140000000;
    static constexpr U64 opt = 0x58;
    bool wide;

    explicit Pe(bool is64 = true) : wide(is64) {
        b.resize(0xc08);
        str(0, "MZ");
        put(60, 0x40);
        str(0x40, "PE");
        put(0x44, wide ? 0x8664 : 0x14c, 2);
        put(0x46, 3, 2);
        const U64 size = wide ? 240 : 224;
        put(0x54, size, 2);
        put(opt, wide ? 0x20b : 0x10b, 2);
        put(opt + 16, 0x1010);
        put(opt + (wide ? 24 : 28), wide ? base : 0x400000, wide ? 8 : 4);
        put(opt + 56, 0x4000);
        put(opt + 60, 0x200);
        put(opt + (wide ? 108 : 92), 16);
        auto section = [&](U64 i, std::string_view name, U64 offset, U64 bytes) {
            const auto at = opt + size + i * 40;
            str(at, name);
            put(at + 8, bytes);
            put(at + 12, 0x1000 * (i + 1));
            put(at + 16, bytes);
            put(at + 20, offset);
            put(at + 36, i ? 0x40000040 : 0x60000020);
        };
        section(0, ".text", 0x200, 0x200);
        section(1, ".rdata", 0x400, 0x800);
        section(2, ".CRT$XCU", 0xc00, 8);
    }
    void dir(U64 index, U64 rva, U64 size) {
        const auto at = opt + (wide ? 112 : 96) + index * 8;
        put(at, rva);
        put(at + 4, size);
    }
    void guard(U64 table, U64 count) {
        dir(10, 0x2000, 0x94);
        put(0x400, 0x94);
        put(0x480, table, 8);
        put(0x488, count, 8);
        put(0x490, 0x20000400);
    }
};

struct Elf : File {
    static constexpr U64 base = 0x400000;
    explicit Elf(bool msb = false) {
        big = msb;
        b.resize(0xb00);
        str(0, "\x7f"
               "ELF");
        b[4] = 2;
        b[5] = big ? 2 : 1;
        b[6] = 1;
        put(16, 2, 2);
        put(18, 62, 2);
        put(20, 1);
        put(24, base + 0x200, 8);
        put(32, 64, 8);
        put(52, 64, 2);
        put(54, 56, 2);
        put(56, 3, 2);
        auto ph = [&](U64 off, U64 type, U64 flags, U64 start, U64 size) {
            put(off, type);
            put(off + 4, flags);
            put(off + 8, start, 8);
            put(off + 16, base + start, 8);
            put(off + 32, size, 8);
            put(off + 40, size, 8);
        };
        ph(64, 1, 5, 0, 0x400);
        ph(120, 1, 6, 0x400, 0x400);
        ph(176, 2, 6, 0x400, 0x100);
    }
    void tag(U64 index, U64 kind, U64 value) {
        put(0x400 + 16 * index, kind, 8);
        put(0x408 + 16 * index, value, 8);
    }
    void sh(U64 i, U64 kind, U64 offset, U64 size, U64 stride = 0, U64 link = 0, U64 name = 0) {
        put(40, 0x800, 8);
        put(58, 64, 2);
        put(60, i + 1, 2);
        const auto at = 0x800 + i * 64;
        put(at, name);
        put(at + 4, kind);
        put(at + 8, 2, 8);
        put(at + 16, base + offset, 8);
        put(at + 24, offset, 8);
        put(at + 32, size, 8);
        put(at + 40, link);
        put(at + 56, stride, 8);
    }
    void symbols() {
        str(0x581, "outside");
        str(0x589, "local");
        put(0x518, 1);
        b[0x51c] = 0x12;
        put(0x530, 9);
        b[0x534] = 0x12;
        put(0x536, 1, 2);
        put(0x538, base + 0x240, 8);
    }
};

struct Capture : ImageFactSink {
    std::vector<std::pair<ImageRootKind, U64>> roots;
    std::vector<std::string> names;
    std::vector<ImageAddressUse> uses;
    std::vector<ImageRelocation> relocs;
    std::vector<ImageGuardTable> tables;
    std::vector<U64> guards;
    std::vector<std::vector<std::uint8_t>> flags;
    std::vector<ImageLoss> errors;
    std::map<ImageFamily, ImageCoverage> counts;
    struct Import {
        std::string library, name;
        std::optional<U64> slot, ordinal;
        bool delayed;
        ImageSource source;
    };
    std::vector<Import> imports;
    std::vector<std::pair<std::string, std::string>> dependencies;
    struct Forward {
        std::string name, library, target;
        std::uint32_t ordinal;
        std::optional<std::uint32_t> target_ordinal;
        bool operator==(const Forward&) const = default;
    };
    std::vector<Forward> forwards;

    Result<void> visit(const File& file, std::optional<std::span<const U64>> slots = {},
                       std::function<bool(U64)> entry = {}) {
        auto parsed = peelf::parse_image(file.b);
        if (!parsed)
            return std::unexpected(parsed.error());
        return visit_image_facts(**parsed, file.b, *this, slots, std::move(entry));
    }
    Result<void> root(const ImageRoot& r) override {
        roots.emplace_back(r.kind, r.target_rva);
        names.emplace_back(r.name);
        return {};
    }
    Result<void> import(const ImageImport& i) override {
        imports.push_back({std::string(i.library), std::string(i.name), i.slot_rva, i.ordinal,
                           i.delay_load, i.source});
        return {};
    }
    Result<void> dependency(const ImageDependency& d) override {
        dependencies.emplace_back(d.kind, d.library);
        return {};
    }
    Result<void> export_forward(const ImageForward& e) override {
        forwards.push_back({std::string(e.name), std::string(e.library), std::string(e.target_name),
                            e.ordinal, e.target_ordinal});
        return {};
    }
    Result<void> guard_table(const ImageGuardTable& t) override {
        tables.push_back(t);
        return {};
    }
    Result<void> guard_target(const ImageGuardTarget& t) override {
        guards.push_back(t.target_rva);
        flags.emplace_back(t.flags.begin(), t.flags.end());
        return {};
    }
    Result<void> relocation(const ImageRelocation& r) override {
        relocs.push_back(r);
        relocs.back().symbol_name = {};
        return {};
    }
    Result<void> address_use(const ImageAddressUse& u) override {
        uses.push_back(u);
        return {};
    }
    Result<void> loss(const ImageLoss& e) override {
        errors.push_back(e);
        return {};
    }
    Result<void> coverage(const ImageCoverage& c) override {
        counts.emplace(c.family, c);
        return {};
    }
    bool hasRoot(ImageRootKind kind, U64 rva) const {
        return std::ranges::find(roots, std::pair{kind, rva}) != roots.end();
    }
    bool used(ImageUseKind how, U64 site, U64 target) const {
        return std::ranges::any_of(uses, [&](const auto& u) {
            return u.kind == how && u.site_rva == site && u.target_rva == target;
        });
    }
};

TEST(IndexImageFacts, GuardMetadataRetainsAllFlagBytesWithoutInferringCalls) {
    Pe p;
    p.guard(Pe::base + 0x2100, 2);
    p.put(0x500, 0x1030);
    p.put(0x504, 0xab01, 2);
    p.put(0x506, 0x1030);
    p.put(0x50a, 0x9002, 2);
    Capture c;
    ASSERT_TRUE(c.visit(p));
    ASSERT_EQ(c.tables.size(), 1u);
    EXPECT_EQ(c.tables[0].present, true);
    EXPECT_EQ(c.tables[0].table_rva, 0x2100u);
    EXPECT_EQ(c.tables[0].guard_flags, 0x20000400u);
    EXPECT_EQ(c.guards, (std::vector<U64>{0x1030, 0x1030}));
    EXPECT_EQ(c.flags, (std::vector<std::vector<std::uint8_t>>{{1, 0xab}, {2, 0x90}}));
    EXPECT_EQ(c.roots.size(), 1u);
    EXPECT_TRUE(c.uses.empty());
    EXPECT_EQ(c.counts.at(ImageFamily::GuardCf).raw_records, 2u);
}

TEST(IndexImageFacts, FunctionScopeReadsOnlySelectedDataSlotsAndKeepsGuardEvidence) {
    Pe p;
    p.guard(Pe::base + 0x2100, 1);
    p.put(0x500, 0x1030);
    p.put(0xb08, Pe::base + 0x1080, 8);
    p.put(0xb10, Pe::base + 0x1090, 8);
    const U64 selected[]{0x2710};
    Capture c;
    ASSERT_TRUE(c.visit(p, std::span(selected)));
    ASSERT_EQ(c.uses.size(), 1u);
    EXPECT_TRUE(c.used(ImageUseKind::DataSlot, 0x2710, 0x1090));
    EXPECT_EQ(c.guards, (std::vector<U64>{0x1030}));
    EXPECT_EQ(c.roots, (std::vector{std::pair{ImageRootKind::Entry, U64{0x1010}}}));
    EXPECT_TRUE(c.relocs.empty());
    EXPECT_EQ(c.counts.at(ImageFamily::Dependencies).status, ImageStatus::Empty);
    EXPECT_EQ(c.counts.at(ImageFamily::DataSlots).raw_records, 1u);
    Capture empty;
    ASSERT_TRUE(empty.visit(p, std::span<const U64>{}));
    EXPECT_TRUE(empty.uses.empty());
    const U64 duplicate[]{0x2708, 0x2708};
    EXPECT_FALSE(empty.visit(p, std::span(duplicate)));
    const U64 unordered[]{0x2710, 0x2708};
    EXPECT_FALSE(empty.visit(p, std::span(unordered)));
    p.put(0x490, 0x20000100);
    Capture conflict;
    ASSERT_TRUE(conflict.visit(p, std::span(selected)));
    EXPECT_FALSE(conflict.tables.at(0).present.has_value());
    EXPECT_EQ(conflict.guards, c.guards);
    EXPECT_EQ(conflict.counts.at(ImageFamily::GuardCf).losses, 1u);
}

// The first relocated pointer is a function entry, the second a label inside one
// and the third is an operand slot. Two functions share an exception handler.
TEST(IndexImageFacts, FunctionScopeKeepsRelocatedEntriesAndDistinctHandlers) {
    Pe p;
    p.dir(5, 0x2100, 16);
    p.put(0x500, 0x2000);
    p.put(0x504, 16);
    p.put(0x508, 0xa700, 2);
    p.put(0x50a, 0xa708, 2);
    p.put(0x50c, 0xa710, 2);
    p.put(0xb00, Pe::base + 0x1030, 8);
    p.put(0xb08, Pe::base + 0x1034, 8);
    p.put(0xb10, Pe::base + 0x1038, 8);
    p.dir(3, 0x2500, 24);
    for (const U64 i : {0u, 1u}) {
        p.put(0x900 + 12 * i, 0x1040 + 0x10 * i);
        p.put(0x904 + 12 * i, 0x1050 + 0x10 * i);
        p.put(0x908 + 12 * i, 0x2520 + 0x10 * i);
        p.put(0x920 + 0x10 * i, 9);
        p.put(0x924 + 0x10 * i, 0x1070);
    }
    const U64 operand[]{0x2710};
    Capture audit, scoped, unasked;
    ASSERT_TRUE(audit.visit(p));
    ASSERT_TRUE(scoped.visit(p, std::span(operand), [](U64 rva) { return rva == 0x1030; }));
    ASSERT_TRUE(unasked.visit(p, std::span(operand)));
    using enum ImageUseKind;
    EXPECT_TRUE(audit.used(Relocation, 0x2708, 0x1034));
    EXPECT_EQ(audit.relocs.size(), 3u);
    EXPECT_TRUE(scoped.used(Relocation, 0x2700, 0x1030));
    EXPECT_TRUE(scoped.used(Relocation, 0x2710, 0x1038));
    EXPECT_FALSE(scoped.used(Relocation, 0x2708, 0x1034));
    EXPECT_TRUE(scoped.relocs.empty());
    EXPECT_FALSE(unasked.used(Relocation, 0x2700, 0x1030));
    const auto handler = std::pair{ImageRootKind::ExceptionHandler, U64{0x1070}};
    EXPECT_EQ(std::ranges::count(audit.roots, handler), 2);
    EXPECT_EQ(std::ranges::count(scoped.roots, handler), 1);
    EXPECT_EQ(scoped.counts.at(ImageFamily::ExceptionHandlers).raw_records,
              audit.counts.at(ImageFamily::ExceptionHandlers).raw_records);
}

TEST(IndexImageFacts, MissingEmptyUnknownAndTruncatedGuardCountsAreDistinct) {
    Pe p;
    Capture absent, empty, bad, partial;
    ASSERT_TRUE(absent.visit(p));
    constexpr auto f = ImageFamily::GuardCf;
    EXPECT_EQ(absent.counts.at(f).status, ImageStatus::Missing);
    EXPECT_EQ(absent.tables.at(0).present, false);
    EXPECT_FALSE(absent.tables.at(0).declared_count);
    p.guard(Pe::base + 0x2100, 0);
    ASSERT_TRUE(empty.visit(p));
    EXPECT_EQ(empty.counts.at(f).status, ImageStatus::Empty);
    EXPECT_EQ(empty.tables.at(0).declared_count, 0u);
    p.put(0x400, 0x83);
    ASSERT_TRUE(bad.visit(p));
    EXPECT_FALSE(bad.tables.at(0).present);
    EXPECT_FALSE(bad.counts.at(f).expected_records);
    EXPECT_EQ(bad.counts.at(f).status, ImageStatus::Malformed);
    p.guard(Pe::base + 0x27fa, 11);
    p.put(0xbfa, 0x1120);
    ASSERT_TRUE(partial.visit(p));
    EXPECT_EQ(partial.guards, (std::vector<U64>{0x1120}));
    const auto& count = partial.counts.at(f);
    EXPECT_EQ(count.expected_records, 11u);
    EXPECT_EQ(count.raw_records, 1u);
    EXPECT_EQ(count.emitted, 1u);
    EXPECT_EQ(count.affected_records, 10u);
    EXPECT_EQ(count.losses, 1u);
    EXPECT_EQ(partial.errors.at(0).begin_rva, 0x2800u);
    EXPECT_EQ(partial.errors.at(0).end_rva, 0x283cu);
}

TEST(IndexImageFacts, GuardCountSurvivesMissingStrideWithoutGuessingAnEntryLayout) {
    Pe p;
    p.guard(Pe::base + 0x2100, 4);
    p.dir(10, 0x2000, 0x90);
    Capture c;
    ASSERT_TRUE(c.visit(p));
    const auto& t = c.tables.at(0);
    EXPECT_EQ(t.present, true);
    EXPECT_EQ(t.declared_count, 4u);
    EXPECT_FALSE(t.guard_flags);
    EXPECT_TRUE(c.guards.empty());
    EXPECT_EQ(c.counts.at(ImageFamily::GuardCf).affected_records, 4u);
}

TEST(IndexImageFacts, PeRootsAndUsesDistinguishExportsDataAndUnwindRanges) {
    Pe p;
    p.dir(0, 0x2400, 0x40);
    p.put(0x810, 3);
    p.put(0x814, 4);
    p.put(0x818, 1);
    p.put(0x81c, 0x2440);
    p.put(0x820, 0x2450);
    p.put(0x824, 0x2454);
    p.str(0x830, "other.alias");
    p.put(0x840, 0x1020);
    p.put(0x844, 0x2430);
    p.put(0x848, 0x2558);
    p.put(0x850, 0x2460);
    p.str(0x860, "exported");
    p.dir(9, 0x2160, 40);
    p.put(0x578, Pe::base + 0x21a0, 8);
    p.put(0x5a0, Pe::base + 0x1030, 8);
    p.dir(3, 0x2500, 12);
    p.put(0x900, 0x1040);
    p.put(0x904, 0x1050);
    p.put(0x908, 0x2520);
    p.put(0x920, 0x10009);
    p.put(0x928, 0x1060);
    p.put(0xc00, Pe::base + 0x1070, 8);
    p.dir(5, 0x2600, 12);
    p.put(0xa00, 0x2000);
    p.put(0xa04, 12);
    p.put(0xa08, 0xa708, 2);
    p.put(0xb08, Pe::base + 0x1080, 8);
    p.put(0xb10, Pe::base + 0x1090, 8);
    p.put(0xb18, Pe::base + 0x2558, 8);
    p.put(0xb20, 0x1090, 8);
    Capture c;
    ASSERT_TRUE(c.visit(p));
    EXPECT_TRUE(c.errors.empty());
    EXPECT_EQ(c.counts.size(), 11u);
    EXPECT_EQ(c.roots.size(), 5u);
    EXPECT_TRUE(c.hasRoot(ImageRootKind::Entry, 0x1010));
    EXPECT_TRUE(c.hasRoot(ImageRootKind::Export, 0x1020));
    EXPECT_EQ(c.names.at(1), "exported");
    ASSERT_EQ(c.forwards.size(), 1u);
    EXPECT_EQ(c.forwards[0], (Capture::Forward{"", "other.dll", "alias", 4, {}}));
    EXPECT_TRUE(c.hasRoot(ImageRootKind::TlsCallback, 0x1030));
    EXPECT_TRUE(c.hasRoot(ImageRootKind::ExceptionHandler, 0x1060));
    EXPECT_TRUE(c.hasRoot(ImageRootKind::Initializer, 0x1070));
    EXPECT_TRUE(c.used(ImageUseKind::Export, 0x2440, 0x1020));
    EXPECT_TRUE(c.used(ImageUseKind::ExceptionTable, 0x2528, 0x1060));
    EXPECT_TRUE(c.used(ImageUseKind::Relocation, 0x2708, 0x1080));
    EXPECT_TRUE(c.used(ImageUseKind::DataSlot, 0x2710, 0x1090));
    EXPECT_FALSE(c.used(ImageUseKind::DataSlot, 0x2718, 0x2558));
    EXPECT_FALSE(c.used(ImageUseKind::DataSlot, 0x2720, 0x1090));
    EXPECT_EQ(c.relocs.size(), 1u);
    EXPECT_EQ(c.counts.at(ImageFamily::Relocations).raw_records, 2u);
}

TEST(IndexImageFacts, ForwardersKeepTheRequestedModuleAndNameOrOrdinal) {
    const auto read = [](const char* text) {
        Pe p;
        p.dir(0, 0x2400, 0x60);
        p.put(0x810, 7);
        p.put(0x814, 1);
        p.put(0x818, 1);
        p.put(0x81c, 0x2428);
        p.put(0x820, 0x242c);
        p.put(0x824, 0x2430);
        p.put(0x828, 0x2440);
        p.put(0x82c, 0x2434);
        p.str(0x834, "run");
        p.str(0x840, text);
        Capture c;
        EXPECT_TRUE(c.visit(p));
        return c;
    };
    using Forward = Capture::Forward;
    EXPECT_EQ(read("api.v2.start").forwards,
              (std::vector<Forward>{{"run", "api.v2", "start", 7, {}}}));
    EXPECT_EQ(read("core.#12").forwards, (std::vector<Forward>{{"run", "core.dll", "", 7, 12}}));
    for (const auto* text : {"plain", ".name", "core.", "core.#", "core.#x1", "core.#65536"}) {
        const auto c = read(text);
        EXPECT_TRUE(c.forwards.empty()) << text;
        EXPECT_EQ(c.errors.size(), 1u) << text;
        EXPECT_TRUE(c.roots.empty() || c.roots[0].first != ImageRootKind::Export) << text;
    }
}

TEST(IndexImageFacts, LocatorCandidatesRequireTheSelfRvaButNotSuccessfulClassDecoding) {
    Pe p;
    p.dir(5, 0x2600, 12);
    p.put(0xa00, 0x2000);
    p.put(0xa04, 12);
    p.put(0xa08, 0xa708, 2);
    p.put(0xa0a, 0xa710, 2);
    p.put(0xb08, Pe::base + 0x2200, 8);
    p.put(0xb10, Pe::base + 0x2240, 8);
    p.put(0x600, 1);
    p.put(0x614, 0x2200);
    p.put(0x640, 1);
    p.put(0x654, 0x2200);
    Capture c;
    ASSERT_TRUE(c.visit(p));
    ASSERT_EQ(c.relocs.size(), 2u);
    EXPECT_TRUE(c.relocs[0].locator_candidate);
    EXPECT_FALSE(c.relocs[1].locator_candidate);
}

TEST(IndexImageFacts, SharedThunkTableKeepsNormalDelayAndOrdinalIdentity) {
    Pe p;
    p.dir(1, 0x2200, 40);
    p.put(0x600, 0x22a0);
    p.put(0x60c, 0x2280);
    p.put(0x610, 0x22c0);
    p.str(0x680, "sample.dll");
    p.put(0x6a0, 0x22e0, 8);
    p.put(0x6a8, 0x8000000000000007ULL, 8);
    p.str(0x6e2, "named");
    p.dir(13, 0x2300, 64);
    p.put(0x700, 1);
    p.put(0x704, 0x2280);
    p.put(0x70c, 0x23c0);
    p.put(0x710, 0x22a0);
    Capture c;
    ASSERT_TRUE(c.visit(p));
    ASSERT_EQ(c.imports.size(), 4u);
    EXPECT_EQ(c.dependencies,
              (decltype(c.dependencies){{"import", "sample.dll"}, {"delay_import", "sample.dll"}}));
    EXPECT_EQ(c.imports[0].name, "named");
    EXPECT_EQ(c.imports[0].slot, 0x22c0u);
    EXPECT_EQ(c.imports[1].ordinal, 7u);
    EXPECT_FALSE(c.imports[1].delayed);
    EXPECT_EQ(c.imports[2].library, "sample.dll");
    EXPECT_TRUE(c.imports[2].delayed);
    EXPECT_EQ(c.imports[3].slot, 0x23c8u);
    EXPECT_EQ(c.imports[0].source.file_offset, c.imports[2].source.file_offset);
    EXPECT_NE(c.imports[0].source.detail, c.imports[2].source.detail);
}

TEST(IndexImageFacts, LinksMatchTheImportsAndForwardersOfTheFullVisit) {
    Pe p;
    p.dir(0, 0x2400, 0x60);
    p.put(0x810, 7);
    p.put(0x814, 1);
    p.put(0x818, 1);
    p.put(0x81c, 0x2428);
    p.put(0x820, 0x242c);
    p.put(0x824, 0x2430);
    p.put(0x828, 0x2440);
    p.put(0x82c, 0x2434);
    p.str(0x834, "run");
    p.str(0x840, "core.#12");
    p.dir(1, 0x2200, 40);
    p.put(0x600, 0x22a0);
    p.put(0x60c, 0x2280);
    p.put(0x610, 0x22c0);
    p.str(0x680, "sample.dll");
    p.put(0x6a0, 0x22e0, 8);
    p.put(0x6a8, 0x8000000000000007ULL, 8);
    p.str(0x6e2, "named");
    p.dir(13, 0x2300, 64);
    p.put(0x700, 1);
    p.put(0x704, 0x2280);
    p.put(0x70c, 0x23c0);
    p.put(0x710, 0x22a0);
    Capture full, links;
    ASSERT_TRUE(full.visit(p));
    const auto image = peelf::parse_image(p.b);
    ASSERT_TRUE(image);
    ASSERT_TRUE(visit_pe_links(
        **image, p.b, [&](const ImageImport& row) { EXPECT_TRUE(links.import(row)); },
        [&](const ImageForward& row) { EXPECT_TRUE(links.export_forward(row)); }));
    const auto text = [](const Capture& c) {
        std::vector<std::tuple<std::string, std::string, std::optional<U64>, bool>> rows;
        for (const auto& i : c.imports)
            rows.emplace_back(i.library, i.name, i.ordinal, i.delayed);
        return rows;
    };
    EXPECT_EQ(full.imports.size(), 4u);
    EXPECT_EQ(text(links), text(full));
    EXPECT_EQ(full.forwards.size(), 1u);
    EXPECT_EQ(links.forwards, full.forwards);
    Elf elf;
    const auto other = peelf::parse_image(elf.b);
    ASSERT_TRUE(other);
    EXPECT_FALSE(visit_pe_links(**other, elf.b, [](const auto&) {}, [](const auto&) {}));
}

TEST(IndexImageFacts, StreamsBeyondTheParserImportCache) {
    Pe p(false);
    constexpr U64 n = 65537;
    constexpr U64 data = Pe::opt + 224 + 40;
    p.put(0x46, 2, 2);
    p.put(Pe::opt + 56, 0x44000);
    p.put(data + 8, 0x41000);
    p.put(data + 16, 0x41000);
    p.b.resize(0x41400);
    p.dir(1, 0x2000, 40);
    p.put(0x40c, 0x2080);
    p.put(0x410, 0x2100);
    p.str(0x480, "many.dll");
    for (U64 i = 0; i < n; ++i)
        p.put(0x500 + i * 4, 0x80000001);

    struct Counter : Capture {
        U64 seen{};
        std::optional<U64> last;
        Result<void> import(const ImageImport& i) override {
            ++seen;
            last = i.slot_rva;
            return {};
        }
    } c;
    ASSERT_TRUE(c.visit(p));
    EXPECT_EQ(c.seen, n);
    EXPECT_EQ(c.last, 0x2100 + (n - 1) * 4);
    EXPECT_EQ(c.counts.at(ImageFamily::Imports).expected_records, n);
    EXPECT_EQ(c.counts.at(ImageFamily::Imports).status, ImageStatus::Complete);
}

TEST(IndexImageFacts, Pe32SafeSehAndLegacyDelayAddressesUseThePreferredBase) {
    Pe p(false);
    p.dir(10, 0x2000, 0x48);
    p.put(0x400, 0x48);
    p.put(0x440, 0x402100);
    p.put(0x444, 1);
    p.put(0x500, 0x1050);
    p.dir(13, 0x2300, 64);
    p.put(0x704, 0x402280);
    p.put(0x70c, 0x4023c0);
    p.put(0x710, 0x4022a0);
    p.str(0x680, "legacy.dll");
    p.put(0x6a0, 0x4022e0);
    p.str(0x6e2, "legacy");
    Capture c;
    ASSERT_TRUE(c.visit(p));
    EXPECT_TRUE(c.hasRoot(ImageRootKind::ExceptionHandler, 0x1050));
    ASSERT_EQ(c.imports.size(), 1u);
    EXPECT_EQ(c.imports[0].slot, 0x23c0u);
    EXPECT_EQ(c.imports[0].name, "legacy");
}

TEST(IndexImageFacts, DynamicDependenciesRetainOrderAndDuplicatesWithoutGuessingProviders) {
    Elf e;
    e.tag(0, 1, 1);
    e.tag(1, 5, Elf::base + 0x580);
    e.tag(2, 1, 7);
    e.tag(3, 10, 12);
    e.tag(4, 1, 1);
    e.str(0x581, "a.so");
    e.str(0x587, "b.so");
    Capture c;
    ASSERT_TRUE(c.visit(e, std::span<const U64>{}));
    EXPECT_EQ(c.dependencies, (decltype(c.dependencies){
                                  {"needed", "a.so"}, {"needed", "b.so"}, {"needed", "a.so"}}));
    EXPECT_TRUE(c.imports.empty());
    EXPECT_EQ(c.counts.at(ImageFamily::Dependencies).expected_records, 3u);
    e.tag(3, 10, 11); // Last name must terminate inside DT_STRSZ.
    Capture partial;
    ASSERT_TRUE(partial.visit(e));
    EXPECT_EQ(partial.dependencies.size(), 2u);
    EXPECT_EQ(partial.counts.at(ImageFamily::Dependencies).status, ImageStatus::Malformed);
}

TEST(IndexImageFacts, SectionlessElfHasDynamicSymbolsImportsAndRelocatedInitializers) {
    Elf e;
    e.symbols();
    e.tag(0, 4, Elf::base + 0x5a0);
    e.put(0x5a0, 1);
    e.put(0x5a4, 3);
    e.tag(1, 5, Elf::base + 0x580);
    e.tag(2, 6, Elf::base + 0x500);
    e.tag(3, 10, 32);
    e.tag(4, 11, 24);
    e.tag(5, 7, Elf::base + 0x600);
    e.tag(6, 8, 48);
    e.tag(7, 9, 24);
    e.tag(8, 12, Elf::base + 0x250);
    e.tag(9, 25, Elf::base + 0x700);
    e.tag(10, 27, 8);
    e.put(0x600, Elf::base + 0x700, 8);
    e.put(0x608, 8, 8);
    e.put(0x610, Elf::base + 0x260, 8);
    e.put(0x618, Elf::base + 0x710, 8);
    e.put(0x620, (U64{1} << 32) | 7, 8);
    e.put(0x700, Elf::base + 0x270, 8);
    e.put(0x710, Elf::base + 0x280, 8);
    Capture c;
    ASSERT_TRUE(c.visit(e));
    EXPECT_TRUE(c.errors.empty());
    EXPECT_TRUE(c.hasRoot(ImageRootKind::Export, 0x240));
    EXPECT_TRUE(c.hasRoot(ImageRootKind::Initializer, 0x250));
    EXPECT_TRUE(c.hasRoot(ImageRootKind::Initializer, 0x260));
    EXPECT_FALSE(c.hasRoot(ImageRootKind::Initializer, 0x270));
    EXPECT_TRUE(c.used(ImageUseKind::Relocation, 0x700, 0x260));
    EXPECT_FALSE(c.used(ImageUseKind::DataSlot, 0x538, 0x240));
    EXPECT_FALSE(c.used(ImageUseKind::DataSlot, 0x610, 0x260));
    EXPECT_FALSE(c.used(ImageUseKind::DataSlot, 0x700, 0x270));
    EXPECT_FALSE(c.used(ImageUseKind::DataSlot, 0x710, 0x280));
    ASSERT_EQ(c.imports.size(), 2u);
    EXPECT_FALSE(c.imports[0].slot);
    EXPECT_EQ(c.imports[1].name, "outside");
    EXPECT_EQ(c.imports[1].slot, 0x710u);
    EXPECT_TRUE(c.imports[1].library.empty());
    EXPECT_FALSE(c.relocs.at(1).target_rva);
    EXPECT_EQ(c.counts.at(ImageFamily::GuardCf).status, ImageStatus::Unsupported);
}

TEST(IndexImageFacts, ElfBigEndianUsesLinkedSymbolsAndUnpacksRelativeBitmapSites) {
    Elf e(true);
    e.symbols();
    e.sh(1, 1, 0x200, 0x100);
    e.sh(2, 3, 0x580, 32);
    e.sh(3, 11, 0x500, 72, 24, 2);
    e.sh(4, 4, 0x600, 24, 24, 3);
    e.sh(5, 19, 0x620, 16, 8);
    e.sh(6, 14, 0x700, 8, 8);
    e.sh(7, 1, 0x708, 0x40);
    e.put(0x600, Elf::base + 0x700, 8);
    e.put(0x608, (U64{2} << 32) | 1, 8);
    e.put(0x610, 8, 8);
    e.put(0x620, Elf::base + 0x708, 8);
    e.put(0x628, 11, 8);
    e.put(0x708, Elf::base + 0x260, 8);
    e.put(0x710, Elf::base + 0x270, 8);
    e.put(0x720, Elf::base + 0x280, 8);
    Capture c;
    ASSERT_TRUE(c.visit(e));
    EXPECT_TRUE(c.hasRoot(ImageRootKind::Initializer, 0x248));
    EXPECT_EQ(c.counts.at(ImageFamily::Relocations).raw_records, 3u);
    ASSERT_EQ(c.relocs.size(), 4u);
    EXPECT_TRUE(c.relocs[1].packed_relative);
    EXPECT_EQ(c.relocs[2].source.file_offset, c.relocs[3].source.file_offset);
    EXPECT_NE(c.relocs[2].source.detail, c.relocs[3].source.detail);
    EXPECT_TRUE(c.used(ImageUseKind::Relocation, 0x720, 0x280));
}

TEST(IndexImageFacts, ElfPersonalityIsNotAnFdeOrLsdaAddress) {
    Elf e;
    e.sh(1, 3, 0x580, 32);
    e.put(62, 1, 2);
    e.str(0x581, ".eh_frame");
    e.sh(2, 1, 0x600, 24, 0, 0, 1);
    e.put(0x600, 20);
    e.b[0x608] = 1;
    e.str(0x609, "zP");
    e.b[0x60c] = 1;
    e.b[0x60d] = 0x78;
    e.b[0x60e] = 16;
    e.b[0x60f] = 5;
    e.b[0x610] = 0x1b;
    e.put(0x611, 0xfffffc2f);
    Capture c;
    ASSERT_TRUE(c.visit(e));
    EXPECT_TRUE(c.hasRoot(ImageRootKind::ExceptionHandler, 0x240));
    EXPECT_TRUE(c.used(ImageUseKind::ExceptionTable, 0x611, 0x240));
}

TEST(IndexImageFacts, RepeatedStringBudgetIsScopedAndReportsTheRefusedExtent) {
    Pe p;
    p.dir(1, 0x2000, 80);
    for (U64 i = 0; i < 3; ++i) {
        p.put(0x400 + 20 * i, 0x2100);
        p.put(0x40c + 20 * i, 0x2080);
        p.put(0x410 + 20 * i, 0x2100);
    }
    p.str(0x480, "alias.dll");
    for (U64 i = 0; i < 128; ++i)
        p.put(0x500 + i * 8, 0x2610, 8);
    p.str(0xa12, std::string(480, 'x'));
    p.put(0x920, Pe::base + 0x1030, 8);
    Capture c;
    ASSERT_TRUE(c.visit(p));
    const auto& status = c.counts.at(ImageFamily::Imports);
    EXPECT_EQ(status.status, ImageStatus::Budget);
    EXPECT_FALSE(status.expected_records);
    EXPECT_FALSE(status.affected_records);
    EXPECT_GT(c.imports.size(), 128u);
    EXPECT_EQ(c.dependencies.size(), 3u);
    EXPECT_EQ(c.counts.at(ImageFamily::Dependencies).status, ImageStatus::Complete);
    ASSERT_EQ(c.errors.size(), 1u);
    const auto& e = c.errors.front();
    ASSERT_TRUE(e.limit && e.observed && e.begin_rva && e.end_rva);
    EXPECT_GT(*e.observed, *e.limit);
    EXPECT_GT(*e.end_rva, *e.begin_rva);
    EXPECT_EQ(e.budget_unit, "bytes");
    EXPECT_TRUE(c.used(ImageUseKind::DataSlot, 0x2520, 0x1030));
}

TEST(IndexImageFacts, IncompleteLayoutDoesNotTurnUnknownTablesIntoAbsence) {
    Pe p;
    p.put(0x54, 112 + 8 * 10, 2);
    Capture pe;
    ASSERT_TRUE(pe.visit(p));
    EXPECT_EQ(pe.counts.at(ImageFamily::GuardCf).status, ImageStatus::Malformed);
    EXPECT_EQ(pe.counts.at(ImageFamily::Dependencies).status, ImageStatus::Malformed);
    EXPECT_FALSE(pe.tables.at(0).present);
    Elf e;
    e.put(40, 0x800, 8);
    e.put(58, 64, 2);
    e.put(0x820, 262145, 8);
    Capture elf;
    ASSERT_TRUE(elf.visit(e));
    EXPECT_EQ(elf.counts.at(ImageFamily::ExceptionHandlers).status, ImageStatus::Budget);
    EXPECT_EQ(elf.counts.at(ImageFamily::Dependencies).status, ImageStatus::Budget);
    EXPECT_FALSE(elf.counts.at(ImageFamily::Relocations).expected_records);
    ASSERT_FALSE(elf.errors.empty());
    EXPECT_EQ(elf.errors.front().observed, 262145u);
    EXPECT_EQ(elf.errors.front().limit, 262144u);
}

TEST(IndexImageFacts, UnsupportedElfRelocationNeverBecomesARawTarget) {
    Elf e;
    e.sh(1, 4, 0x600, 24, 24);
    e.sh(2, 1, 0x700, 16);
    e.put(0x600, Elf::base + 0x700, 8);
    e.put(0x608, 0x4321, 8);
    e.put(0x610, Elf::base + 0x230, 8);
    e.put(0x700, Elf::base + 0x240, 8);
    Capture c;
    ASSERT_TRUE(c.visit(e));
    ASSERT_EQ(c.relocs.size(), 1u);
    EXPECT_FALSE(c.relocs[0].target_rva);
    EXPECT_TRUE(c.uses.empty());
    const auto& coverage = c.counts.at(ImageFamily::Relocations);
    EXPECT_EQ(coverage.status, ImageStatus::Unsupported);
    EXPECT_EQ(coverage.affected_records, 1u);
}

TEST(IndexImageFacts, StopsImmediatelyOnSinkError) {
    struct Reject : Capture {
        Result<void> root(const ImageRoot&) override { return peelf::make_error("stop here"); }
    } c;
    auto result = c.visit(Pe{});
    ASSERT_FALSE(result);
    EXPECT_EQ(result.error().message, "stop here");
    EXPECT_TRUE(c.tables.empty());
    EXPECT_TRUE(c.counts.empty());
}
} // namespace
