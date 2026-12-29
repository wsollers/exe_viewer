#include <gtest/gtest.h>

#include <peelf/analysis/graphs/class_facts.hpp>
#include <peelf/images/common/image_layout.hpp>

#include <algorithm>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace peelf::index {
namespace {

// Original records in an in-memory file. The data starts at file offset zero,
// RVA 0x1000; the preferred VA, RVA and file offset are deliberately different.
class Fixture final : public detail::ImageBase {
  public:
    explicit Fixture(Format format, bool wide = true, std::size_t size = 0x1000)
        : bytes(size + 0x100), width(wide ? 8u : 4u) {
        format_ = format;
        kind_ = ImageKind::Executable;
        is_64_ = wide;
        image_base_ = wide ? 0x140000000ULL : 0x400000;
        arch_ = wide ? Architecture::X86_64 : Architecture::X86;
        sections_ = {{"code", code(), 0x100, size, 0x100, 0, true, false, true},
                     {"data", va(0), size, 0, size, 0, true}};
    }

    void rebase_to_live_base(std::uint64_t) override { FAIL() << "offline only"; }
    const std::vector<ElfRelocation>& elf_relocations() const noexcept override { return relocs; }
    const std::vector<PeBaseRelocationBlock>& pe_base_relocations() const noexcept override {
        return pe_relocs;
    }
    void big_endian() {
        arch_ = Architecture::PowerPC;
        endian_ = Endianness::Big;
    }
    void unsupported() { arch_ = Architecture::Unknown; }
    void alias_data(std::size_t count) {
        auto copy = sections_.back();
        for (std::size_t i = 0; i < count; ++i) {
            copy.virtual_address += copy.file_size;
            sections_.push_back(copy);
        }
    }
    std::uint64_t va(std::size_t off) const { return image_base_ + 0x1000 + off; }
    std::uint64_t code() const { return image_base_ + 0x100; }
    void u32(std::size_t off, std::uint32_t value) {
        detail::wr32_endian(bytes, off, value, endian_ == Endianness::Big);
    }
    void ptr(std::size_t off, std::uint64_t value) {
        if (is_64_)
            detail::wr64_endian(bytes, off, value, endian_ == Endianness::Big);
        else
            u32(off, static_cast<std::uint32_t>(value));
    }
    void fixup(std::size_t off) {
        const auto type = static_cast<std::uint16_t>(is_64_ ? 10 : 3);
        pe_relocs.front().entries.push_back({0x1000, type, static_cast<std::uint16_t>(off),
                                             static_cast<std::uint32_t>(0x1000 + off)});
    }
    void text(std::size_t off, std::string_view name) {
        std::ranges::copy(name, bytes.begin() + static_cast<std::ptrdiff_t>(off));
        bytes[off + name.size()] = 0;
    }
    void symbol(std::size_t off, std::string name, std::uint64_t size = 0) {
        symbols_.push_back({std::move(name), va(off), size, 1, 1, 2});
    }
    void function(std::string name, std::uint64_t address) {
        symbols_.push_back(
            {std::move(name), address, 0, 1, 2, static_cast<std::uint16_t>(address ? 1 : 0)});
    }
    void ref(std::size_t off, std::size_t target) {
        u32(off, static_cast<std::uint32_t>(is_64_ ? va(target) - image_base_ : va(target)));
    }
    void locator(std::size_t off, std::size_t td, std::size_t hierarchy, std::uint32_t offset = 0) {
        u32(off, is_64_ ? 1 : 0);
        u32(off + 4, offset);
        ref(off + 12, td);
        ref(off + 16, hierarchy);
        if (is_64_)
            ref(off + 20, off);
    }
    void base(std::size_t off, std::size_t td, std::uint32_t nested) {
        ref(off, td);
        u32(off + 4, nested);
        u32(off + 12, 0xffffffff);
    }
    void leaf(std::size_t off) {
        text(off + 2 * width, ".?AVLeaf@@");
        u32(off + 40, 1);
        ref(off + 44, off + 48);
        ref(off + 48, off + 56);
        base(off + 56, off, 0);
        locator(off + 80, off, off + 32);
        ptr(off + 104, va(off + 80));
        ptr(off + 104 + width, code());
    }
    void ti(std::size_t off, std::string name, std::uint64_t size) {
        symbol(off, "_ZTI" + name, size);
        ptr(off + width, va(off + 0x200));
        text(off + 0x200, name);
    }

    std::vector<std::uint8_t> bytes;
    std::size_t width;
    std::vector<ElfRelocation> relocs;
    std::vector<PeBaseRelocationBlock> pe_relocs{{0x1000, 0, {}}};
};

struct Capture final : ClassFactSink {
    std::vector<ClassFact> classes;
    std::vector<ClassBaseFact> bases;
    std::vector<VtableFact> tables;
    std::vector<VtableFact> unlisted;
    std::vector<VtableSlotFact> slots;
    std::vector<ClassFactLoss> losses;
    std::optional<ClassFactCounts> counts;
    std::optional<std::uint16_t> shape;
    bool reject_slot{};
    bool check_unlisted{};

    std::optional<std::uint16_t> primary_slots(std::string_view name) const override {
        return name == ".?AVLeaf@@" ? shape : std::nullopt;
    }

    Result<void> on_class(const ClassFact& item) override {
        classes.push_back(item);
        return {};
    }
    Result<void> on_base(const ClassBaseFact& item) override {
        bases.push_back(item);
        return {};
    }
    bool check_unlisted_tables() const override { return check_unlisted; }
    Result<void> on_unlisted_table(const VtableFact& item) override {
        unlisted.push_back(item);
        return {};
    }
    Result<void> on_vtable(const VtableFact& item) override {
        tables.push_back(item);
        return {};
    }
    Result<void> on_slot(const VtableSlotFact& item) override {
        slots.push_back(item);
        if (reject_slot)
            return make_error("stop on first slot");
        return {};
    }
    Result<void> on_loss(const ClassFactLoss& item) override {
        EXPECT_FALSE(item.reason.empty());
        EXPECT_FALSE(item.needed.empty());
        losses.push_back(item);
        return {};
    }
    Result<void> on_counts(const ClassFactCounts& item) override {
        EXPECT_FALSE(counts);
        EXPECT_EQ(item.classes, classes.size());
        EXPECT_EQ(item.bases, bases.size());
        EXPECT_EQ(item.vtables, tables.size());
        EXPECT_EQ(item.slots, slots.size());
        EXPECT_EQ(item.losses, losses.size());
        counts = item;
        return {};
    }
    bool lost(ClassFactFamily family, ClassLossKind kind) const {
        return std::ranges::any_of(
            losses, [&](const auto& loss) { return loss.family == family && loss.kind == kind; });
    }
    bool table_gap(std::uint64_t begin, std::uint64_t end, ClassLossKind kind) const {
        return std::ranges::any_of(losses, [&](const auto& loss) {
            return loss.family == ClassFactFamily::Vtable && loss.kind == kind && loss.scope &&
                   loss.scope->begin_rva == begin && loss.scope->end_rva == end;
        });
    }
};

TEST(IndexClassFacts, MsvcUsesDirectPreorderEdgesAndKeepsSecondaryAndFoldedSlots) {
    for (bool wide : {false, true}) {
        Fixture f(Format::PE, wide);
        const auto w = f.width;
        f.text(0x100 + 2 * w, ".?AVChild@@");
        f.text(0x140 + 2 * w, ".?AULeft@@");
        f.text(0x180 + 2 * w, ".?AVIndirect@@");
        f.text(0x1c0 + 2 * w, ".?AVRight@@");
        f.u32(0x228, 4);
        f.ref(0x22c, 0x240);
        for (std::size_t i = 0; i < 4; ++i)
            f.ref(0x240 + 4 * i, 0x280 + 32 * i);
        f.base(0x280, 0x100, 3);
        f.base(0x2a0, 0x140, 1);
        f.base(0x2c0, 0x180, 0);
        f.base(0x2e0, 0x1c0, 0);
        f.u32(0x2e8, 0xfffffffc);
        f.u32(0x2ec, 8);
        f.u32(0x2f0, 12);
        f.u32(0x2f4, wide ? 0x10u : 0u);
        f.locator(0x320, 0x100, 0x220);
        f.locator(0x340, 0x100, 0x220, 24);
        f.ptr(0x380, f.va(0x320));
        f.ptr(0x380 + w, f.code());
        f.ptr(0x380 + 2 * w, f.code());
        f.fixup(0x380 + w);
        f.fixup(0x380 + 2 * w);
        f.ptr(0x400, f.va(0x340));
        f.ptr(0x400 + w, f.code() + 8);
        Capture result;
        ASSERT_TRUE(visit_class_facts(f, f.bytes, result));
        ASSERT_TRUE(result.counts);
        ASSERT_EQ(result.classes.size(), 3u);
        EXPECT_EQ(result.classes[0].declared_base_count, 4u);
        ASSERT_EQ(result.bases.size(), 2u);
        EXPECT_EQ(result.bases[0].base_rva, 0x1140u);
        EXPECT_EQ(result.bases[0].object_offset, 0);
        EXPECT_EQ(result.bases[1].base_rva, 0x11c0u);
        EXPECT_EQ(result.bases[1].entry_index, 3u);
        EXPECT_EQ(result.bases[1].entry_rva, 0x124cu);
        EXPECT_EQ(result.bases[1].record.begin_rva, 0x12e0u);
        EXPECT_TRUE(result.bases[1].is_virtual);
        EXPECT_FALSE(result.bases[1].object_offset);
        EXPECT_EQ(result.bases[1].abi_offset, -4);
        EXPECT_EQ(result.bases[1].pdisp, 8);
        EXPECT_EQ(result.bases[1].vdisp, 12);
        ASSERT_EQ(result.tables.size(), 2u);
        EXPECT_EQ(result.tables[1].class_rva, 0x1100u);
        EXPECT_EQ(result.tables[1].locator_rva, 0x1340u);
        EXPECT_EQ(result.tables[1].offset_to_top, -24);
        EXPECT_EQ(result.tables[1].object_offset, 24);
        ASSERT_EQ(result.slots.size(), 3u);
        EXPECT_EQ(result.slots[0].target_rva, result.slots[1].target_rva);
        EXPECT_EQ(result.slots[1].slot_index, 1u);
        EXPECT_EQ(result.slots[2].target_rva, 0x108u);
        EXPECT_EQ(result.slots[2].slot_index, 0u);
        EXPECT_EQ(result.slots[2].record.end_rva, 0x1400 + 2 * w);
        Capture selected, none;
        const std::uint64_t points[]{0x1400 + w, 0x1400 + w, UINT64_MAX};
        ASSERT_TRUE(visit_class_facts(f, f.bytes, selected, std::span(points)));
        ASSERT_EQ(selected.tables.size(), 1u);
        EXPECT_EQ(selected.tables[0].object_offset, 24);
        EXPECT_EQ(selected.tables[0].symbol_rva, 0x1400 + w);
        ASSERT_EQ(selected.bases.size(), 2u);
        EXPECT_TRUE(selected.bases[1].is_virtual);
        EXPECT_FALSE(selected.bases[1].object_offset);
        EXPECT_EQ(selected.bases[1].vdisp, 12);
        ASSERT_EQ(selected.slots.size(), 1u);
        EXPECT_EQ(selected.slots[0].target_rva, 0x108u);
        EXPECT_TRUE(selected.lost(ClassFactFamily::Vtable, ClassLossKind::Malformed));
        ASSERT_TRUE(visit_class_facts(f, f.bytes, none, std::span<const std::uint64_t>{}));
        EXPECT_TRUE(none.tables.empty());
    }
}

TEST(IndexClassFacts, MsvcNestedAnonymousScopeKeepsTheLocatorAndRejectsInvalidBackReferences) {
    Fixture f(Format::PE);
    f.u32(0x208, 1);
    f.ref(0x20c, 0x220);
    f.ref(0x220, 0x240);
    f.base(0x240, 0x100, 0);
    f.locator(0x280, 0x100, 0x200);
    f.ptr(0x300, f.va(0x280));
    f.ptr(0x308, f.code());
    f.ptr(0x310, f.code() + 8);
    f.fixup(0x308);
    f.fixup(0x310);
    constexpr std::string_view name = ".?AUNested@?A0x1234abcd@1@";
    f.text(0x110, name);
    Capture result;
    ASSERT_TRUE(visit_class_facts(f, f.bytes, result));
    ASSERT_EQ(result.classes.size(), 1u);
    EXPECT_EQ(result.classes.front().raw_name, name);
    ASSERT_EQ(result.tables.size(), 1u);
    EXPECT_EQ(result.tables.front().locator_rva, 0x1280u);
    EXPECT_EQ(result.tables.front().class_rva, 0x1100u);
    ASSERT_EQ(result.slots.size(), 2u);
    EXPECT_EQ(result.slots[1].target_rva, 0x108u);

    for (auto invalid :
         {".?AUNested@?A0x1234abcg@1@", ".?AUNested@?A0x1234abc@1@", ".?AUNested@?A0x1234abcd@2@",
          ".?AUNested@More@?A0x1234abcd@1@", ".?AU@?A0x1234abcd@1@", ".?AU1@?A0x1234abcd@1@"}) {
        SCOPED_TRACE(invalid);
        f.text(0x110, invalid);
        Capture rejected;
        ASSERT_TRUE(visit_class_facts(f, f.bytes, rejected));
        EXPECT_TRUE(rejected.classes.empty());
        EXPECT_TRUE(rejected.tables.empty());
        EXPECT_TRUE(rejected.lost(ClassFactFamily::Vtable, ClassLossKind::Malformed));
    }
}

TEST(IndexClassFacts, MsvcAdjacentPublicsDoNotStealThePreviousLastSlotOrRequireRtti) {
    for (bool wide : {false, true}) {
        Fixture f(Format::PE, wide);
        const auto w = f.width;
        for (std::size_t i = 0; i < 4; ++i)
            f.ptr(i * w, f.code() + 8 * i);
        f.symbol(0, "alias");
        f.symbol(3 * w, "other_data");
        const std::uint64_t points[]{0x1000 + 2 * w, 0x1000, 0x1000};
        Capture full, selected, one;
        ASSERT_TRUE(visit_class_facts(f, f.bytes, full, std::nullopt, points));
        ASSERT_TRUE(visit_class_facts(f, f.bytes, selected, std::span(points)));
        for (const auto* result : {&full, &selected}) {
            ASSERT_EQ(result->tables.size(), 2u);
            EXPECT_EQ(result->tables[0].symbol_rva, 0x1000u);
            EXPECT_EQ(result->tables[0].header.begin_rva, 0x1000u);
            EXPECT_FALSE(result->tables[0].class_rva);
            EXPECT_FALSE(result->tables[0].locator_rva);
            EXPECT_FALSE(result->tables[0].offset_to_top);
            EXPECT_FALSE(result->tables[0].object_offset);
            EXPECT_FALSE(result->tables[0].cd_offset);
            ASSERT_EQ(result->slots.size(), 3u);
            EXPECT_EQ(result->slots[1].slot_index, 1u);
            EXPECT_EQ(result->slots[1].target_rva, 0x108u);
            EXPECT_EQ(result->slots[2].slot_index, 0u);
            EXPECT_EQ(result->slots[2].vtable_rva, points[0]);
            EXPECT_TRUE(result->table_gap(0x1000, points[0], ClassLossKind::Missing));
        }
        ASSERT_TRUE(visit_class_facts(f, f.bytes, one, std::span(points).last(1), points));
        EXPECT_EQ(one.tables.size(), 1u);
        EXPECT_EQ(one.slots.size(), 2u);
    }
}

TEST(IndexClassFacts, MsvcNativeFixupsSupportOnlyAContinuousPrefixNotAnExactEnd) {
    for (bool wide : {false, true}) {
        Fixture f(Format::PE, wide);
        f.leaf(0);
        const auto w = f.width;
        const auto start = 104 + w;
        const std::uint64_t points[]{0x1000 + start};
        for (std::size_t i = 1; i < 4; ++i)
            f.ptr(start + i * w, f.code() + 8 * i);
        f.fixup(start + 3 * w);
        f.fixup(start + w);
        f.fixup(start);
        f.symbol(start + 4 * w, "next_data");
        Capture full, selected;
        ASSERT_TRUE(visit_class_facts(f, f.bytes, full));
        ASSERT_TRUE(visit_class_facts(f, f.bytes, selected, std::span(points)));
        for (const auto* result : {&full, &selected}) {
            ASSERT_EQ(result->tables.size(), 1u);
            EXPECT_EQ(result->tables[0].class_rva, 0x1000u);
            ASSERT_EQ(result->slots.size(), 2u);
            EXPECT_EQ(result->slots[1].relocation_type, wide ? 10u : 3u);
            EXPECT_TRUE(result->table_gap(points[0], points[0] + 2 * w, ClassLossKind::Missing));
        }
    }
}

TEST(IndexClassFacts, MsvcSymbolExtentKeepsUnresolvedInteriorButNotAdjacentCodeWords) {
    Fixture f(Format::PE);
    f.leaf(0);
    f.symbol(112, "??_7Leaf@@6B@", 24);
    f.ptr(128, f.code() + 8);
    f.ptr(136, f.code() + 16);
    f.u32(84, 32);
    f.u32(88, 4);
    Capture full, selected;
    const std::uint64_t points[]{0x1070};
    ASSERT_TRUE(visit_class_facts(f, f.bytes, full));
    ASSERT_TRUE(visit_class_facts(f, f.bytes, selected, std::span(points)));
    for (const auto* result : {&full, &selected}) {
        ASSERT_EQ(result->tables.size(), 1u);
        EXPECT_EQ(result->tables[0].symbol_rva, 0x1070u);
        EXPECT_EQ(result->tables[0].locator_rva, 0x1050u);
        EXPECT_EQ(result->tables[0].offset_to_top, -32);
        EXPECT_EQ(result->tables[0].cd_offset, 4u);
        EXPECT_FALSE(result->tables[0].object_offset);
        ASSERT_EQ(result->slots.size(), 3u);
        EXPECT_FALSE(result->slots[1].target_rva);
        EXPECT_EQ(result->slots[2].target_rva, 0x108u);
        EXPECT_TRUE(result->lost(ClassFactFamily::Slot, ClassLossKind::Missing));
        EXPECT_FALSE(result->table_gap(0x1070, 0x1088, ClassLossKind::Missing));
    }
}

TEST(IndexClassFacts, CodeViewShapeExtendsOnlyTheMatchingPrimaryCallableRun) {
    Fixture f(Format::PE);
    f.leaf(0);
    f.ptr(120, f.code() + 8);
    f.ptr(128, f.code() + 16);
    const std::uint64_t points[]{0x1070};
    for (const auto offset : {0u, 8u}) {
        f.u32(84, offset);
        Capture selected;
        selected.shape = std::uint16_t{2};
        ASSERT_TRUE(visit_class_facts(f, f.bytes, selected, std::span(points)));
        EXPECT_EQ(selected.slots.size(), offset ? 1u : 2u);
    }
    f.u32(84, 0);
    f.ptr(120, f.va(80));
    Capture bad;
    bad.shape = std::uint16_t{3};
    ASSERT_TRUE(visit_class_facts(f, f.bytes, bad, std::span(points)));
    EXPECT_EQ(bad.slots.size(), 1u);
}

TEST(IndexClassFacts, MsvcOverlappingSymbolCannotSwallowLocatorAndBareCodeRunIsNotAnExtent) {
    Fixture f(Format::PE);
    f.leaf(0);
    f.symbol(112, "??_7Leaf@@6B@", 40);
    f.ptr(120, f.code() + 8);
    f.ptr(128, f.va(80));
    f.ptr(136, f.code() + 16);
    f.ptr(144, f.code() + 24);
    const std::uint64_t points[]{0x1070, 0x1088};
    Capture full, selected;
    ASSERT_TRUE(visit_class_facts(f, f.bytes, full));
    ASSERT_TRUE(visit_class_facts(f, f.bytes, selected, std::span(points)));
    for (const auto* result : {&full, &selected}) {
        ASSERT_EQ(result->tables.size(), 2u);
        ASSERT_EQ(result->slots.size(), 3u);
        EXPECT_EQ(result->slots[1].record.end_rva, 0x1080u);
        EXPECT_EQ(result->slots[2].vtable_rva, 0x1088u);
        EXPECT_EQ(result->slots[2].slot_index, 0u);
        EXPECT_TRUE(result->table_gap(0x1070, 0x1080, ClassLossKind::Ambiguous));
        EXPECT_TRUE(result->table_gap(0x1088, 0x1090, ClassLossKind::Missing));
    }
}

TEST(IndexClassFacts, UnlistedReceiverRequiresRelocatedCompleteHeaderAndCode) {
    Fixture f(Format::PE);
    for (std::size_t i = 0; i < 5; ++i) {
        f.leaf(i * 0x100);
        if (i != 1)
            f.fixup(i * 0x100 + 104);
        f.fixup(i * 0x100 + 112);
    }
    f.u32(80 + 4, 16);
    f.u32(0x200 + 80 + 8, 4); // Construction displacement.
    f.ptr(0x300 + 112, f.va(0));
    f.u32(0x400 + 80 + 20, 0); // Bad self reference.
    Capture result;
    result.check_unlisted = true;
    ASSERT_TRUE(visit_class_facts(f, f.bytes, result, std::span<const std::uint64_t>{}));
    EXPECT_TRUE(result.tables.empty());
    EXPECT_TRUE(result.slots.empty());
    ASSERT_EQ(result.unlisted.size(), 1u);
    EXPECT_EQ(result.unlisted.front().class_rva, 0x1000u);
    EXPECT_EQ(result.unlisted.front().object_offset, 16);
    EXPECT_EQ(result.unlisted.front().vtable_rva, 0x1070u);
}

TEST(IndexClassFacts, SelectedPublicStopsAtUnselectedLocatorWithoutPublishingItsOwner) {
    for (bool wide : {false, true}) {
        Fixture f(Format::PE, wide);
        const auto w = f.width;
        f.leaf(0x100);
        const auto header = 0x200;
        f.ptr(header, f.va(0x100 + 80));
        f.ptr(header + w, f.code());
        const auto first = header - 2 * w;
        f.ptr(first, f.code());
        f.ptr(first + w, f.code() + 8);
        const std::uint64_t points[]{0x1000 + first, 0x1000 + header + w};
        for (bool sized : {false, true}) {
            if (sized)
                f.symbol(first, "??_7First@@6B@", 3 * w);
            Capture selected;
            ASSERT_TRUE(
                visit_class_facts(f, f.bytes, selected, std::span(points).first(1), points));
            ASSERT_EQ(selected.tables.size(), 1u);
            EXPECT_TRUE(selected.classes.empty());
            ASSERT_EQ(selected.slots.size(), 2u);
            EXPECT_EQ(selected.slots.back().record.end_rva, 0x1000 + header);
            EXPECT_TRUE(
                selected.table_gap(points[0], 0x1000 + header,
                                   sized ? ClassLossKind::Ambiguous : ClassLossKind::Missing));
        }
    }
}

TEST(IndexClassFacts, NoDisplayCapsOnClassTableOrSlotCount) {
    constexpr std::size_t count = 4097;
    constexpr auto extra = count * 128;
    Fixture f(Format::PE, true, extra + 0x3000);
    for (std::size_t i = 0; i < count; ++i)
        f.leaf(i * 128);
    for (std::size_t i = 0; i < 65; ++i) {
        f.ptr(extra + i * 16, f.va(80));
        f.ptr(extra + i * 16 + 8, f.code());
    }
    for (std::size_t i = 1; i < 1025; ++i)
        f.ptr(extra + 64 * 16 + 8 + i * 8, f.code());
    f.symbol(extra + 64 * 16 + 8 + 1025 * 8, "next_data");
    Capture result;
    ASSERT_TRUE(visit_class_facts(f, f.bytes, result));
    ASSERT_TRUE(result.counts);
    EXPECT_EQ(result.classes.size(), count);
    EXPECT_EQ(result.tables.size(), count + 65);
    ASSERT_EQ(result.slots.size(), count + 65 + 1024);
    EXPECT_EQ(result.slots.back().slot_index, 1024u);
    EXPECT_FALSE(result.lost(ClassFactFamily::Image, ClassLossKind::Budget));
}

TEST(IndexClassFacts, ItaniumPreservesVmiOffsetsUnknownSlotsAndRelocationEvidence) {
    for (bool wide : {false, true}) {
        Fixture f(Format::ELF, wide);
        if (!wide)
            f.big_endian();
        const auto w = f.width;
        f.ti(0x100, "5Child", 6 * w + 8);
        f.ti(0x180, "4Left", 2 * w);
        f.ti(0x1c0, "5Right", 2 * w);
        f.u32(0x100 + 2 * w + 4, 2);
        f.ptr(0x108 + 2 * w, f.va(0x180));
        f.ptr(0x108 + 3 * w, 2);
        f.ptr(0x108 + 4 * w, f.va(0x1c0));
        f.ptr(0x108 + 5 * w, static_cast<std::uint64_t>(-24 * 256 + 3));
        f.symbol(0x400, "_ZTV5Child", 10 * w);
        f.ptr(0x400 + w, f.va(0x100));
        f.ptr(0x400 + 2 * w, f.code());
        f.ptr(0x400 + 3 * w, f.code() + 16);
        f.relocs.push_back({".rela", f.va(0x400 + 3 * w), 0, 7, 1, 0, true, "__cxa_pure_virtual"});
        f.ptr(0x400 + 4 * w, f.code());
        f.ptr(0x400 + 5 * w, static_cast<std::uint64_t>(-24));
        f.ptr(0x400 + 6 * w, f.va(0x100));
        f.ptr(0x400 + 7 * w, f.code() + 32);
        f.relocs.push_back({".rela",
                            f.va(0x400 + 9 * w),
                            0,
                            0,
                            wide ? 8u : 22u,
                            static_cast<std::int64_t>(f.code()),
                            true,
                            {}});
        f.ptr(0x400 + 10 * w, f.code() + 16);
        Capture result;
        ASSERT_TRUE(visit_class_facts(f, f.bytes, result));
        ASSERT_EQ(result.bases.size(), 2u);
        EXPECT_EQ(result.bases[1].abi_offset, -24);
        EXPECT_TRUE(result.bases[1].is_virtual);
        EXPECT_FALSE(result.bases[1].object_offset);
        ASSERT_EQ(result.tables.size(), 2u);
        EXPECT_EQ(result.tables[0].vtable_rva, 0x1400 + 2 * w);
        EXPECT_EQ(result.tables[1].symbol_rva, 0x1400u);
        EXPECT_EQ(result.tables[1].offset_to_top, -24);
        EXPECT_EQ(result.tables[1].object_offset, 24);
        ASSERT_EQ(result.slots.size(), 6u);
        EXPECT_EQ(result.slots[1].raw_value, f.code() + 16);
        EXPECT_EQ(result.slots[1].relocation_symbol, "__cxa_pure_virtual");
        EXPECT_FALSE(result.slots[1].target_rva);
        EXPECT_EQ(result.slots[2].slot_index, 2u);
        EXPECT_EQ(result.slots[3].target_rva, 0x120u);
        EXPECT_FALSE(result.slots[4].target_rva);
        EXPECT_EQ(result.slots[5].slot_index, 2u);
        EXPECT_EQ(result.slots[5].target_rva, 0x100u);
        EXPECT_TRUE(result.lost(ClassFactFamily::Slot, ClassLossKind::Missing));
        f.ptr(0x600 + w, f.va(0x100));
        f.ptr(0x600 + 2 * w, f.code());
        Capture selected;
        ASSERT_TRUE(visit_class_facts(f, f.bytes, selected, std::span<const std::uint64_t>{}));
        ASSERT_EQ(selected.tables.size(), 2u);
        EXPECT_EQ(selected.slots.size(), 6u);
    }
}

TEST(IndexClassFacts, RelocatedSiTypeWithoutSymbolsAndMissingRttiDoNotInventOwners) {
    Fixture f(Format::ELF);
    f.relocs.push_back(
        {".rela", f.va(0x100), 0, 1, 1, 16, true, "_ZTVN10__cxxabiv120__si_class_type_infoE"});
    f.ptr(0x108, f.va(0x200));
    f.text(0x200, "4Twig");
    f.ptr(0x110, f.va(0x140));
    f.relocs.push_back(
        {".rela", f.va(0x140), 0, 2, 1, 16, true, "_ZTVN10__cxxabiv117__class_type_infoE"});
    f.ptr(0x148, f.va(0x220));
    f.text(0x220, "4Root");
    f.ptr(0x308, f.va(0x100));
    f.ptr(0x310, f.code());
    f.symbol(0x400, "_ZTV4Twig", 24);
    f.ptr(0x410, f.code());
    f.ptr(0x510, f.code());
    f.ptr(0x518, f.code());
    Capture result;
    ASSERT_TRUE(visit_class_facts(f, f.bytes, result));
    ASSERT_EQ(result.bases.size(), 1u);
    EXPECT_EQ(result.bases[0].base_rva, 0x1140u);
    ASSERT_EQ(result.tables.size(), 2u);
    EXPECT_EQ(result.tables[0].class_rva, 0x1100u);
    EXPECT_FALSE(result.tables[1].class_rva);
    EXPECT_TRUE(result.lost(ClassFactFamily::Vtable, ClassLossKind::Missing));
}

TEST(IndexClassFacts, PreservesUnresolvedInteriorSlotsButNotConstructionOrOffsetWords) {
    Fixture f(Format::ELF);
    f.ti(0x100, "1A", 16);
    f.symbol(0x400, "_ZTV1A", 80);
    f.ptr(0x408, f.va(0x100));
    f.ptr(0x418, f.code());
    f.ptr(0x420, static_cast<std::uint64_t>(-16));
    f.ptr(0x428, static_cast<std::uint64_t>(-8));
    f.ptr(0x430, f.va(0x100));
    f.ptr(0x438, f.code());
    f.ptr(0x440, f.code() + 32);
    f.relocs.push_back({".rela", f.va(0x440), 0, 1, 99, 0, true, "unknown"});
    f.ptr(0x448, f.code());
    f.symbol(0x500, "_ZTC1A0_1B", 24);
    f.ptr(0x508, f.va(0x100));
    f.ptr(0x510, f.code());
    Capture result;
    ASSERT_TRUE(visit_class_facts(f, f.bytes, result));
    ASSERT_EQ(result.tables.size(), 2u);
    ASSERT_EQ(result.slots.size(), 5u);
    EXPECT_EQ(result.slots[0].slot_index, 0u);
    EXPECT_FALSE(result.slots[0].target_rva);
    EXPECT_EQ(result.slots[1].slot_index, 1u);
    EXPECT_EQ(result.slots[2].record.begin_rva, 0x1438u);
    EXPECT_FALSE(result.slots[3].target_rva);
    EXPECT_EQ(result.slots[3].relocation_type, 99u);
    EXPECT_EQ(result.slots[4].slot_index, 2u);
    EXPECT_TRUE(result.lost(ClassFactFamily::Slot, ClassLossKind::Unsupported));
    EXPECT_TRUE(result.lost(ClassFactFamily::Vtable, ClassLossKind::Unsupported));
}

TEST(IndexClassFacts, RepeatedAndUndefinedSymbolNamesCannotPickAnArbitraryTarget) {
    Fixture f(Format::ELF);
    f.ti(0x100, "1A", 16);
    f.symbol(0x400, "_ZTV1A", 48);
    f.ptr(0x408, f.va(0x100));
    f.ptr(0x410, f.code());
    f.function("external", f.code() + 4);
    f.function("external", 0);
    f.function("local", f.code() + 12);
    f.relocs.push_back({".rela", f.va(0x418), 0, 1, 1, 0, true, "external"});
    f.relocs.push_back({".rela", f.va(0x420), 0, 2, 1, 0, true, "ambiguous"});
    f.relocs.push_back(
        {".rela", f.va(0x420), 0, 0, 8, static_cast<std::int64_t>(f.code()), true, {}});
    f.relocs.push_back({".rela", f.va(0x428), 0, 4, 1, 4, true, "local"});
    Capture result;
    ASSERT_TRUE(visit_class_facts(f, f.bytes, result));
    ASSERT_EQ(result.slots.size(), 4u);
    EXPECT_FALSE(result.slots[1].target_rva);
    EXPECT_FALSE(result.slots[2].target_rva);
    EXPECT_EQ(result.slots[3].target_rva, 0x110u);
    EXPECT_TRUE(result.lost(ClassFactFamily::Slot, ClassLossKind::Ambiguous));
}

TEST(IndexClassFacts, UnboundedTableStopsAtRelocatedDataAndDoesNotGuessStrippedBases) {
    Fixture f(Format::ELF);
    f.ptr(0x100, f.va(0x700));
    f.ptr(0x108, f.va(0x200));
    f.text(0x200, "4Twig");
    f.ptr(0x110, f.va(0x140));
    f.ptr(0x140, f.va(0x700));
    f.ptr(0x148, f.va(0x220));
    f.text(0x220, "4Root");
    f.ptr(0x408, f.va(0x100));
    f.ptr(0x410, f.code());
    f.relocs.push_back(
        {".rela", f.va(0x418), 0, 0, 8, static_cast<std::int64_t>(f.va(0x600)), true, {}});
    f.ptr(0x420, f.code() + 16);
    Capture result;
    ASSERT_TRUE(visit_class_facts(f, f.bytes, result));
    EXPECT_TRUE(result.bases.empty());
    ASSERT_EQ(result.slots.size(), 1u);
    EXPECT_EQ(result.slots[0].target_rva, 0x100u);
    EXPECT_TRUE(result.lost(ClassFactFamily::Base, ClassLossKind::Missing));
    EXPECT_TRUE(result.lost(ClassFactFamily::Vtable, ClassLossKind::Missing));
}

TEST(IndexClassFacts, StandaloneDescriptorAndUnidentifiedVftableDoNotImplyOwnership) {
    Fixture f(Format::PE);
    f.symbol(0x100, "??_R0?AVTwig@@@8");
    f.text(0x110, ".?AVTwig@@");
    f.symbol(0x400, "??_7Twig@@6B@");
    f.ptr(0x400, f.code());
    Capture result;
    ASSERT_TRUE(visit_class_facts(f, f.bytes, result));
    ASSERT_EQ(result.classes.size(), 1u);
    EXPECT_EQ(result.classes[0].descriptor.begin_rva, 0x1100u);
    ASSERT_EQ(result.tables.size(), 1u);
    EXPECT_EQ(result.tables[0].symbol_rva, 0x1400u);
    EXPECT_FALSE(result.tables[0].class_rva);
    EXPECT_FALSE(result.tables[0].object_offset);
    ASSERT_EQ(result.slots.size(), 1u);
    EXPECT_EQ(result.slots[0].target_rva, 0x100u);
    EXPECT_TRUE(result.lost(ClassFactFamily::Vtable, ClassLossKind::Missing));
}

TEST(IndexClassFacts, CorruptAndCyclicRecordsAreNotEdges) {
    Fixture f(Format::ELF);
    f.ti(0x100, "1A", 24);
    f.ti(0x120, "1B", 24);
    f.ptr(0x110, f.va(0x120));
    f.ptr(0x130, f.va(0x100));
    f.ti(0x160, "1C", 40);
    f.u32(0x174, 0xffffffff);
    f.ptr(0x178, f.va(0x100));
    Capture result;
    ASSERT_TRUE(visit_class_facts(f, f.bytes, result));
    EXPECT_TRUE(result.bases.empty());
    EXPECT_TRUE(result.lost(ClassFactFamily::Base, ClassLossKind::Malformed));
    EXPECT_FALSE(result.lost(ClassFactFamily::Base, ClassLossKind::Budget));

    Fixture pe(Format::PE);
    pe.leaf(0);
    pe.u32(100, 17);
    Capture bad_self;
    ASSERT_TRUE(visit_class_facts(pe, pe.bytes, bad_self));
    EXPECT_TRUE(bad_self.tables.empty());
    EXPECT_TRUE(bad_self.lost(ClassFactFamily::Vtable, ClassLossKind::Malformed));
}

TEST(IndexClassFacts, MissingUnsupportedAndExcessWorkAreDistinctAndScoped) {
    Fixture f(Format::PE);
    Capture missing;
    ASSERT_TRUE(visit_class_facts(f, f.bytes, missing));
    EXPECT_TRUE(missing.lost(ClassFactFamily::Class, ClassLossKind::Missing));
    EXPECT_TRUE(missing.tables.empty());
    f.alias_data(32);
    Capture limited;
    ASSERT_TRUE(visit_class_facts(f, f.bytes, limited));
    ASSERT_EQ(limited.losses.size(), 1u);
    const auto& loss = limited.losses.front();
    ASSERT_EQ(loss.kind, ClassLossKind::Budget);
    ASSERT_TRUE(loss.scope);
    ASSERT_TRUE(loss.observed);
    ASSERT_TRUE(loss.limit);
    EXPECT_GT(*loss.observed, *loss.limit);
    f.unsupported();
    Capture unsupported;
    ASSERT_TRUE(visit_class_facts(f, f.bytes, unsupported));
    EXPECT_TRUE(unsupported.lost(ClassFactFamily::Image, ClassLossKind::Unsupported));
}

TEST(IndexClassFacts, StopsOnFirstSinkErrorWithoutFinalCounts) {
    Fixture f(Format::PE);
    f.leaf(0);
    f.leaf(128);
    Capture capture;
    capture.reject_slot = true;
    const auto result = visit_class_facts(f, f.bytes, capture);
    ASSERT_FALSE(result);
    EXPECT_EQ(result.error().message, "stop on first slot");
    EXPECT_EQ(capture.slots.size(), 1u);
    EXPECT_EQ(capture.tables.size(), 1u);
    EXPECT_FALSE(capture.counts);
}

} // namespace
} // namespace peelf::index
