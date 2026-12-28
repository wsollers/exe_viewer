// SPDX-License-Identifier: BSD-2-Clause
#include <peelf/analysis/graphs/transfers.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <limits>
#include <stdexcept>
#include <utility>
#include <vector>

namespace {
using peelf::Architecture;
using peelf::Endianness;
using peelf::index::CodeAddressUse;
using peelf::index::decode_jump_stub;
using peelf::index::Extent;
using peelf::index::scan_function_transfers;
using peelf::index::scan_transfers;
using peelf::index::Transfer;
using Bytes = std::vector<std::uint8_t>;
using Address = std::uint64_t;

class Image final : public peelf::IBinaryImage {
  public:
    Image(Architecture arch, Address size, Address base = 0, Endianness endian = Endianness::Little)
        : arch_(arch), base_(base), endian_(endian) {
        code.push_back({.name = ".text",
                        .virtual_address = base + 0x1000,
                        .virtual_size = size,
                        .file_size = size,
                        .executable = true});
    }
    peelf::Format format() const noexcept override { return peelf::Format::ELF; }
    peelf::ImageKind kind() const noexcept override { return peelf::ImageKind::Executable; }
    Architecture architecture() const noexcept override { return arch_; }
    Endianness endianness() const noexcept override { return endian_; }
    bool is_64bit() const noexcept override {
        return arch_ == Architecture::X86_64 || arch_ == Architecture::ARM64 ||
               arch_ == Architecture::MIPS64 || arch_ == Architecture::PowerPC64 ||
               arch_ == Architecture::RISCV64;
    }
    Address image_base() const noexcept override { return base_; }
    Address entry_point() const noexcept override { return base_ + 0x1000; }
    const std::vector<peelf::Section>& sections() const noexcept override { return code; }
    const std::vector<peelf::ElfSymbol>& elf_symbols() const noexcept override { return markers; }
    const std::vector<peelf::Segment>& segments() const noexcept override { return loads; }
    const std::vector<peelf::Symbol>& symbols() const noexcept override { return symbols_; }
    const std::vector<peelf::ImportEntry>& imports() const noexcept override { return imports_; }
    const std::vector<peelf::ExportEntry>& exports() const noexcept override { return exports_; }
    std::optional<Address> file_offset_to_virtual_address(Address) const noexcept override {
        return {};
    }
    std::optional<Address> virtual_address_to_file_offset(Address) const noexcept override {
        return {};
    }
    std::vector<peelf::Section> code;
    std::vector<peelf::Segment> loads;
    std::vector<peelf::ElfSymbol> markers;

  private:
    Architecture arch_;
    Address base_;
    Endianness endian_;
    std::vector<peelf::Symbol> symbols_;
    std::vector<peelf::ImportEntry> imports_;
    std::vector<peelf::ExportEntry> exports_;
};

struct Gap {
    Address start, end;
    std::string reason;
    bool operator==(const Gap&) const = default;
};

struct Capture {
    std::vector<Transfer> rows;
    std::vector<CodeAddressUse> uses;
    std::vector<Gap> gaps;
    std::vector<std::pair<Address, Address>> processed;

    auto scan(const Image& image, const Bytes& bytes, std::span<const Extent> ranges = {},
              decltype(&scan_transfers) scanner = scan_transfers) {
        return scanner(
            image, bytes, ranges, [&](const Transfer& row) { rows.push_back(row); },
            [&](Address start, Address end, std::string_view reason) {
                gaps.push_back({start, end, std::string(reason)});
            },
            [&](Address start, Address end) { processed.emplace_back(start, end); },
            [&](const CodeAddressUse& use) { uses.push_back(use); });
    }

    auto functions(const Image& image, const Bytes& bytes, std::span<const Extent> ranges) {
        return scan(image, bytes, ranges, scan_function_transfers);
    }
};

TEST(IndexTransfers, X64RelativeCallsSlotsAndTailEvidence) {
    const Bytes bytes{
        0xe8, 0x1b, 0,    0,    0,         // call 0x1020
        0xff, 0xd0,                        // call rax
        0xff, 0x15, 0x20, 0,    0,   0,    // call [rip+0x20]
        0xff, 0x24, 0xc5, 0x10, 0,   0, 0, // jmp [rax*8+0x10]
        0x75, 0x0a,                        // jne 0x1020
        0xeb, 0x08,                        // jmp 0x1020
        0xeb, 0xe6,                        // jmp 0x1000
        0xff, 0xe0,                        // jmp rax
        0xc2, 8,    0,    0x90, 0xc3       // ret 8; nop; ret
    };
    const Image image(Architecture::X86_64, bytes.size(), 0x14000'0000ULL);
    const std::array bodies{Extent{0x1000, 0x1020}, Extent{0x1020, 0x1021}};
    Capture c;
    const auto result = c.scan(image, bytes, bodies);
    ASSERT_TRUE(result);
    EXPECT_EQ(result->processed, bytes.size());
    EXPECT_EQ(result->unread, 0u);
    EXPECT_EQ(result->instructions, 11u);
    EXPECT_TRUE(c.gaps.empty());
    ASSERT_EQ(c.rows.size(), 10u);
    EXPECT_TRUE(c.uses.empty());
    EXPECT_EQ(c.rows[0].site, 0x1000u);
    EXPECT_EQ(c.rows[0].instruction_size, 5u);
    EXPECT_EQ(c.rows[0].kind, "direct_call");
    EXPECT_EQ(c.rows[0].target, 0x1020u);
    EXPECT_EQ(c.rows[0].mnemonic, "call");
    EXPECT_FALSE(c.rows[0].displacement);
    EXPECT_FALSE(c.rows[0].slot);
    EXPECT_EQ(c.rows[1].kind, "indirect_call");
    EXPECT_EQ(c.rows[1].resolution, "register");
    EXPECT_EQ(c.rows[1].base_register, "rax");
    EXPECT_FALSE(c.rows[1].displacement);
    EXPECT_EQ(c.rows[2].kind, "indirect_call");
    EXPECT_EQ(c.rows[2].instruction_size, 6u);
    EXPECT_EQ(c.rows[2].resolution, "memory");
    EXPECT_EQ(c.rows[2].base_register, "rip");
    EXPECT_EQ(c.rows[2].displacement, 0x20);
    EXPECT_EQ(c.rows[2].slot, 0x102du);
    EXPECT_EQ(c.rows[3].kind, "dispatch");
    EXPECT_EQ(c.rows[3].resolution, "indexed_memory");
    EXPECT_EQ(c.rows[3].index_register, "rax");
    EXPECT_FALSE(c.rows[3].slot);
    EXPECT_EQ(c.rows[4].kind, "conditional_jump");
    EXPECT_EQ(c.rows[4].target, 0x1020u);
    EXPECT_EQ(c.rows[5].site, 0x1016u);
    EXPECT_EQ(c.rows[5].kind, "tail_candidate");
    EXPECT_EQ(c.rows[6].kind, "intra_body_jump");
    EXPECT_EQ(c.rows[6].target, 0x1000u);
    EXPECT_EQ(c.rows[7].kind, "dispatch");
    EXPECT_EQ(c.rows[8].kind, "return");
    EXPECT_EQ(c.rows[9].kind, "return");
    for (const auto i : {1u, 2u, 3u, 7u, 8u, 9u})
        EXPECT_FALSE(c.rows[i].target);
}

TEST(IndexTransfers, X86HighAddressesLoopsAndFarTransfers) {
    const Bytes bytes{
        0xe8, 0xfb, 0xff, 0xff, 0xff,          // call self
        0xff, 0x15, 0x40, 0x10, 0x40, 0x80,    // call dword ptr [0x80401040]
        0xe2, 0xfe,                            // loop self
        0x9a, 0x34, 0x12, 0,    0,    8,    0, // lcall 8:0x1234
        0xea, 0x34, 0x12, 0,    0,    8,    0, // ljmp 8:0x1234
        0xcb                                   // retf
    };
    const Image image(Architecture::X86, bytes.size(), 0x8040'0000);
    Capture c;
    ASSERT_TRUE(c.scan(image, bytes));
    ASSERT_EQ(c.rows.size(), 6u);
    EXPECT_EQ(c.rows[0].kind, "direct_call");
    EXPECT_EQ(c.rows[0].target, 0x1000u);
    EXPECT_EQ(c.rows[1].kind, "indirect_call");
    EXPECT_FALSE(c.rows[1].target);
    EXPECT_EQ(c.rows[1].slot, 0x1040u);
    EXPECT_TRUE(c.rows[1].base_register.empty());
    EXPECT_EQ(c.rows[2].kind, "conditional_jump");
    EXPECT_EQ(c.rows[2].target, 0x100bu);
    EXPECT_EQ(c.rows[3].kind, "direct_call");
    EXPECT_EQ(c.rows[4].kind, "unknown_jump");
    for (const auto i : {3u, 4u}) {
        EXPECT_EQ(c.rows[i].resolution, "segmented");
        EXPECT_FALSE(c.rows[i].target);
    }
    EXPECT_EQ(c.rows[5].kind, "return");
}

TEST(IndexTransfers, AddressUsesAreMaterializedOperandsNotCallees) {
    const Bytes bytes{
        0x48, 0x8d, 5,    0xf9, 0xff, 0xff, 0xff,          // lea rax,[rip-7]
        0x49, 0xb9, 0x20, 0x10, 0,    0x40, 1,    0, 0, 0, // movabs r9,0x140001020
        0x41, 0xff, 0xd1,                                  // call r9
        0xe8, 0,    0,    0,    0,                         // call next
        0xeb, 0                                            // jmp next
    };
    Capture c;
    const auto result = c.scan(Image(Architecture::X86_64, bytes.size(), 0x14000'0000ULL), bytes);
    ASSERT_TRUE(result);
    EXPECT_EQ(result->processed, bytes.size());
    ASSERT_EQ(c.uses.size(), 2u);
    EXPECT_EQ(c.uses[0].site, 0x1000u);
    EXPECT_EQ(c.uses[0].target, 0x1000u);
    EXPECT_EQ(c.uses[0].kind, "lea");
    EXPECT_EQ(c.uses[1].site, 0x1007u);
    EXPECT_EQ(c.uses[1].target, 0x1020u);
    EXPECT_EQ(c.uses[1].kind, "mov_immediate");
    ASSERT_EQ(c.rows.size(), 3u);
    EXPECT_EQ(c.rows[0].kind, "indirect_call");
    EXPECT_FALSE(c.rows[0].target);
    EXPECT_FALSE(c.rows[0].loaded_slot);
}

TEST(IndexTransfers, X86AddressUsesRespectWidthAndImageBase) {
    const Bytes bytes{
        0x8d, 5,    0x10, 0x10, 0x40, 0x80,       // lea eax,[0x80401010]
        0xb8, 0,    0,    0x40, 0x80,             // mov eax,0x80400000
        0xc7, 4,    0x24, 0x20, 0x10, 0x40, 0x80, // mov dword ptr [esp],0x80401020
        0x66, 0xb8, 0,    0x10,                   // mov ax,0x1000
        0xb8, 0xff, 0xff, 0x3f, 0x80              // mov eax,0x803fffff
    };
    Capture c;
    ASSERT_TRUE(c.scan(Image(Architecture::X86, bytes.size(), 0x8040'0000), bytes));
    ASSERT_EQ(c.uses.size(), 3u);
    EXPECT_EQ(c.uses[0].target, 0x1010u);
    EXPECT_EQ(c.uses[1].site, 0x1006u);
    EXPECT_EQ(c.uses[1].target, 0u);
    EXPECT_EQ(c.uses[2].target, 0x1020u);
    EXPECT_TRUE(c.rows.empty());
}

TEST(IndexTransfers, AddressUsesExcludeNarrowDynamicAndUnrepresentableSources) {
    const Bytes bytes{
        0x8d, 5,    0,    0,    0,    0,            // lea eax,[rip]
        0x48, 0x8d, 0x41, 0x10,                     // lea rax,[rcx+16]
        0x48, 0x8d, 4,    0xc5, 0,    0x10, 0,   0, // lea rax,[rax*8+0x1000]
        0xb8, 0,    0x10, 0,    0,                  // mov eax,0x1000
        0x48, 0xc7, 0xc0, 0,    0x10, 0,    0,      // mov rax,sign-extended imm32
        0x48, 0x8b, 5,    0,    0,    0,    0,      // mov rax,[rip]
        0x48, 0x8d, 5,    0,    0xe0, 0xff, 0xff    // lea rax,[rip-0x2000]
    };
    Capture c;
    ASSERT_TRUE(c.scan(Image(Architecture::X86_64, bytes.size()), bytes));
    EXPECT_TRUE(c.uses.empty());
    EXPECT_TRUE(c.gaps.empty());

    const Bytes overflow{0x48, 0x8d, 5, 1, 0, 0, 0};
    const Address base = std::numeric_limits<Address>::max() - 0x1007;
    ASSERT_TRUE(c.scan(Image(Architecture::X86_64, overflow.size(), base), overflow));
    EXPECT_TRUE(c.uses.empty());
}

TEST(IndexTransfers, RegisterCallKeepsAdjacentLoadSourceSeparateFromItsOperand) {
    const Bytes bytes{
        0x4c, 0x8b, 0x1d, 0x39, 0,    0,    0,    // mov r11,[rip+0x39]
        0x41, 0xff, 0xd3,                         // call r11
        0x48, 0x8b, 5,    0xef, 0xef, 0xff, 0xff, // mov rax,[rip-0x1011]
        0xff, 0xd0,                               // call rax
        0xff, 0xd0                                // call rax again
    };
    const std::array bodies{Extent{0x1000, 0x100a}, Extent{0x100a, 0x1015}};
    Capture c;
    ASSERT_TRUE(c.scan(Image(Architecture::X86_64, bytes.size(), 0x14000'0000ULL), bytes, bodies));
    ASSERT_EQ(c.rows.size(), 3u);
    EXPECT_TRUE(c.uses.empty());
    EXPECT_EQ(c.rows[0].site + c.rows[0].instruction_size, 0x100au);
    EXPECT_EQ(c.rows[0].base_register, "r11");
    EXPECT_EQ(c.rows[0].loaded_slot, 0x1040u);
    EXPECT_EQ(c.rows[1].loaded_slot, 0u);
    EXPECT_FALSE(c.rows[2].loaded_slot);
    for (const auto& row : c.rows) {
        EXPECT_EQ(row.kind, "indirect_call");
        EXPECT_EQ(row.resolution, "register");
        EXPECT_FALSE(row.slot);
        EXPECT_FALSE(row.target);
    }
}

TEST(IndexTransfers, RegisterLoadEvidenceRequiresOneUnambiguousAdjacentPair) {
    const auto check = [](Bytes prefix, std::vector<Extent> bodies = {}) {
        prefix.insert(prefix.end(), {0xff, 0xd0}); // call rax
        Capture c;
        ASSERT_TRUE(c.scan(Image(Architecture::X86_64, prefix.size()), prefix, bodies));
        ASSERT_FALSE(c.rows.empty());
        EXPECT_EQ(c.rows.back().kind, "indirect_call");
        for (const auto& row : c.rows)
            EXPECT_FALSE(row.loaded_slot);
    };
    check({0x48, 0x8b, 0x0d, 0, 0, 0, 0});          // mov rcx,[rip]
    check({0x8b, 5, 0, 0, 0, 0});                   // mov eax,[rip]
    check({0x64, 0x48, 0x8b, 5, 0, 0, 0, 0});       // mov rax,fs:[rip]
    check({0x48, 0x8b, 5, 0, 0xe0, 0xff, 0xff});    // mov rax,[rip-0x2000]
    check({0x48, 0x8b, 5, 0, 0, 0, 0, 0x06});       // undecodable
    check({0x48, 0x8b, 5, 0, 0, 0, 0, 0x90});       // nop
    check({0x48, 0x8b, 5, 0, 0, 0, 0, 0x31, 0xc0}); // xor eax,eax
    check({0x48, 0x8b, 5, 0, 0, 0, 0, 0xeb, 0});    // jmp next
    check({0x48, 0x8b, 5, 0, 0, 0, 0, 0xff, 0xe0}); // jmp rax
    check({0x48, 0x8b, 5, 0, 0, 0, 0, 0xff, 0x10}); // call [rax]
    check({0x48, 0x8b, 5, 0, 0, 0, 0}, {{0x1007, 0x1009}});
    check({0x48, 0x8b, 5, 0, 0, 0, 0}, {{0x1000, 0x1009}, {0x1002, 0x1008}});
}

TEST(IndexTransfers, RegisterLoadEvidenceStopsAtImageEntryAndSectionBoundaries) {
    const Bytes bytes{0x48, 0x8b, 5, 0, 0, 0, 0, 0xff, 0xd0};
    Image entry(Architecture::X86_64, bytes.size());
    entry.code[0].virtual_address = entry.entry_point() - 7;
    Image split(Architecture::X86_64, 7);
    split.code.push_back({.name = ".next",
                          .virtual_address = 0x1007,
                          .file_offset = 7,
                          .file_size = 2,
                          .executable = true});
    for (const auto* image : {&entry, &split}) {
        Capture c;
        ASSERT_TRUE(c.scan(*image, bytes));
        ASSERT_EQ(c.rows.size(), 1u);
        EXPECT_FALSE(c.rows[0].loaded_slot);
    }
}

TEST(IndexTransfers, X64OperandFactsNeverDereferenceSlotsOrRegisters) {
    const Bytes bytes{
        0xff, 0x25, 0xfa, 0xff, 0xff, 0xff,   // jmp [rip-6]
        0xff, 0x54, 0xc8, 0xf0,               // call [rax+rcx*8-16]
        0xff, 0x20,                           // jmp [rax]
        0xff, 0xe1,                           // jmp rcx
        0x64, 0xff, 0x15, 0,    0,    0,    0 // call fs:[rip]
    };
    Capture c;
    ASSERT_TRUE(c.scan(Image(Architecture::X86_64, bytes.size(), 0x14000'0000ULL), bytes));
    ASSERT_EQ(c.rows.size(), 5u);
    EXPECT_EQ(c.rows[0].slot, 0x1000u);
    EXPECT_EQ(c.rows[0].displacement, -6);
    EXPECT_EQ(c.rows[0].base_register, "rip");
    EXPECT_EQ(c.rows[1].base_register, "rax");
    EXPECT_EQ(c.rows[1].index_register, "rcx");
    EXPECT_EQ(c.rows[1].displacement, -16);
    EXPECT_EQ(c.rows[2].base_register, "rax");
    EXPECT_TRUE(c.rows[2].index_register.empty());
    EXPECT_EQ(c.rows[2].displacement, 0);
    EXPECT_EQ(c.rows[3].base_register, "rcx");
    EXPECT_FALSE(c.rows[3].displacement);
    for (const auto& row : c.rows) {
        EXPECT_FALSE(row.target);
        if (row.site != 0x1000u)
            EXPECT_FALSE(row.slot);
    }
}

TEST(IndexTransfers, RipSlotArithmeticRejectsWrapAndBelowBaseButKeepsZeroRva) {
    const auto check = [](Address base, const Bytes& bytes, std::optional<Address> slot) {
        Capture c;
        ASSERT_TRUE(c.scan(Image(Architecture::X86_64, bytes.size(), base), bytes));
        ASSERT_EQ(c.rows.size(), 1u);
        EXPECT_EQ(c.rows[0].slot, slot);
        EXPECT_TRUE(c.rows[0].displacement);
        EXPECT_FALSE(c.rows[0].target);
    };
    check(0, {0xff, 0x15, 0, 0xe0, 0xff, 0xff}, {});
    check(0x20000, {0xff, 0x15, 0, 0xe0, 0xff, 0xff}, {});
    check(0x20000, {0xff, 0x15, 0xfa, 0xef, 0xff, 0xff}, 0u);
    check(std::numeric_limits<Address>::max() - 0x1007, {0xff, 0x25, 2, 0, 0, 0}, {});
}

TEST(IndexTransfers, IndirectTailsNeedCleanUniqueBodyEnds) {
    const auto check = [](const Bytes& bytes, const std::vector<Extent>& bodies,
                          std::string_view kind, std::string_view resolution) {
        Capture c;
        ASSERT_TRUE(c.scan(Image(Architecture::X86_64, bytes.size()), bytes, bodies));
        ASSERT_EQ(c.rows.size(), 1u);
        EXPECT_EQ(c.rows[0].kind, kind);
        EXPECT_EQ(c.rows[0].resolution, resolution);
        EXPECT_FALSE(c.rows[0].target);
    };
    check({0xff, 0xe0}, {{0x1000, 0x1002}}, "indirect_tail_candidate", "register");
    check({0xff, 0x25, 0, 0, 0, 0}, {{0x1000, 0x1006}}, "indirect_tail_candidate", "memory");
    check({0xff, 0x24, 0xc5, 0x10, 0, 0, 0}, {{0x1000, 0x1007}}, "dispatch", "indexed_memory");
    // movsxd rax,[rdx+rax*4]; add rax,rdx; jmp rax
    check({0x48, 0x63, 4, 0x82, 0x48, 1, 0xd0, 0xff, 0xe0}, {{0x1000, 0x1009}}, "dispatch",
          "register");
    check({0xff, 0xe0, 0x90}, {{0x1000, 0x1003}}, "dispatch", "register");
    check({0xff, 0xe0}, {{0x1000, 0x1002}, {0x1001, 0x1002}}, "dispatch", "register");
    check({0x06, 0xff, 0xe0}, {{0x1000, 0x1003}}, "dispatch", "register");
    check({0xff, 0xe0}, {}, "dispatch", "register");
}

TEST(IndexTransfers, NestedRangesAndStraddlingInstructionsDoNotProveTails) {
    const Bytes bytes{0xeb, 0x0e}; // jmp 0x1010
    const Image image(Architecture::X86_64, bytes.size());
    const auto check = [&](std::vector<Extent> bodies, std::string_view why) {
        Capture c;
        ASSERT_TRUE(c.scan(image, bytes, bodies));
        ASSERT_EQ(c.rows.size(), 1u);
        EXPECT_EQ(c.rows[0].kind, "unknown_jump");
        EXPECT_EQ(c.rows[0].target, 0x1010u);
        EXPECT_EQ(c.rows[0].resolution, why);
    };
    check({}, "unowned");
    check({{0x1000, 0x1001}, {0x1010, 0x1011}}, "unowned");
    check({{0x1000, 0x1002}, {0x1001, 0x1002}, {0x1010, 0x1011}}, "ambiguous_ownership");
    check({{0x1000, 0x1002}, {0x1004, 0x1014}, {0x1006, 0x1007}, {0x1010, 0x1011}},
          "ambiguous_ownership");
    check({{0x1000, 0x1002}, {0x100c, 0x1014}}, "other_body_interior");
}

TEST(IndexTransfers, UnrepresentableTargetDoesNotWrapIntoAnRva) {
    const Bytes bytes{0xe8, 0xfb, 0xdf, 0xff, 0xff}; // call $-0x2000
    for (const Address base : {0u, 0x10000u}) {
        Capture c;
        ASSERT_TRUE(c.scan(Image(Architecture::X86_64, bytes.size(), base), bytes));
        ASSERT_EQ(c.rows.size(), 1u);
        EXPECT_EQ(c.rows[0].kind, "direct_call");
        EXPECT_FALSE(c.rows[0].target);
        EXPECT_EQ(c.rows[0].resolution, base ? "below_image_base" : "target_overflow");
    }
}

TEST(IndexTransfers, DecodeRecoveryAndMissingBytesAreAccountedOnce) {
    const Bytes bytes{0x06, 0x06, 0xc3, 0x0f};
    Image image(Architecture::X86_64, 6);
    image.code[0].file_size = 5;
    Capture c;
    const auto result = c.scan(image, bytes);
    ASSERT_TRUE(result);
    EXPECT_EQ(result->processed, 1u);
    EXPECT_EQ(result->instructions, 1u);
    EXPECT_EQ(result->unread, 5u);
    ASSERT_EQ(c.rows.size(), 1u);
    EXPECT_EQ(c.rows[0].site, 0x1002u);
    const std::vector<Gap> gaps{{0x1000, 0x1002, "undecodable"},
                                {0x1003, 0x1004, "undecodable"},
                                {0x1004, 0x1005, "truncated"},
                                {0x1005, 0x1006, "not_file_backed"}};
    EXPECT_EQ(c.gaps, gaps);
}

TEST(IndexTransfers, ProcessedRangesCoalesceAdjacentCodeButNotRecoveryGaps) {
    const Bytes bytes{0x90, 0xc3, 0x06, 0x06, 0x90, 0xc3, 0x90, 0x90, 0x90};
    Image image(Architecture::X86_64, 6, 0x400000);
    image.code.push_back({.name = ".adjacent",
                          .virtual_address = 0x401006,
                          .file_offset = 6,
                          .file_size = 2,
                          .executable = true});
    image.code.push_back({.name = ".separate",
                          .virtual_address = 0x40100a,
                          .file_offset = 8,
                          .file_size = 1,
                          .executable = true});
    Capture c;
    const auto result = c.scan(image, bytes);
    ASSERT_TRUE(result);
    EXPECT_EQ(result->processed, 7u);
    const std::vector<std::pair<Address, Address>> decoded{
        {0x1000, 0x1002}, {0x1004, 0x1008}, {0x100a, 0x100b}};
    EXPECT_EQ(c.processed, decoded);
    const std::vector<Gap> gaps{{0x1002, 0x1004, "undecodable"}};
    EXPECT_EQ(c.gaps, gaps);
}

TEST(IndexTransfers, SweepsOverlapsWithoutDuplicateSitesOrRawPadding) {
    const Bytes bytes(8, 0xc3);
    Image image(Architecture::X86_64, 4);
    image.code[0].virtual_size = 3;
    image.code.push_back({.name = "overlap",
                          .virtual_address = 0x1001,
                          .virtual_size = 1,
                          .file_offset = 4,
                          .file_size = 1,
                          .executable = true});
    image.code.push_back({.name = "data",
                          .virtual_address = 0x2000,
                          .virtual_size = 1,
                          .file_offset = 5,
                          .file_size = 1});
    image.code.push_back({.name = "other",
                          .virtual_address = 0x3000,
                          .file_offset = 6,
                          .file_size = 1,
                          .executable = true});
    image.code.push_back({.name = "bad_offset",
                          .virtual_address = 0x4000,
                          .file_offset = std::numeric_limits<Address>::max(),
                          .file_size = 2,
                          .executable = true});
    Capture c;
    const auto result = c.scan(image, bytes);
    ASSERT_TRUE(result);
    EXPECT_EQ(result->processed, 3u);
    EXPECT_EQ(result->unread, 3u);
    ASSERT_EQ(c.rows.size(), 3u);
    EXPECT_EQ(c.rows[0].site, 0x1000u);
    EXPECT_EQ(c.rows[1].site, 0x1002u);
    EXPECT_EQ(c.rows[2].site, 0x3000u);
    const std::vector<Gap> gaps{{0x1001, 0x1002, "overlapping_sections"},
                                {0x4000, 0x4002, "truncated"}};
    EXPECT_EQ(c.gaps, gaps);
}

TEST(IndexTransfers, ExecutableLoadsReportOnlyTheDisjointSectionComplement) {
    Bytes bytes(16, 0xc3);
    bytes[2] = 0xe8;
    std::fill_n(bytes.begin() + 3, 4, 0); // call across a PT_LOAD boundary
    Image image(Architecture::X86_64, 5, 0x400000);
    image.code[0].file_offset = 2;
    image.code.push_back({.name = ".tail",
                          .virtual_address = 0x401008,
                          .virtual_size = 1,
                          .file_offset = 10,
                          .file_size = 1,
                          .executable = true});
    image.loads = {{.type = 1,
                    .virtual_address = 0x401002,
                    .virtual_size = 12,
                    .file_offset = 4,
                    .file_size = 12,
                    .executable = true},
                   {.type = 1,
                    .virtual_address = 0x400ffe,
                    .virtual_size = 64,
                    .file_size = 11,
                    .executable = true},
                   {.type = 1,
                    .virtual_address = 0x401006,
                    .virtual_size = 3,
                    .file_offset = 8,
                    .file_size = 3,
                    .executable = true},
                   {.type = 1, .virtual_address = 0x402000, .virtual_size = 4, .file_size = 4},
                   {.type = 4,
                    .virtual_address = 0x403000,
                    .virtual_size = 4,
                    .file_size = 4,
                    .executable = true}};
    Capture c;
    const auto result = c.scan(image, bytes);
    ASSERT_TRUE(result);
    EXPECT_EQ(result->processed, 6u);
    EXPECT_EQ(result->unread, 10u);
    ASSERT_EQ(c.rows.size(), 2u);
    EXPECT_EQ(c.rows[0].kind, "direct_call");
    EXPECT_EQ(c.rows[0].site, 0x1000u);
    EXPECT_EQ(c.rows[1].site, 0x1008u);
    const std::vector<Gap> gaps{{0xffe, 0x1000, "uncovered_executable_segment"},
                                {0x1005, 0x1008, "uncovered_executable_segment"},
                                {0x1009, 0x100e, "uncovered_executable_segment"}};
    EXPECT_EQ(c.gaps, gaps);
    const std::vector<std::pair<Address, Address>> decoded{{0x1000, 0x1005}, {0x1008, 0x1009}};
    EXPECT_EQ(c.processed, decoded);
}

TEST(IndexTransfers, SectionlessLoadsDistinguishBackedTruncatedAndEmptyRanges) {
    const Bytes bytes(4, 0xc3);
    Image image(Architecture::X86_64, 0, 0x400000);
    image.code.clear();
    image.loads = {{.type = 1,
                    .virtual_address = 0x400000,
                    .virtual_size = 128,
                    .file_offset = 1,
                    .file_size = 5,
                    .executable = true},
                   {.type = 1,
                    .virtual_address = 0x400003,
                    .virtual_size = 1,
                    .file_size = 1,
                    .executable = true},
                   {.type = 1,
                    .virtual_address = 0x400010,
                    .virtual_size = 2,
                    .file_offset = std::numeric_limits<Address>::max(),
                    .file_size = 2,
                    .executable = true}};
    Capture c;
    const auto result = c.scan(image, bytes);
    ASSERT_TRUE(result);
    EXPECT_EQ(result->processed, 0u);
    EXPECT_EQ(result->unread, 7u);
    EXPECT_TRUE(c.rows.empty());
    EXPECT_TRUE(c.processed.empty());
    const std::vector<Gap> gaps{
        {0, 4, "uncovered_executable_segment"}, {4, 5, "truncated"}, {0x10, 0x12, "truncated"}};
    EXPECT_EQ(c.gaps, gaps);

    image.loads = {
        {.type = 1, .virtual_address = 0x400000, .virtual_size = 128, .executable = true}};
    Capture empty;
    const auto no_bytes = empty.scan(image, bytes);
    ASSERT_TRUE(no_bytes);
    EXPECT_EQ(no_bytes->unread, 0u);
    const std::vector<Gap> sentinel{{0, 0, "no_executable_sections"}};
    EXPECT_EQ(empty.gaps, sentinel);
}

TEST(IndexTransfers, RejectsInvalidRangesBeforeCallingSinks) {
    const Bytes bytes{0xc3};
    Image image(Architecture::X86_64, 1, 0x10000);
    Capture c;
    const std::array unsorted{Extent{20, 30}, Extent{10, 15}};
    EXPECT_FALSE(c.scan(image, bytes, unsorted));
    EXPECT_FALSE(c.scan(image, bytes, std::array{Extent{2, 2}}));
    image.code[0].virtual_address = 0;
    EXPECT_FALSE(c.scan(image, bytes));
    image.code[0].virtual_address = std::numeric_limits<Address>::max();
    EXPECT_FALSE(c.scan(image, bytes));
    image.code.clear();
    image.loads = {{.type = 1,
                    .virtual_address = std::numeric_limits<Address>::max(),
                    .virtual_size = 1,
                    .file_size = 1,
                    .executable = true}};
    EXPECT_FALSE(c.scan(image, bytes));
    image.loads.front().virtual_address = 0;
    EXPECT_FALSE(c.scan(image, bytes));
    image.loads.front().virtual_address = image.image_base();
    image.loads.front().file_size = 2;
    EXPECT_FALSE(c.scan(image, bytes));
    EXPECT_TRUE(c.rows.empty());
    EXPECT_TRUE(c.gaps.empty());
}

TEST(IndexTransfers, CallbackExceptionsAbortSynchronously) {
    const Image image(Architecture::X86_64, 1);
    const auto stop = [](auto&&...) { throw std::runtime_error("stop"); };
    EXPECT_THROW((void)scan_transfers(image, Bytes{0xc3}, {}, stop, stop), std::runtime_error);
    EXPECT_THROW((void)scan_transfers(image, Bytes{0x06}, {}, stop, stop), std::runtime_error);
    EXPECT_THROW((void)scan_transfers(image, Bytes{0x90}, {}, stop, stop, stop),
                 std::runtime_error);
    const Bytes lea{0x48, 0x8d, 5, 0, 0, 0, 0};
    const Image code(Architecture::X86_64, lea.size());
    EXPECT_THROW((void)scan_transfers(code, lea, {}, stop, stop, {}, stop), std::runtime_error);
}

TEST(IndexTransfers, ScansBeyondDisplaySizedWindows) {
    Bytes bytes(1'000'001, 0x90);
    bytes.back() = 0xc3;
    Capture c;
    const auto result = c.scan(Image(Architecture::X86_64, bytes.size()), bytes);
    ASSERT_TRUE(result);
    EXPECT_EQ(result->instructions, bytes.size());
    ASSERT_EQ(c.rows.size(), 1u);
    EXPECT_EQ(c.rows[0].site, 0x1000 + bytes.size() - 1);
    ASSERT_EQ(c.processed.size(), 1u);
    EXPECT_EQ(c.processed[0].second - c.processed[0].first, bytes.size());
}

TEST(IndexTransfers, ArmMappingSymbolsSwitchModeAndExcludeLiterals) {
    const Bytes bytes{
        2,    0,    0,    0xeb, // A32 bl 0x1010
        0x33, 0xff, 0x2f, 0xe1, // blx r3
        0x1e, 0xff, 0x2f, 0xe1, // bx lr
        0x1e, 0xff, 0x2f, 0xe1, // literal, not an instruction
        0,    0xf0, 6,    0xf8, // Thumb bl 0x1020
        0x98, 0x47,             // blx r3
        0x70, 0x47,             // bx lr
        0,    0xd1,             // bne 0x101c
        0,    0xe0              // b 0x101e
    };
    Image image(Architecture::ARM, bytes.size());
    image.markers = {{.name = "$a", .value = 0x1000},
                     {.name = "$d.1", .value = 0x100c},
                     {.name = "$t", .value = 0x1010}};
    Capture c;
    const auto result = c.scan(image, bytes);
    ASSERT_TRUE(result);
    EXPECT_EQ(result->unread, 4u);
    ASSERT_EQ(c.gaps.size(), 1u);
    EXPECT_EQ(c.gaps[0].reason, "mapped_data");
    ASSERT_EQ(c.rows.size(), 8u);
    EXPECT_TRUE(c.uses.empty());
    EXPECT_EQ(c.rows[1].instruction_size, 4u);
    EXPECT_EQ(c.rows[4].instruction_size, 2u);
    for (const auto i : {0u, 3u}) {
        EXPECT_EQ(c.rows[i].kind, "direct_call");
        EXPECT_EQ(c.rows[i].target, c.rows[i].site + 16);
        EXPECT_EQ(c.rows[i + 1].kind, "indirect_call");
        EXPECT_EQ(c.rows[i + 2].kind, "return");
    }
    EXPECT_EQ(c.rows[6].kind, "conditional_jump");
    EXPECT_EQ(c.rows[7].kind, "unknown_jump");
}

TEST(IndexTransfers, Arm64UsesTargetRatherThanTestedBit) {
    const Bytes bytes{4,    0,    0,    0x94,  // bl 0x1010
                      0,    0,    0x3f, 0xd6,  // blr x0
                      0x40, 0,    0x18, 0x36,  // tbz w0, #3, 0x1010
                      0xc0, 0x03, 0x5f, 0xd6,  // ret
                      0,    0,    0x1f, 0xd6,  // br x0
                      0xfb, 0xff, 0xff, 0x17}; // b 0x1000
    const Image image(Architecture::ARM64, bytes.size(), 0x10000'0000ULL);
    Capture c;
    ASSERT_TRUE(c.scan(image, bytes));
    ASSERT_EQ(c.rows.size(), 6u);
    EXPECT_EQ(c.rows[0].kind, "direct_call");
    EXPECT_EQ(c.rows[0].target, 0x1010u);
    EXPECT_EQ(c.rows[1].kind, "indirect_call");
    EXPECT_EQ(c.rows[2].kind, "conditional_jump");
    EXPECT_EQ(c.rows[2].target, 0x1010u);
    EXPECT_EQ(c.rows[3].kind, "return");
    EXPECT_EQ(c.rows[4].kind, "dispatch");
    EXPECT_EQ(c.rows[5].target, 0x1000u);
}

TEST(IndexTransfers, BigEndianMipsAndPowerPcLinkAndRegisterBranches) {
    const Bytes mips{0x0c, 0,    4,    4, 0x03, 0x20, 0xf8, 9, 0x03, 0xe0, 0,
                     8,    0x03, 0x20, 0, 8,    8,    0,    4, 0}; // jal; jalr; jr ra; jr t9; j
    const Bytes ppc{
        0x48, 0,    0,    0x11, 0x4e, 0x80, 4,    0x21, 0x4e, 0x80,
        0,    0x20, 0x4e, 0x80, 4,    0x20, 0x4b, 0xff, 0xff, 0xf0}; // bl; bctrl; blr; bctr; b
    for (auto arch : {Architecture::MIPS32, Architecture::MIPS64, Architecture::PowerPC,
                      Architecture::PowerPC64}) {
        SCOPED_TRACE(static_cast<int>(arch));
        const auto& bytes =
            arch == Architecture::MIPS32 || arch == Architecture::MIPS64 ? mips : ppc;
        Capture c;
        ASSERT_TRUE(c.scan(Image(arch, bytes.size(), 0, Endianness::Big), bytes));
        ASSERT_EQ(c.rows.size(), 5u);
        EXPECT_EQ(c.rows[0].kind, "direct_call");
        EXPECT_EQ(c.rows[0].target, 0x1010u);
        EXPECT_EQ(c.rows[1].kind, "indirect_call");
        EXPECT_EQ(c.rows[2].kind, "return");
        EXPECT_EQ(c.rows[3].kind, "dispatch");
        EXPECT_EQ(c.rows[4].kind, "unknown_jump");
        EXPECT_EQ(c.rows[4].target, 0x1000u);
    }
}

TEST(IndexTransfers, RiscvLinksAliasReturnsAndJalrDisplacements) {
    const Bytes bytes{0xef, 0,    0,    1, // jal +16
                      0xe7, 0,    0x45, 0, // jalr ra,a0,4
                      0x67, 0x80, 0,    0, // ret
                      0x67, 0,    5,    0, // jr a0
                      0x6f, 0,    0,    1, // j +16
                      0x82, 0x80};         // c.jr ra
    for (auto arch : {Architecture::RISCV32, Architecture::RISCV64}) {
        SCOPED_TRACE(static_cast<int>(arch));
        Capture c;
        ASSERT_TRUE(c.scan(Image(arch, bytes.size()), bytes));
        ASSERT_EQ(c.rows.size(), 6u);
        EXPECT_EQ(c.rows[0].kind, "direct_call");
        EXPECT_EQ(c.rows[0].target, 0x1010u);
        EXPECT_EQ(c.rows[1].kind, "indirect_call");
        EXPECT_FALSE(c.rows[1].target);
        EXPECT_EQ(c.rows[2].kind, "return");
        EXPECT_EQ(c.rows[3].kind, "dispatch");
        EXPECT_EQ(c.rows[4].kind, "unknown_jump");
        EXPECT_EQ(c.rows[4].target, 0x1020u);
        EXPECT_EQ(c.rows[5].kind, "return");
    }
}

TEST(IndexTransfers, UnsupportedIsaAndAbsentSectionsAreNotCoverage) {
    const Bytes bytes{0xc3, 0x90};
    for (auto arch : {Architecture::Unknown, Architecture::X86, Architecture::RISCV64}) {
        Capture c;
        const auto result = c.scan(Image(arch, bytes.size(), 0, Endianness::Big), bytes);
        ASSERT_TRUE(result);
        EXPECT_EQ(result->unread, bytes.size());
        EXPECT_EQ(result->processed, 0u);
        EXPECT_TRUE(c.rows.empty());
        ASSERT_EQ(c.gaps.size(), 1u);
        EXPECT_EQ(c.gaps.front().reason, "unsupported_isa");
    }
    Image image(Architecture::X86_64, bytes.size());
    image.code.clear();
    Capture c;
    ASSERT_TRUE(c.scan(image, bytes));
    ASSERT_EQ(c.gaps.size(), 1u);
    EXPECT_EQ(c.gaps.front().reason, "no_executable_sections");
}

TEST(IndexTransfers, FunctionScanVisitsOnlyRecordedRegionsWithoutAWindowLimit) {
    Bytes bytes{0xff, 0xd0, 0xe8, 0, 0, 0, 0, 0xff, 0xd0};
    bytes.insert(bytes.end(), 4097, 0x90);
    bytes.insert(bytes.end(), {0xff, 0xd1, 0xff, 0xd2});
    const Image image(Architecture::X86_64, bytes.size(), 0x14000'0000ULL);
    Capture c;
    const auto empty = c.functions(image, bytes, {});
    ASSERT_TRUE(empty);
    EXPECT_EQ(empty->instructions, 0u);
    EXPECT_TRUE(c.rows.empty());
    EXPECT_TRUE(c.processed.empty());
    EXPECT_TRUE(c.gaps.empty());

    const std::array ranges{Extent{0x1002, 0x1005}, Extent{0x1004, 0x1007}, Extent{0x1009, 0x200c}};
    const auto result = c.functions(image, bytes, ranges);
    ASSERT_TRUE(result);
    EXPECT_EQ(result->processed, 4104u);
    EXPECT_EQ(result->instructions, 4099u);
    EXPECT_EQ(result->unread, 0u);
    EXPECT_TRUE(c.gaps.empty());
    const std::vector<std::pair<Address, Address>> decoded{{0x1002, 0x1007}, {0x1009, 0x200c}};
    EXPECT_EQ(c.processed, decoded);
    ASSERT_EQ(c.rows.size(), 2u);
    EXPECT_EQ(c.rows[0].site, 0x1002u);
    EXPECT_EQ(c.rows[0].kind, "direct_call");
    EXPECT_EQ(c.rows[1].site, 0x200au);
    EXPECT_EQ(c.rows[1].base_register, "rcx");
}

TEST(IndexTransfers, FunctionScanClipsAtEntriesAndDoesNotProveTailsAcrossSections) {
    const Bytes bytes{0xe8, 0xff, 0xd0, 0x90, 0xff, 0xe0, 0xe8, 0, 0, 0, 0};
    Image image(Architecture::X86_64, 4);
    image.code.push_back({.name = ".next",
                          .virtual_address = 0x1004,
                          .file_offset = 4,
                          .file_size = bytes.size() - 4,
                          .executable = true});
    const std::array ranges{Extent{0x1000, 0x1001}, Extent{0x1001, 0x1006}, Extent{0x1006, 0x1007}};
    Capture c;
    const auto result = c.functions(image, bytes, ranges);
    ASSERT_TRUE(result);
    EXPECT_EQ(result->processed, 5u);
    EXPECT_EQ(result->unread, 2u);
    const std::vector<Gap> gaps{{0x1000, 0x1001, "undecodable"}, {0x1006, 0x1007, "undecodable"}};
    EXPECT_EQ(c.gaps, gaps);
    ASSERT_EQ(c.rows.size(), 1u);
    EXPECT_EQ(c.rows[0].site, 0x1001u);
    EXPECT_EQ(c.rows[0].kind, "indirect_call");
}

TEST(IndexTransfers, FunctionScanDistinguishesAliasesOverlapsAndUnresolvedJumps) {
    const Bytes bytes{
        0xeb, 0x0e,             // jmp 0x1010
        0xeb, 0xfc,             // jmp 0x1000 (local)
        0x75, 0x0a,             // jne 0x1010
        0xeb, 0x09,             // jmp 0x1011 (interior)
        0xeb, 0x16,             // jmp 0x1020 (unowned)
        0xeb, 0x04,             // jmp 0x1010 (overlapping source)
        0xcc, 0xc3, 0xcc, 0x90, // padding
        0xff, 0xe0              // jmp rax
    };
    const std::array ranges{Extent{0x1000, 0x100c}, Extent{0x1000, 0x100c}, Extent{0x100b, 0x100d},
                            Extent{0x1010, 0x1012}, Extent{0x1010, 0x1012}};
    Capture c;
    const auto result = c.functions(Image(Architecture::X86_64, bytes.size()), bytes, ranges);
    ASSERT_TRUE(result);
    EXPECT_EQ(result->processed, 15u);
    ASSERT_EQ(c.rows.size(), 5u);
    EXPECT_EQ(c.rows[0].kind, "tail_candidate");
    EXPECT_EQ(c.rows[0].target, 0x1010u);
    for (const auto i : {1u, 2u, 3u})
        EXPECT_EQ(c.rows[i].kind, "unknown_jump");
    EXPECT_EQ(c.rows[1].resolution, "other_body_interior");
    EXPECT_EQ(c.rows[2].resolution, "unowned");
    EXPECT_EQ(c.rows[3].resolution, "ambiguous_ownership");
    EXPECT_EQ(c.rows[4].kind, "indirect_tail_candidate");
}

TEST(IndexTransfers, FunctionScanKeepsLoadAndEntryJumpSlotsWithoutAddressUseNoise) {
    const Bytes bytes{
        0x48, 0x8d, 5,    0,   0, 0, 0, // lea rax,[rip]
        0x4c, 0x8b, 0x1d, 2,   0, 0, 0, // mov r11,[rip+2]
        0x41, 0xff, 0xd3,               // call r11
        0xc3, 0xcc,                     // ret; int3
        0xff, 0x25, 7,    0,   0, 0,    // jmp [rip+7] at a padded entry
        0x90, 0xff, 0xe1, 0xc3          // nop; nonterminal jmp rcx; ret
    };
    const std::array ranges{Extent{0x1000, 0x1013}, Extent{0x1013, 0x101d}};
    Capture c;
    ASSERT_TRUE(c.functions(Image(Architecture::X86_64, bytes.size()), bytes, ranges));
    EXPECT_TRUE(c.uses.empty());
    ASSERT_EQ(c.rows.size(), 2u);
    EXPECT_EQ(c.rows[0].kind, "indirect_call");
    EXPECT_EQ(c.rows[0].loaded_slot, 0x1010u);
    EXPECT_EQ(c.rows[1].kind, "dispatch");
    EXPECT_EQ(c.rows[1].site, 0x1013u);
    EXPECT_EQ(c.rows[1].slot, 0x1020u);
}

TEST(IndexTransfers, FunctionScanPartitionsOnlyRequestedBytesAcrossMappingsAndHoles) {
    const Bytes bytes{0x90, 0x90, 0xff, 0xd0, 0xff, 0xd1, 0xff, 0xd2, 0xff, 0xd3};
    Image image(Architecture::X86_64, 8, 0x400000);
    image.code[0].file_size = 6;
    image.code.push_back({.virtual_address = 0x401002, .file_size = 2, .executable = true});
    image.code.push_back({.virtual_address = 0x401008, .file_size = 2});
    image.code.push_back(
        {.virtual_address = 0x401010, .file_offset = 8, .file_size = 4, .executable = true});
    const std::array ranges{Extent{0xffd, 0x1005}, Extent{0x1004, 0x100a}, Extent{0x100f, 0x1016}};
    Capture c;
    const auto result = c.functions(image, bytes, ranges);
    ASSERT_TRUE(result);
    EXPECT_EQ(result->processed, 6u);
    EXPECT_EQ(result->unread, 14u);
    const std::vector<Gap> gaps{
        {0xffd, 0x1000, "unmapped"},         {0x1002, 0x1004, "overlapping_sections"},
        {0x1006, 0x1008, "not_file_backed"}, {0x1008, 0x100a, "unmapped"},
        {0x100f, 0x1010, "unmapped"},        {0x1012, 0x1014, "truncated"},
        {0x1014, 0x1016, "unmapped"}};
    EXPECT_EQ(c.gaps, gaps);
    const std::vector<std::pair<Address, Address>> decoded{
        {0x1000, 0x1002}, {0x1004, 0x1006}, {0x1010, 0x1012}};
    EXPECT_EQ(c.processed, decoded);
    ASSERT_EQ(c.rows.size(), 2u);
    EXPECT_EQ(c.rows[0].base_register, "rcx");
    EXPECT_EQ(c.rows[1].base_register, "rbx");
}

TEST(IndexTransfers, FunctionScanPreservesModesAndReportsUnsupportedOrAbsentCoverage) {
    const Bytes bytes{0, 0, 0, 0, 0x33, 0xff, 0x2f, 0xe1, 0, 0, 0, 0, 0x70, 0x47, 0x98, 0x47};
    Image image(Architecture::ARM, bytes.size());
    image.markers = {{.name = "$a", .value = 0x1000},
                     {.name = "$d", .value = 0x1008},
                     {.name = "$t", .value = 0x100c}};
    const std::array ranges{Extent{0x1004, 0x1009}, Extent{0x100e, 0x1010}};
    Capture c;
    ASSERT_TRUE(c.functions(image, bytes, ranges));
    ASSERT_EQ(c.rows.size(), 2u);
    EXPECT_EQ(c.rows[0].kind, "indirect_call");
    EXPECT_EQ(c.rows[1].kind, "indirect_call");
    const std::vector<Gap> data{{0x1008, 0x1009, "mapped_data"}};
    EXPECT_EQ(c.gaps, data);

    Image unknown(Architecture::Unknown, bytes.size());
    for (const auto* reason : {"unsupported_isa", "unmapped"}) {
        Capture skipped;
        const auto result = skipped.functions(unknown, bytes, ranges);
        ASSERT_TRUE(result);
        EXPECT_EQ(result->unread, 7u);
        EXPECT_TRUE(skipped.processed.empty());
        const std::vector<Gap> gaps{{0x1004, 0x1009, reason}, {0x100e, 0x1010, reason}};
        EXPECT_EQ(skipped.gaps, gaps);
        unknown.code.clear();
    }
}

TEST(IndexTransfers, PointStubDecodesOneExactDirectOrImportJump) {
    const Bytes bytes{0x90, 0xeb, 1, 0x06, 0xff, 0x25, 6, 0, 0, 0, 0xff, 0xe0, 0xff, 0xd0, 0x75, 0};
    Image image(Architecture::X86_64, bytes.size(), 0x14000'0000ULL);
    const auto direct = decode_jump_stub(image, bytes, 0x1001);
    ASSERT_TRUE(direct && *direct);
    EXPECT_EQ((*direct)->kind, "unknown_jump");
    EXPECT_EQ((*direct)->resolution, "unowned");
    EXPECT_EQ((*direct)->target, 0x1004u);
    const auto stub = decode_jump_stub(image, bytes, 0x1004);
    ASSERT_TRUE(stub && *stub);
    EXPECT_EQ((*stub)->kind, "dispatch");
    EXPECT_EQ((*stub)->slot, 0x1010u);
    EXPECT_EQ((*stub)->instruction_size, 6u);
    EXPECT_FALSE((*stub)->target);

    const Bytes absolute{0xff, 0x25, 0x40, 0x10, 0x40, 0x80};
    const auto x86 =
        decode_jump_stub(Image(Architecture::X86, absolute.size(), 0x8040'0000), absolute, 0x1000);
    ASSERT_TRUE(x86 && *x86);
    EXPECT_EQ((*x86)->slot, 0x1040u);

    const auto rejected = [&](Address rva) {
        const auto result = decode_jump_stub(image, bytes, rva);
        ASSERT_TRUE(result);
        EXPECT_FALSE(*result);
    };
    for (const auto rva : {0xfffu, 0x1000u, 0x1003u, 0x100au, 0x100cu, 0x100eu})
        rejected(rva);
    rejected(std::numeric_limits<Address>::max());
    image.code[0].virtual_size = 9;
    rejected(0x1004);
    image.code[0].virtual_size = bytes.size();
    image.code[0].file_size = 9;
    rejected(0x1004);
    image.code[0].file_size = bytes.size();
    image.code.push_back({.virtual_address = 0x14000'1008ULL, .file_size = 2, .executable = true});
    rejected(0x1004);
    image.code[0].executable = false;
    rejected(0x1001);
}

} // namespace
