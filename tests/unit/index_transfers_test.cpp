// SPDX-License-Identifier: BSD-2-Clause
#include <peelf/analysis/graphs/ordered_stream.hpp>
#include <peelf/analysis/graphs/pe_exceptions.hpp>
#include <peelf/analysis/graphs/transfers.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <latch>
#include <limits>
#include <memory>
#include <optional>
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
using peelf::index::Win64CallBounds;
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
    peelf::Format format() const noexcept override { return format_; }
    const peelf::ElfHeader* elf_header() const noexcept override { return elf ? &*elf : nullptr; }
    const peelf::PeLoadConfigDirectory* pe_load_config_directory() const noexcept override {
        return config ? &*config : nullptr;
    }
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
    const std::vector<peelf::PeRuntimeFunction>& pe_runtime_functions() const noexcept override {
        return runtime;
    }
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
    std::vector<peelf::PeRuntimeFunction> runtime;
    std::vector<peelf::Segment> loads;
    std::vector<peelf::ElfSymbol> markers;
    peelf::Format format_{peelf::Format::ELF};
    std::optional<peelf::ElfHeader> elf;
    std::optional<peelf::PeLoadConfigDirectory> config;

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
    std::vector<peelf::index::PointerFact> pointers;
    std::vector<Gap> gaps;
    std::vector<std::pair<Address, Address>> processed;

    auto scan(const Image& image, const Bytes& bytes, std::span<const Extent> ranges = {},
              decltype(&scan_transfers) scanner = scan_transfers,
              const peelf::index::CallBounds& bounds = {},
              const peelf::index::ControlHints& hints = {}, unsigned workers = 1) {
        return scanner(
            image, bytes, ranges, [&](const Transfer& row) { rows.push_back(row); },
            [&](Address start, Address end, std::string_view reason) {
                gaps.push_back({start, end, std::string(reason)});
            },
            [&](Address start, Address end) { processed.emplace_back(start, end); },
            [&](const CodeAddressUse& use) { uses.push_back(use); },
            [&](const peelf::index::PointerFact& fact) { pointers.push_back(fact); }, bounds, hints,
            workers);
    }

    auto functions(const Image& image, const Bytes& bytes, std::span<const Extent> ranges) {
        return scan(image, bytes, ranges, scan_function_transfers);
    }
};

TEST(IndexTransfers, OrderedWorkersBoundLookaheadAndStopOnDelayedWriteFailure) {
    using peelf::index::OrderedStream;
    std::latch second(1);
    std::vector<std::size_t> writes;
    const auto produce = [&](std::size_t i, OrderedStream& stream) {
        if (i == 0)
            second.wait();
        stream.send(
            [&writes, value = std::make_unique<std::size_t>(i)] { writes.push_back(*value); });
        if (i == 1) {
            stream.send([] { throw std::runtime_error("failed write"); });
            second.count_down();
        }
        if (i == 2)
            for (int j = 0; j < 5000; ++j)
                stream.send([&] { writes.push_back(3); });
    };
    EXPECT_THROW(OrderedStream::run(3, 3, produce), std::runtime_error);
    EXPECT_EQ(writes, (std::vector<std::size_t>{0, 1}));
}

TEST(IndexTransfers, ParallelPassRetainsSurveyBoundariesAndOrderedCallbacks) {
    Bytes bytes(128 * 1024, 0x90);
    Image image(Architecture::X86_64, bytes.size(), 0x14000'0000ULL);
    image.format_ = peelf::Format::PE;
    std::vector<Extent> bodies;
    for (Address at = 0; at < bytes.size(); at += 1024) {
        bodies.push_back({0x1000 + at, 0x1400 + at});
        const Bytes code{0x48, 0x8d, 0x0d, 0, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0xff, 0xd0};
        std::ranges::copy(code, bytes.begin() + static_cast<std::ptrdiff_t>(at));
    }
    bodies[31].end += 64; // The nominal batch boundary lies inside an overlapping body.
    bytes[65536] = 0x06;
    bytes[98303] = 0x06;
    bodies.push_back({0x22000, 0x22010});
    for (auto scan : {scan_transfers, scan_function_transfers}) {
        const auto collect = [&](unsigned workers) {
            std::vector<std::string> events;
            const auto result = scan(
                image, bytes, bodies,
                [&](const Transfer& t) { events.push_back(t.kind + std::to_string(t.site)); },
                [&](Address a, Address b, std::string_view reason) {
                    events.emplace_back(std::string(reason) + std::to_string(a) + ":" +
                                        std::to_string(b));
                },
                [&](Address a, Address b) {
                    events.emplace_back(std::to_string(a) + ":" + std::to_string(b));
                },
                [&](const CodeAddressUse& u) {
                    events.emplace_back("use" + std::to_string(u.site));
                },
                [&](const peelf::index::PointerFact& p) {
                    events.emplace_back(std::string(p.role) + std::to_string(p.site));
                },
                {}, {}, workers);
            EXPECT_TRUE(result);
            if (result) {
                EXPECT_EQ(result->processed, bytes.size() - 2);
                EXPECT_EQ(result->unread, scan == scan_transfers ? 2u : 18u);
                events.push_back(std::to_string(result->instructions));
            }
            return events;
        };
        EXPECT_EQ(collect(1), collect(4));
        const auto fail = [](const Transfer& transfer) {
            if (transfer.site >= 0x11000)
                throw std::runtime_error("stop");
        };
        EXPECT_THROW((void)scan(
                         image, bytes, bodies, fail, [](auto...) {}, {}, {}, {}, {}, {}, 4),
                     std::runtime_error);
    }
}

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

TEST(IndexTransfers, SysVTracksIntegerPositionsAfterFrameSetupAndInvalidatesVolatileState) {
    const Bytes bytes{0x90,                   // separate process entry
                      0x55,                   // push rbp
                      0x48, 0x89, 0xe5,       // mov rbp,rsp
                      0x48, 0x89, 0x4f, 0x08, // mov [rdi+8],rcx
                      0x48, 0x89, 0x75, 0xf8, // mov [rbp-8],rsi
                      0x49, 0x89, 0xd1,       // mov r9,rdx
                      0x4c, 0x89, 0xc7,       // mov rdi,r8
                      0xff, 0x55, 0xf8,       // call [rbp-8]
                      0xff, 0xd7, 0xff, 0xd6, // call rdi; call rsi
                      0xff, 0x55, 0xf8};      // old red-zone home is lost
    Image image(Architecture::X86_64, bytes.size());
    const std::array bodies{Extent{0x1001, 0x1000 + bytes.size()}};
    for (auto scanner : {scan_transfers, scan_function_transfers}) {
        image.elf = peelf::ElfHeader{.os_abi = 3, .type = 3};
        Capture c;
        ASSERT_TRUE(c.scan(image, bytes, bodies, scanner));
        ASSERT_EQ(c.rows.size(), 4u);
        // The last call reads a word that the calls before it overwrote.
        ASSERT_EQ(c.pointers.size(), 5u);
        EXPECT_EQ(c.pointers[4].kind, "frame");
        EXPECT_EQ(c.pointers[4].site, c.rows.back().site);
        EXPECT_EQ(c.pointers[0].role, "write");
        EXPECT_EQ(c.pointers[0].position, 0u);
        EXPECT_EQ(c.pointers[0].source_position, 3u);
        EXPECT_EQ(c.pointers[1].position, 0u);
        EXPECT_EQ(c.pointers[1].source_position, 4u);
        EXPECT_EQ(c.pointers[2].position, 5u);
        EXPECT_EQ(c.pointers[2].source_position, 2u);
        EXPECT_EQ(c.pointers[3].role, "source");
        EXPECT_EQ(c.pointers[3].position, 1u);
        EXPECT_EQ(c.pointers[3].entry, 0x1001u);
        EXPECT_EQ(c.pointers[3].site, c.rows.front().site);
        image.elf->os_abi = 0xff;
        Capture other;
        ASSERT_TRUE(other.scan(image, bytes, bodies, scanner));
        ASSERT_EQ(other.rows.size(), 4u);
        EXPECT_TRUE(other.pointers.empty());
        EXPECT_FALSE(other.rows.front().operand);
    }
}

TEST(IndexTransfers, SysVSlotRequiresSameRdiAndDoesNotAssumeProcessArguments) {
    const Bytes bytes{0xff, 0xd6,        // process entry: no incoming RSI fact
                      0x48, 0x8b, 0x07,  // mov rax,[rdi]
                      0xff, 0x50, 0x08,  // call [rax+8]
                      0x48, 0x8b, 0x01,  // mov rax,[rcx]
                      0xff, 0x50, 0x08}; // RCX is not the SysV receiver
    Image image(Architecture::X86_64, bytes.size());
    image.elf = peelf::ElfHeader{.type = 2};
    const std::array bodies{Extent{0x1000, 0x1002}, Extent{0x1002, 0x1008},
                            Extent{0x1008, 0x1000 + bytes.size()}};
    Capture c;
    ASSERT_TRUE(c.functions(image, bytes, bodies));
    ASSERT_EQ(c.rows.size(), 3u);
    // The last call can only use a table reached through its fourth parameter.
    ASSERT_EQ(c.pointers.size(), 1u);
    EXPECT_EQ(c.pointers[0].kind, "field");
    EXPECT_EQ(c.pointers[0].site, c.rows[2].site);
    EXPECT_EQ(c.pointers[0].position, 3u);
    EXPECT_EQ(c.pointers[0].offset, 0);
    EXPECT_EQ(c.pointers[0].next, 8);
    ASSERT_TRUE(c.rows[1].operand);
    EXPECT_EQ(c.rows[1].operand->receiver_entry, 0x1002u);
    EXPECT_EQ(c.rows[1].operand->slot_offset, 8u);
    ASSERT_TRUE(c.rows[2].operand);
    EXPECT_FALSE(c.rows[2].operand->slot_offset);
}

TEST(IndexTransfers, PeSpilledSlotRetainsItsReceiverAndBothLoads) {
    const Bytes bytes{0x48, 0x89, 0x4c, 0x24, 0x08, // mov [rsp+8],rcx
                      0x48, 0x83, 0xec, 0x38,       // sub rsp,38h
                      0x48, 0x8b, 0x44, 0x24, 0x40, // mov rax,[rsp+40h]
                      0x48, 0x8b, 0x00,             // mov rax,[rax]
                      0x48, 0x8b, 0x40, 0x08,       // mov rax,[rax+8]
                      0x48, 0x89, 0x44, 0x24, 0x20, // mov [rsp+20h],rax
                      0x48, 0x8b, 0x4c, 0x24, 0x40, // mov rcx,[rsp+40h]
                      0xff, 0x54, 0x24, 0x20};      // call [rsp+20h]
    Image image(Architecture::X86_64, bytes.size());
    image.format_ = peelf::Format::PE;
    for (auto scanner : {scan_transfers, scan_function_transfers}) {
        Capture c;
        const std::array bodies{Extent{0x1000, 0x1000 + bytes.size()}};
        ASSERT_TRUE(c.scan(image, bytes, bodies, scanner));
        ASSERT_EQ(c.rows.size(), 1u);
        const auto& row = c.rows.front();
        EXPECT_EQ(row.displacement, 32);
        ASSERT_TRUE(row.operand);
        EXPECT_EQ(row.operand->slot_offset, 8u);
        EXPECT_EQ(row.operand->vfptr_load, 0x100eu);
        EXPECT_EQ(row.operand->slot_load, 0x1011u);
        EXPECT_EQ(row.operand->spill, 0x1015u);
    }
}

TEST(IndexTransfers, RepeatedReceiverHomeNeedsNoAssumedValueAndLosesIdentityOnWrites) {
    const Bytes load{0x48, 0x8b, 0x44, 0x24, 0x38, // mov rax,[rsp+38h]
                     0x48, 0x8b, 0x00};            // mov rax,[rax]
    const Bytes call{0x48, 0x8b, 0x4c, 0x24, 0x38, // mov rcx,[rsp+38h]
                     0xff, 0x50, 0x18};            // call [rax+18h]
    const auto scan = [&](const Bytes& middle) {
        Bytes bytes = load;
        bytes.insert(bytes.end(), middle.begin(), middle.end());
        bytes.insert(bytes.end(), call.begin(), call.end());
        Image image(Architecture::X86_64, bytes.size());
        image.format_ = peelf::Format::PE;
        Capture c;
        EXPECT_TRUE(c.scan(image, bytes));
        return c;
    };
    const auto valid = scan({0x89, 0x54, 0x24, 0x34}); // non-overlapping DWORD
    ASSERT_EQ(valid.rows.size(), 1u);
    ASSERT_TRUE(valid.rows[0].operand);
    EXPECT_EQ(valid.rows[0].operand->slot_offset, 24u);
    EXPECT_EQ(valid.rows[0].operand->vfptr_load, 0x1005u);
    EXPECT_FALSE(valid.rows[0].operand->receiver_entry);
    // The argument names the word it was read from, not a value for it.
    ASSERT_EQ(valid.pointers.size(), 1u);
    EXPECT_EQ(valid.pointers[0].role, "argument");
    EXPECT_EQ(valid.pointers[0].kind, "loaded");
    EXPECT_EQ(valid.pointers[0].loaded_kind, "frame");
    EXPECT_FALSE(valid.pointers[0].value || valid.pointers[0].source_position);
    for (const Bytes& middle :
         std::vector<Bytes>{{0x89, 0x54, 0x24, 0x3c}, // high half of the receiver
                            {0x48, 0x89, 0x17},       // possible alias
                            {0x74, 0x01, 0x90},       // join
                            {0x48, 0x83, 0xec, 8}}) { // different word after RSP change
        const auto c = scan(middle);
        ASSERT_EQ(c.rows.back().kind, "indirect_call");
        ASSERT_TRUE(c.rows.back().operand);
        EXPECT_FALSE(c.rows.back().operand->slot_offset);
    }
}

TEST(IndexTransfers, PeGuardDispatchUsesLoadedTargetNotHelperOrStackOffset) {
    const Bytes bytes{0x48, 0x8b, 0x01,                // mov rax,[rcx]
                      0x48, 0x8b, 0x40, 0x10,          // mov rax,[rax+10h]
                      0x4c, 0x8b, 0x1d, 0x12, 0, 0, 0, // mov r11,[rip+12h]
                      0x41, 0xff, 0xd3};               // call r11
    Image image(Architecture::X86_64, bytes.size(), 0x140000000);
    image.format_ = peelf::Format::PE;
    image.config.emplace();
    image.config->size = 0x80;
    image.config->guard_cf_dispatch_function_pointer = image.image_base() + 0x1020;
    Capture c;
    ASSERT_TRUE(c.scan(image, bytes));
    ASSERT_EQ(c.rows.size(), 1u);
    const auto& row = c.rows[0];
    ASSERT_TRUE(row.operand);
    EXPECT_EQ(row.operand->guard_slot, 0x1020u);
    EXPECT_EQ(row.operand->slot_offset, 16u);
    EXPECT_FALSE(row.operand->storage);
    EXPECT_FALSE(row.operand->address);
    image.config->size = 0x78;
    Capture plain;
    ASSERT_TRUE(plain.scan(image, bytes));
    ASSERT_TRUE(plain.rows.front().operand);
    EXPECT_FALSE(plain.rows.front().operand->guard_slot);
    EXPECT_FALSE(plain.rows.front().operand->slot_offset);
    EXPECT_EQ(plain.rows.front().operand->storage, 0x1020u);
}

TEST(IndexTransfers, PeDisplacementAloneAndClobberedValuesAreNotVirtualSlots) {
    for (const Bytes& bytes :
         std::vector<Bytes>{{0xff, 0x54, 0x24, 0x20},                      // call [rsp+20h]
                            {0xff, 0x51, 0x08},                            // call [rcx+8]
                            {0x48, 0x8b, 0x02, 0xff, 0x50, 0x08},          // other object's table
                            {0x48, 0x8b, 0x01, 0x31, 0xc9, 0xff, 0x50, 8}, // receiver overwritten
                            {0x48, 0x8b, 0x01, 0xb0, 0, 0xff, 0x50, 8},    // low byte overwritten
                            {0x48, 0x8b, 0x01, 0x67, 0xff, 0x50, 8},       // call [eax+8]
                            {0x74, 3, 0x48, 0x8b, 0x01, 0xff, 0x50, 8},    // one path skips load
                            {0x48, 0x8b, 0x01, 0xe8, 0, 0, 0, 0, 0xff, 0x50, 8}}) {
        Image image(Architecture::X86_64, bytes.size());
        image.format_ = peelf::Format::PE;
        Capture c;
        ASSERT_TRUE(c.scan(image, bytes));
        ASSERT_FALSE(c.rows.empty());
        ASSERT_TRUE(c.rows.back().operand);
        EXPECT_FALSE(c.rows.back().operand->slot_offset);
    }
}

TEST(IndexTransfers, ReceiverReloadsRequireAnUnchangedAddressAndMemory) {
    const auto scan = [](const Bytes& middle) {
        Bytes bytes{0x48, 0x8b, 0x43, 0x10, // mov rax,[rbx+16]
                    0x48, 0x8b, 0x38};      // mov rdi,[rax]
        bytes.insert(bytes.end(), middle.begin(), middle.end());
        bytes.insert(bytes.end(), {0x48, 0x8b, 0x4b, 0x10, // mov rcx,[rbx+16]
                                   0xff, 0x57, 0x18});     // call [rdi+24]
        Image image(Architecture::X86_64, bytes.size());
        image.format_ = peelf::Format::PE;
        Capture c;
        EXPECT_TRUE(c.scan(image, bytes));
        return c.rows.back().operand;
    };
    const auto good = scan({0x48, 0x89, 0xd8}); // copy, not a write to RBX
    ASSERT_TRUE(good);
    EXPECT_EQ(good->slot_offset, 24u);
    EXPECT_EQ(good->vfptr_load, 0x1004u);
    for (const Bytes& middle : std::vector<Bytes>{{0x89, 0x53, 0x14}, // partial store
                                                  {0x88, 0x16},       // possible alias
                                                  {0xb3, 1},          // low byte of RBX
                                                  {0x74, 1, 0x90},    // join
                                                  {0xff, 0xd2}}) {    // call rdx
        const auto bad = scan(middle);
        ASSERT_TRUE(bad);
        EXPECT_FALSE(bad->slot_offset);
    }
}

TEST(IndexTransfers, ReceiverUsesEffectiveAddressNotTheFrameOrFieldOffset) {
    for (const Bytes& bytes : std::vector<Bytes>{
             {0x48, 0x8b, 0x04, 0x24, 0x48, 0x89, 0xe1, 0xff, 0x50, 8},       // [rsp]; mov rcx,rsp
             {0x48, 0x8b, 0x43, 0x20, 0x48, 0x8d, 0x4b, 0x20, 0xff, 0x50, 8}, // [rbx+32]
             {0x48, 0x8b, 0x05, 0x39, 0, 0, 0, 0x48, 0x8d, 0x0d, 0x32, 0, 0, 0, 0xff, 0x50,
              8}, // vfptr at [1040h]; lea rcx,[1040h]
             {0x48, 0x8b, 0x44, 0x24, 0x20, 0x48, 0x8d, 0x4c, 0x24, 0x20, 0xff, 0x50,
              8}}) { // [rsp+32]
        Image image(Architecture::X86_64, bytes.size());
        image.format_ = peelf::Format::PE;
        Capture c;
        ASSERT_TRUE(c.scan(image, bytes));
        ASSERT_EQ(c.rows.size(), 1u);
        ASSERT_TRUE(c.rows.front().operand);
        EXPECT_EQ(c.rows.front().operand->slot_offset, 8u);
        EXPECT_EQ(c.rows.front().operand->vfptr_load, 0x1000u);
    }
}

TEST(IndexTransfers, ForwardJoinsRequireEvidenceEvenAfterAnUnsupportedFallthrough) {
    for (const Bytes& path :
         std::vector<Bytes>{{0x74, 3, 0x67, 0x8b, 0x01}, // je use; mov eax,[ecx]
                            {0xe2, 2, 0x31, 0xc0}}) {    // loop use; xor eax,eax
        Bytes bytes{0x48, 0x8d, 0x05, 0x39, 0, 0, 0};    // lea rax,A
        bytes.insert(bytes.end(), path.begin(), path.end());
        bytes.insert(bytes.end(), {0xff, 0xd0}); // use: call rax
        Image image(Architecture::X86_64, bytes.size());
        image.format_ = peelf::Format::PE;
        Capture c;
        ASSERT_TRUE(c.scan(image, bytes));
        ASSERT_TRUE(c.rows.back().operand);
        EXPECT_FALSE(c.rows.back().operand->address);
        EXPECT_TRUE(c.pointers.empty());
        EXPECT_TRUE(c.rows.back().inputs.empty());
    }
}

TEST(IndexTransfers, BackedgesCannotPublishTheFirstIterationAsTheOnlyValue) {
    const Bytes bytes{0x48, 0x8d, 0x05, 0x39, 0, 0, 0, // lea rax,A
                      0x74, 0x09,                      // loop: je done
                      0x48, 0x8d, 0x05, 0x40, 0, 0, 0, // lea rax,B
                      0xeb, 0xf5,                      // jmp loop
                      0xff, 0xd0};                     // done: call rax
    Image image(Architecture::X86_64, bytes.size());
    image.format_ = peelf::Format::PE;
    Capture c;
    ASSERT_TRUE(c.scan(image, bytes));
    ASSERT_TRUE(c.rows.back().operand);
    EXPECT_FALSE(c.rows.back().operand->address);
    EXPECT_TRUE(c.pointers.empty());
}

TEST(IndexTransfers, LoopHeadersForgetPriorSpillsAndIncomingArgumentValues) {
    const Bytes bytes{0x48, 0x89, 0x4c, 0x24, 0x20, // mov [rsp+32],rcx
                      0x74, 0x07,                   // loop: je done
                      0x48, 0x89, 0x54, 0x24, 0x20, // mov [rsp+32],rdx
                      0xeb, 0xf7,                   // jmp loop
                      0xff, 0x54, 0x24, 0x20};      // done: call [rsp+32]
    Image image(Architecture::X86_64, bytes.size());
    image.format_ = peelf::Format::PE;
    Capture c;
    ASSERT_TRUE(c.scan(image, bytes));
    // Neither store covers both paths, but the loop leaves both registers alone.
    for (const auto& input : c.rows.back().inputs) {
        EXPECT_EQ(input.kind, "incoming");
        EXPECT_EQ(input.index, input.source_position);
    }
    ASSERT_TRUE(c.rows.back().operand);
    EXPECT_EQ(c.rows.back().operand->spill, std::nullopt);
    // Both stores are possible, and neither is named as the one that counts.
    ASSERT_EQ(c.pointers.size(), 3u);
    for (const auto i : {0u, 1u}) {
        EXPECT_EQ(c.pointers[i].role, "write");
        EXPECT_EQ(c.pointers[i].kind, "frame");
        EXPECT_EQ(c.pointers[i].offset, 32);
        EXPECT_EQ(c.pointers[i].source_position, i);
    }
    EXPECT_EQ(c.pointers[2].role, "source");
    EXPECT_EQ(c.pointers[2].kind, "frame");
    EXPECT_EQ(c.pointers[2].offset, 32);
}

TEST(IndexTransfers, PointerFactsNameObjectsAndTheStoreThatReachesACall) {
    const auto scan = [](const Bytes& bytes) {
        Image image(Architecture::X86_64, bytes.size());
        image.format_ = peelf::Format::PE;
        const std::array bodies{Extent{0x1000, 0x1000 + bytes.size()}};
        Capture c;
        EXPECT_TRUE(c.scan(image, bytes, bodies));
        return c.pointers;
    };
    const auto local = scan({0x48, 0x83, 0xec, 0x48,       // sub rsp,48h
                             0x48, 0x89, 0x4c, 0x24, 0x28, // mov [rsp+28h],rcx
                             0x48, 0x89, 0x54, 0x24, 0x28, // mov [rsp+28h],rdx
                             0x48, 0x8d, 0x4c, 0x24, 0x20, // lea rcx,[rsp+20h]
                             0xe8, 0,    0,    0,    0});  // call
    // The first store is overwritten before anything can read it.
    ASSERT_EQ(local.size(), 3u);
    EXPECT_EQ(local[0].role, "write");
    EXPECT_EQ(local[0].source_position, 1u);
    EXPECT_EQ(local[1].role, "content");
    EXPECT_EQ(local[1].definition, 0x1009u);
    EXPECT_EQ(local[1].offset, local[0].offset);
    EXPECT_EQ(local[2].role, "argument");
    EXPECT_EQ(local[2].kind, "frame");
    EXPECT_EQ(*local[2].offset + 8, *local[0].offset);

    const auto fields = scan({0x48, 0x8b, 0x05, 0x79, 0, 0, 0, // mov rax,[1080h]
                              0x48, 0x89, 0x50, 0x10,          // mov [rax+10h],rdx
                              0x48, 0x8b, 0x41, 0x18,          // mov rax,[rcx+18h]
                              0xff, 0x50, 0x20});              // call [rax+20h]
    ASSERT_EQ(fields.size(), 2u);
    EXPECT_EQ(fields[0].kind, "pointee");
    EXPECT_EQ(fields[0].base, 0x1080u);
    EXPECT_EQ(fields[0].offset, 16);
    EXPECT_EQ(fields[0].source_position, 1u);
    EXPECT_EQ(fields[1].role, "source");
    EXPECT_EQ(fields[1].kind, "field");
    EXPECT_EQ(fields[1].position, 0u);
    EXPECT_EQ(fields[1].offset, 24);
    EXPECT_EQ(fields[1].next, 32);

    const auto result = scan({0xe8, 0, 0, 0, 0,   // call
                              0xff, 0x50, 0x08}); // call [rax+8]
    ASSERT_EQ(result.size(), 1u);
    EXPECT_EQ(result[0].kind, "result_field");
    EXPECT_EQ(result[0].base, 0x1000u);
    EXPECT_EQ(result[0].offset, 8);

    // A pointer read from the frame is passed on after paths that agree on it.
    const auto passed = scan({0x48, 0x83, 0xec, 0x28,       // sub rsp,28h
                              0x48, 0x8b, 0x4c, 0x24, 0x50, // mov rcx,[rsp+50h]
                              0x74, 0x01, 0x90,             // je +1; nop
                              0xe8, 0, 0, 0, 0});           // call
    ASSERT_EQ(passed.size(), 1u);
    EXPECT_EQ(passed[0].role, "argument");
    EXPECT_EQ(passed[0].kind, "loaded");
    EXPECT_EQ(passed[0].loaded_kind, "frame");
    EXPECT_EQ(passed[0].definition, 0x1004u);
}

TEST(IndexTransfers, NestedExtentEndInvalidatesReceiverAndAdjacentLoads) {
    const Bytes bytes{0x90, 0x48, 0x8b, 0x01, 0xff, 0x50, 8, // inner ends before call [rax+8]
                      0x48, 0x8b, 0x05, 1,    0,    0,    0, 0xff, 0xd0};
    Image image(Architecture::X86_64, bytes.size());
    image.format_ = peelf::Format::PE;
    const std::array ranges{Extent{0x1000, 0x1010}, Extent{0x1001, 0x1004}, Extent{0x1007, 0x100e}};
    for (auto scanner : {scan_transfers, scan_function_transfers}) {
        Capture c;
        ASSERT_TRUE(c.scan(image, bytes, ranges, scanner));
        ASSERT_EQ(c.rows.size(), 2u);
        ASSERT_TRUE(c.rows.front().operand);
        EXPECT_FALSE(c.rows.front().operand->slot_offset);
        EXPECT_FALSE(c.rows.front().operand->receiver_entry);
        ASSERT_TRUE(c.rows.back().operand);
        EXPECT_FALSE(c.rows.back().operand->storage);
        EXPECT_FALSE(c.rows.back().loaded_slot);
        EXPECT_TRUE(c.pointers.empty());
        auto unknown_abi = image;
        unknown_abi.format_ = peelf::Format::ELF;
        Capture adjacent;
        ASSERT_TRUE(adjacent.scan(unknown_abi, bytes, ranges, scanner));
        ASSERT_EQ(adjacent.rows.size(), 2u);
        EXPECT_FALSE(adjacent.rows.back().loaded_slot);
    }
}

TEST(IndexTransfers, NonterminalRegisterJumpDoesNotEmitCallFacts) {
    const Bytes bytes{0x48, 0x89, 0xd1, 0xff, 0xe1, 0x90}; // mov rcx,rdx; jmp rcx; nop
    Image image(Architecture::X86_64, bytes.size());
    image.format_ = peelf::Format::PE;
    const std::array ranges{Extent{0x1000, 0x1006}};
    Capture functions, audit;
    ASSERT_TRUE(functions.functions(image, bytes, ranges));
    EXPECT_TRUE(functions.rows.empty());
    EXPECT_TRUE(functions.pointers.empty());
    ASSERT_TRUE(audit.scan(image, bytes, ranges));
    ASSERT_EQ(audit.rows.size(), 1u);
    EXPECT_EQ(audit.rows.front().kind, "dispatch");
    EXPECT_TRUE(audit.rows.front().inputs.empty());
    EXPECT_TRUE(audit.pointers.empty());
    Capture terminal;
    ASSERT_TRUE(terminal.functions(image, bytes, std::array{Extent{0x1000, 0x1005}}));
    ASSERT_EQ(terminal.rows.size(), 1u);
    EXPECT_EQ(terminal.rows.front().kind, "indirect_tail_candidate");
    EXPECT_EQ(terminal.pointers.size(), 2u);
}

const peelf::index::AbiInput* input(const Transfer& row, std::string_view bank, Address index) {
    const auto it = std::ranges::find_if(
        row.inputs, [&](const auto& item) { return item.bank == bank && item.index == index; });
    return it == row.inputs.end() ? nullptr : &*it;
}

TEST(IndexTransfers, Win64InputsSeparateSpillsShadowSpaceAndIntegerAndVectorLanes) {
    const Bytes bytes{0x48, 0x83, 0xec, 0x38,                // sub rsp,56
                      0x48, 0x89, 0x4c, 0x24, 0x18,          // save incoming rcx in shadow space
                      0x4c, 0x8b, 0x44, 0x24, 0x18,          // mov r8,[rsp+24]
                      0x48, 0x89, 0x54, 0x24, 0x20,          // mov [rsp+32],rdx
                      0xc7, 0x44, 0x24, 0x28, 5,    0, 0, 0, // mov dword [rsp+40],5
                      0xb9, 0x25, 0,    0,    0,             // mov ecx,37
                      0xf2, 0x0f, 0x10, 0xca,                // movsd xmm1,xmm2
                      0xff, 0xd0, 0xff, 0xd0};               // call rax twice
    Image image(Architecture::X86_64, bytes.size());
    image.format_ = peelf::Format::PE;
    Capture c;
    ASSERT_TRUE(c.scan(image, bytes));
    ASSERT_EQ(c.rows.size(), 2u);
    const auto& call = c.rows[0];
    const auto* first = input(call, "gpr", 0);
    const auto* third = input(call, "gpr", 2);
    const auto* fp = input(call, "xmm", 1);
    const auto* fifth = input(call, "stack", 0);
    const auto* sixth = input(call, "stack", 1);
    ASSERT_TRUE(first && third && fp && fifth && sixth);
    EXPECT_EQ(first->value, 37u);
    EXPECT_EQ(first->width, 4u);
    EXPECT_EQ(third->source_position, 0u);
    EXPECT_EQ(third->spill, 0x1004u);
    EXPECT_EQ(fp->source_bank, "xmm");
    EXPECT_EQ(fp->source_position, 2u);
    EXPECT_EQ(fifth->stack_offset, 32u);
    EXPECT_EQ(fifth->source_position, 1u);
    EXPECT_EQ(sixth->stack_offset, 40u);
    EXPECT_EQ(sixth->value, 5u);
    EXPECT_EQ(sixth->width, 4u);
    EXPECT_FALSE(input(call, "stack", 2));
    EXPECT_TRUE(c.rows[1].inputs.empty());
}

TEST(IndexTransfers, PrivateSpillKeepsGlobalAndFieldReadsButNotPossibleAliases) {
    for (bool global : {false, true}) {
        const auto scan = [&](const Bytes& middle) {
            Bytes bytes{0x48, 0x83, 0xec, 0x38};
            if (global)
                bytes.insert(bytes.end(), {0x48, 0x8b, 0x05, 0x75, 0, 0, 0}); // [1080h]
            else
                bytes.insert(bytes.end(), {0x48, 0x8b, 0x43, 8});             // [rbx+8]
            bytes.insert(bytes.end(), {0x48, 0x8b, 0, 0x48, 0x8b, 0x40, 0x18, // vfptr, slot 3
                                       0x48, 0x89, 0x44, 0x24, 0x28});        // [rsp+40]
            bytes.insert(bytes.end(), middle.begin(), middle.end());
            if (global) {
                const auto disp = static_cast<std::uint8_t>(0x80 - bytes.size() - 7);
                bytes.insert(bytes.end(), {0x48, 0x8b, 0x0d, disp, 0, 0, 0});
            } else {
                bytes.insert(bytes.end(), {0x48, 0x8b, 0x4b, 8});
            }
            bytes.insert(bytes.end(), {0xff, 0x54, 0x24, 0x28});
            Image image(Architecture::X86_64, bytes.size());
            image.format_ = peelf::Format::PE;
            Capture c;
            EXPECT_TRUE(c.scan(image, bytes));
            return c.rows.back().operand;
        };
        const auto kept = scan({0x89, 0x54, 0x24, 0x24});
        ASSERT_TRUE(kept && kept->spill);
        EXPECT_EQ(kept->slot_offset, 24u);
        EXPECT_LT(*kept->slot_load, *kept->spill);
        for (const Bytes& change : std::vector<Bytes>{{0x89, 0x54, 0x24, 0x2c}, // overlap
                                                      {0x48, 0x89, 0x17},       // unknown write
                                                      {0x74, 1, 0x90}}) {       // join
            const auto lost = scan(change);
            ASSERT_TRUE(lost);
            EXPECT_FALSE(lost->slot_offset);
        }
    }
}

TEST(IndexTransfers, SavedVirtualSlotIsNotAReceiverBindingOrAnOutgoingArgument) {
    const auto scan = [](std::uint8_t slot, Win64CallBounds bound, const Bytes& before,
                         const Bytes& after) {
        Bytes bytes{0x48, 0x83, 0xec, 0x48,                // sub rsp,72
                    0x48, 0x8b, 0x44, 0x24, 0x38,          // load receiver
                    0x48, 0x8b, 0,    0x48, 0x8b, 0x40, 8, // vfptr, slot 1
                    0x48, 0x89, 0x44, 0x24, slot};
        bytes.insert(bytes.end(), before.begin(), before.end());
        bytes.insert(bytes.end(), {0xff, 0xd2,                     // call rdx
                                   0x48, 0x8b, 0x4c, 0x24, 0x38}); // reload receiver
        bytes.insert(bytes.end(), after.begin(), after.end());
        bytes.insert(bytes.end(), {0xff, 0x54, 0x24, slot});
        Image image(Architecture::X86_64, bytes.size());
        image.format_ = peelf::Format::PE;
        Capture c;
        EXPECT_TRUE(c.scan(image, bytes, {}, scan_transfers,
                           [&](Address, Address, std::optional<Address>) { return bound; }));
        return c.rows.back();
    };
    const Win64CallBounds fixed{72, 40};
    const auto kept = scan(40, fixed,
                           {0x48, 0x8d, 0x4c, 0x24, 0x40, // unrelated local
                            0xff, 0xd2},                  // second nested call
                           {0x89, 0x54, 0x24, 0x20});     // disjoint write
    ASSERT_TRUE(kept.operand);
    EXPECT_EQ(kept.operand->slot_offset, 8u);
    EXPECT_EQ(kept.operand->spill, 0x1010u);
    EXPECT_EQ(kept.operand->slot_load, 0x100cu);
    EXPECT_FALSE(kept.operand->address);
    EXPECT_FALSE(kept.operand->receiver_entry);
    ASSERT_NE(input(kept, "gpr", 0), nullptr);
    EXPECT_EQ(input(kept, "gpr", 0)->kind, "stack_load");
    EXPECT_FALSE(input(kept, "stack", 1));
    const Bytes local_address{0x48, 0x8d, 0x4c, 0x24, 0x28}; // lea rcx,[rsp+40]
    const Win64CallBounds member{72, 40, false, true};
    const auto dispatch = scan(48, member, local_address, {});
    ASSERT_TRUE(dispatch.operand);
    EXPECT_EQ(dispatch.operand->slot_offset, 8u);
    EXPECT_FALSE(dispatch.operand->receiver_entry);
    // An addition can move an address to another word, or away from this one.
    const auto moved = [](std::uint8_t offset, const Bytes& steps) {
        Bytes out{0x48, 0x8d, 0x4c, 0x24, offset}; // lea rcx,[rsp+offset]
        out.insert(out.end(), steps.begin(), steps.end());
        return out;
    };
    const Bytes down_8{0x48, 0x83, 0xe9, 8}, up_16{0x48, 0x83, 0xc1, 16};
    for (const auto& elsewhere :
         {scan(40, fixed, moved(72, down_8), {}), scan(40, member, moved(48, up_16), {}),
          scan(40, member, moved(24, down_8), {}),
          scan(40, member, moved(48, {0x48, 0xff, 0xc1}), {})}) { // inc rcx
        ASSERT_TRUE(elsewhere.operand);
        EXPECT_EQ(elsewhere.operand->slot_offset, 8u);
        EXPECT_FALSE(elsewhere.operand->receiver_entry);
    }
    for (const auto& reached :
         {scan(40, member, moved(64, {0x48, 0x83, 0xe9, 24}), {}),
          scan(40, member, moved(16, {0x48, 0x83, 0xc1, 24}), {}),
          scan(40, member, moved(64, {0x48, 0x81, 0xe9, 24, 0, 0, 0}), {}),
          scan(40, member, moved(64, {0x48, 0x83, 0xc1, 0xe8}), {}), // add rcx,-24
          scan(40, member, moved(64, {0x48, 0x83, 0xe9, 20}), {}),   // its high half
          scan(40, member, moved(48, {0x48, 0xff, 0xc9}), {}),       // its last byte
          scan(40, member, moved(56, {0x48, 0x83, 0xe9, 8, 0x48, 0x83, 0xe9, 8}), {}),
          scan(40, member, moved(56, {0x48, 0x89, 0xc8, 0x48, 0x83, 0xe8, 16}), {})}) { // copy
        ASSERT_TRUE(reached.operand);
        EXPECT_FALSE(reached.operand->slot_offset);
    }
    const Bytes receiver_address{0x48, 0x8d, 0x4c, 0x24, 0x38};
    const auto rewritten = scan(40, member, receiver_address, {});
    ASSERT_TRUE(rewritten.operand);
    EXPECT_EQ(rewritten.operand->slot_offset, 8u);
    EXPECT_FALSE(rewritten.operand->receiver_entry);
    ASSERT_NE(input(rewritten, "gpr", 0), nullptr);
    EXPECT_EQ(input(rewritten, "gpr", 0)->kind, "stack_load");
    // Every path into the join keeps both words.
    for (const auto& joined :
         {scan(40, fixed, {}, {0x74, 1, 0x90}), scan(40, fixed, {0x74, 1, 0x90}, {}),
          scan(40, fixed, {0x74, 2, 0xff, 0xd2}, {}), // one arm calls
          scan(40, fixed, {0x75, 4, 0xff, 0xd2, 0xeb, 1, 0x90}, {}),
          // No register ever held an address in this frame.
          scan(40, fixed, {0x74, 3, 0x48, 0x89, 0x17}, {})}) {
        ASSERT_TRUE(joined.operand);
        EXPECT_EQ(joined.operand->slot_offset, 8u);
        EXPECT_EQ(joined.operand->spill, 0x1010u);
        EXPECT_FALSE(joined.operand->receiver_entry);
    }
    for (const auto& lost :
         {scan(24, fixed, {}, {}),                             // shadow space
          scan(32, fixed, {}, {}),                             // writable fifth parameter
          scan(40, {72, {}}, {}, {}),                          // unknown outgoing extent
          scan(40, {64, 32}, {}, {}),                          // incompatible allocation
          scan(48, fixed, local_address, {}),                  // escaped aggregate field at +8
          scan(40, member, local_address, {}),                 // direct escape even with a type
          scan(40, fixed, receiver_address, {}),               // exposed receiver home
          scan(48, {{}, 40, false, true}, local_address, {}),  // unverified frame
          scan(40, fixed, {0x48, 0x8d, 0x4c, 0x24, 0x2c}, {}), // interior escape
          scan(40, fixed, {0x48, 0x8d, 0x0c, 0xc4}, {}),       // indexed escape
          scan(40, fixed, {0x48, 0x8d, 0x44, 0x24, 0x40, 0x48, 0x8d, 0x0c, 0x03},
               {}),                                      // frame-derived index
          scan(40, fixed, {0x48, 0x83, 0xec, 8}, {}),    // second allocation
          scan(40, fixed, {}, {0x58}),                   // pop changes coordinates
          scan(40, fixed, {}, {0x89, 0x54, 0x24, 0x2c}), // high half
          scan(40, fixed, {}, {0x48, 0x89, 0x17}),       // possible alias
          scan(40, fixed, {}, {0x31, 0xc9}),             // clobbered receiver
          // One arm writes the saved word, the receiver or an unknown place.
          scan(40, fixed, {0x74, 5, 0x48, 0x89, 0x54, 0x24, 0x28}, {}),
          scan(40, fixed, {0x74, 5, 0x48, 0x89, 0x54, 0x24, 0x38}, {}),
          scan(40, fixed, {0x48, 0x8d, 0x4c, 0x24, 0x40, 0x74, 3, 0x48, 0x89, 0x17}, {}),
          scan(40, fixed, {}, {0x74, 5, 0x48, 0x89, 0x54, 0x24, 0x28}),
          scan(40, fixed, {}, {0x74, 3, 0x48, 0x89, 0x17}),
          scan(40, fixed, {}, {0x74, 2, 0x31, 0xc9}), // clobbered receiver
          scan(40, fixed, {}, {0x75, 0xf7})}) {       // loop
        ASSERT_TRUE(lost.operand);
        EXPECT_FALSE(lost.operand->slot_offset);
    }
}

// An address at an unknown distance from a frame offset can reach the saved
// word from below or above, so the saved target is only possible.
TEST(IndexTransfers, IndexedFrameAddressLeavesATypedSavedSlotPossible) {
    const auto scan = [](bool typed, const Bytes& before, const Bytes& after) {
        Bytes bytes{0x48, 0x83, 0xec, 0x68,                // sub rsp,104
                    0x48, 0x8b, 0x4c, 0x24, 0x38,          // loop: load receiver
                    0x48, 0x8b, 0x01, 0x48, 0x8b, 0x40, 8, // vfptr, slot 1
                    0x48, 0x89, 0x44, 0x24, 0x28};         // save it at +40
        const auto add = [&](const Bytes& more) {
            bytes.insert(bytes.end(), more.begin(), more.end());
        };
        add(before);
        add({0x48, 0x8b, 0x4c, 0x24, 0x38}); // reload receiver
        const auto site = 0x1000 + bytes.size();
        add({0xff, 0x54, 0x24, 0x28});
        add(after);
        add({0x75, static_cast<std::uint8_t>(4 - static_cast<int>(bytes.size()) - 2)}); // jne loop
        Image image(Architecture::X86_64, bytes.size());
        image.format_ = peelf::Format::PE;
        Capture c;
        EXPECT_TRUE(
            c.scan(image, bytes, {}, scan_transfers, [&](Address, Address, std::optional<Address>) {
                return Win64CallBounds{104, 40, false, typed};
            }));
        const auto row =
            std::ranges::find_if(c.rows, [&](const auto& r) { return r.site == site; });
        EXPECT_NE(row, c.rows.end());
        return row == c.rows.end() ? Transfer{} : *row;
    };
    const Bytes call{0xff, 0xd2};                      // call rdx
    const Bytes above{0x48, 0x8d, 0x4c, 0x04, 0x40};   // lea rcx,[rsp+rax+64]
    const Bytes below{0x48, 0x8d, 0x4c, 0xc4, 0x20};   // lea rcx,[rsp+rax*8+32]
    const Bytes at_slot{0x48, 0x8d, 0x4c, 0xc4, 0x28}; // lea rcx,[rsp+rax*8+40]
    const Bytes as_index{0x48, 0x8d, 0x4c, 0x24, 0x40, // lea rcx,[rsp+64]
                         0x48, 0x8d, 0x0c, 0x0b};      // lea rcx,[rbx+rcx]
    const Bytes added{0x48, 0x8d, 0x4c, 0x24, 0x40,    // lea rcx,[rsp+64]
                      0x48, 0x01, 0xd9};               // add rcx,rbx
    const Bytes added_to{0x48, 0x8d, 0x4c, 0x24, 0x40, // lea rcx,[rsp+64]
                         0x48, 0x01, 0xcb};            // add rbx,rcx
    // The step moves the address that the previous round left.
    const Bytes step{0x48, 0x83, 0xeb, 8};           // sub rbx,8
    const Bytes later{0x48, 0x8d, 0x5c, 0x24, 0x40}; // lea rbx,[rsp+64]
    const auto join = [](std::initializer_list<Bytes> parts) {
        Bytes out;
        for (const auto& part : parts)
            out.insert(out.end(), part.begin(), part.end());
        return out;
    };
    // Before the call through the slot, between other calls, or only later in the loop.
    for (const auto& [before, after] :
         {std::pair{above, Bytes{}}, std::pair{join({above, call}), Bytes{}},
          std::pair{join({call, above, call, call}), Bytes{}},
          std::pair{join({below, call}), Bytes{}}, std::pair{join({as_index, call}), Bytes{}},
          std::pair{join({added, call}), Bytes{}}, std::pair{Bytes{}, join({above, call})},
          std::pair{call, join({above, call})}, std::pair{join({added_to, call}), Bytes{}},
          std::pair{call, join({as_index, call})}, std::pair{call, join({added, call})},
          std::pair{call, join({added_to, call})}, std::pair{join({step, call}), later}}) {
        const auto kept = scan(true, before, after);
        ASSERT_TRUE(kept.operand);
        EXPECT_EQ(kept.operand->slot_offset, 8u);
        EXPECT_EQ(kept.operand->spill, 0x1010u);
        // Nothing shows that the callee left the word or the receiver alone.
        EXPECT_FALSE(kept.operand->receiver_entry);
        EXPECT_FALSE(kept.operand->address);
        const auto untyped = scan(false, before, after);
        ASSERT_TRUE(untyped.operand);
        // Forming an address writes nothing. Only a callee can use it.
        const bool called = !before.empty() && before != above;
        EXPECT_EQ(untyped.operand->slot_offset.has_value(), !called);
        EXPECT_FALSE(untyped.operand->receiver_entry);
    }
    const Bytes overwrite{0x48, 0x89, 0x54, 0x24, 0x28}; // mov [rsp+40],rdx
    const Bytes through{0x48, 0x89, 0x11};               // mov [rcx],rdx
    const Bytes high_half{0x89, 0x54, 0x24, 0x2c};       // mov [rsp+44],edx
    const Bytes copied{0x48, 0x89, 0xe1};                // mov rcx,rsp
    const Bytes scaled{0x48, 0x8d, 0x4c, 0x24, 0x40,     // lea rcx,[rsp+64]
                       0x48, 0x8d, 0x0c, 0x4b};          // lea rcx,[rbx+rcx*2]
    for (const auto& before :
         {join({at_slot, call}), join({above, overwrite}), join({above, call, overwrite}),
          join({above, through}), join({above, high_half}), join({copied, call}),
          join({scaled, call})}) {
        const auto lost = scan(true, before, {});
        ASSERT_TRUE(lost.operand);
        EXPECT_FALSE(lost.operand->slot_offset);
        EXPECT_FALSE(lost.operand->receiver_entry);
    }
    // The same moves have the same effect on the next round of a loop.
    const auto moved = [](std::uint8_t offset, std::uint8_t back) {
        return Bytes{0x48, 0x8d, 0x4c, 0x24, offset, // lea rcx,[rsp+offset]
                     0x74, 0x01, 0x90,               // on both paths
                     0x48, 0x89, 0xc8,               // mov rax,rcx
                     0x48, 0x83, 0xe8, back};        // sub rax,back
    };
    for (const auto& after : {join({scaled, call}), join({moved(64, 24), call}),
                              join({moved(64, 20), call}), join({moved(16, 0xe8), call})}) {
        const auto lost = scan(true, call, after);
        ASSERT_TRUE(lost.operand);
        EXPECT_FALSE(lost.operand->slot_offset);
    }
    for (const auto& after : {join({moved(64, 8), call}), join({moved(16, 8), call})}) {
        const auto kept = scan(true, call, after);
        ASSERT_TRUE(kept.operand);
        EXPECT_EQ(kept.operand->slot_offset, 8u);
        EXPECT_FALSE(kept.operand->receiver_entry);
    }
}

// The first round can start at the bottom of the loop, and a later round can
// start with an address that the bottom formed.
TEST(IndexTransfers, FrameAddressOfALaterRoundReachesTheSavedSlot) {
    const auto scan = [](const Bytes& entry, bool below, const Bytes& before, const Bytes& after) {
        Bytes bytes{0x48, 0x83, 0xec, 0x68}; // sub rsp,104
        const auto add = [&](const Bytes& more) {
            bytes.insert(bytes.end(), more.begin(), more.end());
        };
        add(entry);
        if (below)
            add({0xeb, 0}); // jmp to the bottom
        const auto header = bytes.size();
        add({0x48, 0x8b, 0x4c, 0x24, 0x38,          // loop: load receiver
             0x48, 0x8b, 0x01, 0x48, 0x8b, 0x40, 8, // vfptr, slot 1
             0x48, 0x89, 0x44, 0x24, 0x28});        // save it at +40
        add(before);
        add({0xff, 0xd2,                     // call rdx
             0x48, 0x8b, 0x4c, 0x24, 0x38}); // reload receiver
        const auto site = 0x1000 + bytes.size();
        add({0xff, 0x54, 0x24, 0x28});
        if (below)
            bytes[header - 1] = static_cast<std::uint8_t>(bytes.size() - header);
        add(after);
        add({0x75, static_cast<std::uint8_t>(header - bytes.size() - 2)}); // jne loop
        Image image(Architecture::X86_64, bytes.size());
        image.format_ = peelf::Format::PE;
        Capture c;
        EXPECT_TRUE(
            c.scan(image, bytes, {}, scan_transfers, [&](Address, Address, std::optional<Address>) {
                return Win64CallBounds{104, 40, false, true};
            }));
        const auto row =
            std::ranges::find_if(c.rows, [&](const auto& r) { return r.site == site; });
        EXPECT_NE(row, c.rows.end());
        if (row == c.rows.end())
            return false;
        EXPECT_TRUE(row->operand);
        if (!row->operand)
            return false;
        EXPECT_FALSE(row->operand->receiver_entry);
        if (row->operand->slot_offset) {
            EXPECT_EQ(*row->operand->slot_offset, 8u);
        }
        return row->operand->slot_offset.has_value();
    };
    const auto lea = [](std::uint8_t to, std::uint8_t offset) { // lea to,[rsp+offset]
        return Bytes{0x48, 0x8d, static_cast<std::uint8_t>(0x44 | to << 3), 0x24, offset};
    };
    const auto join = [](std::initializer_list<Bytes> parts) {
        Bytes out;
        for (const auto& part : parts)
            out.insert(out.end(), part.begin(), part.end());
        return out;
    };
    constexpr std::uint8_t rcx = 1, rbx = 3, rsi = 6;
    const Bytes call{0xff, 0xd2};
    for (const bool below : {false, true}) {
        EXPECT_FALSE(scan({}, below, {}, join({lea(rcx, 40), call})));
        EXPECT_FALSE(scan({}, below, {}, join({lea(rcx, 44), call})));
        EXPECT_TRUE(scan({}, below, {}, join({lea(rcx, 64), call})));
        EXPECT_TRUE(scan({}, below, {}, join({lea(rcx, 48), call})));
    }
    const Bytes down_24{0x48, 0x8d, 0x4b, 0xe8};    // lea rcx,[rbx-24]
    const Bytes from_rsi{0x48, 0x8d, 0x5e, 0xf0};   // lea rbx,[rsi-16]
    const Bytes step{0x48, 0x83, 0xeb, 8};          // sub rbx,8
    const Bytes skip{0x74, 5};                      // je over one lea
    const Bytes pass{0x48, 0x89, 0xd9, 0xff, 0xd2}; // mov rcx,rbx; call rdx
    const auto rbx_80 = lea(rbx, 80);
    for (const bool below : {false, true}) {
        // The first round forms +56. Only a later one forms +40.
        EXPECT_FALSE(scan(rbx_80, below, down_24, lea(rbx, 64)));
        EXPECT_FALSE(scan(rbx_80, below, down_24, lea(rbx, 68)));
        EXPECT_FALSE(scan(rbx_80, below, down_24, join({lea(rbx, 96), skip, lea(rbx, 64)})));
        EXPECT_FALSE(scan(join({rbx_80, lea(rsi, 80)}), below, down_24, from_rsi));
        // rcx=rsi-12, then rsi=rbx-12: the address takes two rounds.
        const auto late = [&](std::uint8_t offset) {
            return scan(join({rbx_80, lea(rsi, 80)}), below, {0x48, 0x8d, 0x4e, 0xf4},
                        join({{0x48, 0x8d, 0x73, 0xf4}, lea(rbx, offset)}));
        };
        EXPECT_FALSE(late(64));
        EXPECT_TRUE(late(72));
        EXPECT_TRUE(scan(rbx_80, below, down_24, {}));
        EXPECT_TRUE(scan(rbx_80, below, down_24, lea(rbx, 72)));
        EXPECT_TRUE(scan(rbx_80, below, down_24, lea(rbx, 88)));
        EXPECT_TRUE(scan(join({rbx_80, lea(rsi, 96)}), below, down_24, from_rsi));
        // A walk of unknown length leaves the slot possible, as an index does.
        EXPECT_TRUE(scan(lea(rbx, 64), below, {}, join({step, pass})));
    }
    // More addresses than the scan follows can include the slot.
    const auto many = [&](std::uint8_t last) {
        return join({lea(rbx, 72), skip, lea(rbx, 80), skip, lea(rbx, 88), skip, lea(rbx, 96), skip,
                     lea(rbx, last)});
    };
    EXPECT_FALSE(scan(rbx_80, false, down_24, many(64)));
}

TEST(IndexTransfers, IndexedFrameAddressLeavesAReceiverReadTwicePossible) {
    const auto scan = [](bool typed, bool deep, const Bytes& between, const Bytes& after) {
        const Bytes receiver = deep ? Bytes{0x48, 0x8b, 0x43, 0x10,  // mov rax,[rbx+16]
                                            0x48, 0x8b, 0x40, 0x08}  // mov rax,[rax+8]
                                    : Bytes{0x48, 0x8b, 0x43, 0x10}; // mov rax,[rbx+16]
        Bytes bytes{0x48, 0x83, 0xec, 0x68,                          // sub rsp,104
                    0x48, 0x8d, 0x54, 0x04, 0x40};                   // lea rdx,[rsp+rax+64]
        const auto add = [&](const Bytes& more) {
            bytes.insert(bytes.end(), more.begin(), more.end());
        };
        add(receiver);
        add({0x48, 0x89, 0x44, 0x24, 0x30}); // save the receiver at +48
        add(between);
        add(receiver);
        add({0x48, 0x8b, 0x00, 0x48, 0x8b, 0x40, 0x08, // vfptr, slot 1
             0x48, 0x89, 0x44, 0x24, 0x28});           // save it at +40
        add(after);
        add({0x48, 0x8b, 0x4c, 0x24, 0x30}); // reload receiver
        const auto site = 0x1000 + bytes.size();
        add({0xff, 0x54, 0x24, 0x28});
        Image image(Architecture::X86_64, bytes.size());
        image.format_ = peelf::Format::PE;
        Capture c;
        EXPECT_TRUE(
            c.scan(image, bytes, {}, scan_transfers, [&](Address, Address, std::optional<Address>) {
                return Win64CallBounds{104, 40, false, typed};
            }));
        const auto row =
            std::ranges::find_if(c.rows, [&](const auto& r) { return r.site == site; });
        EXPECT_NE(row, c.rows.end());
        return row == c.rows.end() ? Transfer{} : *row;
    };
    const Bytes call{0xff, 0xd2}; // call rdx
    for (bool deep : {false, true})
        for (const auto& after : {Bytes{}, call}) {
            const auto kept = scan(true, deep, {}, after);
            ASSERT_TRUE(kept.operand);
            EXPECT_EQ(kept.operand->slot_offset, 8u);
            EXPECT_FALSE(kept.operand->receiver_entry);
            const auto untyped = scan(false, deep, {}, after);
            ASSERT_TRUE(untyped.operand);
            EXPECT_FALSE(untyped.operand->slot_offset);
            // A write through another pointer, or a call, can change the field.
            for (const auto& changed : {Bytes{0x48, 0x89, 0x11}, call}) { // mov [rcx],rdx
                const auto lost = scan(true, deep, changed, after);
                ASSERT_TRUE(lost.operand);
                EXPECT_FALSE(lost.operand->slot_offset);
            }
        }
}

TEST(IndexTransfers, WritableGlobalReloadCannotBindTheSavedReceiver) {
    const Bytes bytes{0x48, 0x83, 0xec, 0x38,                   // sub rsp,56
                      0x48, 0x8b, 0x05, 0x75, 0,    0,    0,    // receiver at 1080h
                      0x48, 0x8b, 0,    0x48, 0x8b, 0x40, 8,    // vfptr, slot 1
                      0x48, 0x89, 0x44, 0x24, 0x28, 0xff, 0xd2, // save target, call rdx
                      0x48, 0x8b, 0x0d, 0x60, 0,    0,    0,    // reload from 1080h
                      0xff, 0x54, 0x24, 0x28};
    Image image(Architecture::X86_64, bytes.size());
    image.format_ = peelf::Format::PE;
    for (bool typed : {false, true}) {
        Capture c;
        ASSERT_TRUE(c.scan(image, bytes, {}, scan_transfers,
                           [&](Address, Address site, std::optional<Address>) {
                               return Win64CallBounds{56, 32, false, typed && site == 0x1020};
                           }));
        const auto& call = c.rows.back();
        ASSERT_TRUE(call.operand);
        EXPECT_EQ(call.operand->slot_offset.has_value(), typed);
        EXPECT_FALSE(call.operand->receiver_entry);
        EXPECT_FALSE(call.operand->address);
        const auto* reload = input(call, "gpr", 0);
        ASSERT_NE(reload, nullptr);
        EXPECT_EQ(reload->kind, "global_load");
        EXPECT_EQ(reload->definition, 0x1019u);
    }
}

TEST(IndexTransfers, ProbedFrameRequiresAnIndependentSizeAndFreshTarget) {
    const Bytes bytes{
        0xb8, 0x08, 0x10, 0,    0,    0xe8, 0,    0,    0,    0, // mov eax,4104; call probe
        0x48, 0x29, 0xc4,                                        // sub rsp,rax
        0x48, 0x8b, 0x44, 0x24, 0x38, 0x48, 0x8b, 0,    0x48, 0x8b, 0x40, 8,    0x48, 0x89,
        0x44, 0x24, 0x28, 0xff, 0xd2, 0x48, 0x8b, 0x4c, 0x24, 0x38, 0xff, 0x54, 0x24, 0x28};
    Image image(Architecture::X86_64, bytes.size());
    image.format_ = peelf::Format::PE;
    for (const auto& bounds :
         {Win64CallBounds{4104, 32}, Win64CallBounds{4096, 32}, Win64CallBounds{{}, 32}}) {
        Capture c;
        ASSERT_TRUE(c.scan(image, bytes, {}, scan_transfers,
                           [&](Address, Address, std::optional<Address>) { return bounds; }));
        const auto& call = c.rows.back();
        ASSERT_TRUE(call.operand);
        EXPECT_EQ(call.operand->slot_offset.has_value(), bounds.frame_bytes == 4104);
        EXPECT_FALSE(call.operand->receiver_entry);
        ASSERT_NE(input(call, "gpr", 0), nullptr);
        EXPECT_EQ(input(call, "gpr", 0)->displacement, 56);
    }
}

TEST(IndexTransfers, ConditionalStackCopyHasArmsButNoInventedReload) {
    const Bytes bytes{0x48, 0x83, 0xec, 0x38,             // sub rsp,56
                      0x48, 0x8d, 5,    0x35, 0,    0, 0, // lea rax,[1040h]
                      0x48, 0x0f, 0x45, 0xc2,             // cmovne rax,rdx
                      0x48, 0x89, 0x44, 0x24, 0x20,       // mov [rsp+32],rax
                      0xe8, 0,    0,    0,    0};
    Image image(Architecture::X86_64, bytes.size());
    image.format_ = peelf::Format::PE;
    Capture c;
    ASSERT_TRUE(c.scan(image, bytes));
    EXPECT_FALSE(input(c.rows.back(), "stack", 0));
    ASSERT_EQ(c.pointers.size(), 2u);
    for (const auto& p : c.pointers) {
        EXPECT_EQ(p.role, "stack_argument");
        ASSERT_TRUE(p.selector);
        EXPECT_EQ(p.selector->site, 0x100bu);
        EXPECT_EQ(p.value, p.selector->taken ? std::nullopt : std::optional<Address>(0x1040));
    }
}

TEST(IndexTransfers, JoinedArgumentsKeepReloadAndSeparateKnownAndUnknownArms) {
    const Bytes bytes{0x48, 0x83, 0xec, 0x38,             // sub rsp,56
                      0x74, 0x0c,                         // unknown arm skips the store
                      0x48, 0x8d, 5,    0x33, 0,    0, 0, // lea rax,[1040h]
                      0x48, 0x89, 0x44, 0x24, 0x30,       // store selected value
                      0x48, 0x8b, 0x4c, 0x24, 0x30,       // joined load to rcx
                      0x48, 0x89, 0x4c, 0x24, 0x20,       // outgoing stack copy
                      0xe8, 0,    0,    0,    0};
    Image image(Architecture::X86_64, bytes.size());
    image.format_ = peelf::Format::PE;
    Capture c;
    ASSERT_TRUE(c.scan(image, bytes));
    const auto& call = c.rows.back();
    for (auto bank : {"gpr", "stack"}) {
        const auto* arg = input(call, bank, 0);
        ASSERT_TRUE(arg);
        EXPECT_EQ(arg->kind, "stack_load");
        EXPECT_EQ(arg->definition, 0x1012u);
        EXPECT_EQ(arg->displacement, -8);
        EXPECT_FALSE(arg->value);
    }
    EXPECT_EQ(input(call, "stack", 0)->spill, 0x1017u);
    EXPECT_FALSE(input(call, "gpr", 0)->spill);
    for (auto role : {"argument", "stack_argument"}) {
        unsigned arms{};
        for (const auto& p : c.pointers) {
            if (p.role != role)
                continue;
            ++arms;
            EXPECT_EQ(p.kind, "selection");
            EXPECT_EQ(p.position, 0u);
            ASSERT_TRUE(p.selector);
            EXPECT_EQ(p.selector->site, 0x1004u);
            EXPECT_EQ(p.value, p.selector->taken ? std::nullopt : std::optional<Address>(0x1040));
        }
        EXPECT_EQ(arms, 2u);
    }
}

TEST(IndexTransfers, OnlyPrivateWin64IncomingHomesSurviveNestedCalls) {
    for (bool expose : {false, true}) {
        Bytes bytes{0x48, 0x89, 0x4c, 0x24, 0x08,  // save rcx above our return address
                    0x48, 0x83, 0xec, 0x28,        // sub rsp,40
                    0x48, 0x89, 0x54, 0x24, 0x20}; // outgoing fifth argument
        if (expose)
            bytes.insert(bytes.end(), {0x48, 0x8d, 0x4c, 0x24, 0x30}); // pass &saved_rcx
        bytes.insert(bytes.end(), {0xff, 0xd0,                         // call rax
                                   0x48, 0x8b, 0x54, 0x24, 0x30,       // reload saved_rcx
                                   0xff, 0xd0});
        Image image(Architecture::X86_64, bytes.size());
        image.format_ = peelf::Format::PE;
        Capture c;
        ASSERT_TRUE(c.scan(image, bytes));
        ASSERT_EQ(c.rows.size(), 2u);
        EXPECT_FALSE(input(c.rows[1], "stack", 0));
        const auto* reload = input(c.rows[1], "gpr", 1);
        ASSERT_TRUE(reload);
        EXPECT_EQ(reload->kind, expose ? "stack_load" : "incoming");
        if (!expose) {
            EXPECT_EQ(reload->source_position, 0u);
            EXPECT_FALSE(input(c.rows[0], "stack", 2));
        }
    }
}

TEST(IndexTransfers, LocalAddressNeedsBoundedDirectCalleeAndPrivateFrameOnEveryPath) {
    for (bool expose : {false, true}) {
        for (bool bounded : {false, true}) {
            Bytes bytes{0x48, 0x83, 0xec, 0x38,             // sub rsp,56
                        0x48, 0x8d, 0x05, 0x35, 0,    0, 0, // lea rax,[0x1040]
                        0x48, 0x89, 0x44, 0x24, 0x20,       // save above shadow space
                        0x48, 0x89, 0x44, 0x24, 0x18,       // save in shadow space
                        0x74, 0x05};                        // skip one instruction
            if (expose)
                bytes.insert(bytes.end(), {0x48, 0x8d, 0x4c, 0x24, 0x20}); // lea rcx,[rsp+32]
            else
                bytes.insert(bytes.end(), {0xb9, 1, 0, 0, 0});       // mov ecx,1
            bytes.insert(bytes.end(), {0xe8, 0x0f, 0, 0, 0,          // call 0x1030
                                       0x48, 0x8b, 0x4c, 0x24, 0x18, // reload shadow slot
                                       0xff, 0x54, 0x24, 0x20});     // call [rsp+32]
            Image image(Architecture::X86_64, bytes.size(), 0x140000000);
            image.format_ = peelf::Format::PE;
            Capture c;
            ASSERT_TRUE(c.scan(image, bytes, {}, scan_transfers,
                               [&](Address, Address, std::optional<Address> target) {
                                   return Win64CallBounds{{}, {}, bounded && target == 0x1030};
                               }));
            ASSERT_EQ(c.rows.size(), 3u);
            const auto& call = c.rows.back();
            ASSERT_EQ(call.kind, "indirect_call");
            ASSERT_TRUE(call.operand);
            EXPECT_EQ(call.operand->address,
                      bounded && !expose ? std::optional<Address>(0x1040) : std::nullopt);
            const auto* shadow = input(call, "gpr", 0);
            ASSERT_TRUE(shadow);
            EXPECT_EQ(shadow->kind, "stack_load");
        }
    }
}

TEST(IndexTransfers, SysVStackStartsAtRspAndTailArgumentsSkipTheReturnAddress) {
    const Bytes bytes{0x90, 0x6a, 42,   0x89, 0xf7, // push 42; mov edi,esi
                      0xf2, 0x0f, 0x10, 0xfe,       // movsd xmm7,xmm6
                      0xff, 0xd0,                   // call rax
                      0x48, 0x89, 0x54, 0x24, 8,    // mov [rsp+8],rdx
                      0xff, 0xe0};                  // jmp rax
    Image image(Architecture::X86_64, bytes.size());
    image.elf = peelf::ElfHeader{.type = 2};
    const std::array ranges{Extent{0x1001, 0x100b}, Extent{0x100b, 0x1012}};
    Capture c;
    ASSERT_TRUE(c.functions(image, bytes, ranges));
    ASSERT_EQ(c.rows.size(), 2u);
    const auto* first = input(c.rows[0], "gpr", 0);
    const auto* fp = input(c.rows[0], "xmm", 7);
    const auto* pushed = input(c.rows[0], "stack", 0);
    const auto* tail = input(c.rows[1], "stack", 0);
    ASSERT_TRUE(first && fp && pushed && tail);
    EXPECT_EQ(first->source_position, 1u);
    EXPECT_EQ(first->width, 4u);
    EXPECT_EQ(fp->source_bank, "xmm");
    EXPECT_EQ(fp->source_position, 6u);
    EXPECT_EQ(pushed->value, 42u);
    EXPECT_EQ(pushed->stack_offset, 0u);
    EXPECT_EQ(tail->stack_offset, 8u);
    EXPECT_EQ(tail->source_position, 2u);
}

TEST(IndexTransfers, ArgumentAliasesAndPartialOverwritesCannotKeepOldPointers) {
    const Bytes bytes{0x48, 0x89, 0x4c, 0x24, 0x20, // mov [rsp+32],rcx
                      0x88, 0x54, 0x24, 0x24,       // mov [rsp+36],dl
                      0xb1, 7,                      // mov cl,7
                      0xb6, 7,                      // mov dh,7
                      0xc5, 0xf5, 0xef, 0xc9,       // vpxor ymm1,ymm1,ymm1
                      0xff, 0xd0};
    Image image(Architecture::X86_64, bytes.size());
    image.format_ = peelf::Format::PE;
    Capture c;
    ASSERT_TRUE(c.scan(image, bytes));
    ASSERT_EQ(c.rows.size(), 1u);
    EXPECT_FALSE(input(c.rows[0], "stack", 0));
    const auto* low = input(c.rows[0], "gpr", 0);
    ASSERT_TRUE(low);
    EXPECT_EQ(low->kind, "constant");
    EXPECT_EQ(low->value, 7u);
    EXPECT_EQ(low->width, 1u);
    EXPECT_FALSE(input(c.rows[0], "gpr", 1));
    EXPECT_FALSE(input(c.rows[0], "xmm", 1));
}

TEST(IndexTransfers, ReturnOriginsAreDistinctFromIncomingArguments) {
    const Bytes bytes{0x48, 0x8d, 0x05, 1, 0, 0, 0, 0xc3, // lea rax,[1008h]; ret
                      0xff, 0xd0, 0xc3};                  // call rax; ret
    Image image(Architecture::X86_64, bytes.size());
    image.format_ = peelf::Format::PE;
    Capture c;
    ASSERT_TRUE(
        c.functions(image, bytes, std::array{Extent{0x1000, 0x1008}, Extent{0x1008, 0x100b}}));
    ASSERT_EQ(c.pointers.size(), 2u);
    EXPECT_EQ(c.pointers[0].role, "return");
    EXPECT_EQ(c.pointers[0].kind, "address");
    EXPECT_EQ(c.pointers[0].value, 0x1008u);
    EXPECT_EQ(c.pointers[1].role, "return");
    EXPECT_EQ(c.pointers[1].kind, "return_value");
    EXPECT_EQ(c.pointers[1].definition, 0x1008u);
}

TEST(IndexTransfers, PePointerChoicesPreserveDefinitionsNotClobberedRegisters) {
    const Bytes bytes{0x48, 0x8d, 0x05, 0x39, 0, 0, 0, // lea rax,[1040h]
                      0x48, 0x8d, 0x15, 0x42, 0, 0, 0, // lea rdx,[1050h]
                      0x48, 0x0f, 0x45, 0xc2,          // cmovne rax,rdx
                      0xff, 0xd0,                      // call rax
                      0xff, 0xd0};                     // volatile registers no longer known
    Image image(Architecture::X86_64, bytes.size());
    image.format_ = peelf::Format::PE;
    Capture c;
    ASSERT_TRUE(c.scan(image, bytes));
    ASSERT_EQ(c.pointers.size(), 4u);
    EXPECT_EQ(c.pointers[0].role, "argument");
    EXPECT_EQ(c.pointers[0].position, 1u);
    EXPECT_EQ(c.pointers[0].value, 0x1050u);
    EXPECT_EQ(c.pointers[1].kind, "selection");
    EXPECT_EQ(c.pointers[1].definition, 0x1000u);
    EXPECT_EQ(c.pointers[1].value, 0x1040u);
    EXPECT_EQ(c.pointers[2].definition, 0x1007u);
    EXPECT_EQ(c.pointers[2].value, 0x1050u);
    for (unsigned i : {1u, 2u}) {
        ASSERT_TRUE(c.pointers[i].selector);
        EXPECT_EQ(c.pointers[i].selector->site, 0x100eu);
        EXPECT_EQ(c.pointers[i].selector->operation, "cmovne");
        EXPECT_EQ(c.pointers[i].selector->taken, i == 2);
    }
    EXPECT_EQ(c.pointers[3].kind, "return_value");
    EXPECT_EQ(c.pointers[3].definition, c.rows.front().site);
    EXPECT_FALSE(c.pointers[3].value);
    EXPECT_FALSE(c.rows.front().operand->address);
    EXPECT_FALSE(c.rows.front().operand->definition);
}

TEST(IndexTransfers, PartialSelectionsKeepOnlyTheSupportedArm) {
    for (const Bytes& path : std::vector<Bytes>{
             {0x74, 7, 0x48, 0x8d, 5, 0x37, 0, 0, 0},                   // je use; lea rax,A
             {0x48, 0x8d, 5, 0x39, 0, 0, 0, 0x74, 7,                    // lea rax,A; je use
              0x48, 0x8b, 5, 0x40, 0, 0, 0},                            // mov rax,[slot]
             {0x48, 0x8d, 5, 0x39, 0, 0, 0, 0x48, 0x0f, 0x45, 0xc3}}) { // lea rax,A; cmovne rax,rbx
        auto bytes = path;
        bytes.insert(bytes.end(), {0xff, 0xd0}); // use: call rax
        Image image(Architecture::X86_64, bytes.size());
        image.format_ = peelf::Format::PE;
        Capture c;
        ASSERT_TRUE(c.scan(image, bytes));
        const auto& call = c.rows.back();
        ASSERT_TRUE(call.operand);
        EXPECT_FALSE(call.operand->address);
        EXPECT_FALSE(call.operand->definition);
        EXPECT_FALSE(call.loaded_slot);
        ASSERT_EQ(c.pointers.size(), 2u);
        const auto& unknown = c.pointers[0];
        const auto& known = c.pointers[1];
        EXPECT_FALSE(unknown.value);
        EXPECT_FALSE(unknown.definition);
        EXPECT_EQ(known.value, 0x1040u);
        ASSERT_TRUE(known.selector);
        ASSERT_TRUE(unknown.selector);
        EXPECT_EQ(known.selector->site, path.front() == 0x74 ? 0x1000u : 0x1007u);
        EXPECT_EQ(unknown.selector->site, known.selector->site);
        EXPECT_EQ(known.selector->taken, path.size() == 16);
        EXPECT_NE(unknown.selector->taken, known.selector->taken);
    }
}

TEST(IndexTransfers, ForwardLadderKeepsBothKnownArmsAndTheUnknownDefault) {
    const Bytes bytes{0x74, 4,                      // je first
                      0xe3, 11,                     // jrcxz second
                      0xeb, 16,                     // unknown: jmp use
                      0x48, 0x8d, 5, 0x33, 0, 0, 0, // first: lea rax,A
                      0xeb, 7,                      // jmp use
                      0x48, 0x8d, 5, 0x3a, 0, 0, 0, // second: lea rax,B
                      0xff, 0xd0};                  // use: call rax
    Image image(Architecture::X86_64, bytes.size());
    image.format_ = peelf::Format::PE;
    Capture c;
    ASSERT_TRUE(c.scan(image, bytes));
    ASSERT_EQ(c.pointers.size(), 3u);
    for (const auto& p : c.pointers) {
        ASSERT_TRUE(p.selector);
        EXPECT_EQ(p.selector->taken, p.value.has_value());
        EXPECT_EQ(p.selector->site, p.value == 0x1040u ? 0x1000u : 0x1002u);
    }
    EXPECT_FALSE(c.pointers[0].value);
    EXPECT_EQ(c.pointers[1].value, 0x1040u);
    EXPECT_EQ(c.pointers[2].value, 0x1050u);
}

// The possible values of indirect call operands. An empty value is an unknown path.
std::vector<std::optional<Address>> choices(const Capture& c) {
    std::vector<std::optional<Address>> out;
    for (const auto& p : c.pointers)
        if (p.role == "source" && p.kind == "selection")
            out.push_back(p.value);
    std::ranges::sort(out);
    return out;
}

// The code section also covers the callees named by the cases below.
Image pe(Bytes& bytes) {
    bytes.resize(std::max<std::size_t>(bytes.size(), 0x100), 0xcc);
    Image image(Architecture::X86_64, bytes.size());
    image.format_ = peelf::Format::PE;
    return image;
}

TEST(IndexTransfers, UnresolvedJumpKeepsItsFunctionOpen) {
    for (bool leaves : {false, true}) {
        Bytes bytes{0x48, 0x8d, 0x05, 0x39, 0, 0, 0}; // lea rax,[1040h]
        if (leaves)
            bytes.push_back(0x48); // REX.W marks an epilogue jump
        bytes.insert(bytes.end(),
                     {0xff, 0xe1,                                             // jmp rcx
                      0x48, 0x8d, 0x05, std::uint8_t(0x40 - leaves), 0, 0, 0, // lea rax,[1050h]
                      0xff, 0xd0});                                           // call rax
        const auto end = 0x1000 + bytes.size();
        const auto image = pe(bytes);
        Capture c;
        const auto stats = c.scan(image, bytes, std::array{Extent{0x1000, end}});
        ASSERT_TRUE(stats);
        const auto& call = *std::ranges::find(c.rows, "indirect_call", &Transfer::kind);
        ASSERT_TRUE(call.operand);
        if (leaves) {
            EXPECT_EQ(call.operand->address, 0x1050u);
            EXPECT_TRUE(stats->open.empty());
            continue;
        }
        EXPECT_FALSE(call.operand->address);
        EXPECT_EQ(choices(c), (std::vector<std::optional<Address>>{{}, 0x1050}));
        ASSERT_EQ(stats->open.size(), 1u);
        EXPECT_EQ(stats->open[0].start, 0x1000u);
        EXPECT_EQ(stats->open[0].end, end);
        EXPECT_EQ(stats->open[0].reason, "unresolved_switch");
    }
}

TEST(IndexTransfers, UnresolvedJumpOpensItsFunctionAcrossBytesThatDoNotDecode) {
    Bytes bytes{0x48, 0x8d, 0x05, 0x39, 0, 0, 0, // lea rax,[1040h]
                0xff, 0xd0,                      // call rax
                0xc3,                            // ret
                0x06,                            // no x64 instruction
                0x90,                            // nop
                0xff, 0xe1};                     // jmp rcx
    const auto end = 0x1000 + bytes.size();
    const auto image = pe(bytes);
    Capture c;
    const auto stats = c.scan(image, bytes, std::array{Extent{0x1000, end}});
    ASSERT_TRUE(stats);
    const auto& call = *std::ranges::find(c.rows, "indirect_call", &Transfer::kind);
    ASSERT_TRUE(call.operand);
    EXPECT_FALSE(call.operand->address);
    EXPECT_TRUE(std::ranges::contains(choices(c), std::optional<Address>{}));
    ASSERT_EQ(stats->open.size(), 2u);
    EXPECT_LE(stats->open[0].start, 0x1007u);
    EXPECT_GT(stats->open[0].end, 0x1007u);
    EXPECT_EQ(stats->open[1].end, end);

    // The jump of another function says nothing about this one.
    Capture apart;
    const auto two =
        apart.scan(image, bytes, std::array{Extent{0x1000, 0x100a}, Extent{0x100b, end}});
    ASSERT_TRUE(two);
    const auto& alone = *std::ranges::find(apart.rows, "indirect_call", &Transfer::kind);
    ASSERT_TRUE(alone.operand);
    EXPECT_EQ(alone.operand->address, 0x1040u);
    ASSERT_EQ(two->open.size(), 1u);
    EXPECT_GE(two->open[0].start, 0x100au);
}

// A byte load that no jump uses can read any object. Its bytes stay code.
TEST(IndexTransfers, BoundedByteLoadAloneDoesNotMakeCodeData) {
    Bytes bytes{0x48, 0x8d, 0x1d, 0x39, 0,    0, 0,    // lea rbx,[1040h]
                0x49, 0x83, 0xf8, 0x20,                // cmp r8,32
                0x77, 0x09,                            // ja loop
                0x42, 0x0f, 0xb6, 0x8c, 0x02, 0, 0x10, // movzx ecx,byte [rdx+r8+1000h]
                0,    0,    0xff, 0xd3,                // loop: call rbx
                0x48, 0x8d, 0x1d, 0x31, 0,    0, 0,    // lea rbx,[1050h]
                0xff, 0xce,                            // dec esi
                0x75, 0xf3,                            // jne loop
                0xc3};
    const std::array body{Extent{0x1000, 0x1000 + bytes.size()}};
    const auto image = pe(bytes);
    Capture c;
    ASSERT_TRUE(c.scan(image, bytes, body));
    EXPECT_EQ(choices(c), (std::vector<std::optional<Address>>{0x1040, 0x1050}));
}

// FH3 data may be shared by many functions. Each one then runs every action.
TEST(IndexTransfers, SharedHandlerDataIsBoundedByTheSizeOfTheImage) {
    const auto read = [](std::uint32_t count) {
        Bytes bytes(16 * count + 16, 0xcc);
        const auto here = [&] { return static_cast<std::uint32_t>(0x1000 + bytes.size()); };
        const auto put = [&](std::initializer_list<std::uint32_t> words) {
            for (const auto word : words)
                for (unsigned shift = 0; shift < 32; shift += 8)
                    bytes.push_back(static_cast<std::uint8_t>(word >> shift));
        };
        const auto cleanup = 0x1000 + 16 * count;
        const auto plain = here();
        put({1});
        const auto handled = here();
        put({9, cleanup, handled + 12, 0x19930522, count, handled + 40, 0, 0, count,
             handled + 40 + 8 * count});
        for (std::uint32_t i = 0; i < count; ++i)
            put({i - 1, cleanup}); // Each state lies inside the one before it.
        for (std::uint32_t i = 0; i < count; ++i)
            put({0x1000 + 16 * i, count - 1});
        Image image(Architecture::X86_64, bytes.size());
        image.format_ = peelf::Format::PE;
        for (std::uint32_t i = 0; i < count; ++i)
            image.runtime.push_back({0x1000 + 16 * i, 0x1010 + 16 * i, i ? plain : handled});
        return peelf::index::pe_exceptions(image, bytes);
    };
    const auto small = read(8);
    EXPECT_TRUE(small.losses.empty());
    EXPECT_EQ(small.edges.size(), 64u);
    const auto large = read(300);
    ASSERT_FALSE(large.losses.empty());
    EXPECT_EQ(large.losses[0].function, 0x1000u);
    for (const auto& loss : large.losses)
        EXPECT_EQ(loss.reason, "handler_data_limit");
    EXPECT_TRUE(large.hints.opaque.contains(0x1000));
    EXPECT_LT(large.edges.size(), 10000u);
}

TEST(IndexTransfers, SwitchCasesJoinTheCodeTheyFallInto) {
    Bytes bytes{0x83, 0xf9, 1,                   // cmp ecx,1
                0x77, 0x24,                      // ja end
                0x48, 0x63, 0xc9,                // movsxd rcx,ecx
                0x4c, 0x8d, 0x05, 0x71, 0, 0, 0, // lea r8,[1080h]
                0x48, 0x8d, 0x15, 0x22, 0, 0, 0, // lea rdx,[table]
                0x48, 0x63, 0x04, 0x8a,          // movsxd rax,[rdx+rcx*4]
                0x48, 0x01, 0xd0,                // add rax,rdx
                0xff, 0xe0,                      // jmp rax
                0x4c, 0x8d, 0x05, 0x6a, 0, 0, 0, // case 0: lea r8,[1090h]
                0x41, 0xff, 0xd0,                // case 1: call r8
                0xc3};                           // end: ret
    bytes.resize(0x38, 0xcc);
    bytes.insert(bytes.end(), {0xe7, 0xff, 0xff, 0xff, 0xee, 0xff, 0xff, 0xff});
    const std::array body{Extent{0x1000, 0x102a}};
    const auto image = pe(bytes);
    Capture c;
    const auto stats = c.scan(image, bytes, body);
    ASSERT_TRUE(stats);
    EXPECT_TRUE(stats->open.empty());
    EXPECT_EQ(choices(c), (std::vector<std::optional<Address>>{0x1080, 0x1090}));

    // Without the bound, the table has no end and neither has the set.
    bytes[3] = bytes[4] = 0x90;
    Capture unbounded;
    const auto open = unbounded.scan(image, bytes, body);
    ASSERT_TRUE(open);
    EXPECT_EQ(open->open.size(), 1u);
    EXPECT_EQ(choices(unbounded), (std::vector<std::optional<Address>>{{}, 0x1090}));
}

void append(Bytes& bytes, std::initializer_list<std::uint8_t> more) {
    bytes.insert(bytes.end(), more);
}

// The 32-bit field at this offset holds the distance from one offset to another.
void distance(Bytes& bytes, std::size_t field, std::size_t from, std::size_t to) {
    const auto delta = static_cast<std::uint32_t>(to - from);
    for (unsigned i = 0; i < 4; ++i)
        bytes[field + i] = static_cast<std::uint8_t>(delta >> (8 * i));
}

TEST(IndexTransfers, SwitchBoundCoversTheWholeIndexAndTheSameValue) {
    struct Case {
        const char* name;
        Bytes before;
        bool jump;
        Bytes after;
        bool resolved;
    };
    const Case cases[]{
        {"cmp rcx,1; ja", {0x48, 0x83, 0xf9, 1}, true, {}, true},
        {"cmp ecx,1; ja; mov ecx,ecx", {0x83, 0xf9, 1}, true, {0x89, 0xc9}, true},
        {"cmp cl,1; ja; movzx ecx,cl", {0x80, 0xf9, 1}, true, {0x0f, 0xb6, 0xc9}, true},
        {"and ecx,1", {0x83, 0xe1, 1}, false, {}, true},
        {"and cl,1; movzx ecx,cl", {0x80, 0xe1, 1}, false, {0x0f, 0xb6, 0xc9}, true},
        {"movzx ecx,cl; cmp ecx,1; ja", {0x0f, 0xb6, 0xc9, 0x83, 0xf9, 1}, true, {}, true},
        {"mov ecx,edx; cmp edx,1; ja", {0x89, 0xd1, 0x83, 0xfa, 1}, true, {}, true},
        {"mov [rsp+8],ecx; cmp dword [rsp+8],1; ja; movsxd rcx,[rsp+8]",
         {0x89, 0x4c, 0x24, 8, 0x83, 0x7c, 0x24, 8, 1},
         true,
         {0x48, 0x63, 0x4c, 0x24, 8},
         true},
        {"shr rcx,62; cmp cl,1; ja", {0x48, 0xc1, 0xe9, 62, 0x80, 0xf9, 1}, true, {}, true},
        {"shr rcx,55; cmp cl,1; ja", {0x48, 0xc1, 0xe9, 55, 0x80, 0xf9, 1}, true, {}, false},
        {"and cl,1", {0x80, 0xe1, 1}, false, {}, false},
        {"and cx,1", {0x66, 0x83, 0xe1, 1}, false, {}, false},
        {"cmp ecx,1; ja", {0x83, 0xf9, 1}, true, {}, false},
        {"cmp cl,1; ja", {0x80, 0xf9, 1}, true, {}, false},
        {"cmp cl,1; ja; mov ecx,ecx", {0x80, 0xf9, 1}, true, {0x89, 0xc9}, false},
        {"cmp ch,1; ja; movzx ecx,cl", {0x80, 0xfd, 1}, true, {0x0f, 0xb6, 0xc9}, false},
        {"cmp ecx,1; and edx,3; ja", {0x83, 0xf9, 1, 0x83, 0xe2, 3}, true, {0x89, 0xc9}, false},
        {"cmp ecx,1; add r9,r10; ja", {0x83, 0xf9, 1, 0x4d, 0x01, 0xd1}, true, {0x89, 0xc9}, false},
        {"cmp ecx,1; mov cl,dl; ja", {0x83, 0xf9, 1, 0x88, 0xd1}, true, {0x89, 0xc9}, false},
        {"mov [rsp+8],cl; cmp dword [rsp+8],1; ja; movsxd rcx,[rsp+8]",
         {0x88, 0x4c, 0x24, 8, 0x83, 0x7c, 0x24, 8, 1},
         true,
         {0x48, 0x63, 0x4c, 0x24, 8},
         false},
        // R9 equals ECX only on the path that falls through.
        {"mov r9d,edx; test edx,edx; je bound; mov r9d,ecx; bound: cmp ecx,1; ja; mov ecx,r9d",
         {0x41, 0x89, 0xd1, 0x85, 0xd2, 0x74, 3, 0x41, 0x89, 0xc9, 0x83, 0xf9, 1},
         true,
         {0x44, 0x89, 0xc9},
         false},
    };
    for (const auto& c : cases) {
        Bytes bytes = c.before;
        if (c.jump)
            append(bytes, {0x77, 0});
        const auto jump = bytes.size();
        bytes.insert(bytes.end(), c.after.begin(), c.after.end());
        const auto start = bytes.size();
        append(bytes, {0x4c, 0x8d, 0x05, 0,    0,   0, 0, // lea r8,[1080h]
                       0x48, 0x8d, 0x15, 0,    0,   0, 0, // lea rdx,[table]
                       0x48, 0x63, 0x04, 0x8a,            // movsxd rax,[rdx+rcx*4]
                       0x48, 0x01, 0xd0, 0xff, 0xe0});    // add rax,rdx; jmp rax
        const auto first = bytes.size();
        append(bytes, {0x4c, 0x8d, 0x05, 0, 0, 0, 0}); // case 0: lea r8,[1090h]
        const auto second = bytes.size();
        append(bytes, {0x41, 0xff, 0xd0}); // case 1: call r8
        const auto end = bytes.size();
        append(bytes, {0xc3});
        if (c.jump)
            bytes[jump - 1] = static_cast<std::uint8_t>(end - jump);
        ASSERT_LT(end, 0x60u);
        bytes.resize(0x68, 0xcc);
        distance(bytes, start + 3, start + 7, 0x80);
        distance(bytes, start + 10, start + 14, 0x60);
        distance(bytes, first + 3, first + 7, 0x90);
        distance(bytes, 0x60, 0x60, first);
        distance(bytes, 0x64, 0x60, second);
        const auto image = pe(bytes);
        const std::array body{Extent{0x1000, 0x1000 + end + 1}};
        Capture out;
        const auto stats = out.scan(image, bytes, body);
        ASSERT_TRUE(stats) << c.name;
        EXPECT_EQ(stats->open.empty(), c.resolved) << c.name;
        const std::optional<Address> other =
            c.resolved ? std::optional<Address>{0x1080} : std::nullopt;
        EXPECT_EQ(choices(out), (std::vector<std::optional<Address>>{other, 0x1090})) << c.name;
    }
}

TEST(IndexTransfers, SwitchInALoopNeedsAnUnchangedTableBase) {
    for (const bool kept : {true, false}) {
        // RBX survives the call in the loop. RDX does not.
        Bytes bytes{0x48,
                    0x8d,
                    std::uint8_t(kept ? 0x1d : 0x15),
                    0x59,
                    0,
                    0,
                    0, // lea base,[table]
                    0x83,
                    0xfe,
                    1, // loop: cmp esi,1
                    0x77,
                    0x18, // ja end
                    0x89,
                    0xf1, // mov ecx,esi
                    0x48,
                    0x63,
                    0x04,
                    std::uint8_t(kept ? 0x8b : 0x8a), // movsxd rax,[base+rcx*4]
                    0x48,
                    0x01,
                    std::uint8_t(kept ? 0xd8 : 0xd0), // add rax,base
                    0xff,
                    0xe0, // jmp rax
                    0xff,
                    0xce, // case 0: dec esi
                    0xe8,
                    0x24,
                    0,
                    0,
                    0, // case 1: call 1040h
                    0xff,
                    0xc7, // inc edi
                    0xeb,
                    0xe3,  // jmp loop
                    0xc3}; // end: ret
        bytes.resize(0x60, 0xcc);
        append(bytes, {0xb7, 0xff, 0xff, 0xff, 0xb9, 0xff, 0xff, 0xff});
        const std::array body{Extent{0x1000, 0x1025}};
        const auto image = pe(bytes);
        Capture c;
        const auto stats = c.scan(image, bytes, body);
        ASSERT_TRUE(stats);
        EXPECT_EQ(stats->open.empty(), kept);
    }
}

TEST(IndexTransfers, SwitchBaseIsTheSameOnEveryPath) {
    const auto open = [](std::size_t first, Bytes between, std::size_t second) {
        Bytes bytes{0x48, 0x8d, 0x15, 0, 0, 0, 0, // lea rdx,[first]
                    0x45, 0x85, 0xc9};            // test r9d,r9d
        distance(bytes, 3, 7, first);
        bytes.insert(bytes.end(), between.begin(), between.end());
        append(bytes, {0x74, 7, 0x48, 0x8d, 0x15, 0, 0, 0, 0}); // je bound; lea rdx,[second]
        distance(bytes, bytes.size() - 4, bytes.size(), second);
        append(bytes, {0x83, 0xe1, 1,                  // bound: and ecx,1
                       0x48, 0x63, 0x04, 0x8a,         // movsxd rax,[rdx+rcx*4]
                       0x48, 0x01, 0xd0, 0xff, 0xe0}); // add rax,rdx; jmp rax
        const auto target = bytes.size();
        append(bytes, {0xff, 0xc6, 0xc3}); // case 0: inc esi; case 1: ret
        const std::array body{Extent{0x1000, 0x1000 + bytes.size()}};
        bytes.resize(0x70, 0xcc);
        distance(bytes, 0x60, 0x60, target);
        distance(bytes, 0x64, 0x60, target + 2);
        const auto image = pe(bytes);
        Capture c;
        const auto stats = c.scan(image, bytes, body);
        return !stats || !stats->open.empty();
    };
    EXPECT_FALSE(open(0x60, {}, 0x60));
    EXPECT_TRUE(open(0x68, {}, 0x60));                 // another table
    EXPECT_TRUE(open(0x60, {0x4c, 0x89, 0xc2}, 0x60)); // mov rdx,r8
    EXPECT_TRUE(open(0x60, {0xff, 0xc2}, 0x60));       // inc edx
}

TEST(IndexTransfers, SwitchKeepsNoWidthFromCodeThatDoesNotReachIt) {
    // The image base is in R8. The code before the return leaves another value.
    Bytes bytes{0x4c, 0x8d, 0x05, 0xf9, 0xef, 0xff, 0xff,    // lea r8,[image base]
                0x45, 0x85, 0xc9, 0x74, 7,                   // test r9d,r9d; je bound
                0x41, 0xb8, 8,    0,    0,    0,    0xc3,    // mov r8d,8; ret
                0x83, 0xe1, 1,                               // bound: and ecx,1
                0x41, 0x8b, 0x84, 0x88, 0x60, 0x10, 0,    0, // mov eax,[r8+rcx*4+1060h]
                0x4c, 0x01, 0xc0, 0xff, 0xe0,                // add rax,r8; jmp rax
                0xff, 0xc6, 0xc3};                           // case 0: inc esi; case 1: ret
    const std::array body{Extent{0x1000, 0x1000 + bytes.size()}};
    bytes.resize(0x60, 0xcc);
    append(bytes, {0x23, 0x10, 0, 0, 0x25, 0x10, 0, 0});
    const auto image = pe(bytes);
    Capture c;
    const auto stats = c.scan(image, bytes, body);
    ASSERT_TRUE(stats);
    EXPECT_TRUE(stats->open.empty());
}

TEST(IndexTransfers, IndexedFrameStoreCanChangeAnySavedWord) {
    // RDX can be zero, so each of these can replace [rsp+32] or a part of it.
    const std::vector<std::pair<const char*, Bytes>> stores{
        {"mov [rsp+rdx*8+32],r8", {0x4c, 0x89, 0x44, 0xd4, 0x20}},
        {"mov [rsp+rdx*4+32],r8d", {0x44, 0x89, 0x44, 0x94, 0x20}},
        {"mov [rsp+rdx+32],r8b", {0x44, 0x88, 0x44, 0x14, 0x20}},
        {"mov [rsp+rdx*8+8],r8", {0x4c, 0x89, 0x44, 0xd4, 0x08}},
        {"xchg [rsp+rdx*8+32],r8", {0x4c, 0x87, 0x44, 0xd4, 0x20}},
        {"movups [rsp+rdx*8+32],xmm0", {0x0f, 0x11, 0x44, 0xd4, 0x20}},
        {"fxsave [rsp+16]", {0x0f, 0xae, 0x44, 0x24, 0x10}},
    };
    const auto scan = [](const Bytes& store, bool loop) {
        Bytes bytes{0x48, 0x83, 0xec, 0x38,              // sub rsp,56
                    0x4c, 0x8d, 0x05, 0x75, 0,    0, 0,  // lea r8,[1080h]
                    0x4c, 0x89, 0x44, 0x24, 0x20,        // mov [rsp+32],r8
                    0x4c, 0x8d, 0x05, 0x79, 0,    0, 0}; // lea r8,[1090h]
        bytes.insert(bytes.end(), store.begin(), store.end());
        if (loop)
            append(bytes, {0xff, 0xce, 0x75, std::uint8_t(0xfc - store.size())}); // dec esi; jne
        append(bytes, {0xff, 0x54, 0x24, 0x20,                                    // call [rsp+32]
                       0x48, 0x83, 0xc4, 0x38, 0xc3});                            // add rsp,56; ret
        const std::array body{Extent{0x1000, 0x1000 + bytes.size()}};
        const auto image = pe(bytes);
        Capture c;
        EXPECT_TRUE(c.scan(image, bytes, body));
        return c;
    };
    const auto called = [](const Capture& c) {
        const auto row =
            std::ranges::find(c.rows, std::string_view{"indirect_call"}, &Transfer::kind);
        return row == c.rows.end() || !row->operand ? std::nullopt : row->operand->address;
    };
    for (const auto& [name, store] : stores)
        for (const bool loop : {false, true}) {
            const auto c = scan(store, loop);
            EXPECT_FALSE(called(c)) << name << loop;
            EXPECT_EQ(choices(c), (std::vector<std::optional<Address>>{{}, 0x1080}))
                << name << loop;
        }
    // The decoder reports each of these stores as a read.
    const std::vector<std::pair<const char*, Bytes>> direct{
        {"movups [rsp+24],xmm0", {0x0f, 0x11, 0x44, 0x24, 0x18}},
        {"rol qword [rsp+32],1", {0x48, 0xd1, 0x44, 0x24, 0x20}},
        {"sete [rsp+34]", {0x0f, 0x94, 0x44, 0x24, 0x22}},
        {"fstp qword [rsp+32]", {0xdd, 0x5c, 0x24, 0x20}},
        {"cmpxchg [rsp+32],r8", {0x4c, 0x0f, 0xb1, 0x44, 0x24, 0x20}},
    };
    for (const auto& [name, store] : direct)
        for (const bool loop : {false, true})
            EXPECT_FALSE(called(scan(store, loop))) << name << loop;
    // Reads, and stores beside the word, change nothing.
    const std::vector<std::pair<const char*, Bytes>> harmless{
        {"cmp [rsp+rdx*8+32],r8", {0x4c, 0x39, 0x44, 0xd4, 0x20}},
        {"bt [rsp+32],3", {0x48, 0x0f, 0xba, 0x64, 0x24, 0x20, 3}},
        {"movups [rsp+16],xmm0", {0x0f, 0x11, 0x44, 0x24, 0x10}},
        {"movups [rsp+40],xmm0", {0x0f, 0x11, 0x44, 0x24, 0x28}},
    };
    for (const auto& [name, store] : harmless)
        for (const bool loop : {false, true})
            EXPECT_EQ(called(scan(store, loop)), 0x1080u) << name << loop;
    // No address of the frame was formed, so another pointer cannot reach it.
    EXPECT_EQ(called(scan({0x4c, 0x89, 0x44, 0xd1, 0x20}, false)), 0x1080u); // [rcx+rdx*8+32]
}

TEST(IndexTransfers, CompareExchangeReplacesTheAccumulator) {
    const auto called = [](std::uint8_t destination) {
        Bytes bytes{0x48,        0x8d,
                    destination, 0x39,
                    0,           0,
                    0, // lea rax or rbx,[1040h]
                    0xf0,        0x48,
                    0x0f,        0xb1,
                    0x11, // lock cmpxchg [rcx],rdx
                    0xff,        std::uint8_t(destination == 0x05 ? 0xd0 : 0xd3),
                    0xc3}; // call it; ret
        const auto image = pe(bytes);
        const std::array body{Extent{0x1000, 0x100f}};
        Capture c;
        EXPECT_TRUE(c.scan(image, bytes, body));
        const auto row =
            std::ranges::find(c.rows, std::string_view{"indirect_call"}, &Transfer::kind);
        return row != c.rows.end() && row->operand && row->operand->address;
    };
    EXPECT_FALSE(called(0x05));
    EXPECT_TRUE(called(0x1d));
}

TEST(IndexTransfers, LoopHeaderJoinsTheValueFromItsBackedge) {
    Bytes bytes{0x48, 0x8d, 0x1d, 0x39, 0, 0, 0, // lea rbx,[1040h]
                0xff, 0xd3,                      // loop: call rbx
                0x48, 0x8d, 0x1d, 0x40, 0, 0, 0, // lea rbx,[1050h]
                0xff, 0xce,                      // dec esi
                0x75, 0xf3,                      // jne loop
                0xc3};
    const std::array body{Extent{0x1000, 0x1000 + bytes.size()}};
    const auto image = pe(bytes);
    Capture c;
    ASSERT_TRUE(c.scan(image, bytes, body));
    EXPECT_FALSE(c.rows.front().operand->address);
    EXPECT_EQ(choices(c), (std::vector<std::optional<Address>>{0x1040, 0x1050}));

    auto reload = bytes;
    reload[10] = 0x8b; // mov rbx,[1050h]
    Capture other;
    ASSERT_TRUE(other.scan(image, reload, body));
    EXPECT_FALSE(other.rows.front().operand->address);
    EXPECT_EQ(choices(other), (std::vector<std::optional<Address>>{{}, 0x1040}));
}

TEST(IndexTransfers, ResumeLabelKeepsValuesThatWereLiveInProtectedCode) {
    Bytes bytes{0x48, 0x83, 0xec, 0x38,             // sub rsp,56
                0x48, 0x8d, 0x05, 0x75, 0,    0, 0, // lea rax,[1080h]
                0x48, 0x89, 0x44, 0x24, 0x20,       // mov [rsp+32],rax
                0xe8, 0xab, 0,    0,    0,          // protected: call 10c0h
                0x48, 0x8d, 0x05, 0x74, 0,    0, 0, // lea rax,[1090h]
                0x48, 0x89, 0x44, 0x24, 0x20,       // mov [rsp+32],rax
                0xff, 0x54, 0x24, 0x20,             // resume: call [rsp+32]
                0xc3};
    bytes.resize(0x30, 0xcc);
    const Bytes writes{0x48, 0x8d, 0x05, 0x69, 0, 0, 0, // handler: lea rax,[10a0h]
                       0x48, 0x89, 0x42, 0x20,          // mov [rdx+32],rax
                       0xc3};
    const Bytes exposes{0x48, 0x8d, 0x4a, 0x20,    // handler: lea rcx,[rdx+32]
                        0xe8, 0x87, 0,    0,    0, // call 10c0h
                        0xc3};
    const auto run = [&](const Bytes& handler, bool hinted) {
        auto all = bytes;
        all.insert(all.end(), handler.begin(), handler.end());
        peelf::index::ControlHints hints;
        if (hinted) {
            hints.labels = {0x1021};
            hints.guarded = {{0x1021, {0x1010, 0x1015}}, {0x1030, {0x1010, 0x1015}}};
            hints.handlers = {0x1030};
            hints.functions = {{0x1000, {0x1030}}};
        }
        const std::array bodies{Extent{0x1000, 0x1026}, Extent{0x1030, 0x1000 + all.size()}};
        const auto image = pe(all);
        const auto registers = [](Address, Address, std::optional<Address>) {
            return Win64CallBounds{{}, {}, true};
        };
        Capture c;
        EXPECT_TRUE(c.scan(image, all, bodies, scan_transfers, registers, hints));
        return c;
    };
    const auto resumed = [](const Capture& c) {
        return *std::ranges::find(c.rows, 0x1021u, &Transfer::site);
    };
    // Straight-line code alone proves the last write.
    EXPECT_EQ(resumed(run(writes, false)).operand->address, 0x1090u);

    const auto c = run(writes, true);
    EXPECT_FALSE(resumed(c).operand->address);
    EXPECT_EQ(choices(c), (std::vector<std::optional<Address>>{{}, 0x1080, 0x1090, 0x10a0}));

    // A handler that passes the slot on can leave any value in it.
    const auto exposed = run(exposes, true);
    EXPECT_FALSE(resumed(exposed).operand->address);
    EXPECT_TRUE(std::ranges::contains(choices(exposed), std::optional<Address>{}));
    EXPECT_FALSE(std::ranges::contains(choices(exposed), std::optional<Address>(0x10a0)));
}

TEST(IndexTransfers, FragmentsHaveNoIncomingArguments) {
    Bytes bytes{0xff, 0xd0, 0xc3, 0xff, 0xd0, 0xc3};
    const auto image = pe(bytes);
    const std::array bodies{Extent{0x1000, 0x1003}, Extent{0x1003, 0x1006}};
    peelf::index::ControlHints hints;
    hints.fragments[0x1003] = 0x1000;
    for (bool separated : {false, true}) {
        Capture c;
        ASSERT_TRUE(c.scan(image, bytes, bodies, scan_transfers, {},
                           separated ? hints : peelf::index::ControlHints{}));
        const auto call = std::ranges::find(c.rows, 0x1003u, &Transfer::site);
        ASSERT_NE(call, c.rows.end());
        EXPECT_EQ(input(*call, "gpr", 0) == nullptr, separated);
    }
}

TEST(IndexTransfers, PePointerSourcesAndWritesKeepArgumentAndIndexEvidence) {
    const Bytes bytes{0x48, 0x89, 0x51, 0x08,          // mov [rcx+8],rdx
                      0x48, 0x89, 0x15, 0x35, 0, 0, 0, // mov [1040h],rdx
                      0x83, 0xe1, 0x03,                // and ecx,3
                      0x48, 0x8d, 0x05, 0x3b, 0, 0, 0, // lea rax,[1050h]
                      0x48, 0x89, 0x14, 0xc8,          // mov [rax+rcx*8],rdx
                      0xff, 0x14, 0xc8};               // call [rax+rcx*8]
    Image image(Architecture::X86_64, bytes.size());
    image.format_ = peelf::Format::PE;
    Capture c;
    ASSERT_TRUE(c.scan(image, bytes));
    ASSERT_EQ(c.pointers.size(), 4u);
    EXPECT_EQ(c.pointers[0].kind, "field");
    EXPECT_EQ(c.pointers[0].position, 0u);
    EXPECT_EQ(c.pointers[0].offset, 8);
    EXPECT_EQ(c.pointers[1].kind, "global");
    EXPECT_EQ(c.pointers[1].base, 0x1040u);
    for (unsigned i : {0u, 1u, 2u}) {
        EXPECT_EQ(c.pointers[i].role, "write");
        EXPECT_EQ(c.pointers[i].source_position, 1u);
    }
    EXPECT_EQ(c.pointers[3].role, "source");
    for (unsigned i : {2u, 3u}) {
        EXPECT_EQ(c.pointers[i].base, 0x1050u);
        EXPECT_EQ(c.pointers[i].last, 0x1068u);
        EXPECT_EQ(c.pointers[i].stride, 8u);
        EXPECT_EQ(c.pointers[i].bound_site, 0x100bu);
    }
    auto bad = bytes;
    bad[13] = 5; // sparse bits are not a contiguous interval
    Capture sparse;
    ASSERT_TRUE(sparse.scan(image, bad));
    EXPECT_EQ(sparse.pointers.size(), 2u);

    auto extended = bytes;
    extended.insert(extended.begin() + 14, {0x8b, 0xc9}); // mov ecx,ecx
    extended[19] -= 2;                                    // same RIP-relative table
    Image longer(Architecture::X86_64, extended.size());
    longer.format_ = peelf::Format::PE;
    Capture copied;
    ASSERT_TRUE(copied.scan(longer, extended));
    ASSERT_EQ(copied.pointers.size(), 4u);
    EXPECT_EQ(copied.pointers.back().base, 0x1050u);
    EXPECT_EQ(copied.pointers.back().last, 0x1068u);
    EXPECT_EQ(copied.pointers.back().bound_site, 0x100bu);
    extended[15] = 0xca; // mov ecx,edx loses the proven mask
    Capture overwritten;
    ASSERT_TRUE(overwritten.scan(longer, extended));
    EXPECT_EQ(overwritten.pointers.size(), 2u);
}

TEST(IndexTransfers, PeArrayCursorNeedsMatchingStrideBoundAndLoop) {
    const Bytes bytes{0x48, 0x8d, 0x05, 0x39, 0, 0, 0, // lea rax,[1040h]
                      0x4c, 0x8d, 0x15, 0x52, 0, 0, 0, // lea r10,[1060h]
                      0x39, 0x08,                      // cmp [rax],ecx
                      0x74, 0x0a,                      // je found
                      0x48, 0x83, 0xc0, 0x10,          // add rax,16
                      0x4c, 0x39, 0xd0,                // cmp rax,r10
                      0x75, 0xf3,                      // jne loop
                      0xc3,                            // ret
                      0xff, 0x50, 0x08};               // found: call [rax+8]
    Image image(Architecture::X86_64, bytes.size());
    image.format_ = peelf::Format::PE;
    Capture c;
    ASSERT_TRUE(c.scan(image, bytes));
    ASSERT_EQ(c.pointers.size(), 1u);
    const auto& source = c.pointers.front();
    EXPECT_EQ(source.kind, "table");
    EXPECT_EQ(source.base, 0x1048u);
    EXPECT_EQ(source.last, 0x1058u);
    EXPECT_EQ(source.stride, 16u);
    EXPECT_EQ(source.backedge, 0x1019u);
    auto copy = bytes;
    copy.insert(copy.begin() + 14, {0x48, 0x89, 0xc3}); // invariant rbx = rax before loop
    copy[32] = 0x53;                                    // call [rbx+8], not [rax+8]
    Image copied_image(Architecture::X86_64, copy.size());
    copied_image.format_ = peelf::Format::PE;
    Capture invariant;
    ASSERT_TRUE(invariant.scan(copied_image, copy));
    EXPECT_TRUE(invariant.pointers.empty());
    for (auto index : {10u, 21u, 25u, 30u}) {
        auto bad = bytes;
        ++bad[index];
        Capture invalid;
        ASSERT_TRUE(invalid.scan(image, bad));
        EXPECT_TRUE(invalid.pointers.empty()) << index;
    }
}

TEST(IndexTransfers, PeSpilledCursorRequiresTheBackedgeToItsOwnIncrement) {
    const Bytes bytes{0x48, 0x8d, 0x05, 0x39, 0,    0, 0, // lea rax,[1040h]
                      0x48, 0x89, 0x44, 0x24, 0x20,       // mov [rsp+32],rax
                      0x48, 0x83, 0xc0, 0x20,             // add rax,32
                      0x48, 0x89, 0x44, 0x24, 0x28,       // mov [rsp+40],rax
                      0xeb, 0x0e,                         // jmp check
                      0x48, 0x8b, 0x44, 0x24, 0x20,       // step: mov rax,[rsp+32]
                      0x48, 0x83, 0xc0, 0x10,             // add rax,16
                      0x48, 0x89, 0x44, 0x24, 0x20,       // mov [rsp+32],rax
                      0x48, 0x8b, 0x44, 0x24, 0x28,       // check: mov rax,[rsp+40]
                      0x48, 0x39, 0x44, 0x24, 0x20,       // cmp [rsp+32],rax
                      0x74, 0x0c,                         // je end
                      0x48, 0x8b, 0x44, 0x24, 0x20,       // mov rax,[rsp+32]
                      0x75, 0x03,                         // jne advance
                      0xff, 0x50, 0x08,                   // call [rax+8]
                      0xeb, 0xda,                         // advance: jmp step
                      0xc3};                              // end: ret
    Image image(Architecture::X86_64, bytes.size());
    image.format_ = peelf::Format::PE;
    const std::array ranges{Extent{0x1000, 0x1000 + bytes.size()}};
    Capture c;
    ASSERT_TRUE(c.scan(image, bytes, ranges));
    ASSERT_EQ(c.pointers.size(), 2u);
    EXPECT_EQ(c.pointers[0].kind, "frame");
    EXPECT_EQ(c.pointers[1].kind, "table");
    EXPECT_EQ(c.pointers[1].base, 0x1048u);
    EXPECT_EQ(c.pointers[1].last, 0x1058u);
    EXPECT_EQ(c.pointers[1].stride, 16u);
    EXPECT_EQ(c.pointers[1].backedge, 0x103bu);
    auto bad = bytes;
    ++bad[60];
    Capture other;
    ASSERT_TRUE(other.scan(image, bad, ranges));
    // What is left says where the stored and the returned words are.
    ASSERT_EQ(other.pointers.size(), 2u);
    for (const auto& f : other.pointers)
        EXPECT_EQ(f.kind, "frame");
    // So does any other write to the cursor, even one after an early backedge.
    const auto written = [&](std::initializer_list<std::uint8_t> store, bool early) {
        Bytes more(bytes.begin(), bytes.begin() + 59);
        more[3] = 0x79; // lea rax,[1080h]
        if (early)
            append(more, {0x75, 0x02, 0xeb, 0xd8}); // jne later; jmp step
        more.insert(more.end(), store);
        append(more, {0xeb, std::uint8_t((early ? 0xd6 : 0xda) - store.size()), 0xc3});
        more[48] = static_cast<std::uint8_t>(more.size() - 1 - 49);
        Image wider(Architecture::X86_64, more.size());
        wider.format_ = peelf::Format::PE;
        const std::array body{Extent{0x1000, 0x1000 + more.size()}};
        Capture out;
        EXPECT_TRUE(out.scan(wider, more, body));
        return std::ranges::count(out.pointers, std::string_view{"table"},
                                  &peelf::index::PointerFact::kind);
    };
    for (const bool early : {false, true}) {
        EXPECT_EQ(written({0x48, 0x89, 0x4c, 0x24, 0x20}, early), 0); // mov [rsp+32],rcx
        EXPECT_EQ(written({0x48, 0x89, 0x4c, 0xd4, 0x08}, early), 0); // mov [rsp+rdx*8+8],rcx
        EXPECT_EQ(written({0x48, 0x89, 0x4c, 0x24, 0x30}, early), 1); // mov [rsp+48],rcx
        EXPECT_EQ(written({0x48, 0x89, 0x4c, 0xd3, 0x20}, early), 1); // mov [rbx+rdx*8+32],rcx
    }
    // The callee can reach the cursor once its address is in a register.
    bad = bytes;
    bad.insert(bad.begin(), {0x48, 0x8d, 0x4c, 0x24, 0x20}); // lea rcx,[rsp+32]
    Image longer(Architecture::X86_64, bad.size());
    longer.format_ = peelf::Format::PE;
    const std::array whole{Extent{0x1000, 0x1000 + bad.size()}};
    Capture exposed;
    ASSERT_TRUE(exposed.scan(longer, bad, whole));
    EXPECT_FALSE(std::ranges::any_of(exposed.pointers,
                                     [](const auto& fact) { return fact.kind == "table"; }));
}

TEST(IndexTransfers, PeZeroExtentDoesNotTurnFilePaddingIntoUnscannedCode) {
    const Bytes bytes{0xff, 0xd0, 0x90};
    Image image(Architecture::X86_64, 2);
    image.format_ = peelf::Format::PE;
    image.code.front().virtual_size = 0;
    image.code.push_back({.name = ".code",
                          .virtual_address = 0x2000,
                          .virtual_size = 1,
                          .file_offset = 2,
                          .file_size = 1,
                          .executable = true});
    Capture c;
    const auto result = c.scan(image, bytes);
    ASSERT_TRUE(result);
    EXPECT_TRUE(c.rows.empty());
    EXPECT_TRUE(c.gaps.empty());
    EXPECT_EQ(result->processed, 1u);
    EXPECT_EQ(result->unread, 0u);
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

TEST(IndexTransfers, FunctionScanKeepsLoadAndEntryJumpSlotsAndAddressOperands) {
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
    ASSERT_EQ(c.uses.size(), 1u);
    EXPECT_EQ(c.uses[0].kind, "lea");
    EXPECT_EQ(c.uses[0].target, 0x1007u);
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
    image.code.push_back(
        {.name = {}, .virtual_address = 0x401002, .file_size = 2, .executable = true});
    image.code.push_back({.name = {}, .virtual_address = 0x401008, .file_size = 2});
    image.code.push_back({.name = {},
                          .virtual_address = 0x401010,
                          .file_offset = 8,
                          .file_size = 4,
                          .executable = true});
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
    image.code.push_back(
        {.name = {}, .virtual_address = 0x14000'1008ULL, .file_size = 2, .executable = true});
    rejected(0x1004);
    image.code[0].executable = false;
    rejected(0x1001);
}

} // namespace
