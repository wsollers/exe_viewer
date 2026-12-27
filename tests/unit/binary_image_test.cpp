// Tests for the unified binary-image model (ToDo.md Phase 1: P1-1 .. P1-4).
//
// Covers detect_format, the ELF identity path against the hello.elf fixture
// (exercising 64-bit little-endian x86-64), and a synthetic minimal PE32+ header
// built in-test (so no PE fixture file is required).

#include <gtest/gtest.h>

#include <peelf/images/common/binary_image.hpp>
#include <peelf/images/common/shared_image.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <optional>
#include <ranges>
#include <string_view>
#include <vector>

#ifndef PEELF_TEST_FIXTURES_DIR
#define PEELF_TEST_FIXTURES_DIR "fixtures"
#endif

namespace {

std::filesystem::path fixture_path(const char* name) {
    return std::filesystem::path(PEELF_TEST_FIXTURES_DIR) / name;
}

std::vector<std::uint8_t> read_all(const std::filesystem::path& path) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file) {
        return {};
    }
    const auto size = static_cast<std::size_t>(file.tellg());
    std::vector<std::uint8_t> buf(size);
    file.seekg(0);
    file.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(size));
    return buf;
}

void put16(std::vector<std::uint8_t>& b, std::size_t off, std::uint16_t v) {
    b[off + 0] = static_cast<std::uint8_t>(v & 0xFF);
    b[off + 1] = static_cast<std::uint8_t>((v >> 8) & 0xFF);
}

void put32(std::vector<std::uint8_t>& b, std::size_t off, std::uint32_t v) {
    for (std::size_t i = 0; i < 4; ++i) {
        b[off + i] = static_cast<std::uint8_t>((v >> (8 * i)) & 0xFF);
    }
}

void put64(std::vector<std::uint8_t>& b, std::size_t off, std::uint64_t v) {
    for (std::size_t i = 0; i < 8; ++i) {
        b[off + i] = static_cast<std::uint8_t>((v >> (8 * i)) & 0xFF);
    }
}

void put_ascii(std::vector<std::uint8_t>& b, std::size_t off, std::string_view text) {
    for (std::size_t i = 0; i < text.size(); ++i) {
        b[off + i] = static_cast<std::uint8_t>(text[i]);
    }
    b[off + text.size()] = 0;
}

struct ExpectedImage {
    const char* name;
    peelf::Format format;
    peelf::Architecture architecture;
    peelf::ImageKind kind;
    peelf::Endianness endianness;
    bool is_64bit;
    std::uint64_t entry_point;
    std::uint64_t text_file_offset;
    std::uint64_t text_virtual_address;
};

struct ExpectedElfHeader {
    const char* name;
    std::uint8_t elf_class;
    peelf::Endianness endianness;
    std::uint16_t machine;
    std::uint64_t program_header_offset;
    std::uint64_t section_header_offset;
    std::uint16_t header_size;
    std::uint16_t program_header_entry_size;
    std::uint16_t section_header_entry_size;
    std::uint16_t section_header_count;
};

}  // namespace

TEST(BinaryImage, DetectFormat) {
    const std::vector<std::uint8_t> elf{0x7F, 'E', 'L', 'F'};
    const std::vector<std::uint8_t> pe{'M', 'Z'};
    const std::vector<std::uint8_t> junk{0, 1, 2, 3};
    EXPECT_EQ(peelf::detect_format(elf), peelf::Format::ELF);
    EXPECT_EQ(peelf::detect_format(pe), peelf::Format::PE);
    EXPECT_EQ(peelf::detect_format(junk), peelf::Format::Unknown);
}

TEST(BinaryImage, SharedImageRetainsTheInputLeaseForDeferredByteReads) {
    auto file = std::make_shared<std::vector<std::uint8_t>>(read_all(fixture_path("hello.elf")));
    ASSERT_FALSE(file->empty());
    const std::weak_ptr lease(file);
    auto image = peelf::parse_shared_image({file, file->data()}, file->size());
    ASSERT_TRUE(image) << image.error().message;
    file.reset();
    ASSERT_FALSE(lease.expired());
    const auto magic = (*image)->read_bytes_at_offset(0, 4);
    ASSERT_TRUE(magic);
    EXPECT_EQ(*magic, (std::vector<std::uint8_t>{0x7f, 'E', 'L', 'F'}));
    image->reset();
    EXPECT_TRUE(lease.expired());
    EXPECT_FALSE(peelf::parse_shared_image({}, 10));
}

TEST(BinaryImage, ParsesElfFixtureIdentity) {
    const auto path = fixture_path("hello.elf");
    if (!std::filesystem::exists(path)) {
        GTEST_SKIP() << "fixture not present yet: " << path.string();
    }

    const std::vector<std::uint8_t> bytes = read_all(path);
    auto result = peelf::parse_image(bytes);
    ASSERT_TRUE(result.has_value()) << "parse_image failed on the ELF fixture";

    const peelf::IBinaryImage& img = **result;
    EXPECT_EQ(img.format(), peelf::Format::ELF);
    EXPECT_EQ(img.architecture(), peelf::Architecture::X86_64);
    EXPECT_TRUE(img.is_64bit());
    EXPECT_EQ(img.endianness(), peelf::Endianness::Little);
    EXPECT_EQ(img.kind(), peelf::ImageKind::Executable);  // ET_DYN with PT_INTERP
    EXPECT_GT(img.entry_point(), 0u);
    EXPECT_FALSE(img.sections().empty());  // sections parsed in Phase 2 (P2-1)
}

TEST(BinaryImage, ParsesElfFixtureSections) {
    const auto path = fixture_path("hello.elf");
    if (!std::filesystem::exists(path)) {
        GTEST_SKIP() << "fixture not present yet: " << path.string();
    }

    const std::vector<std::uint8_t> bytes = read_all(path);
    auto result = peelf::parse_image(bytes);
    ASSERT_TRUE(result.has_value());

    const auto& secs = (**result).sections();
    ASSERT_FALSE(secs.empty());

    bool found_text = false;
    for (const auto& s : secs) {
        if (s.name == ".text") {
            found_text = true;
            EXPECT_TRUE(s.executable);
        }
    }
    EXPECT_TRUE(found_text) << "expected a .text section in hello.elf";
}

TEST(BinaryImage, ParsesSyntheticPe64Identity) {
    std::vector<std::uint8_t> b(0x200, 0);
    b[0] = 'M';
    b[1] = 'Z';

    const std::uint32_t e_lfanew = 0x80;
    put32(b, 0x3C, e_lfanew);

    // PE signature
    b[e_lfanew + 0] = 'P';
    b[e_lfanew + 1] = 'E';

    const std::size_t coff = e_lfanew + 4;
    put16(b, coff + 0, 0x8664);    // Machine = AMD64
    put16(b, coff + 16, 0x00F0);   // SizeOfOptionalHeader
    put16(b, coff + 18, 0x0022);   // Characteristics: EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE (no DLL)
    put16(b, coff + 2, 1);         // NumberOfSections

    const std::size_t opt = coff + 20;
    put16(b, opt + 0, 0x020B);                 // Magic = PE32+
    put32(b, opt + 16, 0x1000);                // AddressOfEntryPoint (RVA)
    put64(b, opt + 24, 0x140000000ULL);        // ImageBase (PE32+)

    // One section header (".text") immediately after the optional header.
    const std::size_t sect = opt + 0xF0;
    const char* sname = ".text";
    for (std::size_t i = 0; sname[i] != '\0'; ++i) {
        b[sect + i] = static_cast<std::uint8_t>(sname[i]);
    }
    put32(b, sect + 8, 0x0100);        // VirtualSize
    put32(b, sect + 12, 0x1000);       // VirtualAddress (RVA)
    put32(b, sect + 16, 0x0100);       // SizeOfRawData
    put32(b, sect + 20, 0x0400);       // PointerToRawData
    put32(b, sect + 36, 0x60000020);   // CNT_CODE | MEM_EXECUTE | MEM_READ

    auto result = peelf::parse_image(b);
    ASSERT_TRUE(result.has_value()) << "parse_image failed on the synthetic PE";

    const peelf::IBinaryImage& img = **result;
    EXPECT_EQ(img.format(), peelf::Format::PE);
    EXPECT_EQ(img.architecture(), peelf::Architecture::X86_64);
    EXPECT_TRUE(img.is_64bit());
    EXPECT_EQ(img.endianness(), peelf::Endianness::Little);
    EXPECT_EQ(img.kind(), peelf::ImageKind::Executable);
    EXPECT_EQ(img.entry_point(), 0x140000000ULL + 0x1000);
    EXPECT_TRUE(img.pe_base_relocations().empty());
    EXPECT_TRUE(img.pe_debug_directories().empty());
    EXPECT_EQ(img.elf_header(), nullptr);
    EXPECT_TRUE(img.elf_program_headers().empty());
    EXPECT_TRUE(img.elf_section_headers().empty());
    EXPECT_TRUE(img.elf_symbols().empty());
    EXPECT_TRUE(img.elf_dynamic_entries().empty());
    EXPECT_TRUE(img.elf_relocations().empty());
    EXPECT_TRUE(img.elf_notes().empty());
    EXPECT_TRUE(img.elf_sysv_hash_tables().empty());
    EXPECT_TRUE(img.elf_gnu_hash_tables().empty());
    EXPECT_TRUE(img.elf_interpreter().empty());

    ASSERT_EQ(img.sections().size(), 1u);
    const auto& sec = img.sections().front();
    EXPECT_EQ(sec.name, ".text");
    EXPECT_EQ(sec.virtual_address, 0x140000000ULL + 0x1000);
    EXPECT_TRUE(sec.executable);
    EXPECT_TRUE(sec.readable);
    EXPECT_FALSE(sec.writable);
}

TEST(BinaryImage, ParsesKnownArchitectureFixtures) {
    constexpr std::array<ExpectedImage, 4> fixtures{{
        {"known-linux-x64.elf", peelf::Format::ELF, peelf::Architecture::X86_64,
         peelf::ImageKind::Executable, peelf::Endianness::Little, true, 0x400080, 0x80, 0x400080},
        {"known-linux-arm64.elf", peelf::Format::ELF, peelf::Architecture::ARM64,
         peelf::ImageKind::Executable, peelf::Endianness::Little, true, 0x400080, 0x80, 0x400080},
        {"known-linux-riscv64.elf", peelf::Format::ELF, peelf::Architecture::RISCV64,
         peelf::ImageKind::Executable, peelf::Endianness::Little, true, 0x400080, 0x80, 0x400080},
        {"known-win-x64.exe", peelf::Format::PE, peelf::Architecture::X86_64,
         peelf::ImageKind::Executable, peelf::Endianness::Little, true, 0x140001000, 0x220, 0x140001000},
    }};

    for (const ExpectedImage& expected : fixtures) {
        const auto path = fixture_path(expected.name);
        ASSERT_TRUE(std::filesystem::exists(path)) << "missing fixture: " << path.string();

        const std::vector<std::uint8_t> bytes = read_all(path);
        auto result = peelf::parse_image(bytes);
        ASSERT_TRUE(result.has_value()) << "parse_image failed for " << expected.name;

        const peelf::IBinaryImage& img = **result;
        EXPECT_EQ(img.format(), expected.format) << expected.name;
        EXPECT_EQ(img.architecture(), expected.architecture) << expected.name;
        EXPECT_EQ(img.kind(), expected.kind) << expected.name;
        EXPECT_EQ(img.endianness(), expected.endianness) << expected.name;
        EXPECT_EQ(img.is_64bit(), expected.is_64bit) << expected.name;
        EXPECT_EQ(img.entry_point(), expected.entry_point) << expected.name;

        ASSERT_FALSE(img.sections().empty()) << expected.name;
        const auto text = std::ranges::find_if(img.sections(), [](const peelf::Section& section) {
            return section.name == ".text";
        });
        ASSERT_NE(text, img.sections().end()) << expected.name;
        EXPECT_TRUE(text->readable) << expected.name;
        EXPECT_TRUE(text->executable) << expected.name;
        EXPECT_FALSE(text->writable) << expected.name;

        EXPECT_EQ(img.file_offset_to_virtual_address(expected.text_file_offset),
                  std::optional<std::uint64_t>(expected.text_virtual_address)) << expected.name;
        EXPECT_EQ(img.virtual_address_to_file_offset(expected.text_virtual_address),
                  std::optional<std::uint64_t>(expected.text_file_offset)) << expected.name;

        if (expected.format == peelf::Format::ELF) {
            ASSERT_EQ(img.segments().size(), 3u) << expected.name;
            const auto load_segment = std::ranges::find_if(img.segments(), [](const peelf::Segment& segment) {
                return segment.type == 1;
            });
            ASSERT_NE(load_segment, img.segments().end()) << expected.name;
            const peelf::Segment& segment = *load_segment;
            EXPECT_EQ(segment.type, 1u) << expected.name;  // PT_LOAD
            EXPECT_EQ(segment.file_offset, expected.text_file_offset) << expected.name;
            EXPECT_EQ(segment.file_size, 0x10u) << expected.name;
            EXPECT_EQ(segment.virtual_address, expected.text_virtual_address) << expected.name;
            EXPECT_EQ(segment.virtual_size, 0x10u) << expected.name;
            EXPECT_TRUE(segment.readable) << expected.name;
            EXPECT_TRUE(segment.executable) << expected.name;
            EXPECT_FALSE(segment.writable) << expected.name;

            const auto start_symbol = std::ranges::find_if(img.symbols(), [](const peelf::Symbol& symbol) {
                return symbol.name == "_start";
            });
            ASSERT_NE(start_symbol, img.symbols().end()) << expected.name;
            EXPECT_EQ(start_symbol->virtual_address, expected.text_virtual_address) << expected.name;
            EXPECT_EQ(start_symbol->size, 0x10u) << expected.name;
            EXPECT_EQ(start_symbol->binding, 1u) << expected.name;  // STB_GLOBAL
            EXPECT_EQ(start_symbol->type, 2u) << expected.name;     // STT_FUNC
            EXPECT_EQ(start_symbol->section_index, 1u) << expected.name;
            EXPECT_FALSE(start_symbol->dynamic) << expected.name;

            ASSERT_EQ(img.imports().size(), 1u) << expected.name;
            EXPECT_EQ(img.imports().front().library, "libc.so.6") << expected.name;
            EXPECT_TRUE(img.imports().front().name.empty()) << expected.name;
            EXPECT_TRUE(img.exports().empty()) << expected.name;
        } else {
            EXPECT_TRUE(img.segments().empty()) << expected.name;
            EXPECT_TRUE(img.symbols().empty()) << expected.name;

            ASSERT_EQ(img.imports().size(), 2u) << expected.name;
            const auto normal_import = std::ranges::find_if(img.imports(), [](const peelf::ImportEntry& entry) {
                return !entry.delay_load;
            });
            ASSERT_NE(normal_import, img.imports().end()) << expected.name;
            const peelf::ImportEntry& imported = *normal_import;
            EXPECT_EQ(imported.library, "KERNEL32.dll") << expected.name;
            EXPECT_EQ(imported.name, "ExitProcess") << expected.name;
            EXPECT_FALSE(imported.import_by_ordinal) << expected.name;
            EXPECT_EQ(imported.ordinal, 0u) << expected.name;
            EXPECT_EQ(imported.address, 0x1400011D0ULL) << expected.name;
            EXPECT_FALSE(imported.delay_load) << expected.name;

            ASSERT_EQ(img.exports().size(), 1u) << expected.name;
            const peelf::ExportEntry& exported = img.exports().front();
            EXPECT_EQ(exported.name, "known_export") << expected.name;
            EXPECT_EQ(exported.ordinal, 1u) << expected.name;
            EXPECT_EQ(exported.virtual_address, expected.text_virtual_address) << expected.name;
            EXPECT_TRUE(exported.forwarder.empty()) << expected.name;
        }
    }
}

TEST(BinaryImage, ParsesPeOrdinalImports) {
    const auto path = fixture_path("known-win-x64.exe");
    ASSERT_TRUE(std::filesystem::exists(path)) << "missing fixture: " << path.string();

    std::vector<std::uint8_t> bytes = read_all(path);
    ASSERT_GT(bytes.size(), 0x3F8u);
    put64(bytes, 0x3E0, (1ull << 63) | 0x004Dull);

    auto result = peelf::parse_image(bytes);
    ASSERT_TRUE(result.has_value());

    const peelf::IBinaryImage& img = **result;
    const auto ordinal_import = std::ranges::find_if(img.imports(), [](const peelf::ImportEntry& entry) {
        return entry.library == "KERNEL32.dll" && entry.import_by_ordinal;
    });
    ASSERT_NE(ordinal_import, img.imports().end());
    EXPECT_TRUE(ordinal_import->name.empty());
    EXPECT_EQ(ordinal_import->ordinal, 0x004Du);
    EXPECT_EQ(ordinal_import->address, 0x1400011D0ULL);
    EXPECT_FALSE(ordinal_import->delay_load);
}

TEST(BinaryImage, ParsesPeForwarderExports) {
    const auto path = fixture_path("known-win-x64.exe");
    ASSERT_TRUE(std::filesystem::exists(path)) << "missing fixture: " << path.string();

    std::vector<std::uint8_t> bytes = read_all(path);
    ASSERT_GT(bytes.size(), 0x3A0u);
    put32(bytes, 0x370, 0x1170);
    put_ascii(bytes, 0x390, "KERNEL32.Sleep");

    auto result = peelf::parse_image(bytes);
    ASSERT_TRUE(result.has_value());

    const peelf::IBinaryImage& img = **result;
    ASSERT_EQ(img.exports().size(), 1u);
    const peelf::ExportEntry& exported = img.exports().front();
    EXPECT_EQ(exported.name, "known_export");
    EXPECT_EQ(exported.ordinal, 1u);
    EXPECT_EQ(exported.virtual_address, 0x140001170ULL);
    EXPECT_EQ(exported.forwarder, "KERNEL32.Sleep");
}

TEST(BinaryImage, IgnoresMalformedPeImportNameRva) {
    const auto path = fixture_path("known-win-x64.exe");
    ASSERT_TRUE(std::filesystem::exists(path)) << "missing fixture: " << path.string();

    std::vector<std::uint8_t> bytes = read_all(path);
    ASSERT_GT(bytes.size(), 0x3F8u);
    put64(bytes, 0x3E0, 0x7FFF'FFF0ull);

    auto result = peelf::parse_image(bytes);
    ASSERT_TRUE(result.has_value());

    const peelf::IBinaryImage& img = **result;
    const auto normal_import = std::ranges::find_if(img.imports(), [](const peelf::ImportEntry& entry) {
        return entry.library == "KERNEL32.dll";
    });
    EXPECT_EQ(normal_import, img.imports().end());
    const auto delay_import = std::ranges::find_if(img.imports(), [](const peelf::ImportEntry& entry) {
        return entry.library == "USER32.dll" && entry.name == "MessageBoxA" && entry.delay_load;
    });
    EXPECT_NE(delay_import, img.imports().end());
}

TEST(BinaryImage, IgnoresMalformedPeExportNameRva) {
    const auto path = fixture_path("known-win-x64.exe");
    ASSERT_TRUE(std::filesystem::exists(path)) << "missing fixture: " << path.string();

    std::vector<std::uint8_t> bytes = read_all(path);
    ASSERT_GT(bytes.size(), 0x378u);
    put32(bytes, 0x374, 0xFFFF'FFF0u);

    auto result = peelf::parse_image(bytes);
    ASSERT_TRUE(result.has_value());
    ASSERT_EQ((**result).exports().size(), 1u);
    EXPECT_TRUE((**result).exports().front().name.empty());
    EXPECT_EQ((**result).exports().front().ordinal, 1u);
}

TEST(BinaryImage, ParsesEndianAndClassCompatibilityFixtures) {
    constexpr std::array<ExpectedImage, 12> fixtures{{
        {"known-linux-x86-elf32-le.elf", peelf::Format::ELF, peelf::Architecture::X86,
         peelf::ImageKind::Executable, peelf::Endianness::Little, false, 0x400080, 0x80, 0x400080},
        {"known-linux-mips-elf32-be.elf", peelf::Format::ELF, peelf::Architecture::MIPS32,
         peelf::ImageKind::Executable, peelf::Endianness::Big, false, 0x400080, 0x80, 0x400080},
        {"known-linux-mips64-elf64-be.elf", peelf::Format::ELF, peelf::Architecture::MIPS64,
         peelf::ImageKind::Executable, peelf::Endianness::Big, true, 0x400080, 0x80, 0x400080},
        {"known-linux-arm-elf32-le.elf", peelf::Format::ELF, peelf::Architecture::ARM,
         peelf::ImageKind::Executable, peelf::Endianness::Little, false, 0x400080, 0x80, 0x400080},
        {"known-linux-arm-elf32-be.elf", peelf::Format::ELF, peelf::Architecture::ARM,
         peelf::ImageKind::Executable, peelf::Endianness::Big, false, 0x400080, 0x80, 0x400080},
        {"known-linux-arm64-elf64-be.elf", peelf::Format::ELF, peelf::Architecture::ARM64,
         peelf::ImageKind::Executable, peelf::Endianness::Big, true, 0x400080, 0x80, 0x400080},
        {"known-linux-riscv32-elf32-le.elf", peelf::Format::ELF, peelf::Architecture::RISCV32,
         peelf::ImageKind::Executable, peelf::Endianness::Little, false, 0x400080, 0x80, 0x400080},
        {"known-linux-riscv32-elf32-be.elf", peelf::Format::ELF, peelf::Architecture::RISCV32,
         peelf::ImageKind::Executable, peelf::Endianness::Big, false, 0x400080, 0x80, 0x400080},
        {"known-linux-riscv64-elf64-be.elf", peelf::Format::ELF, peelf::Architecture::RISCV64,
         peelf::ImageKind::Executable, peelf::Endianness::Big, true, 0x400080, 0x80, 0x400080},
        {"known-linux-ppc-elf32-be.elf", peelf::Format::ELF, peelf::Architecture::PowerPC,
         peelf::ImageKind::Executable, peelf::Endianness::Big, false, 0x400080, 0x80, 0x400080},
        {"known-linux-ppc64-elf64-be.elf", peelf::Format::ELF, peelf::Architecture::PowerPC64,
         peelf::ImageKind::Executable, peelf::Endianness::Big, true, 0x400080, 0x80, 0x400080},
        {"known-win-x86.exe", peelf::Format::PE, peelf::Architecture::X86,
         peelf::ImageKind::Executable, peelf::Endianness::Little, false, 0x401000, 0x220, 0x401000},
    }};

    for (const ExpectedImage& expected : fixtures) {
        const auto path = fixture_path(expected.name);
        ASSERT_TRUE(std::filesystem::exists(path)) << "missing fixture: " << path.string();

        const std::vector<std::uint8_t> bytes = read_all(path);
        auto result = peelf::parse_image(bytes);
        ASSERT_TRUE(result.has_value()) << "parse_image failed for " << expected.name;

        const peelf::IBinaryImage& img = **result;
        EXPECT_EQ(img.format(), expected.format) << expected.name;
        EXPECT_EQ(img.architecture(), expected.architecture) << expected.name;
        EXPECT_EQ(img.kind(), expected.kind) << expected.name;
        EXPECT_EQ(img.endianness(), expected.endianness) << expected.name;
        EXPECT_EQ(img.is_64bit(), expected.is_64bit) << expected.name;
        EXPECT_EQ(img.entry_point(), expected.entry_point) << expected.name;

        const auto text = std::ranges::find_if(img.sections(), [](const peelf::Section& section) {
            return section.name == ".text";
        });
        ASSERT_NE(text, img.sections().end()) << expected.name;
        EXPECT_EQ(text->file_offset, expected.text_file_offset) << expected.name;
        EXPECT_EQ(text->virtual_address, expected.text_virtual_address) << expected.name;
        EXPECT_TRUE(text->readable) << expected.name;
        EXPECT_TRUE(text->executable) << expected.name;
        EXPECT_FALSE(text->writable) << expected.name;

        EXPECT_EQ(img.file_offset_to_virtual_address(expected.text_file_offset),
                  std::optional<std::uint64_t>(expected.text_virtual_address)) << expected.name;
        EXPECT_EQ(img.virtual_address_to_file_offset(expected.text_virtual_address),
                  std::optional<std::uint64_t>(expected.text_file_offset)) << expected.name;

        if (expected.format == peelf::Format::ELF) {
            ASSERT_EQ(img.segments().size(), 3u) << expected.name;
            const auto load_segment = std::ranges::find_if(img.segments(), [](const peelf::Segment& segment) {
                return segment.type == 1;
            });
            ASSERT_NE(load_segment, img.segments().end()) << expected.name;
            EXPECT_EQ(load_segment->virtual_address, expected.text_virtual_address) << expected.name;
            EXPECT_EQ(load_segment->file_offset, expected.text_file_offset) << expected.name;
            EXPECT_TRUE(load_segment->readable) << expected.name;
            EXPECT_TRUE(load_segment->executable) << expected.name;

            const auto start_symbol = std::ranges::find_if(img.symbols(), [](const peelf::Symbol& symbol) {
                return symbol.name == "_start";
            });
            ASSERT_NE(start_symbol, img.symbols().end()) << expected.name;
            EXPECT_EQ(start_symbol->virtual_address, expected.text_virtual_address) << expected.name;
            EXPECT_EQ(start_symbol->size, 0x10u) << expected.name;
            EXPECT_EQ(start_symbol->binding, 1u) << expected.name;
            EXPECT_EQ(start_symbol->type, 2u) << expected.name;
            EXPECT_EQ(start_symbol->section_index, 1u) << expected.name;
            EXPECT_FALSE(start_symbol->dynamic) << expected.name;

            ASSERT_EQ(img.imports().size(), 1u) << expected.name;
            EXPECT_EQ(img.imports().front().library, "libc.so.6") << expected.name;
            EXPECT_TRUE(img.imports().front().name.empty()) << expected.name;
        } else {
            EXPECT_TRUE(img.segments().empty()) << expected.name;
        }
    }
}

TEST(BinaryImage, ParsesPeBaseRelocationsAcrossFixtureMatrix) {
    struct ExpectedRelocation {
        const char* name;
        std::uint16_t type;
        std::uint16_t offset;
        std::uint32_t rva;
        std::uint64_t relocation_section_virtual_address;
        std::uint64_t virtual_address;
        std::uint64_t file_offset;
    };
    constexpr std::array<ExpectedRelocation, 2> fixtures{{
        {"known-win-x86.exe", 3, 0x010, 0x1010, 0x402000, 0x401010, 0x230},
        {"known-win-x64.exe", 10, 0x088, 0x1088, 0x140002000, 0x140001088, 0x2A8},
    }};

    for (const ExpectedRelocation& expected : fixtures) {
        const auto path = fixture_path(expected.name);
        ASSERT_TRUE(std::filesystem::exists(path)) << "missing fixture: " << path.string();

        const std::vector<std::uint8_t> bytes = read_all(path);
        auto result = peelf::parse_image(bytes);
        ASSERT_TRUE(result.has_value()) << "parse_image failed for " << expected.name;

        const auto reloc_section = std::ranges::find_if((**result).sections(), [](const peelf::Section& section) {
            return section.name == ".reloc";
        });
        ASSERT_NE(reloc_section, (**result).sections().end()) << expected.name;
        EXPECT_EQ(reloc_section->virtual_address, expected.relocation_section_virtual_address) << expected.name;
        EXPECT_EQ(reloc_section->virtual_size, 0x0Cu) << expected.name;
        EXPECT_FALSE(reloc_section->executable) << expected.name;
        EXPECT_TRUE(reloc_section->readable) << expected.name;
        EXPECT_FALSE(reloc_section->writable) << expected.name;

        const auto& blocks = (**result).pe_base_relocations();
        ASSERT_EQ(blocks.size(), 1u) << expected.name;
        const peelf::PeBaseRelocationBlock& block = blocks.front();
        EXPECT_EQ(block.page_rva, 0x1000u) << expected.name;
        EXPECT_EQ(block.block_size, 0x0Cu) << expected.name;
        ASSERT_EQ(block.entries.size(), 2u) << expected.name;

        const peelf::PeBaseRelocationEntry& relocation = block.entries.front();
        EXPECT_EQ(relocation.page_rva, block.page_rva) << expected.name;
        EXPECT_EQ(relocation.type, expected.type) << expected.name;
        EXPECT_EQ(relocation.offset, expected.offset) << expected.name;
        EXPECT_EQ(relocation.rva, expected.rva) << expected.name;
        EXPECT_EQ((**result).file_offset_to_virtual_address(expected.file_offset),
                  std::optional<std::uint64_t>(expected.virtual_address)) << expected.name;
        EXPECT_EQ((**result).virtual_address_to_file_offset(expected.virtual_address),
                  std::optional<std::uint64_t>(expected.file_offset)) << expected.name;

        const peelf::PeBaseRelocationEntry& padding = block.entries.back();
        EXPECT_EQ(padding.type, 0u) << expected.name;  // IMAGE_REL_BASED_ABSOLUTE
        EXPECT_EQ(padding.offset, 0u) << expected.name;
        EXPECT_EQ(padding.rva, block.page_rva) << expected.name;
    }
}

TEST(BinaryImage, ParsesPeDebugDirectoriesAcrossFixtureMatrix) {
    struct ExpectedDebug {
        const char* name;
        std::uint32_t time_date_stamp;
        std::uint32_t pointer_to_raw_data;
        std::uint64_t debug_section_virtual_address;
        std::uint32_t codeview_age;
        const char* pdb_path;
        std::uint8_t guid_base;
    };
    constexpr std::array<ExpectedDebug, 2> fixtures{{
        {"known-win-x86.exe", 0x5E2A5A32, 0x41C, 0x403000, 1, "known-win-x86.pdb", 0x10},
        {"known-win-x64.exe", 0x5E2A5A64, 0x51C, 0x140003000, 2, "known-win-x64.pdb", 0x20},
    }};

    for (const ExpectedDebug& expected : fixtures) {
        const auto path = fixture_path(expected.name);
        ASSERT_TRUE(std::filesystem::exists(path)) << "missing fixture: " << path.string();

        const std::vector<std::uint8_t> bytes = read_all(path);
        auto result = peelf::parse_image(bytes);
        ASSERT_TRUE(result.has_value()) << "parse_image failed for " << expected.name;

        const auto debug_section = std::ranges::find_if((**result).sections(), [](const peelf::Section& section) {
            return section.name == ".debug";
        });
        ASSERT_NE(debug_section, (**result).sections().end()) << expected.name;
        EXPECT_EQ(debug_section->virtual_address, expected.debug_section_virtual_address) << expected.name;
        EXPECT_EQ(debug_section->virtual_size, 0x100u) << expected.name;
        EXPECT_TRUE(debug_section->readable) << expected.name;
        EXPECT_FALSE(debug_section->writable) << expected.name;
        EXPECT_FALSE(debug_section->executable) << expected.name;

        const auto& debug = (**result).pe_debug_directories();
        ASSERT_EQ(debug.size(), 1u) << expected.name;
        const peelf::PeDebugDirectory& entry = debug.front();
        EXPECT_EQ(entry.characteristics, 0u) << expected.name;
        EXPECT_EQ(entry.time_date_stamp, expected.time_date_stamp) << expected.name;
        EXPECT_EQ(entry.major_version, 0u) << expected.name;
        EXPECT_EQ(entry.minor_version, 0u) << expected.name;
        EXPECT_EQ(entry.type, 2u) << expected.name;  // IMAGE_DEBUG_TYPE_CODEVIEW
        EXPECT_EQ(entry.size_of_data, 0x2Au) << expected.name;
        EXPECT_EQ(entry.address_of_raw_data, 0x301Cu) << expected.name;
        EXPECT_EQ(entry.pointer_to_raw_data, expected.pointer_to_raw_data) << expected.name;
        EXPECT_EQ(entry.codeview_signature, 0x5344'5352u) << expected.name;  // "RSDS"
        EXPECT_EQ(entry.codeview_age, expected.codeview_age) << expected.name;
        EXPECT_EQ(entry.codeview_pdb_path, expected.pdb_path) << expected.name;
        ASSERT_EQ(entry.codeview_guid.size(), 16u) << expected.name;
        for (std::uint8_t i = 0; i < 16; ++i) {
            EXPECT_EQ(entry.codeview_guid[i], static_cast<std::uint8_t>(expected.guid_base + i)) << expected.name;
        }
    }
}

// In memory the record that names the PDB file is at its address, not at its file offset.
TEST(BinaryImage, FindsTheCodeViewRecordOfAMappedPeImage) {
    for (const char* name : {"known-win-x86.exe", "known-win-x64.exe"}) {
        SCOPED_TRACE(name);
        const auto file = read_all(fixture_path(name));
        const auto on_disk = peelf::open_binary_image(file);
        ASSERT_TRUE(on_disk) << on_disk.error().message;
        std::vector<std::uint8_t> memory(0x10000);
        std::copy_n(file.begin(), 0x220, memory.begin());
        for (const auto& section : (*on_disk)->sections()) {
            const auto rva = section.virtual_address - (*on_disk)->image_base();
            ASSERT_LE(rva + section.file_size, memory.size());
            std::copy_n(file.begin() + static_cast<std::ptrdiff_t>(section.file_offset),
                        section.file_size, memory.begin() + static_cast<std::ptrdiff_t>(rva));
        }

        const auto mapped = peelf::parse_mapped_image(memory, 0x10000000);
        ASSERT_TRUE(mapped) << mapped.error().message;
        const auto& expected = (*on_disk)->pe_debug_directories();
        const auto& found = (*mapped)->pe_debug_directories();
        ASSERT_EQ(found.size(), 1u);
        ASSERT_EQ(found[0].codeview_guid.size(), 16u);
        EXPECT_EQ(found[0].codeview_guid, expected.at(0).codeview_guid);
        EXPECT_EQ(found[0].codeview_age, expected.at(0).codeview_age);
        EXPECT_EQ(found[0].codeview_pdb_path, expected.at(0).codeview_pdb_path);
    }
}

TEST(BinaryImage, MappedPeLeavesUndeclaredOrTruncatedDebugDirectoriesAlone) {
    constexpr std::size_t opt = 0x80 + 24;
    constexpr std::size_t debug = opt + 0x70 + 6 * 8;
    constexpr std::size_t entry = 0x400;
    auto bytes = read_all(fixture_path("known-win-x64.exe"));
    ASSERT_GE(bytes.size(), entry + 28);
    put32(bytes, debug, entry);
    put32(bytes, debug + 4, 28);
    put32(bytes, entry + 20, 0x1050);
    put32(bytes, entry + 24, 0x450);
    const auto unchanged = [&] {
        const auto mapped = peelf::normalize_mapped_pe_for_file_parsers(bytes, 0x140000000ULL);
        EXPECT_EQ(mapped[entry + 25], 0x04);
    };
    put32(bytes, opt + 0x6C, 6); // Directory indexes 0 through 5 only.
    unchanged();
    put32(bytes, opt + 0x6C, 7);
    put32(bytes, debug + 4, 0xFFFFFFFFu);
    unchanged();
}

TEST(BinaryImage, ParsesPeTlsDirectoriesAcrossFixtureMatrix) {
    struct ExpectedTls {
        const char* name;
        std::uint64_t raw_data_start_va;
        std::uint64_t raw_data_end_va;
        std::uint64_t address_of_index;
        std::uint64_t address_of_callbacks;
        std::uint32_t size_of_zero_fill;
        std::uint32_t characteristics;
        std::uint64_t callback;
    };
    constexpr std::array<ExpectedTls, 2> fixtures{{
        {"known-win-x86.exe", 0x404010, 0x404018, 0x404020, 0x404030, 4, 0x00300000, 0x401010},
        {"known-win-x64.exe", 0x140004010, 0x140004020, 0x140004030, 0x140004040, 8, 0x00400000, 0x140001088},
    }};

    for (const ExpectedTls& expected : fixtures) {
        const auto path = fixture_path(expected.name);
        ASSERT_TRUE(std::filesystem::exists(path)) << "missing fixture: " << path.string();

        const std::vector<std::uint8_t> bytes = read_all(path);
        auto result = peelf::parse_image(bytes);
        ASSERT_TRUE(result.has_value()) << "parse_image failed for " << expected.name;

        const peelf::PeTlsDirectory* tls = (**result).pe_tls_directory();
        ASSERT_NE(tls, nullptr) << expected.name;
        EXPECT_EQ(tls->raw_data_start_va, expected.raw_data_start_va) << expected.name;
        EXPECT_EQ(tls->raw_data_end_va, expected.raw_data_end_va) << expected.name;
        EXPECT_EQ(tls->address_of_index, expected.address_of_index) << expected.name;
        EXPECT_EQ(tls->address_of_callbacks, expected.address_of_callbacks) << expected.name;
        EXPECT_EQ(tls->size_of_zero_fill, expected.size_of_zero_fill) << expected.name;
        EXPECT_EQ(tls->characteristics, expected.characteristics) << expected.name;
        ASSERT_EQ(tls->callbacks.size(), 1u) << expected.name;
        EXPECT_EQ(tls->callbacks.front(), expected.callback) << expected.name;
    }
}

TEST(BinaryImage, ParsesPeCertificateTableAcrossFixtureMatrix) {
    struct ExpectedCertificate {
        const char* name;
        std::uint32_t file_offset;
        std::uint32_t length;
        std::uint16_t revision;
        std::uint16_t certificate_type;
        std::uint8_t payload_base;
    };
    constexpr std::array<ExpectedCertificate, 2> fixtures{{
        {"known-win-x86.exe", 0x900, 0x20, 0x0200, 0x0002, 0x30},
        {"known-win-x64.exe", 0x900, 0x20, 0x0200, 0x0002, 0x40},
    }};

    for (const ExpectedCertificate& expected : fixtures) {
        const auto path = fixture_path(expected.name);
        ASSERT_TRUE(std::filesystem::exists(path)) << "missing fixture: " << path.string();

        const std::vector<std::uint8_t> bytes = read_all(path);
        auto result = peelf::parse_image(bytes);
        ASSERT_TRUE(result.has_value()) << "parse_image failed for " << expected.name;

        const auto& certs = (**result).pe_certificates();
        ASSERT_EQ(certs.size(), 1u) << expected.name;
        const peelf::PeCertificate& cert = certs.front();
        EXPECT_EQ(cert.file_offset, expected.file_offset) << expected.name;
        EXPECT_EQ(cert.length, expected.length) << expected.name;
        EXPECT_EQ(cert.revision, expected.revision) << expected.name;
        EXPECT_EQ(cert.certificate_type, expected.certificate_type) << expected.name;
        ASSERT_EQ(cert.certificate.size(), expected.length - 8u) << expected.name;
        for (std::uint8_t i = 0; i < cert.certificate.size(); ++i) {
            EXPECT_EQ(cert.certificate[i], static_cast<std::uint8_t>(expected.payload_base + i)) << expected.name;
        }

        EXPECT_EQ((**result).file_offset_to_virtual_address(expected.file_offset), std::nullopt) << expected.name;
    }
}

TEST(BinaryImage, ParsesPeLoadConfigDirectoriesAcrossFixtureMatrix) {
    struct ExpectedLoadConfig {
        const char* name;
        std::uint32_t rva;
        std::uint32_t size;
        std::uint32_t time_date_stamp;
        std::uint16_t major_version;
        std::uint16_t minor_version;
        std::uint32_t global_flags_clear;
        std::uint32_t global_flags_set;
        std::uint64_t critical_section_default_timeout;
        std::uint64_t decommit_free_block_threshold;
        std::uint64_t decommit_total_free_threshold;
        std::uint64_t security_cookie;
        std::uint64_t se_handler_table;
        std::uint64_t se_handler_count;
        std::uint64_t guard_cf_check_function_pointer;
        std::uint64_t guard_cf_dispatch_function_pointer;
        std::uint64_t guard_cf_function_table;
        std::uint64_t guard_cf_function_count;
        std::uint32_t guard_flags;
        std::uint64_t file_offset;
    };
    constexpr std::array<ExpectedLoadConfig, 2> fixtures{{
        {"known-win-x86.exe", 0x4050, 0x5C, 0x6A2A5A32, 1, 2, 0x10, 0x20, 0x30,
         0x1000, 0x2000, 0x405020, 0x405030, 3, 0x405040, 0x405044, 0x405050, 4,
         0x0000'4100, 0x550},
        {"known-win-x64.exe", 0x4050, 0x94, 0x6A2A5A64, 3, 4, 0x30, 0x40, 0x50,
         0x1000'0000, 0x2000'0000, 0x140005020, 0x140005030, 5, 0x140005040,
         0x140005048, 0x140005060, 6, 0x0000'4500, 0x650},
    }};

    for (const ExpectedLoadConfig& expected : fixtures) {
        const auto path = fixture_path(expected.name);
        ASSERT_TRUE(std::filesystem::exists(path)) << "missing fixture: " << path.string();

        const std::vector<std::uint8_t> bytes = read_all(path);
        auto result = peelf::parse_image(bytes);
        ASSERT_TRUE(result.has_value()) << "parse_image failed for " << expected.name;

        const peelf::PeLoadConfigDirectory* load_config = (**result).pe_load_config_directory();
        ASSERT_NE(load_config, nullptr) << expected.name;
        EXPECT_EQ(load_config->rva, expected.rva) << expected.name;
        EXPECT_EQ(load_config->file_offset, expected.file_offset) << expected.name;
        EXPECT_EQ(load_config->size, expected.size) << expected.name;
        EXPECT_EQ(load_config->time_date_stamp, expected.time_date_stamp) << expected.name;
        EXPECT_EQ(load_config->major_version, expected.major_version) << expected.name;
        EXPECT_EQ(load_config->minor_version, expected.minor_version) << expected.name;
        EXPECT_EQ(load_config->global_flags_clear, expected.global_flags_clear) << expected.name;
        EXPECT_EQ(load_config->global_flags_set, expected.global_flags_set) << expected.name;
        EXPECT_EQ(load_config->critical_section_default_timeout,
                  expected.critical_section_default_timeout) << expected.name;
        EXPECT_EQ(load_config->decommit_free_block_threshold,
                  expected.decommit_free_block_threshold) << expected.name;
        EXPECT_EQ(load_config->decommit_total_free_threshold,
                  expected.decommit_total_free_threshold) << expected.name;
        EXPECT_EQ(load_config->security_cookie, expected.security_cookie) << expected.name;
        EXPECT_EQ(load_config->se_handler_table, expected.se_handler_table) << expected.name;
        EXPECT_EQ(load_config->se_handler_count, expected.se_handler_count) << expected.name;
        EXPECT_EQ(load_config->guard_cf_check_function_pointer,
                  expected.guard_cf_check_function_pointer) << expected.name;
        EXPECT_EQ(load_config->guard_cf_dispatch_function_pointer,
                  expected.guard_cf_dispatch_function_pointer) << expected.name;
        EXPECT_EQ(load_config->guard_cf_function_table, expected.guard_cf_function_table) << expected.name;
        EXPECT_EQ(load_config->guard_cf_function_count, expected.guard_cf_function_count) << expected.name;
        EXPECT_EQ(load_config->guard_flags, expected.guard_flags) << expected.name;
    }
}

TEST(BinaryImage, ParsesPeRuntimeFunctionsAcrossFixtureMatrix) {
    struct ExpectedRuntimeFunction {
        const char* name;
        std::uint32_t begin_address_rva;
        std::uint32_t end_address_rva;
        std::uint32_t unwind_info_rva;
        std::uint64_t file_offset;
        std::uint64_t begin_va;
        std::uint64_t unwind_info_va;
    };
    constexpr std::array<ExpectedRuntimeFunction, 2> fixtures{{
        {"known-win-x86.exe", 0x1000, 0x1010, 0x1090, 0x2A0, 0x401000, 0x401090},
        {"known-win-x64.exe", 0x1000, 0x1010, 0x1090, 0x2A0, 0x140001000, 0x140001090},
    }};

    for (const ExpectedRuntimeFunction& expected : fixtures) {
        const auto path = fixture_path(expected.name);
        ASSERT_TRUE(std::filesystem::exists(path)) << "missing fixture: " << path.string();

        const std::vector<std::uint8_t> bytes = read_all(path);
        auto result = peelf::parse_image(bytes);
        ASSERT_TRUE(result.has_value()) << "parse_image failed for " << expected.name;

        const auto& runtime_functions = (**result).pe_runtime_functions();
        ASSERT_EQ(runtime_functions.size(), 1u) << expected.name;
        const peelf::PeRuntimeFunction& function = runtime_functions.front();
        EXPECT_EQ(function.begin_address_rva, expected.begin_address_rva) << expected.name;
        EXPECT_EQ(function.end_address_rva, expected.end_address_rva) << expected.name;
        EXPECT_EQ(function.unwind_info_rva, expected.unwind_info_rva) << expected.name;
        EXPECT_EQ(function.file_offset, expected.file_offset) << expected.name;
        EXPECT_EQ((**result).file_offset_to_virtual_address(function.file_offset),
                  std::optional<std::uint64_t>(expected.begin_va + 0x80u)) << expected.name;
        EXPECT_EQ((**result).virtual_address_to_file_offset(expected.begin_va),
                  std::optional<std::uint64_t>(0x220)) << expected.name;
        EXPECT_EQ((**result).virtual_address_to_file_offset(expected.unwind_info_va),
                  std::optional<std::uint64_t>(0x2B0)) << expected.name;
    }
}

TEST(BinaryImage, ParsesPeDelayLoadImportsAcrossFixtureMatrix) {
    struct ExpectedDelayImport {
        const char* name;
        std::uint64_t address;
    };
    constexpr std::array<ExpectedDelayImport, 2> fixtures{{
        {"known-win-x86.exe", 0x4030C0},
        {"known-win-x64.exe", 0x1400030C0},
    }};

    for (const ExpectedDelayImport& expected : fixtures) {
        const auto path = fixture_path(expected.name);
        ASSERT_TRUE(std::filesystem::exists(path)) << "missing fixture: " << path.string();

        const std::vector<std::uint8_t> bytes = read_all(path);
        auto result = peelf::parse_image(bytes);
        ASSERT_TRUE(result.has_value()) << "parse_image failed for " << expected.name;

        const auto delay_import = std::ranges::find_if((**result).imports(), [](const peelf::ImportEntry& entry) {
            return entry.delay_load;
        });
        ASSERT_NE(delay_import, (**result).imports().end()) << expected.name;
        EXPECT_EQ(delay_import->library, "USER32.dll") << expected.name;
        EXPECT_EQ(delay_import->name, "MessageBoxA") << expected.name;
        EXPECT_EQ(delay_import->address, expected.address) << expected.name;
    }
}

TEST(BinaryImage, ParsesPeBoundImportsAcrossFixtureMatrix) {
    struct ExpectedBoundImport {
        const char* name;
        std::uint32_t time_date_stamp;
        const char* module_name;
        std::uint64_t file_offset;
    };
    constexpr std::array<ExpectedBoundImport, 2> fixtures{{
        {"known-win-x86.exe", 0x7A2A5A32, "BOUND32.dll", 0x4E0},
        {"known-win-x64.exe", 0x7A2A5A64, "BOUND64.dll", 0x5E0},
    }};

    for (const ExpectedBoundImport& expected : fixtures) {
        const auto path = fixture_path(expected.name);
        ASSERT_TRUE(std::filesystem::exists(path)) << "missing fixture: " << path.string();

        const std::vector<std::uint8_t> bytes = read_all(path);
        auto result = peelf::parse_image(bytes);
        ASSERT_TRUE(result.has_value()) << "parse_image failed for " << expected.name;

        const auto& bound_imports = (**result).pe_bound_imports();
        ASSERT_EQ(bound_imports.size(), 1u) << expected.name;
        const peelf::PeBoundImport& entry = bound_imports.front();
        EXPECT_EQ(entry.time_date_stamp, expected.time_date_stamp) << expected.name;
        EXPECT_EQ(entry.offset_module_name, 0x10u) << expected.name;
        EXPECT_EQ(entry.forwarder_ref_count, 0u) << expected.name;
        EXPECT_EQ(entry.module_name, expected.module_name) << expected.name;
        EXPECT_EQ(entry.file_offset, expected.file_offset) << expected.name;
    }
}

TEST(BinaryImage, ParsesPeResourceDirectoriesAcrossFixtureMatrix) {
    struct ExpectedResourceDirectory {
        const char* name;
        std::uint32_t rva;
        std::uint64_t file_offset;
        std::uint32_t time_date_stamp;
        std::uint64_t data_file_offset;
        std::uint8_t data_byte_base;
    };
    constexpr std::array<ExpectedResourceDirectory, 2> fixtures{{
        {"known-win-x86.exe", 0x4170, 0x670, 0x4A2A5A32, 0x6D0, 0x70},
        {"known-win-x64.exe", 0x4170, 0x770, 0x4A2A5A64, 0x7D0, 0x80},
    }};

    for (const ExpectedResourceDirectory& expected : fixtures) {
        const auto path = fixture_path(expected.name);
        ASSERT_TRUE(std::filesystem::exists(path)) << "missing fixture: " << path.string();

        const std::vector<std::uint8_t> bytes = read_all(path);
        auto result = peelf::parse_image(bytes);
        ASSERT_TRUE(result.has_value()) << "parse_image failed for " << expected.name;

        const peelf::PeResourceDirectory* resource = (**result).pe_resource_directory();
        ASSERT_NE(resource, nullptr) << expected.name;
        EXPECT_EQ(resource->rva, expected.rva) << expected.name;
        EXPECT_EQ(resource->file_offset, expected.file_offset) << expected.name;
        EXPECT_EQ(resource->characteristics, 0u) << expected.name;
        EXPECT_EQ(resource->time_date_stamp, expected.time_date_stamp) << expected.name;
        EXPECT_EQ(resource->major_version, 1u) << expected.name;
        EXPECT_EQ(resource->minor_version, 0u) << expected.name;
        EXPECT_EQ(resource->named_entry_count, 0u) << expected.name;
        EXPECT_EQ(resource->id_entry_count, 1u) << expected.name;
        ASSERT_EQ(resource->entries.size(), 1u) << expected.name;
        EXPECT_EQ(resource->entries.front().name_or_id, 16u) << expected.name; // RT_VERSION
        EXPECT_FALSE(resource->entries.front().name_is_string) << expected.name;
        EXPECT_TRUE(resource->entries.front().data_is_directory) << expected.name;
        EXPECT_EQ(resource->entries.front().offset_to_data_or_directory, 0x80000018u) << expected.name;

        const auto& data_entries = (**result).pe_resource_data_entries();
        ASSERT_EQ(data_entries.size(), 1u) << expected.name;
        const peelf::PeResourceDataEntry& data = data_entries.front();
        EXPECT_EQ(data.type_id, 16u) << expected.name;
        EXPECT_EQ(data.name_id, 1u) << expected.name;
        EXPECT_EQ(data.language_id, 0x0409u) << expected.name;
        EXPECT_EQ(data.data_rva, 0x41D0u) << expected.name;
        EXPECT_EQ(data.size, 0x10u) << expected.name;
        EXPECT_EQ(data.code_page, 1252u) << expected.name;
        EXPECT_EQ(data.reserved, 0u) << expected.name;
        EXPECT_EQ(data.data_file_offset, expected.data_file_offset) << expected.name;
        ASSERT_LT(data.data_file_offset, bytes.size()) << expected.name;
        EXPECT_EQ(bytes[static_cast<std::size_t>(data.data_file_offset)], expected.data_byte_base) << expected.name;
    }
}

TEST(BinaryImage, ParsesPeClrHeadersAcrossFixtureMatrix) {
    struct ExpectedClrHeader {
        const char* name;
        std::uint32_t rva;
        std::uint64_t file_offset;
    };
    constexpr std::array<ExpectedClrHeader, 2> fixtures{{
        {"known-win-x86.exe", 0x4100, 0x600},
        {"known-win-x64.exe", 0x4100, 0x700},
    }};

    for (const ExpectedClrHeader& expected : fixtures) {
        const auto path = fixture_path(expected.name);
        ASSERT_TRUE(std::filesystem::exists(path)) << "missing fixture: " << path.string();

        const std::vector<std::uint8_t> bytes = read_all(path);
        auto result = peelf::parse_image(bytes);
        ASSERT_TRUE(result.has_value()) << "parse_image failed for " << expected.name;

        const peelf::PeClrHeader* clr = (**result).pe_clr_header();
        ASSERT_NE(clr, nullptr) << expected.name;
        EXPECT_EQ(clr->rva, expected.rva) << expected.name;
        EXPECT_EQ(clr->file_offset, expected.file_offset) << expected.name;
        EXPECT_EQ(clr->size, 0x48u) << expected.name;
        EXPECT_EQ(clr->major_runtime_version, 2u) << expected.name;
        EXPECT_EQ(clr->minor_runtime_version, 5u) << expected.name;
        EXPECT_EQ(clr->metadata_rva, 0x4150u) << expected.name;
        EXPECT_EQ(clr->metadata_size, 0x20u) << expected.name;
        EXPECT_EQ(clr->flags, 0x00000003u) << expected.name;
        EXPECT_EQ(clr->entry_point_token_or_rva, 0x06000001u) << expected.name;
        EXPECT_EQ(clr->resources_rva, 0x4180u) << expected.name;
        EXPECT_EQ(clr->resources_size, 0x10u) << expected.name;
        EXPECT_EQ(clr->strong_name_signature_rva, 0x4190u) << expected.name;
        EXPECT_EQ(clr->strong_name_signature_size, 0x10u) << expected.name;
        EXPECT_EQ(clr->vtable_fixups_rva, 0x41A0u) << expected.name;
        EXPECT_EQ(clr->vtable_fixups_size, 0x08u) << expected.name;
    }
}

TEST(BinaryImage, ParsesElfFileHeaderFieldsAcrossFixtureMatrix) {
    constexpr std::array<ExpectedElfHeader, 14> fixtures{{
        {"known-linux-x64.elf", 2, peelf::Endianness::Little, 62, 0x480, 0x180, 0x40, 0x38, 0x40, 11},
        {"known-linux-arm64.elf", 2, peelf::Endianness::Little, 183, 0x480, 0x180, 0x40, 0x38, 0x40, 11},
        {"known-linux-riscv64.elf", 2, peelf::Endianness::Little, 243, 0x480, 0x180, 0x40, 0x38, 0x40, 11},
        {"known-linux-x86-elf32-le.elf", 1, peelf::Endianness::Little, 3, 0x480, 0x180, 0x34, 0x20, 0x28, 11},
        {"known-linux-mips-elf32-be.elf", 1, peelf::Endianness::Big, 8, 0x480, 0x180, 0x34, 0x20, 0x28, 11},
        {"known-linux-mips64-elf64-be.elf", 2, peelf::Endianness::Big, 8, 0x480, 0x180, 0x40, 0x38, 0x40, 11},
        {"known-linux-arm-elf32-le.elf", 1, peelf::Endianness::Little, 40, 0x480, 0x180, 0x34, 0x20, 0x28, 11},
        {"known-linux-arm-elf32-be.elf", 1, peelf::Endianness::Big, 40, 0x480, 0x180, 0x34, 0x20, 0x28, 11},
        {"known-linux-arm64-elf64-be.elf", 2, peelf::Endianness::Big, 183, 0x480, 0x180, 0x40, 0x38, 0x40, 11},
        {"known-linux-riscv32-elf32-le.elf", 1, peelf::Endianness::Little, 243, 0x480, 0x180, 0x34, 0x20, 0x28, 11},
        {"known-linux-riscv32-elf32-be.elf", 1, peelf::Endianness::Big, 243, 0x480, 0x180, 0x34, 0x20, 0x28, 11},
        {"known-linux-riscv64-elf64-be.elf", 2, peelf::Endianness::Big, 243, 0x480, 0x180, 0x40, 0x38, 0x40, 11},
        {"known-linux-ppc-elf32-be.elf", 1, peelf::Endianness::Big, 20, 0x480, 0x180, 0x34, 0x20, 0x28, 11},
        {"known-linux-ppc64-elf64-be.elf", 2, peelf::Endianness::Big, 21, 0x480, 0x180, 0x40, 0x38, 0x40, 11},
    }};

    for (const ExpectedElfHeader& expected : fixtures) {
        const auto path = fixture_path(expected.name);
        ASSERT_TRUE(std::filesystem::exists(path)) << "missing fixture: " << path.string();

        const std::vector<std::uint8_t> bytes = read_all(path);
        auto result = peelf::parse_image(bytes);
        ASSERT_TRUE(result.has_value()) << "parse_image failed for " << expected.name;

        const peelf::ElfHeader* header = (**result).elf_header();
        ASSERT_NE(header, nullptr) << expected.name;
        EXPECT_EQ(header->elf_class, expected.elf_class) << expected.name;
        EXPECT_EQ(header->data_encoding, expected.endianness == peelf::Endianness::Big ? 2u : 1u) << expected.name;
        EXPECT_EQ(header->ident_version, 1u) << expected.name;
        EXPECT_EQ(header->os_abi, 0u) << expected.name;
        EXPECT_EQ(header->abi_version, 0u) << expected.name;
        EXPECT_EQ(header->type, 2u) << expected.name;
        EXPECT_EQ(header->machine, expected.machine) << expected.name;
        EXPECT_EQ(header->version, 1u) << expected.name;
        EXPECT_EQ(header->entry, 0x400080u) << expected.name;
        EXPECT_EQ(header->program_header_offset, expected.program_header_offset) << expected.name;
        EXPECT_EQ(header->section_header_offset, expected.section_header_offset) << expected.name;
        EXPECT_EQ(header->flags, 0u) << expected.name;
        EXPECT_EQ(header->header_size, expected.header_size) << expected.name;
        EXPECT_EQ(header->program_header_entry_size, expected.program_header_entry_size) << expected.name;
        EXPECT_EQ(header->program_header_count, 3u) << expected.name;
        EXPECT_EQ(header->section_header_entry_size, expected.section_header_entry_size) << expected.name;
        EXPECT_EQ(header->section_header_count, expected.section_header_count) << expected.name;
        EXPECT_EQ(header->section_name_string_table_index, 2u) << expected.name;
    }
}

TEST(BinaryImage, ParsesElfProgramHeadersAcrossFixtureMatrix) {
    constexpr std::array<const char*, 14> fixtures{{
        "known-linux-x64.elf",
        "known-linux-arm64.elf",
        "known-linux-riscv64.elf",
        "known-linux-x86-elf32-le.elf",
        "known-linux-mips-elf32-be.elf",
        "known-linux-mips64-elf64-be.elf",
        "known-linux-arm-elf32-le.elf",
        "known-linux-arm-elf32-be.elf",
        "known-linux-arm64-elf64-be.elf",
        "known-linux-riscv32-elf32-le.elf",
        "known-linux-riscv32-elf32-be.elf",
        "known-linux-riscv64-elf64-be.elf",
        "known-linux-ppc-elf32-be.elf",
        "known-linux-ppc64-elf64-be.elf",
    }};

    for (const char* name : fixtures) {
        const auto path = fixture_path(name);
        ASSERT_TRUE(std::filesystem::exists(path)) << "missing fixture: " << path.string();

        const std::vector<std::uint8_t> bytes = read_all(path);
        auto result = peelf::parse_image(bytes);
        ASSERT_TRUE(result.has_value()) << "parse_image failed for " << name;

        const auto& headers = (**result).elf_program_headers();
        ASSERT_EQ(headers.size(), 3u) << name;
        const auto load_header = std::ranges::find_if(headers, [](const peelf::ElfProgramHeader& header) {
            return header.type == 1;
        });
        ASSERT_NE(load_header, headers.end()) << name;
        EXPECT_EQ(load_header->flags, 5u) << name;  // PF_R | PF_X
        EXPECT_EQ(load_header->offset, 0x80u) << name;
        EXPECT_EQ(load_header->virtual_address, 0x400080u) << name;
        EXPECT_EQ(load_header->physical_address, 0x400080u) << name;
        EXPECT_EQ(load_header->file_size, 0x10u) << name;
        EXPECT_EQ(load_header->memory_size, 0x10u) << name;
        EXPECT_EQ(load_header->alignment, 0x1000u) << name;

        const auto interp_header = std::ranges::find_if(headers, [](const peelf::ElfProgramHeader& header) {
            return header.type == 3;
        });
        ASSERT_NE(interp_header, headers.end()) << name;
        EXPECT_EQ(interp_header->flags, 4u) << name;  // PF_R
        EXPECT_EQ(interp_header->offset, 0x540u) << name;
        EXPECT_EQ(interp_header->virtual_address, 0x400540u) << name;
        EXPECT_EQ(interp_header->physical_address, 0x400540u) << name;
        EXPECT_EQ(interp_header->file_size, 0x11u) << name;
        EXPECT_EQ(interp_header->memory_size, 0x11u) << name;
        EXPECT_EQ(interp_header->alignment, 1u) << name;

        const auto note_header = std::ranges::find_if(headers, [](const peelf::ElfProgramHeader& header) {
            return header.type == 4;
        });
        ASSERT_NE(note_header, headers.end()) << name;
        EXPECT_EQ(note_header->flags, 4u) << name;  // PF_R
        EXPECT_EQ(note_header->offset, 0x560u) << name;
        EXPECT_EQ(note_header->virtual_address, 0x400560u) << name;
        EXPECT_EQ(note_header->physical_address, 0x400560u) << name;
        EXPECT_EQ(note_header->file_size, 0x18u) << name;
        EXPECT_EQ(note_header->memory_size, 0x18u) << name;
        EXPECT_EQ(note_header->alignment, 4u) << name;

        ASSERT_EQ((**result).segments().size(), 3u) << name;
        const auto load_segment = std::ranges::find_if((**result).segments(), [](const peelf::Segment& segment) {
            return segment.type == 1;
        });
        ASSERT_NE(load_segment, (**result).segments().end()) << name;
        EXPECT_EQ(load_segment->file_offset, load_header->offset) << name;
        EXPECT_EQ(load_segment->virtual_address, load_header->virtual_address) << name;
        EXPECT_EQ(load_segment->file_size, load_header->file_size) << name;
        EXPECT_EQ(load_segment->virtual_size, load_header->memory_size) << name;
    }
}

TEST(BinaryImage, ParsesElfInterpreterAcrossFixtureMatrix) {
    constexpr std::array<const char*, 14> fixtures{{
        "known-linux-x64.elf",
        "known-linux-arm64.elf",
        "known-linux-riscv64.elf",
        "known-linux-x86-elf32-le.elf",
        "known-linux-mips-elf32-be.elf",
        "known-linux-mips64-elf64-be.elf",
        "known-linux-arm-elf32-le.elf",
        "known-linux-arm-elf32-be.elf",
        "known-linux-arm64-elf64-be.elf",
        "known-linux-riscv32-elf32-le.elf",
        "known-linux-riscv32-elf32-be.elf",
        "known-linux-riscv64-elf64-be.elf",
        "known-linux-ppc-elf32-be.elf",
        "known-linux-ppc64-elf64-be.elf",
    }};

    for (const char* name : fixtures) {
        const auto path = fixture_path(name);
        ASSERT_TRUE(std::filesystem::exists(path)) << "missing fixture: " << path.string();

        const std::vector<std::uint8_t> bytes = read_all(path);
        auto result = peelf::parse_image(bytes);
        ASSERT_TRUE(result.has_value()) << "parse_image failed for " << name;

        EXPECT_EQ((**result).elf_interpreter(), "/lib/ld-peelf.so") << name;
    }
}

TEST(BinaryImage, ParsesElfNotesAcrossFixtureMatrix) {
    constexpr std::array<const char*, 14> fixtures{{
        "known-linux-x64.elf",
        "known-linux-arm64.elf",
        "known-linux-riscv64.elf",
        "known-linux-x86-elf32-le.elf",
        "known-linux-mips-elf32-be.elf",
        "known-linux-mips64-elf64-be.elf",
        "known-linux-arm-elf32-le.elf",
        "known-linux-arm-elf32-be.elf",
        "known-linux-arm64-elf64-be.elf",
        "known-linux-riscv32-elf32-le.elf",
        "known-linux-riscv32-elf32-be.elf",
        "known-linux-riscv64-elf64-be.elf",
        "known-linux-ppc-elf32-be.elf",
        "known-linux-ppc64-elf64-be.elf",
    }};

    for (const char* name : fixtures) {
        const auto path = fixture_path(name);
        ASSERT_TRUE(std::filesystem::exists(path)) << "missing fixture: " << path.string();

        const std::vector<std::uint8_t> bytes = read_all(path);
        auto result = peelf::parse_image(bytes);
        ASSERT_TRUE(result.has_value()) << "parse_image failed for " << name;

        const auto& notes = (**result).elf_notes();
        ASSERT_EQ(notes.size(), 2u) << name;
        EXPECT_TRUE(notes[0].from_program_header) << name;
        EXPECT_FALSE(notes[1].from_program_header) << name;
        for (const peelf::ElfNote& note : notes) {
            EXPECT_EQ(note.name, "PEELF") << name;
            EXPECT_EQ(note.type, 1u) << name;
            ASSERT_EQ(note.descriptor.size(), 4u) << name;
            EXPECT_EQ(note.descriptor[0], 0x11u) << name;
            EXPECT_EQ(note.descriptor[1], 0x22u) << name;
            EXPECT_EQ(note.descriptor[2], 0x33u) << name;
            EXPECT_EQ(note.descriptor[3], 0x44u) << name;
        }

        const auto note_section = std::ranges::find_if(
            (**result).elf_section_headers(), [](const peelf::ElfSectionHeader& section) {
                return section.name == ".note.peelf";
            });
        ASSERT_NE(note_section, (**result).elf_section_headers().end()) << name;
        EXPECT_EQ(note_section->type, 7u) << name;  // SHT_NOTE
        EXPECT_EQ(note_section->offset, 0x560u) << name;
        EXPECT_EQ(note_section->size, 0x18u) << name;
        EXPECT_EQ(note_section->address_alignment, 4u) << name;
    }
}

TEST(BinaryImage, ParsesElfHashTablesAcrossFixtureMatrix) {
    struct ExpectedHashFixture {
        const char* name;
        bool is_64bit;
    };
    constexpr std::array<ExpectedHashFixture, 14> fixtures{{
        {"known-linux-x64.elf", true},
        {"known-linux-arm64.elf", true},
        {"known-linux-riscv64.elf", true},
        {"known-linux-x86-elf32-le.elf", false},
        {"known-linux-mips-elf32-be.elf", false},
        {"known-linux-mips64-elf64-be.elf", true},
        {"known-linux-arm-elf32-le.elf", false},
        {"known-linux-arm-elf32-be.elf", false},
        {"known-linux-arm64-elf64-be.elf", true},
        {"known-linux-riscv32-elf32-le.elf", false},
        {"known-linux-riscv32-elf32-be.elf", false},
        {"known-linux-riscv64-elf64-be.elf", true},
        {"known-linux-ppc-elf32-be.elf", false},
        {"known-linux-ppc64-elf64-be.elf", true},
    }};

    for (const ExpectedHashFixture& expected : fixtures) {
        const auto path = fixture_path(expected.name);
        ASSERT_TRUE(std::filesystem::exists(path)) << "missing fixture: " << path.string();

        const std::vector<std::uint8_t> bytes = read_all(path);
        auto result = peelf::parse_image(bytes);
        ASSERT_TRUE(result.has_value()) << "parse_image failed for " << expected.name;

        const auto& sysv_tables = (**result).elf_sysv_hash_tables();
        ASSERT_EQ(sysv_tables.size(), 1u) << expected.name;
        const peelf::ElfSysvHashTable& sysv = sysv_tables.front();
        EXPECT_EQ(sysv.section_name, ".hash") << expected.name;
        EXPECT_EQ(sysv.bucket_count, 1u) << expected.name;
        EXPECT_EQ(sysv.chain_count, 2u) << expected.name;
        ASSERT_EQ(sysv.buckets.size(), 1u) << expected.name;
        ASSERT_EQ(sysv.chains.size(), 2u) << expected.name;
        EXPECT_EQ(sysv.buckets[0], 1u) << expected.name;
        EXPECT_EQ(sysv.chains[0], 0u) << expected.name;
        EXPECT_EQ(sysv.chains[1], 0u) << expected.name;

        const auto& gnu_tables = (**result).elf_gnu_hash_tables();
        ASSERT_EQ(gnu_tables.size(), 1u) << expected.name;
        const peelf::ElfGnuHashTable& gnu = gnu_tables.front();
        EXPECT_EQ(gnu.section_name, ".gnu.hash") << expected.name;
        EXPECT_EQ(gnu.bucket_count, 1u) << expected.name;
        EXPECT_EQ(gnu.symbol_offset, 1u) << expected.name;
        EXPECT_EQ(gnu.bloom_word_count, 1u) << expected.name;
        EXPECT_EQ(gnu.bloom_shift, 5u) << expected.name;
        ASSERT_EQ(gnu.bloom.size(), 1u) << expected.name;
        ASSERT_EQ(gnu.buckets.size(), 1u) << expected.name;
        ASSERT_EQ(gnu.chains.size(), 1u) << expected.name;
        EXPECT_EQ(gnu.bloom[0], 1u) << expected.name;
        EXPECT_EQ(gnu.buckets[0], 1u) << expected.name;
        EXPECT_EQ(gnu.chains[0], 1u) << expected.name;

        const auto hash_section = std::ranges::find_if(
            (**result).elf_section_headers(), [](const peelf::ElfSectionHeader& section) {
                return section.name == ".hash";
            });
        ASSERT_NE(hash_section, (**result).elf_section_headers().end()) << expected.name;
        EXPECT_EQ(hash_section->type, 5u) << expected.name;  // SHT_HASH
        EXPECT_EQ(hash_section->offset, 0x580u) << expected.name;
        EXPECT_EQ(hash_section->size, 0x14u) << expected.name;
        EXPECT_EQ(hash_section->link, 4u) << expected.name;
        EXPECT_EQ(hash_section->address_alignment, 4u) << expected.name;
        EXPECT_EQ(hash_section->entry_size, 4u) << expected.name;

        const auto gnu_hash_section = std::ranges::find_if(
            (**result).elf_section_headers(), [](const peelf::ElfSectionHeader& section) {
                return section.name == ".gnu.hash";
            });
        ASSERT_NE(gnu_hash_section, (**result).elf_section_headers().end()) << expected.name;
        EXPECT_EQ(gnu_hash_section->type, 0x6FFF'FFF6u) << expected.name;  // SHT_GNU_HASH
        EXPECT_EQ(gnu_hash_section->offset, 0x5A0u) << expected.name;
        EXPECT_EQ(gnu_hash_section->size, expected.is_64bit ? 0x20u : 0x1Cu) << expected.name;
        EXPECT_EQ(gnu_hash_section->link, 4u) << expected.name;
        EXPECT_EQ(gnu_hash_section->address_alignment, expected.is_64bit ? 8u : 4u) << expected.name;
        EXPECT_EQ(gnu_hash_section->entry_size, 0u) << expected.name;
    }
}

TEST(BinaryImage, ParsesElfSectionHeadersAcrossFixtureMatrix) {
    constexpr std::array<const char*, 14> fixtures{{
        "known-linux-x64.elf",
        "known-linux-arm64.elf",
        "known-linux-riscv64.elf",
        "known-linux-x86-elf32-le.elf",
        "known-linux-mips-elf32-be.elf",
        "known-linux-mips64-elf64-be.elf",
        "known-linux-arm-elf32-le.elf",
        "known-linux-arm-elf32-be.elf",
        "known-linux-arm64-elf64-be.elf",
        "known-linux-riscv32-elf32-le.elf",
        "known-linux-riscv32-elf32-be.elf",
        "known-linux-riscv64-elf64-be.elf",
        "known-linux-ppc-elf32-be.elf",
        "known-linux-ppc64-elf64-be.elf",
    }};

    for (const char* name : fixtures) {
        const auto path = fixture_path(name);
        ASSERT_TRUE(std::filesystem::exists(path)) << "missing fixture: " << path.string();

        const std::vector<std::uint8_t> bytes = read_all(path);
        auto result = peelf::parse_image(bytes);
        ASSERT_TRUE(result.has_value()) << "parse_image failed for " << name;

        const auto& headers = (**result).elf_section_headers();
        ASSERT_GE(headers.size(), 3u) << name;
        EXPECT_EQ(headers.front().name_offset, 0u) << name;
        EXPECT_TRUE(headers.front().name.empty()) << name;
        EXPECT_EQ(headers.front().type, 0u) << name;  // SHT_NULL

        const auto text = std::ranges::find_if(headers, [](const peelf::ElfSectionHeader& section) {
            return section.name == ".text";
        });
        ASSERT_NE(text, headers.end()) << name;
        EXPECT_EQ(text->name_offset, 1u) << name;
        EXPECT_EQ(text->type, 1u) << name;   // SHT_PROGBITS
        EXPECT_EQ(text->flags, 6u) << name;  // SHF_ALLOC | SHF_EXECINSTR
        EXPECT_EQ(text->address, 0x400080u) << name;
        EXPECT_EQ(text->offset, 0x80u) << name;
        EXPECT_EQ(text->size, 0x10u) << name;
        EXPECT_EQ(text->link, 0u) << name;
        EXPECT_EQ(text->info, 0u) << name;
        EXPECT_EQ(text->address_alignment, 0x10u) << name;
        EXPECT_EQ(text->entry_size, 0u) << name;

        const auto shstrtab = std::ranges::find_if(headers, [](const peelf::ElfSectionHeader& section) {
            return section.name == ".shstrtab";
        });
        ASSERT_NE(shstrtab, headers.end()) << name;
        EXPECT_EQ(shstrtab->type, 3u) << name;  // SHT_STRTAB
        EXPECT_EQ(shstrtab->flags, 0u) << name;
        EXPECT_EQ(shstrtab->address, 0u) << name;
        EXPECT_EQ(shstrtab->address_alignment, 1u) << name;

        const auto projected_text = std::ranges::find_if((**result).sections(), [](const peelf::Section& section) {
            return section.name == ".text";
        });
        ASSERT_NE(projected_text, (**result).sections().end()) << name;
        EXPECT_EQ(projected_text->virtual_address, text->address) << name;
        EXPECT_EQ(projected_text->virtual_size, text->size) << name;
        EXPECT_EQ(projected_text->file_offset, text->offset) << name;
        EXPECT_EQ(projected_text->file_size, text->size) << name;
    }
}

TEST(BinaryImage, ParsesRichElfSectionHeaders) {
    constexpr std::array<const char*, 3> fixtures{{
        "known-linux-x64.elf",
        "known-linux-arm64.elf",
        "known-linux-riscv64.elf",
    }};

    for (const char* name : fixtures) {
        const auto path = fixture_path(name);
        ASSERT_TRUE(std::filesystem::exists(path)) << "missing fixture: " << path.string();

        const std::vector<std::uint8_t> bytes = read_all(path);
        auto result = peelf::parse_image(bytes);
        ASSERT_TRUE(result.has_value()) << "parse_image failed for " << name;

        const auto& headers = (**result).elf_section_headers();
        ASSERT_EQ(headers.size(), 11u) << name;

        const auto symtab = std::ranges::find_if(headers, [](const peelf::ElfSectionHeader& section) {
            return section.name == ".symtab";
        });
        ASSERT_NE(symtab, headers.end()) << name;
        EXPECT_EQ(symtab->type, 2u) << name;  // SHT_SYMTAB
        EXPECT_EQ(symtab->offset, 0x100u) << name;
        EXPECT_EQ(symtab->size, 0x30u) << name;
        EXPECT_EQ(symtab->link, 3u) << name;
        EXPECT_EQ(symtab->info, 1u) << name;
        EXPECT_EQ(symtab->address_alignment, 8u) << name;
        EXPECT_EQ(symtab->entry_size, 0x18u) << name;

        const auto dynamic = std::ranges::find_if(headers, [](const peelf::ElfSectionHeader& section) {
            return section.name == ".dynamic";
        });
        ASSERT_NE(dynamic, headers.end()) << name;
        EXPECT_EQ(dynamic->type, 6u) << name;  // SHT_DYNAMIC
        EXPECT_EQ(dynamic->flags, 2u) << name;
        EXPECT_EQ(dynamic->offset, 0x148u) << name;
        EXPECT_EQ(dynamic->size, 0x20u) << name;
        EXPECT_EQ(dynamic->link, 5u) << name;
        EXPECT_EQ(dynamic->address_alignment, 8u) << name;
        EXPECT_EQ(dynamic->entry_size, 0x10u) << name;
    }
}

TEST(BinaryImage, ParsesElfSymbolsAcrossFixtureMatrix) {
    constexpr std::array<const char*, 14> fixtures{{
        "known-linux-x64.elf",
        "known-linux-arm64.elf",
        "known-linux-riscv64.elf",
        "known-linux-x86-elf32-le.elf",
        "known-linux-mips-elf32-be.elf",
        "known-linux-mips64-elf64-be.elf",
        "known-linux-arm-elf32-le.elf",
        "known-linux-arm-elf32-be.elf",
        "known-linux-arm64-elf64-be.elf",
        "known-linux-riscv32-elf32-le.elf",
        "known-linux-riscv32-elf32-be.elf",
        "known-linux-riscv64-elf64-be.elf",
        "known-linux-ppc-elf32-be.elf",
        "known-linux-ppc64-elf64-be.elf",
    }};

    for (const char* name : fixtures) {
        const auto path = fixture_path(name);
        ASSERT_TRUE(std::filesystem::exists(path)) << "missing fixture: " << path.string();

        const std::vector<std::uint8_t> bytes = read_all(path);
        auto result = peelf::parse_image(bytes);
        ASSERT_TRUE(result.has_value()) << "parse_image failed for " << name;

        const auto& raw_symbols = (**result).elf_symbols();
        ASSERT_EQ(raw_symbols.size(), 2u) << name;
        EXPECT_TRUE(raw_symbols.front().name.empty()) << name;
        EXPECT_EQ(raw_symbols.front().name_offset, 0u) << name;
        EXPECT_EQ(raw_symbols.front().info, 0u) << name;
        EXPECT_EQ(raw_symbols.front().other, 0u) << name;
        EXPECT_EQ(raw_symbols.front().binding, 0u) << name;
        EXPECT_EQ(raw_symbols.front().type, 0u) << name;
        EXPECT_EQ(raw_symbols.front().visibility, 0u) << name;
        EXPECT_EQ(raw_symbols.front().section_index, 0u) << name;
        EXPECT_EQ(raw_symbols.front().value, 0u) << name;
        EXPECT_EQ(raw_symbols.front().size, 0u) << name;
        EXPECT_FALSE(raw_symbols.front().dynamic) << name;

        const peelf::ElfSymbol& start = raw_symbols.back();
        EXPECT_EQ(start.name, "_start") << name;
        EXPECT_EQ(start.name_offset, 1u) << name;
        EXPECT_EQ(start.info, 0x12u) << name;
        EXPECT_EQ(start.other, 0u) << name;
        EXPECT_EQ(start.binding, 1u) << name;     // STB_GLOBAL
        EXPECT_EQ(start.type, 2u) << name;        // STT_FUNC
        EXPECT_EQ(start.visibility, 0u) << name;  // STV_DEFAULT
        EXPECT_EQ(start.section_index, 1u) << name;
        EXPECT_EQ(start.value, 0x400080u) << name;
        EXPECT_EQ(start.size, 0x10u) << name;
        EXPECT_FALSE(start.dynamic) << name;

        ASSERT_EQ((**result).symbols().size(), 1u) << name;
        const peelf::Symbol& projected = (**result).symbols().front();
        EXPECT_EQ(projected.name, start.name) << name;
        EXPECT_EQ(projected.virtual_address, start.value) << name;
        EXPECT_EQ(projected.size, start.size) << name;
        EXPECT_EQ(projected.binding, start.binding) << name;
        EXPECT_EQ(projected.type, start.type) << name;
        EXPECT_EQ(projected.section_index, start.section_index) << name;
        EXPECT_EQ(projected.dynamic, start.dynamic) << name;
    }
}

TEST(BinaryImage, ParsesElfDynamicEntriesAcrossFixtureMatrix) {
    constexpr std::array<const char*, 14> fixtures{{
        "known-linux-x64.elf",
        "known-linux-arm64.elf",
        "known-linux-riscv64.elf",
        "known-linux-x86-elf32-le.elf",
        "known-linux-mips-elf32-be.elf",
        "known-linux-mips64-elf64-be.elf",
        "known-linux-arm-elf32-le.elf",
        "known-linux-arm-elf32-be.elf",
        "known-linux-arm64-elf64-be.elf",
        "known-linux-riscv32-elf32-le.elf",
        "known-linux-riscv32-elf32-be.elf",
        "known-linux-riscv64-elf64-be.elf",
        "known-linux-ppc-elf32-be.elf",
        "known-linux-ppc64-elf64-be.elf",
    }};

    for (const char* name : fixtures) {
        const auto path = fixture_path(name);
        ASSERT_TRUE(std::filesystem::exists(path)) << "missing fixture: " << path.string();

        const std::vector<std::uint8_t> bytes = read_all(path);
        auto result = peelf::parse_image(bytes);
        ASSERT_TRUE(result.has_value()) << "parse_image failed for " << name;

        const auto& dynamic = (**result).elf_dynamic_entries();
        ASSERT_EQ(dynamic.size(), 2u) << name;
        EXPECT_EQ(dynamic[0].tag, 1u) << name;    // DT_NEEDED
        EXPECT_EQ(dynamic[0].value, 1u) << name;  // string-table offset of "libc.so.6"
        EXPECT_EQ(dynamic[0].needed_library, "libc.so.6") << name;
        EXPECT_EQ(dynamic[1].tag, 0u) << name;    // DT_NULL
        EXPECT_EQ(dynamic[1].value, 0u) << name;
        EXPECT_TRUE(dynamic[1].needed_library.empty()) << name;

        ASSERT_EQ((**result).imports().size(), 1u) << name;
        EXPECT_EQ((**result).imports().front().library, dynamic[0].needed_library) << name;
        EXPECT_TRUE((**result).imports().front().name.empty()) << name;
    }
}

TEST(BinaryImage, ParsesElfRelocationsAcrossFixtureMatrix) {
    struct ExpectedRelocation {
        const char* name;
        bool is_64bit;
    };
    constexpr std::array<ExpectedRelocation, 14> fixtures{{
        {"known-linux-x64.elf", true},
        {"known-linux-arm64.elf", true},
        {"known-linux-riscv64.elf", true},
        {"known-linux-x86-elf32-le.elf", false},
        {"known-linux-mips-elf32-be.elf", false},
        {"known-linux-mips64-elf64-be.elf", true},
        {"known-linux-arm-elf32-le.elf", false},
        {"known-linux-arm-elf32-be.elf", false},
        {"known-linux-arm64-elf64-be.elf", true},
        {"known-linux-riscv32-elf32-le.elf", false},
        {"known-linux-riscv32-elf32-be.elf", false},
        {"known-linux-riscv64-elf64-be.elf", true},
        {"known-linux-ppc-elf32-be.elf", false},
        {"known-linux-ppc64-elf64-be.elf", true},
    }};

    for (const ExpectedRelocation& expected : fixtures) {
        const auto path = fixture_path(expected.name);
        ASSERT_TRUE(std::filesystem::exists(path)) << "missing fixture: " << path.string();

        const std::vector<std::uint8_t> bytes = read_all(path);
        auto result = peelf::parse_image(bytes);
        ASSERT_TRUE(result.has_value()) << "parse_image failed for " << expected.name;

        const auto& relocations = (**result).elf_relocations();
        ASSERT_EQ(relocations.size(), 1u) << expected.name;

        const peelf::ElfRelocation& relocation = relocations.front();
        EXPECT_EQ(relocation.section_name, expected.is_64bit ? ".rela.dyn" : ".rel.dyn") << expected.name;
        EXPECT_EQ(relocation.offset, expected.is_64bit ? 0x400088u : 0x400084u) << expected.name;
        EXPECT_EQ(relocation.info, expected.is_64bit ? 0x100000008u : 0x101u) << expected.name;
        EXPECT_EQ(relocation.symbol_index, 1u) << expected.name;
        EXPECT_EQ(relocation.type, expected.is_64bit ? 8u : 1u) << expected.name;
        EXPECT_EQ(relocation.has_addend, expected.is_64bit) << expected.name;
        EXPECT_EQ(relocation.addend, expected.is_64bit ? 4 : 0) << expected.name;

        const auto relocation_section = std::ranges::find_if(
            (**result).elf_section_headers(), [&](const peelf::ElfSectionHeader& section) {
                return section.name == relocation.section_name;
            });
        ASSERT_NE(relocation_section, (**result).elf_section_headers().end()) << expected.name;
        EXPECT_EQ(relocation_section->type, expected.is_64bit ? 4u : 9u) << expected.name;
        EXPECT_EQ(relocation_section->link, 4u) << expected.name;
        EXPECT_EQ(relocation_section->info, 1u) << expected.name;
        EXPECT_EQ(relocation_section->entry_size, expected.is_64bit ? 0x18u : 0x08u) << expected.name;
    }
}

TEST(BinaryImage, RejectsTruncatedElfFileHeader) {
    std::vector<std::uint8_t> b(0x20, 0);
    b[0] = 0x7F;
    b[1] = 'E';
    b[2] = 'L';
    b[3] = 'F';
    b[4] = 2;  // ELFCLASS64 requires a 64-byte file header.
    b[5] = 1;
    b[6] = 1;

    const auto result = peelf::parse_image(b);
    EXPECT_FALSE(result.has_value());
}

TEST(BinaryImage, RejectsUnknownFormat) {
    const std::vector<std::uint8_t> junk(64, 0);
    const auto result = peelf::parse_image(junk);
    EXPECT_FALSE(result.has_value());
}

TEST(BinaryImage, RejectsPeWithUnsupportedOptionalMagic) {
    std::vector<std::uint8_t> b(0x200, 0);
    b[0] = 'M';
    b[1] = 'Z';

    const std::uint32_t e_lfanew = 0x80;
    put32(b, 0x3C, e_lfanew);
    b[e_lfanew + 0] = 'P';
    b[e_lfanew + 1] = 'E';

    const std::size_t coff = e_lfanew + 4;
    put16(b, coff + 0, 0x8664);
    put16(b, coff + 16, 0x00F0);

    const std::size_t opt = coff + 20;
    put16(b, opt + 0, 0x9999);

    const auto result = peelf::parse_image(b);
    EXPECT_FALSE(result.has_value());
}

TEST(BinaryImage, IgnoresOverflowingElfSectionTable) {
    std::vector<std::uint8_t> b(0x80, 0);
    b[0] = 0x7F;
    b[1] = 'E';
    b[2] = 'L';
    b[3] = 'F';
    b[4] = 2;  // ELFCLASS64
    b[5] = 1;  // little-endian
    b[6] = 1;  // EV_CURRENT
    put16(b, 0x10, 2);
    put16(b, 0x12, 62);
    put32(b, 0x14, 1);
    put64(b, 0x18, 0x400000);
    put64(b, 0x28, 0xFFFF'FFFF'FFFF'FFF0ULL);
    put16(b, 0x34, 0x40);
    put16(b, 0x3A, 0x40);
    put16(b, 0x3C, 2);
    put16(b, 0x3E, 1);

    auto result = peelf::parse_image(b);
    ASSERT_TRUE(result.has_value());
    EXPECT_TRUE((**result).sections().empty());
    EXPECT_FALSE((**result).parse_warnings().empty());
}

TEST(BinaryImage, ReportsExplicitWarningsOnTruncatedElfTablesAndRecoversPrefixes) {
    const auto valid_bytes = read_all(fixture_path("known-linux-x64.elf"));
    ASSERT_FALSE(valid_bytes.empty());
    {
        auto valid_parsed = peelf::parse_image(valid_bytes);
        ASSERT_TRUE(valid_parsed.has_value());
        EXPECT_TRUE((*valid_parsed)->parse_warnings().empty());
    }

    // 1. Truncate section header table mid-way: complete prefix headers are recovered and warning emitted.
    {
        auto orig = peelf::parse_image(valid_bytes);
        ASSERT_TRUE(orig.has_value());
        const auto* eh = (*orig)->elf_header();
        ASSERT_NE(eh, nullptr);
        ASSERT_GT(eh->effective_section_header_count, 3u);
        auto truncated = valid_bytes;
        const std::size_t cut = static_cast<std::size_t>(
            eh->section_header_offset + 3u * eh->section_header_entry_size + 12u);
        ASSERT_LT(cut, truncated.size());
        truncated.resize(cut);

        auto parsed = peelf::parse_image(truncated);
        ASSERT_TRUE(parsed.has_value());
        EXPECT_EQ((*parsed)->elf_section_headers().size(), 3u);
        const bool warned = std::ranges::any_of((*parsed)->parse_warnings(), [](const std::string& w) {
            return w.find("section header table truncated") != std::string::npos;
        });
        EXPECT_TRUE(warned);
    }

    // 2. Symbol table with trailing partial entry bytes and dynamic section missing DT_NULL.
    {
        auto mutated = valid_bytes;
        auto orig = peelf::parse_image(valid_bytes);
        ASSERT_TRUE(orig.has_value());
        const auto& shdrs = (*orig)->elf_section_headers();
        const std::uint64_t shoff = (*orig)->elf_header()->section_header_offset;

        for (std::size_t i = 0; i < shdrs.size(); ++i) {
            const std::size_t hdr = static_cast<std::size_t>(shoff + i * 64u);
            if (shdrs[i].type == 2u) { // SHT_SYMTAB: add 5 trailing bytes (not multiple of 24)
                put64(mutated, hdr + 0x20u, shdrs[i].size + 5u);
            } else if (shdrs[i].type == 6u) { // SHT_DYNAMIC: overwrite DT_NULL tag with non-zero tag
                const std::size_t last_dyn = static_cast<std::size_t>(shdrs[i].offset + shdrs[i].size - 16u);
                put64(mutated, last_dyn, 29u);
            }
        }

        auto parsed = peelf::parse_image(mutated);
        ASSERT_TRUE(parsed.has_value());
        EXPECT_FALSE((*parsed)->symbols().empty());
        const bool sym_warned = std::ranges::any_of((*parsed)->parse_warnings(), [](const std::string& w) {
            return w.find("symbol table") != std::string::npos;
        });
        const bool dyn_warned = std::ranges::any_of((*parsed)->parse_warnings(), [](const std::string& w) {
            return w.find("missing DT_NULL") != std::string::npos;
        });
        EXPECT_TRUE(sym_warned);
        EXPECT_TRUE(dyn_warned);
    }
}

TEST(BinaryImageReview, SectionlessElfUsesLoadSegments) {
    auto bytes = read_all(fixture_path("known-linux-x64.elf"));
    ASSERT_FALSE(bytes.empty());
    put64(bytes, 0x28, 0);
    put16(bytes, 0x3C, 0);
    put16(bytes, 0x3E, 0);
    auto parsed = peelf::parse_image(bytes);
    ASSERT_TRUE(parsed);
    EXPECT_TRUE((*parsed)->sections().empty());
    for (const auto& segment : (*parsed)->segments()) {
        if (segment.type != 1 || segment.file_size == 0) continue;
        EXPECT_EQ((*parsed)->file_offset_to_virtual_address(segment.file_offset), segment.virtual_address);
        EXPECT_EQ((*parsed)->virtual_address_to_file_offset(segment.virtual_address), segment.file_offset);
        EXPECT_FALSE((*parsed)->virtual_address_to_file_offset(segment.virtual_address + segment.file_size));
    }
}

TEST(BinaryImageReview, NonAllocatedElfSectionsDoNotMapToZero) {
    auto bytes = read_all(fixture_path("known-linux-x64.elf"));
    ASSERT_FALSE(bytes.empty());
    auto parsed = peelf::parse_image(bytes);
    ASSERT_TRUE(parsed);
    EXPECT_FALSE((*parsed)->virtual_address_to_file_offset(0));
    for (const auto& section : (*parsed)->elf_section_headers()) {
        if ((section.flags & 2) == 0 && section.size && section.type != 0)
            EXPECT_FALSE((*parsed)->file_offset_to_virtual_address(section.offset));
    }
}

TEST(BinaryImageReview, PeZeroEntryAndDirectoryCountAreRespected) {
    auto bytes = read_all(fixture_path("known-win-x64.exe"));
    ASSERT_FALSE(bytes.empty());
    // Fixture PE header starts at 0x80.
    const std::size_t opt = 0x80 + 24;
    put32(bytes, opt + 16, 0);
    put32(bytes, opt + 0x6C, 0);
    auto parsed = peelf::parse_image(bytes);
    ASSERT_TRUE(parsed);
    EXPECT_EQ((*parsed)->entry_point(), 0u);
    EXPECT_TRUE((*parsed)->exports().empty());
    EXPECT_TRUE((*parsed)->imports().empty());
    EXPECT_TRUE((*parsed)->pe_base_relocations().empty());
    EXPECT_EQ((*parsed)->pe_tls_directory(), nullptr);
}


TEST(BinaryImageReview, DynamicElfSymbolsProduceImportsAndExports) {
    auto bytes = read_all(fixture_path("known-linux-x64.elf"));
    auto original = peelf::parse_image(bytes);
    ASSERT_TRUE(original);
    const auto& headers = (*original)->elf_section_headers();
    const auto symbols = std::ranges::find_if(headers, [](const auto& h) { return h.type == 2; });
    ASSERT_NE(symbols, headers.end());
    const auto header_offset = (*original)->elf_header()->section_header_offset +
        static_cast<std::uint64_t>(symbols - headers.begin()) * 64;
    put32(bytes, header_offset + 4, 11); // SHT_DYNSYM
    auto exported = peelf::parse_image(bytes);
    ASSERT_TRUE(exported);
    ASSERT_EQ((*exported)->exports().size(), 1u);
    EXPECT_EQ((*exported)->exports()[0].name, "_start");
    put16(bytes, symbols->offset + 24 + 6, 0); // SHN_UNDEF
    put64(bytes, symbols->offset + 24 + 8, 0);
    auto imported = peelf::parse_image(bytes);
    ASSERT_TRUE(imported);
    EXPECT_TRUE((*imported)->exports().empty());
    EXPECT_TRUE(std::ranges::any_of((*imported)->imports(), [](const auto& entry) { return entry.name == "_start"; }));
}

TEST(BinaryImageReview, PeOrdinalOnlyExportsSurviveMissingNameTables) {
    auto bytes = read_all(fixture_path("known-win-x64.exe"));
    ASSERT_FALSE(bytes.empty());
    put32(bytes, 0x320 + 24, 0); // NumberOfNames
    put32(bytes, 0x320 + 32, 0); // AddressOfNames
    put32(bytes, 0x320 + 36, 0); // AddressOfNameOrdinals
    auto parsed = peelf::parse_image(bytes);
    ASSERT_TRUE(parsed);
    ASSERT_EQ((*parsed)->exports().size(), 1u);
    EXPECT_TRUE((*parsed)->exports()[0].name.empty());
    EXPECT_EQ((*parsed)->exports()[0].ordinal, 1u);
}

TEST(BinaryImageReview, PeLegacyDelayImportAddressesAreVAs) {
    auto bytes = read_all(fixture_path("known-win-x86.exe"));
    ASSERT_FALSE(bytes.empty());
    put32(bytes, 0x450, 0);
    put32(bytes, 0x454, 0x403090);
    put32(bytes, 0x45C, 0x4030C0);
    put32(bytes, 0x460, 0x4030B0);
    put32(bytes, 0x4B0, 0x4030A0);
    auto parsed = peelf::parse_image(bytes);
    ASSERT_TRUE(parsed);
    EXPECT_TRUE(std::ranges::any_of((*parsed)->imports(), [](const auto& entry) {
        return entry.delay_load && entry.library == "USER32.dll" && entry.name == "MessageBoxA";
    }));
}

TEST(BinaryImageReview, PeResolvesCoffLongSectionNames) {
    auto bytes = read_all(fixture_path("known-win-x64.exe"));
    ASSERT_FALSE(bytes.empty());
    const auto strings = static_cast<std::uint32_t>(bytes.size());
    bytes.resize(bytes.size() + 32);
    put32(bytes, 0x84 + 8, strings);
    put32(bytes, 0x84 + 12, 0);
    put32(bytes, strings, 32);
    put_ascii(bytes, strings + 4, ".debug_long_name");
    std::fill_n(bytes.begin() + 0x180, 8, 0);
    put_ascii(bytes, 0x180, "/4");
    auto parsed = peelf::parse_image(bytes);
    ASSERT_TRUE(parsed);
    ASSERT_FALSE((*parsed)->sections().empty());
    EXPECT_EQ((*parsed)->sections()[0].name, ".debug_long_name");
}

TEST(BinaryImageReview, ElfRelocatableObjectMapsAllocatedSectionsWithoutDebugCollision) {
    // 64-bit little-endian ET_REL (.o) with zero program headers:
    //   [0] SHT_NULL
    //   [1] .debug_info (SHT_PROGBITS, flags=0, addr=0x0, off=0x80, size=0x20)
    //   [2] .text       (SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, addr=0x0, off=0xA0, size=0x18)
    //   [3] .data       (SHT_PROGBITS, SHF_ALLOC|SHF_WRITE, addr=0x100, off=0xC0, size=0x10)
    //   [4] .bss        (SHT_NOBITS,   SHF_ALLOC|SHF_WRITE, addr=0x200, off=0xD0, size=0x40)
    //   [5] .shstrtab   (SHT_STRTAB,   flags=0, addr=0x0, off=0xE0, size=0x30)
    std::vector<std::uint8_t> bytes(0x300, 0);
    bytes[0] = 0x7F;
    bytes[1] = 'E';
    bytes[2] = 'L';
    bytes[3] = 'F';
    bytes[4] = 2;  // ELFCLASS64
    bytes[5] = 1;  // ELFDATA2LSB
    bytes[6] = 1;  // EV_CURRENT
    put16(bytes, 16, 1);     // ET_REL
    put16(bytes, 18, 62);    // EM_X86_64
    put32(bytes, 20, 1);     // EV_CURRENT
    put64(bytes, 40, 0x140); // e_shoff
    put16(bytes, 52, 64);    // e_ehsize
    put16(bytes, 58, 64);    // e_shentsize
    put16(bytes, 60, 6);     // e_shnum
    put16(bytes, 62, 5);     // e_shstrndx

    // .shstrtab at 0xE0: "\0.debug_info\0.text\0.data\0.bss\0.shstrtab\0"
    const std::size_t strtab_off = 0xE0;
    put_ascii(bytes, strtab_off + 1, ".debug_info");  // 1
    put_ascii(bytes, strtab_off + 13, ".text");       // 13
    put_ascii(bytes, strtab_off + 19, ".data");       // 19
    put_ascii(bytes, strtab_off + 25, ".bss");        // 25
    put_ascii(bytes, strtab_off + 30, ".shstrtab");   // 30

    auto write_sh64 = [&](std::size_t idx, std::uint32_t name, std::uint32_t type,
                          std::uint64_t flags, std::uint64_t addr, std::uint64_t off,
                          std::uint64_t size) {
        const std::size_t base = 0x140 + idx * 64;
        put32(bytes, base + 0, name);
        put32(bytes, base + 4, type);
        put64(bytes, base + 8, flags);
        put64(bytes, base + 16, addr);
        put64(bytes, base + 24, off);
        put64(bytes, base + 32, size);
    };

    write_sh64(1, 1, 1, 0x0, 0x0, 0x80, 0x20);     // .debug_info (unallocated at VA 0)
    write_sh64(2, 13, 1, 0x6, 0x0, 0xA0, 0x18);    // .text (SHF_ALLOC | SHF_EXECINSTR)
    write_sh64(3, 19, 1, 0x3, 0x100, 0xC0, 0x10);  // .data (SHF_ALLOC | SHF_WRITE)
    write_sh64(4, 25, 8, 0x3, 0x200, 0xD0, 0x40);  // .bss  (SHT_NOBITS)
    write_sh64(5, 30, 3, 0x0, 0x0, strtab_off, 0x30);

    auto parsed = peelf::parse_image(bytes);
    ASSERT_TRUE(parsed.has_value()) << parsed.error().message;
    const auto& img = **parsed;
    EXPECT_EQ(img.kind(), peelf::ImageKind::Object);
    EXPECT_TRUE(img.segments().empty());

    // VA 0 resolves to allocated .text (0xA0), never to unallocated .debug_info (0x80).
    EXPECT_EQ(img.virtual_address_to_file_offset(0x0), 0xA0u);
    EXPECT_EQ(img.file_offset_to_virtual_address(0xA4), 0x4u);

    // Allocated .data resolves in both directions.
    EXPECT_EQ(img.virtual_address_to_file_offset(0x108), 0xC8u);
    EXPECT_EQ(img.file_offset_to_virtual_address(0xC8), 0x108u);

    // Unallocated .debug_info and SHT_NOBITS .bss do not fabricate file/VA mappings.
    EXPECT_EQ(img.file_offset_to_virtual_address(0x80), std::nullopt);
    EXPECT_EQ(img.virtual_address_to_file_offset(0x200), std::nullopt);
}

TEST(BinaryImageReview, LiveMappedHeaderOnlyElfFallsBackToMappedSpan) {
    std::vector<std::uint8_t> mapped(0x1200, 0);
    mapped[0] = 0x7F;
    mapped[1] = 'E';
    mapped[2] = 'L';
    mapped[3] = 'F';
    mapped[4] = 2;  // ELFCLASS64
    mapped[5] = 1;  // ELFDATA2LSB
    mapped[6] = 1;  // EV_CURRENT
    put16(mapped, 16, 3);   // ET_DYN
    put16(mapped, 18, 62);  // EM_X86_64
    put32(mapped, 20, 1);   // EV_CURRENT
    put16(mapped, 52, 64);  // e_ehsize

    constexpr std::uint64_t kLiveBase = 0x7f1234000000ull;
    auto parsed = peelf::parse_mapped_image(mapped, kLiveBase);
    ASSERT_TRUE(parsed.has_value()) << parsed.error().message;
    const auto& img = **parsed;
    EXPECT_TRUE(img.segments().empty());
    EXPECT_EQ(img.file_offset_to_virtual_address(0x1080), kLiveBase + 0x1080u);
    EXPECT_EQ(img.virtual_address_to_file_offset(kLiveBase + 0x1080), 0x1080u);
    EXPECT_EQ(img.file_offset_to_virtual_address(0x1200), std::nullopt);
    EXPECT_EQ(img.virtual_address_to_file_offset(kLiveBase + 0x1200), std::nullopt);
}

TEST(Fbf03aParserHardening, PeZeroEntryPointPreservedAcrossRebase) {
    std::vector<std::uint8_t> pe(0x400, 0);
    pe[0] = 'M';
    pe[1] = 'Z';
    put32(pe, 0x3C, 0x80);
    pe[0x80] = 'P';
    pe[0x81] = 'E';

    const std::size_t coff = 0x84;
    put16(pe, coff + 0, 0x8664);  // AMD64
    put16(pe, coff + 2, 1);       // NumberOfSections
    put16(pe, coff + 16, 0x00F0); // SizeOfOptionalHeader
    put16(pe, coff + 18, 0x2022); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE | DLL

    const std::size_t opt = coff + 20;
    put16(pe, opt + 0, 0x020B);           // PE32+
    put32(pe, opt + 16, 0u);              // AddressOfEntryPoint == 0 (no entrypoint)
    put64(pe, opt + 24, 0x180000000ULL);  // ImageBase
    put32(pe, opt + 32, 0x1000);          // SectionAlignment
    put32(pe, opt + 36, 0x200);           // FileAlignment
    put32(pe, opt + 56, 0x2000);          // SizeOfImage
    put32(pe, opt + 60, 0x200);           // SizeOfHeaders

    const std::size_t sect = opt + 0xF0;
    put_ascii(pe, sect, ".rdata");
    put32(pe, sect + 8, 0x100);
    put32(pe, sect + 12, 0x1000);
    put32(pe, sect + 16, 0x100);
    put32(pe, sect + 20, 0x200);
    put32(pe, sect + 36, 0x40000040);

    auto base_parsed = peelf::parse_image(pe);
    ASSERT_TRUE(base_parsed.has_value()) << base_parsed.error().message;
    EXPECT_EQ((*base_parsed)->entry_point(), 0u);

    constexpr std::uint64_t kNewBase = 0x7FF900000000ULL;
    auto rebased = peelf::parse_rebased_image(pe, kNewBase);
    ASSERT_TRUE(rebased.has_value()) << rebased.error().message;
    EXPECT_EQ((*rebased)->image_base(), kNewBase);
    EXPECT_EQ((*rebased)->entry_point(), 0u);
}

TEST(Fbf03aParserHardening, PeBoundImportsSkipsModuleForwarderRefs) {
    std::vector<std::uint8_t> pe(0x600, 0);
    pe[0] = 'M';
    pe[1] = 'Z';
    put32(pe, 0x3C, 0x80);
    pe[0x80] = 'P';
    pe[0x81] = 'E';

    const std::size_t coff = 0x84;
    put16(pe, coff + 0, 0x8664);
    put16(pe, coff + 2, 1);
    put16(pe, coff + 16, 0x00F0);
    put16(pe, coff + 18, 0x0022);

    const std::size_t opt = coff + 20;
    put16(pe, opt + 0, 0x020B);
    put32(pe, opt + 16, 0x1000);
    put64(pe, opt + 24, 0x140000000ULL);
    put32(pe, opt + 32, 0x1000);
    put32(pe, opt + 36, 0x200);
    put32(pe, opt + 56, 0x2000);
    put32(pe, opt + 60, 0x400);  // SizeOfHeaders covers bound import table at 0x220
    put32(pe, opt + 108, 16);    // NumberOfRvaAndSizes

    // DataDirectory[11] = Bound Import table at RVA/file offset 0x220, size 0x60.
    constexpr std::size_t kBoundDir = 0x220;
    put32(pe, opt + 112 + 11 * 8, static_cast<std::uint32_t>(kBoundDir));
    put32(pe, opt + 112 + 11 * 8 + 4, 0x60u);

    const std::size_t sect = opt + 0xF0;
    put_ascii(pe, sect, ".text");
    put32(pe, sect + 8, 0x100);
    put32(pe, sect + 12, 0x1000);
    put32(pe, sect + 16, 0x100);
    put32(pe, sect + 20, 0x400);
    put32(pe, sect + 36, 0x60000020);

    // Descriptor 0: KERNEL32.DLL with 1 IMAGE_BOUND_FORWARDER_REF immediately following.
    put32(pe, kBoundDir + 0, 0x60000001u);
    put16(pe, kBoundDir + 4, 32u);
    put16(pe, kBoundDir + 6, 1u);
    // Forwarder Ref 0 (must be skipped, NOT parsed as a top-level bound import descriptor).
    put32(pe, kBoundDir + 8, 0x60000002u);
    put16(pe, kBoundDir + 12, 48u);
    put16(pe, kBoundDir + 14, 0x99u);
    // Descriptor 1: USER32.DLL with 0 forwarder refs.
    put32(pe, kBoundDir + 16, 0x60000003u);
    put16(pe, kBoundDir + 20, 64u);
    put16(pe, kBoundDir + 22, 0u);
    // Terminator at +24 (already zero-filled).
    put_ascii(pe, kBoundDir + 32, "KERNEL32.DLL");
    put_ascii(pe, kBoundDir + 48, "NTDLL.DLL");
    put_ascii(pe, kBoundDir + 64, "USER32.DLL");

    auto parsed = peelf::parse_image(pe);
    ASSERT_TRUE(parsed.has_value()) << parsed.error().message;
    const auto& bound = (*parsed)->pe_bound_imports();
    ASSERT_EQ(bound.size(), 2u);
    EXPECT_EQ(bound[0].module_name, "KERNEL32.DLL");
    EXPECT_EQ(bound[0].forwarder_ref_count, 1u);
    EXPECT_EQ(bound[1].module_name, "USER32.DLL");
    EXPECT_EQ(bound[1].forwarder_ref_count, 0u);
}

TEST(Fbf03aParserHardening, PeHeaderVaMappingAndRawSizeClamping) {
    std::vector<std::uint8_t> pe(0x400, 0);
    pe[0] = 'M';
    pe[1] = 'Z';
    put32(pe, 0x3C, 0x80);
    pe[0x80] = 'P';
    pe[0x81] = 'E';

    const std::size_t coff = 0x84;
    put16(pe, coff + 0, 0x8664);
    put16(pe, coff + 2, 1);
    put16(pe, coff + 16, 0x00F0);
    put16(pe, coff + 18, 0x0022);

    constexpr std::uint64_t kBase = 0x140000000ULL;
    const std::size_t opt = coff + 20;
    put16(pe, opt + 0, 0x020B);
    put32(pe, opt + 16, 0x1000);
    put64(pe, opt + 24, kBase);
    put32(pe, opt + 32, 0x1000);
    put32(pe, opt + 36, 0x200);
    put32(pe, opt + 56, 0x2000);
    put32(pe, opt + 60, 0x200);  // SizeOfHeaders == 0x200

    // .text has VirtualSize = 0x10 but SizeOfRawData = 0x200 (0x1F0 bytes of raw alignment padding).
    const std::size_t sect = opt + 0xF0;
    put_ascii(pe, sect, ".text");
    put32(pe, sect + 8, 0x10);         // VirtualSize
    put32(pe, sect + 12, 0x1000);      // VirtualAddress
    put32(pe, sect + 16, 0x200);       // SizeOfRawData > VirtualSize
    put32(pe, sect + 20, 0x200);       // PointerToRawData
    put32(pe, sect + 36, 0x60000020);

    std::fill_n(pe.begin() + 0x200, 0x10, std::uint8_t{0x90});
    std::fill_n(pe.begin() + 0x210, 0x1F0, std::uint8_t{0xCC});

    auto parsed = peelf::parse_image(pe);
    ASSERT_TRUE(parsed.has_value()) << parsed.error().message;
    const peelf::IBinaryImage& img = **parsed;

    // Header RVAs in [0, SizeOfHeaders) map cleanly at ImageBase when no section covers RVA 0.
    EXPECT_EQ(img.virtual_address_to_file_offset(kBase), 0u);
    EXPECT_EQ(img.file_offset_to_virtual_address(0u), kBase);
    EXPECT_EQ(img.virtual_address_to_file_offset(kBase + 0x200u), std::nullopt);
    auto hdr_mz = img.read_bytes_at_va(kBase, 2u);
    ASSERT_TRUE(hdr_mz.has_value()) << hdr_mz.error().message;
    EXPECT_EQ((*hdr_mz)[0], 'M');
    EXPECT_EQ((*hdr_mz)[1], 'Z');

    // Trailing raw padding past VirtualSize (0x10..0x1FF) is clamped and never mapped.
    EXPECT_EQ(img.virtual_address_to_file_offset(kBase + 0x100Fu), 0x20Fu);
    EXPECT_EQ(img.virtual_address_to_file_offset(kBase + 0x1010u), std::nullopt);
    EXPECT_EQ(img.file_offset_to_virtual_address(0x20Fu), kBase + 0x100Fu);
    EXPECT_EQ(img.file_offset_to_virtual_address(0x210u), std::nullopt);
    auto code = img.read_bytes_at_va(kBase + 0x1000u, 0x10u);
    ASSERT_TRUE(code.has_value()) << code.error().message;
    EXPECT_EQ(code->size(), 0x10u);
    EXPECT_FALSE(img.read_bytes_at_va(kBase + 0x1000u, 0x11u).has_value());
}

TEST(Fbf03aParserHardening, ElfParseMappedRetainsBackingBytesAndDynamicImportsExports) {
    constexpr std::uint64_t kLiveBase = 0x7f5500000000ULL;
    std::vector<std::uint8_t> mapped(0x1000, 0);
    mapped[0] = 0x7F;
    mapped[1] = 'E';
    mapped[2] = 'L';
    mapped[3] = 'F';
    mapped[4] = 2;  // ELFCLASS64
    mapped[5] = 1;  // ELFDATA2LSB
    mapped[6] = 1;  // EV_CURRENT
    put16(mapped, 16, 3);     // ET_DYN
    put16(mapped, 18, 62);    // EM_X86_64
    put32(mapped, 20, 1);     // EV_CURRENT
    put64(mapped, 24, 0x600); // e_entry
    put64(mapped, 32, 0x40);  // e_phoff
    put16(mapped, 52, 64);    // e_ehsize
    put16(mapped, 54, 56);    // e_phentsize
    put16(mapped, 56, 2);     // e_phnum (PT_LOAD + PT_DYNAMIC, no section headers)

    // PT_LOAD[0] covering [0, 0x1000)
    const std::size_t ph0 = 0x40;
    put32(mapped, ph0 + 0, 1u);       // PT_LOAD
    put32(mapped, ph0 + 4, 0x5u);     // PF_R | PF_X
    put64(mapped, ph0 + 8, 0u);       // p_offset
    put64(mapped, ph0 + 16, 0u);      // p_vaddr (PIE static base 0)
    put64(mapped, ph0 + 24, 0u);      // p_paddr
    put64(mapped, ph0 + 32, 0x1000u); // p_filesz
    put64(mapped, ph0 + 40, 0x1000u); // p_memsz
    put64(mapped, ph0 + 48, 0x1000u); // p_align

    // PT_DYNAMIC at [0x200, 0x280)
    const std::size_t ph1 = 0x40 + 56;
    put32(mapped, ph1 + 0, 2u);     // PT_DYNAMIC
    put32(mapped, ph1 + 4, 0x6u);   // PF_R | PF_W
    put64(mapped, ph1 + 8, 0x200u);
    put64(mapped, ph1 + 16, 0x200u);
    put64(mapped, ph1 + 32, 0x80u);
    put64(mapped, ph1 + 40, 0x80u);
    put64(mapped, ph1 + 48, 8u);

    // .dynstr at 0x500
    put_ascii(mapped, 0x501, "libc.so.6");
    put_ascii(mapped, 0x510, "puts");
    put_ascii(mapped, 0x520, "exported_api");

    // SysV DT_HASH at 0x380: nbucket = 1, nchain = 3 (STN_UNDEF + puts + exported_api)
    put32(mapped, 0x380, 1u);
    put32(mapped, 0x384, 3u);

    // .dynsym at 0x400 (3 * 24-byte Elf64_Sym entries)
    // Sym 1: undefined global function "puts" -> import
    put32(mapped, 0x400 + 24 + 0, 0x10u);
    mapped[0x400 + 24 + 4] = static_cast<std::uint8_t>((1u << 4u) | 2u); // STB_GLOBAL | STT_FUNC
    put16(mapped, 0x400 + 24 + 6, 0u);                                   // SHN_UNDEF

    // Sym 2: defined global function "exported_api" @ RVA 0x600 -> export
    put32(mapped, 0x400 + 48 + 0, 0x20u);
    mapped[0x400 + 48 + 4] = static_cast<std::uint8_t>((1u << 4u) | 2u); // STB_GLOBAL | STT_FUNC
    put16(mapped, 0x400 + 48 + 6, 1u);                                   // defined section index
    put64(mapped, 0x400 + 48 + 8, 0x600u);                               // st_value
    put64(mapped, 0x400 + 48 + 16, 5u);                                  // st_size

    // Code bytes at exported_api (offset 0x600)
    const std::array<std::uint8_t, 5> kPrologue{0xF3, 0x0F, 0x1E, 0xFA, 0xC3};
    std::ranges::copy(kPrologue, mapped.begin() + 0x600);

    // PT_DYNAMIC entries with ld.so-relocated live pointers (kLiveBase + rva)
    auto write_dyn = [&](std::size_t idx, std::uint64_t tag, std::uint64_t val) {
        put64(mapped, 0x200 + idx * 16, tag);
        put64(mapped, 0x200 + idx * 16 + 8, val);
    };
    write_dyn(0, 1u, 0x01u);               // DT_NEEDED -> "libc.so.6"
    write_dyn(1, 5u, kLiveBase + 0x500u);  // DT_STRTAB (relocated in-place by ld.so)
    write_dyn(2, 10u, 0x80u);              // DT_STRSZ
    write_dyn(3, 6u, kLiveBase + 0x400u);  // DT_SYMTAB (relocated in-place by ld.so)
    write_dyn(4, 11u, 24u);                // DT_SYMENT
    write_dyn(5, 4u, kLiveBase + 0x380u);  // DT_HASH   (relocated in-place by ld.so)
    write_dyn(6, 0u, 0u);                  // DT_NULL

    auto parsed = peelf::parse_mapped_image(mapped, kLiveBase);
    ASSERT_TRUE(parsed.has_value()) << parsed.error().message;
    const peelf::IBinaryImage& img = **parsed;

    // Backing bytes are retained on mapped ELF snapshots for both offset and VA readers.
    auto magic = img.read_bytes_at_offset(0u, 4u);
    ASSERT_TRUE(magic.has_value()) << magic.error().message;
    EXPECT_EQ((*magic)[0], 0x7Fu);
    EXPECT_EQ((*magic)[1], 'E');

    auto fn_bytes = img.read_bytes_at_va(kLiveBase + 0x600u, kPrologue.size());
    ASSERT_TRUE(fn_bytes.has_value()) << fn_bytes.error().message;
    EXPECT_TRUE(std::ranges::equal(*fn_bytes, kPrologue));

    // Recovered dynamic table populates both imports() and rebased exports().
    EXPECT_TRUE(std::ranges::any_of(img.imports(), [](const peelf::ImportEntry& imp) {
        return imp.library == "libc.so.6";
    }));
    EXPECT_TRUE(std::ranges::any_of(img.imports(), [](const peelf::ImportEntry& imp) {
        return imp.name == "puts";
    }));
    const auto exp_it = std::ranges::find_if(img.exports(), [](const peelf::ExportEntry& exp) {
        return exp.name == "exported_api";
    });
    ASSERT_NE(exp_it, img.exports().end());
    EXPECT_EQ(exp_it->virtual_address, kLiveBase + 0x600u);

    // On a static unmapped file, DT_* pointers outside PT_LOAD p_vaddr ranges must NOT fall back
    // to raw ptr - base arithmetic.
    auto static_parsed = peelf::parse_image(mapped);
    ASSERT_TRUE(static_parsed.has_value()) << static_parsed.error().message;
    EXPECT_TRUE((*static_parsed)->imports().empty());
    EXPECT_TRUE((*static_parsed)->exports().empty());
}

TEST(Fbf03aParserHardening, PeImportThunkDeduplicationAndRsrcDirectorySizeClamp) {
    std::vector<std::uint8_t> pe(0x800, 0);
    pe[0] = 'M';
    pe[1] = 'Z';
    put32(pe, 0x3C, 0x80);
    pe[0x80] = 'P';
    pe[0x81] = 'E';

    const std::size_t coff = 0x84;
    put16(pe, coff + 0, 0x8664);
    put16(pe, coff + 2, 2); // .idata + .rsrc
    put16(pe, coff + 16, 0x00F0);
    put16(pe, coff + 18, 0x0022);

    const std::size_t opt = coff + 20;
    put16(pe, opt + 0, 0x020B);
    put32(pe, opt + 16, 0x1000);
    put64(pe, opt + 24, 0x140000000ULL);
    put32(pe, opt + 32, 0x1000);
    put32(pe, opt + 36, 0x200);
    put32(pe, opt + 56, 0x3000);
    put32(pe, opt + 60, 0x400);
    put32(pe, opt + 108, 16);

    // DataDirectory[1] = Import Table at RVA 0x1000
    put32(pe, opt + 112 + 1 * 8, 0x1000u);
    put32(pe, opt + 112 + 1 * 8 + 4, 60u);
    // DataDirectory[2] = Resource Table at RVA 0x2000, declared Size = 0x20 (smaller than section!)
    put32(pe, opt + 112 + 2 * 8, 0x2000u);
    put32(pe, opt + 112 + 2 * 8 + 4, 0x20u);

    const std::size_t s0 = opt + 0xF0;
    put_ascii(pe, s0, ".idata");
    put32(pe, s0 + 8, 0x200);
    put32(pe, s0 + 12, 0x1000);
    put32(pe, s0 + 16, 0x200);
    put32(pe, s0 + 20, 0x400);
    put32(pe, s0 + 36, 0x40000040);

    const std::size_t s1 = s0 + 40;
    put_ascii(pe, s1, ".rsrc");
    put32(pe, s1 + 8, 0x200);
    put32(pe, s1 + 12, 0x2000);
    put32(pe, s1 + 16, 0x200);
    put32(pe, s1 + 20, 0x600);
    put32(pe, s1 + 36, 0x40000040);

    // Two import descriptors pointing at the EXACT SAME ILT (RVA 0x1080) and IAT (RVA 0x10A0).
    for (std::size_t d = 0; d < 2; ++d) {
        const std::size_t desc = 0x400 + d * 20;
        put32(pe, desc + 0, 0x1080u);  // OriginalFirstThunk
        put32(pe, desc + 12, 0x1100u); // Name -> "KERNEL32.DLL"
        put32(pe, desc + 16, 0x10A0u); // FirstThunk
    }
    put64(pe, 0x480, 0x1120ULL); // ILT[0] -> Hint/Name @ RVA 0x1120
    put64(pe, 0x4A0, 0x1120ULL); // IAT[0]
    put_ascii(pe, 0x500, "KERNEL32.DLL");
    put16(pe, 0x520, 7u);
    put_ascii(pe, 0x522, "ExitProcess");

    // Root IMAGE_RESOURCE_DIRECTORY at 0x600 with 1 ID entry pointing to offset 0x40
    // (inside .rsrc section [0, 0x200), but OUTSIDE declared DataDirectory.Size == 0x20).
    put16(pe, 0x600 + 14, 1u);             // NumberOfIdEntries = 1
    put32(pe, 0x600 + 16, 10u);            // Type ID = RT_RCDATA
    put32(pe, 0x600 + 20, 0x80000040u);    // Subdirectory @ +0x40 (beyond DataDirectory.Size 0x20)
    put16(pe, 0x640 + 14, 1u);             // Would have been parsed if unclamped
    put32(pe, 0x640 + 16, 1u);
    put32(pe, 0x640 + 20, 0x60u);
    put32(pe, 0x660 + 0, 0x2080u);
    put32(pe, 0x660 + 4, 4u);

    auto parsed = peelf::parse_image(pe);
    ASSERT_TRUE(parsed.has_value()) << parsed.error().message;
    EXPECT_EQ((*parsed)->imports().size(), 1u);
    EXPECT_TRUE((*parsed)->pe_resource_data_entries().empty());
}
