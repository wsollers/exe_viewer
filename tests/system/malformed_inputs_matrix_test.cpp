#include <peelf/images/common/binary_image.hpp>
#include <peelf/runtime/dumps/crash_dump.hpp>
#include <peelf/images/dependencies/dependency_tree.hpp>
#include <peelf/symbols/dwarf/dwarf.hpp>
#include <peelf/runtime/memory/memory_search.hpp>
#include <peelf/images/common/file_summary.hpp>
#include <peelf/analysis/audit/security_audit.hpp>
#include <peelf/analysis/types/rtti.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

void write_u16_le(std::vector<std::uint8_t>& buf, std::size_t off, std::uint16_t v) {
    buf[off] = static_cast<std::uint8_t>(v & 0xFFu);
    buf[off + 1u] = static_cast<std::uint8_t>((v >> 8u) & 0xFFu);
}

void write_u32_le(std::vector<std::uint8_t>& buf, std::size_t off, std::uint32_t v) {
    buf[off] = static_cast<std::uint8_t>(v & 0xFFu);
    buf[off + 1u] = static_cast<std::uint8_t>((v >> 8u) & 0xFFu);
    buf[off + 2u] = static_cast<std::uint8_t>((v >> 16u) & 0xFFu);
    buf[off + 3u] = static_cast<std::uint8_t>((v >> 24u) & 0xFFu);
}

void write_u64_le(std::vector<std::uint8_t>& buf, std::size_t off, std::uint64_t v) {
    write_u32_le(buf, off, static_cast<std::uint32_t>(v & 0xFFFFFFFFull));
    write_u32_le(buf, off + 4u, static_cast<std::uint32_t>((v >> 32u) & 0xFFFFFFFFull));
}

void write_u16_be(std::vector<std::uint8_t>& buf, std::size_t off, std::uint16_t v) {
    buf[off] = static_cast<std::uint8_t>((v >> 8u) & 0xFFu);
    buf[off + 1u] = static_cast<std::uint8_t>(v & 0xFFu);
}

void write_u32_be(std::vector<std::uint8_t>& buf, std::size_t off, std::uint32_t v) {
    buf[off] = static_cast<std::uint8_t>((v >> 24u) & 0xFFu);
    buf[off + 1u] = static_cast<std::uint8_t>((v >> 16u) & 0xFFu);
    buf[off + 2u] = static_cast<std::uint8_t>((v >> 8u) & 0xFFu);
    buf[off + 3u] = static_cast<std::uint8_t>(v & 0xFFu);
}

void append_u8(std::vector<std::uint8_t>& buf, std::uint8_t v) {
    buf.push_back(v);
}

void append_u16_le(std::vector<std::uint8_t>& buf, std::uint16_t v) {
    buf.push_back(static_cast<std::uint8_t>(v & 0xFFu));
    buf.push_back(static_cast<std::uint8_t>((v >> 8u) & 0xFFu));
}

void append_u32_le(std::vector<std::uint8_t>& buf, std::uint32_t v) {
    buf.push_back(static_cast<std::uint8_t>(v & 0xFFu));
    buf.push_back(static_cast<std::uint8_t>((v >> 8u) & 0xFFu));
    buf.push_back(static_cast<std::uint8_t>((v >> 16u) & 0xFFu));
    buf.push_back(static_cast<std::uint8_t>((v >> 24u) & 0xFFu));
}

std::vector<std::uint8_t> make_baseline_pe64() {
    std::vector<std::uint8_t> buf(0x800u, 0u);
    buf[0] = 'M';
    buf[1] = 'Z';
    write_u32_le(buf, 0x3Cu, 0x80u);
    buf[0x80u] = 'P';
    buf[0x81u] = 'E';
    write_u16_le(buf, 0x84u, 0x8664u);
    write_u16_le(buf, 0x86u, 1u);
    write_u16_le(buf, 0x94u, 0xF0u);
    write_u16_le(buf, 0x96u, 0x0022u);

    const std::size_t opt = 0x98u;
    write_u16_le(buf, opt + 0u, 0x020Bu);
    write_u32_le(buf, opt + 16u, 0x1000u);
    write_u64_le(buf, opt + 24u, 0x140000000ull);
    write_u32_le(buf, opt + 32u, 0x1000u);
    write_u32_le(buf, opt + 36u, 0x200u);
    write_u32_le(buf, opt + 56u, 0x3000u);
    write_u32_le(buf, opt + 60u, 0x200u);
    write_u16_le(buf, opt + 70u, 0x0160u);
    write_u32_le(buf, opt + 108u, 16u);

    const std::size_t sh = opt + 0xF0u;
    std::copy_n(".text", 5u, reinterpret_cast<char*>(buf.data() + sh));
    write_u32_le(buf, sh + 8u, 0x600u);
    write_u32_le(buf, sh + 12u, 0x1000u);
    write_u32_le(buf, sh + 16u, 0x600u);
    write_u32_le(buf, sh + 20u, 0x200u);
    write_u32_le(buf, sh + 36u, 0x60000020u);
    return buf;
}

std::vector<std::uint8_t> make_baseline_elf64_le() {
    std::vector<std::uint8_t> buf(0x600u, 0u);
    buf[0] = 0x7Fu;
    buf[1] = 'E';
    buf[2] = 'L';
    buf[3] = 'F';
    buf[4] = 2u; // ELFCLASS64
    buf[5] = 1u; // ELFDATA2LSB
    buf[6] = 1u; // EV_CURRENT
    write_u16_le(buf, 16u, 3u);     // ET_DYN
    write_u16_le(buf, 18u, 62u);    // EM_X86_64
    write_u32_le(buf, 20u, 1u);     // e_version
    write_u64_le(buf, 24u, 0x1000u);
    write_u64_le(buf, 32u, 64u);    // e_phoff
    write_u64_le(buf, 40u, 0x300u); // e_shoff
    write_u16_le(buf, 52u, 64u);    // e_ehsize
    write_u16_le(buf, 54u, 56u);    // e_phentsize
    write_u16_le(buf, 56u, 1u);     // e_phnum
    write_u16_le(buf, 58u, 64u);    // e_shentsize
    write_u16_le(buf, 60u, 3u);     // e_shnum (NULL, .text, .shstrtab)
    write_u16_le(buf, 62u, 2u);     // e_shstrndx = 2

    // PT_LOAD at 64
    const std::size_t ph = 64u;
    write_u32_le(buf, ph + 0u, 1u); // PT_LOAD
    write_u32_le(buf, ph + 4u, 5u); // PF_R | PF_X
    write_u64_le(buf, ph + 8u, 0u);
    write_u64_le(buf, ph + 16u, 0u);
    write_u64_le(buf, ph + 24u, 0u);
    write_u64_le(buf, ph + 32u, 0x600u);
    write_u64_le(buf, ph + 40u, 0x600u);
    write_u64_le(buf, ph + 48u, 0x1000u);

    // .shstrtab bytes at 0x200: "\0.text\0.shstrtab\0"
    static constexpr std::string_view kShStrTab("\0.text\0.shstrtab\0", 17u);
    std::copy(kShStrTab.begin(),
              kShStrTab.end(),
              reinterpret_cast<char*>(buf.data() + 0x200u));

    // Section 1 (.text) at 0x300 + 64
    const std::size_t sh1 = 0x300u + 64u;
    write_u32_le(buf, sh1 + 0u, 1u);  // ".text"
    write_u32_le(buf, sh1 + 4u, 1u);  // SHT_PROGBITS
    write_u64_le(buf, sh1 + 8u, 6u);  // SHF_ALLOC | SHF_EXECINSTR
    write_u64_le(buf, sh1 + 16u, 0x100u);
    write_u64_le(buf, sh1 + 24u, 0x100u);
    write_u64_le(buf, sh1 + 32u, 0x40u);

    // Section 2 (.shstrtab) at 0x300 + 128
    const std::size_t sh2 = 0x300u + 128u;
    write_u32_le(buf, sh2 + 0u, 7u);  // ".shstrtab"
    write_u32_le(buf, sh2 + 4u, 3u);  // SHT_STRTAB
    write_u64_le(buf, sh2 + 24u, 0x200u);
    write_u64_le(buf, sh2 + 32u, kShStrTab.size());
    return buf;
}

void exercise_all_binary_queries(std::span<const std::uint8_t> bytes) {
    (void)peelf::detect_format(bytes);
    (void)peelf::parse_pe_bytes(bytes);
    (void)peelf::parse_elf_bytes(bytes);

    auto parsed = peelf::parse_image(bytes);
    if (parsed.has_value() && *parsed != nullptr) {
        const peelf::IBinaryImage& img = **parsed;
        (void)img.format();
        (void)img.kind();
        (void)img.architecture();
        (void)img.endianness();
        (void)img.is_64bit();
        (void)img.image_base();
        (void)img.entry_point();
        (void)img.sections();
        (void)img.segments();
        (void)img.symbols();
        (void)img.imports();
        (void)img.exports();
        (void)img.pe_header();
        (void)img.pe_data_directories();
        (void)img.pe_base_relocations();
        (void)img.pe_debug_directories();
        (void)img.pe_tls_directory();
        (void)img.pe_certificates();
        (void)img.pe_load_config_directory();
        (void)img.pe_runtime_functions();
        (void)img.pe_bound_imports();
        (void)img.pe_resource_directory();
        (void)img.pe_resource_data_entries();
        (void)img.pe_clr_header();
        (void)img.elf_header();
        (void)img.elf_program_headers();
        (void)img.elf_section_headers();
        (void)img.elf_symbols();
        (void)img.elf_dynamic_entries();
        (void)img.elf_relocations();
        (void)img.elf_notes();
        (void)img.elf_sysv_hash_tables();
        (void)img.elf_gnu_hash_tables();
        (void)img.elf_interpreter();
        (void)img.file_offset_to_virtual_address(0u);
        (void)img.virtual_address_to_file_offset(img.entry_point());
        (void)peelf::audit_security(img, bytes);
        peelf::DependencyResolveOptions dep_opts{};
        dep_opts.include_default_system_dirs = false;
        (void)peelf::build_dependency_graph(img, dep_opts);
        (void)peelf::parse_dwarf_image(img, bytes);
    }
}

struct HostileBlobCase {
    std::string_view name;
    std::vector<std::uint8_t> bytes;
};

} // namespace

TEST(MalformedInputsMatrix, HostilePeHeadersDirectoriesAndTablesNeverCrashOrOverflow) {
    std::vector<HostileBlobCase> cases;

    // 1. Empty, 1-byte, and truncated MZ headers
    cases.push_back({"empty", {}});
    cases.push_back({"mz_2bytes", {'M', 'Z'}});
    {
        std::vector<std::uint8_t> b(63u, 0u);
        b[0] = 'M';
        b[1] = 'Z';
        cases.push_back({"dos_63_bytes", std::move(b)});
    }

    // 2. e_lfanew wrap-around & out-of-bounds
    for (std::uint32_t bad_lfanew : {0xFFFFFFFFu, 0xFFFFFFF0u, 0x80000000u, 0x00010000u, 0u}) {
        auto b = make_baseline_pe64();
        write_u32_le(b, 0x3Cu, bad_lfanew);
        cases.push_back({"pe_bad_lfanew", std::move(b)});
    }

    // 3. Truncated COFF / Optional header & bad Optional magic / NumberOfRvaAndSizes > 16
    {
        auto b = make_baseline_pe64();
        b.resize(0x98u + 10u);
        cases.push_back({"pe_truncated_optional_header", std::move(b)});
    }
    {
        auto b = make_baseline_pe64();
        write_u16_le(b, 0x98u, 0xDEADu);
        cases.push_back({"pe_unknown_optional_magic", std::move(b)});
    }
    {
        auto b = make_baseline_pe64();
        write_u32_le(b, 0x98u + 108u, 0x40000000u); // huge NumberOfRvaAndSizes
        cases.push_back({"pe_huge_rva_and_sizes", std::move(b)});
    }

    // 4. Section table wrap-around (VirtualAddress + VirtualSize & PointerToRawData + SizeOfRawData)
    {
        auto b = make_baseline_pe64();
        const std::size_t sh = 0x98u + 0xF0u;
        write_u32_le(b, sh + 8u, 0xFFFFFFFFu);  // VirtualSize
        write_u32_le(b, sh + 12u, 0xFFFFF000u); // VirtualAddress
        write_u32_le(b, sh + 16u, 0xFFFFFFFFu); // SizeOfRawData
        write_u32_le(b, sh + 20u, 0xFFFFFF00u); // PointerToRawData
        cases.push_back({"pe_section_bounds_overflow", std::move(b)});
    }

    // 5. Truncated Import table, unterminated DLL/symbol strings, ordinal & delay-load edge cases
    {
        auto b = make_baseline_pe64();
        const std::size_t opt = 0x98u;
        // DataDirectory[1] = Import at RVA 0x1000 (file 0x200)
        write_u32_le(b, opt + 112u + 8u, 0x1000u);
        write_u32_le(b, opt + 112u + 12u, 40u);
        // Import descriptor pointing to ILT @ 0x1100, Name @ 0x15F0 (unterminated through section end)
        write_u32_le(b, 0x200u + 0u, 0x1100u);
        write_u32_le(b, 0x200u + 12u, 0x15F0u);
        write_u32_le(b, 0x200u + 16u, 0x1100u);
        // Fill end of buffer with non-NUL 'A'
        std::fill(b.begin() + 0x7F0u, b.end(), static_cast<std::uint8_t>('A'));
        // ILT entry 0: ordinal import (bit 63 set), entry 1: out-of-bounds Hint/Name RVA
        write_u64_le(b, 0x300u + 0u, (1ull << 63u) | 42ull);
        write_u64_le(b, 0x300u + 8u, 0x99990000ull);
        // Delay-load DataDirectory[13] pointing to truncated descriptor
        write_u32_le(b, opt + 112u + 13u * 8u, 0x15ECu);
        write_u32_le(b, opt + 112u + 13u * 8u + 4u, 64u);
        cases.push_back({"pe_hostile_imports_and_delayload", std::move(b)});
    }

    // 6. Export directory with huge counts & self-forwarding cycle
    {
        auto b = make_baseline_pe64();
        const std::size_t opt = 0x98u;
        write_u32_le(b, opt + 112u + 0u, 0x1000u);
        write_u32_le(b, opt + 112u + 4u, 0x200u);
        // IMAGE_EXPORT_DIRECTORY @ file 0x200 (RVA 0x1000)
        write_u32_le(b, 0x200u + 12u, 0x1080u); // Name RVA
        write_u32_le(b, 0x200u + 16u, 1u);      // Base
        write_u32_le(b, 0x200u + 20u, 0x10000000u); // Huge NumberOfFunctions
        write_u32_le(b, 0x200u + 24u, 0x20000000u); // NumberOfNames > NumberOfFunctions
        write_u32_le(b, 0x200u + 28u, 0x1040u); // AddressOfFunctions (inside export dir -> forwarder!)
        write_u32_le(b, 0x200u + 32u, 0x1050u); // AddressOfNames
        write_u32_le(b, 0x200u + 36u, 0x1060u); // AddressOfNameOrdinals
        write_u32_le(b, 0x240u, 0x1090u);       // Forwarder RVA inside [0x1000, 0x1200)
        std::copy_n("self.Loop", 9u, reinterpret_cast<char*>(b.data() + 0x290u));
        cases.push_back({"pe_export_huge_counts_and_forwarder", std::move(b)});
    }

    // 7. Base relocation block with SizeOfBlock == 0 (infinite-loop trap) and SizeOfBlock == 3
    for (std::uint32_t bad_block_sz : {0u, 3u, 0xFFFFFFFFu}) {
        auto b = make_baseline_pe64();
        const std::size_t opt = 0x98u;
        write_u32_le(b, opt + 112u + 5u * 8u, 0x1000u);
        write_u32_le(b, opt + 112u + 5u * 8u + 4u, 32u);
        write_u32_le(b, 0x200u + 0u, 0x1000u);
        write_u32_le(b, 0x200u + 4u, bad_block_sz);
        cases.push_back({"pe_reloc_bad_block_size", std::move(b)});
    }

    // 8. TLS & LoadConfig directories with out-of-bounds callback/table VAs & truncated CertificateTable
    {
        auto b = make_baseline_pe64();
        const std::size_t opt = 0x98u;
        // TLS [9] @ RVA 0x1000
        write_u32_le(b, opt + 112u + 9u * 8u, 0x1000u);
        write_u32_le(b, opt + 112u + 9u * 8u + 4u, 40u);
        write_u64_le(b, 0x200u + 24u, 0xDEADBEEF0000ull); // unmapped AddressOfCallbacks VA
        // LoadConfig [10] @ RVA 0x1100 (truncated size 12)
        write_u32_le(b, opt + 112u + 10u * 8u, 0x1100u);
        write_u32_le(b, opt + 112u + 10u * 8u + 4u, 12u);
        write_u32_le(b, 0x300u, 0xFFFFu);
        // Security [4] file offset wrap-around
        write_u32_le(b, opt + 112u + 4u * 8u, 0xFFFFFFF0u);
        write_u32_le(b, opt + 112u + 4u * 8u + 4u, 0x100u);
        cases.push_back({"pe_tls_loadconfig_security_oob", std::move(b)});
    }

    for (const auto& tc : cases) {
        SCOPED_TRACE(tc.name);
        EXPECT_NO_FATAL_FAILURE(exercise_all_binary_queries(tc.bytes));
    }
}

TEST(MalformedInputsMatrix, ElfExtendedNumberingValidAndTruncatedCases) {
    // Valid extended numbering case (`P1-5`):
    //   e_phnum == PN_XNUM (0xFFFF) -> shdr[0].sh_info = 2
    //   e_shnum == 0                -> shdr[0].sh_size = 3
    //   e_shstrndx == SHN_XINDEX    -> shdr[0].sh_link = 2
    {
        std::vector<std::uint8_t> elf = make_baseline_elf64_le();
        elf.resize(0x800u, 0u);
        // Add a second program header (PT_NOTE) at 64 + 56 = 120
        write_u32_le(elf, 120u + 0u, 4u); // PT_NOTE
        write_u32_le(elf, 120u + 4u, 4u); // PF_R
        write_u64_le(elf, 120u + 8u, 0x240u);
        write_u64_le(elf, 120u + 32u, 0u);

        // Set extended numbering sentinels in ELF header
        write_u16_le(elf, 56u, 0xFFFFu); // PN_XNUM
        write_u16_le(elf, 60u, 0u);      // extended e_shnum
        write_u16_le(elf, 62u, 0xFFFFu); // SHN_XINDEX

        // Populate shdr[0] @ 0x300: sh_size (offset 32) = 3, sh_link (offset 40) = 2, sh_info (offset 44) = 2
        write_u64_le(elf, 0x300u + 32u, 3u);
        write_u32_le(elf, 0x300u + 40u, 2u);
        write_u32_le(elf, 0x300u + 44u, 2u);

        auto parsed = peelf::parse_image(elf);
        ASSERT_TRUE(parsed.has_value()) << parsed.error().message;
        const peelf::IBinaryImage& img = **parsed;
        EXPECT_EQ(img.elf_program_headers().size(), 2u);
        ASSERT_EQ(img.elf_section_headers().size(), 3u);
        EXPECT_EQ(img.elf_section_headers()[1].name, ".text");
        EXPECT_EQ(img.elf_section_headers()[2].name, ".shstrtab");
    }

    // Hostile/truncated extended numbering cases
    {
        // e_shnum == 0 but e_shoff points near EOF (truncated shdr[0])
        auto elf = make_baseline_elf64_le();
        write_u16_le(elf, 60u, 0u);
        write_u64_le(elf, 40u, elf.size() - 16u);
        EXPECT_NO_FATAL_FAILURE(exercise_all_binary_queries(elf));
    }
    {
        // shdr[0].sh_size = UINT64_MAX overflow
        auto elf = make_baseline_elf64_le();
        write_u16_le(elf, 60u, 0u);
        write_u64_le(elf, 0x300u + 32u, std::numeric_limits<std::uint64_t>::max());
        EXPECT_NO_FATAL_FAILURE(exercise_all_binary_queries(elf));
    }
    {
        // SHN_XINDEX with out-of-range shdr[0].sh_link = 99999
        auto elf = make_baseline_elf64_le();
        write_u16_le(elf, 62u, 0xFFFFu);
        write_u32_le(elf, 0x300u + 40u, 99999u);
        EXPECT_NO_FATAL_FAILURE(exercise_all_binary_queries(elf));
    }
    {
        // PN_XNUM with huge shdr[0].sh_info = 0x10000000
        auto elf = make_baseline_elf64_le();
        write_u16_le(elf, 56u, 0xFFFFu);
        write_u32_le(elf, 0x300u + 44u, 0x10000000u);
        EXPECT_NO_FATAL_FAILURE(exercise_all_binary_queries(elf));
    }
}

TEST(MalformedInputsMatrix, HostileElf32Elf64BeLeAndDwarfNeverCrashOrLoop) {
    std::vector<HostileBlobCase> cases;

    // 1. Truncated ELF ident & invalid class/endianness
    cases.push_back({"elf_4bytes", {0x7Fu, 'E', 'L', 'F'}});
    {
        auto b = make_baseline_elf64_le();
        b[4] = 99u; // bad EI_CLASS
        cases.push_back({"elf_bad_class", std::move(b)});
    }
    {
        auto b = make_baseline_elf64_le();
        b[5] = 99u; // bad EI_DATA
        cases.push_back({"elf_bad_endian", std::move(b)});
    }

    // 2. ELF64 UINT64_MAX e_phoff / e_shoff wrap-around
    {
        auto b = make_baseline_elf64_le();
        write_u64_le(b, 32u, std::numeric_limits<std::uint64_t>::max() - 8u);
        write_u64_le(b, 40u, std::numeric_limits<std::uint64_t>::max() - 8u);
        cases.push_back({"elf64_phoff_shoff_wrap", std::move(b)});
    }

    // 3. ELF32 Big-Endian with truncated program/section tables
    {
        std::vector<std::uint8_t> b(128u, 0u);
        b[0] = 0x7Fu;
        b[1] = 'E';
        b[2] = 'L';
        b[3] = 'F';
        b[4] = 1u; // ELFCLASS32
        b[5] = 2u; // ELFDATA2MSB (Big-Endian)
        b[6] = 1u;
        write_u16_be(b, 16u, 2u);  // ET_EXEC
        write_u16_be(b, 18u, 20u); // EM_PPC
        write_u32_be(b, 20u, 1u);
        write_u32_be(b, 28u, 0xFFFFFFF0u); // e_phoff overflow
        write_u32_be(b, 32u, 0xFFFFFFE0u); // e_shoff overflow
        write_u16_be(b, 40u, 52u);
        write_u16_be(b, 42u, 32u);
        write_u16_be(b, 44u, 4u);
        write_u16_be(b, 46u, 40u);
        write_u16_be(b, 48u, 8u);
        cases.push_back({"elf32_be_overflow_offsets", std::move(b)});
    }

    // 4. Cyclic sh_link & sh_entsize == 0 on SHT_SYMTAB / SHT_DYNAMIC / SHT_RELA
    {
        auto b = make_baseline_elf64_le();
        b.resize(0x900u, 0u);
        write_u16_le(b, 60u, 5u); // 5 sections
        // Section 3: SHT_SYMTAB with sh_entsize == 0 and cyclic sh_link = 4
        const std::size_t sh3 = 0x300u + 3u * 64u;
        write_u32_le(b, sh3 + 4u, 2u); // SHT_SYMTAB
        write_u64_le(b, sh3 + 24u, 0x100u);
        write_u64_le(b, sh3 + 32u, 0x80u);
        write_u32_le(b, sh3 + 40u, 4u); // sh_link -> 4
        write_u64_le(b, sh3 + 56u, 0u); // sh_entsize == 0!
        // Section 4: SHT_DYNAMIC with mismatched sh_entsize == 3 and cyclic sh_link = 3
        const std::size_t sh4 = 0x300u + 4u * 64u;
        write_u32_le(b, sh4 + 4u, 6u); // SHT_DYNAMIC
        write_u64_le(b, sh4 + 24u, 0x100u);
        write_u64_le(b, sh4 + 32u, 0x80u);
        write_u32_le(b, sh4 + 40u, 3u); // sh_link -> 3 (cycle!)
        write_u64_le(b, sh4 + 56u, 3u); // mismatched sh_entsize
        cases.push_back({"elf64_zero_entsize_and_cyclic_shlink", std::move(b)});
    }

    // 5. Unterminated .strtab + out-of-bounds st_name + truncated .dynamic without DT_NULL
    {
        auto b = make_baseline_elf64_le();
        b.resize(0x900u, 0u);
        write_u16_le(b, 60u, 5u);
        // Fill 0x700..0x780 with non-NUL bytes for unterminated .dynstr
        std::fill(b.begin() + 0x700u, b.begin() + 0x780u, static_cast<std::uint8_t>('Z'));
        // Section 3: .dynstr (no NUL terminator!)
        const std::size_t sh3 = 0x300u + 3u * 64u;
        write_u32_le(b, sh3 + 4u, 3u); // SHT_STRTAB
        write_u64_le(b, sh3 + 24u, 0x700u);
        write_u64_le(b, sh3 + 32u, 0x80u);
        // Section 4: .dynsym with st_name = 0x50 (inside non-NUL region) and 0x9999 (OOB)
        const std::size_t sh4 = 0x300u + 4u * 64u;
        write_u32_le(b, sh4 + 4u, 11u); // SHT_DYNSYM
        write_u64_le(b, sh4 + 24u, 0x780u);
        write_u64_le(b, sh4 + 32u, 48u); // 2 Elf64_Sym entries
        write_u32_le(b, sh4 + 40u, 3u);  // sh_link -> .dynstr
        write_u64_le(b, sh4 + 56u, 24u);
        write_u32_le(b, 0x780u + 24u, 0x10u); // entry 1 st_name in non-NUL region
        b[0x780u + 24u + 4u] = 0x12u;         // STB_GLOBAL | STT_FUNC
        cases.push_back({"elf64_unterminated_dynstr_dynsym", std::move(b)});
    }

    for (const auto& tc : cases) {
        SCOPED_TRACE(tc.name);
        EXPECT_NO_FATAL_FAILURE(exercise_all_binary_queries(tc.bytes));
    }

    // 6. DWARF hostile views: truncated LEB128, cyclic DW_AT_type DIEs (A -> B -> A), OOB .debug_str
    {
        peelf::DwarfSectionViews truncated_leb{};
        truncated_leb.debug_abbrev = {0x80u, 0x80u, 0x80u, 0x80u, 0x80u};
        truncated_leb.debug_info = {0x20u, 0x00u, 0x00u, 0x00u, 0x04u, 0x00u};
        EXPECT_NO_FATAL_FAILURE((void)peelf::parse_dwarf_sections(truncated_leb));
    }
    {
        // Construct DWARF v4 CU where DIE @ offset 12 (typedef A) has DW_AT_type -> offset 21 (typedef B)
        // and DIE @ offset 21 (typedef B) has DW_AT_type -> offset 12 (typedef A) + OOB DW_FORM_strp!
        peelf::DwarfSectionViews cyclic{};
        cyclic.debug_str = {'o', 'k', '\0'};
        // Abbrev 1: DW_TAG_compile_unit (0x11), children=1 (0x01), no attrs (0,0)
        // Abbrev 2: DW_TAG_structure_type (0x13), children=1 (0x01), DW_AT_name (0x03) DW_FORM_strp (0x0E), DW_AT_byte_size (0x0B) DW_FORM_data1 (0x0B)
        // Abbrev 3: DW_TAG_member (0x0D), children=0 (0x00), DW_AT_name (0x03) DW_FORM_strp (0x0E), DW_AT_type (0x49) DW_FORM_ref4 (0x13)
        // Abbrev 4: DW_TAG_typedef (0x16), children=0 (0x00), DW_AT_type (0x49) DW_FORM_ref4 (0x13)
        cyclic.debug_abbrev = {
            1u, 0x11u, 1u, 0u, 0u,
            2u, 0x13u, 1u, 0x03u, 0x0Eu, 0x0Bu, 0x0Bu, 0u, 0u,
            3u, 0x0Du, 0u, 0x03u, 0x0Eu, 0x49u, 0x13u, 0u, 0u,
            4u, 0x16u, 0u, 0x49u, 0x13u, 0u, 0u,
            0u};

        std::vector<std::uint8_t> info;
        append_u32_le(info, 0u);  // placeholder unit_length
        append_u16_le(info, 4u);  // DWARF v4
        append_u32_le(info, 0u);  // debug_abbrev_offset
        append_u8(info, 8u);      // address_size = 8
        // offset 11: Abbrev 1 (CU)
        append_u8(info, 1u);
        // offset 12: Abbrev 4 (typedef A -> ref4 = 17)
        const auto off_a = static_cast<std::uint32_t>(info.size());
        append_u8(info, 4u);
        const std::size_t patch_a = info.size();
        append_u32_le(info, 0u);
        // offset 17: Abbrev 4 (typedef B -> ref4 = off_a, cycle!)
        const auto off_b = static_cast<std::uint32_t>(info.size());
        append_u8(info, 4u);
        append_u32_le(info, off_a);
        write_u32_le(info, patch_a, off_b);
        // Abbrev 2: struct with OOB strp (0xDEAD0000) containing member referencing cyclic typedef A
        append_u8(info, 2u);
        append_u32_le(info, 0xDEAD0000u); // OOB .debug_str offset!
        append_u8(info, 8u);              // byte_size = 8
        append_u8(info, 3u);              // member
        append_u32_le(info, 0u);          // name "ok"
        append_u32_le(info, off_a);       // cyclic DW_AT_type!
        append_u8(info, 0u);              // end struct children
        append_u8(info, 0u);              // end CU children
        write_u32_le(info, 0u, static_cast<std::uint32_t>(info.size() - 4u));
        cyclic.debug_info = std::move(info);

        auto res = peelf::parse_dwarf_sections(cyclic);
        // Must terminate cleanly without infinite recursion or OOB read
        EXPECT_TRUE(res.has_value() || !res.error().message.empty());
    }
}

TEST(MalformedInputsMatrix, HostileMinidumpAndElfCoreDumpsNeverCrashOrWrapAround) {
    // 1. Truncated Minidump header & huge NumberOfStreams / out-of-file stream directory RVA
    {
        std::vector<std::uint8_t> mdmp = {'M', 'D', 'M', 'P', 0x93u, 0xA7u};
        EXPECT_FALSE(peelf::open_minidump_bytes(mdmp).has_value());
    }
    {
        std::vector<std::uint8_t> mdmp(64u, 0u);
        std::copy_n("MDMP", 4u, reinterpret_cast<char*>(mdmp.data()));
        write_u32_le(mdmp, 4u, 0x0000A793u);
        write_u32_le(mdmp, 8u, 0x40000000u);  // Huge NumberOfStreams
        write_u32_le(mdmp, 12u, 0xFFFFFFF0u); // Wrap-around StreamDirectoryRva
        EXPECT_FALSE(peelf::open_minidump_bytes(mdmp).has_value());
    }
    // 2. Minidump with out-of-file MemoryListStream / ModuleListStream / ThreadListStream RVA spans
    {
        std::vector<std::uint8_t> mdmp(256u, 0u);
        std::copy_n("MDMP", 4u, reinterpret_cast<char*>(mdmp.data()));
        write_u32_le(mdmp, 4u, 0x0000A793u);
        write_u32_le(mdmp, 8u, 3u);   // 3 streams
        write_u32_le(mdmp, 12u, 32u); // directory @ 32
        // Stream 0: SystemInfoStream (7) @ 128, size 56
        write_u32_le(mdmp, 32u + 0u, 7u);
        write_u32_le(mdmp, 32u + 4u, 56u);
        write_u32_le(mdmp, 32u + 8u, 128u);
        write_u16_le(mdmp, 128u, 9u); // PROCESSOR_ARCHITECTURE_AMD64
        // Stream 1: MemoryListStream (5) claiming 0x10000000 ranges at RVA 200
        write_u32_le(mdmp, 44u + 0u, 5u);
        write_u32_le(mdmp, 44u + 4u, 0xFFFFFF00u);
        write_u32_le(mdmp, 44u + 8u, 200u);
        write_u32_le(mdmp, 200u, 0x10000000u);
        // Stream 2: Memory64ListStream (9) with BaseRva = UINT64_MAX - 4
        write_u32_le(mdmp, 56u + 0u, 9u);
        write_u32_le(mdmp, 56u + 4u, 32u);
        write_u32_le(mdmp, 56u + 8u, 208u);
        write_u64_le(mdmp, 208u, 1u);
        write_u64_le(mdmp, 216u, std::numeric_limits<std::uint64_t>::max() - 4u);
        write_u64_le(mdmp, 224u, 0x400000ull);
        write_u64_le(mdmp, 232u, 0x100000ull);

        auto res = peelf::open_minidump_bytes(mdmp);
        if (res.has_value() && *res != nullptr) {
            (void)(*res)->memory_regions();
            (void)(*res)->modules();
            (void)(*res)->threads();
            std::array<std::uint8_t, 16> scratch{};
            (void)(*res)->read_memory(0x400000ull, scratch);
        }
    }

    // 3. ELF ET_CORE with PT_NOTE namesz=0xFFFFFFFF / descsz=0xFFFFFFFF alignment wrap-around attempt
    //    `(0xFFFFFFFFu + 3u) & ~3u == 0u` would infinite-loop or read OOB without 64-bit bounds math!
    {
        std::vector<std::uint8_t> core(0x300u, 0u);
        core[0] = 0x7Fu;
        core[1] = 'E';
        core[2] = 'L';
        core[3] = 'F';
        core[4] = 2u; // ELF64
        core[5] = 1u; // LE
        core[6] = 1u;
        write_u16_le(core, 16u, 4u);  // ET_CORE
        write_u16_le(core, 18u, 62u); // EM_X86_64
        write_u32_le(core, 20u, 1u);
        write_u64_le(core, 32u, 64u); // e_phoff
        write_u16_le(core, 52u, 64u);
        write_u16_le(core, 54u, 56u);
        write_u16_le(core, 56u, 2u); // 2 program headers: PT_NOTE + truncated PT_LOAD

        // PHDR 0: PT_NOTE @ 0x100, size 0x80
        write_u32_le(core, 64u + 0u, 4u); // PT_NOTE
        write_u64_le(core, 64u + 8u, 0x100u);
        write_u64_le(core, 64u + 32u, 0x80u);

        // PHDR 1: PT_LOAD with p_offset + p_fileszUINT64_MAX wrap-around
        write_u32_le(core, 120u + 0u, 1u); // PT_LOAD
        write_u32_le(core, 120u + 4u, 5u);
        write_u64_le(core, 120u + 8u, 0x200u);
        write_u64_le(core, 120u + 16u, 0x400000ull);
        write_u64_le(core, 120u + 32u, std::numeric_limits<std::uint64_t>::max() - 0x100u);
        write_u64_le(core, 120u + 40u, 0x1000ull);

        // Malformed note header @ 0x100: namesz = 0xFFFFFFFF, descsz = 0xFFFFFFFF, type = NT_PRSTATUS (1)
        write_u32_le(core, 0x100u + 0u, 0xFFFFFFFFu);
        write_u32_le(core, 0x100u + 4u, 0xFFFFFFFFu);
        write_u32_le(core, 0x100u + 8u, 1u);

        auto res = peelf::open_elf_core_bytes(core);
        if (res.has_value() && *res != nullptr) {
            (void)(*res)->memory_regions();
            (void)(*res)->threads();
            std::array<std::uint8_t, 16> scratch{};
            (void)(*res)->read_memory(0x400000ull, scratch);
        }
    }
}

TEST(MalformedInputsMatrix, ProcessMemorySearchSkipsMultiTerabyteShadowAndReservedRegions) {
    class CountingFakeSession final : public peelf::IProcessSession {
    public:
        peelf::ProcessInfo proc_info{.pid = 4242u, .name = "asan_target"};
        std::vector<peelf::MemoryRegion> regs;
        std::vector<std::uint8_t> real_heap{0xDEu, 0xADu, 0xBEu, 0xEFu, 0xCAu, 0xFEu, 0x42u, 0x99u};
        std::size_t read_calls{0};

        [[nodiscard]] const peelf::ProcessInfo& info() const noexcept override { return proc_info; }
        [[nodiscard]] bool is_alive() const noexcept override { return true; }
        [[nodiscard]] peelf::Result<std::vector<peelf::MemoryRegion>> memory_regions() override {
            return regs;
        }
        [[nodiscard]] peelf::Result<std::vector<peelf::ModuleInfo>> modules() override {
            return std::vector<peelf::ModuleInfo>{};
        }
        [[nodiscard]] peelf::Result<std::size_t> read_memory(
            std::uint64_t address,
            std::span<std::uint8_t> buffer) override {
            ++read_calls;
            static constexpr std::uint64_t kHeapBase = 0x5020'0000'0000ull;
            if (address >= kHeapBase &&
                (address - kHeapBase) < static_cast<std::uint64_t>(real_heap.size())) {
                const auto off = static_cast<std::size_t>(address - kHeapBase);
                const std::size_t n = std::min(buffer.size(), real_heap.size() - off);
                std::copy_n(real_heap.data() + off, n, buffer.data());
                return n;
            }
            return peelf::make_error("unexpected read from sparse shadow/reserved region");
        }
    };

    CountingFakeSession session;
    // 14 TiB ASan-like sparse shadow mapping (must be skipped!)
    session.regs.push_back(peelf::MemoryRegion{
        .start_address = 0x0200'8FFF'7000ull,
        .end_address = 0x1000'7FFF'8000ull,
        .protection = {.readable = true, .writable = true},
        .kind = peelf::MemoryRegionKind::Anonymous,
    });
    // 64 MiB untouched zero-RSS anonymous reservation (must be skipped!)
    peelf::MemoryRegion untouched_anon{
        .start_address = 0x7000'0000'0000ull,
        .end_address = 0x7000'0400'0000ull,
        .protection = {.readable = true, .writable = true},
        .kind = peelf::MemoryRegionKind::Anonymous,
    };
    untouched_anon.usage.rss_bytes = 0u;
    untouched_anon.usage.swap_bytes = 0u;
    session.regs.push_back(untouched_anon);

    // Win32 MEM_RESERVE-only region (must be skipped!)
    peelf::MemoryRegion reserved_only{
        .start_address = 0x7100'0000'0000ull,
        .end_address = 0x7100'0010'0000ull,
        .protection = {.readable = true, .writable = true},
        .kind = peelf::MemoryRegionKind::Anonymous,
    };
    reserved_only.usage.is_reserved_only = true;
    session.regs.push_back(reserved_only);

    // Real 8-byte heap slab with target needle!
    session.regs.push_back(peelf::MemoryRegion{
        .start_address = 0x5020'0000'0000ull,
        .end_address = 0x5020'0000'0008ull,
        .protection = {.readable = true, .writable = true},
        .kind = peelf::MemoryRegionKind::Heap,
    });

    const peelf::MemorySearchQuery query{
        .scope = peelf::SearchScope::AllReadable,
        .kind = peelf::SearchValueKind::HexPattern,
        .query_text = "DE AD BE EF CA FE",
    };
    const auto report = peelf::search_process_memory(session, session.regs, query);
    ASSERT_TRUE(report.has_value()) << report.error().message;
    EXPECT_EQ(report->regions_skipped_oversized, 1u);
    EXPECT_EQ(report->regions_scanned, 1u);
    EXPECT_EQ(session.read_calls, 1u);
    ASSERT_EQ(report->hits.size(), 1u);
    EXPECT_EQ(report->hits[0].address, 0x5020'0000'0000ull);
}


// ---------------------------------------------------------------------------
// Small files whose records all point at one large range. Each parser must keep its output in
// proportion to the file and say what it left out.
// ---------------------------------------------------------------------------

namespace {

void append_u64_le(std::vector<std::uint8_t>& buf, std::uint64_t v) {
    append_u32_le(buf, static_cast<std::uint32_t>(v & 0xFFFFFFFFull));
    append_u32_le(buf, static_cast<std::uint32_t>(v >> 32u));
}

[[nodiscard]] bool any_contains(std::span<const std::string> lines, std::string_view text) {
    return std::ranges::any_of(lines, [text](const std::string& line) {
        return line.find(text) != std::string::npos;
    });
}

// make_baseline_pe64() with its section grown to hold everything after the headers.
[[nodiscard]] std::vector<std::uint8_t> make_pe64_with_payload(std::size_t payload_bytes) {
    auto b = make_baseline_pe64();
    b.resize(0x200u + payload_bytes, 0u);
    const std::size_t sh = 0x98u + 0xF0u;
    write_u32_le(b, sh + 8u, static_cast<std::uint32_t>(payload_bytes));
    write_u32_le(b, sh + 16u, static_cast<std::uint32_t>(payload_bytes));
    return b;
}

void set_pe64_directory(std::vector<std::uint8_t>& b, std::size_t index, std::uint32_t rva, std::uint32_t size) {
    write_u32_le(b, 0x98u + 112u + index * 8u, rva);
    write_u32_le(b, 0x98u + 112u + index * 8u + 4u, size);
}

[[nodiscard]] std::uint64_t pe_text_limit(std::span<const std::uint8_t> file) {
    return 1024u * 1024u + 4u * file.size();
}

} // namespace

TEST(MalformedInputsMatrix, HostilePeDebugEntriesSharingOnePath) {
    constexpr std::uint32_t kPathBytes = 60'000u;
    const auto build = [](std::uint32_t entries) {
        const std::uint32_t record = entries * 28u;
        auto b = make_pe64_with_payload(record + 24u + kPathBytes + 1u);
        set_pe64_directory(b, 6u, 0x1000u, record);
        for (std::uint32_t i = 0u; i < entries; ++i) {
            const std::size_t e = 0x200u + i * 28u;
            write_u32_le(b, e + 12u, 2u); // IMAGE_DEBUG_TYPE_CODEVIEW
            write_u32_le(b, e + 16u, 24u + kPathBytes + 1u);
            write_u32_le(b, e + 20u, 0x1000u + record);
            write_u32_le(b, e + 24u, 0x200u + record);
        }
        std::copy_n("RSDS", 4u, b.begin() + 0x200 + static_cast<std::ptrdiff_t>(record));
        std::fill_n(b.begin() + 0x200 + static_cast<std::ptrdiff_t>(record) + 24, kPathBytes, std::uint8_t{'p'});
        return b;
    };

    const auto one = peelf::parse_image(build(1u));
    ASSERT_TRUE(one.has_value()) << one.error().message;
    ASSERT_EQ((*one)->pe_debug_directories().size(), 1u);
    EXPECT_EQ((*one)->pe_debug_directories()[0].codeview_pdb_path.size(), kPathBytes);
    EXPECT_FALSE(any_contains((*one)->parse_warnings(), "text limit"));

    const auto bytes = build(2000u);
    const auto many = peelf::parse_image(bytes);
    ASSERT_TRUE(many.has_value()) << many.error().message;
    std::uint64_t total = 0u;
    for (const auto& entry : (*many)->pe_debug_directories()) {
        total += entry.codeview_pdb_path.size();
    }
    EXPECT_GT(total, 0u);
    EXPECT_LE(total, pe_text_limit(bytes));
    EXPECT_TRUE(any_contains((*many)->parse_warnings(), "PE debug directory paths exceed the text limit"));
}

TEST(MalformedInputsMatrix, HostilePeBoundImportsWithUnterminatedNames) {
    constexpr std::uint32_t kEntries = 2500u;
    constexpr std::uint32_t kNameBytes = 40'000u;
    constexpr std::uint32_t kDirectoryBytes = kEntries * 8u + kNameBytes;
    auto b = make_pe64_with_payload(kDirectoryBytes);
    set_pe64_directory(b, 11u, 0x1000u, kDirectoryBytes);
    for (std::uint32_t i = 0u; i < kEntries; ++i) {
        write_u32_le(b, 0x200u + i * 8u, 1u);
        write_u16_le(b, 0x200u + i * 8u + 4u, static_cast<std::uint16_t>(kEntries * 8u));
    }
    std::fill_n(b.begin() + 0x200 + kEntries * 8, kNameBytes, std::uint8_t{'A'});

    const auto img = peelf::parse_image(b);
    ASSERT_TRUE(img.has_value()) << img.error().message;
    const auto& imports = (*img)->pe_bound_imports();
    ASSERT_FALSE(imports.empty());
    EXPECT_EQ(imports.front().module_name.size(), kNameBytes);
    std::uint64_t total = 0u;
    for (const auto& entry : imports) {
        total += entry.module_name.size();
    }
    EXPECT_LE(total, pe_text_limit(b));
    EXPECT_TRUE(any_contains((*img)->parse_warnings(), "PE bound import names exceed the text limit"));
}

TEST(MalformedInputsMatrix, HostilePeSectionsSharingOneLongNameAndOneRange) {
    constexpr std::uint16_t kSections = 90u;
    constexpr std::uint32_t kHeaders = 0x1200u;
    constexpr std::uint32_t kRangeBytes = 512u * 1024u;
    constexpr std::uint32_t kNameBytes = 60'000u;
    const std::uint32_t symbol_table = kHeaders + kRangeBytes;
    auto b = make_baseline_pe64();
    b.resize(symbol_table + 4u + kNameBytes + 1u, 0u);
    write_u16_le(b, 0x86u, kSections);
    write_u32_le(b, 0x8Cu, symbol_table); // no symbols, so the string table starts here
    write_u32_le(b, 0x98u + 56u, 0x1000u + kSections * kRangeBytes);
    write_u32_le(b, 0x98u + 60u, kHeaders);
    write_u32_le(b, symbol_table, 4u + kNameBytes + 1u);
    std::fill_n(b.begin() + symbol_table + 4, kNameBytes, std::uint8_t{'n'});
    for (std::uint32_t i = 0u; i < kSections; ++i) {
        const std::size_t sh = 0x98u + 0xF0u + i * 40u;
        std::fill_n(b.begin() + static_cast<std::ptrdiff_t>(sh), 40, std::uint8_t{0});
        b[sh] = '/';
        b[sh + 1u] = '4';
        write_u32_le(b, sh + 8u, kRangeBytes);
        write_u32_le(b, sh + 12u, 0x1000u + i * kRangeBytes);
        write_u32_le(b, sh + 16u, kRangeBytes);
        write_u32_le(b, sh + 20u, kHeaders);
        write_u32_le(b, sh + 36u, 0x40000040u);
    }

    const auto img = peelf::parse_image(b);
    ASSERT_TRUE(img.has_value()) << img.error().message;
    ASSERT_EQ((*img)->sections().size(), kSections);
    EXPECT_EQ((*img)->sections().front().name.size(), kNameBytes);
    std::uint64_t total = 0u;
    for (const auto& section : (*img)->sections()) {
        total += section.name.size();
    }
    EXPECT_LE(total, pe_text_limit(b));
    EXPECT_TRUE(any_contains((*img)->parse_warnings(), "PE section names exceed the text limit"));

    const auto report = peelf::recover_rtti_and_vtables(**img);
    EXPECT_TRUE(any_contains(report.warnings, "RTTI scan stopped reading sections"));
}

TEST(MalformedInputsMatrix, HostileElfHashSectionsSharingOneRange) {
    constexpr std::uint32_t kTableBytes = 65'536u;
    for (const std::uint32_t type : {5u /*SHT_HASH*/, 0x6FFFFFF6u /*SHT_GNU_HASH*/}) {
        SCOPED_TRACE(type);
        const auto build = [&](std::uint16_t tables) {
            auto b = make_baseline_elf64_le();
            const std::size_t table = b.size();
            b.resize(table + kTableBytes, 0u);
            write_u32_le(b, table, 1u);                                                    // nbucket
            write_u32_le(b, table + 4u, type == 5u ? (kTableBytes - 12u) / 4u : 1u);       // nchain
            const std::size_t headers = b.size();
            b.resize(headers + (3u + std::size_t{tables}) * 64u, 0u);
            std::copy_n(b.begin() + 0x300, 3 * 64, b.begin() + static_cast<std::ptrdiff_t>(headers));
            write_u64_le(b, 40u, headers);
            write_u16_le(b, 60u, static_cast<std::uint16_t>(3u + tables));
            for (std::size_t i = 0u; i < tables; ++i) {
                const std::size_t sh = headers + (3u + i) * 64u;
                write_u32_le(b, sh + 4u, type);
                write_u64_le(b, sh + 24u, table);
                write_u64_le(b, sh + 32u, kTableBytes);
            }
            return b;
        };
        const auto kept_bytes = [](const peelf::IBinaryImage& img) {
            std::uint64_t total = 0u;
            for (const auto& t : img.elf_sysv_hash_tables()) {
                total += (t.buckets.size() + t.chains.size()) * 4u;
            }
            for (const auto& t : img.elf_gnu_hash_tables()) {
                total += t.bloom.size() * 8u + (t.buckets.size() + t.chains.size()) * 4u;
            }
            return total;
        };

        const auto one = peelf::parse_image(build(1u));
        ASSERT_TRUE(one.has_value()) << one.error().message;
        EXPECT_GT(kept_bytes(**one), kTableBytes - 64u);
        EXPECT_FALSE(any_contains((*one)->parse_warnings(), "hash tables overlap"));

        const auto bytes = build(2000u);
        const auto many = peelf::parse_image(bytes);
        ASSERT_TRUE(many.has_value()) << many.error().message;
        EXPECT_GT(kept_bytes(**many), 0u);
        EXPECT_LE(kept_bytes(**many), bytes.size());
        EXPECT_TRUE(any_contains((*many)->parse_warnings(), "ELF hash tables overlap"));
    }
}

namespace {

struct CoreSegment {
    std::uint32_t type;
    std::uint64_t vaddr;
};

// An ELF64 core whose PT_NOTE headers all cover the same note bytes.
[[nodiscard]] std::vector<std::uint8_t> make_core(std::span<const CoreSegment> segments,
                                                  std::span<const std::uint8_t> notes) {
    std::vector<std::uint8_t> b = make_baseline_elf64_le();
    b.resize(64u);
    write_u16_le(b, 16u, 4u); // ET_CORE
    write_u64_le(b, 24u, 0u);
    write_u64_le(b, 40u, 0u);
    write_u16_le(b, 56u, static_cast<std::uint16_t>(segments.size()));
    write_u16_le(b, 60u, 0u);
    write_u16_le(b, 62u, 0u);
    const std::uint64_t notes_offset = 64u + segments.size() * 56u;
    for (const CoreSegment& seg : segments) {
        const bool note = seg.type == 4u;
        append_u32_le(b, seg.type);
        append_u32_le(b, 4u);
        append_u64_le(b, notes_offset);
        append_u64_le(b, seg.vaddr);
        append_u64_le(b, 0u);
        append_u64_le(b, note ? notes.size() : 0u);
        append_u64_le(b, note ? notes.size() : 0x1000u);
        append_u64_le(b, note ? 4u : 0x1000u);
    }
    b.insert(b.end(), notes.begin(), notes.end());
    return b;
}

void append_core_note(std::vector<std::uint8_t>& notes, std::uint32_t type, std::span<const std::uint8_t> desc) {
    append_u32_le(notes, 5u);
    append_u32_le(notes, static_cast<std::uint32_t>(desc.size()));
    append_u32_le(notes, type);
    notes.insert(notes.end(), {'C', 'O', 'R', 'E', 0u, 0u, 0u, 0u});
    notes.insert(notes.end(), desc.begin(), desc.end());
    notes.resize((notes.size() + 3u) / 4u * 4u, 0u);
}

} // namespace

TEST(MalformedInputsMatrix, HostileCoreNoteSegmentsSharingOneRange) {
    constexpr std::size_t kThreads = 100u;
    std::vector<std::uint8_t> notes;
    for (std::uint32_t i = 0u; i < kThreads; ++i) {
        std::vector<std::uint8_t> prstatus(336u, 0u);
        write_u32_le(prstatus, 32u, 1000u + i);
        append_core_note(notes, 1u, prstatus);
    }

    const std::vector<CoreSegment> one(1u, CoreSegment{4u, 0u});
    auto single = peelf::open_crash_dump_bytes(make_core(one, notes), "one.core");
    ASSERT_TRUE(single.has_value()) << single.error().message;
    const auto single_threads = (*single)->threads();
    ASSERT_TRUE(single_threads.has_value());
    EXPECT_EQ(single_threads->size(), kThreads);
    EXPECT_EQ((*single)->threads_status().detail.find("overlap"), std::string::npos);

    const std::vector<CoreSegment> repeated(2000u, CoreSegment{4u, 0u});
    const auto bytes = make_core(repeated, notes);
    auto many = peelf::open_crash_dump_bytes(bytes, "many.core");
    ASSERT_TRUE(many.has_value()) << many.error().message;
    const auto threads = (*many)->threads();
    ASSERT_TRUE(threads.has_value());
    EXPECT_GE(threads->size(), kThreads);
    EXPECT_LE(threads->size() * 336u, bytes.size());
    EXPECT_NE((*many)->threads_status().detail.find("PT_NOTE segments overlap"), std::string::npos);
}

TEST(MalformedInputsMatrix, HostileCoreSegmentsSharingOneMappedPath) {
    constexpr std::size_t kSegments = 3000u;
    constexpr std::size_t kPathBytes = 60'000u;
    constexpr std::uint64_t kBase = 0x10000000u;
    std::vector<std::uint8_t> nt_file;
    append_u64_le(nt_file, 1u);
    append_u64_le(nt_file, 4096u);
    append_u64_le(nt_file, kBase);
    append_u64_le(nt_file, kBase + kSegments * 0x1000u);
    append_u64_le(nt_file, 0u);
    nt_file.insert(nt_file.end(), kPathBytes, std::uint8_t{'f'});
    nt_file.push_back(0u);
    std::vector<std::uint8_t> notes;
    append_core_note(notes, 0x46494C45u, nt_file);

    std::vector<CoreSegment> segments{CoreSegment{4u, 0u}};
    for (std::size_t i = 0u; i < kSegments; ++i) {
        segments.push_back(CoreSegment{1u, kBase + i * 0x1000u});
    }
    const auto bytes = make_core(segments, notes);
    auto core = peelf::open_crash_dump_bytes(bytes, "paths.core");
    ASSERT_TRUE(core.has_value()) << core.error().message;
    const auto regions = (*core)->memory_regions();
    ASSERT_TRUE(regions.has_value());
    ASSERT_EQ(regions->size(), kSegments);
    std::uint64_t total = 0u;
    for (const auto& region : *regions) {
        total += region.pathname.size();
    }
    EXPECT_EQ(regions->front().pathname.size(), kPathBytes);
    EXPECT_LE(total, 64u * 1024u * 1024u + 16u * bytes.size());
    EXPECT_NE((*core)->memory_regions_status().detail.find("Mapped-file names exceed"), std::string::npos);
}

TEST(MalformedInputsMatrix, HostileMinidumpRecordsSharingOneString) {
    constexpr std::uint32_t kRecords = 3000u;
    constexpr std::uint32_t kNameBytes = 60'000u;
    std::vector<std::uint8_t> b;
    append_u32_le(b, 0x504D444Du);
    append_u32_le(b, 0x0000A793u);
    append_u32_le(b, 3u);
    append_u32_le(b, 32u);
    b.resize(32u + 3u * 12u, 0u);
    const auto begin_stream = [&](std::size_t index, std::uint32_t type, std::uint32_t size) {
        write_u32_le(b, 32u + index * 12u, type);
        write_u32_le(b, 32u + index * 12u + 4u, size);
        write_u32_le(b, 32u + index * 12u + 8u, static_cast<std::uint32_t>(b.size()));
    };
    begin_stream(0u, 7u, 56u);
    const std::size_t system_info = b.size();
    b.resize(b.size() + 56u, 0u);
    write_u16_le(b, system_info, 9u); // AMD64

    const auto name_rva = static_cast<std::uint32_t>(b.size());
    append_u32_le(b, kNameBytes);
    for (std::uint32_t i = 0u; i < kNameBytes / 2u; ++i) {
        append_u16_le(b, 'm');
    }
    append_u16_le(b, 0u);

    begin_stream(1u, 4u, 4u + kRecords * 108u);
    append_u32_le(b, kRecords);
    for (std::uint32_t i = 0u; i < kRecords; ++i) {
        const std::size_t module = b.size();
        b.resize(module + 108u, 0u);
        write_u64_le(b, module, 0x10000000ull + i * 0x10000ull);
        write_u32_le(b, module + 8u, 0x1000u);
        write_u32_le(b, module + 20u, name_rva);
    }
    begin_stream(2u, 12u, 16u + kRecords * 32u);
    append_u32_le(b, 16u);
    append_u32_le(b, 32u);
    append_u32_le(b, kRecords);
    append_u32_le(b, 0u);
    for (std::uint32_t i = 0u; i < kRecords; ++i) {
        const std::size_t handle = b.size();
        b.resize(handle + 32u, 0u);
        write_u64_le(b, handle, 4u + i * 4u);
        write_u32_le(b, handle + 8u, name_rva);
        write_u32_le(b, handle + 12u, name_rva);
    }

    auto dump = peelf::open_crash_dump_bytes(b, "shared.dmp");
    ASSERT_TRUE(dump.has_value()) << dump.error().message;
    const auto modules = (*dump)->modules();
    ASSERT_TRUE(modules.has_value());
    ASSERT_FALSE(modules->empty());
    std::uint64_t total = 0u;
    for (const auto& module : *modules) {
        total += module.path.string().size();
    }
    EXPECT_EQ(modules->front().path.string().size(), kNameBytes / 2u);
    EXPECT_LE(total, 64u * 1024u * 1024u + 16u * b.size());
    EXPECT_NE((*dump)->modules_status().detail.find("Minidump records exceed the output limit"),
              std::string::npos);
}
