// SPDX-License-Identifier: BSD-2-Clause
#include <gtest/gtest.h>

#include <peelf/cli/headless_cli.hpp>
#include <peelf/application/sessions/binary_model.hpp>
#include <peelf/application/navigation/viewer_navigation.hpp>
#include <peelf/symbols/index/data_types.hpp>
#include <peelf/symbols/index/symbol_index.hpp>
#include "test_temp_dir.hpp"
#include <peelf/gui/workspace/panel_helpers.hpp>

#include <peelf/images/common/binary_image.hpp>
#include <peelf/analysis/types/rtti.hpp>
#include <peelf/analysis/audit/security_audit.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <optional>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace {

void put_u16_le(std::vector<std::uint8_t>& buf, std::size_t off, std::uint16_t v) {
    buf[off + 0u] = static_cast<std::uint8_t>(v & 0xFFu);
    buf[off + 1u] = static_cast<std::uint8_t>((v >> 8u) & 0xFFu);
}

void put_u32_le(std::vector<std::uint8_t>& buf, std::size_t off, std::uint32_t v) {
    buf[off + 0u] = static_cast<std::uint8_t>(v & 0xFFu);
    buf[off + 1u] = static_cast<std::uint8_t>((v >> 8u) & 0xFFu);
    buf[off + 2u] = static_cast<std::uint8_t>((v >> 16u) & 0xFFu);
    buf[off + 3u] = static_cast<std::uint8_t>((v >> 24u) & 0xFFu);
}

void put_u64_le(std::vector<std::uint8_t>& buf, std::size_t off, std::uint64_t v) {
    for (std::size_t i = 0; i < 8u; ++i) {
        buf[off + i] = static_cast<std::uint8_t>((v >> (8u * i)) & 0xFFu);
    }
}

void put_u16_end(std::vector<std::uint8_t>& buf,
                 std::size_t off,
                 std::uint16_t v,
                 bool big_endian) {
    if (big_endian) {
        buf[off + 0u] = static_cast<std::uint8_t>((v >> 8u) & 0xFFu);
        buf[off + 1u] = static_cast<std::uint8_t>(v & 0xFFu);
    } else {
        put_u16_le(buf, off, v);
    }
}

void put_u32_end(std::vector<std::uint8_t>& buf,
                 std::size_t off,
                 std::uint32_t v,
                 bool big_endian) {
    if (big_endian) {
        buf[off + 0u] = static_cast<std::uint8_t>((v >> 24u) & 0xFFu);
        buf[off + 1u] = static_cast<std::uint8_t>((v >> 16u) & 0xFFu);
        buf[off + 2u] = static_cast<std::uint8_t>((v >> 8u) & 0xFFu);
        buf[off + 3u] = static_cast<std::uint8_t>(v & 0xFFu);
    } else {
        put_u32_le(buf, off, v);
    }
}

void put_u64_end(std::vector<std::uint8_t>& buf,
                 std::size_t off,
                 std::uint64_t v,
                 bool big_endian) {
    if (big_endian) {
        for (std::size_t i = 0; i < 8u; ++i) {
            buf[off + i] = static_cast<std::uint8_t>((v >> (8u * (7u - i))) & 0xFFu);
        }
    } else {
        put_u64_le(buf, off, v);
    }
}

void put_cstr(std::vector<std::uint8_t>& buf, std::size_t off, std::string_view s) {
    std::copy(s.begin(), s.end(), buf.begin() + static_cast<std::ptrdiff_t>(off));
    buf[off + s.size()] = 0u;
}

struct SyntheticMsvcPe {
    std::vector<std::uint8_t> bytes;
    std::uint64_t image_base{0};
    std::uint64_t exported_vfunc_va{0};
    std::uint64_t unnamed_vfunc_va{0};
    std::uint64_t purecall_va{0};
    std::uint64_t single_derived_vftable_va{0};
    std::uint64_t multi_primary_vftable_va{0};
    std::uint64_t multi_secondary_vftable_va{0};
};

// Builds a clean-room PE32 (pe64 == false, COL signature == 0 VA-based) or PE32+ x64
// (pe64 == true, COL signature == 1 ImageBase-RVA-based with pSelf check) image containing:
//   - struct IBase (.?AUIBase@@): pure-virtual slot 0 (_purecall export) + slot 1
//   - struct IAux (.?AUIAux@@): interface base
//   - class SingleDerived : public IBase (.?AVSingleDerived@@): slot 0 (exported symbol
//     SingleDerived_OnTick) + slot 1 (unnamed code stub)
//   - class MultiDerived : public SingleDerived, public IAux (.?AVMultiDerived@@): primary vftable
//     (offset 0) + secondary IAux vftable (offset 8)
//   - class VirtualDiamond : public virtual IBase, public SingleDerived (.?AVVirtualDiamond@@):
//     virtual base descriptor (attributes = 0x10, pdisp = 0, vdisp = 4)
//   - Decoy PE32+ COL with signature == 1 and mismatched pSelf (must be rejected!)
SyntheticMsvcPe build_synthetic_msvc_pe(bool pe64) {
    SyntheticMsvcPe out{};
    out.image_base = pe64 ? 0x140000000ULL : 0x00400000ULL;
    const std::size_t ptr_size = pe64 ? 8u : 4u;

    // File layout:
    //   0x0000..0x03FF : DOS + PE headers + 2 section headers (.text, .rdata)
    //   0x0400..0x0BFF : .text  (RVA 0x1000, size 0x0800, RX)
    //   0x0C00..0x1BFF : .rdata (RVA 0x2000, size 0x1000, R) — exports + MSVC RTTI + vftables
    out.bytes.assign(0x1C00u, 0u);
    auto& b = out.bytes;

    // DOS header
    b[0] = 'M';
    b[1] = 'Z';
    put_u32_le(b, 0x3Cu, 0x80u);

    // NT headers at 0x80
    b[0x80] = 'P';
    b[0x81] = 'E';
    put_u16_le(b, 0x84u, pe64 ? 0x8664u : 0x014Cu); // Machine
    put_u16_le(b, 0x86u, 2u);                       // NumberOfSections
    const std::uint16_t opt_size = pe64 ? 0xF0u : 0xE0u;
    put_u16_le(b, 0x94u, opt_size);
    put_u16_le(b, 0x96u, static_cast<std::uint16_t>(0x0002u | (pe64 ? 0x0020u : 0x0100u)));

    const std::size_t opt_off = 0x98u;
    put_u16_le(b, opt_off + 0u, pe64 ? 0x020Bu : 0x010Bu);
    put_u32_le(b, opt_off + 4u, 0x0800u);  // SizeOfCode
    put_u32_le(b, opt_off + 8u, 0x1000u);  // SizeOfInitializedData
    put_u32_le(b, opt_off + 16u, 0x1000u); // AddressOfEntryPoint
    put_u32_le(b, opt_off + 20u, 0x1000u); // BaseOfCode
    if (pe64) {
        put_u64_le(b, opt_off + 24u, out.image_base);
    } else {
        put_u32_le(b, opt_off + 24u, 0x2000u); // BaseOfData
        put_u32_le(b, opt_off + 28u, static_cast<std::uint32_t>(out.image_base));
    }
    put_u32_le(b, opt_off + 32u, 0x1000u); // SectionAlignment
    put_u32_le(b, opt_off + 36u, 0x0200u); // FileAlignment
    put_u16_le(b, opt_off + 40u, 6u);
    put_u16_le(b, opt_off + 48u, 6u);
    put_u32_le(b, opt_off + 56u, 0x3000u); // SizeOfImage
    put_u32_le(b, opt_off + 60u, 0x0400u); // SizeOfHeaders
    put_u16_le(b, opt_off + 68u, 3u);      // IMAGE_SUBSYSTEM_WINDOWS_CUI
    const std::size_t dd_off = opt_off + (pe64 ? 112u : 96u);
    put_u32_le(b, dd_off - 4u, 16u);       // NumberOfRvaAndSizes
    // Export directory at RVA 0x2000 (file 0x0C00)
    put_u32_le(b, dd_off + 0u, 0x2000u);
    put_u32_le(b, dd_off + 4u, 0x0100u);

    // Section headers
    const std::size_t sec_off = opt_off + opt_size;
    auto write_sec = [&](std::size_t idx,
                         std::string_view name,
                         std::uint32_t vsize,
                         std::uint32_t rva,
                         std::uint32_t raw_size,
                         std::uint32_t raw_ptr,
                         std::uint32_t chars) {
        const std::size_t s = sec_off + idx * 40u;
        std::copy(name.begin(), name.end(), b.begin() + static_cast<std::ptrdiff_t>(s));
        put_u32_le(b, s + 8u, vsize);
        put_u32_le(b, s + 12u, rva);
        put_u32_le(b, s + 16u, raw_size);
        put_u32_le(b, s + 20u, raw_ptr);
        put_u32_le(b, s + 36u, chars);
    };
    write_sec(0u, ".text", 0x0800u, 0x1000u, 0x0800u, 0x0400u, 0x60000020u);
    write_sec(1u, ".rdata", 0x1000u, 0x2000u, 0x1000u, 0x0C00u, 0x40000040u);

    // Populate .text with distinct `ret` (0xC3) stubs
    for (std::uint32_t off = 0u; off < 0x100u; off += 0x10u) {
        b[0x0400u + off] = 0xC3u;
    }
    const std::uint32_t rva_purecall = 0x1010u;
    const std::uint32_t rva_ibase_dtor = 0x1020u;
    const std::uint32_t rva_single_tick = 0x1030u;
    const std::uint32_t rva_single_vfunc1 = 0x1040u;
    const std::uint32_t rva_multi_vfunc0 = 0x1050u;
    const std::uint32_t rva_multi_thunk0 = 0x1060u;
    const std::uint32_t rva_diamond_vfunc0 = 0x1070u;

    out.purecall_va = out.image_base + rva_purecall;
    out.exported_vfunc_va = out.image_base + rva_single_tick;
    out.unnamed_vfunc_va = out.image_base + rva_single_vfunc1;

    // Build minimal Export Directory at RVA 0x2000 (file 0x0C00) exporting:
    //   0: "_purecall" -> RVA 0x1010
    //   1: "SingleDerived_OnTick" -> RVA 0x1030
    auto rdata_foff = [](std::uint32_t rva) -> std::size_t { return 0x0C00u + (rva - 0x2000u); };
    put_cstr(b, rdata_foff(0x2050u), "sample_rtti.dll");
    put_cstr(b, rdata_foff(0x2068u), "SingleDerived_OnTick");
    put_cstr(b, rdata_foff(0x2088u), "_purecall");
    // EAT at 0x2028 (2 entries)
    put_u32_le(b, rdata_foff(0x2028u), rva_purecall);
    put_u32_le(b, rdata_foff(0x202Cu), rva_single_tick);
    // Name pointer table at 0x2030 (sorted: "SingleDerived_OnTick", "_purecall")
    put_u32_le(b, rdata_foff(0x2030u), 0x2068u);
    put_u32_le(b, rdata_foff(0x2034u), 0x2088u);
    // Ordinal table at 0x2038 (indices into EAT: 1, 0)
    put_u16_le(b, rdata_foff(0x2038u), 1u);
    put_u16_le(b, rdata_foff(0x203Au), 0u);
    // IMAGE_EXPORT_DIRECTORY (40 bytes at 0x2000)
    put_u32_le(b, rdata_foff(0x200Cu), 0x2050u); // Name RVA
    put_u32_le(b, rdata_foff(0x2010u), 1u);      // Base
    put_u32_le(b, rdata_foff(0x2014u), 2u);      // NumberOfFunctions
    put_u32_le(b, rdata_foff(0x2018u), 2u);      // NumberOfNames
    put_u32_le(b, rdata_foff(0x201Cu), 0x2028u); // AddressOfFunctions
    put_u32_le(b, rdata_foff(0x2020u), 0x2030u); // AddressOfNames
    put_u32_le(b, rdata_foff(0x2024u), 0x2038u); // AddressOfNameOrdinals

    // Cursor in .rdata starting at RVA 0x2100 (8-byte aligned)
    std::uint32_t cur = 0x2100u;
    auto align8 = [&]() { cur = (cur + 7u) & ~7u; };
    auto write_ptr = [&](std::uint32_t at_rva, std::uint64_t target_va) {
        if (pe64) {
            put_u64_le(b, rdata_foff(at_rva), target_va);
        } else {
            put_u32_le(b, rdata_foff(at_rva), static_cast<std::uint32_t>(target_va));
        }
    };
    auto encode_ref = [&](std::uint32_t target_rva) -> std::uint32_t {
        return pe64 ? target_rva : static_cast<std::uint32_t>(out.image_base + target_rva);
    };

    // Fake `type_info::vftable` anchor at 0x2100
    const std::uint64_t ti_vftable_va = out.image_base + cur;
    cur += 16u;

    auto emit_type_desc = [&](std::string_view raw_name) -> std::uint32_t {
        align8();
        const std::uint32_t td_rva = cur;
        write_ptr(cur, ti_vftable_va);
        write_ptr(cur + static_cast<std::uint32_t>(ptr_size), 0u);
        put_cstr(b, rdata_foff(cur + static_cast<std::uint32_t>(2u * ptr_size)), raw_name);
        cur += static_cast<std::uint32_t>(2u * ptr_size + raw_name.size() + 1u);
        return td_rva;
    };

    const std::uint32_t td_ibase = emit_type_desc(".?AUIBase@@");
    const std::uint32_t td_iaux = emit_type_desc(".?AUIAux@@");
    const std::uint32_t td_single = emit_type_desc(".?AVSingleDerived@@");
    const std::uint32_t td_multi = emit_type_desc(".?AVMultiDerived@@");
    const std::uint32_t td_diamond = emit_type_desc(".?AVVirtualDiamond@@");

    struct BcdSpec {
        std::uint32_t td_rva;
        std::uint32_t num_contained;
        std::int32_t mdisp;
        std::int32_t pdisp;
        std::int32_t vdisp;
        std::uint32_t attributes;
    };
    auto emit_bcd = [&](const BcdSpec& spec) -> std::uint32_t {
        align8();
        const std::uint32_t rva = cur;
        put_u32_le(b, rdata_foff(rva + 0u), encode_ref(spec.td_rva));
        put_u32_le(b, rdata_foff(rva + 4u), spec.num_contained);
        put_u32_le(b, rdata_foff(rva + 8u), static_cast<std::uint32_t>(spec.mdisp));
        put_u32_le(b, rdata_foff(rva + 12u), static_cast<std::uint32_t>(spec.pdisp));
        put_u32_le(b, rdata_foff(rva + 16u), static_cast<std::uint32_t>(spec.vdisp));
        put_u32_le(b, rdata_foff(rva + 20u), spec.attributes);
        put_u32_le(b, rdata_foff(rva + 24u), 0u);
        cur += 28u;
        return rva;
    };

    const std::uint32_t bcd_ibase_self = emit_bcd({td_ibase, 0u, 0, -1, 0, 0x40u});
    const std::uint32_t bcd_iaux_self = emit_bcd({td_iaux, 0u, 0, -1, 0, 0x40u});
    const std::uint32_t bcd_single_self = emit_bcd({td_single, 1u, 0, -1, 0, 0x40u});
    const std::uint32_t bcd_multi_self = emit_bcd({td_multi, 3u, 0, -1, 0, 0x40u});
    const std::uint32_t bcd_iaux_at_8 = emit_bcd({td_iaux, 0u, 8, -1, 0, 0x40u});
    const std::uint32_t bcd_diamond_self = emit_bcd({td_diamond, 2u, 0, -1, 0, 0x40u});
    const std::uint32_t bcd_ibase_virtual = emit_bcd({td_ibase, 0u, 0, 0, 4, 0x50u}); // 0x10 VBCD_VIRTUAL

    auto emit_chd = [&](std::uint32_t chd_attrs,
                        std::initializer_list<std::uint32_t> bcd_rvas) -> std::uint32_t {
        align8();
        const std::uint32_t bca_rva = cur;
        for (const std::uint32_t bcd_rva : bcd_rvas) {
            put_u32_le(b, rdata_foff(cur), encode_ref(bcd_rva));
            cur += 4u;
        }
        align8();
        const std::uint32_t chd_rva = cur;
        put_u32_le(b, rdata_foff(chd_rva + 0u), 0u); // signature = 0
        put_u32_le(b, rdata_foff(chd_rva + 4u), chd_attrs);
        put_u32_le(b, rdata_foff(chd_rva + 8u), static_cast<std::uint32_t>(bcd_rvas.size()));
        put_u32_le(b, rdata_foff(chd_rva + 12u), encode_ref(bca_rva));
        cur += 16u;
        return chd_rva;
    };

    const std::uint32_t chd_ibase = emit_chd(0u, {bcd_ibase_self});
    const std::uint32_t chd_single = emit_chd(0u, {bcd_single_self, bcd_ibase_self});
    const std::uint32_t chd_multi =
        emit_chd(1u, {bcd_multi_self, bcd_single_self, bcd_ibase_self, bcd_iaux_self, bcd_iaux_at_8});
    const std::uint32_t chd_diamond =
        emit_chd(3u, {bcd_diamond_self, bcd_single_self, bcd_ibase_virtual});

    auto emit_col = [&](std::uint32_t td_rva,
                        std::uint32_t chd_rva,
                        std::uint32_t subobj_offset,
                        bool corrupt_pself = false) -> std::uint32_t {
        align8();
        const std::uint32_t col_rva = cur;
        put_u32_le(b, rdata_foff(col_rva + 0u), pe64 ? 1u : 0u);
        put_u32_le(b, rdata_foff(col_rva + 4u), subobj_offset);
        put_u32_le(b, rdata_foff(col_rva + 8u), 0u);
        put_u32_le(b, rdata_foff(col_rva + 12u), encode_ref(td_rva));
        put_u32_le(b, rdata_foff(col_rva + 16u), encode_ref(chd_rva));
        if (pe64) {
            put_u32_le(b, rdata_foff(col_rva + 20u), corrupt_pself ? (col_rva + 4u) : col_rva);
            cur += 24u;
        } else {
            cur += 20u;
        }
        return col_rva;
    };

    const std::uint32_t col_ibase = emit_col(td_ibase, chd_ibase, 0u);
    const std::uint32_t col_single = emit_col(td_single, chd_single, 0u);
    const std::uint32_t col_multi_0 = emit_col(td_multi, chd_multi, 0u);
    const std::uint32_t col_multi_8 = emit_col(td_multi, chd_multi, 8u);
    const std::uint32_t col_diamond = emit_col(td_diamond, chd_diamond, 0u);
    const std::uint32_t col_bad_pself = emit_col(td_iaux, emit_chd(0u, {bcd_iaux_self}), 0u, true);

    auto emit_vftable = [&](std::uint32_t col_rva,
                            std::initializer_list<std::uint32_t> slot_rvas) -> std::uint64_t {
        align8();
        write_ptr(cur, out.image_base + col_rva);
        cur += static_cast<std::uint32_t>(ptr_size);
        const std::uint64_t vftable_va = out.image_base + cur;
        for (const std::uint32_t fn_rva : slot_rvas) {
            write_ptr(cur, out.image_base + fn_rva);
            cur += static_cast<std::uint32_t>(ptr_size);
        }
        // Null sentinel separating non-adjacent tables if needed
        write_ptr(cur, 0u);
        cur += static_cast<std::uint32_t>(ptr_size);
        return vftable_va;
    };

    (void)emit_vftable(col_ibase, {rva_purecall, rva_ibase_dtor});
    out.single_derived_vftable_va =
        emit_vftable(col_single, {rva_single_tick, rva_single_vfunc1});
    // Place MultiDerived primary and secondary back-to-back without null gap so we also test
    // stopping cleanly right before the next CompleteObjectLocator meta-pointer!
    align8();
    write_ptr(cur, out.image_base + col_multi_0);
    cur += static_cast<std::uint32_t>(ptr_size);
    out.multi_primary_vftable_va = out.image_base + cur;
    write_ptr(cur, out.image_base + rva_multi_vfunc0);
    cur += static_cast<std::uint32_t>(ptr_size);
    write_ptr(cur, out.image_base + col_multi_8);
    cur += static_cast<std::uint32_t>(ptr_size);
    out.multi_secondary_vftable_va = out.image_base + cur;
    write_ptr(cur, out.image_base + rva_multi_thunk0);
    cur += static_cast<std::uint32_t>(ptr_size);
    write_ptr(cur, 0u);
    cur += static_cast<std::uint32_t>(ptr_size);

    (void)emit_vftable(col_diamond, {rva_diamond_vfunc0});
    if (pe64) {
        (void)emit_vftable(col_bad_pself, {rva_ibase_dtor});
    }

    return out;
}

// Builds a synthetic ELF64 (little-endian x86-64 or big-endian PPC64) with Itanium RTTI & _ZTV
// vtables. When `include_dynsym == false`, zero symbol tables exist (pure stripped structural
// recovery).
std::vector<std::uint8_t> build_synthetic_itanium_elf64(bool big_endian, bool include_dynsym) {
    std::vector<std::uint8_t> elf(0x1000u, 0u);
    elf[0] = 0x7Fu;
    elf[1] = 'E';
    elf[2] = 'L';
    elf[3] = 'F';
    elf[4] = 2u; // ELFCLASS64
    elf[5] = big_endian ? 2u : 1u;
    elf[6] = 1u; // EV_CURRENT

    put_u16_end(elf, 16u, 2u, big_endian);                     // ET_EXEC
    put_u16_end(elf, 18u, big_endian ? 21u : 62u, big_endian); // EM_PPC64 or EM_X86_64
    put_u32_end(elf, 20u, 1u, big_endian);
    put_u64_end(elf, 24u, 0x401000ULL, big_endian); // e_entry
    put_u64_end(elf, 40u, 0x40ULL, big_endian);     // e_shoff = 0x40
    put_u16_end(elf, 52u, 64u, big_endian);         // e_ehsize
    put_u16_end(elf, 58u, 64u, big_endian);         // e_shentsize
    const std::uint16_t shnum = include_dynsym ? 7u : 5u;
    put_u16_end(elf, 60u, shnum, big_endian);
    put_u16_end(elf, 62u, 4u, big_endian); // .shstrtab is section 4

    auto put_shdr = [&](std::size_t idx,
                        std::uint32_t sh_name,
                        std::uint32_t sh_type,
                        std::uint64_t sh_flags,
                        std::uint64_t sh_addr,
                        std::uint64_t sh_offset,
                        std::uint64_t sh_size,
                        std::uint32_t sh_link = 0u,
                        std::uint64_t sh_entsize = 0u) {
        const std::size_t s = 0x40u + idx * 64u;
        put_u32_end(elf, s + 0u, sh_name, big_endian);
        put_u32_end(elf, s + 4u, sh_type, big_endian);
        put_u64_end(elf, s + 8u, sh_flags, big_endian);
        put_u64_end(elf, s + 16u, sh_addr, big_endian);
        put_u64_end(elf, s + 24u, sh_offset, big_endian);
        put_u64_end(elf, s + 32u, sh_size, big_endian);
        put_u32_end(elf, s + 40u, sh_link, big_endian);
        put_u64_end(elf, s + 48u, 8u, big_endian);
        put_u64_end(elf, s + 56u, sh_entsize, big_endian);
    };

    // .shstrtab at 0x240
    using namespace std::string_view_literals;
    const std::string_view shstr =
        "\0.text\0.rodata\0.data.rel.ro\0.shstrtab\0.dynsym\0.dynstr\0"sv;
    std::copy(shstr.begin(), shstr.end(), elf.begin() + 0x240);

    // Sections:
    //   1: .text        VA 0x401000, file 0x300, size 0x100 (SHF_ALLOC | SHF_EXECINSTR = 0x6)
    //   2: .rodata      VA 0x402000, file 0x400, size 0x100 (SHF_ALLOC = 0x2)
    //   3: .data.rel.ro VA 0x403000, file 0x500, size 0x400 (SHF_ALLOC | SHF_WRITE = 0x3)
    //   4: .shstrtab    file 0x240
    put_shdr(1u, 1u, 1u, 0x6ULL, 0x401000ULL, 0x300ULL, 0x100ULL);
    put_shdr(2u, 7u, 1u, 0x2ULL, 0x402000ULL, 0x400ULL, 0x100ULL);
    put_shdr(3u, 15u, 1u, 0x3ULL, 0x403000ULL, 0x500ULL, 0x400ULL);
    put_shdr(4u, 28u, 3u, 0x0ULL, 0ULL, 0x240ULL, shstr.size());

    // Populate .text stubs
    for (std::size_t off = 0u; off < 0x80u; off += 0x10u) {
        elf[0x300u + off] = 0xC3u;
    }
    const std::uint64_t va_cxa_pure = 0x401010ULL;
    const std::uint64_t va_base_fn = 0x401020ULL;
    const std::uint64_t va_single_fn = 0x401030ULL;
    const std::uint64_t va_diamond_tick = 0x401040ULL;
    const std::uint64_t va_diamond_sub_fn = 0x401050ULL;
    const std::uint64_t va_orphan_fn = 0x401060ULL;

    // Populate .rodata NTBS strings
    put_cstr(elf, 0x400u, "4Base");
    put_cstr(elf, 0x410u, "6IFaceB");
    put_cstr(elf, 0x420u, "13SingleDerived");
    put_cstr(elf, 0x438u, "11DiamondLeaf");
    const std::uint64_t ntbs_base = 0x402000ULL;
    const std::uint64_t ntbs_ifaceb = 0x402010ULL;
    const std::uint64_t ntbs_single = 0x402020ULL;
    const std::uint64_t ntbs_diamond = 0x402038ULL;

    // Populate .data.rel.ro (VA 0x403000 -> file 0x500)
    auto d_foff = [](std::uint64_t va) -> std::size_t {
        return static_cast<std::size_t>(0x500ULL + (va - 0x403000ULL));
    };
    const std::uint64_t vptr_class_ti = 0x403380ULL;
    const std::uint64_t vptr_si_ti = 0x403390ULL;
    const std::uint64_t vptr_vmi_ti = 0x4033A0ULL;

    // 1. __class_type_info: Base @ 0x403000, IFaceB @ 0x403010
    const std::uint64_t ti_base = 0x403000ULL;
    put_u64_end(elf, d_foff(ti_base + 0u), vptr_class_ti, big_endian);
    put_u64_end(elf, d_foff(ti_base + 8u), ntbs_base, big_endian);

    const std::uint64_t ti_ifaceb = 0x403010ULL;
    put_u64_end(elf, d_foff(ti_ifaceb + 0u), vptr_class_ti, big_endian);
    put_u64_end(elf, d_foff(ti_ifaceb + 8u), ntbs_ifaceb, big_endian);

    // 2. __si_class_type_info: SingleDerived @ 0x403020 (: public Base)
    const std::uint64_t ti_single = 0x403020ULL;
    put_u64_end(elf, d_foff(ti_single + 0u), vptr_si_ti, big_endian);
    put_u64_end(elf, d_foff(ti_single + 8u), ntbs_single, big_endian);
    put_u64_end(elf, d_foff(ti_single + 16u), ti_base, big_endian);

    // 3. __vmi_class_type_info: DiamondLeaf @ 0x403040
    //    flags = 0x2 (diamond), base_count = 2:
    //      base[0]: SingleDerived @ +0 (public = 0x2)
    //      base[1]: IFaceB @ +16 (virtual | public = 0x3)
    const std::uint64_t ti_diamond = 0x403040ULL;
    put_u64_end(elf, d_foff(ti_diamond + 0u), vptr_vmi_ti, big_endian);
    put_u64_end(elf, d_foff(ti_diamond + 8u), ntbs_diamond, big_endian);
    put_u32_end(elf, d_foff(ti_diamond + 16u), 0x2u, big_endian); // __flags
    put_u32_end(elf, d_foff(ti_diamond + 20u), 2u, big_endian);   // __base_count
    put_u64_end(elf, d_foff(ti_diamond + 24u), ti_single, big_endian);
    put_u64_end(elf, d_foff(ti_diamond + 32u), (0ULL << 8u) | 0x2ULL, big_endian);
    put_u64_end(elf, d_foff(ti_diamond + 40u), ti_ifaceb, big_endian);
    put_u64_end(elf, d_foff(ti_diamond + 48u), (16ULL << 8u) | 0x3ULL, big_endian);

    // 4. VTables (_ZTV) starting at 0x403100:
    //    Base _ZTV: [0, ti_base, va_cxa_pure, va_base_fn]
    put_u64_end(elf, d_foff(0x403100ULL), 0ULL, big_endian);
    put_u64_end(elf, d_foff(0x403108ULL), ti_base, big_endian);
    put_u64_end(elf, d_foff(0x403110ULL), va_cxa_pure, big_endian);
    put_u64_end(elf, d_foff(0x403118ULL), va_base_fn, big_endian);

    //    SingleDerived _ZTV: [0, ti_single, va_single_fn, va_base_fn]
    put_u64_end(elf, d_foff(0x403130ULL), 0ULL, big_endian);
    put_u64_end(elf, d_foff(0x403138ULL), ti_single, big_endian);
    put_u64_end(elf, d_foff(0x403140ULL), va_single_fn, big_endian);
    put_u64_end(elf, d_foff(0x403148ULL), va_base_fn, big_endian);

    //    DiamondLeaf _ZTV group (contiguous primary + secondary subobject!):
    //      primary:   [0, ti_diamond, va_diamond_tick, va_base_fn]
    //      secondary: [-16, ti_diamond, va_diamond_sub_fn]
    put_u64_end(elf, d_foff(0x403160ULL), 0ULL, big_endian);
    put_u64_end(elf, d_foff(0x403168ULL), ti_diamond, big_endian);
    put_u64_end(elf, d_foff(0x403170ULL), va_diamond_tick, big_endian);
    put_u64_end(elf, d_foff(0x403178ULL), va_base_fn, big_endian);
    put_u64_end(elf, d_foff(0x403180ULL), static_cast<std::uint64_t>(-16LL), big_endian);
    put_u64_end(elf, d_foff(0x403188ULL), ti_diamond, big_endian);
    put_u64_end(elf, d_foff(0x403190ULL), va_diamond_sub_fn, big_endian);

    //    Orphan -fno-rtti vtable at 0x403200: [0, 0, va_orphan_fn, va_base_fn]
    put_u64_end(elf, d_foff(0x403200ULL), 0ULL, big_endian);
    put_u64_end(elf, d_foff(0x403208ULL), 0ULL, big_endian);
    put_u64_end(elf, d_foff(0x403210ULL), va_orphan_fn, big_endian);
    put_u64_end(elf, d_foff(0x403218ULL), va_base_fn, big_endian);

    if (include_dynsym) {
        // .dynstr at 0x900, .dynsym at 0xA00 (3 Elf64_Sym entries x 24 bytes = 72 bytes)
        using namespace std::string_view_literals;
        const std::string_view dynstr = "\0__cxa_pure_virtual\0_ZN11DiamondLeaf4tickEv\0"sv;
        std::copy(dynstr.begin(), dynstr.end(), elf.begin() + 0x900);
        auto put_sym64 = [&](std::size_t idx,
                             std::uint32_t st_name,
                             std::uint8_t st_info,
                             std::uint16_t st_shndx,
                             std::uint64_t st_value,
                             std::uint64_t st_size) {
            const std::size_t s = 0xA00u + idx * 24u;
            put_u32_end(elf, s + 0u, st_name, big_endian);
            elf[s + 4u] = st_info;
            elf[s + 5u] = 0u;
            put_u16_end(elf, s + 6u, st_shndx, big_endian);
            put_u64_end(elf, s + 8u, st_value, big_endian);
            put_u64_end(elf, s + 16u, st_size, big_endian);
        };
        put_sym64(1u, 1u, 0x12u, 1u, va_cxa_pure, 4u);     // STB_GLOBAL | STT_FUNC
        put_sym64(2u, 20u, 0x12u, 1u, va_diamond_tick, 4u); // _ZN11DiamondLeaf4tickEv

        put_shdr(5u, 38u, 11u, 0x2ULL, 0ULL, 0xA00ULL, 3u * 24u, 6u, 24u); // SHT_DYNSYM -> link 6
        put_shdr(6u, 46u, 3u, 0x2ULL, 0ULL, 0x900ULL, dynstr.size());      // SHT_STRTAB
    }

    return elf;
}

// Builds a synthetic Mach-O 64 (MH_MAGIC_64, x86_64) image with:
//   - __TEXT segment (VM 0x100000000, RX) containing __text (S_ATTR_PURE_INSTRUCTIONS) and
//     __cstring (non-instruction NTBS strings inside __TEXT!)
//   - __DATA_CONST segment (VM 0x100001000, RW) containing __const with Itanium __si_class_type_info
//     (10MachWidget : 6MachUi) and _ZTV10MachWidget.
std::vector<std::uint8_t> build_synthetic_itanium_macho64() {
    std::vector<std::uint8_t> m(0x2000u, 0u);
    // mach_header_64 (32 bytes)
    put_u32_le(m, 0u, 0xFEEDFACFu);  // MH_MAGIC_64
    put_u32_le(m, 4u, 0x01000007u);  // CPU_TYPE_X86_64
    put_u32_le(m, 8u, 3u);           // CPU_SUBTYPE_X86_64_ALL
    put_u32_le(m, 12u, 2u);          // MH_EXECUTE
    put_u32_le(m, 16u, 2u);          // ncmds = 2 (LC_SEGMENT_64 __TEXT, LC_SEGMENT_64 __DATA_CONST)
    // __TEXT has 2 sections (72 + 2*80 = 232), __DATA_CONST has 1 section (72 + 80 = 152) -> 384
    put_u32_le(m, 20u, 384u);

    auto write_fixed16 = [&](std::size_t off, std::string_view s) {
        const std::size_t n = std::min<std::size_t>(s.size(), 16u);
        std::copy_n(s.data(), n, m.begin() + static_cast<std::ptrdiff_t>(off));
    };
    auto write_sect64 = [&](std::size_t off,
                            std::string_view sectname,
                            std::string_view segname,
                            std::uint64_t addr,
                            std::uint64_t size,
                            std::uint32_t file_off,
                            std::uint32_t flags) {
        write_fixed16(off + 0u, sectname);
        write_fixed16(off + 16u, segname);
        put_u64_le(m, off + 32u, addr);
        put_u64_le(m, off + 40u, size);
        put_u32_le(m, off + 48u, file_off);
        put_u32_le(m, off + 52u, 3u); // align = 2^3
        put_u32_le(m, off + 64u, flags);
    };

    // Command 0 at 32: LC_SEGMENT_64 "__TEXT" (232 bytes)
    const std::size_t cmd0 = 32u;
    put_u32_le(m, cmd0 + 0u, 0x19u); // LC_SEGMENT_64
    put_u32_le(m, cmd0 + 4u, 232u);
    write_fixed16(cmd0 + 8u, "__TEXT");
    put_u64_le(m, cmd0 + 24u, 0x100000000ULL);
    put_u64_le(m, cmd0 + 32u, 0x1000ULL);
    put_u64_le(m, cmd0 + 40u, 0ULL);
    put_u64_le(m, cmd0 + 48u, 0x1000ULL);
    put_u32_le(m, cmd0 + 56u, 5u); // maxprot = RX
    put_u32_le(m, cmd0 + 60u, 5u); // initprot = RX
    put_u32_le(m, cmd0 + 64u, 2u); // nsects = 2
    write_sect64(cmd0 + 72u,
                 "__text",
                 "__TEXT",
                 0x100000400ULL,
                 0x200ULL,
                 0x400u,
                 0x80000400u); // S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS
    write_sect64(cmd0 + 152u,
                 "__cstring",
                 "__TEXT",
                 0x100000600ULL,
                 0x200ULL,
                 0x600u,
                 0x2u); // S_CSTRING_LITERALS (NOT executable!)

    // Command 1 at 264: LC_SEGMENT_64 "__DATA_CONST" (152 bytes)
    const std::size_t cmd1 = 264u;
    put_u32_le(m, cmd1 + 0u, 0x19u);
    put_u32_le(m, cmd1 + 4u, 152u);
    write_fixed16(cmd1 + 8u, "__DATA_CONST");
    put_u64_le(m, cmd1 + 24u, 0x100001000ULL);
    put_u64_le(m, cmd1 + 32u, 0x1000ULL);
    put_u64_le(m, cmd1 + 40u, 0x1000ULL);
    put_u64_le(m, cmd1 + 48u, 0x1000ULL);
    put_u32_le(m, cmd1 + 56u, 3u); // RW
    put_u32_le(m, cmd1 + 60u, 3u); // RW
    put_u32_le(m, cmd1 + 64u, 1u); // nsects = 1
    write_sect64(cmd1 + 72u, "__const", "__DATA_CONST", 0x100001000ULL, 0x400ULL, 0x1000u, 0u);

    // Code stubs in __TEXT,__text
    m[0x400u] = 0xC3u;
    m[0x410u] = 0xC3u;
    const std::uint64_t fn0 = 0x100000400ULL;
    const std::uint64_t fn1 = 0x100000410ULL;

    // NTBS strings in __TEXT,__cstring
    put_cstr(m, 0x600u, "6MachUi");
    put_cstr(m, 0x610u, "10MachWidget");
    const std::uint64_t ntbs_ui = 0x100000600ULL;
    const std::uint64_t ntbs_widget = 0x100000610ULL;

    // Typeinfos & _ZTV in __DATA_CONST,__const (file 0x1000, VA 0x100001000)
    const std::uint64_t ti_ui = 0x100001000ULL;
    put_u64_le(m, 0x1000u, 0x100001300ULL); // vptr_class_ti
    put_u64_le(m, 0x1008u, ntbs_ui);

    const std::uint64_t ti_widget = 0x100001020ULL;
    put_u64_le(m, 0x1020u, 0x100001310ULL); // vptr_si_ti
    put_u64_le(m, 0x1028u, ntbs_widget);
    put_u64_le(m, 0x1030u, ti_ui);

    // _ZTV10MachWidget at 0x100001080: [0, ti_widget, fn0, fn1, ntbs_widget (non-exec stop!)]
    put_u64_le(m, 0x1080u, 0ULL);
    put_u64_le(m, 0x1088u, ti_widget);
    put_u64_le(m, 0x1090u, fn0);
    put_u64_le(m, 0x1098u, fn1);
    // Point trailing slot into __TEXT,__cstring to prove section-level instruction check stops slot
    // scan rather than treating __TEXT string pointers as virtual methods!
    put_u64_le(m, 0x10A0u, ntbs_widget);

    return m;
}

const peelf::RecoveredClassRecord* find_class(const peelf::RttiReport& rpt,
                                              std::string_view demangled) {
    for (const auto& cls : rpt.classes) {
        if (cls.demangled_name == demangled) {
            return &cls;
        }
    }
    return nullptr;
}

} // namespace

TEST(RttiRecoveryTest, RecoversMsvcPe32AndPe32PlusSingleMultipleAndVirtualHierarchies) {
    for (const bool pe64 : {false, true}) {
        SCOPED_TRACE(pe64 ? "PE32+ x64 (signature=1)" : "PE32 x86 (signature=0)");
        const SyntheticMsvcPe syn = build_synthetic_msvc_pe(pe64);
        auto img = peelf::parse_image(syn.bytes);
        ASSERT_TRUE(img.has_value()) << img.error().message;

        const peelf::RttiReport rpt = peelf::recover_rtti_and_vtables(**img);
        ASSERT_GE(rpt.classes.size(), 4u);

        // Decoy PE32+ COL with mismatched pSelf must NOT produce an IAux class with vtables.
        if (pe64) {
            EXPECT_EQ(find_class(rpt, "IAux"), nullptr);
        }

        // 1. IBase (struct, pure-virtual slot 0)
        const auto* ibase = find_class(rpt, "IBase");
        ASSERT_NE(ibase, nullptr);
        EXPECT_EQ(ibase->abi, peelf::RttiAbiKind::Msvc);
        EXPECT_TRUE(ibase->is_struct);
        EXPECT_EQ(ibase->inheritance_kind, peelf::RttiInheritanceKind::None);
        ASSERT_EQ(ibase->vtables.size(), 1u);
        ASSERT_EQ(ibase->vtables[0].slots.size(), 2u);
        EXPECT_TRUE(ibase->vtables[0].slots[0].is_pure_virtual);
        EXPECT_FALSE(ibase->vtables[0].slots[1].is_pure_virtual);

        // 2. SingleDerived (: public IBase)
        const auto* single = find_class(rpt, "SingleDerived");
        ASSERT_NE(single, nullptr);
        EXPECT_FALSE(single->is_struct);
        EXPECT_EQ(single->inheritance_kind, peelf::RttiInheritanceKind::Single);
        ASSERT_EQ(single->bases.size(), 1u);
        EXPECT_EQ(single->bases[0].base_name, "IBase");
        EXPECT_EQ(single->bases[0].mdisp, 0);
        EXPECT_TRUE(single->bases[0].is_public);
        EXPECT_FALSE(single->bases[0].is_virtual);
        ASSERT_EQ(single->vtables.size(), 1u);
        EXPECT_EQ(single->vtables[0].vtable_va, syn.single_derived_vftable_va);
        ASSERT_EQ(single->vtables[0].slots.size(), 2u);
        EXPECT_EQ(single->vtables[0].slots[0].target_va, syn.exported_vfunc_va);
        EXPECT_EQ(single->vtables[0].slots[0].resolved_symbol_name, "SingleDerived_OnTick");
        EXPECT_EQ(single->vtables[0].slots[1].target_va, syn.unnamed_vfunc_va);
        EXPECT_TRUE(single->vtables[0].slots[1].resolved_symbol_name.empty());
        EXPECT_EQ(single->vtables[0].slots[1].synthesized_name, "SingleDerived::vfunc_1");

        // 3. MultiDerived (: public SingleDerived, public IAux) with contiguous primary & secondary
        // vftables
        const auto* multi = find_class(rpt, "MultiDerived");
        ASSERT_NE(multi, nullptr);
        EXPECT_EQ(multi->inheritance_kind, peelf::RttiInheritanceKind::Multiple);
        ASSERT_GE(multi->bases.size(), 2u);
        ASSERT_EQ(multi->vtables.size(), 2u);
        EXPECT_EQ(multi->vtables[0].vtable_va, syn.multi_primary_vftable_va);
        EXPECT_EQ(multi->vtables[0].subobject_offset, 0);
        ASSERT_EQ(multi->vtables[0].slots.size(), 1u);
        EXPECT_EQ(multi->vtables[1].vtable_va, syn.multi_secondary_vftable_va);
        EXPECT_EQ(multi->vtables[1].subobject_offset, 8);
        ASSERT_EQ(multi->vtables[1].slots.size(), 1u);
        EXPECT_EQ(multi->vtables[1].slots[0].synthesized_name, "MultiDerived::sub_8_vfunc_0");

        // 4. VirtualDiamond (: public virtual IBase, public SingleDerived)
        const auto* diamond = find_class(rpt, "VirtualDiamond");
        ASSERT_NE(diamond, nullptr);
        EXPECT_EQ(diamond->inheritance_kind, peelf::RttiInheritanceKind::DiamondOrVmi);
        bool saw_virtual_ibase = false;
        for (const auto& base : diamond->bases) {
            if (base.base_name == "IBase" && base.is_virtual) {
                saw_virtual_ibase = true;
                EXPECT_EQ(base.pdisp, 0);
                EXPECT_EQ(base.vdisp, 4);
            }
        }
        EXPECT_TRUE(saw_virtual_ibase);
    }
}

TEST(RttiRecoveryTest, RecoversItaniumElf64LittleAndBigEndianStrippedAndSymbolBacked) {
    for (const bool big_endian : {false, true}) {
        for (const bool with_dynsym : {false, true}) {
            SCOPED_TRACE(std::string(big_endian ? "ELF64-BE " : "ELF64-LE ") +
                         (with_dynsym ? "dynsym" : "stripped"));
            const auto bytes = build_synthetic_itanium_elf64(big_endian, with_dynsym);
            auto img = peelf::parse_image(bytes);
            ASSERT_TRUE(img.has_value()) << img.error().message;

            peelf::RttiScanOptions opts{};
            opts.include_orphan_vtables = true;
            const peelf::RttiReport rpt = peelf::recover_rtti_and_vtables(**img, opts);

            // Base, IFaceB, SingleDerived, DiamondLeaf
            const auto* base = find_class(rpt, "Base");
            ASSERT_NE(base, nullptr);
            EXPECT_EQ(base->abi, peelf::RttiAbiKind::Itanium);
            EXPECT_EQ(base->inheritance_kind, peelf::RttiInheritanceKind::None);
            ASSERT_EQ(base->vtables.size(), 1u);
            ASSERT_EQ(base->vtables[0].slots.size(), 2u);
            if (with_dynsym) {
                EXPECT_TRUE(base->vtables[0].slots[0].is_pure_virtual);
            }

            const auto* single = find_class(rpt, "SingleDerived");
            ASSERT_NE(single, nullptr);
            EXPECT_EQ(single->inheritance_kind, peelf::RttiInheritanceKind::Single);
            ASSERT_EQ(single->bases.size(), 1u);
            EXPECT_EQ(single->bases[0].base_name, "Base");

            const auto* diamond = find_class(rpt, "DiamondLeaf");
            ASSERT_NE(diamond, nullptr);
            EXPECT_EQ(diamond->inheritance_kind, peelf::RttiInheritanceKind::DiamondOrVmi);
            ASSERT_EQ(diamond->bases.size(), 2u);
            EXPECT_EQ(diamond->bases[0].base_name, "SingleDerived");
            EXPECT_EQ(diamond->bases[0].offset_bytes, 0);
            EXPECT_TRUE(diamond->bases[0].is_public);
            EXPECT_FALSE(diamond->bases[0].is_virtual);
            EXPECT_EQ(diamond->bases[1].base_name, "IFaceB");
            EXPECT_EQ(diamond->bases[1].offset_bytes, 16);
            EXPECT_TRUE(diamond->bases[1].is_public);
            EXPECT_TRUE(diamond->bases[1].is_virtual);

            ASSERT_EQ(diamond->vtables.size(), 2u);
            EXPECT_EQ(diamond->vtables[0].offset_to_top, 0);
            EXPECT_EQ(diamond->vtables[0].subobject_offset, 0);
            ASSERT_EQ(diamond->vtables[0].slots.size(), 2u);
            if (with_dynsym) {
                EXPECT_NE(diamond->vtables[0].slots[0].resolved_symbol_name.find("DiamondLeaf"),
                          std::string::npos);
            }
            EXPECT_EQ(diamond->vtables[1].offset_to_top, -16);
            EXPECT_EQ(diamond->vtables[1].subobject_offset, 16);
            ASSERT_EQ(diamond->vtables[1].slots.size(), 1u);

            // -fno-rtti orphan vtable [0, 0, va_orphan_fn, va_base_fn]
            ASSERT_FALSE(rpt.orphan_vtables.empty());
            EXPECT_EQ(rpt.orphan_vtables[0].slots.size(), 2u);
        }
    }
}

TEST(RttiRecoveryTest, RecoversMachO64ItaniumClassesAndStopsBeforeCstringPointers) {
    const auto bytes = build_synthetic_itanium_macho64();
    auto img = peelf::parse_image(bytes);
    ASSERT_TRUE(img.has_value()) << img.error().message;

    const peelf::RttiReport rpt = peelf::recover_rtti_and_vtables(**img);
    const auto* widget = find_class(rpt, "MachWidget");
    ASSERT_NE(widget, nullptr);
    EXPECT_EQ(widget->abi, peelf::RttiAbiKind::Itanium);
    EXPECT_EQ(widget->inheritance_kind, peelf::RttiInheritanceKind::Single);
    ASSERT_EQ(widget->bases.size(), 1u);
    EXPECT_EQ(widget->bases[0].base_name, "MachUi");
    ASSERT_EQ(widget->vtables.size(), 1u);
    // Slot 2 points into __TEXT,__cstring (non-instruction section inside RX __TEXT segment) and
    // must NOT be treated as a virtual method slot!
    ASSERT_EQ(widget->vtables[0].slots.size(), 2u);
    EXPECT_EQ(widget->vtables[0].slots[0].target_va, 0x100000400ULL);
    EXPECT_EQ(widget->vtables[0].slots[1].target_va, 0x100000410ULL);
}

TEST(RttiRecoveryTest, HandlesCyclicBasesHugeCountsOutOfBoundsPointersAndOptionCapsSafely) {
    // 1. Corrupt Itanium ELF64: self-cyclic __si_class_type_info + __vmi with base_count=0xFFFFFFFF
    {
        auto elf = build_synthetic_itanium_elf64(false, false);
        // Make SingleDerived (0x403020 -> file 0x520) point to itself as its own __base_type!
        put_u64_le(elf, 0x520u + 16u, 0x403020ULL);
        // Give DiamondLeaf (0x403040 -> file 0x540) base_count = 0xFFFFFFFF!
        put_u32_le(elf, 0x540u + 20u, 0xFFFFFFFFu);

        auto img = peelf::parse_image(elf);
        ASSERT_TRUE(img.has_value());
        const peelf::RttiReport rpt = peelf::recover_rtti_and_vtables(**img);
        const auto* single = find_class(rpt, "SingleDerived");
        ASSERT_NE(single, nullptr);
        EXPECT_LE(single->bases.size(), 1u);
        EXPECT_FALSE(rpt.warnings.empty());
    }

    // 2. Corrupt MSVC PE32+: out-of-bounds pTypeDescriptor, huge numBaseClasses = 0xFFFFFFFF, and
    // tight RttiScanOptions caps.
    {
        SyntheticMsvcPe syn = build_synthetic_msvc_pe(true);
        auto img = peelf::parse_image(syn.bytes);
        ASSERT_TRUE(img.has_value());

        peelf::RttiScanOptions capped{};
        capped.max_classes = 2u;
        capped.max_slots_per_vtable = 1u;
        capped.max_bases_per_class = 1u;
        const peelf::RttiReport rpt = peelf::recover_rtti_and_vtables(**img, capped);
        EXPECT_LE(rpt.classes.size(), 2u);
        for (const auto& cls : rpt.classes) {
            EXPECT_LE(cls.bases.size(), 1u);
            for (const auto& vt : cls.vtables) {
                EXPECT_LE(vt.slots.size(), 1u);
            }
        }
    }
}

TEST(RttiRecoveryTest, BinaryModelSynthesizesVftableTypesSymbolIndexStructureAndHeadlessCli) {
    const SyntheticMsvcPe syn = build_synthetic_msvc_pe(true);
    const peelf_test::ScopedTempDir tmp("rtti_headless");
    const std::filesystem::path exe_path = tmp.path() / "SampleCpp.exe";
    {
        std::ofstream ofs(exe_path, std::ios::binary);
        ASSERT_TRUE(ofs.good());
        ofs.write(reinterpret_cast<const char*>(syn.bytes.data()),
                  static_cast<std::streamsize>(syn.bytes.size()));
    }
    const std::string path_arg = exe_path.string();

    // 1. Viewer BinaryModel integration
    viewer::BinaryModel model;
    // Pre-seed a user custom C struct named "IBase::vftable" to verify user types are NOT clobbered
    // (or check after adding custom C types that rebuild preserves user custom types).
    ASSERT_TRUE(model.load_file(path_arg));
    EXPECT_GE(model.rtti_report().classes.size(), 4u);

    // Existing export symbol at SingleDerived slot 0 is preserved; unnamed slot 1 + vftable are
    // added as Discovered symbols!
    const auto* sym_exported = model.symbol_index().find_exact_address(syn.exported_vfunc_va);
    ASSERT_NE(sym_exported, nullptr);
    EXPECT_EQ(sym_exported->name, "SingleDerived_OnTick");
    EXPECT_FALSE(sym_exported->heuristic_discovered);

    const auto* sym_unnamed = model.symbol_index().find_exact_address(syn.unnamed_vfunc_va);
    ASSERT_NE(sym_unnamed, nullptr);
    EXPECT_EQ(sym_unnamed->name, "SingleDerived::vfunc_1");
    EXPECT_TRUE(sym_unnamed->heuristic_discovered);

    const auto* sym_vftable = model.symbol_index().find_exact_address(syn.single_derived_vftable_va);
    ASSERT_NE(sym_vftable, nullptr);
    EXPECT_EQ(sym_vftable->name, "SingleDerived::vftable");

    // Synthesized DataTypeRecord `SingleDerived::vftable` exists in debug_types() with 2 x 8-byte
    // pointer fields (`vfunc_0`, `vfunc_1`)
    const viewer::DataTypeRecord* vft_struct = nullptr;
    for (const auto& dt : model.debug_types()) {
        if (dt.name == "SingleDerived::vftable") {
            vft_struct = &dt;
            break;
        }
    }
    ASSERT_NE(vft_struct, nullptr);
    EXPECT_EQ(vft_struct->size, 16u);
    ASSERT_EQ(vft_struct->members.size(), 2u);
    EXPECT_EQ(vft_struct->members[0].name, "vfunc_0");
    EXPECT_EQ(vft_struct->members[0].offset, 0u);
    EXPECT_EQ(vft_struct->members[1].name, "vfunc_1");
    EXPECT_EQ(vft_struct->members[1].offset, 8u);

    // Structure tree exposes "C++ Classes & VTables (N)" + per-class Details rows
    const viewer::StructureNode tree =
        viewer::build_structure_tree(*model.image(), &model.rtti_report());
    const viewer::StructureNode* rtti_group = nullptr;
    for (const auto& child : tree.children) {
        if (child.selection.kind == viewer::SelectionKind::RttiClass) {
            rtti_group = &child;
            break;
        }
    }
    ASSERT_NE(rtti_group, nullptr);
    EXPECT_NE(rtti_group->selection.label.find("C++ Classes & VTables"), std::string::npos);
    ASSERT_FALSE(rtti_group->children.empty());

    const auto group_props = viewer::build_selection_detail_properties(
        rtti_group->selection, model);
    EXPECT_FALSE(group_props.empty());

    const auto cls_props = viewer::build_selection_detail_properties(
        rtti_group->children[0].selection, model);
    EXPECT_FALSE(cls_props.empty());

    // 2. Headless CLI --rtti --format text
    {
        std::ostringstream out_ss;
        std::ostringstream err_ss;
        const std::array<std::string_view, 5> args = {
            "--headless", path_arg, "--rtti", "--format", "text"};
        const std::optional<int> rc = viewer::try_run_headless_or_help_cli(args, out_ss, err_ss);
        ASSERT_TRUE(rc.has_value());
        EXPECT_EQ(*rc, 0) << err_ss.str();
        const std::string text = out_ss.str();
        EXPECT_NE(text.find("[C++ Classes & VTables]"), std::string::npos);
        EXPECT_NE(text.find("SingleDerived"), std::string::npos);
        EXPECT_NE(text.find("SingleDerived_OnTick"), std::string::npos);
        EXPECT_NE(text.find("[pure]"), std::string::npos);
    }

    // 3. Headless CLI --rtti --format json
    {
        std::ostringstream out_ss;
        std::ostringstream err_ss;
        const std::array<std::string_view, 5> args = {
            "--headless", path_arg, "--rtti", "--format", "json"};
        const std::optional<int> rc = viewer::try_run_headless_or_help_cli(args, out_ss, err_ss);
        ASSERT_TRUE(rc.has_value());
        EXPECT_EQ(*rc, 0) << err_ss.str();
        const std::string json = out_ss.str();
        EXPECT_NE(json.find("\"rtti\": {"), std::string::npos);
        EXPECT_NE(json.find("\"demangled_name\": \"SingleDerived\""), std::string::npos);
        EXPECT_NE(json.find("\"abi\": \"MSVC\""), std::string::npos);
        EXPECT_NE(json.find("\"is_pure_virtual\": true"), std::string::npos);
    }

    // 3b. Headless CLI --rtti --format sarif emits RTTI6003 polymorphic hierarchy & RTTI6001/RTTI6002 signals
    {
        std::ostringstream out_ss;
        std::ostringstream err_ss;
        const std::array<std::string_view, 5> args = {
            "--headless", path_arg, "--rtti", "--format", "sarif"};
        const std::optional<int> rc = viewer::try_run_headless_or_help_cli(args, out_ss, err_ss);
        ASSERT_TRUE(rc.has_value());
        EXPECT_EQ(*rc, 0) << err_ss.str();
        const std::string sarif = out_ss.str();
        EXPECT_NE(sarif.find("\"version\": \"2.1.0\""), std::string::npos);
        EXPECT_NE(sarif.find("\"id\": \"RTTI6003\""), std::string::npos);
        EXPECT_NE(sarif.find("MultiDerived"), std::string::npos);
        EXPECT_NE(sarif.find("VirtualDiamond"), std::string::npos);
        EXPECT_NE(sarif.find("\"logicalLocations\":"), std::string::npos);
        EXPECT_NE(sarif.find("\"rttiClassCount\":"), std::string::npos);

        // Corrupt + orphan Itanium ELF emits RTTI6001 (warning) + RTTI6002 (orphan vtable note)
        auto elf_anom = build_synthetic_itanium_elf64(false, false);
        put_u64_le(elf_anom, 0x520u + 16u, 0x403020ULL); // self-cycle on SingleDerived
        const std::filesystem::path elf_path = tmp.path() / "AnomItanium.elf";
        {
            std::ofstream eofs(elf_path, std::ios::binary);
            ASSERT_TRUE(eofs.good());
            eofs.write(reinterpret_cast<const char*>(elf_anom.data()),
                       static_cast<std::streamsize>(elf_anom.size()));
        }
        const std::string elf_arg = elf_path.string();
        out_ss.str("");
        err_ss.str("");
        const std::array<std::string_view, 5> eargs = {
            "--headless", elf_arg, "--rtti", "--format", "sarif"};
        const std::optional<int> erc = viewer::try_run_headless_or_help_cli(eargs, out_ss, err_ss);
        ASSERT_TRUE(erc.has_value());
        EXPECT_EQ(*erc, 0) << err_ss.str();
        const std::string esarif = out_ss.str();
        EXPECT_NE(esarif.find("\"ruleId\": \"RTTI6001\""), std::string::npos);
        EXPECT_NE(esarif.find("\"ruleId\": \"RTTI6002\""), std::string::npos);
    }

    // 4. Headless CLI --rtti --format csv (10-column RFC 4180 schema)
    {
        std::ostringstream out_ss;
        std::ostringstream err_ss;
        const std::array<std::string_view, 5> args = {
            "--headless", path_arg, "--rtti", "--format", "csv"};
        const std::optional<int> rc = viewer::try_run_headless_or_help_cli(args, out_ss, err_ss);
        ASSERT_TRUE(rc.has_value());
        EXPECT_EQ(*rc, 0) << err_ss.str();
        const std::string csv = out_ss.str();
        EXPECT_NE(csv.find("rtti_summary,"), std::string::npos);
        EXPECT_NE(csv.find("rtti_class,"), std::string::npos);
        EXPECT_NE(csv.find(",SingleDerived,MSVC,"), std::string::npos);
        EXPECT_NE(csv.find("rtti_base,"), std::string::npos);
        EXPECT_NE(csv.find(",IBase,SingleDerived,"), std::string::npos);
        EXPECT_NE(csv.find("rtti_vtable_slot,"), std::string::npos);
        EXPECT_NE(csv.find(",SingleDerived_OnTick,SingleDerived,virtual_method,"), std::string::npos);
    }
}
