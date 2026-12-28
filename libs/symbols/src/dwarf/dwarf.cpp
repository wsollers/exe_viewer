#include "section_bytes.hpp"
#include <peelf/storage/catalog.hpp>
#include <peelf/symbols/dwarf/dwarf.hpp>
#include <peelf/symbols/index/records.hpp>

#include <peelf/foundation/endian_reader.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <format>
#include <iterator>
#include <limits>
#include <optional>
#include <peelf/storage/bytes.hpp>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace peelf {
namespace {

// DWARF tags
constexpr std::uint64_t kDW_TAG_array_type            = 0x01;
constexpr std::uint64_t kDW_TAG_class_type            = 0x02;
constexpr std::uint64_t kDW_TAG_enumeration_type      = 0x04;
constexpr std::uint64_t kDW_TAG_formal_parameter      = 0x05;
constexpr std::uint64_t kDW_TAG_unspecified_parameters = 0x18;
constexpr std::uint64_t kDW_TAG_lexical_block         = 0x0b;
constexpr std::uint64_t kDW_TAG_member                = 0x0d;
constexpr std::uint64_t kDW_TAG_variable              = 0x34;
constexpr std::uint64_t kDW_TAG_pointer_type          = 0x0f;
constexpr std::uint64_t kDW_TAG_reference_type        = 0x10;
constexpr std::uint64_t kDW_TAG_compile_unit          = 0x11;
constexpr std::uint64_t kDW_TAG_structure_type        = 0x13;
constexpr std::uint64_t kDW_TAG_subroutine_type       = 0x15;
constexpr std::uint64_t kDW_TAG_typedef               = 0x16;
constexpr std::uint64_t kDW_TAG_union_type            = 0x17;
constexpr std::uint64_t kDW_TAG_inlined_subroutine = 0x1d;
constexpr std::uint64_t kDW_TAG_subrange_type         = 0x21;
constexpr std::uint64_t kDW_TAG_base_type             = 0x24;
constexpr std::uint64_t kDW_TAG_const_type            = 0x26;
constexpr std::uint64_t kDW_TAG_subprogram            = 0x2e;
constexpr std::uint64_t kDW_TAG_volatile_type         = 0x35;
constexpr std::uint64_t kDW_TAG_restrict_type         = 0x37;
constexpr std::uint64_t kDW_TAG_namespace             = 0x39;
constexpr std::uint64_t kDW_TAG_partial_unit          = 0x3c;
constexpr std::uint64_t kDW_TAG_type_unit             = 0x41;
constexpr std::uint64_t kDW_TAG_rvalue_reference_type = 0x42;
constexpr std::uint64_t kDW_TAG_atomic_type           = 0x47;
constexpr std::uint64_t kDW_TAG_ptr_to_member_type = 0x1f;
constexpr std::uint64_t kDW_TAG_unspecified_type = 0x3b;
constexpr std::uint64_t kDW_TAG_call_site = 0x48;
constexpr std::uint64_t kDW_TAG_GNU_call_site = 0x4109;

// DWARF attributes
constexpr std::uint64_t kDW_AT_location             = 0x02;
constexpr std::uint64_t kDW_AT_name                 = 0x03;
constexpr std::uint64_t kDW_AT_byte_size            = 0x0b;
constexpr std::uint64_t kDW_AT_stmt_list = 0x10;
constexpr std::uint64_t kDW_AT_low_pc               = 0x11;
constexpr std::uint64_t kDW_AT_high_pc              = 0x12;
constexpr std::uint64_t kDW_AT_comp_dir = 0x1b;
constexpr std::uint64_t kDW_AT_inline = 0x20;
constexpr std::uint64_t kDW_AT_upper_bound          = 0x2f;
constexpr std::uint64_t kDW_AT_abstract_origin      = 0x31;
constexpr std::uint64_t kDW_AT_count                = 0x37;
constexpr std::uint64_t kDW_AT_data_member_location = 0x38;
constexpr std::uint64_t kDW_AT_decl_column = 0x39;
constexpr std::uint64_t kDW_AT_decl_file = 0x3a;
constexpr std::uint64_t kDW_AT_decl_line            = 0x3b;
constexpr std::uint64_t kDW_AT_declaration          = 0x3c;
constexpr std::uint64_t kDW_AT_calling_convention = 0x36;
constexpr std::uint64_t kDW_AT_external = 0x3f;
constexpr std::uint64_t kDW_CC_nocall = 0x03;
constexpr std::uint64_t kDW_AT_specification        = 0x47;
constexpr std::uint64_t kDW_AT_type                 = 0x49;
constexpr std::uint64_t kDW_AT_entry_pc = 0x52;
constexpr std::uint64_t kDW_AT_ranges = 0x55;
constexpr std::uint64_t kDW_AT_MIPS_linkage_name    = 0x2007;
constexpr std::uint64_t kDW_AT_linkage_name         = 0x6e;
constexpr std::uint64_t kDW_AT_str_offsets_base     = 0x72;
constexpr std::uint64_t kDW_AT_addr_base            = 0x73;
constexpr std::uint64_t kDW_AT_rnglists_base = 0x74;
constexpr std::uint64_t kDW_AT_dwo_name = 0x76;
constexpr std::uint64_t kDW_AT_GNU_dwo_name = 0x2130;
constexpr std::uint64_t kDW_AT_GNU_addr_base        = 0x2133;
constexpr std::uint64_t kDW_AT_containing_type = 0x1d;
constexpr std::uint64_t kDW_AT_prototyped = 0x27;
constexpr std::uint64_t kDW_AT_artificial = 0x34;
constexpr std::uint64_t kDW_AT_object_pointer = 0x64;
constexpr std::uint64_t kDW_AT_call_return_pc = 0x7d;
constexpr std::uint64_t kDW_AT_call_origin = 0x7f;
constexpr std::uint64_t kDW_AT_call_pc = 0x81;
constexpr std::uint64_t kDW_AT_call_tail_call = 0x82;
constexpr std::uint64_t kDW_AT_call_target = 0x83;
constexpr std::uint64_t kDW_AT_call_target_clobbered = 0x84;
constexpr std::uint64_t kDW_AT_GNU_call_site_target = 0x2113;
constexpr std::uint64_t kDW_AT_GNU_call_site_target_clobbered = 0x2114;
constexpr std::uint64_t kDW_AT_GNU_tail_call = 0x2115;

// DWARF forms
constexpr std::uint64_t kDW_FORM_addr           = 0x01;
constexpr std::uint64_t kDW_FORM_block2         = 0x03;
constexpr std::uint64_t kDW_FORM_block4         = 0x04;
constexpr std::uint64_t kDW_FORM_data2          = 0x05;
constexpr std::uint64_t kDW_FORM_data4          = 0x06;
constexpr std::uint64_t kDW_FORM_data8          = 0x07;
constexpr std::uint64_t kDW_FORM_string         = 0x08;
constexpr std::uint64_t kDW_FORM_block          = 0x09;
constexpr std::uint64_t kDW_FORM_block1         = 0x0a;
constexpr std::uint64_t kDW_FORM_data1          = 0x0b;
constexpr std::uint64_t kDW_FORM_flag           = 0x0c;
constexpr std::uint64_t kDW_FORM_sdata          = 0x0d;
constexpr std::uint64_t kDW_FORM_strp           = 0x0e;
constexpr std::uint64_t kDW_FORM_udata          = 0x0f;
constexpr std::uint64_t kDW_FORM_ref_addr       = 0x10;
constexpr std::uint64_t kDW_FORM_ref1           = 0x11;
constexpr std::uint64_t kDW_FORM_ref2           = 0x12;
constexpr std::uint64_t kDW_FORM_ref4           = 0x13;
constexpr std::uint64_t kDW_FORM_ref8           = 0x14;
constexpr std::uint64_t kDW_FORM_ref_udata      = 0x15;
constexpr std::uint64_t kDW_FORM_indirect       = 0x16;
constexpr std::uint64_t kDW_FORM_sec_offset     = 0x17;
constexpr std::uint64_t kDW_FORM_exprloc        = 0x18;
constexpr std::uint64_t kDW_FORM_flag_present   = 0x19;
constexpr std::uint64_t kDW_FORM_strx           = 0x1a;
constexpr std::uint64_t kDW_FORM_addrx          = 0x1b;
constexpr std::uint64_t kDW_FORM_ref_sup4       = 0x1c;
constexpr std::uint64_t kDW_FORM_strp_sup       = 0x1d;
constexpr std::uint64_t kDW_FORM_data16         = 0x1e;
constexpr std::uint64_t kDW_FORM_line_strp      = 0x1f;
constexpr std::uint64_t kDW_FORM_ref_sig8       = 0x20;
constexpr std::uint64_t kDW_FORM_implicit_const = 0x21;
constexpr std::uint64_t kDW_FORM_loclistx       = 0x22;
constexpr std::uint64_t kDW_FORM_rnglistx       = 0x23;
constexpr std::uint64_t kDW_FORM_ref_sup8       = 0x24;
constexpr std::uint64_t kDW_FORM_strx1          = 0x25;
constexpr std::uint64_t kDW_FORM_strx2          = 0x26;
constexpr std::uint64_t kDW_FORM_strx3          = 0x27;
constexpr std::uint64_t kDW_FORM_strx4          = 0x28;
constexpr std::uint64_t kDW_FORM_addrx1         = 0x29;
constexpr std::uint64_t kDW_FORM_addrx2         = 0x2a;
constexpr std::uint64_t kDW_FORM_addrx3         = 0x2b;
constexpr std::uint64_t kDW_FORM_addrx4         = 0x2c;
// Written by dwz, which moves records shared by several programs into one supplementary file.
constexpr std::uint64_t kDW_FORM_GNU_ref_alt    = 0x1f20;
constexpr std::uint64_t kDW_FORM_GNU_strp_alt   = 0x1f21;

// Added to the offsets of supplementary entries, which start again from zero.
constexpr std::uint64_t kSupplementaryBase      = 1ULL << 62u;

// DWARF v5 unit types
constexpr std::uint8_t kDW_UT_type          = 0x02;
constexpr std::uint8_t kDW_UT_skeleton      = 0x04;
constexpr std::uint8_t kDW_UT_split_compile = 0x05;
constexpr std::uint8_t kDW_UT_split_type    = 0x06;

// DWARF v5 line content types
constexpr std::uint64_t kDW_LNCT_path            = 0x01;
constexpr std::uint64_t kDW_LNCT_directory_index = 0x02;
constexpr std::uint64_t kDW_LNCT_MD5 = 0x05;

// DWARF line standard/extended opcodes
constexpr std::uint8_t kDW_LNS_copy               = 1;
constexpr std::uint8_t kDW_LNS_advance_pc         = 2;
constexpr std::uint8_t kDW_LNS_advance_line       = 3;
constexpr std::uint8_t kDW_LNS_set_file           = 4;
constexpr std::uint8_t kDW_LNS_set_column         = 5;
constexpr std::uint8_t kDW_LNS_negate_stmt        = 6;
constexpr std::uint8_t kDW_LNS_set_basic_block    = 7;
constexpr std::uint8_t kDW_LNS_const_add_pc       = 8;
constexpr std::uint8_t kDW_LNS_fixed_advance_pc   = 9;
constexpr std::uint8_t kDW_LNS_set_prologue_end   = 10;
constexpr std::uint8_t kDW_LNS_set_epilogue_begin = 11;
constexpr std::uint8_t kDW_LNS_set_isa            = 12;

constexpr std::uint8_t kDW_LNE_end_sequence       = 1;
constexpr std::uint8_t kDW_LNE_set_address        = 2;
constexpr std::uint8_t kDW_LNE_define_file        = 3;
constexpr std::uint8_t kDW_LNE_set_discriminator  = 4;

[[nodiscard]] std::optional<std::uint64_t> read_uleb128(std::span<const std::uint8_t> data,
                                                        std::size_t& cursor) noexcept {
    std::uint64_t result = 0;
    unsigned shift = 0;
    for (unsigned i = 0; i < 10u; ++i) {
        if (cursor >= data.size()) {
            return std::nullopt;
        }
        const std::uint8_t byte = data[cursor++];
        if (shift == 63u) {
            if ((byte & 0x80u) != 0u || (byte & 0x7Fu) > 0x01u) {
                return std::nullopt;
            }
            result |= (static_cast<std::uint64_t>(byte & 0x01u) << 63u);
            return result;
        }
        result |= (static_cast<std::uint64_t>(byte & 0x7Fu) << shift);
        if ((byte & 0x80u) == 0u) {
            return result;
        }
        shift += 7u;
    }
    return std::nullopt;
}

[[nodiscard]] std::optional<std::int64_t> read_sleb128(std::span<const std::uint8_t> data,
                                                       std::size_t& cursor) noexcept {
    std::uint64_t result = 0;
    unsigned shift = 0;
    for (unsigned i = 0; i < 10u; ++i) {
        if (cursor >= data.size()) {
            return std::nullopt;
        }
        const std::uint8_t byte = data[cursor++];
        if (shift == 63u) {
            if (byte != 0x00u && byte != 0x7Fu) {
                return std::nullopt;
            }
            result |= (static_cast<std::uint64_t>(byte & 0x01u) << 63u);
            return static_cast<std::int64_t>(result);
        }
        result |= (static_cast<std::uint64_t>(byte & 0x7Fu) << shift);
        shift += 7u;
        if ((byte & 0x80u) == 0u) {
            if (shift < 64u && (byte & 0x40u) != 0u) {
                result |= (~std::uint64_t{0} << shift);
            }
            return static_cast<std::int64_t>(result);
        }
    }
    return std::nullopt;
}

[[nodiscard]] std::optional<std::string> read_c_string(std::span<const std::uint8_t> data,
                                                       std::size_t& cursor,
                                                       std::size_t max_len = 4096) {
    if (cursor >= data.size()) {
        return std::nullopt;
    }
    const std::size_t start = cursor;
    while (cursor < data.size() && data[cursor] != 0) {
        ++cursor;
    }
    if (cursor >= data.size()) {
        return std::nullopt;
    }
    const std::size_t len = std::min(cursor - start, max_len);
    std::string s(reinterpret_cast<const char*>(data.data() + start), len);
    ++cursor; // consume NUL
    return s;
}

[[nodiscard]] std::string read_str_table(std::span<const std::uint8_t> table, std::uint64_t offset) {
    if (offset >= table.size()) {
        return {};
    }
    std::size_t cursor = static_cast<std::size_t>(offset);
    if (auto s = read_c_string(table, cursor)) {
        return std::move(*s);
    }
    // Truncated string at end of table without NUL: read remaining printable slice safely.
    const std::size_t rem = std::min<std::size_t>(table.size() - static_cast<std::size_t>(offset), 512);
    return std::string(reinterpret_cast<const char*>(table.data() + offset), rem);
}

[[nodiscard]] std::optional<std::uint64_t> read_sized_uint(const EndianReader& reader,
                                                           std::size_t& cursor,
                                                           std::uint8_t byte_width) noexcept {
    switch (byte_width) {
    case 1: {
        const auto v = reader.read_u8(cursor);
        if (!v) return std::nullopt;
        cursor += 1;
        return static_cast<std::uint64_t>(*v);
    }
    case 2: {
        const auto v = reader.read_u16(cursor);
        if (!v) return std::nullopt;
        cursor += 2;
        return static_cast<std::uint64_t>(*v);
    }
    case 3: {
        if (!reader.can_read(cursor, 3)) return std::nullopt;
        const auto sub = reader.bytes().subspan(cursor, 3);
        cursor += 3;
        if (reader.endianness() == Endianness::Little) {
            return static_cast<std::uint64_t>(sub[0]) |
                   (static_cast<std::uint64_t>(sub[1]) << 8u) |
                   (static_cast<std::uint64_t>(sub[2]) << 16u);
        }
        return (static_cast<std::uint64_t>(sub[0]) << 16u) |
               (static_cast<std::uint64_t>(sub[1]) << 8u) |
               static_cast<std::uint64_t>(sub[2]);
    }
    case 4: {
        const auto v = reader.read_u32(cursor);
        if (!v) return std::nullopt;
        cursor += 4;
        return static_cast<std::uint64_t>(*v);
    }
    case 8: {
        const auto v = reader.read_u64(cursor);
        if (!v) return std::nullopt;
        cursor += 8;
        return *v;
    }
    default:
        return std::nullopt;
    }
}

constexpr std::array<std::string_view, 3> kDebugInfoSectionNames{{
    ".debug_info", "__DWARF,__debug_info", "__debug_info"
}};
constexpr std::array<std::string_view, 3> kDebugAbbrevSectionNames{{
    ".debug_abbrev", "__DWARF,__debug_abbrev", "__debug_abbrev"
}};
constexpr std::array<std::string_view, 3> kDebugStrSectionNames{{
    ".debug_str", "__DWARF,__debug_str", "__debug_str"
}};
constexpr std::array<std::string_view, 3> kDebugLineSectionNames{{
    ".debug_line", "__DWARF,__debug_line", "__debug_line"
}};
constexpr std::array<std::string_view, 3> kDebugLineStrSectionNames{{
    ".debug_line_str", "__DWARF,__debug_line_str", "__debug_line_str"
}};
constexpr std::array<std::string_view, 4> kDebugStrOffsetsSectionNames{{
    ".debug_str_offsets", "__DWARF,__debug_str_offs", "__debug_str_offs", "__DWARF,__debug_str_offsets"
}};
constexpr std::array<std::string_view, 3> kDebugAddrSectionNames{{
    ".debug_addr", "__DWARF,__debug_addr", "__debug_addr"
}};

[[nodiscard]] bool matches_any_section_name(
    std::string_view actual_name,
    std::span<const std::string_view> candidates) noexcept {
    for (const std::string_view cand : candidates) {
        if (actual_name == cand) {
            return true;
        }
    }
    return false;
}

[[nodiscard]] std::vector<std::uint8_t> read_section_bytes(
    const IBinaryImage& image,
    std::span<const std::uint8_t> file_bytes,
    std::span<const std::string_view> target_names) {
    constexpr std::size_t kMaxDwarfSectionBytes = 128u * 1024u * 1024u;
    for (const auto& sec : image.sections()) {
        if (!matches_any_section_name(sec.name, target_names)) {
            continue;
        }
        auto bytes = dwarf::section_bytes(image, sec, file_bytes, kMaxDwarfSectionBytes);
        if (!bytes.empty()) {
            return bytes;
        }
    }
    return {};
}

[[nodiscard]] std::uint64_t infer_static_image_base(const IBinaryImage& image) noexcept {
    if (image.format() == Format::MachO) {
        for (const auto& seg : image.macho_segments()) {
            if (seg.name == "__TEXT") {
                return seg.virtual_address;
            }
        }
        return 0;
    }
    if (image.image_base() != 0) {
        return image.image_base();
    }
    // Fallback for separate `.debug` ELF sidecars whose program headers were stripped (`e_phnum == 0`).
    if (image.format() == Format::ELF && image.elf_header() != nullptr &&
        image.elf_header()->type == 2 && image.segments().empty()) {
        std::uint64_t min_alloc_va = std::numeric_limits<std::uint64_t>::max();
        for (const auto& sec : image.sections()) {
            if (sec.readable && sec.virtual_address != 0) {
                const std::uint64_t candidate = sec.virtual_address >= sec.file_offset
                    ? (sec.virtual_address - sec.file_offset)
                    : (sec.virtual_address & ~std::uint64_t{0xFFFu});
                min_alloc_va = std::min(min_alloc_va, candidate);
            }
        }
        if (min_alloc_va != std::numeric_limits<std::uint64_t>::max()) {
            return min_alloc_va;
        }
    }
    return 0;
}

struct AbbrevAttrSpec {
    std::uint64_t name = 0;
    std::uint64_t form = 0;
    std::int64_t implicit_const = 0;
};

struct AbbrevDecl {
    std::uint64_t code = 0;
    std::uint64_t tag = 0;
    bool has_children = false;
    std::vector<AbbrevAttrSpec> attrs{};
};

using AbbrevTable = std::unordered_map<std::uint64_t, AbbrevDecl>;

[[nodiscard]] AbbrevTable parse_abbrev_table(std::span<const std::uint8_t> debug_abbrev,
                                             std::uint64_t offset, bool* complete = nullptr) {
    AbbrevTable table;
    if (complete)
        *complete = false;
    if (offset >= debug_abbrev.size()) {
        return table;
    }
    std::size_t cursor = static_cast<std::size_t>(offset);
    while (cursor < debug_abbrev.size()) {
        const auto code = read_uleb128(debug_abbrev, cursor);
        if (!code || *code == 0) {
            if (complete)
                *complete = code.has_value();
            break;
        }
        const auto tag = read_uleb128(debug_abbrev, cursor);
        if (!tag || cursor >= debug_abbrev.size()) {
            break;
        }
        if (complete != nullptr &&
            (*tag == 0 || debug_abbrev[cursor] > 1 || table.contains(*code))) {
            return table;
        }
        const bool has_children = (debug_abbrev[cursor++] != 0);

        AbbrevDecl decl;
        decl.code = *code;
        decl.tag = *tag;
        decl.has_children = has_children;

        while (cursor < debug_abbrev.size()) {
            const auto attr_name = read_uleb128(debug_abbrev, cursor);
            const auto attr_form = read_uleb128(debug_abbrev, cursor);
            if (!attr_name || !attr_form) {
                return table;
            }
            if (*attr_name == 0 && *attr_form == 0) {
                break;
            }
            if (complete != nullptr && (*attr_name == 0 || *attr_form == 0))
                return table;
            AbbrevAttrSpec spec{.name = *attr_name, .form = *attr_form, .implicit_const = 0};
            if (*attr_form == kDW_FORM_implicit_const) {
                const auto ic = read_sleb128(debug_abbrev, cursor);
                if (!ic) {
                    return table;
                }
                spec.implicit_const = *ic;
            }
            decl.attrs.push_back(spec);
        }
        const std::uint64_t abbrev_code = decl.code;
        table.try_emplace(abbrev_code, std::move(decl));
    }
    return table;
}

struct CompileUnitContext {
    std::size_t cu_start = 0;
    std::size_t cu_end = 0;
    std::uint16_t version = 4;
    std::uint8_t offset_size = 4;
    std::uint8_t address_size = 8;
    std::uint64_t str_offsets_base = 0;
    std::uint64_t addr_base = 0;
    std::uint64_t key_base = 0; ///< Keeps entries of the supplementary file apart.
    std::string comp_unit_name{};
    bool indexing = false;
};

// The index borrows uncompressed sections directly from the verified mapping. Only
// SHF_COMPRESSED contributions need ownership, retained by the calling visitor.
using DwarfBytes = std::span<const std::uint8_t>;
struct MappedDwarf {
    Endianness endian{};
    std::uint8_t default_address_size{};
    std::uint64_t static_image_base{};
    DwarfBytes debug_info, debug_abbrev, debug_str, debug_line, debug_line_str;
    DwarfBytes debug_str_offsets, debug_addr, debug_ranges, debug_rnglists;
    const DwarfSectionViews* supplementary = nullptr;
};

/// Identifies an entry across both files. Invalid offsets never match one.
[[nodiscard]] constexpr std::uint64_t entry_key(std::uint64_t offset, std::uint64_t base) noexcept {
    return offset < kSupplementaryBase ? offset + base : std::numeric_limits<std::uint64_t>::max();
}

struct AttrValue {
    enum class Kind : std::uint8_t {
        None,
        Uint,
        Int,
        Address,
        SecOffset,
        DieRef,
        String,
        StrxIndex,
        AddrxIndex,
        Block,
        Flag,
    };
    Kind kind = Kind::None;
    std::uint64_t uval = 0;
    std::int64_t sval = 0;
    std::string str{};
    std::vector<std::uint8_t> block{};
};

[[nodiscard]] constexpr std::optional<std::uint64_t> checked_add_u64(
    std::uint64_t a,
    std::uint64_t b) noexcept {
    if (b > std::numeric_limits<std::uint64_t>::max() - a) {
        return std::nullopt;
    }
    return a + b;
}

[[nodiscard]] constexpr std::optional<std::uint64_t> checked_mul_u64(
    std::uint64_t a,
    std::uint64_t b) noexcept {
    if (a != 0 && b > std::numeric_limits<std::uint64_t>::max() / a) {
        return std::nullopt;
    }
    return a * b;
}

[[nodiscard]] constexpr std::optional<std::uint64_t> checked_entry_offset(
    std::uint64_t base,
    std::uint64_t index,
    std::uint64_t entry_size,
    std::uint64_t section_size) noexcept {
    if (entry_size == 0 || base > section_size) {
        return std::nullopt;
    }
    const std::uint64_t avail = section_size - base;
    if (entry_size > avail) {
        return std::nullopt;
    }
    const std::uint64_t max_entries = avail / entry_size;
    if (index >= max_entries) {
        return std::nullopt;
    }
    return base + index * entry_size;
}

[[nodiscard]] std::string resolve_strx(const auto& views, const CompileUnitContext& cu,
                                       std::uint64_t index) {
    const std::uint64_t entry_size = cu.offset_size;
    // In DWARF v5, if `DW_AT_str_offsets_base` was omitted on a single-CU file,
    // header size is 8 bytes (DWARF32) or 16 bytes (DWARF64).
    std::uint64_t base = cu.str_offsets_base;
    if (base == 0 && views.debug_str_offsets.size() >= (cu.offset_size == 8 ? 16u : 8u)) {
        base = (cu.offset_size == 8) ? 16u : 8u;
    }
    const auto pos = checked_entry_offset(
        base, index, entry_size, static_cast<std::uint64_t>(views.debug_str_offsets.size()));
    if (!pos.has_value()) {
        return {};
    }
    EndianReader r(views.debug_str_offsets, views.endian);
    std::size_t cursor = static_cast<std::size_t>(*pos);
    const auto str_off = read_sized_uint(r, cursor, cu.offset_size);
    if (!str_off) {
        return {};
    }
    return read_str_table(views.debug_str, *str_off);
}

[[nodiscard]] std::optional<std::uint64_t>
resolve_addrx(const auto& views, const CompileUnitContext& cu, std::uint64_t index) noexcept {
    std::uint64_t base = cu.addr_base;
    // DWARF v5 `.debug_addr` has an 8-byte (DWARF32) or 16-byte (DWARF64) header when `addr_base == 0` in v5.
    if (base == 0 && cu.version >= 5 && views.debug_addr.size() >= (cu.offset_size == 8 ? 16u : 8u)) {
        base = (cu.offset_size == 8) ? 16u : 8u;
    }
    const auto pos = checked_entry_offset(
        base, index, cu.address_size, static_cast<std::uint64_t>(views.debug_addr.size()));
    if (!pos.has_value()) {
        return std::nullopt;
    }
    EndianReader r(views.debug_addr, views.endian);
    std::size_t cursor = static_cast<std::size_t>(*pos);
    return read_sized_uint(r, cursor, cu.address_size);
}

[[nodiscard]] std::optional<AttrValue>
read_form_value(const auto& views, const EndianReader& info_reader, std::size_t& cursor,
                std::size_t limit, const CompileUnitContext& cu, std::uint64_t form,
                std::int64_t implicit_const, std::uint64_t* actual_form = nullptr) {
    std::span<const std::uint8_t> raw = info_reader.bytes();
    limit = std::min(limit, raw.size());
    if (cursor > limit) {
        return std::nullopt;
    }
    while (form == kDW_FORM_indirect) {
        const auto actual = read_uleb128(raw.subspan(0, limit), cursor);
        if (!actual || cursor > limit) return std::nullopt;
        form = *actual;
        if (form == kDW_FORM_implicit_const && cu.indexing) {
            const auto value = read_sleb128(raw.first(limit), cursor);
            if (!value)
                return std::nullopt;
            implicit_const = *value;
        }
    }
    if (actual_form)
        *actual_form = form;

    AttrValue val;
    switch (form) {
    case kDW_FORM_addr: {
        const auto v = read_sized_uint(info_reader, cursor, cu.address_size);
        if (!v || cursor > limit) return std::nullopt;
        val.kind = AttrValue::Kind::Address;
        val.uval = *v;
        return val;
    }
    case kDW_FORM_data1: {
        const auto v = read_sized_uint(info_reader, cursor, 1);
        if (!v || cursor > limit) return std::nullopt;
        val.kind = AttrValue::Kind::Uint;
        val.uval = *v;
        return val;
    }
    case kDW_FORM_data2: {
        const auto v = read_sized_uint(info_reader, cursor, 2);
        if (!v || cursor > limit) return std::nullopt;
        val.kind = AttrValue::Kind::Uint;
        val.uval = *v;
        return val;
    }
    case kDW_FORM_data4: {
        const auto v = read_sized_uint(info_reader, cursor, 4);
        if (!v || cursor > limit) return std::nullopt;
        val.kind = AttrValue::Kind::Uint;
        val.uval = *v;
        return val;
    }
    case kDW_FORM_data8:
    case kDW_FORM_ref_sig8: {
        const auto v = read_sized_uint(info_reader, cursor, 8);
        if (!v || cursor > limit) return std::nullopt;
        val.kind = AttrValue::Kind::Uint;
        val.uval = *v;
        return val;
    }
    case kDW_FORM_data16: {
        if (cursor > limit || limit - cursor < 16u) return std::nullopt;
        cursor += 16;
        val.kind = AttrValue::Kind::Uint;
        return val;
    }
    case kDW_FORM_udata:
    case kDW_FORM_loclistx:
    case kDW_FORM_rnglistx: {
        const auto v = read_uleb128(raw, cursor);
        if (!v || cursor > limit) return std::nullopt;
        val.kind = AttrValue::Kind::Uint;
        val.uval = *v;
        return val;
    }
    case kDW_FORM_sdata: {
        const auto v = read_sleb128(raw, cursor);
        if (!v || cursor > limit) return std::nullopt;
        val.kind = AttrValue::Kind::Int;
        val.sval = *v;
        val.uval = static_cast<std::uint64_t>(*v);
        return val;
    }
    case kDW_FORM_implicit_const: {
        val.kind = AttrValue::Kind::Int;
        val.sval = implicit_const;
        val.uval = static_cast<std::uint64_t>(implicit_const);
        return val;
    }
    case kDW_FORM_flag: {
        const auto v = read_sized_uint(info_reader, cursor, 1);
        if (!v || cursor > limit) return std::nullopt;
        val.kind = AttrValue::Kind::Flag;
        val.uval = (*v != 0) ? 1 : 0;
        return val;
    }
    case kDW_FORM_flag_present: {
        val.kind = AttrValue::Kind::Flag;
        val.uval = 1;
        return val;
    }
    case kDW_FORM_string: {
        auto s = read_c_string(raw.first(limit), cursor, cu.indexing ? limit : 4096u);
        if (!s || cursor > limit) return std::nullopt;
        val.kind = AttrValue::Kind::String;
        val.str = std::move(*s);
        return val;
    }
    case kDW_FORM_strp: {
        const auto off = read_sized_uint(info_reader, cursor, cu.offset_size);
        if (!off || cursor > limit) return std::nullopt;
        val.kind = AttrValue::Kind::String;
        if (cu.indexing)
            val.uval = *off;
        else
            val.str = read_str_table(views.debug_str, *off);
        return val;
    }
    case kDW_FORM_strp_sup:
    case kDW_FORM_GNU_strp_alt: {
        const auto off = read_sized_uint(info_reader, cursor, cu.offset_size);
        if (!off || cursor > limit) return std::nullopt;
        val.kind = AttrValue::Kind::String;
        if (views.supplementary) {
            val.str = read_str_table(views.supplementary->debug_str, *off);
        }
        return val;
    }
    case kDW_FORM_line_strp: {
        const auto off = read_sized_uint(info_reader, cursor, cu.offset_size);
        if (!off || cursor > limit) return std::nullopt;
        val.kind = AttrValue::Kind::String;
        if (cu.indexing)
            val.uval = *off;
        else
            val.str = read_str_table(views.debug_line_str, *off);
        return val;
    }
    case kDW_FORM_strx:
    case kDW_FORM_strx1:
    case kDW_FORM_strx2:
    case kDW_FORM_strx3:
    case kDW_FORM_strx4: {
        std::optional<std::uint64_t> idx;
        if (form == kDW_FORM_strx) idx = read_uleb128(raw, cursor);
        else if (form == kDW_FORM_strx1) idx = read_sized_uint(info_reader, cursor, 1);
        else if (form == kDW_FORM_strx2) idx = read_sized_uint(info_reader, cursor, 2);
        else if (form == kDW_FORM_strx3) idx = read_sized_uint(info_reader, cursor, 3);
        else idx = read_sized_uint(info_reader, cursor, 4);
        if (!idx || cursor > limit) return std::nullopt;
        val.kind = AttrValue::Kind::StrxIndex;
        val.uval = *idx;
        if (!cu.indexing)
            val.str = resolve_strx(views, cu, *idx);
        return val;
    }
    case kDW_FORM_addrx:
    case kDW_FORM_addrx1:
    case kDW_FORM_addrx2:
    case kDW_FORM_addrx3:
    case kDW_FORM_addrx4: {
        std::optional<std::uint64_t> idx;
        if (form == kDW_FORM_addrx) idx = read_uleb128(raw, cursor);
        else if (form == kDW_FORM_addrx1) idx = read_sized_uint(info_reader, cursor, 1);
        else if (form == kDW_FORM_addrx2) idx = read_sized_uint(info_reader, cursor, 2);
        else if (form == kDW_FORM_addrx3) idx = read_sized_uint(info_reader, cursor, 3);
        else idx = read_sized_uint(info_reader, cursor, 4);
        if (!idx || cursor > limit) return std::nullopt;
        val.kind = AttrValue::Kind::AddrxIndex;
        val.uval = *idx;
        if (cu.indexing)
            return val;
        if (const auto resolved = resolve_addrx(views, cu, *idx)) {
            val.kind = AttrValue::Kind::Address;
            val.uval = *resolved;
        }
        return val;
    }
    case kDW_FORM_sec_offset: {
        const auto off = read_sized_uint(info_reader, cursor, cu.offset_size);
        if (!off || cursor > limit) return std::nullopt;
        val.kind = AttrValue::Kind::SecOffset;
        val.uval = *off;
        return val;
    }
    case kDW_FORM_ref_addr: {
        const std::uint8_t ref_sz = (cu.version == 2) ? cu.address_size : cu.offset_size;
        const auto off = read_sized_uint(info_reader, cursor, ref_sz);
        if (!off || cursor > limit) return std::nullopt;
        val.kind = AttrValue::Kind::DieRef;
        val.uval = entry_key(*off, cu.key_base);
        return val;
    }
    case kDW_FORM_ref1:
    case kDW_FORM_ref2:
    case kDW_FORM_ref4:
    case kDW_FORM_ref8:
    case kDW_FORM_ref_udata: {
        std::optional<std::uint64_t> rel;
        if (form == kDW_FORM_ref1) rel = read_sized_uint(info_reader, cursor, 1);
        else if (form == kDW_FORM_ref2) rel = read_sized_uint(info_reader, cursor, 2);
        else if (form == kDW_FORM_ref4) rel = read_sized_uint(info_reader, cursor, 4);
        else if (form == kDW_FORM_ref8) rel = read_sized_uint(info_reader, cursor, 8);
        else rel = read_uleb128(raw, cursor);
        if (!rel || cursor > limit) return std::nullopt;
        const auto abs_ref = checked_add_u64(static_cast<std::uint64_t>(cu.cu_start), *rel);
        val.kind = AttrValue::Kind::DieRef;
        val.uval = (abs_ref.has_value() && *abs_ref < static_cast<std::uint64_t>(cu.cu_end))
                       ? entry_key(*abs_ref, cu.key_base)
                       : std::numeric_limits<std::uint64_t>::max();
        return val;
    }
    case kDW_FORM_ref_sup4:
    case kDW_FORM_ref_sup8:
    case kDW_FORM_GNU_ref_alt: {
        const std::uint8_t ref_size = form == kDW_FORM_ref_sup4   ? std::uint8_t{4}
                                      : form == kDW_FORM_ref_sup8 ? std::uint8_t{8}
                                                                  : cu.offset_size;
        const auto off = read_sized_uint(info_reader, cursor, ref_size);
        if (!off || cursor > limit) return std::nullopt;
        val.kind = AttrValue::Kind::DieRef;
        val.uval = entry_key(*off, kSupplementaryBase);
        return val;
    }
    case kDW_FORM_block1:
    case kDW_FORM_block2:
    case kDW_FORM_block4:
    case kDW_FORM_block:
    case kDW_FORM_exprloc: {
        std::optional<std::uint64_t> len;
        if (form == kDW_FORM_block1) len = read_sized_uint(info_reader, cursor, 1);
        else if (form == kDW_FORM_block2) len = read_sized_uint(info_reader, cursor, 2);
        else if (form == kDW_FORM_block4) len = read_sized_uint(info_reader, cursor, 4);
        else len = read_uleb128(raw.subspan(0, limit), cursor);
        if (!len || cursor > limit || *len > limit - cursor) return std::nullopt;
        const auto sz = static_cast<std::size_t>(*len);
        val.kind = AttrValue::Kind::Block;
        if (sz <= 256) {
            val.block.assign(raw.begin() + static_cast<std::ptrdiff_t>(cursor),
                             raw.begin() + static_cast<std::ptrdiff_t>(cursor + sz));
        }
        cursor += sz;
        return val;
    }
    default:
        return std::nullopt;
    }
}

[[nodiscard]] std::optional<std::uint64_t> eval_member_location(const AttrValue& attr) noexcept {
    if (attr.kind == AttrValue::Kind::Uint || attr.kind == AttrValue::Kind::SecOffset) {
        return attr.uval;
    }
    if (attr.kind == AttrValue::Kind::Int && attr.sval >= 0) {
        return static_cast<std::uint64_t>(attr.sval);
    }
    if (attr.kind == AttrValue::Kind::Block && !attr.block.empty()) {
        std::size_t c = 0;
        const std::uint8_t op = attr.block[c++];
        // DW_OP_plus_uconst (0x23) or DW_OP_constu (0x10)
        if (op == 0x23u || op == 0x10u) {
            return read_uleb128(attr.block, c);
        }
        // DW_OP_consts (0x11)
        if (op == 0x11u) {
            const auto sv = read_sleb128(attr.block, c);
            if (sv && *sv >= 0) return static_cast<std::uint64_t>(*sv);
        }
        // DW_OP_lit0..DW_OP_lit31 (0x30..0x4f)
        if (op >= 0x30u && op <= 0x4fu) {
            return static_cast<std::uint64_t>(op - 0x30u);
        }
    }
    return std::nullopt;
}

struct DieNode {
    std::uint64_t offset = 0;
    std::uint64_t tag = 0;
    std::uint8_t address_size = 8;
    std::string comp_unit{};
    std::string name{};
    std::string linkage_name{};
    std::optional<std::uint64_t> byte_size{};
    std::optional<std::uint64_t> type_ref{};
    std::optional<std::uint64_t> spec_ref{};
    std::optional<std::uint64_t> low_pc{};
    std::optional<AttrValue> high_pc{};
    std::optional<std::uint64_t> member_offset{};
    std::optional<std::uint64_t> array_count{};
    std::uint32_t decl_line = 0;
    bool is_declaration = false;
    bool is_external = false;
    bool nonstandard_call = false;
    std::vector<std::uint64_t> child_offsets{};
};

struct DecodedDwarfLocation {
    std::string description{};
    std::optional<std::int64_t> frame_offset{};
};

[[nodiscard]] DecodedDwarfLocation decode_dwarf_var_location(
    const AttrValue& attr,
    std::uint8_t address_size) {
    if (attr.kind == AttrValue::Kind::SecOffset || attr.kind == AttrValue::Kind::Uint) {
        return DecodedDwarfLocation{.description = "<loclist>", .frame_offset = std::nullopt};
    }
    if (attr.kind != AttrValue::Kind::Block || attr.block.empty()) return {};

    auto reg_label = [&](std::uint64_t reg_no) -> std::string {
        if (address_size == 8u) {
            switch (reg_no) {
            case 0: return "rax"; case 1: return "rdx"; case 2: return "rcx"; case 3: return "rbx";
            case 4: return "rsi"; case 5: return "rdi"; case 6: return "rbp"; case 7: return "rsp";
            case 8: return "r8";  case 9: return "r9";  default: break;
            }
        } else if (address_size == 4u) {
            switch (reg_no) {
            case 0: return "eax"; case 1: return "ecx"; case 2: return "edx"; case 3: return "ebx";
            case 4: return "esp"; case 5: return "ebp"; case 6: return "esi"; case 7: return "edi";
            default: break;
            }
        }
        return "reg" + std::to_string(reg_no);
    };
    auto fmt_disp = [](std::string_view base, std::int64_t off) -> std::string {
        if (off == 0) return "[" + std::string(base) + "]";
        if (off < 0) {
            const std::uint64_t mag = static_cast<std::uint64_t>(-(off + 1)) + 1ULL;
            return "[" + std::string(base) + "-" + std::to_string(mag) + "]";
        }
        return "[" + std::string(base) + "+" + std::to_string(off) + "]";
    };

    std::size_t c = 0u;
    const std::uint8_t op = attr.block[c++];
    if (op == 0x91u) {
        if (const auto off = read_sleb128(attr.block, c)) {
            return DecodedDwarfLocation{.description = fmt_disp("fbreg", *off), .frame_offset = *off};
        }
    }
    if (op >= 0x70u && op <= 0x8fu) {
        const std::uint64_t reg_no = static_cast<std::uint64_t>(op - 0x70u);
        if (const auto off = read_sleb128(attr.block, c)) {
            const std::string rname = reg_label(reg_no);
            const bool frame_like = (rname == "rbp" || rname == "ebp" || rname == "rsp" ||
                                     rname == "esp" || reg_no == 29u || reg_no == 31u);
            return DecodedDwarfLocation{
                .description = fmt_disp(rname, *off),
                .frame_offset = frame_like ? std::optional<std::int64_t>(*off) : std::nullopt,
            };
        }
    }
    if (op == 0x92u) {
        const auto reg_no = read_uleb128(attr.block, c);
        const auto off = reg_no.has_value() ? read_sleb128(attr.block, c) : std::nullopt;
        if (reg_no.has_value() && off.has_value()) {
            return DecodedDwarfLocation{.description = fmt_disp(reg_label(*reg_no), *off), .frame_offset = *off};
        }
    }
    if (op >= 0x50u && op <= 0x6fu) {
        return DecodedDwarfLocation{.description = reg_label(static_cast<std::uint64_t>(op - 0x50u))};
    }
    if (op == 0x90u) {
        if (const auto reg_no = read_uleb128(attr.block, c)) {
            return DecodedDwarfLocation{.description = reg_label(*reg_no)};
        }
    }
    if (op == 0x03u) return DecodedDwarfLocation{.description = "<static_addr>"};
    return DecodedDwarfLocation{.description = "<dwarf_expr>"};
}

struct ResolvedTypeInfo {
    std::string name{};
    std::uint64_t byte_size = 0;
    bool is_array = false;
};

// Names what the processor passes for a type: the target of a typedef, an integer for an
// enumeration, and an untyped pointer for a function pointer.
[[nodiscard]] std::string
storage_type_name(std::optional<std::uint64_t> die_offset,
                  const std::unordered_map<std::uint64_t, DieNode>& dies) {
    std::string suffix;
    for (unsigned depth = 0; depth <= 16; ++depth) {
        if (!die_offset) {
            return "void" + suffix;
        }
        const auto it = dies.find(*die_offset);
        if (it == dies.end()) {
            return {};
        }
        const DieNode& die = it->second;
        switch (die.tag) {
        case kDW_TAG_typedef:
        case kDW_TAG_const_type:
        case kDW_TAG_volatile_type:
        case kDW_TAG_restrict_type:
        case kDW_TAG_atomic_type:
            break;
        case kDW_TAG_pointer_type:
        case kDW_TAG_reference_type:
        case kDW_TAG_rvalue_reference_type:
            suffix.insert(suffix.begin(), '*');
            break;
        case kDW_TAG_enumeration_type:
            return std::format("uint{}_t{}", die.byte_size.value_or(4) * 8, suffix);
        case kDW_TAG_subroutine_type:
            return "void" + suffix;
        case kDW_TAG_array_type:
            // Only a pointer to an array can be passed.
            return suffix.empty() ? std::string{} : "void" + suffix;
        default:
            return die.name.empty() ? std::string{} : die.name + suffix;
        }
        die_offset = die.type_ref;
    }
    return {};
}

[[nodiscard]] ResolvedTypeInfo resolve_die_type(
    std::optional<std::uint64_t> die_offset,
    const std::unordered_map<std::uint64_t, DieNode>& dies,
    std::uint8_t default_ptr_size,
    unsigned depth = 0) {
    if (!die_offset || depth > 16) {
        return ResolvedTypeInfo{.name = "void", .byte_size = 0};
    }
    const auto it = dies.find(*die_offset);
    if (it == dies.end()) {
        return ResolvedTypeInfo{.name = "unknown", .byte_size = 0};
    }
    const DieNode& d = it->second;
    const std::uint8_t ptr_size = d.address_size != 0 ? d.address_size : default_ptr_size;

    switch (d.tag) {
    case kDW_TAG_base_type:
        return ResolvedTypeInfo{
            .name = d.name.empty() ? "scalar" : d.name,
            .byte_size = d.byte_size.value_or(0),
        };
    case kDW_TAG_typedef: {
        const auto target = resolve_die_type(d.type_ref, dies, ptr_size, depth + 1);
        return ResolvedTypeInfo{
            .name = d.name.empty() ? target.name : d.name,
            .byte_size = d.byte_size.value_or(target.byte_size),
            .is_array = target.is_array,
        };
    }
    case kDW_TAG_const_type: {
        const auto inner = resolve_die_type(d.type_ref, dies, ptr_size, depth + 1);
        return ResolvedTypeInfo{.name = "const " + inner.name, .byte_size = inner.byte_size, .is_array = inner.is_array};
    }
    case kDW_TAG_volatile_type: {
        const auto inner = resolve_die_type(d.type_ref, dies, ptr_size, depth + 1);
        return ResolvedTypeInfo{.name = "volatile " + inner.name, .byte_size = inner.byte_size, .is_array = inner.is_array};
    }
    case kDW_TAG_restrict_type:
    case kDW_TAG_atomic_type:
        return resolve_die_type(d.type_ref, dies, ptr_size, depth + 1);
    case kDW_TAG_pointer_type: {
        const auto inner = resolve_die_type(d.type_ref, dies, ptr_size, depth + 1);
        return ResolvedTypeInfo{
            .name = inner.name + "*",
            .byte_size = d.byte_size.value_or(ptr_size),
        };
    }
    case kDW_TAG_reference_type: {
        const auto inner = resolve_die_type(d.type_ref, dies, ptr_size, depth + 1);
        return ResolvedTypeInfo{
            .name = inner.name + "&",
            .byte_size = d.byte_size.value_or(ptr_size),
        };
    }
    case kDW_TAG_rvalue_reference_type: {
        const auto inner = resolve_die_type(d.type_ref, dies, ptr_size, depth + 1);
        return ResolvedTypeInfo{
            .name = inner.name + "&&",
            .byte_size = d.byte_size.value_or(ptr_size),
        };
    }
    case kDW_TAG_array_type: {
        const auto elem = resolve_die_type(d.type_ref, dies, ptr_size, depth + 1);
        std::string dims;
        std::optional<std::uint64_t> total_elems = std::uint64_t{1};
        bool has_dim = false;
        for (const std::uint64_t child_off : d.child_offsets) {
            const auto cit = dies.find(child_off);
            if (cit != dies.end() && cit->second.tag == kDW_TAG_subrange_type) {
                if (cit->second.array_count.has_value()) {
                    const std::uint64_t cnt = *cit->second.array_count;
                    dims += "[" + std::to_string(cnt) + "]";
                    total_elems = total_elems.has_value()
                                      ? checked_mul_u64(*total_elems, cnt)
                                      : std::nullopt;
                    has_dim = true;
                } else {
                    dims += "[]";
                }
            }
        }
        if (dims.empty()) dims = "[]";
        const auto computed_sz =
            (has_dim && total_elems.has_value())
                ? checked_mul_u64(elem.byte_size, *total_elems)
                : std::optional<std::uint64_t>{0};
        const std::uint64_t sz = d.byte_size.value_or(computed_sz.value_or(0));
        return ResolvedTypeInfo{.name = elem.name + dims, .byte_size = sz, .is_array = true};
    }
    case kDW_TAG_structure_type:
    case kDW_TAG_class_type:
    case kDW_TAG_union_type: {
        const char* kw = (d.tag == kDW_TAG_union_type) ? "union " : (d.tag == kDW_TAG_class_type ? "class " : "struct ");
        const std::string nm = d.name.empty() ? (std::string(kw) + "<anon>") : d.name;
        return ResolvedTypeInfo{.name = nm, .byte_size = d.byte_size.value_or(0)};
    }
    case kDW_TAG_enumeration_type: {
        const std::string nm = d.name.empty() ? "enum <anon>" : ("enum " + d.name);
        return ResolvedTypeInfo{.name = nm, .byte_size = d.byte_size.value_or(4)};
    }
    case kDW_TAG_subroutine_type: {
        const auto ret = resolve_die_type(d.type_ref, dies, ptr_size, depth + 1);
        return ResolvedTypeInfo{.name = ret.name + "()", .byte_size = 0};
    }
    default:
        return ResolvedTypeInfo{
            .name = d.name.empty() ? "unknown" : d.name,
            .byte_size = d.byte_size.value_or(0),
        };
    }
}

struct UnitHeader {
    CompileUnitContext context{};
    std::uint64_t abbrev_offset = 0;
    std::size_t entries_offset = 0;
};

// Reads the header that starts at `cu_start` and ends no later than `cu_end`. `cursor` is just past the
// unit length. Returns nothing for a truncated header or an unsupported version.
[[nodiscard]] std::optional<UnitHeader> read_unit_header(const auto& views, std::size_t cu_start,
                                                         std::size_t cursor, std::size_t cu_end,
                                                         std::uint8_t offset_size) {
    const EndianReader reader(std::span<const std::uint8_t>(views.debug_info).first(cu_end), views.endian);
    const auto version = reader.read_u16(cursor);
    if (!version || *version < 2 || *version > 5) {
        return std::nullopt;
    }
    cursor += 2;

    UnitHeader unit;
    unit.context.cu_start = cu_start;
    unit.context.cu_end = cu_end;
    unit.context.version = *version;
    unit.context.offset_size = offset_size;

    std::uint8_t address_size = 0;
    std::size_t trailing_bytes = 0;
    if (*version >= 5) {
        const auto unit_type = reader.read_u8(cursor);
        const auto size = reader.read_u8(cursor + 1);
        if (!unit_type || !size) {
            return std::nullopt;
        }
        address_size = *size;
        cursor += 2;
        if (*unit_type == kDW_UT_skeleton || *unit_type == kDW_UT_split_compile) {
            trailing_bytes = 8u;
        } else if (*unit_type == kDW_UT_type || *unit_type == kDW_UT_split_type) {
            trailing_bytes = 8u + offset_size;
        }
    }
    const auto abbrev_offset = read_sized_uint(reader, cursor, offset_size);
    if (!abbrev_offset || cursor > cu_end) {
        return std::nullopt;
    }
    if (*version < 5) {
        const auto size = reader.read_u8(cursor);
        if (!size) {
            return std::nullopt;
        }
        address_size = *size;
        trailing_bytes = 1u;
    }
    if ((address_size != 4 && address_size != 8) || cu_end - cursor < trailing_bytes) {
        return std::nullopt;
    }
    unit.context.address_size = address_size;
    unit.abbrev_offset = *abbrev_offset;
    unit.entries_offset = cursor + trailing_bytes;
    return unit;
}

[[nodiscard]] std::vector<UnitHeader> read_unit_headers(const DwarfSectionViews& views) {
    const EndianReader reader(views.debug_info, views.endian);
    std::vector<UnitHeader> units;
    std::size_t cursor = 0;
    while (cursor <= views.debug_info.size() && views.debug_info.size() - cursor >= 4u) {
        const std::size_t cu_start = cursor;
        const auto length32 = reader.read_u32(cursor);
        if (!length32 || *length32 == 0) {
            break;
        }
        cursor += 4;
        std::uint8_t offset_size = 4;
        std::uint64_t unit_length = *length32;
        if (*length32 == 0xFFFF'FFFFu) {
            const auto length64 = reader.read_u64(cursor);
            if (!length64) break;
            cursor += 8;
            offset_size = 8;
            unit_length = *length64;
        }
        if (cursor > views.debug_info.size() || unit_length > views.debug_info.size() - cursor) {
            break;
        }
        const std::size_t cu_end = cursor + static_cast<std::size_t>(unit_length);
        if (auto unit = read_unit_header(views, cu_start, cursor, cu_end, offset_size)) {
            units.push_back(std::move(*unit));
        }
        cursor = cu_end;
    }
    return units;
}

[[nodiscard]] bool uses_cross_unit_references(std::span<const std::uint8_t> debug_abbrev,
                                              std::span<const UnitHeader> units) {
    std::unordered_set<std::uint64_t> checked_offsets;
    return std::ranges::any_of(units, [&](const UnitHeader& unit) {
        if (!checked_offsets.insert(unit.abbrev_offset).second) {
            return false;
        }
        const AbbrevTable abbrevs = parse_abbrev_table(debug_abbrev, unit.abbrev_offset);
        return std::ranges::any_of(abbrevs, [](const auto& entry) {
            return std::ranges::any_of(entry.second.attrs, [](const AbbrevAttrSpec& spec) {
                // DW_FORM_indirect stores the real form beside the value, so it may be a reference.
                return spec.form == kDW_FORM_ref_addr || spec.form == kDW_FORM_indirect;
            });
        });
    });
}

void parse_debug_info_units(const DwarfSectionViews& main_views, DwarfDebugData& out) {
    if (main_views.debug_info.empty() || main_views.debug_abbrev.empty()) {
        return;
    }

    std::unordered_map<std::uint64_t, DieNode> all_dies;
    std::unordered_map<std::uint64_t, DecodedDwarfLocation> var_locations;
    std::unordered_map<std::uint64_t, ResolvedTypeInfo> resolved_type_cache;
    std::vector<std::uint64_t> die_order;
    all_dies.reserve(8192u);
    var_locations.reserve(2048u);
    resolved_type_cache.reserve(1024u);
    die_order.reserve(8192u);

    auto flush_accumulated_dies = [&]() {
        if (die_order.empty()) return;
    auto resolve_cached_type = [&](std::optional<std::uint64_t> tref, std::uint8_t addr_sz) -> ResolvedTypeInfo {
        if (!tref.has_value()) return ResolvedTypeInfo{.name = "void", .byte_size = 0, .is_array = false};
        if (const auto tit = resolved_type_cache.find(*tref); tit != resolved_type_cache.end()) {
            return tit->second;
        }
        ResolvedTypeInfo r = resolve_die_type(tref, all_dies, addr_sz);
        resolved_type_cache.emplace(*tref, r);
        return r;
    };

    // Materialize `DwarfFunctionSymbol` and `DwarfAggregateType` records in DIE order.
    for (const std::uint64_t die_off : die_order) {
        const auto it = all_dies.find(die_off);
        if (it == all_dies.end()) continue;
        const DieNode& d = it->second;

        if (d.tag == kDW_TAG_subprogram && d.low_pc.has_value() && *d.low_pc != 0) {
            std::string name = d.name;
            std::string linkage = d.linkage_name;
            std::uint32_t decl_line = d.decl_line;

            // Follow `DW_AT_specification` / `DW_AT_abstract_origin` up to 4 hops if needed.
            std::optional<std::uint64_t> spec = d.spec_ref;
            for (unsigned hop = 0; hop < 4 && spec.has_value() && (name.empty() || linkage.empty()); ++hop) {
                const auto sit = all_dies.find(*spec);
                if (sit == all_dies.end()) break;
                if (name.empty() && !sit->second.name.empty()) name = sit->second.name;
                if (linkage.empty() && !sit->second.linkage_name.empty()) linkage = sit->second.linkage_name;
                if (decl_line == 0 && sit->second.decl_line != 0) decl_line = sit->second.decl_line;
                spec = sit->second.spec_ref;
            }

            if (name.empty() && linkage.empty()) {
                continue;
            }

            std::uint64_t fn_size = 0;
            if (d.high_pc.has_value()) {
                if (d.high_pc->kind == AttrValue::Kind::Address) {
                    if (d.high_pc->uval >= *d.low_pc) {
                        fn_size = d.high_pc->uval - *d.low_pc;
                    }
                } else if (d.high_pc->kind == AttrValue::Kind::Uint ||
                           (d.high_pc->kind == AttrValue::Kind::Int && d.high_pc->sval >= 0)) {
                    fn_size = d.high_pc->uval;
                }
            }

            std::optional<std::uint64_t> eff_ret_type = d.type_ref;
            if (!eff_ret_type.has_value() && d.spec_ref.has_value()) {
                std::optional<std::uint64_t> sref = d.spec_ref;
                for (unsigned hop = 0; hop < 4 && sref.has_value() && !eff_ret_type.has_value(); ++hop) {
                    const auto sit = all_dies.find(*sref);
                    if (sit == all_dies.end()) break;
                    eff_ret_type = sit->second.type_ref;
                    sref = sit->second.spec_ref;
                }
            }

            DwarfFunctionSymbol fn;
            fn.name = name.empty() ? linkage : name;
            fn.linkage_name = linkage;
            fn.comp_unit = d.comp_unit;
            fn.return_type = eff_ret_type.has_value()
                ? resolve_cached_type(eff_ret_type, d.address_size).name
                : std::string("void");
            fn.low_pc = *d.low_pc;
            fn.relative_address = (*d.low_pc >= main_views.static_image_base)
                ? (*d.low_pc - main_views.static_image_base)
                : *d.low_pc;
            fn.byte_size = fn_size;
            fn.decl_line = decl_line;
            fn.external = d.is_external;
            fn.nonstandard_call = d.nonstandard_call;
            fn.prototype.return_type = fn.return_type;
            fn.prototype.return_storage_type = storage_type_name(eff_ret_type, all_dies);
            // The out-of-line copy of an inlined function leaves some facts to its origin.
            std::optional<std::uint64_t> origin = d.spec_ref;
            for (unsigned hop = 0; hop < 4 && origin.has_value(); ++hop) {
                const auto oit = all_dies.find(*origin);
                if (oit == all_dies.end())
                    break;
                fn.external = fn.external || oit->second.is_external;
                for (const std::uint64_t child_off : oit->second.child_offsets) {
                    const auto cit = all_dies.find(child_off);
                    if (cit != all_dies.end() &&
                        cit->second.tag == kDW_TAG_unspecified_parameters) {
                        fn.prototype.variadic = true;
                    }
                }
                origin = oit->second.spec_ref;
            }

            constexpr std::size_t kMaxFnVars = 128u;
            auto collect_fn_vars = [&](auto& self, const DieNode& scope_die, unsigned depth, bool top_lvl) -> void {
                if (depth > 12u) return;
                for (const std::uint64_t child_off : scope_die.child_offsets) {
                    if (fn.parameters.size() + fn.locals.size() >= kMaxFnVars) return;
                    const auto cit = all_dies.find(child_off);
                    if (cit == all_dies.end()) continue;
                    const DieNode& ch = cit->second;
                    if (ch.tag == kDW_TAG_lexical_block) {
                        self(self, ch, depth + 1u, false);
                        continue;
                    }
                    if (ch.tag == kDW_TAG_unspecified_parameters && top_lvl) {
                        fn.prototype.variadic = true;
                        continue;
                    }
                    const bool is_param = (ch.tag == kDW_TAG_formal_parameter && top_lvl);
                    const bool is_local = (ch.tag == kDW_TAG_variable);
                    if (!is_param && !is_local) continue;

                    std::string vname = ch.name;
                    std::optional<std::uint64_t> vtype_ref = ch.type_ref;
                    std::optional<std::uint64_t> vbyte_sz = ch.byte_size;
                    std::optional<std::uint64_t> origin = ch.spec_ref;
                    for (unsigned hop = 0; hop < 4 && origin.has_value(); ++hop) {
                        const auto oit = all_dies.find(*origin);
                        if (oit == all_dies.end()) break;
                        if (vname.empty() && !oit->second.name.empty()) vname = oit->second.name;
                        if (!vtype_ref.has_value() && oit->second.type_ref.has_value()) vtype_ref = oit->second.type_ref;
                        if (!vbyte_sz.has_value() && oit->second.byte_size.has_value()) vbyte_sz = oit->second.byte_size;
                        origin = oit->second.spec_ref;
                    }
                    const auto loc_it = var_locations.find(ch.offset);
                    const ResolvedTypeInfo rtype = resolve_cached_type(vtype_ref, d.address_size);
                    if (is_param) {
                        fn.prototype.parameters.push_back(
                            {.name = vname,
                             .type = rtype.name,
                             .storage_type = storage_type_name(vtype_ref, all_dies)});
                    }
                    if (vname.empty() && loc_it == var_locations.end())
                        continue;
                    const DecodedDwarfLocation loc =
                        (loc_it != var_locations.end()) ? loc_it->second : DecodedDwarfLocation{};
                    DwarfVariableInfo vinfo{
                        .name = vname.empty() ? std::string("<unnamed>") : std::move(vname),
                        .type_name = rtype.name,
                        .byte_size = vbyte_sz.value_or(rtype.byte_size),
                        .location = loc.description,
                        .frame_offset = loc.frame_offset,
                        .is_parameter = is_param,
                        .is_buffer = rtype.is_array || (rtype.name.find('[') != std::string::npos),
                    };
                    if (is_param) fn.parameters.push_back(std::move(vinfo));
                    else fn.locals.push_back(std::move(vinfo));
                }
            };
            collect_fn_vars(collect_fn_vars, d, 0u, true);
            out.functions.push_back(std::move(fn));
            continue;
        }

        if ((d.tag == kDW_TAG_structure_type || d.tag == kDW_TAG_class_type || d.tag == kDW_TAG_union_type) &&
            !d.is_declaration && !d.name.empty() && d.byte_size.has_value()) {
            DwarfAggregateType agg;
            agg.name = d.name;
            agg.kind = (d.tag == kDW_TAG_union_type)
                ? DwarfAggregateKind::Union
                : (d.tag == kDW_TAG_class_type ? DwarfAggregateKind::Class : DwarfAggregateKind::Struct);
            agg.byte_size = *d.byte_size;

            for (const std::uint64_t child_off : d.child_offsets) {
                const auto cit = all_dies.find(child_off);
                if (cit == all_dies.end() || cit->second.tag != kDW_TAG_member) {
                    continue;
                }
                const DieNode& mem = cit->second;
                const ResolvedTypeInfo mtype = resolve_cached_type(mem.type_ref, d.address_size);
                DwarfMemberInfo info;
                info.name = mem.name.empty() ? "<anon>" : mem.name;
                info.type_name = mtype.name;
                info.byte_offset = mem.member_offset.value_or(0);
                info.byte_size = mem.byte_size.value_or(mtype.byte_size);
                agg.members.push_back(std::move(info));
            }
            out.types.push_back(std::move(agg));
        }
    }


        all_dies.clear();
        var_locations.clear();
        resolved_type_cache.clear();
        die_order.clear();
    };


    std::vector<UnitHeader> units = read_unit_headers(main_views);
    // A unit may name an entry in any other unit, before or after it. When such references exist,
    // every entry has to stay available until all units are read.
    const bool references_cross_units =
        main_views.supplementary != nullptr ||
        uses_cross_unit_references(main_views.debug_abbrev, units);
    if (main_views.supplementary) {
        for (UnitHeader& unit : read_unit_headers(*main_views.supplementary)) {
            unit.context.key_base = kSupplementaryBase;
            units.push_back(std::move(unit));
        }
    }

    for (const UnitHeader& unit : units) {
        CompileUnitContext cu = unit.context;
        const DwarfSectionViews& views =
            cu.key_base == 0 ? main_views : *main_views.supplementary;
        const std::size_t cu_end = cu.cu_end;
        const std::span<const std::uint8_t> cu_bytes =
            std::span<const std::uint8_t>(views.debug_info).first(cu_end);
        const EndianReader cu_reader(cu_bytes, views.endian);
        const AbbrevTable abbrevs = parse_abbrev_table(views.debug_abbrev, unit.abbrev_offset);
        std::size_t cursor = unit.entries_offset;

        std::vector<std::uint64_t> parent_stack;
        bool is_root_die = true;

        while (cursor < cu_end) {
            const std::uint64_t die_offset = entry_key(cursor, cu.key_base);
            const auto abbrev_code = read_uleb128(cu_bytes, cursor);
            if (!abbrev_code || cursor > cu_end) {
                break;
            }
            if (*abbrev_code == 0) {
                if (!parent_stack.empty()) {
                    parent_stack.pop_back();
                }
                continue;
            }

            const auto ait = abbrevs.find(*abbrev_code);
            if (ait == abbrevs.end()) {
                break;
            }
            const AbbrevDecl& decl = ait->second;

            DieNode node;
            node.offset = die_offset;
            node.tag = decl.tag;
            node.address_size = cu.address_size;
            node.comp_unit = cu.comp_unit_name;

            std::optional<std::uint64_t> deferred_root_name_strx;
            std::optional<std::uint64_t> deferred_root_low_pc_addrx;
            std::optional<std::uint64_t> upper_bound;
            bool attrs_ok = true;

            for (const AbbrevAttrSpec& spec : decl.attrs) {
                const auto val = read_form_value(views, cu_reader, cursor, cu_end, cu, spec.form, spec.implicit_const);
                if (!val) {
                    attrs_ok = false;
                    break;
                }

                switch (spec.name) {
                case kDW_AT_str_offsets_base:
                    if (is_root_die && (val->kind == AttrValue::Kind::SecOffset || val->kind == AttrValue::Kind::Uint)) {
                        cu.str_offsets_base = val->uval;
                    }
                    break;
                case kDW_AT_addr_base:
                case kDW_AT_GNU_addr_base:
                    if (is_root_die && (val->kind == AttrValue::Kind::SecOffset || val->kind == AttrValue::Kind::Uint)) {
                        cu.addr_base = val->uval;
                    }
                    break;
                case kDW_AT_name:
                    if (!val->str.empty()) {
                        node.name = val->str;
                    } else if (is_root_die && val->kind == AttrValue::Kind::StrxIndex) {
                        deferred_root_name_strx = val->uval;
                    }
                    break;
                case kDW_AT_linkage_name:
                case kDW_AT_MIPS_linkage_name:
                    if (!val->str.empty()) {
                        node.linkage_name = val->str;
                    }
                    break;
                case kDW_AT_byte_size:
                    if (val->kind == AttrValue::Kind::Uint) node.byte_size = val->uval;
                    else if (val->kind == AttrValue::Kind::Int && val->sval >= 0) node.byte_size = static_cast<std::uint64_t>(val->sval);
                    break;
                case kDW_AT_type:
                    if (val->kind == AttrValue::Kind::DieRef) node.type_ref = val->uval;
                    break;
                case kDW_AT_specification:
                case kDW_AT_abstract_origin:
                    if (val->kind == AttrValue::Kind::DieRef) node.spec_ref = val->uval;
                    break;
                case kDW_AT_low_pc:
                    if (val->kind == AttrValue::Kind::Address) {
                        node.low_pc = val->uval;
                    } else if (is_root_die && val->kind == AttrValue::Kind::AddrxIndex) {
                        deferred_root_low_pc_addrx = val->uval;
                    }
                    break;
                case kDW_AT_high_pc:
                    node.high_pc = *val;
                    break;
                case kDW_AT_location:
                    if (decl.tag == kDW_TAG_formal_parameter || decl.tag == kDW_TAG_variable) {
                        var_locations.emplace(
                            die_offset, decode_dwarf_var_location(*val, cu.address_size));
                    }
                    break;
                case kDW_AT_data_member_location:
                    node.member_offset = eval_member_location(*val);
                    break;
                case kDW_AT_count:
                    if (val->kind == AttrValue::Kind::Uint) node.array_count = val->uval;
                    else if (val->kind == AttrValue::Kind::Int && val->sval >= 0) node.array_count = static_cast<std::uint64_t>(val->sval);
                    break;
                case kDW_AT_upper_bound:
                    if (val->kind == AttrValue::Kind::Uint) upper_bound = val->uval;
                    else if (val->kind == AttrValue::Kind::Int && val->sval >= 0) upper_bound = static_cast<std::uint64_t>(val->sval);
                    break;
                case kDW_AT_decl_line:
                    if (val->kind == AttrValue::Kind::Uint || (val->kind == AttrValue::Kind::Int && val->sval >= 0)) {
                        node.decl_line = static_cast<std::uint32_t>(val->uval);
                    }
                    break;
                case kDW_AT_declaration:
                    node.is_declaration = (val->uval != 0);
                    break;
                case kDW_AT_calling_convention:
                    node.nonstandard_call = (val->uval == kDW_CC_nocall);
                    break;
                case kDW_AT_external:
                    node.is_external = (val->uval != 0);
                    break;
                default:
                    break;
                }
            }

            if (!attrs_ok) {
                break;
            }

            if (!node.array_count.has_value() && upper_bound.has_value()) {
                node.array_count = checked_add_u64(*upper_bound, 1u);
            }

            if (is_root_die) {
                if (deferred_root_name_strx.has_value()) {
                    node.name = resolve_strx(views, cu, *deferred_root_name_strx);
                }
                if (deferred_root_low_pc_addrx.has_value()) {
                    node.low_pc = resolve_addrx(views, cu, *deferred_root_low_pc_addrx);
                }
                if (node.tag == kDW_TAG_compile_unit || node.tag == kDW_TAG_partial_unit || node.tag == kDW_TAG_type_unit) {
                    cu.comp_unit_name = node.name;
                    node.comp_unit = cu.comp_unit_name;
                }
                is_root_die = false;
            }

            if (!parent_stack.empty()) {
                if (auto pit = all_dies.find(parent_stack.back()); pit != all_dies.end()) {
                    pit->second.child_offsets.push_back(node.offset);
                }
            }

            if (decl.has_children) {
                parent_stack.push_back(node.offset);
            }

            const std::uint64_t offset = node.offset;
            die_order.push_back(offset);
            all_dies.try_emplace(offset, std::move(node));
        }

        if (!references_cross_units && die_order.size() >= 4096u) {
            flush_accumulated_dies();
        }
    }

    flush_accumulated_dies();

    // Deduplicate aggregate types by (name, byte_size, member count) while keeping richest definition.
    std::ranges::sort(out.types, [](const DwarfAggregateType& a, const DwarfAggregateType& b) {
        if (a.name != b.name) return a.name < b.name;
        if (a.members.size() != b.members.size()) return a.members.size() > b.members.size();
        return a.byte_size > b.byte_size;
    });
    out.types.erase(
        std::ranges::unique(out.types, [](const DwarfAggregateType& a, const DwarfAggregateType& b) {
            return a.name == b.name && a.byte_size == b.byte_size;
        }).begin(),
        out.types.end());

    // Sort and deduplicate functions by (low_pc, linkage_name, name).
    std::ranges::sort(out.functions, [](const DwarfFunctionSymbol& a, const DwarfFunctionSymbol& b) {
        if (a.low_pc != b.low_pc) return a.low_pc < b.low_pc;
        if (a.byte_size != b.byte_size) return a.byte_size > b.byte_size;
        return a.name < b.name;
    });
    out.functions.erase(
        std::ranges::unique(out.functions, [](const DwarfFunctionSymbol& a, const DwarfFunctionSymbol& b) {
            return a.low_pc == b.low_pc && a.name == b.name;
        }).begin(),
        out.functions.end());
}

struct DwarfIssue {
    enum Kind { malformed, unsupported, skipped } kind = malformed;
    const char* code = nullptr;
    const char* needed = nullptr;
    explicit operator bool() const noexcept { return code != nullptr; }

    void count(index::Counts& counts) const {
        switch (kind) {
        case malformed:
            ++counts.malformed;
            break;
        case unsupported:
            ++counts.unsupported;
            break;
        case skipped:
            ++counts.skipped;
            break;
        }
    }
};

struct DwarfStream {
    index::Sink& sink;
    const IBinaryImage& image;
    index::CallRecordSink* calls = sink.calls();

    void gap(const index::Counts& counts, const std::string& locator, const char* code,
             const char* needed, std::optional<std::uint64_t> start = {},
             std::optional<std::uint64_t> end = {}) const {
        sink.gap({counts.family, counts.unit, locator, code, needed, start, end});
    }

    void reject(index::Counts& counts, const std::string& locator, DwarfIssue issue) const {
        issue.count(counts);
        gap(counts, locator, issue.code, issue.needed);
    }

    [[nodiscard]] bool mapped(std::uint64_t start, std::uint64_t end, bool endpoint = false) const {
        if (start < image.image_base() || start > end || (!endpoint && start == end))
            return false;
        const auto covers = [&](const auto& region) {
            return region.executable && region.virtual_size != 0 &&
                   start >= region.virtual_address &&
                   end - region.virtual_address <= region.virtual_size;
        };
        return std::ranges::any_of(image.segments(),
                                   [&](const Segment& seg) {
                                       return seg.type == 1 && covers(seg); // PT_LOAD
                                   }) ||
               std::ranges::any_of(image.sections(), covers);
    }
};

[[nodiscard]] index::Counts dwarf_counts(std::string family, const std::string& unit,
                                         std::string basis) {
    index::Counts counts;
    counts.family = std::move(family);
    counts.unit = unit;
    counts.basis = std::move(basis);
    return counts;
}

struct Contribution {
    std::size_t start{}, body{}, end{};
    std::uint8_t width{};
};

[[nodiscard]] std::optional<Contribution> contribution(const EndianReader& reader,
                                                       std::size_t start) {
    const auto length32 = reader.read_u32(start);
    if (!length32 || *length32 == 0 || (*length32 >= 0xfffffff0u && *length32 != 0xffffffffu))
        return {};
    std::size_t cursor = start + 4;
    std::uint64_t length = *length32;
    std::uint8_t width = 4;
    if (length == 0xffffffffu) {
        const auto length64 = reader.read_u64(cursor);
        if (!length64 || *length64 == 0)
            return {};
        length = *length64;
        cursor += 8;
        width = 8;
    }
    if (length > reader.size() - cursor)
        return {};
    return Contribution{start, cursor, cursor + static_cast<std::size_t>(length), width};
}

// Validate against this CU's contribution, not the remainder of a multi-CU section.
[[nodiscard]] std::optional<std::uint64_t> indexed_value(DwarfBytes table, Endianness endian,
                                                         const CompileUnitContext& cu,
                                                         std::uint64_t index, bool address) {
    const auto base = address ? cu.addr_base : cu.str_offsets_base;
    const auto width = address ? cu.address_size : cu.offset_size;
    const auto header = cu.offset_size == 8 ? 16u : 8u;
    if (base > table.size() || base < header)
        return {};
    const EndianReader reader(table, endian);
    const auto bounds = contribution(reader, static_cast<std::size_t>(base - header));
    if (!bounds || bounds->width != cu.offset_size || bounds->end < base ||
        reader.read_u16(bounds->body).value_or(0) != 5 ||
        (address && (table[bounds->body + 2] != cu.address_size || table[bounds->body + 3] != 0))) {
        return {};
    }
    const auto pos = checked_entry_offset(base, index, width, bounds->end);
    if (!pos)
        return {};
    auto cursor = static_cast<std::size_t>(*pos);
    return read_sized_uint(reader, cursor, width);
}

[[nodiscard]] std::optional<std::string> index_string(const auto& views,
                                                      const CompileUnitContext& cu,
                                                      std::uint64_t form, const AttrValue& value,
                                                      std::size_t limit = SIZE_MAX) {
    if (value.str.size() > limit)
        return {};
    if (form == kDW_FORM_string)
        return value.str;
    const DwarfBytes table = form == kDW_FORM_line_strp ? views.debug_line_str : views.debug_str;
    std::optional<std::uint64_t> offset;
    if (form == kDW_FORM_strp || form == kDW_FORM_line_strp) {
        offset = value.uval;
    } else if (value.kind == AttrValue::Kind::StrxIndex) {
        offset = indexed_value(views.debug_str_offsets, views.endian, cu, value.uval, false);
    }
    if (!offset || *offset >= table.size())
        return {};
    auto cursor = static_cast<std::size_t>(*offset);
    const auto end = limit < table.size() - cursor ? cursor + limit + 1 : table.size();
    return read_c_string(table.first(end), cursor, end);
}

struct LineFileEntry {
    std::string path{};
    std::uint64_t dir_index = 0;
    std::string digest{};
};

[[nodiscard]] std::pair<std::string, std::string> compose_line_file_paths(
    std::span<const std::string> directories,
    std::span<const LineFileEntry> files,
    std::uint16_t version,
    std::uint64_t file_index) {
    // DWARF v2..v4 uses 1-based file/directory indices (dir 0 = compilation dir);
    // DWARF v5 uses 0-based file/directory indices!
    std::size_t fidx = 0;
    if (version >= 5) {
        if (file_index < files.size()) {
            fidx = static_cast<std::size_t>(file_index);
        } else if (file_index == 1 && files.size() == 1) {
            fidx = 0;
        } else {
            return {};
        }
    } else {
        if (file_index == 0 || file_index > files.size()) return {};
        fidx = static_cast<std::size_t>(file_index - 1u);
    }

    const LineFileEntry& fe = files[fidx];
    std::string dir;
    if (version >= 5) {
        if (fe.dir_index < directories.size()) {
            dir = directories[static_cast<std::size_t>(fe.dir_index)];
        }
    } else {
        if (fe.dir_index > 0 && fe.dir_index <= directories.size()) {
            dir = directories[static_cast<std::size_t>(fe.dir_index - 1u)];
        }
    }

    std::string full = fe.path;
    const bool is_abs = !fe.path.empty() &&
                        (fe.path[0] == '/' || fe.path[0] == '\\' ||
                         (fe.path.size() > 1 && fe.path[1] == ':'));
    if (!is_abs && !dir.empty()) {
        const char sep = (dir.find('\\') != std::string::npos) ? '\\' : '/';
        if (dir.back() == '/' || dir.back() == '\\') {
            full = dir + fe.path;
        } else {
            full = dir + sep + fe.path;
        }
    }

    const std::size_t slash = full.find_last_of("/\\");
    std::string base = (slash == std::string::npos) ? full : full.substr(slash + 1u);
    return {std::move(full), std::move(base)};
}

struct LineTable {
    std::vector<std::string> directories;
    std::vector<LineFileEntry> files;
    std::uint16_t version{};
    std::string comp_dir;
    bool header_complete{};

    [[nodiscard]] bool source(std::uint64_t file, std::string& path, std::string& digest) const {
        if (!header_complete || (version < 5 && file == 0))
            return false;
        const auto idx = version >= 5 ? file : file - 1;
        if (idx >= files.size())
            return false;
        const auto& entry = files[static_cast<std::size_t>(idx)];
        const auto absolute = [](const std::string& s) {
            return s.starts_with('/') || s.starts_with('\\') || (s.size() > 1 && s[1] == ':');
        };
        if (entry.path.empty())
            return false;
        if (!absolute(entry.path) && entry.dir_index != 0 &&
            (version >= 5 ? entry.dir_index >= directories.size()
                          : entry.dir_index > directories.size())) {
            return false;
        }
        path = compose_line_file_paths(directories, files, version, file).first;
        if (!absolute(path) && !comp_dir.empty() &&
            !(version >= 5 && entry.dir_index == 0 && !directories.empty())) {
            const auto sep = comp_dir.find('\\') != std::string::npos ? '\\' : '/';
            path =
                comp_dir +
                (comp_dir.ends_with('/') || comp_dir.ends_with('\\') ? "" : std::string(1, sep)) +
                path;
        }
        digest = entry.digest;
        return true;
    }
};

struct LineRegs {
    std::uint64_t address = 0;
    std::uint64_t op_index = 0;
    std::uint64_t file = 1;
    std::int64_t line = 1;
    std::uint64_t column = 0;
    bool is_stmt = false;
    std::uint64_t discriminator = 0;
};

struct IndexLines {
    const DwarfStream& stream;
    const CompileUnitContext& cu;
    index::Counts rows;
    std::optional<index::Line> pending;

    void close(std::optional<std::uint64_t> next) {
        if (!pending)
            return;
        auto& line = *pending;
        const auto base = stream.image.image_base();
        const auto va = line.start + base;
        if (next && *next < va) {
            stream.reject(rows, line.locator,
                          {DwarfIssue::malformed, "decreasing-address",
                           "Monotone addresses within one line sequence"});
        } else if (va == UINT64_MAX || !stream.mapped(va, next && *next > va ? *next : va + 1)) {
            stream.reject(
                rows, line.locator,
                {DwarfIssue::skipped, "unmapped-line", "Line span in executable image bytes"});
        } else {
            if (next && *next > va) {
                line.end = *next - base;
            } else {
                stream.gap(rows, line.locator, next ? "zero-width-line" : "unknown-line-end",
                           "A distinct next address or end_sequence in this sequence", line.start);
            }
            stream.sink.line(line);
            ++rows.emitted;
        }
        pending.reset();
    }

    void row(const LineTable& table, const LineRegs& regs, std::size_t offset) {
        if (!stream.sink.wants_line_spans())
            return;
        close(regs.address);
        ++rows.read;
        index::Line line;
        line.locator = std::format(".debug_line:{:x}", offset);
        line.unit = rows.unit;
        if (regs.line == 0 || regs.address < stream.image.image_base()) {
            stream.reject(rows, line.locator,
                          {DwarfIssue::skipped, "no-line-attribution",
                           "Nonzero source line and image address"});
            return;
        }
        if (!std::in_range<std::uint32_t>(regs.line) ||
            !std::in_range<std::uint32_t>(regs.column) ||
            !std::in_range<std::uint32_t>(regs.discriminator) ||
            !table.source(regs.file, line.source, line.source_digest)) {
            stream.reject(rows, line.locator,
                          {DwarfIssue::malformed, "invalid-line",
                           "Valid file, directory, line, column and discriminator"});
            return;
        }
        line.start = regs.address - stream.image.image_base();
        line.line = static_cast<std::uint32_t>(regs.line);
        line.column = static_cast<std::uint32_t>(regs.column);
        line.discriminator = static_cast<std::uint32_t>(regs.discriminator);
        pending = std::move(line);
    }
};

[[nodiscard]] std::string bytes_to_lower_hex(std::span<const std::uint8_t> bytes);

[[nodiscard]] DwarfIssue parse_line_unit(const auto& views, Contribution bounds, LineTable& table,
                                         DwarfDebugData* out, IndexLines* index) {
    constexpr DwarfIssue bad{DwarfIssue::malformed, "malformed-line-unit",
                             "A complete line header and valid opcode operands"};
    constexpr DwarfIssue unsupported{
        DwarfIssue::unsupported, "unsupported-line-unit",
        "DWARF v2-v5, flat addresses and one operation per instruction"};
    auto cursor = bounds.body;
    const auto unit_end = bounds.end;
    const std::span<const std::uint8_t> unit_bytes =
        std::span<const std::uint8_t>(views.debug_line).first(unit_end);
    const EndianReader unit_reader(unit_bytes, views.endian);

    const auto version = unit_reader.read_u16(cursor);
    if (!version)
        return bad;
    if (*version < 2 || *version > 5)
        return unsupported;
    cursor += 2;

    const std::uint8_t offset_size = bounds.width;
    std::uint8_t address_size =
        index && index->cu.cu_end ? index->cu.address_size : views.default_address_size;
    if (*version >= 5) {
        if (unit_end - cursor < 2u)
            return bad;
        const auto addr_sz = unit_reader.read_u8(cursor);
        const auto seg_sz = unit_reader.read_u8(cursor + 1);
        if (!addr_sz || !seg_sz)
            return bad;
        if (index && (*seg_sz != 0 || (*addr_sz != 4 && *addr_sz != 8)))
            return unsupported;
        cursor += 2;
        address_size = *addr_sz;
    }

    const auto header_len = read_sized_uint(unit_reader, cursor, offset_size);
    if (!header_len || cursor > unit_end || *header_len > unit_end - cursor) {
        return bad;
    }
    const std::size_t program_start = cursor + static_cast<std::size_t>(*header_len);
    const std::span<const std::uint8_t> header_bytes = unit_bytes.subspan(0, program_start);
    const EndianReader header_reader(header_bytes, views.endian);

    const auto min_inst_len = header_reader.read_u8(cursor++);
    std::uint8_t max_ops_per_inst = 1;
    if (*version >= 4) {
        const auto mops = header_reader.read_u8(cursor++);
        if (!mops || (index && *mops == 0))
            return bad;
        if (index && *mops > 1)
            return unsupported;
        max_ops_per_inst = (*mops == 0) ? 1 : *mops;
    }
    const auto default_is_stmt = header_reader.read_u8(cursor++);
    const auto line_base_u8 = header_reader.read_u8(cursor++);
    const auto line_range = header_reader.read_u8(cursor++);
    const auto opcode_base = header_reader.read_u8(cursor++);
    if (!min_inst_len || !default_is_stmt || !line_base_u8 || !line_range || !opcode_base ||
        *min_inst_len == 0 || *line_range == 0 || *opcode_base == 0) {
        return bad;
    }
    const auto line_base = static_cast<std::int8_t>(*line_base_u8);

    std::vector<std::uint8_t> std_opcode_lengths(*opcode_base, 0);
    bool opcodes_ok = true;
    for (std::uint8_t i = 1; i < *opcode_base; ++i) {
        const auto n = header_reader.read_u8(cursor++);
        if (!n) {
            opcodes_ok = false;
            break;
        }
        std_opcode_lengths[i] = *n;
    }
    if (!opcodes_ok || cursor > program_start)
        return bad;

    auto& directories = table.directories;
    auto& files = table.files;
    table.version = *version;

    CompileUnitContext line_cu;
    line_cu.indexing = index != nullptr;
    if (index)
        line_cu.str_offsets_base = index->cu.str_offsets_base;
    line_cu.version = *version;
    line_cu.offset_size = offset_size;
    line_cu.address_size = address_size;

    if (*version >= 5) {
        // Directory format + entries
        const auto dir_fmt_cnt = header_reader.read_u8(cursor++);
        if (!dir_fmt_cnt)
            return bad;
        std::vector<std::pair<std::uint64_t, std::uint64_t>> dir_fmt;
        bool ok = true;
        for (std::uint8_t i = 0; i < *dir_fmt_cnt; ++i) {
            const auto ct = read_uleb128(header_bytes, cursor);
            const auto fm = read_uleb128(header_bytes, cursor);
            if (!ct || !fm) {
                ok = false;
                break;
            }
            dir_fmt.emplace_back(*ct, *fm);
        }
        const auto dir_cnt = ok ? read_uleb128(header_bytes, cursor) : std::nullopt;
        if (!dir_cnt || (*dir_cnt > 0 && dir_fmt.empty()))
            return bad;
        if (*dir_cnt > 65536u)
            return {DwarfIssue::unsupported, "directory-limit",
                    "At most 65536 directories per line unit"};
        for (std::uint64_t d = 0; d < *dir_cnt && ok; ++d) {
            std::string dpath;
            for (const auto& [ct, fm] : dir_fmt) {
                const auto v =
                    read_form_value(views, header_reader, cursor, program_start, line_cu, fm, 0);
                if (!v) {
                    ok = false;
                    break;
                }
                if (ct == kDW_LNCT_path) {
                    if (!index)
                        dpath = v->str;
                    else if (auto path = index_string(views, line_cu, fm, *v))
                        dpath = std::move(*path);
                    else
                        return bad;
                }
            }
            directories.push_back(std::move(dpath));
        }

        // File format + entries
        if (!ok)
            return bad;
        const auto file_fmt_cnt = header_reader.read_u8(cursor++);
        if (!file_fmt_cnt)
            return bad;
        std::vector<std::pair<std::uint64_t, std::uint64_t>> file_fmt;
        for (std::uint8_t i = 0; i < *file_fmt_cnt; ++i) {
            const auto ct = read_uleb128(header_bytes, cursor);
            const auto fm = read_uleb128(header_bytes, cursor);
            if (!ct || !fm) {
                ok = false;
                break;
            }
            file_fmt.emplace_back(*ct, *fm);
        }
        const auto file_cnt = ok ? read_uleb128(header_bytes, cursor) : std::nullopt;
        if (!file_cnt || (*file_cnt > 0 && file_fmt.empty()))
            return bad;
        if (*file_cnt > 262144u)
            return {DwarfIssue::unsupported, "file-limit", "At most 262144 files per line unit"};
        for (std::uint64_t f = 0; f < *file_cnt && ok; ++f) {
            LineFileEntry fe;
            for (const auto& [ct, fm] : file_fmt) {
                const auto v =
                    read_form_value(views, header_reader, cursor, program_start, line_cu, fm, 0);
                if (!v) {
                    ok = false;
                    break;
                }
                if (ct == kDW_LNCT_path) {
                    if (!index)
                        fe.path = v->str;
                    else if (auto path = index_string(views, line_cu, fm, *v))
                        fe.path = std::move(*path);
                    else
                        return bad;
                } else if (ct == kDW_LNCT_directory_index) {
                    if (index && v->kind != AttrValue::Kind::Uint)
                        return bad;
                    fe.dir_index = v->uval;
                } else if (index && ct == kDW_LNCT_MD5) {
                    if (fm != kDW_FORM_data16)
                        return bad;
                    const auto hash = header_bytes.subspan(cursor - 16, 16);
                    if (std::ranges::any_of(hash, [](std::uint8_t byte) { return byte != 0; }))
                        fe.digest = "md5:" + bytes_to_lower_hex(hash);
                }
            }
            files.push_back(std::move(fe));
        }
        if (!ok)
            return bad;
    } else {
        bool dirs_done = false;
        bool files_done = false;
        while (cursor < program_start) {
            const auto d = read_c_string(header_bytes, cursor, index ? program_start : 4096u);
            if (!d || d->empty()) {
                dirs_done = d.has_value();
                break;
            }
            directories.push_back(*d);
        }
        while (cursor < program_start) {
            const auto fn = read_c_string(header_bytes, cursor, index ? program_start : 4096u);
            if (!fn || fn->empty()) {
                files_done = fn.has_value();
                break;
            }
            const auto dir_idx = read_uleb128(header_bytes, cursor);
            const auto mtime = read_uleb128(header_bytes, cursor);
            const auto fsz = read_uleb128(header_bytes, cursor);
            if (!dir_idx || !mtime || !fsz)
                break;
            files.push_back(LineFileEntry{.path = *fn, .dir_index = *dir_idx});
        }
        if (index && (!dirs_done || !files_done))
            return bad;
    }
    if (index && cursor != program_start)
        return bad;
    table.header_complete = true;

    // Execute the `.debug_line` bytecode program.
    cursor = program_start;
    const auto reset_regs = [&]() -> LineRegs {
        return LineRegs{
            .address = 0,
            .op_index = 0,
            .file = 1,
            .line = 1,
            .column = 0,
            .is_stmt = (*default_is_stmt != 0),
        };
    };
    LineRegs regs = reset_regs();
    bool overflow = false;
    bool in_sequence = false;

    const auto advance_addr = [&](std::uint64_t op_advance) {
        const auto total = checked_add_u64(regs.op_index, op_advance);
        const auto ops = total.value_or(std::numeric_limits<std::uint64_t>::max());
        const auto delta = checked_mul_u64(*min_inst_len, ops / max_ops_per_inst);
        const auto address = checked_add_u64(regs.address, delta.value_or(0));
        regs.address = address.value_or(0);
        regs.op_index = ops % max_ops_per_inst;
        overflow = !total || !delta || !address ||
                   (address_size == 4 && !std::in_range<std::uint32_t>(regs.address));
    };

    const auto advance_line_checked = [&](std::int64_t delta) {
        if ((delta > 0 && regs.line > std::numeric_limits<std::int64_t>::max() - delta) ||
            (delta < 0 && regs.line < std::numeric_limits<std::int64_t>::min() - delta)) {
            overflow = true;
        }
        // Perform addition in unsigned domain to avoid signed integer overflow UB on hostile
        // SLEB128.
        regs.line = static_cast<std::int64_t>(static_cast<std::uint64_t>(regs.line) +
                                              static_cast<std::uint64_t>(delta));
    };

    const auto emit_row = [&]() {
        if (index) {
            if (!overflow)
                index->row(table, regs, cursor - 1);
            regs.discriminator = 0;
            return;
        }
        if (regs.address == 0 || regs.line <= 0) {
            return;
        }
        auto [full_path, base_name] =
            compose_line_file_paths(directories, files, *version, regs.file);
        if (full_path.empty() && base_name.empty()) {
            return;
        }
        DwarfLineEntry entry;
        entry.address = regs.address;
        entry.relative_address = (regs.address >= views.static_image_base)
                                     ? (regs.address - views.static_image_base)
                                     : regs.address;
        entry.file_path = std::move(full_path);
        entry.file_name = std::move(base_name);
        entry.line = static_cast<std::uint32_t>(regs.line);
        entry.column = static_cast<std::uint32_t>(regs.column);
        entry.is_stmt = regs.is_stmt;
        out->lines.push_back(std::move(entry));
    };

    while (cursor < unit_end) {
        in_sequence = true;
        const std::uint8_t op = unit_bytes[cursor++];
        if (op == 0) {
            // Extended opcode
            const auto ext_len = read_uleb128(unit_bytes, cursor);
            if (!ext_len || *ext_len == 0 || cursor > unit_end || *ext_len > unit_end - cursor) {
                return bad;
            }
            const std::size_t ext_end = cursor + static_cast<std::size_t>(*ext_len);
            const std::span<const std::uint8_t> ext_bytes = unit_bytes.subspan(0, ext_end);
            const EndianReader ext_reader(ext_bytes, views.endian);
            const std::uint8_t ext_op = ext_bytes[cursor++];
            switch (ext_op) {
            case kDW_LNE_end_sequence:
                if (index && cursor != ext_end)
                    return bad;
                if (index)
                    index->close(regs.address);
                in_sequence = false;
                regs = reset_regs();
                break;
            case kDW_LNE_set_address: {
                const auto addr = read_sized_uint(ext_reader, cursor, address_size);
                if (index && (!addr || cursor != ext_end))
                    return bad;
                if (addr && cursor <= ext_end) {
                    regs.address = *addr;
                    regs.op_index = 0;
                }
                break;
            }
            case kDW_LNE_define_file: {
                if (index && *version >= 5)
                    return unsupported;
                const auto fn = read_c_string(ext_bytes, cursor, index ? ext_end : 4096u);
                const auto dir_idx = read_uleb128(ext_bytes, cursor);
                const auto mtime = read_uleb128(ext_bytes, cursor);
                const auto fsz = read_uleb128(ext_bytes, cursor);
                if (index && (!fn || !dir_idx || !mtime || !fsz || cursor != ext_end))
                    return bad;
                if (fn && dir_idx && mtime && fsz && cursor <= ext_end) {
                    files.push_back(LineFileEntry{.path = *fn, .dir_index = *dir_idx});
                }
                break;
            }
            case kDW_LNE_set_discriminator: {
                const auto value = read_uleb128(ext_bytes, cursor);
                if (index && (!value || cursor != ext_end))
                    return bad;
                regs.discriminator = value.value_or(0);
                break;
            }
            default:
                if (index)
                    return {DwarfIssue::unsupported, "unknown-extended-opcode",
                            "A supported DW_LNE opcode"};
                break;
            }
            cursor = ext_end;
        } else if (op < *opcode_base) {
            bool std_ok = true;
            switch (op) {
            case kDW_LNS_copy:
                emit_row();
                break;
            case kDW_LNS_advance_pc:
                if (const auto adv = read_uleb128(unit_bytes, cursor)) {
                    advance_addr(*adv);
                } else {
                    std_ok = false;
                }
                break;
            case kDW_LNS_advance_line:
                if (const auto dline = read_sleb128(unit_bytes, cursor)) {
                    advance_line_checked(*dline);
                } else {
                    std_ok = false;
                }
                break;
            case kDW_LNS_set_file:
                if (const auto f = read_uleb128(unit_bytes, cursor)) {
                    regs.file = *f;
                } else {
                    std_ok = false;
                }
                break;
            case kDW_LNS_set_column:
                if (const auto c = read_uleb128(unit_bytes, cursor)) {
                    regs.column = *c;
                } else {
                    std_ok = false;
                }
                break;
            case kDW_LNS_negate_stmt:
                regs.is_stmt = !regs.is_stmt;
                break;
            case kDW_LNS_set_basic_block:
            case kDW_LNS_set_prologue_end:
            case kDW_LNS_set_epilogue_begin:
                break;
            case kDW_LNS_const_add_pc:
                advance_addr((255u - *opcode_base) / *line_range);
                break;
            case kDW_LNS_fixed_advance_pc:
                if (const auto delta = unit_reader.read_u16(cursor)) {
                    cursor += 2;
                    const auto address = checked_add_u64(regs.address, *delta);
                    if (index && (!address ||
                                  (address_size == 4 && !std::in_range<std::uint32_t>(*address))))
                        return bad;
                    regs.address = address.value_or(0u);
                    regs.op_index = 0;
                } else {
                    std_ok = false;
                }
                break;
            case kDW_LNS_set_isa:
                if (!read_uleb128(unit_bytes, cursor)) {
                    std_ok = false;
                }
                break;
            default:
                if (index)
                    return {DwarfIssue::unsupported, "unknown-standard-opcode",
                            "A supported DW_LNS opcode"};
                for (std::uint8_t a = 0; a < std_opcode_lengths[op]; ++a) {
                    if (!read_uleb128(unit_bytes, cursor)) {
                        std_ok = false;
                        break;
                    }
                }
                break;
            }
            if (!std_ok)
                return bad;
        } else {
            // Special opcode
            const std::uint8_t adj = static_cast<std::uint8_t>(op - *opcode_base);
            advance_addr(adj / *line_range);
            advance_line_checked(static_cast<std::int64_t>(line_base) +
                                 static_cast<std::int64_t>(adj % *line_range));
            emit_row();
        }
        if (index && overflow)
            return bad;
    }
    if (index && in_sequence)
        return {DwarfIssue::malformed, "unterminated-line-sequence", "DW_LNE_end_sequence"};
    return {};
}

void parse_debug_line_units(const DwarfSectionViews& views, DwarfDebugData& out) {
    const EndianReader reader(views.debug_line, views.endian);
    std::size_t cursor = 0;
    while (const auto bounds = contribution(reader, cursor)) {
        LineTable table;
        (void)parse_line_unit(views, *bounds, table, &out, nullptr);
        cursor = bounds->end;
    }

    // Sort and deduplicate line rows by address (prefer statement rows on ties).
    std::ranges::sort(out.lines, [](const DwarfLineEntry& a, const DwarfLineEntry& b) {
        if (a.address != b.address) return a.address < b.address;
        if (a.is_stmt != b.is_stmt) return a.is_stmt > b.is_stmt;
        return a.line < b.line;
    });
    out.lines.erase(
        std::ranges::unique(out.lines, [](const DwarfLineEntry& a, const DwarfLineEntry& b) {
            return a.address == b.address;
        }).begin(),
        out.lines.end());
}

[[nodiscard]] std::string bytes_to_lower_hex(std::span<const std::uint8_t> bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2u);
    for (const std::uint8_t b : bytes) {
        out.push_back(kHex[b >> 4u]);
        out.push_back(kHex[b & 0x0Fu]);
    }
    return out;
}

[[nodiscard]] std::string die_locator(std::uint64_t offset) {
    return std::format(".debug_info:{:x}", offset);
}

struct IndexFunction {
    struct Extent {
        std::uint64_t low{}, high{};
        std::string locator;
        std::size_t farthest{};
        std::uint64_t second_high{};
    };
    std::size_t offset{};
    std::optional<std::size_t> parent;
    bool inlined{}, declaration{}, is_abstract{}, indexed_ranges{}, has_inline_children{},
        has_calls{};
    std::string name, linkage;
    std::optional<std::uint64_t> origin, file, low, high, ranges;
    std::uint32_t line{}, column{};
    DwarfIssue issue;
    std::vector<Extent> extents;

    [[nodiscard]] std::string locator() const { return die_locator(offset); }

    // For each prefix ordered by start, keep the two largest ends. A PC is covered
    // uniquely iff the largest reaches past it and the second does not.
    void index_call_extents() {
        if (!has_calls || extents.size() < 2)
            return;
        std::ranges::sort(extents, {}, &Extent::low);
        for (std::size_t i = 1; i < extents.size(); ++i) {
            const auto& prev = extents[i - 1];
            auto& current = extents[i];
            const auto far_end = extents[prev.farthest].high;
            current.farthest = current.high > far_end ? i : prev.farthest;
            current.second_high = std::max(prev.second_high, std::min(far_end, current.high));
        }
    }
};

// DIE references are section offsets. Zero cannot name a DIE (it is in the CU header);
// UINT64_MAX distinguishes an invalid or ambiguous reference from an absent attribute.
constexpr unsigned kMaxReferenceDepth = 32;
constexpr std::size_t kMaxParameters = 1024;
constexpr std::size_t kMaxTypeName = 16384;
constexpr std::size_t kMaxSignatureBytes = 65536;

struct IndexType {
    std::uint64_t offset{}, tag{}, type{}, origin{}, object{}, enclosing{};
    std::optional<std::uint64_t> convention;
    std::string_view name;
    std::vector<std::size_t> parameters;
    bool prototyped{}, artificial{}, variadic{}, oversized{}, incomplete{};

    [[nodiscard]] bool callable() const {
        return tag == kDW_TAG_subprogram || tag == kDW_TAG_inlined_subroutine ||
               tag == kDW_TAG_subroutine_type;
    }
    [[nodiscard]] bool aggregate() const {
        return tag == kDW_TAG_class_type || tag == kDW_TAG_structure_type ||
               tag == kDW_TAG_union_type;
    }
    [[nodiscard]] bool implicit_object(std::uint64_t ref) const {
        return offset == ref || (artificial && name == "this");
    }
};

struct IndexCall {
    std::size_t offset{};
    std::optional<std::size_t> owner;
    std::optional<std::uint64_t> pc, return_pc;
    std::optional<bool> tail;
    std::uint64_t origin{}, type{};
    bool target_expression{}, invalid_tail{};
    DwarfIssue issue;
};

struct IndexUnit {
    CompileUnitContext cu;
    std::optional<std::uint64_t> base, rnglists_base, stmt_list;
    std::string unit;
    LineTable table;
    std::vector<IndexFunction> functions;
    // Repeated strp/strx references must not multiply a large type spelling per DIE.
    std::unordered_set<std::string> type_names;
    std::vector<IndexType> types;
    std::vector<IndexCall> calls;

    [[nodiscard]] const IndexType* type_at(std::uint64_t offset) const {
        const auto it = std::ranges::lower_bound(types, offset, {}, &IndexType::offset);
        return it != types.end() && it->offset == offset ? &*it : nullptr;
    }
};

[[nodiscard]] std::optional<std::uint64_t>
index_address(const MappedDwarf& views, const CompileUnitContext& cu, const AttrValue& value) {
    if (value.kind == AttrValue::Kind::Address)
        return value.uval;
    if (value.kind == AttrValue::Kind::AddrxIndex) {
        return indexed_value(views.debug_addr, views.endian, cu, value.uval, true);
    }
    return {};
}

constexpr DwarfIssue kBadRange{DwarfIssue::malformed, "invalid-address-range",
                               "A complete, non-overflowing DWARF address range"};
constexpr DwarfIssue kMissingBase{DwarfIssue::skipped, "missing-range-base",
                                  "CU low_pc, entry_pc or explicit range-list base"};
constexpr DwarfIssue kBadAddress{DwarfIssue::malformed, "invalid-address",
                                 "Address or valid index in this CU's .debug_addr contribution"};

[[nodiscard]] DwarfIssue read_ranges(const MappedDwarf& views, const IndexUnit& unit,
                                     const IndexFunction& fn, std::span<const Contribution> tables,
                                     const auto& emit) {
    const auto& cu = unit.cu;
    const bool legacy = cu.version < 5;
    auto bytes = legacy ? views.debug_ranges : views.debug_rnglists;
    if (bytes.empty()) {
        return {DwarfIssue::skipped, "missing-range-section",
                legacy ? ".debug_ranges" : ".debug_rnglists"};
    }
    auto offset = *fn.ranges;
    if (!legacy) {
        const auto anchor = fn.indexed_ranges ? unit.rnglists_base : fn.ranges;
        if (!anchor)
            return {DwarfIssue::skipped, "missing-rnglists-base", "DW_AT_rnglists_base"};
        const auto it = std::ranges::upper_bound(tables, *anchor, {}, &Contribution::end);
        if (it == tables.end() || it->end - it->body < 8)
            return kBadRange;
        bytes = bytes.first(it->end);
        const EndianReader reader(bytes, views.endian);
        if (reader.read_u16(it->body).value_or(0) != 5 || bytes[it->body + 3] != 0) {
            return {DwarfIssue::unsupported, "unsupported-rnglists-header",
                    "DWARF 5 range lists without segment selectors"};
        }
        if (it->width != cu.offset_size || bytes[it->body + 2] != cu.address_size)
            return kBadRange;
        const auto base = it->body + 8;
        const auto count = reader.read_u32(it->body + 4).value_or(0);
        if (count > (it->end - base) / it->width)
            return kBadRange;
        const auto entries = base + static_cast<std::size_t>(count) * it->width;
        if (fn.indexed_ranges) {
            if (*anchor != base || offset >= count)
                return kBadRange;
            auto pos = base + static_cast<std::size_t>(offset) * it->width;
            const auto relative = read_sized_uint(reader, pos, it->width);
            if (!relative || *relative >= it->end - base)
                return kBadRange;
            offset = base + *relative;
        }
        if (offset < entries)
            return kBadRange;
    }
    if (offset >= bytes.size())
        return kBadRange;
    const EndianReader reader(bytes, views.endian);
    auto cursor = static_cast<std::size_t>(offset);
    auto base = unit.base;
    const auto address = [&] { return read_sized_uint(reader, cursor, cu.address_size); };
    const auto addrx = [&]() -> std::optional<std::uint64_t> {
        const auto id = read_uleb128(bytes, cursor);
        if (!id)
            return {};
        return indexed_value(views.debug_addr, views.endian, cu, *id, true);
    };
    const auto relative = [&](std::optional<std::uint64_t> start) -> std::optional<std::uint64_t> {
        const auto delta = read_uleb128(bytes, cursor);
        if (!start || !delta)
            return {};
        return checked_add_u64(*start, *delta);
    };
    while (cursor < bytes.size()) {
        const auto entry = cursor;
        std::optional<std::uint64_t> low, high;
        if (legacy) {
            const auto begin = address();
            const auto end = address();
            if (!begin || !end)
                return kBadRange;
            if (*begin == 0 && *end == 0)
                return {};
            if (*begin == (cu.address_size == 8 ? UINT64_MAX : UINT32_MAX)) {
                base = *end;
                continue;
            }
            if (!base)
                return kMissingBase;
            low = checked_add_u64(*base, *begin);
            high = checked_add_u64(*base, *end);
        } else {
            switch (bytes[cursor++]) {
            case 0x00:
                return {}; // DW_RLE_end_of_list
            case 0x01:     // DW_RLE_base_addressx
                base = addrx();
                if (!base)
                    return kBadAddress;
                continue;
            case 0x02: // DW_RLE_startx_endx
                low = addrx();
                high = addrx();
                break;
            case 0x03: // DW_RLE_startx_length
                low = addrx();
                high = relative(low);
                break;
            case 0x04: // DW_RLE_offset_pair
                if (!base)
                    return kMissingBase;
                low = relative(base);
                high = relative(base);
                break;
            case 0x05: // DW_RLE_base_address
                base = address();
                if (!base)
                    return kBadRange;
                continue;
            case 0x06: // DW_RLE_start_end
                low = address();
                high = address();
                break;
            case 0x07: // DW_RLE_start_length
                low = address();
                high = relative(low);
                break;
            default:
                return {DwarfIssue::unsupported, "unsupported-range-opcode",
                        "A DWARF v5 DW_RLE opcode"};
            }
        }
        if (!low || !high)
            return kBadRange;
        emit(*low, *high, entry);
    }
    return kBadRange;
}

struct IndexAttribute {
    std::uint64_t name{}, form{};
    AttrValue value;

    [[nodiscard]] bool constant() const noexcept {
        return (value.kind == AttrValue::Kind::Int && value.sval >= 0) || form == kDW_FORM_data1 ||
               form == kDW_FORM_data2 || form == kDW_FORM_data4 || form == kDW_FORM_data8 ||
               form == kDW_FORM_udata;
    }

    [[nodiscard]] bool offset() const noexcept {
        return form == kDW_FORM_sec_offset || form == kDW_FORM_data4 || form == kDW_FORM_data8;
    }
};

void read_index_root(const MappedDwarf& views, IndexUnit& unit,
                     std::span<const IndexAttribute> attrs, const DwarfStream& stream,
                     const index::Counts& units) {
    auto& cu = unit.cu;
    // Root attributes have no ordering requirement: indexed strings and addresses can precede
    // the attributes naming their bases.
    for (const auto& attr : attrs) {
        if (!attr.offset())
            continue;
        switch (attr.name) {
        case kDW_AT_str_offsets_base:
            cu.str_offsets_base = attr.value.uval;
            break;
        case kDW_AT_addr_base:
        case kDW_AT_GNU_addr_base:
            cu.addr_base = attr.value.uval;
            break;
        case kDW_AT_rnglists_base:
            unit.rnglists_base = attr.value.uval;
            break;
        case kDW_AT_stmt_list:
            unit.stmt_list = attr.value.uval;
            break;
        }
    }
    for (const auto& attr : attrs) {
        switch (attr.name) {
        case kDW_AT_name:
        case kDW_AT_comp_dir: {
            auto text = index_string(views, cu, attr.form, attr.value);
            if (!text) {
                stream.gap(units, unit.unit, "missing-cu-string",
                           "Valid CU name or compilation directory");
            } else if (attr.name == kDW_AT_name) {
                cu.comp_unit_name = std::move(*text);
            } else {
                unit.table.comp_dir = std::move(*text);
            }
            break;
        }
        case kDW_AT_low_pc:
        case kDW_AT_entry_pc: {
            const auto address = index_address(views, cu, attr.value);
            if (!address)
                stream.gap(units, unit.unit, kBadAddress.code, kBadAddress.needed);
            else if (attr.name == kDW_AT_low_pc || !unit.base)
                unit.base = address;
            break;
        }
        case kDW_AT_dwo_name:
        case kDW_AT_GNU_dwo_name:
            stream.gap(units, unit.unit, "split-dwarf", "An explicitly matched split DWARF unit");
            break;
        }
    }
    if (!cu.comp_unit_name.empty())
        unit.unit += ":" + cu.comp_unit_name;
}

void read_index_function(const MappedDwarf& views, const IndexUnit& unit, IndexFunction& fn,
                         std::span<const IndexAttribute> attrs, const DwarfStream& stream,
                         const index::Counts& counts) {
    const auto& cu = unit.cu;
    const IndexAttribute* high = nullptr;
    for (const auto& attr : attrs) {
        const auto& value = attr.value;
        switch (attr.name) {
        case kDW_AT_name:
        case kDW_AT_linkage_name:
        case kDW_AT_MIPS_linkage_name: {
            auto text = index_string(views, cu, attr.form, value);
            if (!text) {
                stream.gap(counts, fn.locator(), "unresolved-string",
                           "Valid name or linkage string");
            } else if (attr.name == kDW_AT_name) {
                fn.name = std::move(*text);
            } else {
                fn.linkage = std::move(*text);
            }
            break;
        }
        case kDW_AT_declaration:
            fn.declaration = value.uval != 0;
            break;
        case kDW_AT_inline:
            fn.is_abstract = true;
            break;
        case kDW_AT_abstract_origin:
        case kDW_AT_specification:
            if (value.kind == AttrValue::Kind::DieRef)
                fn.origin = value.uval;
            else
                stream.gap(counts, fn.locator(), "invalid-origin", "A DIE reference");
            break;
        case kDW_AT_decl_file:
        case kDW_AT_decl_line:
        case kDW_AT_decl_column:
            if (!attr.constant() || !std::in_range<std::uint32_t>(value.uval)) {
                stream.gap(counts, fn.locator(), "invalid-declaration",
                           "Representable source coordinates");
            } else if (attr.name == kDW_AT_decl_file)
                fn.file = value.uval;
            else if (attr.name == kDW_AT_decl_line)
                fn.line = static_cast<std::uint32_t>(value.uval);
            else
                fn.column = static_cast<std::uint32_t>(value.uval);
            break;
        case kDW_AT_low_pc:
            fn.low = index_address(views, cu, value);
            if (!fn.low)
                fn.issue = kBadAddress;
            break;
        case kDW_AT_high_pc:
            high = &attr;
            break;
        case kDW_AT_ranges:
            fn.indexed_ranges = attr.form == kDW_FORM_rnglistx;
            if (attr.offset() || (fn.indexed_ranges && cu.version >= 5))
                fn.ranges = value.uval;
            else
                fn.issue = kBadRange;
            break;
        }
    }
    if (high && !fn.issue) {
        fn.high = cu.version >= 4 && high->constant() && fn.low
                      ? checked_add_u64(*fn.low, high->value.uval)
                      : index_address(views, cu, high->value);
        if (!fn.high || !fn.low || fn.ranges || *fn.high < *fn.low ||
            (cu.address_size == 4 && *fn.high > UINT32_MAX))
            fn.issue = kBadRange;
    }
}

[[nodiscard]] bool signature_tag(std::uint64_t tag) {
    switch (tag) {
    case kDW_TAG_compile_unit:
    case kDW_TAG_partial_unit:
    case kDW_TAG_namespace:
    case kDW_TAG_subprogram:
    case kDW_TAG_inlined_subroutine:
    case kDW_TAG_subroutine_type:
    case kDW_TAG_formal_parameter:
    case kDW_TAG_unspecified_parameters:
    case kDW_TAG_variable:
    case kDW_TAG_member:
    case kDW_TAG_array_type:
    case kDW_TAG_class_type:
    case kDW_TAG_structure_type:
    case kDW_TAG_union_type:
    case kDW_TAG_enumeration_type:
    case kDW_TAG_base_type:
    case kDW_TAG_unspecified_type:
    case kDW_TAG_typedef:
    case kDW_TAG_pointer_type:
    case kDW_TAG_ptr_to_member_type:
    case kDW_TAG_reference_type:
    case kDW_TAG_rvalue_reference_type:
    case kDW_TAG_const_type:
    case kDW_TAG_volatile_type:
    case kDW_TAG_restrict_type:
    case kDW_TAG_atomic_type:
        return true;
    default:
        return false;
    }
}

void record_reference(std::uint64_t& ref, const AttrValue& value) {
    ref = !ref && value.kind == AttrValue::Kind::DieRef && value.uval ? value.uval : UINT64_MAX;
}

[[nodiscard]] std::optional<std::size_t> read_index_type(const MappedDwarf& views, IndexUnit& unit,
                                                         std::uint64_t offset,
                                                         const AbbrevDecl& decl,
                                                         std::optional<std::size_t> parent,
                                                         std::span<const IndexAttribute> attrs) {
    if (decl.tag == kDW_TAG_unspecified_parameters) {
        if (parent && unit.types[*parent].callable())
            unit.types[*parent].variadic = true;
        return {};
    }
    if (decl.tag == kDW_TAG_formal_parameter && parent && unit.types[*parent].callable()) {
        auto& scope = unit.types[*parent];
        if (scope.parameters.size() == kMaxParameters) {
            scope.oversized = true;
            return {};
        }
        scope.parameters.push_back(unit.types.size());
    }
    const auto id = unit.types.size();
    auto& die = unit.types.emplace_back();
    die.offset = offset;
    die.tag = decl.tag;
    die.incomplete = decl.has_children;
    for (const auto& attr : attrs) {
        const auto& value = attr.value;
        switch (attr.name) {
        case kDW_AT_name:
            if (!die.callable() && die.tag != kDW_TAG_variable && die.tag != kDW_TAG_member) {
                if (auto text = index_string(views, unit.cu, attr.form, value, kMaxTypeName))
                    die.name = *unit.type_names.insert(std::move(*text)).first;
            }
            break;
        case kDW_AT_type:
            record_reference(die.type, value);
            break;
        case kDW_AT_abstract_origin:
        case kDW_AT_specification:
            record_reference(die.origin, value);
            break;
        case kDW_AT_object_pointer:
            record_reference(die.object, value);
            break;
        case kDW_AT_containing_type:
            record_reference(die.enclosing, value);
            break;
        case kDW_AT_calling_convention:
            if (attr.constant())
                die.convention = value.uval;
            break;
        case kDW_AT_prototyped:
            die.prototyped = value.kind == AttrValue::Kind::Flag && value.uval;
            break;
        case kDW_AT_artificial:
            die.artificial = value.kind == AttrValue::Kind::Flag && value.uval;
            break;
        }
    }
    if (parent && die.callable() && !die.enclosing && unit.types[*parent].aggregate())
        die.enclosing = unit.types[*parent].offset;
    if (die.aggregate() || die.tag == kDW_TAG_namespace)
        die.enclosing = parent ? unit.types[*parent].offset : UINT64_MAX;
    return id;
}

void read_index_call(const MappedDwarf& views, IndexUnit& unit, bool gnu,
                     std::span<const IndexAttribute> attrs) {
    auto& call = unit.calls.back();
    if (call.owner)
        unit.functions[*call.owner].has_calls = true;
    for (const auto& attr : attrs) {
        const auto& value = attr.value;
        // GNU's low_pc names the continuation, not the instruction.
        if (attr.name == kDW_AT_call_pc || attr.name == kDW_AT_call_return_pc ||
            (gnu && attr.name == kDW_AT_low_pc)) {
            auto& pc = attr.name == kDW_AT_call_pc ? call.pc : call.return_pc;
            const auto address = index_address(views, unit.cu, value);
            pc = !pc && address ? *address : UINT64_MAX;
        } else if (attr.name == kDW_AT_call_origin ||
                   (gnu && attr.name == kDW_AT_abstract_origin)) {
            record_reference(call.origin, value);
        } else if (attr.name == kDW_AT_type) {
            record_reference(call.type, value);
        } else if (attr.name == kDW_AT_call_tail_call || attr.name == kDW_AT_GNU_tail_call) {
            if (call.tail || value.kind != AttrValue::Kind::Flag) {
                call.invalid_tail = true;
                call.tail.reset();
            } else if (!call.invalid_tail) {
                call.tail = value.uval != 0;
            }
        } else if (attr.name == kDW_AT_call_target || attr.name == kDW_AT_call_target_clobbered ||
                   attr.name == kDW_AT_GNU_call_site_target ||
                   attr.name == kDW_AT_GNU_call_site_target_clobbered) {
            call.target_expression = true;
        }
    }
}

[[nodiscard]] DwarfIssue read_index_dies(const MappedDwarf& views, const UnitHeader& header,
                                         IndexUnit& unit, const DwarfStream& stream,
                                         const index::Counts& units) {
    constexpr DwarfIssue bad{DwarfIssue::malformed, "malformed-die",
                             "A complete CU tree with valid abbreviations and attributes"};
    bool complete = false;
    const auto abbrevs = parse_abbrev_table(views.debug_abbrev, header.abbrev_offset, &complete);
    if (!complete)
        return {DwarfIssue::malformed, "invalid-abbreviation-table",
                "A complete .debug_abbrev table at the unit header offset"};
    const auto& cu = unit.cu;
    const auto bytes = views.debug_info.first(cu.cu_end);
    const EndianReader reader(bytes, views.endian);
    auto cursor = header.entries_offset;
    struct Scope {
        std::optional<std::size_t> owner, type;
    };
    std::vector<Scope> scopes;
    std::vector<IndexAttribute> attrs;
    bool root = true;
    while (cursor < cu.cu_end) {
        const auto offset = cursor;
        const auto code = read_uleb128(bytes, cursor);
        if (!code)
            return bad;
        if (*code == 0) {
            if (scopes.empty())
                return bad;
            if (scopes.back().type)
                unit.types[*scopes.back().type].incomplete = false;
            scopes.pop_back();
            continue;
        }
        if (!root && scopes.empty())
            return bad;
        const auto it = abbrevs.find(*code);
        if (it == abbrevs.end())
            return bad;
        const auto& decl = it->second;
        if (root && decl.tag != kDW_TAG_compile_unit && decl.tag != kDW_TAG_partial_unit &&
            decl.tag != kDW_TAG_type_unit && decl.tag != 0x4a /* DW_TAG_skeleton_unit */)
            return bad;
        const bool function =
            decl.tag == kDW_TAG_subprogram || decl.tag == kDW_TAG_inlined_subroutine;
        const bool type = stream.calls && signature_tag(decl.tag);
        const bool call =
            stream.calls && (decl.tag == kDW_TAG_call_site || decl.tag == kDW_TAG_GNU_call_site);
        const auto parent = scopes.empty() ? Scope{} : scopes.back();
        if (parent.type && unit.types[*parent.type].aggregate() &&
            (decl.tag == 0x2f || decl.tag == 0x30 || decl.tag == 0x4106 || decl.tag == 0x4107))
            unit.types[*parent.type].enclosing =
                UINT64_MAX; // Template arguments need ABI encoding.
        Scope scope{parent.owner, {}};
        if (function) {
            auto& fn = unit.functions.emplace_back();
            fn.offset = offset;
            fn.inlined = decl.tag == kDW_TAG_inlined_subroutine;
            fn.parent = parent.owner;
            if (fn.inlined && parent.owner)
                unit.functions[*parent.owner].has_inline_children = true;
            scope.owner = unit.functions.size() - 1;
        } else if (call) {
            auto& site = unit.calls.emplace_back();
            site.offset = offset;
            site.owner = parent.owner;
        }
        attrs.clear();
        for (const auto& spec : decl.attrs) {
            auto form = spec.form;
            auto value = read_form_value(views, reader, cursor, cu.cu_end, cu, spec.form,
                                         spec.implicit_const, &form);
            if (!value) {
                const auto issue =
                    form == 0x02 || form > kDW_FORM_addrx4
                        ? DwarfIssue{DwarfIssue::unsupported, "unsupported-form",
                                     "A supported DW_FORM encoding for the remaining DIEs"}
                        : bad;
                if (function)
                    unit.functions.back().issue = issue;
                if (call)
                    unit.calls.back().issue = issue;
                return issue;
            }
            if (root || function || type || call)
                attrs.push_back({spec.name, form, std::move(*value)});
        }
        if (root) {
            read_index_root(views, unit, attrs, stream, units);
            root = false;
        } else if (function) {
            read_index_function(views, unit, unit.functions.back(), attrs, stream, units);
        } else if (call) {
            read_index_call(views, unit, decl.tag == kDW_TAG_GNU_call_site, attrs);
        }
        if (type)
            scope.type = read_index_type(views, unit, offset, decl, parent.type, attrs);
        if (decl.has_children)
            scopes.push_back(scope);
    }
    return root || !scopes.empty() ? bad : DwarfIssue{};
}

// Keep source type spellings, not the viewer's ABI/storage approximations. Follow only
// unary type wrappers; recursive aggregates and nested prototypes are not expanded.
[[nodiscard]] std::string type_spelling(const IndexUnit& unit, std::uint64_t ref,
                                        bool object = false) {
    std::string suffix;
    for (unsigned depth = 0; depth < kMaxReferenceDepth; ++depth) {
        const auto* die = unit.type_at(ref);
        if (!die)
            return {};
        if (die->aggregate() || die->tag == kDW_TAG_base_type ||
            die->tag == kDW_TAG_enumeration_type || die->tag == kDW_TAG_unspecified_type ||
            (die->tag == kDW_TAG_typedef && !die->name.empty() && !object)) {
            if (die->name.empty() || (object && !die->aggregate()))
                return {};
            return object ? std::string(die->name) : std::string(die->name) + suffix;
        }
        switch (die->tag) {
        case kDW_TAG_typedef:
            break;
        case kDW_TAG_pointer_type:
            suffix.insert(0, "*");
            if (!die->type && !object)
                return "void" + suffix;
            break;
        case kDW_TAG_reference_type:
            suffix.insert(0, "&");
            break;
        case kDW_TAG_rvalue_reference_type:
            suffix.insert(0, "&&");
            break;
        case kDW_TAG_const_type:
            suffix.insert(0, " const");
            break;
        case kDW_TAG_volatile_type:
            suffix.insert(0, " volatile");
            break;
        case kDW_TAG_restrict_type:
            suffix.insert(0, " restrict");
            break;
        case kDW_TAG_atomic_type:
            suffix.insert(0, " _Atomic");
            break;
        case kDW_TAG_array_type:
            suffix.insert(0, "[]");
            break;
        case kDW_TAG_subroutine_type:
            return object ? std::string{} : "subroutine" + suffix;
        default:
            return {};
        }
        ref = die->type;
    }
    return {};
}

// Encode only ordinary identifiers whose entire lexical chain reaches this
// CU. A local, anonymous or specialized class cannot use a bare display name.
[[nodiscard]] std::string itanium_identity(const IndexUnit& unit, const IndexType& type) {
    const IndexType* scope = &type;
    std::string result;
    for (unsigned depth = 0; scope && depth < kMaxReferenceDepth; ++depth) {
        if (scope->tag == kDW_TAG_compile_unit || scope->tag == kDW_TAG_partial_unit)
            return depth > 1 ? "N" + result + "E" : result;
        const auto name = scope->name;
        if ((!scope->aggregate() && scope->tag != kDW_TAG_namespace) || scope->origin ||
            scope->incomplete || scope->tag == kDW_TAG_union_type || name.empty() ||
            name.find_first_not_of(
                "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") != name.npos ||
            (name.front() >= '0' && name.front() <= '9') ||
            name.size() + result.size() + 8u > kMaxTypeName)
            return {};
        result.insert(0, std::format("{}{}", name.size(), name));
        scope = unit.type_at(scope->enclosing);
    }
    return {};
}

[[nodiscard]] const IndexType* object_pointee(const IndexUnit& unit, std::uint64_t ref) {
    bool pointer = false;
    for (unsigned depth = 0; depth < kMaxReferenceDepth; ++depth) {
        const auto* die = unit.type_at(ref);
        if (!die)
            break;
        if (die->aggregate())
            return pointer ? die : nullptr;
        if (die->tag == kDW_TAG_pointer_type || die->tag == kDW_TAG_reference_type ||
            die->tag == kDW_TAG_rvalue_reference_type) {
            if (pointer)
                break;
            pointer = true;
        } else if (die->tag != kDW_TAG_typedef && die->tag != kDW_TAG_const_type &&
                   die->tag != kDW_TAG_volatile_type && die->tag != kDW_TAG_restrict_type) {
            break;
        }
        ref = die->type;
    }
    return nullptr;
}

[[nodiscard]] std::string convention_name(std::uint64_t code) {
    switch (code) {
    case 1:
        return "DW_CC_normal";
    case 2:
        return "DW_CC_program";
    case kDW_CC_nocall:
        return "DW_CC_nocall";
    case 4:
        return "DW_CC_pass_by_reference";
    case 5:
        return "DW_CC_pass_by_value";
    default:
        return std::format("DW_CC_0x{:x}", code);
    }
}

constexpr DwarfIssue kMissingSignature{DwarfIssue::skipped, "missing-signature",
                                       "A recorded subprogram or subroutine type"};
constexpr DwarfIssue kBadType{DwarfIssue::unsupported, "unresolved-signature-type",
                              "A supported acyclic type or origin in this compilation unit"};
constexpr DwarfIssue kOversizedSignature{DwarfIssue::unsupported, "oversized-signature",
                                         "At most 1024 formal parameters and 64 KiB of type text"};

// A specification may supply the types while only the definition names the
// formals. Never zip a surviving subset of an optimized instance to that list.
[[nodiscard]] bool matching_formals(const IndexUnit& unit, const IndexType& list,
                                    const IndexType& definition) {
    if (definition.incomplete || definition.oversized || definition.variadic != list.variadic ||
        definition.parameters.size() != list.parameters.size())
        return false;
    for (std::size_t i = 0; i < list.parameters.size(); ++i) {
        const auto& param = unit.types[list.parameters[i]];
        const auto& other = unit.types[definition.parameters[i]];
        if (other.origin) {
            if (other.origin != param.offset || (other.type && other.type != param.type) ||
                (other.implicit_object(definition.object) && !param.implicit_object(list.object)))
                return false;
        } else if (!other.type || other.type == UINT64_MAX || other.type != param.type ||
                   other.artificial != param.artificial ||
                   other.implicit_object(definition.object) != param.implicit_object(list.object)) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] DwarfIssue read_parameters(const IndexUnit& unit, const IndexType& list,
                                         const IndexType* definition, std::uint64_t object,
                                         index::CallSignature& sig) {
    if (list.oversized)
        return kOversizedSignature;
    if (list.incomplete)
        return {DwarfIssue::malformed, "incomplete-parameters", "A complete parameter list"};
    DwarfIssue issue;
    bool found_object = false;
    auto bytes = sig.class_name.size() + sig.return_type.size();
    std::vector<std::string_view> names;
    names.reserve(list.parameters.size());
    std::string_view object_name;
    std::size_t name_bytes = 0;
    if (definition && !matching_formals(unit, list, *definition))
        definition = nullptr;
    for (std::size_t i = 0; i < list.parameters.size(); ++i) {
        const auto* param = &unit.types[list.parameters[i]];
        std::string_view name;
        if (definition)
            name = unit.types[definition->parameters[i]].name;
        std::uint64_t type = 0;
        bool implicit = false, ambiguous = false;
        for (unsigned depth = 0; depth < kMaxReferenceDepth; ++depth) {
            if (!param || param->tag != kDW_TAG_formal_parameter) {
                issue = kBadType;
                ambiguous = true;
                break;
            }
            if (name.empty())
                name = param->name;
            else if (!param->name.empty() && name != param->name)
                ambiguous = true;
            if (!type)
                type = param->type;
            else if (param->type && type != param->type)
                ambiguous = true;
            implicit = implicit || param->implicit_object(object);
            if (!param->origin)
                break;
            if (depth + 1 == kMaxReferenceDepth) {
                issue = kBadType;
                ambiguous = true;
            }
            param = unit.type_at(param->origin);
        }
        if (ambiguous)
            name = {};
        if (implicit) {
            object_name = found_object ? std::string_view{} : name;
            found_object = true;
            sig.has_object = true;
            sig.member = true;
            const auto* cls = object_pointee(unit, type);
            if (!ambiguous && !i && cls &&
                (sig.class_type_id.empty() || sig.class_type_id == die_locator(cls->offset))) {
                sig.class_type_id = die_locator(cls->offset);
                sig.class_unique_name = itanium_identity(unit, *cls);
                sig.implicit_receiver = !sig.class_unique_name.empty();
            } else {
                sig.class_unique_name.clear();
                sig.implicit_receiver = false;
            }
            if (sig.class_name.empty()) {
                sig.class_name = type_spelling(unit, type, true);
                bytes += sig.class_name.size();
                if (sig.class_name.empty())
                    issue = kBadType;
            }
            continue;
        }
        if (!i && !sig.member && !ambiguous && !param->artificial) {
            if (const auto* cls = object_pointee(unit, type)) {
                sig.first_pointee_type_id = die_locator(cls->offset);
                sig.first_pointee_name = cls->name;
                sig.first_pointee_unique_name = itanium_identity(unit, *cls);
            }
        }
        auto text = type_spelling(unit, type);
        if (text.empty()) {
            issue = kBadType;
            text = "?";
        }
        bytes += text.size();
        if (bytes > kMaxSignatureBytes) {
            sig.parameters.clear();
            return kOversizedSignature;
        }
        sig.parameters.push_back(std::move(text));
        names.push_back(name);
        name_bytes += name.size();
    }
    if (object && !found_object) {
        sig.parameters.clear();
        return {DwarfIssue::malformed, "unresolved-object-pointer",
                "DW_AT_object_pointer identifying a formal parameter"};
    }
    sig.parameter_count = static_cast<std::uint32_t>(sig.parameters.size());
    // Names are optional: exceeding the text budget must not erase the types.
    bytes += object_name.size();
    if (bytes <= kMaxSignatureBytes)
        sig.object_name = object_name;
    if (name_bytes && bytes + name_bytes <= kMaxSignatureBytes) {
        sig.parameter_name_basis = "DW_TAG_formal_parameter";
        sig.parameter_names.reserve(names.size());
        for (const auto name : names)
            sig.parameter_names.emplace_back(name);
    }
    return issue;
}

[[nodiscard]] DwarfIssue read_signature(const IndexUnit& unit, std::uint64_t ref,
                                        index::CallSignature& sig) {
    if (!ref)
        return kMissingSignature;
    const IndexType* list = nullptr;
    const IndexType* definition = nullptr;
    std::uint64_t result = 0, object = 0, enclosing = 0;
    for (unsigned depth = 0;; ++depth) {
        if (depth == kMaxReferenceDepth)
            return kBadType;
        const auto* die = unit.type_at(ref);
        if (!die)
            return kBadType;
        if (!die->callable()) {
            if (!sig.type_id.empty())
                return kBadType;
            switch (die->tag) {
            case kDW_TAG_ptr_to_member_type:
                enclosing = die->enclosing;
                sig.member = true;
                [[fallthrough]];
            case kDW_TAG_pointer_type:
            case kDW_TAG_reference_type:
            case kDW_TAG_rvalue_reference_type:
                sig.pointer = true;
                break;
            case kDW_TAG_variable:
            case kDW_TAG_member:
            case kDW_TAG_formal_parameter:
            case kDW_TAG_typedef:
            case kDW_TAG_const_type:
            case kDW_TAG_volatile_type:
            case kDW_TAG_restrict_type:
                break;
            default:
                return kBadType;
            }
            ref = die->type ? die->type : die->origin;
            continue;
        }
        sig.type_id = die_locator(die->offset);
        if (!result)
            result = die->type;
        if (!enclosing)
            enclosing = die->enclosing;
        if (die->object)
            object = die->object;
        if (die->convention && sig.convention.empty())
            sig.convention = convention_name(*die->convention);
        // Concrete inlines may contain only the subset of parameters that survived
        // optimization. Prefer the source declaration's list when present.
        if (!die->parameters.empty() || die->variadic || (die->prototyped && !list)) {
            definition = list;
            list = die;
        }
        if (!die->origin)
            break;
        ref = die->origin;
    }
    if (!result && !list && !object && sig.convention.empty())
        return kMissingSignature;
    if (enclosing) {
        sig.class_name = type_spelling(unit, enclosing, true);
        sig.class_type_id = die_locator(enclosing);
        if (const auto* cls = unit.type_at(enclosing); cls && cls->aggregate() && sig.member)
            sig.class_unique_name = itanium_identity(unit, *cls);
    }
    sig.member = sig.member || object != 0;
    if (result)
        sig.return_type = type_spelling(unit, result);
    else if (list)
        sig.return_type = "void";
    if (result && sig.return_type.empty() && !list)
        return kBadType;
    if (!list)
        return {DwarfIssue::skipped, "missing-parameter-list",
                "Formal parameters or an explicit prototype"};
    sig.variadic = list->variadic;
    if (const auto issue = read_parameters(unit, *list, definition, object, sig))
        return issue;
    if ((result && sig.return_type.empty()) || (enclosing && sig.class_name.empty()))
        return kBadType;
    return {};
}

[[nodiscard]] bool has_signature(const index::CallSignature& sig) {
    return sig.parameter_count || !sig.return_type.empty() || !sig.convention.empty();
}

[[nodiscard]] bool count_signature(const DwarfStream& stream, index::Counts& counts,
                                   const std::string& locator, const index::CallSignature& sig,
                                   DwarfIssue issue) {
    ++counts.read;
    if (issue && !has_signature(sig)) {
        stream.reject(counts, locator, issue);
        return false;
    }
    if (issue)
        stream.gap(counts, locator, issue.code, issue.needed);
    ++counts.emitted;
    return true;
}

[[nodiscard]] index::Function definition(const IndexUnit& unit, const IndexFunction& fn,
                                         const DwarfStream& stream, const index::Counts& counts) {
    index::Function record;
    record.unit = unit.unit;
    record.locator = fn.locator();
    if (fn.inlined)
        record.kind = "inline";
    std::optional<std::uint64_t> file;
    const auto* current = &fn;
    std::unordered_set<std::size_t> seen;
    for (;;) {
        if (record.name.empty())
            record.name = current->name;
        if (record.linkage.empty())
            record.linkage = current->linkage;
        if (!record.line)
            record.line = current->line;
        if (!record.column)
            record.column = current->column;
        if (!file)
            file = current->file;
        record.compiler_id = current->locator();
        if (!current->origin)
            break;
        const auto origin = *current->origin;
        const auto found =
            std::ranges::lower_bound(unit.functions, origin, {}, &IndexFunction::offset);
        if (found == unit.functions.end() || found->offset != origin ||
            seen.size() >= kMaxReferenceDepth || !seen.insert(current->offset).second) {
            stream.gap(counts, record.locator, "unresolved-origin",
                       "An acyclic specification or abstract origin in this compilation unit");
            break;
        }
        current = &*found;
    }
    if (record.name.empty() && record.linkage.empty()) {
        stream.gap(counts, record.locator, "unnamed-function", "DW_AT_name or linkage_name");
    }
    if (!file || !unit.table.source(*file, record.source, record.source_digest) || !record.line) {
        stream.gap(counts, record.locator, "missing-declaration-source",
                   "DW_AT_decl_file and decl_line with a matching line-program file table");
    }
    return record;
}

// A split enclosing DIE has multiple instances. Picking its first instance would
// incorrectly attach an inline in a cold fragment to the hot body.
void set_inline_parent(const IndexUnit& unit, const IndexFunction& fn, index::Function& record,
                       const DwarfStream& stream, const index::Counts& counts) {
    record.parent.clear();
    if (fn.parent) {
        const auto va = record.start + stream.image.image_base();
        for (const auto& extent : unit.functions[*fn.parent].extents) {
            if (va >= extent.low && va < extent.high && record.size <= extent.high - va) {
                if (!record.parent.empty()) {
                    record.parent.clear();
                    break;
                }
                record.parent = extent.locator;
            }
        }
    }
    if (record.parent.empty()) {
        stream.gap(counts, record.locator, "missing-inline-parent",
                   "One containing instance of the enclosing subprogram or inline DIE",
                   record.start);
    }
}

void emit_index_functions(const MappedDwarf& views, IndexUnit& unit, const DwarfStream& stream,
                          std::span<const Contribution> rnglists) {
    auto procedures = dwarf_counts("dwarf.subprogram", unit.unit, "DW_TAG_subprogram DIEs");
    auto inlines = dwarf_counts("dwarf.inline", unit.unit, "DW_TAG_inlined_subroutine DIEs");
    auto ranges =
        dwarf_counts("dwarf.ranges", unit.unit, "Function low/high pairs and range-list extents");
    auto types = dwarf_counts("dwarf.function_type", unit.unit, "Concrete function instances");
    for (auto& fn : unit.functions) {
        auto& counts = fn.inlined ? inlines : procedures;
        ++counts.read;
        if (fn.issue) {
            stream.reject(counts, fn.locator(), fn.issue);
            continue;
        }
        if (fn.inlined && (fn.declaration || (!fn.low && !fn.ranges))) {
            stream.reject(counts, fn.locator(),
                          {DwarfIssue::skipped, "no-concrete-address", "A concrete inline extent"});
            continue;
        }
        auto record = definition(unit, fn, stream, counts);
        if (fn.declaration || (!fn.low && !fn.ranges)) {
            if (!fn.declaration && !fn.is_abstract)
                stream.gap(counts, record.locator, "no-concrete-address",
                           "A concrete subprogram extent or explicit declaration");
            record.kind = "declaration";
            stream.sink.function(record);
            ++counts.emitted;
            continue;
        }
        const auto primary = record.locator;
        bool emitted = false;
        const auto publish = [&] {
            stream.sink.function(record);
            emitted = true;
            if (!stream.calls)
                return;
            index::FunctionType type{record.locator + ":type", unit.unit, record.locator, {}};
            const auto issue = read_signature(unit, fn.offset, type.signature);
            if (count_signature(stream, types, type.locator, type.signature, issue))
                stream.calls->function_type(type);
        };
        const auto emit = [&](std::uint64_t low, std::uint64_t high, std::size_t entry) {
            ++ranges.read;
            const auto locator = std::format("{}:range:{:x}", primary, entry);
            if (high < low || (unit.cu.address_size == 4 && high > UINT32_MAX)) {
                stream.reject(ranges, locator, kBadRange);
                return;
            }
            if (high == low || !stream.mapped(low, high)) {
                stream.reject(ranges, locator,
                              {DwarfIssue::skipped, "empty-or-unmapped-range",
                               "A nonempty extent in executable image bytes"});
                return;
            }
            if (emitted) {
                record.locator = locator;
                if (!fn.inlined) {
                    record.kind = "fragment";
                    record.parent = primary;
                }
            }
            record.start = low - stream.image.image_base();
            record.size = high - low;
            if (fn.inlined)
                set_inline_parent(unit, fn, record, stream, counts);
            if (fn.has_inline_children || fn.has_calls)
                fn.extents.push_back({low, high, record.locator});
            publish();
            ++ranges.emitted;
        };
        if (fn.ranges) {
            if (const auto issue = read_ranges(views, unit, fn, rnglists, emit)) {
                ++ranges.read;
                stream.reject(ranges, primary, issue);
                if (!emitted) {
                    issue.count(counts);
                    continue;
                }
            }
        } else if (fn.high) {
            emit(*fn.low, *fn.high, fn.offset);
        } else if (*fn.low != UINT64_MAX && stream.mapped(*fn.low, *fn.low + 1)) {
            record.start = *fn.low - stream.image.image_base();
            if (fn.inlined)
                set_inline_parent(unit, fn, record, stream, counts);
            stream.gap(counts, primary, "unknown-function-end", "DW_AT_high_pc or ranges",
                       record.start);
            if (fn.has_calls)
                fn.extents.push_back({*fn.low, *fn.low, primary});
            publish();
        }
        fn.index_call_extents();
        if (emitted)
            ++counts.emitted;
        else
            stream.reject(counts, primary,
                          {DwarfIssue::skipped, "no-mapped-extent",
                           "An address in the original executable image"});
    }
    stream.sink.counts(procedures);
    stream.sink.counts(inlines);
    stream.sink.counts(ranges);
    if (stream.calls)
        stream.sink.counts(types);
}

[[nodiscard]] std::string call_owner(const IndexUnit& unit, const IndexCall& call) {
    if (!call.owner)
        return {};
    const auto& extents = unit.functions[*call.owner].extents;
    // Lexical ownership is sufficient for a single instance. Never use a return PC
    // to pick a split instance, nor fall back to a containing physical function.
    if (!call.pc || (extents.size() == 1 && extents.front().low == extents.front().high))
        return extents.size() == 1 ? extents.front().locator : std::string{};
    const auto end = std::ranges::upper_bound(extents, *call.pc, {}, &IndexFunction::Extent::low);
    if (end == extents.begin())
        return {};
    const auto& prefix = *std::prev(end);
    const auto& match = extents[prefix.farthest];
    if (*call.pc >= match.high || *call.pc < prefix.second_high)
        return {};
    return match.locator;
}

void emit_index_calls(const IndexUnit& unit, const DwarfStream& stream) {
    auto sites = dwarf_counts("dwarf.call_site", unit.unit, "DW_TAG_call_site and GNU call sites");
    auto types = dwarf_counts("dwarf.call_signature", unit.unit, "Call-site type or origin");
    const auto base = stream.image.image_base();
    for (const auto& call : unit.calls) {
        ++sites.read;
        index::DebugCallSite row;
        row.locator = die_locator(call.offset);
        row.unit = unit.unit;
        if (call.issue) {
            stream.reject(sites, row.locator, call.issue);
            continue;
        }
        if (call.pc && *call.pc != UINT64_MAX && stream.mapped(*call.pc, *call.pc + 1))
            row.site = *call.pc - base;
        else
            stream.gap(sites, row.locator, call.pc ? "invalid-call-pc" : "missing-call-pc",
                       "DW_AT_call_pc in executable image bytes");
        if (call.return_pc) {
            const auto pc = *call.return_pc;
            if (pc != UINT64_MAX && stream.mapped(pc, pc, true))
                row.return_site = pc - base;
            else
                stream.gap(sites, row.locator, "invalid-return-pc",
                           "A mapped continuation address or executable range endpoint");
        }
        row.tail = call.tail;
        if (call.invalid_tail)
            stream.gap(sites, row.locator, "invalid-tail-flag", "A unique tail-call flag");
        if (call.target_expression)
            stream.gap(sites, row.locator, "unsupported-call-target-expression",
                       "Evaluation of the recorded DWARF call target expression");
        row.function = call_owner(unit, call);
        if (row.function.empty())
            stream.gap(sites, row.locator, "unresolved-call-owner",
                       "One concrete instance of the enclosing subprogram or inline DIE", row.site);
        if (call.origin && call.origin < kSupplementaryBase)
            row.origin = die_locator(call.origin);
        if (call.origin && !unit.type_at(call.origin))
            stream.gap(sites, row.locator, "unresolved-call-origin",
                       "A call origin DIE in this compilation unit");

        auto issue = read_signature(unit, call.type ? call.type : call.origin, row.signature);
        if (call.type && call.origin && issue && !has_signature(row.signature)) {
            stream.gap(types, row.locator, "unresolved-call-type",
                       "A callable DW_AT_type in this compilation unit");
            row.signature = {};
            issue = read_signature(unit, call.origin, row.signature);
        }
        if (!count_signature(stream, types, row.locator, row.signature, issue))
            row.signature = {};
        stream.calls->call_site(row);
        ++sites.emitted;
    }
    stream.sink.counts(sites);
    stream.sink.counts(types);
}

struct DwarfIndex {
    const MappedDwarf& views;
    DwarfStream stream;
    std::vector<Contribution> lines, rnglists;
    std::unordered_set<std::size_t> used_lines;
    index::Counts units = dwarf_counts("dwarf.units", {}, ".debug_info contributions");
    index::Counts programs = dwarf_counts("dwarf.line_units", {}, ".debug_line contributions");

    DwarfIndex(const MappedDwarf& input, DwarfStream output) : views(input), stream(output) {}

    void line_program(IndexUnit& unit, const Contribution& bounds) {
        const auto locator = std::format(".debug_line:unit:{:x}", bounds.start);
        if (!used_lines.insert(bounds.start).second) {
            stream.gap(programs, locator, "shared-line-program",
                       "Unambiguous CU ownership of this line program and its files");
            return;
        }
        ++programs.read;
        IndexLines output{stream,
                          unit.cu,
                          dwarf_counts("dwarf.line", unit.unit, "Line rows excluding end_sequence"),
                          {}};
        const auto issue = parse_line_unit(views, bounds, unit.table, nullptr, &output);
        output.close({});
        if (issue)
            stream.reject(programs, locator, issue);
        else
            ++programs.emitted;
        if (stream.sink.wants_line_spans() && !output.rows.read) {
            ++output.rows.skipped;
            stream.gap(output.rows, locator, "no-line-rows", "Source line rows");
        }
        if (stream.sink.wants_line_spans())
            stream.sink.counts(output.rows);
        if (unit.table.header_complete) {
            auto digests =
                dwarf_counts("dwarf.source_digest", unit.unit, "Line-program file entries");
            digests.read = unit.table.files.size();
            digests.skipped = static_cast<std::uint64_t>(std::ranges::count_if(
                unit.table.files, [](const LineFileEntry& entry) { return entry.digest.empty(); }));
            digests.emitted = digests.read - digests.skipped;
            if (digests.skipped)
                stream.gap(digests, locator, "missing-source-digests",
                           "DW_LNCT_MD5 or an authoritative compilation inventory");
            stream.sink.counts(digests);
        }
    }

    void info_unit(const Contribution& bounds) {
        ++units.read;
        IndexUnit unit;
        unit.unit = std::format(".debug_info:cu:{:x}", bounds.start);
        const auto version =
            EndianReader(views.debug_info.first(bounds.end), views.endian).read_u16(bounds.body);
        if (version && (*version < 2 || *version > 5)) {
            stream.reject(
                units, unit.unit,
                {DwarfIssue::unsupported, "unsupported-unit-version", "DWARF v2 through v5"});
            return;
        }
        const auto header =
            read_unit_header(views, bounds.start, bounds.body, bounds.end, bounds.width);
        if (!header) {
            stream.reject(units, unit.unit,
                          {DwarfIssue::malformed, "invalid-unit-header",
                           "A complete CU header with 4- or 8-byte addresses"});
            return;
        }
        if (header->context.version == 5) {
            const auto type = views.debug_info[bounds.body + 2];
            if (type == 0 || type >= kDW_UT_split_compile) {
                stream.reject(units, unit.unit,
                              {DwarfIssue::unsupported, "unsupported-unit-type",
                               "A nonsplit DWARF compilation unit"});
                return;
            }
            if (type == kDW_UT_skeleton) {
                stream.gap(units, unit.unit, "skeleton-unit", "Matching split DWARF information");
            }
        }
        unit.cu = header->context;
        unit.cu.indexing = true;
        if (const auto problem = read_index_dies(views, *header, unit, stream, units)) {
            stream.reject(units, unit.unit, problem);
        } else {
            ++units.emitted;
        }
        if (unit.stmt_list) {
            const auto it =
                std::ranges::lower_bound(lines, *unit.stmt_list, {}, &Contribution::start);
            if (it != lines.end() && it->start == *unit.stmt_list)
                line_program(unit, *it);
            else
                stream.gap(units, unit.unit, "invalid-stmt-list", "A matching .debug_line unit");
        } else if (!unit.functions.empty()) {
            stream.gap(units, unit.unit, "missing-stmt-list",
                       "DW_AT_stmt_list on the compilation unit");
        }
        emit_index_functions(views, unit, stream, rnglists);
        if (stream.calls)
            emit_index_calls(unit, stream);
    }

    void walk() {
        const auto visit = [&](DwarfBytes bytes, index::Counts& counts, const auto& process) {
            const EndianReader reader(bytes, views.endian);
            std::size_t cursor = 0;
            while (cursor < bytes.size()) {
                const auto bounds = contribution(reader, cursor);
                if (!bounds) {
                    ++counts.read;
                    stream.reject(
                        counts, std::format("{}:{:x}", counts.family, cursor),
                        {DwarfIssue::malformed, "invalid-unit-length",
                         "A complete initial length and contribution before section end"});
                    break;
                }
                process(*bounds);
                cursor = bounds->end;
            }
        };
        if (views.debug_info.empty() || views.debug_abbrev.empty()) {
            if (views.debug_info.empty())
                ++units.skipped;
            stream.gap(units, ".debug_info", "missing-function-info",
                       ".debug_info and .debug_abbrev");
        }
        if (views.debug_line.empty()) {
            ++programs.skipped;
            stream.gap(programs, ".debug_line", "missing-line-info", ".debug_line");
        }
        if (!views.debug_rnglists.empty()) {
            auto tables = dwarf_counts("dwarf.rnglists", {}, ".debug_rnglists contributions");
            visit(views.debug_rnglists, tables, [&](Contribution c) {
                rnglists.push_back(c);
                ++tables.read;
                ++tables.emitted;
            });
            stream.sink.counts(tables);
        }
        visit(views.debug_line, programs, [&](Contribution c) { lines.push_back(c); });
        visit(views.debug_info, units, [&](Contribution c) { info_unit(c); });
        for (const auto& c : lines) {
            if (used_lines.contains(c.start))
                continue;
            IndexUnit orphan;
            orphan.unit = std::format(".debug_line:unit:{:x}", c.start);
            stream.gap(programs, orphan.unit, "unowned-line-program",
                       "A matching CU DW_AT_stmt_list");
            line_program(orphan, c);
        }
        stream.sink.counts(units);
        stream.sink.counts(programs);
    }
};

[[nodiscard]] consteval std::array<std::uint32_t, 256> make_debug_link_crc_table() noexcept {
    std::array<std::uint32_t, 256> table{};
    for (std::uint32_t i = 0u; i < table.size(); ++i) {
        std::uint32_t crc = i;
        for (int bit = 0; bit < 8; ++bit) {
            crc = (crc >> 1u) ^ ((crc & 1u) != 0u ? 0xEDB8'8320u : 0u);
        }
        table[i] = crc;
    }
    return table;
}

[[nodiscard]] std::uint32_t debug_link_crc32(std::span<const std::uint8_t> bytes) noexcept {
    static constexpr auto kTable = make_debug_link_crc_table();
    std::uint32_t crc = 0xFFFF'FFFFu;
    for (const std::uint8_t b : bytes) {
        crc = (crc >> 8u) ^ kTable[(crc ^ b) & 0xFFu];
    }
    return ~crc;
}

struct CodeSection {
    std::string_view name{};
    std::uint64_t offset_from_base = 0;
    std::uint64_t size = 0;

    bool operator==(const CodeSection&) const = default;
};

[[nodiscard]] std::vector<CodeSection> code_sections(const IBinaryImage& image) {
    std::vector<CodeSection> out;
    for (const Section& sec : image.sections()) {
        if (sec.executable && sec.virtual_size != 0u) {
            out.push_back({sec.name, sec.virtual_address - image.image_base(), sec.virtual_size});
        }
    }
    return out;
}

/// Debug-only files keep executable section headers but none of their bytes.
[[nodiscard]] bool contains_code_bytes(const IBinaryImage& image) {
    return std::ranges::any_of(image.sections(), [](const Section& sec) {
        return sec.executable && sec.file_offset != 0u && sec.file_size != 0u;
    });
}

} // namespace

Result<void> index::visit_dwarf(std::span<const std::uint8_t> bytes,
                                const IBinaryImage& debug_image, const IBinaryImage& image,
                                index::Sink& sink) {
    if (image.format() != Format::ELF || debug_image.format() != Format::ELF ||
        image.architecture() != debug_image.architecture() ||
        image.is_64bit() != debug_image.is_64bit() ||
        image.endianness() != debug_image.endianness()) {
        return make_error("DWARF index requires a matched ELF image and ELF debug input");
    }
    const DwarfStream stream{sink, image};
    auto sections = dwarf_counts("dwarf.sections", {}, "Relevant ELF debug sections");
    if (image.kind() == ImageKind::Object || debug_image.kind() == ImageKind::Object) {
        ++sections.read;
        stream.reject(sections, "ELF",
                      {DwarfIssue::unsupported, "relocatable-elf",
                       "Linked DWARF addresses, not unapplied relocations"});
        sink.counts(sections);
        return {};
    }
    MappedDwarf views;
    views.endian = debug_image.endianness();
    views.default_address_size = debug_image.is_64bit() ? 8 : 4;
    views.static_image_base = image.image_base();
    struct SectionInput {
        std::string_view name;
        DwarfBytes& data;
        std::vector<std::uint8_t> expanded{};
        std::size_t occurrences{};
    };
    SectionInput inputs[] = {
        {".debug_info", views.debug_info},         {".debug_abbrev", views.debug_abbrev},
        {".debug_line", views.debug_line},         {".debug_str", views.debug_str},
        {".debug_line_str", views.debug_line_str}, {".debug_str_offsets", views.debug_str_offsets},
        {".debug_addr", views.debug_addr},         {".debug_ranges", views.debug_ranges},
        {".debug_rnglists", views.debug_rnglists},
    };
    for (auto& input : inputs) {
        input.occurrences = static_cast<std::size_t>(
            std::ranges::count(debug_image.sections(), input.name, &Section::name));
    }
    for (const auto& sec : debug_image.sections()) {
        const auto input = std::ranges::find(inputs, sec.name, &SectionInput::name);
        if (input == std::end(inputs)) {
            if (sec.name.starts_with(".zdebug_") || sec.name == ".gnu_debugaltlink" ||
                sec.name == ".debug_sup" || sec.name.ends_with(".dwo") ||
                sec.name == ".debug_cu_index" || sec.name == ".debug_tu_index") {
                ++sections.read;
                stream.reject(sections, sec.name,
                              {DwarfIssue::unsupported, "unsupported-debug-section",
                               "Self-contained ELF DWARF or SHF_COMPRESSED sections"});
            }
            continue;
        }
        ++sections.read;
        if (input->occurrences != 1) {
            stream.reject(sections, sec.name,
                          {DwarfIssue::unsupported, "duplicate-debug-section",
                           "A unique ELF contribution for this named section"});
            continue;
        }
        if (!sec.file_size || sec.file_offset > bytes.size() ||
            sec.file_size > bytes.size() - sec.file_offset) {
            stream.reject(sections, sec.name,
                          {DwarfIssue::malformed, "invalid-section-bounds",
                           "An intact debug section within the mapped input"});
            continue;
        }
        const auto stored = bytes.subspan(static_cast<std::size_t>(sec.file_offset),
                                          static_cast<std::size_t>(sec.file_size));
        if ((sec.raw_flags & 0x800u) != 0) {
            constexpr std::size_t limit = 128u * 1024u * 1024u;
            input->expanded = dwarf::section_bytes(debug_image, sec, bytes, limit);
            if (input->expanded.empty()) {
                const EndianReader header(stored, views.endian);
                const auto type = header.read_u32(0);
                const auto size = debug_image.is_64bit() ? header.read_u64(8).value_or(0)
                                                         : header.read_u32(4).value_or(0);
                if ((type && *type != 1 && *type != 2) || size > limit) {
                    stream.reject(sections, sec.name,
                                  {DwarfIssue::unsupported, "unsupported-compression",
                                   "ELF zlib/zstd compression expanding to at most 128 MiB"});
                } else {
                    stream.reject(sections, sec.name,
                                  {DwarfIssue::malformed, "invalid-compressed-section",
                                   "A complete, valid compressed ELF debug section"});
                }
                continue;
            }
            input->data = input->expanded;
        } else {
            input->data = stored;
        }
        ++sections.emitted;
    }
    sink.counts(sections);
    DwarfIndex(views, stream).walk();
    return {};
}

ElfDebugLinkInfo extract_elf_debug_link_info(const IBinaryImage& image) {
    ElfDebugLinkInfo info;

    // 1. `.note.gnu.build-id` (`name == "GNU"`, `type == 3`)
    for (const auto& note : image.elf_notes()) {
        if (note.name == "GNU" && note.type == 3 && !note.descriptor.empty()) {
            info.build_id_hex = bytes_to_lower_hex(note.descriptor);
            break;
        }
    }

    // 2. `.gnu_debuglink` (`<filename>\0` + padding to 4-byte boundary + `uint32_t crc32`)
    if (const GnuDebugLink* dlink = image.gnu_debuglink(); dlink != nullptr && !dlink->filename.empty()) {
        info.debuglink_filename = dlink->filename;
        info.debuglink_crc32 = dlink->crc32;
        info.has_debuglink = true;
    }

    return info;
}

IdentityComparison compare_debug_identity(const IBinaryImage& debug_image,
                                          std::span<const std::uint8_t> bytes,
                                          const IBinaryImage& target) {
    auto actual = extract_image_identity(debug_image);
    auto expected = extract_image_identity(target);
    // A separate DWARF file is not a loaded PE. Its headers can legitimately differ.
    if (actual.format == Format::PE) {
        actual.pe_checksum.reset();
        actual.pe_time_date_stamp.reset();
        actual.pe_size_of_image.reset();
        actual.codeview_guid_hex.clear();
    }
    auto result = compare_image_identity(actual, expected);
    if (result.mismatched() || result.verified())
        return result;
    if (&debug_image == &target) {
        result.verdict = IdentityVerdict::Verified;
        result.summary = "Embedded DWARF";
        return result;
    }
    const auto link = extract_elf_debug_link_info(target);
    if (!link.has_debuglink)
        return result;
    if (contains_code_bytes(debug_image)) {
        if (code_sections(debug_image) == code_sections(target))
            return result;
        result.summary = "executable section layout differs";
    } else {
        const auto crc = debug_link_crc32(bytes);
        result.evidence.push_back({"debug link CRC", std::format("{:08x}", crc),
                                   std::format("{:08x}", link.debuglink_crc32),
                                   crc == link.debuglink_crc32});
        if (crc == link.debuglink_crc32) {
            result.verdict = IdentityVerdict::Verified;
            result.summary = "Debug link CRC verified";
            return result;
        }
        result.summary = std::format("debug link CRC differs (expected {:08x}, found {:08x})",
                                     link.debuglink_crc32, crc);
    }
    result.verdict = IdentityVerdict::Mismatched;
    result.mismatches.push_back(result.summary);
    return result;
}

std::optional<std::filesystem::path>
find_separate_debug_file(const std::filesystem::path& binary_path, const IBinaryImage& image,
                         std::span<const std::filesystem::path> extra_search_dirs) {
    const auto flavor = image.format() == Format::PE ? PathFlavor::Windows : PathFlavor::Posix;
    storage::ArtifactCatalog catalog(flavor);
    TargetView view{flavor, &catalog};
    const std::string drive = flavor == PathFlavor::Windows ? "c:" : "";
    view.drives["c:"] = "";
    std::vector<std::string> roots;
    if (!binary_path.empty()) {
        auto local = storage::NativeSource::local(binary_path);
        if (local && catalog.mount("/@image", local->path().parent_path()))
            roots.push_back(drive + "/@image");
    }
    for (const auto& extra : extra_search_dirs) {
        auto key = "/@symbols" + std::to_string(roots.size());
        if (!extra.empty() && catalog.mount(key, extra))
            roots.push_back(drive + key);
    }
    const auto leaf = storage::record_path(binary_path.filename()).bytes;
    const auto link = extract_elf_debug_link_info(image);
    std::vector<std::string> candidates;
    for (const auto& root : roots) {
        if (image.format() == Format::MachO) {
            auto suffix = "/Contents/Resources/DWARF/" + leaf;
            candidates.push_back(root + "/" + leaf + ".dSYM" + suffix);
            candidates.push_back(root + suffix);
        } else if (link.has_debuglink && !link.debuglink_filename.empty()) {
            const auto name = target_leaf(target_key(link.debuglink_filename, flavor));
            candidates.push_back(root + "/" + name);
            candidates.push_back(root + "/.debug/" + name);
        }
    }
    if (link.build_id_hex.size() >= 4)
        for (const auto& root : roots)
            candidates.push_back(root + "/.build-id/" + link.build_id_hex.substr(0, 2) + "/" +
                                 link.build_id_hex.substr(2) + ".debug");
    if (!leaf.empty() && image.format() != Format::MachO) {
        candidates.push_back(drive + "/@image/" + leaf + ".debug");
        candidates.push_back(drive + "/@image/" + storage::record_path(binary_path.stem()).bytes +
                             ".debug");
    }
    BinaryOpenOptions options;
    if (image.format() == Format::MachO) {
        options.preferred_architecture = image.architecture();
        if (auto h = image.macho_header(); h && h->is_arm64e)
            options.preferred_arch_name = "arm64e";
    }
    std::uint64_t budget = 512u << 20;
    for (const auto& p : candidates) {
        auto found = view.lookup(p);
        if (!found.artifact)
            continue;
        auto source = catalog.source(*found.artifact);
        if (!source || source->path() == binary_path)
            continue;
        auto bytes = storage::read_file(catalog, *found.artifact, storage::ReadPolicy{budget}, {});
        if (!bytes)
            continue;
        budget -= bytes->size();
        auto parsed = open_binary_image(bytes->bytes(), options);
        if (parsed && has_embedded_dwarf(**parsed) &&
            compare_debug_identity(**parsed, bytes->bytes(), image).verified())
            return source->path();
    }
    return std::nullopt;
}

bool has_embedded_dwarf(const IBinaryImage& image) noexcept {
    for (const auto& sec : image.sections()) {
        if (sec.file_size != 0 &&
            (matches_any_section_name(sec.name, kDebugInfoSectionNames) ||
             matches_any_section_name(sec.name, kDebugLineSectionNames))) {
            return true;
        }
    }
    return false;
}

Result<DwarfDebugData> parse_dwarf_sections(const DwarfSectionViews& views) {
    if (views.debug_info.empty() && views.debug_line.empty()) {
        return make_error("DWARF: neither .debug_info nor .debug_line is present");
    }

    DwarfDebugData data;
    data.static_image_base = views.static_image_base;

    parse_debug_info_units(views, data);
    parse_debug_line_units(views, data);
    return data;
}

DwarfSectionViews read_dwarf_sections(const IBinaryImage& image,
                                      std::span<const std::uint8_t> file_bytes) {
    DwarfSectionViews views;
    views.endian = image.endianness();
    views.default_address_size = image.is_64bit() ? 8 : 4;
    views.static_image_base = infer_static_image_base(image);
    views.debug_info = read_section_bytes(image, file_bytes, kDebugInfoSectionNames);
    views.debug_abbrev = read_section_bytes(image, file_bytes, kDebugAbbrevSectionNames);
    views.debug_str = read_section_bytes(image, file_bytes, kDebugStrSectionNames);
    views.debug_line = read_section_bytes(image, file_bytes, kDebugLineSectionNames);
    views.debug_line_str = read_section_bytes(image, file_bytes, kDebugLineStrSectionNames);
    views.debug_str_offsets = read_section_bytes(image, file_bytes, kDebugStrOffsetsSectionNames);
    views.debug_addr = read_section_bytes(image, file_bytes, kDebugAddrSectionNames);
    return views;
}

Result<DwarfDebugData> parse_dwarf_image(const IBinaryImage& image,
                                         std::span<const std::uint8_t> file_bytes,
                                         std::shared_ptr<const DwarfSectionViews> supplementary) {
    auto views = read_dwarf_sections(image, file_bytes);
    views.supplementary = std::move(supplementary);
    return parse_dwarf_sections(views);
}

std::string supplementary_build_id(const IBinaryImage& debug_image,
                                   std::span<const std::uint8_t> debug_file_bytes) {
    constexpr std::array<std::string_view, 1> kAltLinkSection{{".gnu_debugaltlink"}};
    // The recorded file name, a NUL, then the build ID. The name is ignored: only the ID is proof.
    const auto link = read_section_bytes(debug_image, debug_file_bytes, kAltLinkSection);
    const auto name_end = std::ranges::find(link, std::uint8_t{0});
    if (name_end == link.end()) {
        return {};
    }
    const auto id = std::span(link).subspan(
        static_cast<std::size_t>(name_end - link.begin()) + 1u);
    constexpr std::size_t kLongestBuildId = 64;
    return id.empty() || id.size() > kLongestBuildId ? std::string{} : bytes_to_lower_hex(id);
}

std::shared_ptr<const DwarfSectionViews>
load_supplementary_debug_file(const std::filesystem::path& debug_path, std::string_view build_id) {
    constexpr std::size_t kShortestBuildId = 4;
    if (build_id.size() < kShortestBuildId) {
        return nullptr;
    }
    const auto folder = debug_path.parent_path().parent_path();
    const std::array candidates{
        // <root>/<build ID>/debuginfo, as debuginfod names them.
        folder / build_id / "debuginfo",
        // <root>/.build-id/ab/cdef.debug, as distributions install them.
        folder / build_id.substr(0, 2) / (std::string(build_id.substr(2)) + ".debug"),
    };
    constexpr storage::ReadPolicy kLimit{512ULL << 20u};
    for (const auto& candidate : candidates) {
        const auto file = storage::load_file(candidate, kLimit);
        if (!file) {
            continue;
        }
        const auto image = parse_image(file->bytes());
        if (image && extract_elf_debug_link_info(**image).build_id_hex == build_id) {
            return std::make_shared<const DwarfSectionViews>(
                read_dwarf_sections(**image, file->bytes()));
        }
    }
    return nullptr;
}

} // namespace peelf
