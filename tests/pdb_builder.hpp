#pragma once

// Builds small PDB files, and a PE file that names one, byte by byte.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace peelf_test::pdb {

class ByteWriter {
  public:
    void u8(std::uint8_t v) { buf_.push_back(v); }

    void u16(std::uint16_t v) {
        buf_.push_back(static_cast<std::uint8_t>(v & 0xFFu));
        buf_.push_back(static_cast<std::uint8_t>((v >> 8u) & 0xFFu));
    }

    void u32(std::uint32_t v) {
        buf_.push_back(static_cast<std::uint8_t>(v & 0xFFu));
        buf_.push_back(static_cast<std::uint8_t>((v >> 8u) & 0xFFu));
        buf_.push_back(static_cast<std::uint8_t>((v >> 16u) & 0xFFu));
        buf_.push_back(static_cast<std::uint8_t>((v >> 24u) & 0xFFu));
    }

    void i32(std::int32_t v) { u32(static_cast<std::uint32_t>(v)); }

    void u64(std::uint64_t v) {
        u32(static_cast<std::uint32_t>(v & 0xFFFF'FFFFull));
        u32(static_cast<std::uint32_t>((v >> 32u) & 0xFFFF'FFFFull));
    }

    void bytes(std::span<const std::uint8_t> data) {
        buf_.insert(buf_.end(), data.begin(), data.end());
    }

    void cstr(std::string_view s) {
        buf_.insert(buf_.end(), s.begin(), s.end());
        buf_.push_back(0u);
    }

    void fixed_ascii(std::string_view s, std::size_t width) {
        for (std::size_t i = 0; i < width; ++i) {
            buf_.push_back(i < s.size() ? static_cast<std::uint8_t>(s[i]) : 0u);
        }
    }

    void align4_zero() {
        while ((buf_.size() & 3u) != 0u) {
            buf_.push_back(0u);
        }
    }

    void align4_cv_pad() {
        const std::size_t rem = (4u - (buf_.size() & 3u)) & 3u;
        for (std::size_t pad = rem; pad > 0u; --pad) {
            buf_.push_back(static_cast<std::uint8_t>(0xF0u + pad));
        }
    }

    [[nodiscard]] std::size_t size() const noexcept { return buf_.size(); }
    [[nodiscard]] const std::vector<std::uint8_t>& data() const noexcept { return buf_; }
    [[nodiscard]] std::vector<std::uint8_t> take() noexcept { return std::move(buf_); }

  private:
    std::vector<std::uint8_t> buf_{};
};

inline void write_u16_at(std::vector<std::uint8_t>& buf, std::size_t off, std::uint16_t v) {
    buf[off] = static_cast<std::uint8_t>(v & 0xFFu);
    buf[off + 1u] = static_cast<std::uint8_t>((v >> 8u) & 0xFFu);
}

inline void write_u32_at(std::vector<std::uint8_t>& buf, std::size_t off, std::uint32_t v) {
    buf[off] = static_cast<std::uint8_t>(v & 0xFFu);
    buf[off + 1u] = static_cast<std::uint8_t>((v >> 8u) & 0xFFu);
    buf[off + 2u] = static_cast<std::uint8_t>((v >> 16u) & 0xFFu);
    buf[off + 3u] = static_cast<std::uint8_t>((v >> 24u) & 0xFFu);
}

[[nodiscard]] inline std::vector<std::uint8_t>
make_cv_record(std::uint16_t kind, std::span<const std::uint8_t> body, bool pad_to_4 = true) {
    ByteWriter rec{};
    rec.u16(0u); // placeholder for reclen
    rec.u16(kind);
    rec.bytes(body);
    if (pad_to_4) {
        while ((rec.size() & 3u) != 0u) {
            rec.u8(0u);
        }
    }
    auto out = rec.take();
    write_u16_at(out, 0u, static_cast<std::uint16_t>(out.size() - 2u));
    return out;
}

class Msf7Builder {
  public:
    explicit Msf7Builder(std::uint32_t block_size = 4096u) : block_size_(block_size) {}

    std::uint32_t set_stream(std::size_t index, std::vector<std::uint8_t> content) {
        if (streams_.size() <= index) {
            streams_.resize(index + 1u);
        }
        streams_[index] = StreamSpec{.is_nil = false, .bytes = std::move(content)};
        return static_cast<std::uint32_t>(index);
    }

    std::uint32_t add_stream(std::vector<std::uint8_t> content) {
        streams_.push_back(StreamSpec{.is_nil = false, .bytes = std::move(content)});
        return static_cast<std::uint32_t>(streams_.size() - 1u);
    }

    std::uint32_t add_nil_stream() {
        streams_.push_back(StreamSpec{.is_nil = true, .bytes = {}});
        return static_cast<std::uint32_t>(streams_.size() - 1u);
    }

    // Builds an MSF 7.00 image. When `interleave_blocks` is true, stream blocks are
    // allocated round-robin across streams so multi-block streams are non-contiguous.
    [[nodiscard]] std::vector<std::uint8_t> build(bool interleave_blocks = true) const {
        // Block 0: SuperBlock
        // Block 1 & 2: FreeBlockMap 1 & 2
        std::uint32_t next_block = 3u;
        std::vector<std::vector<std::uint32_t>> stream_blocks(streams_.size());
        std::vector<std::size_t> needed_blocks(streams_.size(), 0u);
        std::size_t max_blocks_in_any_stream = 0u;

        for (std::size_t i = 0; i < streams_.size(); ++i) {
            if (!streams_[i].is_nil && !streams_[i].bytes.empty()) {
                needed_blocks[i] = (streams_[i].bytes.size() + block_size_ - 1u) / block_size_;
                max_blocks_in_any_stream = std::max(max_blocks_in_any_stream, needed_blocks[i]);
            }
        }

        if (interleave_blocks) {
            for (std::size_t blk_idx = 0; blk_idx < max_blocks_in_any_stream; ++blk_idx) {
                for (std::size_t s = 0; s < streams_.size(); ++s) {
                    if (blk_idx < needed_blocks[s]) {
                        stream_blocks[s].push_back(next_block++);
                    }
                }
            }
        } else {
            for (std::size_t s = 0; s < streams_.size(); ++s) {
                for (std::size_t blk_idx = 0; blk_idx < needed_blocks[s]; ++blk_idx) {
                    stream_blocks[s].push_back(next_block++);
                }
            }
        }

        ByteWriter dir{};
        dir.u32(static_cast<std::uint32_t>(streams_.size()));
        for (const auto& st : streams_) {
            dir.u32(st.is_nil ? 0xFFFF'FFFFu : static_cast<std::uint32_t>(st.bytes.size()));
        }
        for (std::size_t s = 0; s < streams_.size(); ++s) {
            for (const std::uint32_t blk : stream_blocks[s]) {
                dir.u32(blk);
            }
        }

        const auto dir_bytes = dir.take();
        const std::size_t num_dir_blocks =
            std::max<std::size_t>(1u, (dir_bytes.size() + block_size_ - 1u) / block_size_);
        std::vector<std::uint32_t> dir_blocks;
        dir_blocks.reserve(num_dir_blocks);
        for (std::size_t i = 0; i < num_dir_blocks; ++i) {
            dir_blocks.push_back(next_block++);
        }

        const std::uint32_t block_map_addr = next_block++;
        const std::uint32_t total_blocks = next_block;

        std::vector<std::uint8_t> image(static_cast<std::size_t>(total_blocks) * block_size_, 0u);

        static constexpr std::array<char, 32> kMagic = {
            'M', 'i', 'c', 'r', 'o', 's', 'o', 'f', 't',  ' ',  'C',    '/', 'C', '+',  '+',  ' ',
            'M', 'S', 'F', ' ', '7', '.', '0', '0', '\r', '\n', '\x1A', 'D', 'S', '\0', '\0', '\0',
        };
        std::memcpy(image.data(), kMagic.data(), kMagic.size());
        write_u32_at(image, 32u, block_size_);
        write_u32_at(image, 36u, 1u);
        write_u32_at(image, 40u, total_blocks);
        write_u32_at(image, 44u, static_cast<std::uint32_t>(dir_bytes.size()));
        write_u32_at(image, 48u, 0u);
        write_u32_at(image, 52u, block_map_addr);

        // Write stream payloads into their assigned blocks.
        for (std::size_t s = 0; s < streams_.size(); ++s) {
            if (streams_[s].is_nil || streams_[s].bytes.empty()) {
                continue;
            }
            std::size_t copied = 0u;
            for (const std::uint32_t blk : stream_blocks[s]) {
                const std::size_t chunk =
                    std::min<std::size_t>(block_size_, streams_[s].bytes.size() - copied);
                std::memcpy(image.data() + static_cast<std::size_t>(blk) * block_size_,
                            streams_[s].bytes.data() + copied, chunk);
                copied += chunk;
            }
        }

        // Write Stream Directory blocks.
        {
            std::size_t copied = 0u;
            for (const std::uint32_t blk : dir_blocks) {
                const std::size_t chunk =
                    std::min<std::size_t>(block_size_, dir_bytes.size() - copied);
                std::memcpy(image.data() + static_cast<std::size_t>(blk) * block_size_,
                            dir_bytes.data() + copied, chunk);
                copied += chunk;
            }
        }

        // Write BlockMap table.
        for (std::size_t i = 0; i < dir_blocks.size(); ++i) {
            write_u32_at(image, static_cast<std::size_t>(block_map_addr) * block_size_ + i * 4u,
                         dir_blocks[i]);
        }

        return image;
    }

  private:
    struct StreamSpec {
        bool is_nil = false;
        std::vector<std::uint8_t> bytes{};
    };

    std::uint32_t block_size_ = 4096u;
    std::vector<StreamSpec> streams_{4u};
};

struct NamesTableBuild {
    std::vector<std::uint8_t> stream_bytes{};
    std::vector<std::uint32_t> name_offsets{};
};

[[nodiscard]] inline NamesTableBuild make_names_stream(std::span<const std::string_view> strings) {
    ByteWriter pool{};
    pool.u8(0u); // Offset 0 = empty string

    std::vector<std::uint32_t> offsets{};
    offsets.reserve(strings.size());
    for (const std::string_view s : strings) {
        offsets.push_back(static_cast<std::uint32_t>(pool.size()));
        pool.cstr(s);
    }

    ByteWriter st{};
    st.u32(0xEFFEEFFEu); // Signature
    st.u32(1u);          // HashVersion
    st.u32(static_cast<std::uint32_t>(pool.size()));
    st.bytes(pool.data());
    st.u32(static_cast<std::uint32_t>(strings.size())); // Bucket count
    for (const std::uint32_t off : offsets) {
        st.u32(off);
    }

    return NamesTableBuild{
        .stream_bytes = st.take(),
        .name_offsets = std::move(offsets),
    };
}

[[nodiscard]] inline std::vector<std::uint8_t>
make_pdb_info_stream(const std::array<std::uint8_t, 16>& guid, std::uint32_t age,
                     std::optional<std::uint32_t> names_stream_index = std::nullopt) {
    ByteWriter st{};
    st.u32(20000404u);   // VC70
    st.u32(0x66001234u); // Signature
    st.u32(age);
    st.bytes(guid);

    if (!names_stream_index.has_value()) {
        st.u32(0u); // cbNames = 0
        st.u32(0u); // count = 0
        st.u32(0u); // capacity = 0
        st.u32(0u); // present words = 0
        st.u32(0u); // deleted words = 0
        return st.take();
    }

    constexpr std::string_view kNamesKey = "/names";
    st.u32(static_cast<std::uint32_t>(kNamesKey.size() + 1u));
    st.cstr(kNamesKey);
    st.u32(1u); // count = 1
    st.u32(1u); // capacity = 1
    st.u32(1u); // present bit vector words = 1
    st.u32(1u); // bit 0 set
    st.u32(0u); // deleted bit vector words = 0
    st.u32(0u); // key offset 0 ("/names")
    st.u32(*names_stream_index);
    return st.take();
}

[[nodiscard]] inline std::vector<std::uint8_t>
make_tpi_stream(std::span<const std::vector<std::uint8_t>> type_records) {
    std::uint32_t record_bytes = 0u;
    for (const auto& rec : type_records) {
        record_bytes += static_cast<std::uint32_t>(rec.size());
    }

    ByteWriter st{};
    st.u32(20040203u);                                                 // V80
    st.u32(56u);                                                       // HeaderSize
    st.u32(0x1000u);                                                   // TypeIndexBegin
    st.u32(0x1000u + static_cast<std::uint32_t>(type_records.size())); // TypeIndexEnd
    st.u32(record_bytes);
    st.u16(0xFFFFu); // HashStreamIndex (nil)
    st.u16(0xFFFFu); // HashAuxStreamIndex (nil)
    st.u32(4u);      // HashKeySize
    st.u32(0x3FFFFu);
    st.i32(0);
    st.u32(0u);
    st.i32(0);
    st.u32(0u);
    st.i32(0);
    st.u32(0u);

    for (const auto& rec : type_records) {
        st.bytes(rec);
    }
    return st.take();
}

[[nodiscard]] inline std::vector<std::uint8_t>
make_image_section_header(std::string_view name, std::uint32_t virtual_size,
                          std::uint32_t virtual_address, std::uint32_t raw_size = 0x1000u,
                          std::uint32_t raw_ptr = 0x400u,
                          std::uint32_t characteristics = 0x60000020u) {
    ByteWriter sh{};
    sh.fixed_ascii(name, 8u);
    sh.u32(virtual_size);
    sh.u32(virtual_address);
    sh.u32(raw_size);
    sh.u32(raw_ptr);
    sh.u32(0u);
    sh.u32(0u);
    sh.u16(0u);
    sh.u16(0u);
    sh.u32(characteristics);
    return sh.take();
}

struct ModInfoSpec {
    std::uint16_t stream_index = 0xFFFFu;
    std::uint32_t sym_byte_size = 4u;
    std::uint32_t c13_byte_size = 0u;
    std::string module_name;
    std::string obj_file_name;
};

[[nodiscard]] inline std::vector<std::uint8_t>
make_dbi_stream(std::uint32_t age, std::uint16_t sym_record_stream,
                std::span<const ModInfoSpec> modules, std::uint16_t section_hdr_stream = 0xFFFFu,
                std::uint16_t omap_from_src_stream = 0xFFFFu) {
    ByteWriter mod_sub{};
    for (const ModInfoSpec& m : modules) {
        mod_sub.u32(0u);
        // SectionContrEntry (28 bytes)
        for (int i = 0; i < 7; ++i) {
            mod_sub.u32(0u);
        }
        mod_sub.u16(0u); // flags
        mod_sub.u16(m.stream_index);
        mod_sub.u32(m.sym_byte_size);
        mod_sub.u32(0u); // c11_byte_size
        mod_sub.u32(m.c13_byte_size);
        mod_sub.u16(0u); // source_file_count
        mod_sub.u16(0u); // padding
        mod_sub.u32(0u); // unused2
        mod_sub.u32(0u); // source_file_name_index
        mod_sub.u32(0u); // pdb_file_path_name_index
        mod_sub.cstr(m.module_name);
        mod_sub.cstr(m.obj_file_name);
        mod_sub.align4_zero();
    }

    ByteWriter opt_dbg{};
    opt_dbg.u16(0xFFFFu);              // [0] FPO
    opt_dbg.u16(0xFFFFu);              // [1] Exception
    opt_dbg.u16(0xFFFFu);              // [2] Fixup
    opt_dbg.u16(0xFFFFu);              // [3] OmapToSrc
    opt_dbg.u16(omap_from_src_stream); // [4] OmapFromSrc
    opt_dbg.u16(section_hdr_stream);   // [5] SectionHdr
    for (int i = 6; i < 11; ++i) {
        opt_dbg.u16(0xFFFFu);
    }

    // Minimal EC substream (non-zero to exercise EC-before-DbgHdr ordering).
    ByteWriter ec_sub{};
    ec_sub.u32(0xEFFEEFFEu);
    ec_sub.u32(1u);
    ec_sub.u32(1u);
    ec_sub.u8(0u);
    ec_sub.align4_zero();

    ByteWriter dbi{};
    dbi.i32(-1);        // VersionSignature
    dbi.u32(19990903u); // VersionHeader (V70)
    dbi.u32(age);
    dbi.u16(0xFFFFu); // GlobalStreamIndex
    dbi.u16(0x8E0Bu); // BuildNumber
    dbi.u16(0xFFFFu); // PublicStreamIndex
    dbi.u16(0u);      // PdbDllVersion
    dbi.u16(sym_record_stream);
    dbi.u16(0u);                                        // PdbDllRbld
    dbi.i32(static_cast<std::int32_t>(mod_sub.size())); // [24] ModInfoSize
    dbi.i32(0);                                         // [28] SectionContributionSize
    dbi.i32(0);                                         // [32] SectionMapSize
    dbi.i32(0);                                         // [36] SourceInfoSize
    dbi.i32(0);                                         // [40] TypeServerSize
    dbi.u32(0u);                                        // [44] MFCTypeServerIndex
    dbi.i32(static_cast<std::int32_t>(opt_dbg.size())); // [48] OptionalDbgHeaderSize
    dbi.i32(static_cast<std::int32_t>(ec_sub.size()));  // [52] ECSubstreamSize
    dbi.u16(0u);                                        // [56] Flags
    dbi.u16(0x8664u);                                   // [58] Machine = AMD64
    dbi.u32(0u);                                        // [60] Padding

    dbi.bytes(mod_sub.data());
    dbi.bytes(ec_sub.data());
    dbi.bytes(opt_dbg.data());
    return dbi.take();
}

[[nodiscard]] inline std::vector<std::uint8_t> make_pub32_sym(std::uint32_t pub_flags,
                                                              std::uint16_t seg, std::uint32_t off,
                                                              std::string_view name) {
    ByteWriter b{};
    b.u32(pub_flags);
    b.u32(off);
    b.u16(seg);
    b.cstr(name);
    return make_cv_record(0x110Eu, b.data());
}

[[nodiscard]] inline std::vector<std::uint8_t>
make_proc32_sym(std::uint16_t kind, std::uint16_t seg, std::uint32_t off, std::uint32_t code_len,
                std::uint32_t type_index, std::string_view name) {
    ByteWriter b{};
    b.u32(0u); // pParent
    b.u32(0u); // pEnd
    b.u32(0u); // pNext
    b.u32(code_len);
    b.u32(0u);       // DbgStart
    b.u32(code_len); // DbgEnd
    b.u32(type_index);
    b.u32(off);
    b.u16(seg);
    b.u8(0u); // flags
    b.cstr(name);
    return make_cv_record(kind, b.data());
}

[[nodiscard]] inline std::vector<std::uint8_t> make_data32_sym(std::uint16_t kind,
                                                               std::uint16_t seg, std::uint32_t off,
                                                               std::uint32_t type_index,
                                                               std::string_view name) {
    ByteWriter b{};
    b.u32(type_index);
    b.u32(off);
    b.u16(seg);
    b.cstr(name);
    return make_cv_record(kind, b.data());
}

[[nodiscard]] inline std::vector<std::uint8_t>
make_pe64_with_rsds_and_text(const std::array<std::uint8_t, 16>& guid, std::uint32_t age,
                             std::string_view pdb_name) {
    std::vector<std::uint8_t> buf(0x800u, 0u);
    buf[0] = 'M';
    buf[1] = 'Z';
    write_u32_at(buf, 0x3Cu, 0x80u);
    buf[0x80u] = 'P';
    buf[0x81u] = 'E';
    write_u16_at(buf, 0x84u, 0x8664u);
    write_u16_at(buf, 0x86u, 2u); // 2 sections (.text and .rdata)
    write_u16_at(buf, 0x94u, 0xF0u);
    write_u16_at(buf, 0x96u, 0x0022u);

    const std::size_t opt = 0x98u;
    write_u16_at(buf, opt + 0u, 0x020Bu);
    write_u32_at(buf, opt + 16u, 0x1020u); // AddressOfEntryPoint
    write_u32_at(buf, opt + 24u, 0x40000000u);
    write_u32_at(buf, opt + 28u, 0x00000001u); // ImageBase = 0x140000000
    write_u32_at(buf, opt + 32u, 0x1000u);
    write_u32_at(buf, opt + 36u, 0x200u);
    write_u32_at(buf, opt + 56u, 0x3000u); // SizeOfImage
    write_u32_at(buf, opt + 60u, 0x200u);  // SizeOfHeaders
    write_u32_at(buf, opt + 108u, 16u);
    // DataDirectory[6] = Debug at RVA 0x2000
    write_u32_at(buf, opt + 160u, 0x2000u);
    write_u32_at(buf, opt + 164u, 28u);

    // Section 1: .text @ RVA 0x1000, file 0x200..0x400
    const std::size_t sh1 = opt + 0xF0u;
    std::memcpy(buf.data() + sh1, ".text\0\0\0", 8u);
    write_u32_at(buf, sh1 + 8u, 0x200u);
    write_u32_at(buf, sh1 + 12u, 0x1000u);
    write_u32_at(buf, sh1 + 16u, 0x200u);
    write_u32_at(buf, sh1 + 20u, 0x200u);
    write_u32_at(buf, sh1 + 36u, 0x60000020u);

    // Section 2: .rdata @ RVA 0x2000, file 0x400..0x600
    const std::size_t sh2 = sh1 + 40u;
    std::memcpy(buf.data() + sh2, ".rdata\0\0", 8u);
    write_u32_at(buf, sh2 + 8u, 0x200u);
    write_u32_at(buf, sh2 + 12u, 0x2000u);
    write_u32_at(buf, sh2 + 16u, 0x200u);
    write_u32_at(buf, sh2 + 20u, 0x400u);
    write_u32_at(buf, sh2 + 36u, 0x40000040u);

    // Populate a deterministic `ret` + sample struct payload in .text / .rdata
    buf[0x220u] = 0xC3u; // RVA 0x1020

    // IMAGE_DEBUG_DIRECTORY at file 0x400 (RVA 0x2000)
    const std::size_t dbg = 0x400u;
    const auto rsds_len = static_cast<std::uint32_t>(24u + pdb_name.size() + 1u);
    write_u32_at(buf, dbg + 12u, 2u); // IMAGE_DEBUG_TYPE_CODEVIEW
    write_u32_at(buf, dbg + 16u, rsds_len);
    write_u32_at(buf, dbg + 20u, 0x2020u);
    write_u32_at(buf, dbg + 24u, 0x420u);

    const std::size_t rsds = 0x420u;
    std::memcpy(buf.data() + rsds, "RSDS", 4u);
    std::memcpy(buf.data() + rsds + 4u, guid.data(), guid.size());
    write_u32_at(buf, rsds + 20u, age);
    std::memcpy(buf.data() + rsds + 24u, pdb_name.data(), pdb_name.size());
    buf[rsds + 24u + pdb_name.size()] = 0u;
    return buf;
}

} // namespace peelf_test::pdb
