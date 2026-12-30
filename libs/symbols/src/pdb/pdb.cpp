// SPDX-License-Identifier: BSD-2-Clause
// Clean-room cross-platform MSF 7.00 & CodeView PDB debug symbol/type/line parser.
#include <peelf/symbols/pdb/pdb.hpp>

#include <peelf/foundation/parse_budget.hpp>
#include <peelf/foundation/sha256.hpp>
#include <peelf/symbols/index/records.hpp>
#include <peelf/symbols/index/variable_records.hpp>

#include "type_detail_reader.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <format>
#include <peelf/storage/bytes.hpp>
#include <limits>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace peelf {
namespace {

constexpr std::size_t kMsf7SuperBlockSize = 56u;
constexpr std::uint32_t kNilStreamSize = 0xFFFF'FFFFu;
constexpr std::uint16_t kInvalidStreamIndex16 = 0xFFFFu;

// Defensive resource caps against hostile / malformed MSF 7.00 containers.
constexpr std::uint32_t kMaxDirectoryBytes = 64u * 1024u * 1024u;
constexpr std::uint32_t kMaxStreams = 262'144u;
constexpr std::uint32_t kMaxSingleStreamBytes = 256u * 1024u * 1024u;
constexpr std::size_t kMaxTotalMaterializedBytes = 384u * 1024u * 1024u;
constexpr std::uint64_t kMaxPdbFileBytes = 1024ull * 1024ull * 1024ull;
constexpr std::uint32_t kMaxTypeRecords = 1'000'000u;
constexpr std::size_t kMaxTypeResolveDepth = 16u;
constexpr std::uint64_t kMaxTypeResolveBytes = 512u * 1024u;
constexpr std::size_t kMaxFieldListContinuations = 64u;
constexpr std::uint32_t kMaxNamedStreamBuckets = 65'536u;

// Types share field lists, symbols share module names and lines share file paths, so parsed output
// can dwarf the file. Line tables expand most in genuine PDBs: 8 bytes each become a few hundred.
[[nodiscard]] constexpr std::uint64_t pdb_output_limit(std::uint64_t file_bytes) noexcept {
    return detail::scaled_parse_limit(
        file_bytes, 64ull * 1024u * 1024u, 64u, 4096ull * 1024u * 1024u);
}

constexpr std::array<std::uint8_t, 32> kMsf7Magic = {
    'M',  'i',  'c',  'r', 'o', 's', 'o', 'f', 't', ' ', 'C',  '/',  'C',  '+',  '+',  ' ',
    'M',  'S',  'F',  ' ', '7', '.', '0', '0', '\r', '\n', 0x1Au, 'D', 'S', 0x00u, 0x00u, 0x00u,
};

constexpr std::uint32_t kPdbNamesMagic = 0xEFFE'EFFEu;

using namespace codeview;

// CodeView variable-length numeric leaf tags.
constexpr std::uint16_t kLfNumericThreshold = 0x8000u;
constexpr std::uint16_t kLfChar = 0x8000u;
constexpr std::uint16_t kLfShort = 0x8001u;
constexpr std::uint16_t kLfUShort = 0x8002u;
constexpr std::uint16_t kLfLong = 0x8003u;
constexpr std::uint16_t kLfULong = 0x8004u;
constexpr std::uint16_t kLfReal32 = 0x8005u;
constexpr std::uint16_t kLfReal64 = 0x8006u;
constexpr std::uint16_t kLfReal80 = 0x8007u;
constexpr std::uint16_t kLfReal128 = 0x8008u;
constexpr std::uint16_t kLfQuadword = 0x8009u;
constexpr std::uint16_t kLfUQuadword = 0x800au;

// CodeView symbol record tags.
constexpr std::uint16_t kSEnd = 0x0006u;
constexpr std::uint16_t kSThunk32 = 0x1102u;
constexpr std::uint16_t kSBlock32 = 0x1103u;
constexpr std::uint16_t kSBpRel32 = 0x110bu;
constexpr std::uint16_t kSLData32 = 0x110cu;
constexpr std::uint16_t kSGData32 = 0x110du;
constexpr std::uint16_t kSPub32 = 0x110eu;
constexpr std::uint16_t kSLProc32 = 0x110fu;
constexpr std::uint16_t kSGProc32 = 0x1110u;
constexpr std::uint16_t kSFrameProc = 0x1012u;
constexpr std::uint16_t kSRegRel32 = 0x1111u;
constexpr std::uint16_t kSTrampoline = 0x112cu;
constexpr std::uint16_t kSSepCode = 0x1132u;
constexpr std::uint16_t kSCallSiteInfo = 0x1139u;
constexpr std::uint16_t kSLocal = 0x113eu;
constexpr std::uint16_t kSDefRangeRegister = 0x1141u;
constexpr std::uint16_t kSDefRangeFramePointerRel = 0x1142u;
constexpr std::uint16_t kSDefRangeFramePointerRelFullScope = 0x1144u;
constexpr std::uint16_t kSDefRangeRegisterRel = 0x1145u;
constexpr std::uint16_t kSLProc32Id = 0x1146u;
constexpr std::uint16_t kSGProc32Id = 0x1147u;
constexpr std::uint16_t kSInlineSite = 0x114du;
constexpr std::uint16_t kSInlineSiteEnd = 0x114eu;
constexpr std::uint16_t kSProcIdEnd = 0x114fu;
constexpr std::uint16_t kSLProc32Dpc = 0x1155u;
constexpr std::uint16_t kSLProc32DpcId = 0x1156u;
constexpr std::uint16_t kSCallees = 0x115au;
constexpr std::uint16_t kSCallers = 0x115bu;
constexpr std::uint16_t kSInlineSite2 = 0x115du;

constexpr std::uint32_t kPubSymFlagFunction = 0x0000'0002u;

// CodeView C13 module stream signature and subsection tags.
constexpr std::uint32_t kCvSignatureC13 = 4u;
constexpr std::uint32_t kDebugSLines = 0x0000'00F2u;
constexpr std::uint32_t kDebugSFileChksms = 0x0000'00F4u;
constexpr std::uint32_t kDebugSInlineeLines = 0x0000'00F6u;
constexpr std::uint32_t kDebugSIgnoreFlag = 0x8000'0000u;
constexpr std::uint16_t kCvLinesHaveColumns = 0x0001u;

[[nodiscard]] constexpr std::optional<std::uint64_t> checked_add_u64(
    std::uint64_t lhs,
    std::uint64_t rhs) noexcept {
    if (rhs > std::numeric_limits<std::uint64_t>::max() - lhs) {
        return std::nullopt;
    }
    return lhs + rhs;
}

[[nodiscard]] constexpr bool is_valid_msf_block_size(std::uint32_t block_size) noexcept {
    return block_size == 512u || block_size == 1024u || block_size == 2048u ||
           block_size == 4096u || block_size == 8192u;
}

[[nodiscard]] std::uint16_t load_u16_le(std::span<const std::uint8_t> buf,
                                        std::size_t off) noexcept {
    return static_cast<std::uint16_t>(
        static_cast<std::uint16_t>(buf[off]) |
        static_cast<std::uint16_t>(static_cast<std::uint16_t>(buf[off + 1u]) << 8u));
}

[[nodiscard]] std::uint32_t load_u32_le(std::span<const std::uint8_t> buf,
                                        std::size_t off) noexcept {
    return static_cast<std::uint32_t>(buf[off]) |
           (static_cast<std::uint32_t>(buf[off + 1u]) << 8u) |
           (static_cast<std::uint32_t>(buf[off + 2u]) << 16u) |
           (static_cast<std::uint32_t>(buf[off + 3u]) << 24u);
}

[[nodiscard]] std::uint64_t load_u64_le(std::span<const std::uint8_t> buf,
                                        std::size_t off) noexcept {
    const std::uint64_t lo = load_u32_le(buf, off);
    const std::uint64_t hi = load_u32_le(buf, off + 4u);
    return lo | (hi << 32u);
}

[[nodiscard]] Result<std::uint8_t> read_u8(std::span<const std::uint8_t> buf,
                                           std::size_t& cursor) {
    if (cursor >= buf.size()) {
        return make_error("Unexpected EOF reading uint8 in PDB record");
    }
    const std::uint8_t v = buf[cursor];
    ++cursor;
    return v;
}

[[nodiscard]] Result<std::uint16_t> read_u16(std::span<const std::uint8_t> buf,
                                             std::size_t& cursor) {
    if (cursor > buf.size() || buf.size() - cursor < 2u) {
        return make_error("Unexpected EOF reading uint16 in PDB record");
    }
    const std::uint16_t v = load_u16_le(buf, cursor);
    cursor += 2u;
    return v;
}

[[nodiscard]] Result<std::uint32_t> read_u32(std::span<const std::uint8_t> buf,
                                             std::size_t& cursor) {
    if (cursor > buf.size() || buf.size() - cursor < 4u) {
        return make_error("Unexpected EOF reading uint32 in PDB record");
    }
    const std::uint32_t v = load_u32_le(buf, cursor);
    cursor += 4u;
    return v;
}

[[nodiscard]] Result<std::int32_t> read_i32(std::span<const std::uint8_t> buf,
                                            std::size_t& cursor) {
    auto u = read_u32(buf, cursor);
    if (!u) {
        return std::unexpected(u.error());
    }
    return static_cast<std::int32_t>(*u);
}

[[nodiscard]] Result<std::uint64_t> read_u64(std::span<const std::uint8_t> buf,
                                             std::size_t& cursor) {
    if (cursor > buf.size() || buf.size() - cursor < 8u) {
        return make_error("Unexpected EOF reading uint64 in PDB record");
    }
    const std::uint64_t v = load_u64_le(buf, cursor);
    cursor += 8u;
    return v;
}

[[nodiscard]] Result<std::string> read_cstr(std::span<const std::uint8_t> buf,
                                            std::size_t& cursor) {
    if (cursor >= buf.size()) {
        return make_error("Unexpected EOF reading NUL-terminated string in PDB record");
    }
    const auto tail = buf.subspan(cursor);
    const auto it = std::ranges::find(tail, std::uint8_t{0u});
    if (it == tail.end()) {
        return make_error("Unterminated NUL-delimited string in PDB record");
    }
    const auto len = static_cast<std::size_t>(std::distance(tail.begin(), it));
    std::string out(reinterpret_cast<const char*>(tail.data()), len);
    cursor += len + 1u;
    return out;
}

[[nodiscard]] std::string extract_basename(std::string_view full_path) {
    const std::size_t sep = full_path.find_last_of("/\\");
    if (sep == std::string_view::npos) {
        return std::string(full_path);
    }
    return std::string(full_path.substr(sep + 1u));
}

[[nodiscard]] std::string to_lower_ascii(std::string_view sv) {
    std::string out(sv.size(), '\0');
    for (std::size_t i = 0; i < sv.size(); ++i) {
        out[i] = static_cast<char>(std::tolower(static_cast<unsigned char>(sv[i])));
    }
    return out;
}

[[nodiscard]] bool has_archive_library_extension(std::string_view path_str) {
    const std::size_t dot = path_str.find_last_of('.');
    if (dot == std::string_view::npos) {
        return false;
    }
    const std::string ext = to_lower_ascii(path_str.substr(dot));
    return ext == ".lib" || ext == ".a";
}

// ============================================================================
// MSF 7.00 Container
// ============================================================================

struct MsfSuperBlock {
    std::uint32_t block_size = 0;
    std::uint32_t free_block_map_block = 0;
    std::uint32_t num_blocks = 0;
    std::uint32_t num_directory_bytes = 0;
    std::uint32_t block_map_addr = 0;
};

struct MsfStreamEntry {
    std::uint32_t byte_size = 0;
    std::size_t first_block_index = 0;
    std::size_t block_count = 0;
    bool present = false;
};

struct MsfDirectory {
    MsfSuperBlock super{};
    std::vector<MsfStreamEntry> streams{};
    std::vector<std::uint32_t> block_indices{};
};

enum class MsfAccess { Materialize, Windowed };

[[nodiscard]] Result<MsfSuperBlock>
parse_msf7_superblock(std::span<const std::uint8_t> header_bytes, std::uint64_t total_file_bytes,
                      bool* resource_limit = nullptr) {
    if (header_bytes.size() < kMsf7SuperBlockSize || total_file_bytes < kMsf7SuperBlockSize) {
        return make_error("PDB buffer is smaller than MSF 7.00 SuperBlock (56 bytes)");
    }
    if (!has_msf7_signature(header_bytes)) {
        return make_error("Invalid or unsupported PDB magic: expected MSF 7.00 signature");
    }

    MsfSuperBlock sb{};
    sb.block_size = load_u32_le(header_bytes, 32u);
    sb.free_block_map_block = load_u32_le(header_bytes, 36u);
    sb.num_blocks = load_u32_le(header_bytes, 40u);
    sb.num_directory_bytes = load_u32_le(header_bytes, 44u);
    sb.block_map_addr = load_u32_le(header_bytes, 52u);

    if (!is_valid_msf_block_size(sb.block_size)) {
        return make_error(std::format("Invalid MSF 7.00 block_size: {}", sb.block_size));
    }
    if (sb.num_blocks == 0u ||
        static_cast<std::uint64_t>(sb.num_blocks) > total_file_bytes / sb.block_size) {
        return make_error("MSF 7.00 num_blocks exceeds backing file size or is zero");
    }
    if (sb.block_map_addr == 0u || sb.block_map_addr >= sb.num_blocks) {
        return make_error("MSF 7.00 block_map_addr is out of bounds");
    }
    if (sb.num_directory_bytes < 4u) {
        return make_error("MSF 7.00 num_directory_bytes is invalid");
    }

    const std::uint64_t num_dir_blocks =
        (static_cast<std::uint64_t>(sb.num_directory_bytes) + sb.block_size - 1ull) /
        sb.block_size;
    const std::uint64_t block_map_offset =
        static_cast<std::uint64_t>(sb.block_map_addr) * sb.block_size;
    if (num_dir_blocks == 0ull ||
        num_dir_blocks > (total_file_bytes - block_map_offset) / 4ull) {
        return make_error("MSF 7.00 directory block map extends past end of file");
    }
    if (sb.num_directory_bytes > kMaxDirectoryBytes) {
        if (resource_limit)
            *resource_limit = true;
        return make_error("MSF resource limit: directory exceeds 64 MiB");
    }

    return sb;
}

[[nodiscard]] Result<MsfDirectory>
parse_msf7_directory_bytes(const MsfSuperBlock& sb, std::span<const std::uint8_t> dir_bytes,
                           MsfAccess access = MsfAccess::Materialize,
                           bool* resource_limit = nullptr) {
    if (dir_bytes.size() < 4u) {
        return make_error("MSF 7.00 stream directory is truncated");
    }

    const std::uint32_t num_streams = load_u32_le(dir_bytes, 0u);
    if (num_streams < 2u)
        return make_error("MSF 7.00 stream count is invalid");
    if (static_cast<std::uint64_t>(num_streams) > (dir_bytes.size() - 4u) / 4u) {
        return make_error("MSF 7.00 stream size table extends past directory buffer");
    }
    if (num_streams > kMaxStreams) {
        if (resource_limit)
            *resource_limit = true;
        return make_error("MSF resource limit: more than 262144 streams");
    }

    MsfDirectory dir{};
    dir.super = sb;
    dir.streams.resize(num_streams);

    std::size_t total_block_refs = 0u;
    for (std::uint32_t i = 0; i < num_streams; ++i) {
        const std::uint32_t raw_size = load_u32_le(dir_bytes, 4u + static_cast<std::size_t>(i) * 4u);
        MsfStreamEntry& entry = dir.streams[i];
        if (raw_size == kNilStreamSize) {
            entry.present = false;
            entry.byte_size = 0u;
            entry.block_count = 0u;
            continue;
        }
        if (access == MsfAccess::Materialize && raw_size > kMaxSingleStreamBytes) {
            return make_error(
                std::format("MSF 7.00 stream {} size ({}) exceeds safety cap", i, raw_size));
        }
        entry.present = true;
        entry.byte_size = raw_size;
        const std::uint64_t blk_cnt64 =
            (raw_size == 0u)
                ? 0ull
                : (static_cast<std::uint64_t>(raw_size) + sb.block_size - 1ull) / sb.block_size;
        if (blk_cnt64 > (dir_bytes.size() / 4u) ||
            blk_cnt64 > std::numeric_limits<std::size_t>::max() - total_block_refs) {
            return make_error("MSF 7.00 stream block list overflows directory bounds");
        }
        entry.block_count = static_cast<std::size_t>(blk_cnt64);
        total_block_refs += entry.block_count;
    }

    std::size_t cursor = 4u + static_cast<std::size_t>(num_streams) * 4u;
    if (total_block_refs > (dir_bytes.size() - cursor) / 4u) {
        return make_error("MSF 7.00 stream block indices extend past directory buffer");
    }

    dir.block_indices.reserve(total_block_refs);
    for (std::uint32_t i = 0; i < num_streams; ++i) {
        MsfStreamEntry& entry = dir.streams[i];
        entry.first_block_index = dir.block_indices.size();
        for (std::size_t b = 0; b < entry.block_count; ++b) {
            const std::uint32_t blk = load_u32_le(dir_bytes, cursor);
            cursor += 4u;
            if (blk == 0u || blk >= sb.num_blocks) {
                return make_error(
                    std::format("MSF 7.00 stream {} references out-of-bounds block {}", i, blk));
            }
            dir.block_indices.push_back(blk);
        }
    }

    return dir;
}

class MsfMemoryReader {
public:
  static Result<MsfMemoryReader> open(std::span<const std::uint8_t> bytes,
                                      MsfAccess access = MsfAccess::Materialize,
                                      bool* resource_limit = nullptr) {
      auto sb = parse_msf7_superblock(bytes, bytes.size(), resource_limit);
      if (!sb) {
          return std::unexpected(sb.error());
      }

      const std::size_t num_dir_blocks = static_cast<std::size_t>(
          (static_cast<std::uint64_t>(sb->num_directory_bytes) + sb->block_size - 1ull) /
          sb->block_size);
      const std::size_t block_map_off =
          static_cast<std::size_t>(static_cast<std::uint64_t>(sb->block_map_addr) * sb->block_size);

      std::vector<std::uint8_t> dir_bytes(sb->num_directory_bytes);
      std::size_t copied = 0u;
      for (std::size_t i = 0; i < num_dir_blocks; ++i) {
          const std::uint32_t blk = load_u32_le(bytes, block_map_off + i * 4u);
          if (blk == 0u || blk >= sb->num_blocks) {
              return make_error("MSF 7.00 directory block map contains out-of-bounds block index");
          }
          const std::size_t blk_byte_off =
              static_cast<std::size_t>(static_cast<std::uint64_t>(blk) * sb->block_size);
          const std::size_t chunk =
              std::min<std::size_t>(sb->block_size, dir_bytes.size() - copied);
          std::memcpy(dir_bytes.data() + copied, bytes.data() + blk_byte_off, chunk);
          copied += chunk;
      }

      auto dir = parse_msf7_directory_bytes(*sb, dir_bytes, access, resource_limit);
      if (!dir) {
          return std::unexpected(dir.error());
      }

      return MsfMemoryReader(bytes, std::move(*dir));
  }

    [[nodiscard]] std::uint32_t num_streams() const noexcept {
        return static_cast<std::uint32_t>(dir_.streams.size());
    }

    [[nodiscard]] bool has_stream(std::uint32_t stream_idx) const noexcept {
        return stream_idx < dir_.streams.size() && dir_.streams[stream_idx].present;
    }

    [[nodiscard]] std::uint32_t stream_size(std::uint32_t stream_idx) const noexcept {
        if (!has_stream(stream_idx)) {
            return 0u;
        }
        return dir_.streams[stream_idx].byte_size;
    }

    [[nodiscard]] Result<std::vector<std::uint8_t>> read_stream(std::uint32_t stream_idx) {
        if (stream_idx >= dir_.streams.size()) {
            return make_error(
                std::format("Requested MSF stream {} exceeds stream count {}", stream_idx, dir_.streams.size()));
        }
        const MsfStreamEntry& entry = dir_.streams[stream_idx];
        if (!entry.present) {
            return make_error(std::format("Requested MSF stream {} is nil (0xFFFFFFFF)", stream_idx));
        }
        if (entry.byte_size == 0u) {
            return std::vector<std::uint8_t>{};
        }
        if (entry.byte_size > kMaxSingleStreamBytes ||
            entry.byte_size > kMaxTotalMaterializedBytes - materialized_bytes_) {
            return make_error("PDB cumulative materialized stream bytes exceed memory safety cap");
        }
        materialized_bytes_ += entry.byte_size;

        return read_stream_prefix(stream_idx, entry.byte_size);
    }

    [[nodiscard]] Result<std::vector<std::uint8_t>> read_stream_prefix(std::uint32_t stream_idx,
                                                                       std::size_t max_bytes) const {
        if (!has_stream(stream_idx)) {
            return make_error(std::format("MSF stream {} is absent", stream_idx));
        }
        const MsfStreamEntry& entry = dir_.streams[stream_idx];
        const std::size_t target = std::min<std::size_t>(entry.byte_size, max_bytes);
        if (target > kMaxSingleStreamBytes)
            return make_error("MSF stream prefix exceeds safety cap");
        std::vector<std::uint8_t> out;
        const auto view = window(stream_idx, 0u, target, out);
        if (out.empty() && !view.empty())
            out.assign(view.begin(), view.end());
        return out;
    }

    [[nodiscard]] std::span<const std::uint8_t> chunk(std::uint32_t stream, std::size_t off,
                                                      std::size_t size) const noexcept {
        if (off >= stream_size(stream))
            return {};
        const auto& entry = dir_.streams[stream];
        const std::size_t block_size = dir_.super.block_size;
        const auto block = dir_.block_indices[entry.first_block_index + off / block_size];
        const auto within = off % block_size;
        const auto bytes = std::min({size, block_size - within, entry.byte_size - off});
        return bytes_.subspan(block * block_size + within, bytes);
    }

    // A window borrows the mapping, or scratch for a record straddling MSF blocks.
    [[nodiscard]] std::span<const std::uint8_t> window(std::uint32_t stream, std::size_t off,
                                                       std::size_t size,
                                                       std::vector<std::uint8_t>& scratch) const {
        if (!has_stream(stream) || off > stream_size(stream) || size > stream_size(stream) - off ||
            size > kMaxSingleStreamBytes) {
            return {};
        }
        std::size_t copied = 0u;
        while (copied < size) {
            const auto data = chunk(stream, off, size - copied);
            if (data.size() == size)
                return data;
            if (!copied)
                scratch.resize(size);
            std::memcpy(scratch.data() + copied, data.data(), data.size());
            copied += data.size();
            off += data.size();
        }
        return std::span<const std::uint8_t>(scratch).first(size);
    }

private:
    MsfMemoryReader(std::span<const std::uint8_t> bytes, MsfDirectory dir)
        : bytes_(bytes), dir_(std::move(dir)) {}

    std::span<const std::uint8_t> bytes_{};
    MsfDirectory dir_{};
    std::size_t materialized_bytes_ = 0u;
};

// ============================================================================
// Stream 1 (PDB Info + Named Stream Map) & `/names` String Table
// ============================================================================

struct ParsedPdbInfo {
    PdbIdentity identity{};
    std::optional<std::uint32_t> names_stream_index{};
    bool minimal_debug_info{};
};

[[nodiscard]] Result<ParsedPdbInfo> parse_pdb_info_stream(auto s1, auto read_key,
                                                          bool* resource_limit = nullptr) {
    if (s1.size() < 28u) {
        return make_error("PDB Info Stream (Stream 1) is smaller than 28-byte header");
    }

    ParsedPdbInfo out{};
    out.identity.version = load_u32_le(s1, 0u);
    out.identity.signature = load_u32_le(s1, 4u);
    out.identity.info_age = load_u32_le(s1, 8u);
    for (std::size_t i = 0u; i < out.identity.guid.size(); ++i)
        out.identity.guid[i] = s1[12u + i];

    if (s1.size() == 28u) {
        return out;
    }

    std::size_t cursor = 28u;
    const auto str_buf_size = read_u32(s1, cursor);
    if (!str_buf_size) {
        return std::unexpected(str_buf_size.error());
    }
    if (*str_buf_size > s1.size() - cursor) {
        return make_error("PDB Named Stream Map string buffer extends past Stream 1");
    }

    const auto str_buf = s1.subspan(cursor, *str_buf_size);
    cursor += *str_buf_size;

    // Allow zero-padded minimal synthetic Stream 1 without a trailing hash table.
    if (cursor == s1.size()) {
        return out;
    }

    const auto ht_size = read_u32(s1, cursor);
    const auto ht_capacity = read_u32(s1, cursor);
    if (!ht_size || !ht_capacity) {
        return make_error("Truncated PDB Named Stream Map hash header");
    }
    if (*ht_size > *ht_capacity) {
        return make_error("Invalid PDB Named Stream Map hash capacity");
    }
    if (*ht_capacity > kMaxNamedStreamBuckets) {
        if (resource_limit)
            *resource_limit = true;
        return make_error("PDB Named Stream Map exceeds 65536 buckets");
    }

    const auto present_words_cnt = read_u32(s1, cursor);
    if (!present_words_cnt || *present_words_cnt > (s1.size() - cursor) / 4u) {
        return make_error("Invalid or truncated PDB Named Stream Map present bitset");
    }
    if (*present_words_cnt > 4096u) {
        if (resource_limit)
            *resource_limit = true;
        return make_error("PDB Named Stream Map present bitset exceeds 4096 words");
    }
    std::vector<std::uint32_t> present_words(*present_words_cnt);
    for (std::uint32_t i = 0; i < *present_words_cnt; ++i) {
        present_words[i] = load_u32_le(s1, cursor);
        cursor += 4u;
    }

    const auto deleted_words_cnt = read_u32(s1, cursor);
    if (!deleted_words_cnt || *deleted_words_cnt > (s1.size() - cursor) / 4u) {
        return make_error("Invalid or truncated PDB Named Stream Map deleted bitset");
    }
    if (*deleted_words_cnt > 4096u) {
        if (resource_limit)
            *resource_limit = true;
        return make_error("PDB Named Stream Map deleted bitset exceeds 4096 words");
    }
    cursor += static_cast<std::size_t>(*deleted_words_cnt) * 4u;

    for (std::uint32_t w = 0; w < *present_words_cnt; ++w) {
        const std::uint32_t mask = present_words[w];
        if (mask == 0u) {
            continue;
        }
        for (std::uint32_t bit = 0; bit < 32u; ++bit) {
            if ((mask & (1u << bit)) == 0u) {
                continue;
            }
            const std::uint32_t bucket = w * 32u + bit;
            if (bucket >= *ht_capacity) {
                return make_error("PDB Named Stream Map present bit exceeds capacity");
            }
            const auto key_off = read_u32(s1, cursor);
            const auto stream_idx = read_u32(s1, cursor);
            if (!key_off || !stream_idx) {
                return make_error("Truncated PDB Named Stream Map bucket entry");
            }
            if (*key_off >= str_buf.size()) {
                return make_error("PDB Named Stream Map key offset exceeds string buffer");
            }
            std::size_t name_cursor = *key_off;
            const auto stream_name = read_key(str_buf, name_cursor);
            if (!stream_name) {
                return std::unexpected(stream_name.error());
            }
            if (*stream_name == "/names") {
                out.names_stream_index = *stream_idx;
            }
        }
    }

    // Feature signatures follow the serialized named stream map.
    for (; s1.size() - cursor >= 4u; cursor += 4u)
        if (load_u32_le(s1, cursor) == 0x494e494du) // MINI (/DEBUG:FASTLINK)
            out.minimal_debug_info = true;

    return out;
}

class PdbNamesTable {
public:
  static Result<std::uint32_t> string_bytes(const auto& raw) {
      if (raw.size() < 12u) {
          return make_error("PDB /names stream is smaller than 12-byte header");
      }
      const std::uint32_t magic = load_u32_le(raw, 0u);
      if (magic != kPdbNamesMagic) {
          return make_error("PDB /names stream has invalid signature");
      }
      const std::uint32_t hash_ver = load_u32_le(raw, 4u);
      if (hash_ver != 1u && hash_ver != 2u) {
          return make_error("Unsupported PDB /names hash version");
      }
      const std::uint32_t byte_size = load_u32_le(raw, 8u);
      if (byte_size > raw.size() - 12u) {
          return make_error("PDB /names string buffer extends past stream end");
      }
      return byte_size;
  }

  static Result<PdbNamesTable> parse(std::span<const std::uint8_t> raw) {
      const auto byte_size = string_bytes(raw);
      if (!byte_size)
          return std::unexpected(byte_size.error());
      PdbNamesTable table{};
      table.buffer_.assign(raw.begin() + 12,
                           raw.begin() + 12 + static_cast<std::ptrdiff_t>(*byte_size));
      return table;
  }

    [[nodiscard]] Result<std::string> lookup(std::uint32_t offset) const {
        if (buffer_.empty() && offset == 0u) {
            return std::string{};
        }
        if (offset >= buffer_.size()) {
            return make_error("PDB /names string offset out of bounds");
        }
        std::size_t cursor = offset;
        return read_cstr(buffer_, cursor);
    }

private:
    std::vector<std::uint8_t> buffer_{};
};

// ============================================================================
// Stream 2 (CodeView TPI Stream)
// ============================================================================

struct CvNumeric {
    std::uint64_t uval = 0;
    std::int64_t sval = 0;
    bool is_signed = false;
};

[[nodiscard]] Result<CvNumeric> read_cv_numeric(std::span<const std::uint8_t> buf,
                                                std::size_t& cursor) {
    const auto leaf = read_u16(buf, cursor);
    if (!leaf) {
        return std::unexpected(leaf.error());
    }
    if (*leaf < kLfNumericThreshold) {
        return CvNumeric{
            .uval = *leaf,
            .sval = static_cast<std::int64_t>(*leaf),
            .is_signed = false,
        };
    }

    switch (*leaf) {
    case kLfChar: {
        const auto v = read_u8(buf, cursor);
        if (!v) return std::unexpected(v.error());
        const std::int64_t sv = (*v >= 0x80u) ? (static_cast<std::int64_t>(*v) - 256)
                                              : static_cast<std::int64_t>(*v);
        return CvNumeric{.uval = static_cast<std::uint64_t>(sv), .sval = sv, .is_signed = true};
    }
    case kLfShort: {
        const auto v = read_u16(buf, cursor);
        if (!v) return std::unexpected(v.error());
        const auto sv = static_cast<std::int64_t>(static_cast<std::int16_t>(*v));
        return CvNumeric{.uval = static_cast<std::uint64_t>(sv), .sval = sv, .is_signed = true};
    }
    case kLfUShort: {
        const auto v = read_u16(buf, cursor);
        if (!v) return std::unexpected(v.error());
        return CvNumeric{
            .uval = *v,
            .sval = static_cast<std::int64_t>(*v),
            .is_signed = false,
        };
    }
    case kLfLong: {
        const auto v = read_i32(buf, cursor);
        if (!v) return std::unexpected(v.error());
        const auto sv = static_cast<std::int64_t>(*v);
        return CvNumeric{.uval = static_cast<std::uint64_t>(sv), .sval = sv, .is_signed = true};
    }
    case kLfULong: {
        const auto v = read_u32(buf, cursor);
        if (!v) return std::unexpected(v.error());
        return CvNumeric{
            .uval = *v,
            .sval = static_cast<std::int64_t>(*v),
            .is_signed = false,
        };
    }
    case kLfQuadword: {
        const auto v = read_u64(buf, cursor);
        if (!v) return std::unexpected(v.error());
        return CvNumeric{
            .uval = *v,
            .sval = static_cast<std::int64_t>(*v),
            .is_signed = true,
        };
    }
    case kLfUQuadword: {
        const auto v = read_u64(buf, cursor);
        if (!v) return std::unexpected(v.error());
        return CvNumeric{
            .uval = *v,
            .sval = static_cast<std::int64_t>(*v),
            .is_signed = false,
        };
    }
    case kLfReal32:
        if (cursor > buf.size() || buf.size() - cursor < 4u) {
            return make_error("Truncated LF_REAL32 numeric leaf");
        }
        cursor += 4u;
        return CvNumeric{};
    case kLfReal64:
        if (cursor > buf.size() || buf.size() - cursor < 8u) {
            return make_error("Truncated LF_REAL64 numeric leaf");
        }
        cursor += 8u;
        return CvNumeric{};
    case kLfReal80:
        if (cursor > buf.size() || buf.size() - cursor < 10u) {
            return make_error("Truncated LF_REAL80 numeric leaf");
        }
        cursor += 10u;
        return CvNumeric{};
    case kLfReal128:
        if (cursor > buf.size() || buf.size() - cursor < 16u) {
            return make_error("Truncated LF_REAL128 numeric leaf");
        }
        cursor += 16u;
        return CvNumeric{};
    default:
        return make_error(std::format("Unsupported CodeView numeric leaf {:#x}", *leaf));
    }
}

struct ResolvedTypeDesc {
    std::string name{};
    std::uint64_t byte_size = 0;
    std::uint8_t bit_size = 0;
    std::uint8_t bit_offset = 0;
    bool is_bitfield = false;
};

[[nodiscard]] ResolvedTypeDesc resolve_builtin_cv_type(std::uint32_t ti) {
    const std::uint32_t mode = (ti >> 8u) & 0x0Fu;
    const std::uint32_t kind = ti & 0xFFu;

    std::string base = "unknown";
    std::uint64_t size = 0u;

    switch (kind) {
    case 0x00u: base = "void"; size = 0u; break;
    case 0x03u: base = "void"; size = 0u; break;
    case 0x08u: base = "HRESULT"; size = 4u; break;
    case 0x10u:
    case 0x68u: base = "int8_t"; size = 1u; break;
    case 0x20u:
    case 0x69u: base = "uint8_t"; size = 1u; break;
    case 0x70u: base = "char"; size = 1u; break;
    case 0x71u: base = "wchar_t"; size = 2u; break;
    case 0x7au: base = "char16_t"; size = 2u; break;
    case 0x7bu: base = "char32_t"; size = 4u; break;
    case 0x7cu: base = "char8_t"; size = 1u; break;
    case 0x11u:
    case 0x72u: base = "int16_t"; size = 2u; break;
    case 0x21u:
    case 0x73u: base = "uint16_t"; size = 2u; break;
    case 0x74u: base = "int32_t"; size = 4u; break;
    case 0x75u: base = "uint32_t"; size = 4u; break;
    case 0x12u: base = "long"; size = 4u; break;
    case 0x22u: base = "unsigned long"; size = 4u; break;
    case 0x13u:
    case 0x76u: base = "int64_t"; size = 8u; break;
    case 0x23u:
    case 0x77u: base = "uint64_t"; size = 8u; break;
    case 0x78u: base = "int128_t"; size = 16u; break;
    case 0x79u: base = "uint128_t"; size = 16u; break;
    case 0x30u: base = "bool"; size = 1u; break;
    case 0x31u: base = "bool"; size = 2u; break;
    case 0x32u: base = "bool"; size = 4u; break;
    case 0x33u: base = "bool"; size = 8u; break;
    case 0x40u: base = "float"; size = 4u; break;
    case 0x41u: base = "double"; size = 8u; break;
    case 0x42u: base = "long double"; size = 10u; break;
    case 0x43u: base = "float128"; size = 16u; break;
    case 0x44u: base = "float48"; size = 6u; break;
    default:
        base = std::format("cv_builtin_{:#x}", kind);
        size = 0u;
        break;
    }

    if (mode != 0u) {
        std::uint64_t ptr_size = 8u;
        switch (mode) {
        case 0x01u: ptr_size = 2u; break;
        case 0x02u:
        case 0x03u:
        case 0x04u: ptr_size = 4u; break;
        case 0x05u: ptr_size = 6u; break;
        case 0x06u: ptr_size = 8u; break;
        case 0x07u: ptr_size = 16u; break;
        default: ptr_size = 8u; break;
        }
        return ResolvedTypeDesc{.name = base + "*", .byte_size = ptr_size};
    }

    return ResolvedTypeDesc{.name = std::move(base), .byte_size = size};
}

[[nodiscard]] std::string_view cv_calling_convention(std::uint8_t convention) {
    switch (convention) {
    case 0x00u:
        return "__cdecl";
    case 0x04u:
        return "__fastcall";
    case 0x07u:
        return "__stdcall";
    case 0x0bu:
        return "__thiscall";
    case 0x18u:
        return "__vectorcall";
    default:
        return {};
    }
}

class TpiTable {
public:
    struct RawRecord {
        std::uint16_t kind = 0;
        std::size_t payload_offset = 0;
        std::size_t payload_size = 0;
    };

    struct AggregateHeader {
        PdbAggregateKind agg_kind = PdbAggregateKind::Struct;
        std::uint16_t properties = 0;
        std::uint32_t field_list_ti = 0;
        std::uint64_t byte_size = 0;
        std::string name{};
        bool is_forward_ref = false;
    };

    struct EnumHeader {
        std::uint16_t properties = 0;
        std::uint32_t underlying_ti = 0;
        std::uint32_t field_list_ti = 0;
        std::string name{};
        bool is_forward_ref = false;
    };

    static Result<TpiTable> parse(std::span<const std::uint8_t> stream_bytes) {
        TpiTable table{};
        if (stream_bytes.empty()) {
            return table;
        }
        if (stream_bytes.size() < 56u) {
            return make_error("PDB TPI stream (Stream 2) is smaller than 56-byte header");
        }

        const std::uint32_t header_size = load_u32_le(stream_bytes, 4u);
        const std::uint32_t ti_begin = load_u32_le(stream_bytes, 8u);
        const std::uint32_t ti_end = load_u32_le(stream_bytes, 12u);
        const std::uint32_t rec_bytes = load_u32_le(stream_bytes, 16u);

        if (header_size < 56u || header_size > stream_bytes.size()) {
            return make_error("Invalid PDB TPI header_size");
        }
        if (ti_begin < 0x1000u || ti_end < ti_begin || (ti_end - ti_begin) > kMaxTypeRecords) {
            return make_error("Invalid PDB TPI TypeIndex range");
        }
        if (rec_bytes > stream_bytes.size() - header_size) {
            return make_error("PDB TPI TypeRecordBytes extends past end of Stream 2");
        }

        table.ti_begin_ = ti_begin;
        table.ti_end_ = ti_end;
        table.stream_data_.assign(stream_bytes.begin(), stream_bytes.end());

        const std::uint32_t expected_count = ti_end - ti_begin;
        table.records_.reserve(expected_count);

        std::size_t cursor = header_size;
        const std::size_t end_off = static_cast<std::size_t>(header_size) + rec_bytes;
        for (std::uint32_t i = 0; i < expected_count; ++i) {
            if (cursor > end_off || end_off - cursor < 4u) {
                return make_error("Truncated CodeView TPI record framing");
            }
            const std::uint16_t rec_len = load_u16_le(table.stream_data_, cursor);
            if (rec_len < 2u || static_cast<std::size_t>(rec_len) > end_off - cursor - 2u) {
                return make_error("CodeView TPI record length exceeds stream bounds");
            }
            const std::uint16_t rec_kind = load_u16_le(table.stream_data_, cursor + 2u);
            table.records_.push_back(RawRecord{
                .kind = rec_kind,
                .payload_offset = cursor + 4u,
                .payload_size = static_cast<std::size_t>(rec_len - 2u),
            });
            cursor += 2u + static_cast<std::size_t>(rec_len);
        }

        // Pre-validate known leaf records and index full aggregate/enum definitions.
        for (std::uint32_t idx = 0; idx < expected_count; ++idx) {
            const std::uint32_t ti = ti_begin + idx;
            const RawRecord& rec = table.records_[idx];
            const auto payload = table.payload_of(rec);

            switch (rec.kind) {
            case kLfClass:
            case kLfStructure:
            case kLfInterface:
            case kLfUnion: {
                auto agg = parse_aggregate_header(rec.kind, payload);
                if (!agg)
                    return std::unexpected(agg.error());
                if (!agg->is_forward_ref && !agg->name.empty()) {
                    table.full_agg_by_name_[agg->name] = ti;
                }
                table.agg_headers_[ti] = std::move(*agg);
                break;
            }
            case kLfEnum: {
                auto en = parse_enum_header(payload);
                if (!en) return std::unexpected(en.error());
                if (!en->is_forward_ref && !en->name.empty()) {
                    table.full_enum_by_name_[en->name] = ti;
                }
                table.enum_headers_[ti] = std::move(*en);
                break;
            }
            case kLfModifier:
                if (payload.size() < 6u) return make_error("Truncated LF_MODIFIER record");
                break;
            case kLfPointer:
                if (payload.size() < 8u) return make_error("Truncated LF_POINTER record");
                break;
            case kLfBitfield:
                if (payload.size() < 6u) return make_error("Truncated LF_BITFIELD record");
                break;
            case kLfProcedure:
                if (payload.size() < 12u) return make_error("Truncated LF_PROCEDURE record");
                break;
            case kLfMFunction:
                if (payload.size() < 24u) return make_error("Truncated LF_MFUNCTION record");
                break;
            case kLfArgList: {
                if (payload.size() < 4u) return make_error("Truncated LF_ARGLIST record");
                const std::uint32_t cnt = load_u32_le(payload, 0u);
                if (cnt > (payload.size() - 4u) / 4u) {
                    return make_error("Truncated LF_ARGLIST argument array");
                }
                break;
            }
            case kLfArray: {
                if (payload.size() < 8u) return make_error("Truncated LF_ARRAY record");
                std::size_t c = 8u;
                const auto sz = read_cv_numeric(payload, c);
                if (!sz) return std::unexpected(sz.error());
                const auto nm = read_cstr(payload, c);
                if (!nm) return std::unexpected(nm.error());
                break;
            }
            default:
                break;
            }
        }

        return table;
    }

    [[nodiscard]] ResolvedTypeDesc resolve_type(std::uint32_t ti, detail::ParseBudget& output) const {
        if (output.exhausted()) {
            return ResolvedTypeDesc{.name = "..."};
        }
        ResolveState state{};
        ResolvedTypeDesc resolved = resolve_type_impl(ti, 0u, state);
        (void)output.charge(state.work.used());
        return resolved;
    }

    // Empty when the type is not a function, or is too complex to describe in full.
    [[nodiscard]] std::optional<FunctionPrototype>
    resolve_prototype(std::uint32_t ti, detail::ParseBudget& output) const {
        const RawRecord* function = find_record(ti);
        if (function == nullptr || output.exhausted() ||
            (function->kind != kLfProcedure && function->kind != kLfMFunction)) {
            return std::nullopt;
        }
        const bool member = function->kind == kLfMFunction;
        const auto payload = payload_of(*function);
        FunctionPrototype prototype{};
        const auto name_of = [&](std::uint32_t type) { return resolve_type(type, output).name; };
        const std::uint32_t return_ti = load_u32_le(payload, 0u);
        prototype.return_type = name_of(return_ti);
        prototype.return_storage_type = storage_type_name(return_ti, output);
        prototype.calling_convention = cv_calling_convention(payload[member ? 12u : 4u]);
        if (member) {
            // A static member function has no `this`.
            if (const std::uint32_t this_ti = load_u32_le(payload, 8u); this_ti != 0u) {
                prototype.parameters.push_back(
                    {.name = "this", .type = name_of(this_ti), .storage_type = {}});
            }
        }
        const std::uint32_t arglist_ti = load_u32_le(payload, member ? 16u : 8u);
        const RawRecord* arguments = find_record(arglist_ti);
        if (arguments == nullptr || arguments->kind != kLfArgList) {
            return std::nullopt;
        }
        const auto list = payload_of(*arguments);
        const std::uint32_t count = load_u32_le(list, 0u);
        constexpr std::uint32_t maximum_parameters = 64u;
        if (count > maximum_parameters) {
            return std::nullopt;
        }
        for (std::uint32_t i = 0; i < count; ++i) {
            const std::uint32_t parameter =
                load_u32_le(list, 4u + static_cast<std::size_t>(i) * 4u);
            if (parameter == 0u) { // T_NOTYPE marks a variable argument list.
                prototype.variadic = true;
                break;
            }
            prototype.parameters.push_back({.name = {},
                                            .type = name_of(parameter),
                                            .storage_type = storage_type_name(parameter, output)});
        }
        if (output.exhausted()) {
            return std::nullopt;
        }
        return prototype;
    }

    // What the processor passes when the type's own name does not say so.
    [[nodiscard]] std::string storage_type_name(std::uint32_t ti,
                                                detail::ParseBudget& output) const {
        for (unsigned depth = 0; depth < 8u; ++depth) {
            const RawRecord* record = find_record(ti);
            if (record == nullptr) {
                return {};
            }
            switch (record->kind) {
            case kLfModifier:
                ti = load_u32_le(payload_of(*record), 0u);
                continue;
            case kLfEnum: {
                const std::uint64_t size = resolve_type(ti, output).byte_size;
                return size == 0u ? std::string{} : std::format("int{}_t", size * 8u);
            }
            case kLfPointer: {
                const RawRecord* target = find_record(load_u32_le(payload_of(*record), 0u));
                return target != nullptr &&
                               (target->kind == kLfProcedure || target->kind == kLfMFunction)
                           ? "void*"
                           : std::string{};
            }
            default:
                return {};
            }
        }
        return {};
    }

    [[nodiscard]] Result<void> populate_layouts(std::vector<PdbAggregateType>& out_types,
                                                std::vector<PdbEnumType>& out_enums,
                                                detail::ParseBudget& output) const {
        std::map<std::string, std::size_t> emitted_agg_index{};
        std::map<std::string, std::size_t> emitted_enum_index{};

        const std::uint32_t count = ti_end_ - ti_begin_;
        for (std::uint32_t idx = 0; idx < count && !output.exhausted(); ++idx) {
            const std::uint32_t ti = ti_begin_ + idx;

            if (const auto agg_it = agg_headers_.find(ti); agg_it != agg_headers_.end()) {
                const AggregateHeader& hdr = agg_it->second;
                if (hdr.is_forward_ref) {
                    continue;
                }
                if (hdr.name.empty() || hdr.name == "<unnamed-tag>") {
                    continue;
                }

                PdbAggregateType agg{};
                agg.name = hdr.name;
                agg.kind = hdr.agg_kind;
                agg.byte_size = hdr.byte_size;

                if (hdr.field_list_ti != 0u) {
                    std::vector<std::uint32_t> visited_fl{};
                    auto fl_res = collect_aggregate_members(hdr.field_list_ti, agg.members, visited_fl, output);
                    if (!fl_res) {
                        return std::unexpected(fl_res.error());
                    }
                }

                if (const auto prev = emitted_agg_index.find(agg.name);
                    prev != emitted_agg_index.end()) {
                    PdbAggregateType& existing = out_types[prev->second];
                    if (agg.members.size() > existing.members.size() ||
                        (agg.members.size() == existing.members.size() &&
                         agg.byte_size > existing.byte_size)) {
                        existing = std::move(agg);
                    }
                } else {
                    emitted_agg_index[agg.name] = out_types.size();
                    out_types.push_back(std::move(agg));
                }
                continue;
            }

            if (const auto en_it = enum_headers_.find(ti); en_it != enum_headers_.end()) {
                const EnumHeader& hdr = en_it->second;
                if (hdr.is_forward_ref || hdr.name.empty() || hdr.name == "<unnamed-tag>") {
                    continue;
                }

                const ResolvedTypeDesc under = resolve_type(hdr.underlying_ti, output);
                PdbEnumType en{};
                en.name = hdr.name;
                en.underlying_type_name = under.name;
                en.byte_size = under.byte_size;

                if (hdr.field_list_ti != 0u) {
                    std::vector<std::uint32_t> visited_fl{};
                    auto fl_res = collect_enumerators(hdr.field_list_ti, en.enumerators, visited_fl, output);
                    if (!fl_res) {
                        return std::unexpected(fl_res.error());
                    }
                }

                if (const auto prev = emitted_enum_index.find(en.name);
                    prev != emitted_enum_index.end()) {
                    PdbEnumType& existing = out_enums[prev->second];
                    if (en.enumerators.size() > existing.enumerators.size()) {
                        existing = std::move(en);
                    }
                } else {
                    emitted_enum_index[en.name] = out_enums.size();
                    out_enums.push_back(std::move(en));
                }
            }
        }

        return {};
    }

private:
    // Tracks one top-level type. Procedure and argument-list records can reference each other so
    // that the printed name doubles at every level, so the names built along the way are charged.
    struct ResolveState {
        std::vector<std::uint32_t> active_stack{};
        detail::ParseBudget work{kMaxTypeResolveBytes};
    };

    [[nodiscard]] std::span<const std::uint8_t> payload_of(const RawRecord& rec) const noexcept {
        return std::span<const std::uint8_t>(
            stream_data_.data() + rec.payload_offset, rec.payload_size);
    }

    [[nodiscard]] const RawRecord* find_record(std::uint32_t ti) const noexcept {
        if (ti < ti_begin_ || ti >= ti_end_) {
            return nullptr;
        }
        return &records_[ti - ti_begin_];
    }

  public:
    static Result<AggregateHeader> parse_aggregate_header(std::uint16_t kind,
                                                          std::span<const std::uint8_t> payload,
                                                          std::string* unique_name = nullptr) {
        std::size_t cursor = kind == kLfUnion ? 8u : 16u;
        if (payload.size() < cursor + 2u) {
            return make_error(kind == kLfUnion
                                  ? "Truncated LF_UNION record"
                                  : "Truncated LF_STRUCTURE/LF_CLASS/LF_INTERFACE record");
        }
        AggregateHeader hdr{};
        if (kind == kLfClass) {
            hdr.agg_kind = PdbAggregateKind::Class;
        } else if (kind == kLfInterface) {
            hdr.agg_kind = PdbAggregateKind::Interface;
        } else if (kind == kLfUnion) {
            hdr.agg_kind = PdbAggregateKind::Union;
        } else {
            hdr.agg_kind = PdbAggregateKind::Struct;
        }
        hdr.properties = load_u16_le(payload, 2u);
        hdr.field_list_ti = load_u32_le(payload, 4u);
        hdr.is_forward_ref = (hdr.properties & kCvPropForwardRef) != 0u;

        const auto sz = read_cv_numeric(payload, cursor);
        if (!sz) {
            return std::unexpected(sz.error());
        }
        hdr.byte_size = sz->uval;
        auto name = read_cstr(payload, cursor);
        if (!name) {
            return std::unexpected(name.error());
        }
        hdr.name = std::move(*name);
        // A forward declaration can carry its own identity. Never match it to a
        // definition by display name: anonymous scopes can have identical text.
        if (unique_name && (hdr.properties & kCvPropUniqueName)) {
            auto recorded = read_cstr(payload, cursor);
            if (recorded && !recorded->empty())
                *unique_name = std::move(*recorded);
        }
        return hdr;
    }

    static Result<EnumHeader> parse_enum_header(std::span<const std::uint8_t> payload) {
        if (payload.size() < 13u) {
            return make_error("Truncated LF_ENUM record");
        }
        EnumHeader hdr{};
        hdr.properties = load_u16_le(payload, 2u);
        hdr.underlying_ti = load_u32_le(payload, 4u);
        hdr.field_list_ti = load_u32_le(payload, 8u);
        hdr.is_forward_ref = (hdr.properties & kCvPropForwardRef) != 0u;

        std::size_t cursor = 12u;
        auto name = read_cstr(payload, cursor);
        if (!name) {
            return std::unexpected(name.error());
        }
        hdr.name = std::move(*name);
        return hdr;
    }

  private:
    [[nodiscard]] ResolvedTypeDesc resolve_type_impl(
        std::uint32_t ti,
        std::size_t depth,
        ResolveState& state) const {
        constexpr std::uint64_t kNodeCost = 32u;
        if (!state.work.charge(kNodeCost)) {
            return ResolvedTypeDesc{.name = "..."};
        }
        ResolvedTypeDesc described = describe_type(ti, depth, state);
        if (!state.work.charge(described.name.size())) {
            described.name = "...";
        }
        return described;
    }

    [[nodiscard]] ResolvedTypeDesc describe_type(
        std::uint32_t ti,
        std::size_t depth,
        ResolveState& state) const {
        if (ti < 0x1000u) {
            return resolve_builtin_cv_type(ti);
        }

        if (depth >= kMaxTypeResolveDepth ||
            std::ranges::find(state.active_stack, ti) != state.active_stack.end()) {
            if (const auto agg_it = agg_headers_.find(ti); agg_it != agg_headers_.end()) {
                return ResolvedTypeDesc{
                    .name = agg_it->second.name.empty() ? "recursive_type" : agg_it->second.name,
                    .byte_size = agg_it->second.byte_size,
                };
            }
            return ResolvedTypeDesc{.name = "recursive_type", .byte_size = 0u};
        }

        const RawRecord* rec = find_record(ti);
        if (rec == nullptr) {
            return ResolvedTypeDesc{.name = std::format("type_{:#x}", ti), .byte_size = 0u};
        }

        state.active_stack.push_back(ti);
        struct StackPopGuard {
            std::vector<std::uint32_t>* stack = nullptr;
            explicit StackPopGuard(std::vector<std::uint32_t>* s) noexcept : stack(s) {}
            StackPopGuard(const StackPopGuard&) = delete;
            StackPopGuard& operator=(const StackPopGuard&) = delete;
            StackPopGuard(StackPopGuard&&) = delete;
            StackPopGuard& operator=(StackPopGuard&&) = delete;
            ~StackPopGuard() noexcept {
                if (stack != nullptr) {
                    stack->pop_back();
                }
            }
        } const pop_guard{&state.active_stack};

        const auto payload = payload_of(*rec);
        switch (rec->kind) {
        case kLfClass:
        case kLfStructure:
        case kLfInterface:
        case kLfUnion: {
            const auto it = agg_headers_.find(ti);
            if (it == agg_headers_.end()) {
                return ResolvedTypeDesc{.name = "struct", .byte_size = 0u};
            }
            std::uint64_t sz = it->second.byte_size;
            if (sz == 0u && it->second.is_forward_ref && !it->second.name.empty()) {
                if (const auto full_it = full_agg_by_name_.find(it->second.name);
                    full_it != full_agg_by_name_.end() && full_it->second != ti) {
                    if (const auto full_hdr = agg_headers_.find(full_it->second);
                        full_hdr != agg_headers_.end()) {
                        sz = full_hdr->second.byte_size;
                    }
                }
            }
            return ResolvedTypeDesc{
                .name = it->second.name.empty() ? "anonymous_struct" : it->second.name,
                .byte_size = sz,
            };
        }
        case kLfEnum: {
            const auto it = enum_headers_.find(ti);
            if (it == enum_headers_.end()) {
                return ResolvedTypeDesc{.name = "enum", .byte_size = 4u};
            }
            std::uint32_t uti = it->second.underlying_ti;
            if (uti == 0u && it->second.is_forward_ref && !it->second.name.empty()) {
                if (const auto full_it = full_enum_by_name_.find(it->second.name);
                    full_it != full_enum_by_name_.end() && full_it->second != ti) {
                    if (const auto full_hdr = enum_headers_.find(full_it->second);
                        full_hdr != enum_headers_.end()) {
                        uti = full_hdr->second.underlying_ti;
                    }
                }
            }
            const ResolvedTypeDesc under = resolve_type_impl(uti, depth + 1u, state);
            return ResolvedTypeDesc{
                .name = it->second.name.empty() ? under.name : it->second.name,
                .byte_size = under.byte_size,
            };
        }
        case kLfModifier: {
            const std::uint32_t mod_ti = load_u32_le(payload, 0u);
            const std::uint16_t mods = load_u16_le(payload, 4u);
            ResolvedTypeDesc inner = resolve_type_impl(mod_ti, depth + 1u, state);
            std::string prefix;
            if ((mods & 0x0001u) != 0u) {
                prefix += "const ";
            }
            if ((mods & 0x0002u) != 0u) {
                prefix += "volatile ";
            }
            inner.name = prefix + inner.name;
            return inner;
        }
        case kLfPointer: {
            const std::uint32_t ref_ti = load_u32_le(payload, 0u);
            const std::uint32_t attrs = load_u32_le(payload, 4u);
            const std::uint32_t ptr_kind = attrs & 0x1Fu;
            const std::uint32_t ptr_mode = (attrs >> 5u) & 0x07u;
            std::uint64_t ptr_size = (attrs >> 13u) & 0x3Fu;
            if (ptr_size == 0u) {
                if (ptr_kind == 0x0au) {
                    ptr_size = 4u;
                } else if (ptr_kind == 0x00u) {
                    ptr_size = 2u;
                } else {
                    ptr_size = 8u;
                }
            }
            const ResolvedTypeDesc inner = resolve_type_impl(ref_ti, depth + 1u, state);
            std::string suffix = "*";
            if (ptr_mode == 1u) {
                suffix = "&";
            } else if (ptr_mode == 4u) {
                suffix = "&&";
            }
            return ResolvedTypeDesc{.name = inner.name + suffix, .byte_size = ptr_size};
        }
        case kLfArray: {
            const std::uint32_t elem_ti = load_u32_le(payload, 0u);
            std::size_t cursor = 8u;
            const auto total_sz = read_cv_numeric(payload, cursor);
            const std::uint64_t arr_bytes = total_sz ? total_sz->uval : 0u;
            const ResolvedTypeDesc elem = resolve_type_impl(elem_ti, depth + 1u, state);
            if (elem.byte_size > 0u) {
                const std::uint64_t count = arr_bytes / elem.byte_size;
                return ResolvedTypeDesc{
                    .name = std::format("{}[{}]", elem.name, count),
                    .byte_size = arr_bytes,
                };
            }
            return ResolvedTypeDesc{.name = elem.name + "[]", .byte_size = arr_bytes};
        }
        case kLfBitfield: {
            const std::uint32_t base_ti = load_u32_le(payload, 0u);
            const std::uint8_t bit_len = payload[4u];
            const std::uint8_t bit_pos = payload[5u];
            const ResolvedTypeDesc base = resolve_type_impl(base_ti, depth + 1u, state);
            return ResolvedTypeDesc{
                .name = std::format("{} : {}", base.name, bit_len),
                .byte_size = base.byte_size,
                .bit_size = bit_len,
                .bit_offset = bit_pos,
                .is_bitfield = true,
            };
        }
        case kLfProcedure: {
            const std::uint32_t ret_ti = load_u32_le(payload, 0u);
            const std::uint32_t arglist_ti = load_u32_le(payload, 8u);
            const ResolvedTypeDesc ret = resolve_type_impl(ret_ti, depth + 1u, state);
            const std::string args = format_arglist(arglist_ti, depth + 1u, state);
            return ResolvedTypeDesc{
                .name = std::format("{}({})", ret.name, args),
                .byte_size = 0u,
            };
        }
        case kLfMFunction: {
            const std::uint32_t ret_ti = load_u32_le(payload, 0u);
            const std::uint32_t cls_ti = load_u32_le(payload, 4u);
            const std::uint32_t arglist_ti = load_u32_le(payload, 16u);
            const ResolvedTypeDesc ret = resolve_type_impl(ret_ti, depth + 1u, state);
            const ResolvedTypeDesc cls = resolve_type_impl(cls_ti, depth + 1u, state);
            const std::string args = format_arglist(arglist_ti, depth + 1u, state);
            return ResolvedTypeDesc{
                .name = std::format("{}({}::*)({})", ret.name, cls.name, args),
                .byte_size = 0u,
            };
        }
        default:
            return ResolvedTypeDesc{
                .name = std::format("cv_leaf_{:#x}", rec->kind),
                .byte_size = 0u,
            };
        }
    }

    [[nodiscard]] std::string format_arglist(
        std::uint32_t arglist_ti,
        std::size_t depth,
        ResolveState& state) const {
        if (depth >= kMaxTypeResolveDepth) {
            return "...";
        }
        const RawRecord* rec = find_record(arglist_ti);
        if (rec == nullptr || rec->kind != kLfArgList) {
            return "";
        }
        const auto payload = payload_of(*rec);
        if (payload.size() < 4u) {
            return "";
        }
        const std::uint32_t arg_count = std::min<std::uint32_t>(load_u32_le(payload, 0u), 16u);
        std::string out;
        for (std::uint32_t i = 0; i < arg_count; ++i) {
            if (4u + static_cast<std::size_t>(i) * 4u + 4u > payload.size()) {
                break;
            }
            if (i > 0u) {
                out += ", ";
            }
            const std::uint32_t param_ti = load_u32_le(payload, 4u + static_cast<std::size_t>(i) * 4u);
            if (param_ti == 0u && i + 1u == arg_count) {
                out += "..."; // T_NOTYPE marks a variable argument list.
                break;
            }
            out += resolve_type_impl(param_ti, depth + 1u, state).name;
        }
        return out;
    }

    static Result<void> skip_fieldlist_padding(std::span<const std::uint8_t> payload,
                                               std::size_t& cursor) {
        while (cursor < payload.size()) {
            const std::uint8_t b = payload[cursor];
            if (b >= 0xF1u) {
                const auto pad = static_cast<std::size_t>(b & 0x0Fu);
                if (pad > payload.size() - cursor) {
                    return make_error("Truncated alignment padding in CodeView LF_FIELDLIST");
                }
                cursor += pad;
                continue;
            }
            if (b == 0xF0u) {
                ++cursor;
                continue;
            }
            break;
        }
        return {};
    }

    [[nodiscard]] Result<void> collect_aggregate_members(
        std::uint32_t fieldlist_ti,
        std::vector<PdbMemberInfo>& out_members,
        std::vector<std::uint32_t>& visited,
        detail::ParseBudget& output) const {
        if (visited.size() >= kMaxFieldListContinuations ||
            std::ranges::find(visited, fieldlist_ti) != visited.end()) {
            return {};
        }
        const RawRecord* rec = find_record(fieldlist_ti);
        if (rec == nullptr || rec->kind != kLfFieldList) {
            return {};
        }
        visited.push_back(fieldlist_ti);

        // Any number of types can share this field list, and each one walks all of it.
        const auto payload = payload_of(*rec);
        if (!output.charge(payload.size())) {
            return {};
        }
        std::size_t cursor = 0u;
        while (cursor < payload.size()) {
            if (auto pad_res = skip_fieldlist_padding(payload, cursor); !pad_res) {
                return pad_res;
            }
            if (cursor >= payload.size()) {
                break;
            }

            const auto sub_kind = read_u16(payload, cursor);
            if (!sub_kind) {
                return std::unexpected(sub_kind.error());
            }

            switch (*sub_kind) {
            case kLfMember: {
                const auto attrs = read_u16(payload, cursor);
                const auto member_ti = read_u32(payload, cursor);
                if (!attrs || !member_ti) {
                    return make_error("Truncated LF_MEMBER subrecord");
                }
                const auto offset = read_cv_numeric(payload, cursor);
                if (!offset) {
                    return std::unexpected(offset.error());
                }
                auto member_name = read_cstr(payload, cursor);
                if (!member_name) {
                    return std::unexpected(member_name.error());
                }

                const ResolvedTypeDesc resolved = resolve_type(*member_ti, output);
                if (!output.charge(sizeof(PdbMemberInfo) + member_name->size() + resolved.name.size())) {
                    return {};
                }
                out_members.push_back(PdbMemberInfo{
                    .name = std::move(*member_name),
                    .type_name = resolved.name,
                    .byte_offset = offset->uval,
                    .byte_size = resolved.byte_size,
                    .bit_size = resolved.bit_size,
                    .bit_offset = resolved.bit_offset,
                    .is_bitfield = resolved.is_bitfield,
                    .is_base_class = false,
                });
                break;
            }
            case kLfBClass: {
                const auto attrs = read_u16(payload, cursor);
                const auto base_ti = read_u32(payload, cursor);
                if (!attrs || !base_ti) {
                    return make_error("Truncated LF_BCLASS subrecord");
                }
                const auto offset = read_cv_numeric(payload, cursor);
                if (!offset) {
                    return std::unexpected(offset.error());
                }
                const ResolvedTypeDesc base_desc = resolve_type(*base_ti, output);
                if (!output.charge(sizeof(PdbMemberInfo) + 2u * base_desc.name.size())) {
                    return {};
                }
                out_members.push_back(PdbMemberInfo{
                    .name = "base_" + base_desc.name,
                    .type_name = base_desc.name,
                    .byte_offset = offset->uval,
                    .byte_size = base_desc.byte_size,
                    .is_base_class = true,
                });
                break;
            }
            case kLfIndex:
            case kLfIndex16: {
                const auto pad0 = read_u16(payload, cursor);
                const auto next_ti = read_u32(payload, cursor);
                if (!pad0 || !next_ti) {
                    return make_error("Truncated LF_INDEX continuation subrecord");
                }
                auto cont_res = collect_aggregate_members(*next_ti, out_members, visited, output);
                if (!cont_res) {
                    return cont_res;
                }
                break;
            }
            case kLfEnumerate: {
                const auto attrs = read_u16(payload, cursor);
                if (!attrs) return std::unexpected(attrs.error());
                const auto val = read_cv_numeric(payload, cursor);
                if (!val) return std::unexpected(val.error());
                const auto nm = read_cstr(payload, cursor);
                if (!nm) return std::unexpected(nm.error());
                break;
            }
            case kLfStMember:
            case kLfMethod:
            case kLfNestType: {
                if (cursor > payload.size() || payload.size() - cursor < 6u) {
                    return make_error("Truncated C++ class subrecord in LF_FIELDLIST");
                }
                cursor += 6u;
                const auto nm = read_cstr(payload, cursor);
                if (!nm) return std::unexpected(nm.error());
                break;
            }
            case kLfOneMethod: {
                const auto attrs = read_u16(payload, cursor);
                const auto mti = read_u32(payload, cursor);
                if (!attrs || !mti) {
                    return make_error("Truncated LF_ONEMETHOD subrecord");
                }
                const std::uint16_t mprop = (*attrs >> 2u) & 0x07u;
                if (mprop == 4u || mprop == 6u) {
                    if (!read_u32(payload, cursor)) {
                        return make_error("Truncated LF_ONEMETHOD vbase offset");
                    }
                }
                const auto nm = read_cstr(payload, cursor);
                if (!nm) return std::unexpected(nm.error());
                break;
            }
            case kLfVFuncTab: {
                if (cursor > payload.size() || payload.size() - cursor < 6u) {
                    return make_error("Truncated LF_VFUNCTAB subrecord");
                }
                cursor += 6u;
                break;
            }
            case kLfVBClass:
            case kLfIVBClass: {
                if (cursor > payload.size() || payload.size() - cursor < 10u) {
                    return make_error("Truncated LF_VBCLASS subrecord");
                }
                cursor += 10u;
                if (!read_cv_numeric(payload, cursor) || !read_cv_numeric(payload, cursor)) {
                    return make_error("Truncated LF_VBCLASS numeric offsets");
                }
                break;
            }
            default:
                return {};
            }
        }
        return {};
    }

    [[nodiscard]] Result<void> collect_enumerators(
        std::uint32_t fieldlist_ti,
        std::vector<PdbEnumeratorInfo>& out_enums,
        std::vector<std::uint32_t>& visited,
        detail::ParseBudget& output) const {
        if (visited.size() >= kMaxFieldListContinuations ||
            std::ranges::find(visited, fieldlist_ti) != visited.end()) {
            return {};
        }
        const RawRecord* rec = find_record(fieldlist_ti);
        if (rec == nullptr || rec->kind != kLfFieldList) {
            return {};
        }
        visited.push_back(fieldlist_ti);

        // Any number of types can share this field list, and each one walks all of it.
        const auto payload = payload_of(*rec);
        if (!output.charge(payload.size())) {
            return {};
        }
        std::size_t cursor = 0u;
        while (cursor < payload.size()) {
            if (auto pad_res = skip_fieldlist_padding(payload, cursor); !pad_res) {
                return pad_res;
            }
            if (cursor >= payload.size()) {
                break;
            }

            const auto sub_kind = read_u16(payload, cursor);
            if (!sub_kind) {
                return std::unexpected(sub_kind.error());
            }

            if (*sub_kind == kLfEnumerate) {
                const auto attrs = read_u16(payload, cursor);
                if (!attrs) return make_error("Truncated LF_ENUMERATE attributes");
                const auto val = read_cv_numeric(payload, cursor);
                if (!val) return std::unexpected(val.error());
                auto nm = read_cstr(payload, cursor);
                if (!nm) return std::unexpected(nm.error());
                if (!output.charge(sizeof(PdbEnumeratorInfo) + nm->size())) {
                    return {};
                }
                out_enums.push_back(PdbEnumeratorInfo{
                    .name = std::move(*nm),
                    .signed_value = val->sval,
                    .unsigned_value = val->uval,
                    .is_signed = val->is_signed,
                });
            } else if (*sub_kind == kLfIndex || *sub_kind == kLfIndex16) {
                const auto pad0 = read_u16(payload, cursor);
                const auto next_ti = read_u32(payload, cursor);
                if (!pad0 || !next_ti) {
                    return make_error("Truncated LF_INDEX continuation in enum fieldlist");
                }
                auto cont_res = collect_enumerators(*next_ti, out_enums, visited, output);
                if (!cont_res) return cont_res;
            } else {
                break;
            }
        }
        return {};
    }

    std::uint32_t ti_begin_ = 0x1000u;
    std::uint32_t ti_end_ = 0x1000u;
    std::vector<std::uint8_t> stream_data_{};
    std::vector<RawRecord> records_{};
    std::unordered_map<std::uint32_t, AggregateHeader> agg_headers_{};
    std::unordered_map<std::uint32_t, EnumHeader> enum_headers_{};
    std::unordered_map<std::string, std::uint32_t> full_agg_by_name_{};
    std::unordered_map<std::string, std::uint32_t> full_enum_by_name_{};
};

// ============================================================================
// Section Header & OMAP RVA Translation
// ============================================================================

template <class Bytes> struct DbiLayout {
    Bytes modules, debug;

    [[nodiscard]] std::uint16_t stream(std::size_t slot) const noexcept {
        return slot < debug.size() / 2u ? load_u16_le(debug, slot * 2u) : kInvalidStreamIndex16;
    }
};

template <class Bytes> [[nodiscard]] Result<DbiLayout<Bytes>> parse_dbi_layout(Bytes dbi) {
    if (dbi.size() < 64u) {
        return make_error("PDB DBI stream (Stream 3) is smaller than 64-byte DbiStreamHeader");
    }
    std::uint64_t total = 64u;
    // The EC substream precedes the optional debug header, despite their header field order.
    for (const auto field : {24u, 28u, 32u, 36u, 40u, 52u, 48u}) {
        const auto size = load_u32_le(dbi, field);
        if (size > 0x7fff'ffffu) {
            return make_error("PDB DbiStreamHeader contains negative substream size");
        }
        total += size;
    }
    if (total > dbi.size()) {
        return make_error("PDB DBI substreams extend past end of Stream 3");
    }
    const auto debug_size = load_u32_le(dbi, 48u);
    return DbiLayout<Bytes>{dbi.subspan(64u, load_u32_le(dbi, 24u)),
                            dbi.subspan(static_cast<std::size_t>(total) - debug_size, debug_size)};
}

struct DbiModule {
    std::uint16_t stream{};
    std::uint32_t symbols{}, c11{}, c13{};
    std::string name, object;

    [[nodiscard]] std::uint64_t size() const noexcept {
        return static_cast<std::uint64_t>(symbols) + c11 + c13;
    }
};

[[nodiscard]] Result<DbiModule> read_dbi_module(auto modules, std::size_t& cursor, auto read_name) {
    if (cursor > modules.size() || modules.size() - cursor < 64u) {
        return make_error("Truncated DBI ModInfo record header");
    }
    const auto header = modules.subspan(cursor, 64u);
    cursor += 64u;
    auto name = read_name(modules, cursor);
    if (!name)
        return std::unexpected(name.error());
    auto object = read_name(modules, cursor);
    if (!object)
        return std::unexpected(object.error());
    cursor = std::min(modules.size(), (cursor + 3u) & ~std::size_t{3u});
    return DbiModule{load_u16_le(header, 34u), load_u32_le(header, 36u), load_u32_le(header, 40u),
                     load_u32_le(header, 44u), std::move(*name),         std::move(*object)};
}

struct OmapEntry {
    std::uint32_t rva_from = 0;
    std::uint32_t rva_to = 0;
};

class SectionRvaTranslator {
public:
    static Result<std::vector<std::uint64_t>> parse_section_header_stream(
        std::span<const std::uint8_t> bytes) {
        if (bytes.size() % 40u != 0u) {
            return make_error("PDB IMAGE_SECTION_HEADER stream size is not a multiple of 40 bytes");
        }
        const std::size_t count = bytes.size() / 40u;
        std::vector<std::uint64_t> rvas(count);
        for (std::size_t i = 0; i < count; ++i) {
            rvas[i] = load_u32_le(bytes, i * 40u + 12u);
        }
        return rvas;
    }

    static Result<std::vector<OmapEntry>> parse_omap_stream(std::span<const std::uint8_t> bytes) {
        if (bytes.size() % 8u != 0u) {
            return make_error("PDB OMAP_FROM_SRC stream size is not a multiple of 8 bytes");
        }
        const std::size_t count = bytes.size() / 8u;
        std::vector<OmapEntry> entries(count);
        for (std::size_t i = 0; i < count; ++i) {
            entries[i] = OmapEntry{
                .rva_from = load_u32_le(bytes, i * 8u),
                .rva_to = load_u32_le(bytes, i * 8u + 4u),
            };
        }
        std::ranges::sort(entries, {}, &OmapEntry::rva_from);
        return entries;
    }

    static SectionRvaTranslator from_streams_or_fallback(
        std::vector<std::uint64_t> section_hdr_rvas,
        std::vector<std::uint64_t> section_hdr_orig_rvas,
        std::vector<OmapEntry> omap_from_src,
        std::span<const Section> fallback_pe_sections,
        std::uint64_t fallback_image_base) {
        SectionRvaTranslator tr{};
        tr.omap_ = std::move(omap_from_src);

        if (!tr.omap_.empty() && !section_hdr_orig_rvas.empty()) {
            tr.section_rvas_ = std::move(section_hdr_orig_rvas);
            return tr;
        }
        if (!section_hdr_rvas.empty()) {
            tr.section_rvas_ = std::move(section_hdr_rvas);
            return tr;
        }

        std::uint64_t effective_base = fallback_image_base;
        if (effective_base == 0u && !fallback_pe_sections.empty()) {
            std::uint64_t min_va = std::numeric_limits<std::uint64_t>::max();
            for (const Section& sec : fallback_pe_sections) {
                if (sec.virtual_address != 0u) {
                    min_va = std::min(min_va, sec.virtual_address);
                }
            }
            constexpr std::uint64_t kPeBaseAlignMask = ~std::uint64_t{0xFFFFu};
            if (min_va != std::numeric_limits<std::uint64_t>::max() &&
                (min_va & kPeBaseAlignMask) >= 0x0040'0000ull) {
                effective_base = min_va & kPeBaseAlignMask;
            }
        }

        tr.section_rvas_.reserve(fallback_pe_sections.size());
        for (const Section& sec : fallback_pe_sections) {
            if (sec.virtual_address >= effective_base) {
                tr.section_rvas_.push_back(sec.virtual_address - effective_base);
            } else {
                tr.section_rvas_.push_back(sec.virtual_address);
            }
        }
        return tr;
    }

    [[nodiscard]] std::optional<std::uint64_t> to_rva(std::uint16_t segment_1based,
                                                      std::uint32_t offset) const noexcept {
        if (segment_1based == 0u || segment_1based > section_rvas_.size()) {
            return std::nullopt;
        }
        const std::uint64_t base_rva = section_rvas_[segment_1based - 1u];
        const auto unmapped = checked_add_u64(base_rva, offset);
        if (!unmapped.has_value()) {
            return std::nullopt;
        }
        if (omap_.empty()) {
            return *unmapped;
        }

        const auto upper = std::ranges::upper_bound(
            omap_, *unmapped, {}, [](const OmapEntry& e) { return static_cast<std::uint64_t>(e.rva_from); });
        if (upper == omap_.begin()) {
            return *unmapped;
        }
        const OmapEntry& match = *(upper - 1);
        if (match.rva_to == 0u) {
            return std::nullopt;
        }
        return checked_add_u64(match.rva_to, *unmapped - match.rva_from);
    }

private:
    std::vector<std::uint64_t> section_rvas_{};
    std::vector<OmapEntry> omap_{};
};

// ============================================================================
// CodeView Symbol Records & C13 Line Info
// ============================================================================

// CodeView numbers registers separately for each machine, so a number only has a meaning together with
// the machine type from the DBI header. The values are CV_HREG_e in Microsoft's cvconst.h.
[[nodiscard]] std::optional<std::string> x86_cv_reg_name(std::uint16_t reg) {
    constexpr std::array<std::string_view, 24> kNames{
        "al", "cl", "dl", "bl", "ah", "ch", "dh", "bh",
        "ax", "cx", "dx", "bx", "sp", "bp", "si", "di",
        "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"};
    if (reg >= 1u && reg <= kNames.size()) return std::string(kNames[reg - 1u]);
    if (reg >= 154u && reg <= 161u) return std::format("xmm{}", reg - 154u);
    return std::nullopt;
}

[[nodiscard]] std::optional<std::string> amd64_cv_reg_name(std::uint16_t reg) {
    constexpr std::array<std::string_view, 12> kNames{
        "sil", "dil", "bpl", "spl",
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp"};
    if (reg >= 324u && reg <= 335u) return std::string(kNames[reg - 324u]);
    if (reg >= 336u && reg <= 343u) return std::format("r{}", reg - 336u + 8u);
    if (reg >= 344u && reg <= 351u) return std::format("r{}b", reg - 344u + 8u);
    if (reg >= 352u && reg <= 359u) return std::format("r{}w", reg - 352u + 8u);
    if (reg >= 360u && reg <= 367u) return std::format("r{}d", reg - 360u + 8u);
    if (reg >= 252u && reg <= 259u) return std::format("xmm{}", reg - 252u + 8u);
    return x86_cv_reg_name(reg);
}

[[nodiscard]] std::optional<std::string> arm64_cv_reg_name(std::uint16_t reg) {
    if (reg >= 10u && reg <= 40u) return std::format("w{}", reg - 10u);
    if (reg >= 50u && reg <= 78u) return std::format("x{}", reg - 50u);
    if (reg == 79u) return "fp";
    if (reg == 80u) return "lr";
    if (reg == 81u) return "sp";
    return std::nullopt;
}

[[nodiscard]] std::string format_cv_reg_name(std::uint16_t machine, std::uint16_t reg) {
    constexpr std::uint16_t kMachineI386 = 0x014Cu;
    constexpr std::uint16_t kMachineAmd64 = 0x8664u;
    constexpr std::uint16_t kMachineArm64 = 0xAA64u;
    std::optional<std::string> name{};
    switch (machine) {
    case kMachineI386: name = x86_cv_reg_name(reg); break;
    case kMachineAmd64: name = amd64_cv_reg_name(reg); break;
    case kMachineArm64: name = arm64_cv_reg_name(reg); break;
    default: break;
    }
    return name.has_value() ? *std::move(name) : std::format("reg{}", reg);
}

[[nodiscard]] std::string format_cv_base_disp(std::string_view base, std::int32_t disp) {
    if (disp == 0) return std::format("[{}]", base);
    if (disp < 0) {
        const auto mag = static_cast<std::uint64_t>(-(static_cast<std::int64_t>(disp)));
        return std::format("[{}-0x{:x}]", base, mag);
    }
    return std::format("[{}+0x{:x}]", base, static_cast<std::uint32_t>(disp));
}

[[nodiscard]] std::uint64_t output_cost(const PdbVariableInfo& var) noexcept {
    return sizeof(PdbVariableInfo) + var.name.size() + var.type_name.size() + var.location.size();
}

[[nodiscard]] std::uint64_t
output_cost(const std::optional<FunctionPrototype>& prototype) noexcept {
    if (!prototype) {
        return 0u;
    }
    std::uint64_t total = prototype->return_type.size() + prototype->return_storage_type.size() +
                          prototype->calling_convention.size();
    for (const PrototypeParameter& parameter : prototype->parameters) {
        total += sizeof(PrototypeParameter) + parameter.name.size() + parameter.type.size() +
                 parameter.storage_type.size();
    }
    return total;
}

[[nodiscard]] std::uint64_t output_cost(std::span<const PdbVariableInfo> vars) noexcept {
    std::uint64_t total = 0u;
    for (const PdbVariableInfo& var : vars) {
        total += output_cost(var);
    }
    return total;
}

[[nodiscard]] Result<void> parse_cv_symbol_stream(
    std::span<const std::uint8_t> sym_bytes,
    const SectionRvaTranslator& rva_translator,
    const TpiTable& tpi,
    std::uint16_t machine,
    std::string_view module_name,
    std::string_view library_name,
    std::vector<PdbSymbol>& out_symbols,
    detail::ParseBudget& output) {
    const auto charge_symbol = [&](std::string_view name, std::string_view signature = {}) {
        return output.charge(sizeof(PdbSymbol) + name.size() + module_name.size() +
                             library_name.size() + signature.size());
    };
    constexpr std::size_t kMaxVarsPerProc = 128u;
    std::optional<std::size_t> active_proc_index{};
    std::size_t nested_scope_depth = 0u;
    PdbVariableInfo* last_s_local = nullptr;

    std::size_t cursor = 0u;
    while (cursor < sym_bytes.size()) {
        // Skip trailing zero-padding at the end of 4-byte aligned symbol substreams.
        if (sym_bytes.size() - cursor < 4u) {
            const bool all_zero = std::ranges::all_of(
                sym_bytes.subspan(cursor), [](std::uint8_t b) { return b == 0u; });
            if (all_zero) {
                break;
            }
            return make_error("Truncated CodeView symbol record header");
        }

        const std::uint16_t rec_len = load_u16_le(sym_bytes, cursor);
        if (rec_len == 0u) {
            const bool all_zero = std::ranges::all_of(
                sym_bytes.subspan(cursor), [](std::uint8_t b) { return b == 0u; });
            if (all_zero) {
                break;
            }
            return make_error("Invalid zero-length CodeView symbol record");
        }
        if (rec_len < 2u || static_cast<std::size_t>(rec_len) > sym_bytes.size() - cursor - 2u) {
            return make_error("Truncated CodeView symbol record payload");
        }

        const std::uint16_t rec_kind = load_u16_le(sym_bytes, cursor + 2u);
        const std::span<const std::uint8_t> payload =
            sym_bytes.subspan(cursor + 4u, static_cast<std::size_t>(rec_len - 2u));
        cursor += 2u + static_cast<std::size_t>(rec_len);

        switch (rec_kind) {
        case kSPub32: {
            if (payload.size() < 11u) {
                return make_error("Truncated S_PUB32 symbol record");
            }
            const std::uint32_t pub_flags = load_u32_le(payload, 0u);
            const std::uint32_t off = load_u32_le(payload, 4u);
            const std::uint16_t seg = load_u16_le(payload, 8u);
            std::size_t nc = 10u;
            auto name = read_cstr(payload, nc);
            if (!name) {
                return std::unexpected(name.error());
            }
            if (name->empty()) {
                break;
            }
            const auto rva = rva_translator.to_rva(seg, off);
            if (!rva.has_value() || *rva == 0u) {
                break;
            }
            if (!charge_symbol(*name)) return {};
            out_symbols.push_back(PdbSymbol{
                .name = std::move(*name),
                .relative_address = *rva,
                .byte_size = 0u,
                .segment = seg,
                .segment_offset = off,
                .is_function = (pub_flags & kPubSymFlagFunction) != 0u,
                .is_public = true,
                .module_name = std::string(module_name),
                .library_name = std::string(library_name),
            });
            break;
        }
        case kSGProc32:
        case kSLProc32:
        case kSGProc32Id:
        case kSLProc32Id: {
            if (payload.size() < 36u) {
                return make_error("Truncated S_GPROC32/S_LPROC32 symbol record");
            }
            const std::uint32_t code_size = load_u32_le(payload, 12u);
            const std::uint32_t proc_ti = load_u32_le(payload, 24u);
            const std::uint32_t off = load_u32_le(payload, 28u);
            const std::uint16_t seg = load_u16_le(payload, 32u);
            std::size_t nc = 35u;
            auto name = read_cstr(payload, nc);
            if (!name) return std::unexpected(name.error());
            active_proc_index.reset();
            nested_scope_depth = 0u;
            last_s_local = nullptr;
            if (name->empty()) break;
            const auto rva = rva_translator.to_rva(seg, off);
            if (!rva.has_value() || *rva == 0u) break;
            std::string sig_str{};
            std::optional<FunctionPrototype> prototype{};
            if ((rec_kind == kSGProc32 || rec_kind == kSLProc32) && proc_ti != 0u) {
                sig_str = tpi.resolve_type(proc_ti, output).name;
                prototype = tpi.resolve_prototype(proc_ti, output);
            }
            if (!charge_symbol(*name, sig_str) || !output.charge(output_cost(prototype)))
                return {};
            active_proc_index = out_symbols.size();
            out_symbols.push_back(PdbSymbol{
                .name = std::move(*name),
                .relative_address = *rva,
                .byte_size = code_size,
                .segment = seg,
                .segment_offset = off,
                .is_function = true,
                .is_public = false,
                .is_local = rec_kind == kSLProc32 || rec_kind == kSLProc32Id,
                .module_name = std::string(module_name),
                .library_name = std::string(library_name),
                .signature_type = std::move(sig_str),
                .prototype = std::move(prototype),
            });
            break;
        }
        case kSBlock32:
        case kSThunk32:
        case kSSepCode:
        case kSInlineSite: {
            if (active_proc_index.has_value()) ++nested_scope_depth;
            last_s_local = nullptr;
            break;
        }
        case kSInlineSiteEnd: {
            if (active_proc_index.has_value() && nested_scope_depth > 0u) --nested_scope_depth;
            last_s_local = nullptr;
            break;
        }
        case kSEnd: {
            if (active_proc_index.has_value()) {
                if (nested_scope_depth > 0u) --nested_scope_depth;
                else active_proc_index.reset();
            }
            last_s_local = nullptr;
            break;
        }
        case kSBpRel32: {
            last_s_local = nullptr;
            if (!active_proc_index.has_value() || payload.size() < 9u) break;
            PdbSymbol& proc = out_symbols[*active_proc_index];
            if (proc.parameters.size() + proc.locals.size() >= kMaxVarsPerProc) break;
            const auto bp_off = static_cast<std::int32_t>(load_u32_le(payload, 0u));
            const std::uint32_t type_idx = load_u32_le(payload, 4u);
            std::size_t nc = 8u;
            const auto vname = read_cstr(payload, nc);
            if (!vname.has_value() || vname->empty()) break;
            const auto rtype = tpi.resolve_type(type_idx, output);
            const bool is_param = (bp_off >= 8 && nested_scope_depth == 0u);
            PdbVariableInfo vinfo{
                .name = *vname,
                .type_name = rtype.name,
                .byte_size = rtype.byte_size,
                .location = format_cv_base_disp("fp", bp_off),
                .frame_offset = static_cast<std::int64_t>(bp_off),
                .is_parameter = is_param,
                .is_buffer = rtype.name.find('[') != std::string::npos,
            };
            if (!output.charge(output_cost(vinfo))) return {};
            if (is_param) proc.parameters.push_back(std::move(vinfo));
            else proc.locals.push_back(std::move(vinfo));
            break;
        }
        case kSRegRel32: {
            last_s_local = nullptr;
            if (!active_proc_index.has_value() || payload.size() < 11u) break;
            PdbSymbol& proc = out_symbols[*active_proc_index];
            if (proc.parameters.size() + proc.locals.size() >= kMaxVarsPerProc) break;
            const auto reg_off = static_cast<std::int32_t>(load_u32_le(payload, 0u));
            const std::uint32_t type_idx = load_u32_le(payload, 4u);
            const std::uint16_t reg_id = load_u16_le(payload, 8u);
            std::size_t nc = 10u;
            const auto vname = read_cstr(payload, nc);
            if (!vname.has_value() || vname->empty()) break;
            const auto rtype = tpi.resolve_type(type_idx, output);
            const std::string reg_str = format_cv_reg_name(machine, reg_id);
            const bool is_bp = (reg_str == "ebp" || reg_str == "rbp" || reg_str == "fp");
            const bool is_param = nested_scope_depth == 0u && is_bp && reg_off >= 8;
            PdbVariableInfo vinfo{
                .name = *vname,
                .type_name = rtype.name,
                .byte_size = rtype.byte_size,
                .location = format_cv_base_disp(reg_str, reg_off),
                .frame_offset = static_cast<std::int64_t>(reg_off),
                .is_parameter = is_param,
                .is_buffer = rtype.name.find('[') != std::string::npos,
            };
            if (!output.charge(output_cost(vinfo))) return {};
            if (is_param) proc.parameters.push_back(std::move(vinfo));
            else proc.locals.push_back(std::move(vinfo));
            break;
        }
        case kSLocal: {
            last_s_local = nullptr;
            if (!active_proc_index.has_value() || payload.size() < 7u) break;
            PdbSymbol& proc = out_symbols[*active_proc_index];
            if (proc.parameters.size() + proc.locals.size() >= kMaxVarsPerProc) break;
            const std::uint32_t type_idx = load_u32_le(payload, 0u);
            const std::uint16_t flags = load_u16_le(payload, 4u);
            std::size_t nc = 6u;
            const auto vname = read_cstr(payload, nc);
            if (!vname.has_value() || vname->empty()) break;
            const auto rtype = tpi.resolve_type(type_idx, output);
            const bool is_param = (flags & 0x0001u) != 0u;
            const bool opt_out = (flags & 0x0040u) != 0u;
            PdbVariableInfo vinfo{
                .name = *vname,
                .type_name = rtype.name,
                .byte_size = rtype.byte_size,
                .location = opt_out ? std::string("<optimized_out>") : std::string{},
                .frame_offset = std::nullopt,
                .is_parameter = is_param,
                .is_buffer = rtype.name.find('[') != std::string::npos,
            };
            if (!output.charge(output_cost(vinfo))) return {};
            if (is_param) {
                proc.parameters.push_back(std::move(vinfo));
                last_s_local = &proc.parameters.back();
            } else {
                proc.locals.push_back(std::move(vinfo));
                last_s_local = &proc.locals.back();
            }
            break;
        }
        case kSDefRangeFramePointerRel:
        case kSDefRangeFramePointerRelFullScope: {
            if (last_s_local != nullptr && payload.size() >= 4u &&
                (last_s_local->location.empty() || last_s_local->location == "<optimized_out>")) {
                const auto fp_off = static_cast<std::int32_t>(load_u32_le(payload, 0u));
                last_s_local->location = format_cv_base_disp("fp", fp_off);
                last_s_local->frame_offset = static_cast<std::int64_t>(fp_off);
            }
            break;
        }
        case kSDefRangeRegisterRel: {
            if (last_s_local != nullptr && payload.size() >= 8u &&
                (last_s_local->location.empty() || last_s_local->location == "<optimized_out>")) {
                const std::uint16_t base_reg = load_u16_le(payload, 0u);
                const auto disp = static_cast<std::int32_t>(load_u32_le(payload, 4u));
                last_s_local->location = format_cv_base_disp(format_cv_reg_name(machine, base_reg), disp);
                last_s_local->frame_offset = static_cast<std::int64_t>(disp);
            }
            break;
        }
        case kSDefRangeRegister: {
            if (last_s_local != nullptr && payload.size() >= 2u &&
                (last_s_local->location.empty() || last_s_local->location == "<optimized_out>")) {
                const std::uint16_t reg_id = load_u16_le(payload, 0u);
                last_s_local->location = format_cv_reg_name(machine, reg_id);
            }
            break;
        }
        case kSGData32:
        case kSLData32: {
            if (payload.size() < 11u) {
                return make_error("Truncated S_GDATA32/S_LDATA32 symbol record");
            }
            const std::uint32_t type_idx = load_u32_le(payload, 0u);
            const std::uint32_t off = load_u32_le(payload, 4u);
            const std::uint16_t seg = load_u16_le(payload, 8u);
            std::size_t nc = 10u;
            auto name = read_cstr(payload, nc);
            if (!name) {
                return std::unexpected(name.error());
            }
            if (name->empty()) {
                break;
            }
            const auto rva = rva_translator.to_rva(seg, off);
            if (!rva.has_value() || *rva == 0u) {
                break;
            }
            const std::uint64_t data_size = tpi.resolve_type(type_idx, output).byte_size;
            if (!charge_symbol(*name)) return {};
            out_symbols.push_back(PdbSymbol{
                .name = std::move(*name),
                .relative_address = *rva,
                .byte_size = data_size,
                .segment = seg,
                .segment_offset = off,
                .is_function = false,
                .is_public = false,
                .module_name = std::string(module_name),
                .library_name = std::string(library_name),
            });
            break;
        }
        default:
            break;
        }
    }
    return {};
}

void merge_and_deduplicate_pdb_symbols(std::vector<PdbSymbol>& symbols,
                                       detail::ParseBudget& output) {
    struct ProcMetadata {
        std::uint64_t byte_size = 0;
        std::string module_name{};
        std::string library_name{};
        std::string signature_type{};
        std::optional<FunctionPrototype> prototype{};
        std::vector<PdbVariableInfo> parameters{};
        std::vector<PdbVariableInfo> locals{};
    };
    std::unordered_map<std::uint64_t, ProcMetadata> proc_by_rva{};
    for (const PdbSymbol& sym : symbols) {
        if (!sym.is_public && sym.is_function) {
            ProcMetadata& meta = proc_by_rva[sym.relative_address];
            meta.byte_size = std::max(meta.byte_size, sym.byte_size);
            if (meta.module_name.empty() && !sym.module_name.empty()) meta.module_name = sym.module_name;
            if (meta.library_name.empty() && !sym.library_name.empty()) meta.library_name = sym.library_name;
            if (meta.signature_type.empty() && !sym.signature_type.empty()) meta.signature_type = sym.signature_type;
            if (!meta.prototype)
                meta.prototype = sym.prototype;
            if (meta.parameters.empty() && !sym.parameters.empty()) meta.parameters = sym.parameters;
            if (meta.locals.empty() && !sym.locals.empty()) meta.locals = sym.locals;
        }
    }

    for (PdbSymbol& sym : symbols) {
        if (sym.is_public) {
            if (const auto it = proc_by_rva.find(sym.relative_address); it != proc_by_rva.end()) {
                if (sym.byte_size == 0u) sym.byte_size = it->second.byte_size;
                sym.is_function = true;
                // Any number of public names can alias one procedure.
                const ProcMetadata& meta = it->second;
                if (!output.charge(meta.module_name.size() + meta.library_name.size() +
                                   meta.signature_type.size() + output_cost(meta.prototype) +
                                   output_cost(meta.parameters) + output_cost(meta.locals))) {
                    continue;
                }
                if (sym.module_name.empty()) sym.module_name = it->second.module_name;
                if (sym.library_name.empty()) sym.library_name = it->second.library_name;
                if (sym.signature_type.empty()) sym.signature_type = it->second.signature_type;
                if (!sym.prototype)
                    sym.prototype = it->second.prototype;
                if (sym.parameters.empty()) sym.parameters = it->second.parameters;
                if (sym.locals.empty()) sym.locals = it->second.locals;
            }
        }
    }

    std::ranges::sort(symbols, [](const PdbSymbol& lhs, const PdbSymbol& rhs) {
        if (lhs.relative_address != rhs.relative_address) {
            return lhs.relative_address < rhs.relative_address;
        }
        if (lhs.name != rhs.name) {
            return lhs.name < rhs.name;
        }
        if (lhs.is_function != rhs.is_function) {
            return lhs.is_function > rhs.is_function;
        }
        if (lhs.byte_size != rhs.byte_size) {
            return lhs.byte_size > rhs.byte_size;
        }
        if (lhs.library_name != rhs.library_name) {
            return lhs.library_name > rhs.library_name;
        }
        return lhs.is_public < rhs.is_public;
    });

    std::vector<PdbSymbol> merged{};
    merged.reserve(symbols.size());
    for (PdbSymbol& sym : symbols) {
        if (!merged.empty() && merged.back().relative_address == sym.relative_address &&
            merged.back().name == sym.name) {
            PdbSymbol& dst = merged.back();
            dst.is_function = dst.is_function || sym.is_function;
            dst.is_public = dst.is_public || sym.is_public;
            dst.byte_size = std::max(dst.byte_size, sym.byte_size);
            if (dst.module_name.empty() && !sym.module_name.empty()) {
                dst.module_name = std::move(sym.module_name);
            }
            if (dst.library_name.empty() && !sym.library_name.empty()) {
                dst.library_name = std::move(sym.library_name);
            }
            if (dst.signature_type.empty() && !sym.signature_type.empty()) {
                dst.signature_type = std::move(sym.signature_type);
            }
            if (!dst.prototype) {
                dst.prototype = std::move(sym.prototype);
            }
            if (dst.parameters.empty() && !sym.parameters.empty()) {
                dst.parameters = std::move(sym.parameters);
            }
            if (dst.locals.empty() && !sym.locals.empty()) {
                dst.locals = std::move(sym.locals);
            }
        } else {
            merged.push_back(std::move(sym));
        }
    }
    symbols = std::move(merged);
}

[[nodiscard]] Result<void> parse_c13_module_lines(
    std::span<const std::uint8_t> c13_bytes,
    const PdbNamesTable* names_table,
    const SectionRvaTranslator& rva_translator,
    std::vector<PdbLineEntry>& out_lines,
    detail::ParseBudget& output) {
    struct SubsectionSlice {
        std::uint32_t kind = 0;
        std::span<const std::uint8_t> payload{};
    };

    std::vector<SubsectionSlice> subsections{};
    std::size_t cursor = 0u;
    while (cursor < c13_bytes.size()) {
        if (c13_bytes.size() - cursor < 8u) {
            const bool all_zero = std::ranges::all_of(
                c13_bytes.subspan(cursor), [](std::uint8_t b) { return b == 0u; });
            if (all_zero) {
                break;
            }
            return make_error("Truncated C13 subsection header");
        }
        const std::uint32_t kind = load_u32_le(c13_bytes, cursor);
        const std::uint32_t length = load_u32_le(c13_bytes, cursor + 4u);
        cursor += 8u;
        if (length > c13_bytes.size() - cursor) {
            return make_error("Truncated C13 subsection payload");
        }
        if ((kind & kDebugSIgnoreFlag) == 0u) {
            subsections.push_back(SubsectionSlice{
                .kind = kind,
                .payload = c13_bytes.subspan(cursor, length),
            });
        }
        cursor += length;
        const std::size_t aligned_rem = (4u - (cursor & 3u)) & 3u;
        if (aligned_rem <= c13_bytes.size() - cursor) {
            cursor += aligned_rem;
        } else {
            cursor = c13_bytes.size();
        }
    }

    // Pass 1: collect DEBUG_S_FILECHKSMS offset -> resolved file path.
    std::unordered_map<std::uint32_t, std::string> file_by_chksum_offset{};
    for (const SubsectionSlice& sub : subsections) {
        if (sub.kind != kDebugSFileChksms) {
            continue;
        }
        std::size_t off = 0u;
        while (off < sub.payload.size()) {
            if (sub.payload.size() - off < 6u) {
                return make_error("Truncated DEBUG_S_FILECHKSMS entry header");
            }
            const auto entry_offset = static_cast<std::uint32_t>(off);
            const std::uint32_t name_ni = load_u32_le(sub.payload, off);
            const std::uint8_t chksum_len = sub.payload[off + 4u];
            if (6u + static_cast<std::size_t>(chksum_len) > sub.payload.size() - off) {
                return make_error("Truncated DEBUG_S_FILECHKSMS checksum bytes");
            }

            std::string file_path{};
            if (names_table != nullptr) {
                auto resolved_name = names_table->lookup(name_ni);
                if (!resolved_name) {
                    return std::unexpected(resolved_name.error());
                }
                file_path = std::move(*resolved_name);
            }
            if (!output.charge(file_path.size())) {
                return {};
            }
            file_by_chksum_offset[entry_offset] = std::move(file_path);

            const std::size_t raw_entry_len = 6u + static_cast<std::size_t>(chksum_len);
            const std::size_t aligned_len = (raw_entry_len + 3u) & ~std::size_t{3u};
            off = (aligned_len <= sub.payload.size() - off) ? (off + aligned_len) : sub.payload.size();
        }
    }

    // Pass 2: decode DEBUG_S_LINES fragments.
    for (const SubsectionSlice& sub : subsections) {
        if (sub.kind != kDebugSLines) {
            continue;
        }
        if (sub.payload.size() < 12u) {
            return make_error("Truncated DEBUG_S_LINES fragment header");
        }
        const std::uint32_t reloc_off = load_u32_le(sub.payload, 0u);
        const std::uint16_t reloc_seg = load_u16_le(sub.payload, 4u);
        const std::uint16_t line_flags = load_u16_le(sub.payload, 6u);
        const bool has_columns = (line_flags & kCvLinesHaveColumns) != 0u;

        const auto base_rva = rva_translator.to_rva(reloc_seg, reloc_off);
        std::size_t blk_cursor = 12u;
        while (blk_cursor < sub.payload.size()) {
            if (sub.payload.size() - blk_cursor < 12u) {
                return make_error("Truncated DEBUG_S_LINES block header");
            }
            const std::uint32_t off_file = load_u32_le(sub.payload, blk_cursor);
            const std::uint32_t num_lines = load_u32_le(sub.payload, blk_cursor + 4u);
            const std::uint32_t block_size = load_u32_le(sub.payload, blk_cursor + 8u);
            if (block_size < 12u || block_size > sub.payload.size() - blk_cursor) {
                return make_error("Invalid DEBUG_S_LINES block_size");
            }

            const std::uint64_t per_line_bytes = has_columns ? 12ull : 8ull;
            if (static_cast<std::uint64_t>(num_lines) > (block_size - 12u) / per_line_bytes) {
                return make_error("DEBUG_S_LINES num_lines exceeds block_size");
            }

            if (base_rva.has_value() && *base_rva != 0u) {
                std::string file_path{};
                if (const auto it = file_by_chksum_offset.find(off_file);
                    it != file_by_chksum_offset.end()) {
                    file_path = it->second;
                }
                const std::string file_name = extract_basename(file_path);

                const std::size_t lines_off = blk_cursor + 12u;
                const std::size_t cols_off =
                    lines_off + static_cast<std::size_t>(num_lines) * 8u;

                for (std::uint32_t i = 0; i < num_lines; ++i) {
                    const std::size_t entry_off = lines_off + static_cast<std::size_t>(i) * 8u;
                    const std::uint32_t code_delta = load_u32_le(sub.payload, entry_off);
                    const std::uint32_t packed_line = load_u32_le(sub.payload, entry_off + 4u);
                    const std::uint32_t line_start = packed_line & 0x00FF'FFFFu;
                    const bool is_stmt = (packed_line & 0x8000'0000u) != 0u;

                    // Skip compiler synthetic step-over / zero markers (0xFEEFEE, 0xF00F00).
                    if (line_start == 0u || line_start == 0x00FE'EFEEu || line_start == 0x00F0'0F00u) {
                        continue;
                    }

                    const auto line_rva = checked_add_u64(*base_rva, code_delta);
                    if (!line_rva.has_value()) {
                        continue;
                    }

                    std::uint32_t col_start = 0u;
                    if (has_columns) {
                        col_start = load_u16_le(
                            sub.payload, cols_off + static_cast<std::size_t>(i) * 4u);
                    }

                    if (!output.charge(sizeof(PdbLineEntry) + file_path.size() + file_name.size())) {
                        return {};
                    }
                    out_lines.push_back(PdbLineEntry{
                        .relative_address = *line_rva,
                        .file_path = file_path,
                        .file_name = file_name,
                        .line = line_start,
                        .column = col_start,
                        .is_stmt = is_stmt,
                    });
                }
            }

            blk_cursor += block_size;
        }
    }

    return {};
}

// The index walks physical records, not the viewer's deduplicated, budgeted debug data.
constexpr std::size_t kIndexTableBytes = 32u * 1024u * 1024u;
constexpr std::size_t kIndexPathBytes = 64u * 1024u;
constexpr std::size_t kIndexScopeDepth = 1024u;
constexpr std::size_t kIndexSignatureBytes = 1024u * 1024u;

template <class T> [[nodiscard]] bool append_index_entry(std::vector<T>& table, T entry) {
    constexpr auto limit = kIndexTableBytes / sizeof(T);
    if (table.size() == limit)
        return false;
    if (table.size() == table.capacity()) {
        table.reserve(std::min(limit, std::max<std::size_t>(16u, table.size() * 2u)));
    }
    table.push_back(entry);
    return true;
}

// Checked logical MSF slice: even a multi-gigabyte C13 substream needs no contiguous
// copy. A fixed-width field can straddle at most two validated physical blocks.
class MsfSlice {
  public:
    MsfSlice() = default;
    MsfSlice(const MsfMemoryReader& msf, std::uint32_t stream)
        : msf_(&msf), stream_(stream), size_(msf.stream_size(stream)) {}

    [[nodiscard]] std::size_t size() const noexcept { return size_; }
    [[nodiscard]] bool empty() const noexcept { return !size_; }
    [[nodiscard]] MsfSlice subspan(std::size_t off,
                                   std::size_t length = std::dynamic_extent) const {
        if (off > size_)
            return {};
        if (length == std::dynamic_extent)
            length = size_ - off;
        if (length > size_ - off)
            return {};
        auto view = *this;
        view.base_ += off;
        view.size_ = length;
        return view;
    }

    [[nodiscard]] std::span<const std::uint8_t> chunk(std::size_t off, std::size_t length) const {
        if (off >= size_)
            return {};
        return msf_->chunk(stream_, base_ + off, std::min(length, size_ - off));
    }

    [[nodiscard]] std::uint8_t operator[](std::size_t off) const { return chunk(off, 1u).front(); }

    [[nodiscard]] std::size_t align4(std::size_t off) const {
        const auto padding = (4u - (off & 3u)) & 3u;
        return off + std::min(padding, size_ - off);
    }

    [[nodiscard]] bool zero() const {
        for (std::size_t i = 0; i < size_; ++i) {
            if ((*this)[i])
                return false;
        }
        return true;
    }

    template <std::size_t N>
    [[nodiscard]] std::span<const std::uint8_t> field(std::size_t off,
                                                      std::array<std::uint8_t, N>& scratch) const {
        const auto first = chunk(off, N);
        if (first.size() == N)
            return first;
        const auto second = chunk(off + first.size(), N - first.size());
        const auto tail = std::ranges::copy(first, scratch.begin()).out;
        std::ranges::copy(second, tail);
        return scratch;
    }

  private:
    const MsfMemoryReader* msf_{};
    std::uint32_t stream_{};
    std::size_t base_{}, size_{};
};

[[nodiscard]] std::uint32_t load_u32_le(MsfSlice bytes, std::size_t off) {
    std::array<std::uint8_t, 4> field{};
    return load_u32_le(bytes.field(off, field), 0u);
}

[[nodiscard]] std::uint16_t load_u16_le(MsfSlice bytes, std::size_t off) {
    std::array<std::uint8_t, 2> field{};
    return load_u16_le(bytes.field(off, field), 0u);
}

[[nodiscard]] Result<std::uint32_t> read_u32(MsfSlice bytes, std::size_t& cursor) {
    if (cursor > bytes.size() || bytes.size() - cursor < 4u) {
        return make_error("Unexpected EOF reading uint32 in PDB record");
    }
    const auto value = load_u32_le(bytes, cursor);
    cursor += 4u;
    return value;
}

enum class PdbSource { Found, Invalid, Resource };

[[nodiscard]] PdbSource index_path(MsfSlice bytes, std::size_t& cursor, std::string& path,
                                   bool skip_long = false) {
    std::string value;
    bool limited = false;
    while (cursor < bytes.size()) {
        const auto block = bytes.chunk(cursor, bytes.size() - cursor);
        const auto end = std::ranges::find(block, std::uint8_t{});
        const auto length = static_cast<std::size_t>(end - block.begin());
        cursor += length;
        if (length > kIndexPathBytes - value.size())
            limited = true;
        if (limited && !skip_long)
            return PdbSource::Resource;
        if (!limited)
            value.append(reinterpret_cast<const char*>(block.data()), length);
        if (end != block.end()) {
            ++cursor;
            if (limited)
                return PdbSource::Resource;
            path = std::move(value);
            return PdbSource::Found;
        }
    }
    return PdbSource::Invalid;
}

struct PdbScope {
    index::Sink& sink;
    std::string unit;

    PdbScope(index::Sink& target, std::uint32_t stream)
        : sink(target), unit(std::format("pdb:{}", stream)) {}

    [[nodiscard]] std::string at(std::size_t off) const { return std::format("{}:{}", unit, off); }

    [[nodiscard]] index::Counts counts(std::string family, std::string basis) const {
        return {std::move(family), unit, std::move(basis), std::nullopt};
    }

    void gap(std::string family, std::size_t off, std::string code, std::string needed,
             std::optional<std::uint64_t> start = {}, std::optional<std::uint64_t> end = {}) const {
        sink.gap(
            {std::move(family), unit, at(off), std::move(code), std::move(needed), start, end});
    }

    void resource(std::string family, std::size_t off, std::string needed) const {
        gap(std::move(family), off, "resource-limit", std::move(needed));
    }
};

// Keep offsets, never the type streams. Call evidence needs frequent random lookups in
// both streams; use a dense directory while it fits and a bounded stride beyond that.
class PdbTypeRecords {
  public:
    using Record = Leaf;

    // Opt-in only for layout queries. Missing buckets can be recovered by a
    // bounded sequential scan. Retain one offset per 256 frames, not one per ID.
    struct Search {
        detail::ParseBudget frames{24u << 20}, bytes{1u << 30};
        std::vector<std::uint32_t> offsets;
        bool valid{};
    };
    struct FunctionId {
        std::string name;
        std::uint32_t type{};
    };

    // Detail queries seek through the producer's TypeIndexOffset directory.
    // Only a layout query can opt into a streaming fallback.
    PdbTypeRecords(const MsfMemoryReader& msf, std::uint32_t stream, detail::ParseBudget& budget,
                   Search* search = nullptr)
        : msf_(msf), stream_(stream), budget_(&budget), search_(search) {
        const MsfSlice types(msf, stream);
        if (types.size() < 56u || load_u32_le(types, 0u) != 20040203u)
            return;
        base_ = load_u32_le(types, 4u);
        first_ = load_u32_le(types, 8u);
        const auto last = load_u32_le(types, 12u);
        bytes_ = load_u32_le(types, 16u);
        if (first_ < 0x1000u || last < first_ || base_ < 56u || base_ > types.size() ||
            bytes_ > types.size() - base_ || last - first_ > bytes_ / 4u)
            return;
        const auto length = load_u32_le(types, 44u);
        if (length) {
            const MsfSlice hash(msf, load_u16_le(types, 20u));
            anchors_ = hash.subspan(load_u32_le(types, 40u), length);
            if (anchors_.empty() || length % 8u || load_u32_le(anchors_, 0u) != first_ ||
                load_u32_le(anchors_, 4u) != 0u) {
                if (!search_)
                    return;
                anchors_ = {};
            }
        }
        count_ = last - first_;
        if (search_)
            search_->valid = true;
    }

    PdbTypeRecords(const MsfMemoryReader& msf, std::uint32_t stream, index::Sink& sink, bool calls)
        : msf_(msf), stream_(stream) {
        const bool ipi = stream == 4u;
        const PdbScope scope(sink, stream);
        auto counts = scope.counts(ipi ? "pdb.ipi" : "pdb.tpi", "TypeIndexEnd - TypeIndexBegin");
        std::vector<std::uint8_t> scratch;
        const auto header = msf_.window(stream, 0u, 56u, scratch);
        if (ipi && (header.empty() || load_u32_le(header, 0u) != 20040203u)) {
            return; // Stream 4 may be an ordinary stream in a PDB without an IPI.
        }
        if (msf_.stream_size(stream) == 0u) {
            counts.expected = 0u;
            sink.counts(counts);
            return;
        }
        const auto fail = [&](std::size_t off, const char* code) {
            ++counts.malformed;
            scope.gap(counts.family, off, code, "Complete CodeView type stream");
        };
        if (header.empty()) {
            fail(0u, "truncated-type-header");
            sink.counts(counts);
            return;
        }
        const auto header_size = load_u32_le(header, 4u);
        first_ = load_u32_le(header, 8u);
        const auto last = load_u32_le(header, 12u);
        const auto bytes = load_u32_le(header, 16u);
        if (first_ >= 0x1000u && last >= first_)
            counts.expected = last - first_;
        if (!counts.expected || header_size < 56u || header_size > msf_.stream_size(stream) ||
            bytes > msf_.stream_size(stream) - header_size) {
            fail(0u, "invalid-type-header");
            sink.counts(counts);
            return;
        }
        const std::size_t end = static_cast<std::size_t>(header_size) + bytes;
        if (calls) {
            constexpr auto capacity = kIndexTableBytes / sizeof(std::uint32_t);
            if (*counts.expected)
                stride_ = static_cast<std::uint32_t>(1u + (*counts.expected - 1u) / capacity);
            counts.basis += " (lookup, not type layout expansion)";
        }
        std::size_t off = header_size;
        while (off < end) {
            const auto record = msf_.window(stream, off, 4u, scratch);
            const auto length = record.empty() ? 0u : load_u16_le(record, 0u);
            if (length < 2u || length + 2u > end - off) {
                fail(off, "truncated-type-record");
                break;
            }
            if ((ipi || calls) && counts.read < *counts.expected && counts.read % stride_ == 0u &&
                !append_index_entry(offsets_, static_cast<std::uint32_t>(off))) {
                scope.resource(counts.family, off, "Larger CodeView type lookup directory");
                counts.unsupported = counts.read;
                sink.counts(counts);
                return;
            }
            ++counts.read;
            off += length + 2u;
        }
        if (counts.read != *counts.expected && !counts.malformed)
            fail(off, "type-count-mismatch");
        if (ipi || calls) {
            if (!counts.malformed)
                count_ = last - first_;
            counts.emitted = count_; // Indexed for lookup, not type layout expansion.
        } else if (counts.read) {
            counts.unsupported = counts.read;
            scope.gap(counts.family, header_size, "type-layout-not-indexed",
                      "Type layout producer; physical records counted only");
        }
        sink.counts(counts);
    }

    [[nodiscard]] Record lookup(std::uint32_t id, std::vector<std::uint8_t>& scratch) const {
        if (id < first_ || id - first_ >= count_)
            return {};
        if (search_) {
            if (!anchors_.empty()) {
                const auto record = selected(id, scratch);
                if (record.kind || budget_->exhausted())
                    return record;
            }
            Record found;
            index::TypeRecord stopped;
            walk(id, scratch, stopped, [&](std::uint32_t, Record record) {
                if (budget_->charge(record.data.size() + 4u))
                    found = record;
                return false;
            });
            return found;
        }
        if (budget_)
            return selected(id, scratch);
        const auto index = id - first_;
        std::size_t pos = offsets_[index / stride_];
        for (auto n = index % stride_; n > 0u; --n) {
            pos += 2u + load_u16_le(msf_.window(stream_, pos, 2u, scratch), 0u);
        }
        const auto header = msf_.window(stream_, pos, 4u, scratch);
        const auto length = load_u16_le(header, 0u);
        const auto kind = load_u16_le(header, 2u);
        return {kind, msf_.window(stream_, pos + 4u, length - 2u, scratch)};
    }

    TypeAccess::Status scan(const TypeAccess::Visitor& visit, index::TypeRecord& stopped) const {
        std::vector<std::uint8_t> scratch;
        return walk({}, scratch, stopped, visit);
    }

    [[nodiscard]] FunctionId function(std::uint32_t id) const {
        std::vector<std::uint8_t> scratch;
        const auto [kind, data] = lookup(id, scratch);
        if (kind != kLfFuncId && kind != kLfMFuncId)
            return {};
        std::size_t name = 8u;
        auto text = read_cstr(data, name);
        if (!text)
            return {};
        return {std::move(*text), load_u32_le(data, 4u)};
    }

    void layouts(index::Sink& sink) const;

  private:
    TypeAccess::Status walk(std::optional<std::uint32_t> wanted, std::vector<std::uint8_t>& scratch,
                            index::TypeRecord& stopped, const TypeAccess::Visitor& visit) const {
        using Status = TypeAccess::Status;
        if (!search_ || !search_->valid)
            return msf_.stream_size(stream_) ? Status::Malformed : Status::Unsupported;
        constexpr std::uint32_t step = 256u;
        auto& offsets = search_->offsets;
        std::uint32_t n = 0, pos = 0;
        if (wanted && !offsets.empty()) {
            const auto bucket = std::min((*wanted - first_) / step,
                                         static_cast<std::uint32_t>(offsets.size() - 1u));
            n = bucket * step;
            pos = offsets[bucket];
        }
        for (; n < count_; ++n) {
            stopped = {first_ + n, 0, 0};
            if (bytes_ - pos < 4u)
                return Status::Malformed;
            const auto header = msf_.window(stream_, base_ + pos, 4u, scratch);
            const auto size = load_u16_le(header, 0u) + 2u;
            stopped.leaf = load_u16_le(header, 2u);
            if (size < 4u || size > bytes_ - pos)
                return Status::Malformed;
            if (!search_->frames.charge(1u) || !search_->bytes.charge(size))
                return Status::Limited;
            if (n % step == 0 && n / step == offsets.size())
                offsets.push_back(pos);
            if (wanted ? stopped.id == *wanted : candidate(stopped.leaf, stream_ == 4u)) {
                const auto data = msf_.window(stream_, base_ + pos + 4u, size - 4u, scratch);
                if (!visit(stopped.id, {stopped.leaf, data}))
                    return Status::Limited;
            }
            pos += size;
        }
        return pos == bytes_ ? Status::Complete : Status::Malformed;
    }

    [[nodiscard]] Record selected(std::uint32_t id, std::vector<std::uint8_t>& scratch) const {
        std::size_t lo = 0, hi = anchors_.size() / 8u;
        while (lo < hi) {
            const auto mid = lo + (hi - lo) / 2u;
            if (load_u32_le(anchors_, mid * 8u) <= id)
                lo = mid + 1u;
            else
                hi = mid;
        }
        auto current = lo ? load_u32_le(anchors_, (lo - 1u) * 8u) : first_;
        auto pos = lo ? load_u32_le(anchors_, (lo - 1u) * 8u + 4u) : 0u;
        const bool next = lo < anchors_.size() / 8u;
        const auto stop = next ? load_u32_le(anchors_, lo * 8u + 4u) : bytes_;
        const auto limit = next ? load_u32_le(anchors_, lo * 8u) : first_ + count_;
        if (current < first_ || current > id || id >= limit || limit > first_ + count_ ||
            stop > bytes_ || pos >= stop || limit - current > (stop - pos) / 4u)
            return {};
        const auto origin = pos;
        // Bound this seek independently of any optional sequential fallback.
        while (pos - origin < 65536u && stop - pos >= 4u && budget_->charge(4u)) {
            const auto header = msf_.window(stream_, base_ + pos, 4u, scratch);
            const auto size = load_u16_le(header, 0u) + 2u;
            const auto kind = load_u16_le(header, 2u);
            if (size < 4u || size > stop - pos || (current + 1u == limit) != (pos + size == stop))
                return {};
            if (current == id) {
                if (!budget_->charge(size - 4u))
                    return {};
                return {kind, msf_.window(stream_, base_ + pos + 4u, size - 4u, scratch)};
            }
            ++current;
            pos += size;
        }
        return {};
    }

    const MsfMemoryReader& msf_;
    std::uint32_t stream_, first_{}, count_{}, stride_{128u};
    std::vector<std::uint32_t> offsets_;
    detail::ParseBudget* budget_{};
    Search* search_{};
    std::uint32_t base_{}, bytes_{};
    MsfSlice anchors_;
};

void PdbTypeRecords::layouts(index::Sink& sink) const {
    if (!count_ || !sink.wants_vtable_points())
        return;
    const PdbScope scope(sink, stream_);
    auto counts = scope.counts("pdb.class", "Named definitions with native LF_VTSHAPE");
    detail::ParseBudget work(detail::scaled_parse_limit(msf_.stream_size(stream_), 65536, 4,
                                                        std::numeric_limits<std::uint64_t>::max()));
    std::vector<std::uint8_t> scratch, fields, target;
    const auto aggregate = [](std::uint16_t kind) {
        return kind == kLfClass || kind == kLfStructure || kind == kLfInterface;
    };
    const auto decorated = [](std::string_view name) {
        return name.size() >= 7u && (name.starts_with(".?AU") || name.starts_with(".?AV")) &&
               name.ends_with("@@");
    };
    // Revisit only class payloads after the stream framing and lookup directory
    // have been validated. Forward base references carry their own unique names.
    std::size_t off = offsets_.front();
    for (std::uint32_t i = 0; i < count_; ++i) {
        const auto at = off;
        const auto header = msf_.window(stream_, at, 4u, scratch);
        const auto length = load_u16_le(header, 0u);
        const auto kind = load_u16_le(header, 2u);
        off += length + 2u;
        if (!aggregate(kind) || length < 20u)
            continue;
        const auto data = msf_.window(stream_, at + 4u, length - 2u, scratch);
        index::PdbClassLayout cls;
        cls.shape = load_u32_le(data, 12u);
        if (!cls.shape || (load_u16_le(data, 2u) & kCvPropForwardRef))
            continue;
        const auto owner = TpiTable::parse_aggregate_header(kind, data, &cls.unique_name);
        if (!owner || !decorated(cls.unique_name) || !owner->byte_size ||
            owner->byte_size > UINT32_MAX)
            continue;
        ++counts.read;
        cls.type_id = first_ + i;
        cls.byte_size = static_cast<std::uint32_t>(owner->byte_size);
        cls.field_list = owner->field_list_ti;
        const auto shape = lookup(cls.shape, target);
        const auto list = lookup(cls.field_list, fields);
        if (!work.charge(shape.data.size() + list.data.size() + 8u)) {
            scope.resource(counts.family, at, "Bounded CodeView class and base records");
            ++counts.unsupported;
            break;
        }
        if (shape.kind == kLfVtShape && shape.data.size() >= 2u)
            cls.slots = load_u16_le(shape.data, 0u);
        if (!cls.slots || (cls.slots + 1u) / 2u > shape.data.size() - 2u ||
            list.kind != kLfFieldList) {
            scope.gap(counts.family, at, "invalid-class-layout", "Complete shape and field list");
            ++counts.malformed;
            continue;
        }
        bool native = true;
        for (std::size_t slot = 0; slot < cls.slots; ++slot) {
            const auto byte = shape.data[2u + slot / 2u];
            if ((slot % 2u ? byte & 15u : byte >> 4u) != 5u) { // CV_VTS_near32
                native = false;
                break;
            }
        }
        if (!native) {
            scope.gap(counts.family, at, "unsupported-vtshape", "Native pointer slot descriptors");
            ++counts.unsupported;
            continue;
        }
        // MSVC places the direct bases first. Do not search arbitrary member
        // bytes for leaf tags or treat a virtual-base displacement as fixed.
        std::size_t pos = 0;
        bool valid = true;
        while (list.data.size() - pos >= 2u) {
            const auto field = pos;
            const auto leaf = load_u16_le(list.data, pos);
            if (leaf != kLfBClass && leaf != kLfBInterface)
                break;
            if (list.data.size() - pos < 10u) {
                valid = false;
                break;
            }
            const auto id = load_u32_le(list.data, pos + 4u);
            pos += 8u;
            const auto offset = codeview::integer(list.data, pos);
            const auto base = lookup(id, target);
            if (!work.charge(base.data.size() + 4u))
                break;
            std::string name;
            if (!offset || offset->value >= cls.byte_size || !aggregate(base.kind) ||
                !TpiTable::parse_aggregate_header(base.kind, base.data, &name) ||
                !decorated(name) || name == cls.unique_name) {
                valid = false;
                break;
            }
            cls.bases.push_back({id, static_cast<std::uint32_t>(field),
                                 static_cast<std::uint32_t>(offset->value), std::move(name)});
            while (pos % 4u && pos < list.data.size() && list.data[pos] == 0xf4u - pos % 4u)
                ++pos;
            if (pos % 4u && pos < list.data.size()) {
                valid = false;
                break;
            }
        }
        if (!valid) {
            scope.gap(counts.family, at, "invalid-fixed-base", "Scoped base and in-object offset");
            ++counts.malformed;
            continue;
        }
        if (work.exhausted()) {
            scope.resource(counts.family, at, "Bounded CodeView base references");
            ++counts.unsupported;
            break;
        }
        sink.pdb_class(cls, scope.at(at));
        ++counts.emitted;
    }
    sink.counts(counts);
}

struct PdbTypeIndex {
    index::CallRecordSink* calls;
    PdbTypeRecords tpi, ipi;

    PdbTypeIndex(const MsfMemoryReader& msf, index::Sink& sink)
        : calls(sink.calls()), tpi(msf, 2u, sink, calls != nullptr || sink.wants_vtable_points()),
          ipi(msf, 4u, sink, calls != nullptr) {}
};

struct PdbParameter {
    std::uint32_t type;
    std::string name;
    std::optional<std::uint32_t> home_slot{};
};

// Only follow types reachable from this signature. In particular, never walk a
// class's field list, and bound both depth and fan-out of nested callback types.
class PdbCallDecoder {
  public:
    using Status = TypeAccess::Status;

    explicit PdbCallDecoder(const PdbTypeRecords& tpi) : tpi_(tpi) {}

    [[nodiscard]] Status describe(index::TypeRef& type) {
        if (type.type_id && type.type_id < 0x1000u) {
            auto builtin = resolve_builtin_cv_type(type.type_id);
            if (builtin.byte_size && type.type_id < 0x800u)
                type.byte_size = builtin.byte_size;
            type.name = std::move(builtin.name);
            return type.name.starts_with("cv_builtin_") || type.type_id >= 0x800u
                       ? Status::Unsupported
                       : Status::Complete;
        }
        type.name = name(type.type_id, 0u);
        return work_.exhausted() ? Status::Limited : status_;
    }

    void variable(index::VariableRecord& record) {
        bool pointer = false;
        auto type = name(record.type_id, 0u, &pointer);
        if (status_ == Status::Complete && !work_.exhausted() && !type.empty()) {
            record.type_name = std::move(type);
            record.pointer = pointer;
        }
    }

    [[nodiscard]] Status read(std::uint32_t id, index::CallSignature& sig,
                              std::span<const PdbParameter> locals) {
        sig.type_id = std::format("tpi:{}", id);
        std::vector<std::uint8_t> scratch;
        for (std::size_t depth = 0; depth < kMaxTypeResolveDepth; ++depth) {
            const auto [kind, data] = tpi_.lookup(id, scratch);
            if (kind == kLfProcedure || kind == kLfMFunction) {
                procedure(sig, kind, data, depth, locals);
                if (sig.parameter_count && sig.parameters.size() != *sig.parameter_count) {
                    sig.parameter_count.reset();
                    sig.parameters.clear();
                }
                return work_.exhausted() ? Status::Limited : status_;
            }
            if (kind != kLfPointer && kind != kLfModifier)
                return Status::Unsupported;
            if (data.size() < (kind == kLfPointer ? 8u : 6u))
                return Status::Malformed;
            sig.pointer = sig.pointer || kind == kLfPointer;
            id = load_u32_le(data, 0u);
        }
        return Status::Limited;
    }

  private:
    const PdbTypeRecords& tpi_;
    detail::ParseBudget work_{kIndexSignatureBytes};
    Status status_{Status::Complete};

    void loss(Status reason) { status_ = std::max(status_, reason); }

    void parameter_names(index::CallSignature& sig, std::span<const PdbParameter> locals,
                         std::span<const std::uint8_t> args, std::uint32_t object) const {
        if (locals.empty() || sig.pointer)
            return;
        const bool homes = locals.front().home_slot.has_value();
        if (homes && (sig.convention != "__cdecl" || sig.variadic ||
                      (object && locals.front().name != "this")))
            return;
        auto remaining = kIndexSignatureBytes - work_.used();
        if (locals.front().name == "this") {
            if (!object || object != locals.front().type || remaining < locals.front().name.size())
                return;
            sig.object_name = locals.front().name;
            remaining -= sig.object_name.size();
            locals = locals.subspan(1u);
        }

        // S_LOCAL has no ordinal. Missing, extra or reordered records must not
        // shift names onto different LF_ARGLIST slots, even for repeated types.
        if (locals.size() != sig.parameters.size())
            return;
        std::size_t bytes = 0;
        for (std::size_t i = 0; i < locals.size(); ++i) {
            if (locals[i].type != load_u32_le(args, 4u + i * 4u))
                return;
            bytes += locals[i].name.size();
        }
        if (!bytes || bytes + locals.size() * sizeof(std::string) > remaining)
            return;
        sig.parameter_name_basis = homes ? "S_REGREL32:x64_home" : "S_LOCAL";
        sig.parameter_names.reserve(locals.size());
        for (const auto& param : locals)
            sig.parameter_names.push_back(param.name);
    }

    void procedure(index::CallSignature& sig, std::uint16_t kind,
                   std::span<const std::uint8_t> data, std::size_t depth,
                   std::span<const PdbParameter> locals = {}) {
        sig.member = kind == kLfMFunction;
        if (data.size() < (sig.member ? 24u : 12u)) {
            loss(Status::Malformed);
            return;
        }
        const auto convention = data[sig.member ? 12u : 4u];
        sig.convention = cv_calling_convention(convention);
        if (sig.convention.empty()) {
            sig.convention = std::format("cv_call_{:#x}", convention);
            loss(Status::Unsupported);
        }
        sig.return_type = name(load_u32_le(data, 0u), depth + 1u);
        if (sig.member) {
            sig.has_object = load_u32_le(data, 8u) != 0;
            const auto owner = load_u32_le(data, 4u);
            if (owner)
                sig.class_type_id = std::format("tpi:{}", owner);
            sig.class_name = name(owner, depth + 1u, nullptr, &sig.class_unique_name);
            if (!sig.class_unique_name.empty()) {
                std::vector<std::uint8_t> object;
                const auto ptr = tpi_.lookup(load_u32_le(data, 8u), object);
                if (ptr.kind == kLfPointer && ptr.data.size() >= 8u &&
                    ((load_u32_le(ptr.data, 4u) >> 5u) & 7u) == 0) {
                    auto id = load_u32_le(ptr.data, 0u);
                    if (id != owner) {
                        const auto mod = tpi_.lookup(id, object);
                        if (mod.kind == kLfModifier && mod.data.size() >= 6u)
                            id = load_u32_le(mod.data, 0u);
                    }
                    // Either record can be the forward reference of the class.
                    std::string pointee;
                    if (id != owner)
                        static_cast<void>(name(id, depth + 1u, nullptr, &pointee));
                    if (id == owner || pointee == sig.class_unique_name)
                        sig.receiver_adjustment =
                            static_cast<std::int32_t>(load_u32_le(data, 20u));
                    sig.implicit_receiver = sig.receiver_adjustment == 0;
                }
            }
        }

        // LF_MFUNCTION's implicit object has its own field, outside LF_ARGLIST.
        const auto declared = load_u16_le(data, sig.member ? 14u : 6u);
        const auto list = load_u32_le(data, sig.member ? 16u : 8u);
        std::vector<std::uint8_t> scratch;
        const auto args = tpi_.lookup(list, scratch);
        if (args.kind != kLfArgList) {
            loss(Status::Unsupported);
            return;
        }
        if (args.data.size() < 4u || load_u32_le(args.data, 0u) > (args.data.size() - 4u) / 4u) {
            loss(Status::Malformed);
            return;
        }
        const auto count = load_u32_le(args.data, 0u);
        sig.variadic = count && !load_u32_le(args.data, count * 4u);
        const auto fixed = count - (sig.variadic ? 1u : 0u);
        if (declared != count && declared != fixed) {
            loss(Status::Malformed);
            return;
        }
        sig.parameter_count = fixed;
        if (!work_.charge(32u * fixed + args.data.size()))
            return;
        sig.parameters.reserve(fixed);
        for (std::uint32_t i = 0; i < fixed; ++i) {
            const auto type = load_u32_le(args.data, 4u + i * 4u);
            if (!type) {
                sig.parameter_count.reset();
                sig.parameters.clear();
                loss(Status::Malformed);
                return;
            }
            auto text =
                name(type, depth + 1u, nullptr, nullptr, !i && !sig.member ? &sig : nullptr);
            if (status_ == Status::Limited || !work_.charge(text.size()))
                return;
            sig.parameters.push_back(std::move(text));
        }
        if (args.data.size() == 4u + count * 4u)
            parameter_names(sig, locals, args.data, sig.member ? load_u32_le(data, 8u) : 0u);
    }

    [[nodiscard]] std::string name(std::uint32_t id, std::size_t depth, bool* pointer = nullptr,
                                   std::string* class_unique_name = nullptr,
                                   index::CallSignature* first_arg = nullptr,
                                   index::CallSignature* pointee = nullptr) {
        if (status_ == Status::Limited || depth >= kMaxTypeResolveDepth || !work_.charge(16u)) {
            loss(Status::Limited);
            return {};
        }
        if (!id) {
            loss(Status::Unsupported);
            return {};
        }
        if (id < 0x1000u) {
            auto builtin = resolve_builtin_cv_type(id);
            if (pointer)
                *pointer = (id >> 8u) != 0;
            if (builtin.name.starts_with("cv_builtin_"))
                loss(Status::Unsupported);
            return std::move(builtin.name);
        }

        std::vector<std::uint8_t> scratch;
        const auto [kind, data] = tpi_.lookup(id, scratch);
        if (!work_.charge(data.size()))
            return {};
        switch (kind) {
        case kLfModifier:
            if (data.size() >= 6u) {
                const auto flags = load_u16_le(data, 4u);
                std::string qualifiers;
                if (flags & 1u)
                    qualifiers += "const ";
                if (flags & 2u)
                    qualifiers += "volatile ";
                return qualifiers + name(load_u32_le(data, 0u), depth + 1u, pointer,
                                         class_unique_name, first_arg, pointee);
            }
            break;
        case kLfPointer:
            if (data.size() >= 8u) {
                const auto mode = (load_u32_le(data, 4u) >> 5u) & 7u;
                if (pointer) {
                    if (mode != 0u && mode != 1u && mode != 4u)
                        loss(Status::Unsupported);
                    *pointer = mode == 0u;
                }
                const auto* suffix = mode == 1u ? "&" : mode == 4u ? "&&" : "*";
                return name(load_u32_le(data, 0u), depth + 1u, nullptr, nullptr, nullptr,
                            mode == 0u || mode == 1u || mode == 4u ? first_arg : nullptr) +
                       suffix;
            }
            break;
        case kLfArray: {
            std::size_t pos = 8u;
            if (read_cv_numeric(data, pos) && read_cstr(data, pos))
                return name(load_u32_le(data, 0u), depth + 1u) + "[]";
            break;
        }
        case kLfClass:
        case kLfStructure:
        case kLfInterface:
        case kLfUnion: {
            auto hdr = TpiTable::parse_aggregate_header(
                kind, data, pointee ? &pointee->first_pointee_unique_name : class_unique_name);
            if (hdr && !hdr->name.empty()) {
                if (pointee) {
                    pointee->first_pointee_type_id = std::format("tpi:{}", id);
                    pointee->first_pointee_name = hdr->name;
                }
                return std::move(hdr->name);
            }
            break;
        }
        case kLfEnum: {
            auto hdr = TpiTable::parse_enum_header(data);
            if (hdr && !hdr->name.empty())
                return std::move(hdr->name);
            break;
        }
        case kLfProcedure:
        case kLfMFunction: {
            index::CallSignature nested;
            procedure(nested, kind, data, depth);
            if (!nested.parameter_count || nested.parameters.size() != *nested.parameter_count)
                return std::format("tpi:{}", id);
            auto text = nested.return_type + "(";
            for (std::size_t i = 0; i < nested.parameters.size(); ++i) {
                if (i)
                    text += ", ";
                text += nested.parameters[i];
            }
            if (nested.variadic)
                text += nested.parameters.empty() ? "..." : ", ...";
            return text + ")";
        }
        default:
            loss(Status::Unsupported);
            return std::format("tpi:{}", id);
        }
        loss(Status::Malformed);
        return std::format("tpi:{}", id);
    }
};

struct PdbExtent {
    std::uint32_t start, limit; // Half-open offsets relative to the physical PROC.
};

struct PdbOwner {
    std::uint32_t record, end;
    std::uint64_t base;
    PdbExtent first;
    std::vector<PdbExtent> more;
    std::uint32_t inlinee{};

    [[nodiscard]] std::size_t size() const { return 1u + more.size(); }

    [[nodiscard]] const PdbExtent& extent(std::size_t n) const { return n ? more[n - 1u] : first; }

    [[nodiscard]] std::string locator(const PdbScope& scope, std::size_t n) const {
        if (more.empty())
            return scope.at(record);
        return std::format("{}:range:{}", scope.at(record), n);
    }

    [[nodiscard]] std::optional<std::size_t> containing(std::uint64_t start,
                                                        std::uint64_t limit) const {
        if (first.start <= start && limit <= first.limit)
            return 0u;
        const auto next = std::ranges::upper_bound(more, start, {}, &PdbExtent::start);
        if (next == more.begin() || (next - 1)->limit < limit)
            return {};
        return static_cast<std::size_t>(next - more.begin());
    }

    void cover(std::uint32_t start, std::uint32_t limit) {
        // Consecutive line rows are one physical instance. Never bridge a hole.
        auto& last = more.empty() ? first : more.back();
        if (!last.limit)
            last = {start, limit};
        else if (start <= last.limit)
            last.limit = std::max(last.limit, limit);
        else
            more.push_back({start, limit});
    }
};

enum class InlineProgram { Complete, Malformed, Unsupported, Separated, Incomplete };

struct InlineLine {
    std::optional<std::uint32_t> file;
    std::int64_t delta{}, end_column{};
    std::uint32_t column{}, end_delta{}, start{}, limit{};
};

[[nodiscard]] InlineProgram inline_extents(std::span<const std::uint8_t> annotations,
                                           PdbOwner& owner,
                                           std::vector<InlineLine>* lines = nullptr) {
    std::size_t cursor = 0u;
    const auto operand = [&]() -> std::optional<std::uint32_t> {
        if (cursor == annotations.size())
            return {};
        std::uint32_t value = annotations[cursor++];
        if (value < 0x80u)
            return value;
        if (value >= 0xe0u)
            return {};
        const auto extra = value < 0xc0u ? 1u : 3u;
        if (extra > annotations.size() - cursor)
            return {};
        value &= extra == 1u ? 0x3fu : 0x1fu;
        for (auto n = extra; n != 0u; --n)
            value = (value << 8u) | annotations[cursor++];
        return value;
    };
    std::uint32_t offset = 0u;
    bool open = false;
    std::uint32_t range_kind = 1u;
    InlineLine state, pending;
    const auto signed_delta = [](std::uint32_t encoded) {
        const auto magnitude = static_cast<std::int64_t>(encoded >> 1);
        return encoded & 1u ? -magnitude : magnitude;
    };
    const auto cover = [&](std::uint32_t limit) {
        owner.cover(offset, limit);
        if (lines) {
            pending.start = offset;
            pending.limit = limit;
            lines->push_back(pending);
        }
    };
    constexpr auto maximum = std::numeric_limits<std::uint32_t>::max();
    while (cursor < annotations.size()) {
        if (!annotations[cursor]) {
            if (!std::ranges::all_of(annotations.subspan(cursor), [](auto b) { return !b; }))
                return InlineProgram::Malformed;
            break;
        }
        const auto op = operand();
        if (!op || !*op)
            return InlineProgram::Malformed;
        if (*op > 13u)
            return InlineProgram::Unsupported;
        const auto arg = operand();
        if (!arg)
            return InlineProgram::Malformed;
        switch (*op) {
        case 1u: // CodeOffset sets the initial cursor but does not emit a line.
            if (open || offset || owner.first.limit)
                return InlineProgram::Unsupported;
            offset = *arg;
            break;
        case 2u: // ChangeCodeOffsetBase is a separated-code chunk index, not an RVA.
            if (*arg)
                return InlineProgram::Separated;
            break;
        case 3u:    // ChangeCodeOffset
        case 11u:   // ChangeCodeOffsetAndLineOffset
        case 12u: { // ChangeCodeLengthAndCodeOffset: length, then offset delta.
            const auto delta =
                *op == 12u ? operand() : std::optional{*op == 11u ? *arg & 15u : *arg};
            if (!delta || *delta > maximum - offset)
                return InlineProgram::Malformed;
            // An open line defaults to the next line's start. A combined length
            // describes the new row without advancing the delta base past it.
            if (open && *delta)
                cover(offset + *delta);
            offset += *delta;
            if (*op == 11u)
                state.delta += signed_delta(*arg >> 4);
            pending = state;
            open = *op != 12u;
            if (!open) {
                if (!*arg || *arg > maximum - offset)
                    return InlineProgram::Malformed;
                cover(offset + *arg);
            }
            break;
        }
        case 4u: // ChangeCodeLength ends the current row and advances the delta base.
            if (!*arg || *arg > maximum - offset || (!open && owner.first.limit))
                return InlineProgram::Malformed;
            if (!open)
                pending = state;
            cover(offset + *arg);
            offset += *arg;
            open = false;
            break;
        case 5u:
            state.file = *arg;
            break;
        case 6u:
            state.delta += signed_delta(*arg);
            break;
        case 7u:
            state.end_delta = *arg;
            break;
        case 8u: // Do not infer a statement length from an expression row, or vice versa.
            if (*arg > 1u || (open && range_kind != *arg))
                return InlineProgram::Unsupported;
            range_kind = *arg;
            break;
        case 9u:
            state.column = *arg;
            break;
        case 10u:
            state.end_column += signed_delta(*arg);
            break;
        case 13u:
            state.end_column = *arg;
            break;
        }
    }
    return !open && owner.first.limit ? InlineProgram::Complete : InlineProgram::Incomplete;
}

struct PdbAddressMap {
    const SectionRvaTranslator& translator;
    const IBinaryImage& image;
    bool omap;

    [[nodiscard]] std::optional<std::uint64_t> range(std::uint16_t segment, std::uint32_t offset,
                                                     std::uint32_t size) const {
        // Point translation cannot establish that an entire range survived OMAP folding.
        if (omap || !segment || segment > image.sections().size())
            return {};
        const auto rva = translator.to_rva(segment, offset);
        if (!rva || !*rva || *rva > 0xffff'ffffu || size > 0x1'0000'0000ull - *rva)
            return {};
        const auto& section = image.sections()[segment - 1u];
        const auto base = section.virtual_address >= image.image_base()
                              ? section.virtual_address - image.image_base()
                              : section.virtual_address;
        const auto length = std::max(section.virtual_size, section.file_size);
        if (*rva < base || *rva - base >= length || size > length - (*rva - base))
            return {};
        if (const auto* pe = image.pe_header();
            pe && pe->size_of_image &&
            (*rva >= pe->size_of_image || size > pe->size_of_image - *rva))
            return {};
        return rva;
    }
};

// Incremental links can describe the entire ILT in the publics stream instead
// of emitting S_TRAMPOLINE records. Its target offsets use the PSI section map,
// not PE RVAs. Only the small section directory needs to stay resident.
void visit_public_thunks(const PdbScope& scope, MsfSlice psi, const PdbAddressMap& addresses,
                         index::CallRecordSink& calls) {
    auto counts = scope.counts("pdb.ilt", "Publics stream NumThunks");
    const auto invalid = [&](std::size_t off) {
        ++counts.malformed;
        scope.gap(counts.family, off, "invalid-ilt-map",
                  "Complete PSI thunk table and ordered section map");
        scope.sink.counts(counts);
    };
    if (psi.size() < 28u)
        return invalid(0u);
    const auto count = load_u32_le(psi, 8u);
    counts.expected = count;
    if (!count)
        return scope.sink.counts(counts);
    const auto width = load_u32_le(psi, 12u);
    const auto segment = load_u16_le(psi, 16u);
    const auto offset = load_u32_le(psi, 20u);
    const auto sections = load_u32_le(psi, 24u);
    const auto hashes = load_u32_le(psi, 0u);
    const auto address_bytes = load_u32_le(psi, 4u);
    const auto map = 28ull + hashes + address_bytes;
    const auto table_size = static_cast<std::uint64_t>(count) * width;
    if (!width || table_size > 0xffff'ffffu || !sections || sections > 0xffffu || hashes % 4u ||
        address_bytes % 4u || map + 4ull * count + 8ull * sections != psi.size())
        return invalid(8u);
    if (addresses.omap) {
        counts.unsupported = count;
        scope.gap(counts.family, 16u, "omap-unmapped", "Range-aware OMAP translation");
        return scope.sink.counts(counts);
    }
    const auto table = addresses.range(segment, offset, static_cast<std::uint32_t>(table_size));
    if (!table)
        return invalid(16u);

    struct SectionBase {
        std::uint32_t base;
        std::uint16_t section;
    };
    std::vector<SectionBase> bases;
    bases.reserve(sections);
    const auto start = static_cast<std::size_t>(map);
    for (std::uint32_t i = 0; i < sections; ++i) {
        const auto pos = start + 4u * count + 8u * i;
        const auto base = load_u32_le(psi, pos);
        if (i && base <= bases.back().base)
            return invalid(pos);
        bases.push_back({base, load_u16_le(psi, pos + 4u)});
    }

    index::DebugThunk thunk;
    thunk.kind = "incremental";
    thunk.unit = scope.unit;
    thunk.size = width;
    for (std::uint32_t i = 0; i < count; ++i) {
        ++counts.read;
        const auto pos = start + 4u * i;
        thunk.start = *table + i * width;
        const auto value = load_u32_le(psi, pos);
        auto section = std::ranges::upper_bound(bases, value, {}, &SectionBase::base);
        thunk.target.reset();
        if (value && section != bases.begin()) {
            --section;
            thunk.target = addresses.range(section->section, value - section->base, 1u);
        }
        if (!thunk.target) {
            ++counts.skipped;
            scope.gap(counts.family, pos, "unmapped-ilt-target",
                      "Nonzero PSI target mapped into a known image section", thunk.start,
                      thunk.start + width);
            continue;
        }
        thunk.locator = scope.at(pos);
        calls.thunk(thunk);
        ++counts.emitted;
    }
    scope.sink.counts(counts);
}

class PdbC13 {
    using Bytes = MsfSlice;
    struct Fragment {
        std::uint32_t offset{}, owner{};
    };

    const PdbScope& scope_;
    std::size_t base_;
    Bytes bytes_, checksums_, names_;
    bool files_limited_{}, inlinees_limited_{}, fragments_limited_{}, names_limited_{};
    std::vector<std::uint32_t> files_, inlinees_;
    std::vector<Fragment> fragments_;
    index::Counts lines_;

    void malformed(std::size_t off, const char* code) {
        ++lines_.malformed;
        scope_.gap(lines_.family, base_ + off, code, "Complete C13 source line data");
    }

    [[nodiscard]] Bytes fragment(const Fragment& f) const {
        return bytes_.subspan(f.offset, load_u32_le(bytes_, f.offset - 4u));
    }

    [[nodiscard]] static std::uint64_t key(std::uint16_t segment, std::uint32_t off) {
        return (static_cast<std::uint64_t>(segment) << 32u) | off;
    }

    [[nodiscard]] std::uint64_t key_of(const Fragment& f) const {
        return key(load_u16_le(bytes_, f.offset + 4u), load_u32_le(bytes_, f.offset));
    }

    void checksums(Bytes data, std::size_t off) {
        if (!checksums_.empty()) {
            malformed(off, "duplicate-checksum-table");
            return;
        }
        checksums_ = data;
        for (std::size_t i = 0; i < data.size();) {
            if (data.size() - i < 6u || data[i + 4u] > data.size() - i - 6u) {
                malformed(off + i, "truncated-checksum");
                return;
            }
            if (!append_index_entry(files_, static_cast<std::uint32_t>(i))) {
                files_limited_ = true;
                scope_.resource(lines_.family, base_ + off + i, "Checksum directory over 32 MiB");
                break;
            }
            i += (6u + data[i + 4u] + 3u) & ~3u;
        }
    }

    void inlinees(Bytes data, std::size_t off) {
        if (inlinees_limited_)
            return;
        if (data.size() < 4u || load_u32_le(data, 0u) > 1u) {
            scope_.gap("pdb.inline", base_ + off, "invalid-inlinee-header",
                       "C13 inlinee signature");
            return;
        }
        const bool extended = load_u32_le(data, 0u) == 1u;
        std::size_t i = 4u;
        while (i < data.size()) {
            const auto fixed = extended ? 16u : 12u;
            if (data.size() - i < fixed)
                break;
            const auto extra = extended ? load_u32_le(data, i + 12u) : 0u;
            if (extra > (data.size() - i - fixed) / 4u)
                break;
            if (!append_index_entry(inlinees_, static_cast<std::uint32_t>(off + i))) {
                inlinees_limited_ = true;
                scope_.resource("pdb.inline", base_ + off + i, "Inlinee directory over 32 MiB");
                return;
            }
            i += fixed + extra * 4u;
        }
        if (i != data.size()) {
            scope_.gap("pdb.inline", base_ + off + i, "truncated-inlinee", "C13 inlinee source");
        }
    }

    [[nodiscard]] PdbSource source(std::uint32_t file, std::string& path,
                                   std::string& digest) const {
        if ((files_limited_ && file > files_.back()) || names_limited_)
            return PdbSource::Resource;
        if (!std::ranges::binary_search(files_, file))
            return PdbSource::Invalid;
        std::size_t offset = load_u32_le(checksums_, file);
        const auto resolved = index_path(names_, offset, path);
        if (resolved != PdbSource::Found)
            return resolved;
        if (path.empty())
            return PdbSource::Invalid;
        const auto length = checksums_[file + 4u];
        const auto kind = checksums_[file + 5u];
        if (kind == 0u && !length)
            return PdbSource::Found;
        if (kind == 1u && length == 16u)
            digest = "md5:";
        else if (kind == 2u && length == 20u)
            digest = "sha1:";
        else if (kind == 3u && length == 32u)
            digest = "sha256:";
        else
            return PdbSource::Found; // Unknown or malformed checksum, not an unknown file.
        constexpr std::string_view hex = "0123456789abcdef";
        for (std::uint32_t i = 0; i < length; ++i) {
            const auto byte = checksums_[file + 6u + i];
            digest.push_back(hex[byte >> 4u]);
            digest.push_back(hex[byte & 0xfu]);
        }
        return PdbSource::Found;
    }

    [[nodiscard]] static bool marker(std::uint32_t line) {
        return !line || line == 0x00fe'efeeu || line == 0x00f0'0f00u;
    }

    // Check block framing before using either the line array or the trailing column array.
    [[nodiscard]] static bool valid_block(Bytes block, bool columns) {
        if (block.size() < 12u)
            return false;
        const auto size = load_u32_le(block, 8u);
        return size >= 12u && size <= block.size() &&
               load_u32_le(block, 4u) <= (size - 12u) / (columns ? 12u : 8u);
    }

    void rows(const Fragment& f, const PdbAddressMap& addresses) {
        const auto data = fragment(f);
        const auto size = load_u32_le(data, 8u);
        const auto flags = load_u16_le(data, 6u);
        const bool columns = (flags & kCvLinesHaveColumns) != 0u;
        const auto rva = addresses.range(load_u16_le(data, 4u), load_u32_le(data, 0u), size);
        // A single sorted block needs only lookahead. For interleaved file blocks
        // retain just this contribution's deltas, never the expanded line records.
        std::vector<std::uint32_t> boundaries;
        bool ordered = true;
        bool limited = false;
        std::size_t end = 12u;
        while (end < data.size()) {
            const auto block = data.subspan(end);
            if (block.size() < 12u)
                lines_.expected.reset();
            else if (lines_.expected)
                *lines_.expected += load_u32_le(block, 4u);
            if (!valid_block(block, columns)) {
                malformed(f.offset + end, "invalid-line-block");
                break;
            }
            const auto count = load_u32_le(block, 4u);
            if (!rva || flags > 1u) {
                lines_.read += count;
                if (addresses.omap || flags > 1u)
                    lines_.unsupported += count;
                else
                    lines_.malformed += count;
            } else {
                ordered = ordered && block.size() == load_u32_le(block, 8u);
                for (std::uint32_t i = 1u; ordered && i < count; ++i) {
                    ordered = load_u32_le(block, 12u + i * 8u) >= load_u32_le(block, 4u + i * 8u);
                }
                if (!ordered && !limited) {
                    for (std::uint32_t i = 0u; i < count; ++i) {
                        const auto delta = load_u32_le(block, 12u + i * 8u);
                        if (delta < size && !append_index_entry(boundaries, delta)) {
                            limited = true;
                            scope_.resource(
                                lines_.family, base_ + f.offset,
                                "Line boundaries over 32 MiB; end addresses unavailable");
                            break;
                        }
                    }
                }
            }
            end += load_u32_le(block, 8u);
        }
        if (!rva || flags > 1u) {
            scope_.gap(lines_.family, base_ + f.offset,
                       addresses.omap
                           ? "omap-unmapped"
                           : (flags > 1u ? "unsupported-line-flags" : "invalid-line-rva"),
                       "Known C13 format and contiguous image range");
            return;
        }
        if (!limited)
            std::ranges::sort(boundaries);
        for (std::size_t pos = 12u; pos < end;) {
            const auto block = data.subspan(pos);
            const auto block_offset = base_ + f.offset + pos;
            pos += load_u32_le(block, 8u);
            const auto file = load_u32_le(block, 0u);
            const auto count = load_u32_le(block, 4u);
            lines_.read += count;
            index::Line line;
            line.unit = scope_.unit;
            if (f.owner && f.owner != kNilStreamSize)
                line.function = scope_.at(f.owner);
            const auto resolved = source(file, line.source, line.source_digest);
            if (resolved != PdbSource::Found) {
                if (resolved == PdbSource::Resource) {
                    lines_.unsupported += count;
                    scope_.resource(lines_.family, block_offset,
                                    "Available source directory and path up to 64 KiB");
                } else {
                    lines_.malformed += count;
                    scope_.gap(lines_.family, block_offset, "missing-line-source",
                               "Valid C13 file checksum and /names entry", *rva, *rva + size);
                }
                continue;
            }
            if (line.source_digest.empty() && (checksums_[file + 4u] || checksums_[file + 5u])) {
                scope_.gap(lines_.family, block_offset, "unknown-checksum",
                           "MD5, SHA1 or SHA256 digest");
            }
            std::uint32_t lookahead = 0u;
            for (std::uint32_t i = 0u; i < count; ++i) {
                const auto off = 12u + i * 8u;
                const auto delta = load_u32_le(block, off);
                const auto packed = load_u32_le(block, off + 4u);
                line.line = packed & 0x00ff'ffffu;
                if (marker(line.line)) {
                    ++lines_.skipped;
                    scope_.gap(lines_.family, block_offset + off, "line-marker",
                               "Nonsynthetic line number");
                    continue;
                }
                if (delta >= size) {
                    malformed(block_offset - base_ + off, "invalid-line-offset");
                    continue;
                }
                line.locator = scope_.at(block_offset + off);
                line.start = *rva + delta;
                line.end.reset();
                if (ordered) {
                    while (lookahead < count && load_u32_le(block, 12u + lookahead * 8u) <= delta) {
                        ++lookahead;
                    }
                    const auto next =
                        lookahead == count ? size : load_u32_le(block, 12u + lookahead * 8u);
                    line.end = *rva + std::min(next, size);
                } else if (!limited && end == data.size()) {
                    const auto next = std::ranges::upper_bound(boundaries, delta);
                    line.end = *rva + (next == boundaries.end() ? size : *next);
                }
                line.end_line = line.line + ((packed >> 24u) & 0x7fu);
                if (columns) {
                    const auto column = 12u + count * 8u + i * 4u;
                    line.column = load_u16_le(block, column);
                    line.end_column = load_u16_le(block, column + 2u);
                }
                scope_.sink.line(line);
                ++lines_.emitted;
            }
        }
    }

  public:
    PdbC13(const PdbScope& scope, std::size_t base, Bytes bytes, Bytes names, bool names_limited)
        : scope_(scope), base_(base), bytes_(bytes), names_(names), names_limited_(names_limited),
          lines_(scope.counts("pdb.line", "C13 DEBUG_S_LINES block nLines")) {
        lines_.expected = 0u;
        for (std::size_t pos = 0u; pos < bytes.size();) {
            const auto tail = bytes.subspan(pos);
            if (tail.size() < 8u && tail.zero())
                break;
            if (tail.size() < 8u || load_u32_le(tail, 4u) > tail.size() - 8u) {
                malformed(pos, "truncated-c13-subsection");
                lines_.expected.reset();
                break;
            }
            const auto kind = load_u32_le(tail, 0u);
            const auto data = tail.subspan(8u, load_u32_le(tail, 4u));
            const auto off = pos + 8u;
            pos = bytes.align4(off + data.size());
            if (kind == kDebugSFileChksms)
                checksums(data, off);
            else if (kind == kDebugSInlineeLines)
                inlinees(data, off);
            else if (kind == kDebugSLines) {
                if (data.size() < 12u) {
                    malformed(off, "truncated-line-fragment");
                    lines_.expected.reset();
                } else if (!fragments_limited_ &&
                           !append_index_entry(fragments_,
                                               Fragment{static_cast<std::uint32_t>(off), 0u})) {
                    fragments_limited_ = true;
                    scope_.resource(
                        lines_.family, base_ + off,
                        "Contribution directory over 32 MiB; procedure association unavailable");
                    fragments_.clear();
                }
            }
        }
        std::ranges::sort(fragments_, {}, [this](const auto& f) { return key_of(f); });
        std::ranges::sort(inlinees_, {}, [this](auto off) { return load_u32_le(bytes_, off); });
    }

    void inline_source(std::uint32_t id, index::Function& fn) const {
        if (inlinees_limited_)
            return;
        const auto it = std::ranges::lower_bound(
            inlinees_, id, {}, [this](auto off) { return load_u32_le(bytes_, off); });
        if (it == inlinees_.end() || load_u32_le(bytes_, *it) != id)
            return;
        if (it + 1 != inlinees_.end() && load_u32_le(bytes_, *(it + 1)) == id)
            return;
        const auto line = load_u32_le(bytes_, *it + 8u);
        if (!marker(line) && source(load_u32_le(bytes_, *it + 4u), fn.source, fn.source_digest) ==
                                 PdbSource::Found) {
            fn.line = line;
        }
    }

    void inline_lines(const PdbOwner& owner, const index::Function& fn,
                      std::span<const InlineLine> rows) const {
        if (!fn.line)
            return;
        for (std::size_t n = 0; n < rows.size(); ++n) {
            const auto& row = rows[n];
            const auto range = owner.containing(row.start, row.limit);
            const auto number = fn.line + row.delta;
            index::Line line;
            line.start = owner.base + row.start;
            line.end = owner.base + row.limit;
            if (!range || number <= 0 || !std::in_range<std::uint32_t>(number + row.end_delta) ||
                !std::in_range<std::uint32_t>(row.end_column) ||
                (row.file &&
                 source(*row.file, line.source, line.source_digest) != PdbSource::Found)) {
                scope_.gap("pdb.inline", owner.record, "invalid-inline-position",
                           "Valid file, line and column in an inline extent", line.start, line.end);
                continue;
            }
            if (!row.file) {
                line.source = fn.source;
                line.source_digest = fn.source_digest;
            }
            line.function = owner.locator(scope_, *range);
            line.unit = scope_.unit;
            line.locator = std::format("{}:line:{}", fn.inline_copy, n);
            line.line = static_cast<std::uint32_t>(number);
            line.end_line = line.line + row.end_delta;
            line.column = row.column;
            line.end_column = static_cast<std::uint32_t>(row.end_column);
            scope_.sink.line(line);
        }
    }

    void procedure(std::uint16_t segment, std::uint32_t offset, std::uint32_t record,
                   index::Function& fn) {
        const auto address = key(segment, offset);
        const auto it = std::ranges::lower_bound(fragments_, address, {},
                                                 [this](const auto& f) { return key_of(f); });
        if (it == fragments_.end() || key_of(*it) != address)
            return;
        if (it + 1 != fragments_.end() && key_of(*(it + 1)) == address)
            return;
        const auto data = fragment(*it);
        const auto size = load_u32_le(data, 8u);
        if (!size || size > fn.size || load_u16_le(data, 6u) > 1u)
            return;
        it->owner = it->owner ? kNilStreamSize : record;
        const auto block = data.subspan(12u);
        const bool columns = load_u16_le(data, 6u) != 0u;
        if (!valid_block(block, columns) || !load_u32_le(block, 4u) || load_u32_le(block, 12u))
            return;
        const auto line = load_u32_le(block, 16u) & 0x00ff'ffffu;
        if (marker(line) ||
            source(load_u32_le(block, 0u), fn.source, fn.source_digest) != PdbSource::Found)
            return;
        fn.line = line;
        if (columns)
            fn.column = load_u16_le(block, 12u + load_u32_le(block, 4u) * 8u);
    }

    void emit(const PdbAddressMap& addresses) {
        // With too many contributions to retain an attribution directory, rescan the
        // physical headers and retain every line without inventing a function link.
        if (fragments_limited_) {
            for (std::size_t pos = 0u; pos < bytes_.size();) {
                const auto tail = bytes_.subspan(pos);
                if (tail.size() < 8u || load_u32_le(tail, 4u) > tail.size() - 8u)
                    break;
                const auto size = load_u32_le(tail, 4u);
                if (load_u32_le(tail, 0u) == kDebugSLines && size >= 12u) {
                    rows({static_cast<std::uint32_t>(pos + 8u), 0u}, addresses);
                }
                pos = bytes_.align4(pos + 8u + size);
            }
        }
        for (const auto& f : fragments_) {
            if (!f.owner || f.owner == kNilStreamSize) {
                scope_.gap(lines_.family, base_ + f.offset,
                           f.owner ? "ambiguous-procedure" : "no-matching-procedure",
                           "Unique procedure for this C13 contribution");
            }
            rows(f, addresses);
        }
        scope_.sink.counts(lines_);
    }
};

class PdbCallVisitor {
    using Bytes = std::span<const std::uint8_t>;

    const PdbScope& scope_;
    const PdbAddressMap& addresses_;
    const PdbTypeIndex& types_;
    index::Counts functions_, signatures_, sites_, callers_, callees_, thunks_;

    bool signature(std::uint32_t off, std::uint64_t start, std::uint64_t size, std::uint32_t id,
                   index::CallSignature& result, std::span<const PdbParameter> locals = {}) {
        ++signatures_.read;
        const auto end = size ? std::optional{start + size} : std::nullopt;
        if (!id) {
            ++signatures_.skipped;
            scope_.gap(signatures_.family, off, "missing-call-type",
                       "CodeView procedure type or IPI function ID with a type", start, end);
            return false;
        }
        switch (PdbCallDecoder(types_.tpi).read(id, result, locals)) {
        case PdbCallDecoder::Status::Complete:
            ++signatures_.emitted;
            return true;
        case PdbCallDecoder::Status::Unsupported:
            ++signatures_.unsupported;
            scope_.gap(signatures_.family, off, "unresolved-call-type",
                       "Supported TPI callable, convention and argument types", start, end);
            break;
        case PdbCallDecoder::Status::Malformed:
            ++signatures_.malformed;
            scope_.gap(signatures_.family, off, "invalid-call-type",
                       "Complete CodeView type records and consistent argument list", start, end);
            break;
        case PdbCallDecoder::Status::Limited:
            ++signatures_.unsupported;
            scope_.gap(signatures_.family, off, "resource-limit",
                       "Acyclic callable types within signature expansion budget", start, end);
            break;
        }
        return false;
    }

    [[nodiscard]] bool malformed(index::Counts& counts, std::uint32_t off, const char* code) {
        ++counts.malformed;
        scope_.gap(counts.family, off, code, "Complete CodeView record and valid image address");
        return false;
    }

    [[nodiscard]] bool call_site(std::uint32_t off, Bytes data, const PdbOwner* owner) {
        ++sites_.read;
        if (data.size() < 12u || load_u16_le(data, 6u))
            return malformed(sites_, off, "invalid-call-site");
        if (addresses_.omap) {
            ++sites_.unsupported;
            scope_.gap(sites_.family, off, "omap-unmapped", "OMAP call site translation");
            return false;
        }
        const auto rva = addresses_.range(load_u16_le(data, 4u), load_u32_le(data, 0u), 1u);
        if (!rva)
            return malformed(sites_, off, "invalid-call-site-rva");

        index::DebugCallSite site;
        site.locator = scope_.at(off);
        site.unit = scope_.unit;
        site.site = *rva;
        if (owner && *rva >= owner->base) {
            const auto offset = *rva - owner->base;
            if (const auto n = owner->containing(offset, offset + 1u))
                site.function = owner->locator(scope_, *n);
        }
        if (site.function.empty())
            scope_.gap(sites_.family, off, "missing-call-owner",
                       "Enclosing CodeView function scope covering the site", *rva, *rva + 1u);
        site.complete_signature = signature(off, *rva, 1u, load_u32_le(data, 8u), site.signature);
        types_.calls->call_site(site);
        ++sites_.emitted;
        return true;
    }

    [[nodiscard]] bool relations(std::uint32_t off, Bytes data, const PdbOwner* owner,
                                 bool callers) {
        auto& counts = callers ? callers_ : callees_;
        if (data.size() < 4u || data.size() % 4u)
            return malformed(counts, off, "invalid-function-list");
        const auto count = load_u32_le(data, 0u);
        const auto words = (data.size() - 4u) / 4u;
        if (count > words || words - count > count)
            return malformed(counts, off, "invalid-function-list");
        index::CompilerRelation relation;
        relation.unit = scope_.unit;
        relation.kind = callers ? "callers" : "callees";
        if (owner && owner->size() == 1u)
            relation.function = owner->locator(scope_, 0u);
        else if (owner && owner->inlinee)
            relation.owner_compiler_id = std::format("ipi:{}", owner->inlinee);
        else if (count)
            scope_.gap(counts.family, off, "missing-relation-owner",
                       "Enclosing procedure or inline definition; lists have no site address");
        for (std::uint32_t i = 0; i < count; ++i) {
            ++counts.read;
            const auto field = 4u + i * 4u;
            const auto id = load_u32_le(data, field);
            const auto entry = off + 4u + field;
            relation.locator = scope_.at(entry);
            relation.type_id = std::format("ipi:{}", id);
            relation.name = types_.ipi.function(id).name;
            if (relation.name.empty())
                scope_.gap(counts.family, entry, "missing-relation-name", "IPI function ID");
            // The parallel invocation array can be absent or shorter than the ID list.
            relation.invocations.reset();
            if (i < words - count)
                relation.invocations = load_u32_le(data, field + count * 4u);
            types_.calls->compiler_relation(relation);
            ++counts.emitted;
        }
        return true;
    }

    [[nodiscard]] bool thunk(std::uint32_t off, Bytes data, bool trampoline) {
        ++thunks_.read;
        if (data.size() < (trampoline ? 16u : 22u))
            return malformed(thunks_, off, "truncated-thunk");
        if (addresses_.omap) {
            ++thunks_.unsupported;
            scope_.gap(thunks_.family, off, "omap-unmapped", "Range-aware OMAP translation");
            return false;
        }
        const auto size = load_u16_le(data, trampoline ? 2u : 18u);
        const auto rva = addresses_.range(load_u16_le(data, trampoline ? 12u : 16u),
                                          load_u32_le(data, trampoline ? 4u : 12u), size);
        if (!rva)
            return malformed(thunks_, off, "invalid-thunk-rva");

        index::DebugThunk result;
        result.locator = scope_.at(off);
        result.unit = scope_.unit;
        result.start = *rva;
        result.size = size;
        if (trampoline) {
            const auto subtype = load_u16_le(data, 0u);
            if (subtype > 1u) {
                ++thunks_.unsupported;
                scope_.gap(thunks_.family, off, "unsupported-trampoline",
                           "Incremental or branch-island trampoline", *rva, *rva + size);
                return false;
            }
            result.kind = subtype ? "branch-island" : "incremental";
            result.target = addresses_.range(load_u16_le(data, 14u), load_u32_le(data, 8u), 1u);
            if (!result.target)
                scope_.gap(thunks_.family, off, "invalid-trampoline-target",
                           "Mapped trampoline target section and offset", *rva, *rva + size);
        } else {
            std::size_t pos = 21u;
            auto name = read_cstr(data, pos);
            if (!name)
                return malformed(thunks_, off, "invalid-thunk-name");
            result.name = std::move(*name);
            static constexpr std::array kinds{"standard", "adjustor",    "vcall",        "pcode",
                                              "load",     "incremental", "branch-island"};
            const auto ordinal = data[20u];
            if (ordinal < kinds.size()) {
                result.kind = kinds[ordinal];
            } else {
                result.kind = std::format("ordinal:{}", ordinal);
                scope_.gap(thunks_.family, off, "unsupported-thunk-kind", "Known THUNK_ORDINAL",
                           *rva, *rva + size);
            }
        }
        types_.calls->thunk(result);
        ++thunks_.emitted;
        return true;
    }

  public:
    PdbCallVisitor(const PdbScope& scope, const PdbAddressMap& addresses, const PdbTypeIndex& types)
        : scope_(scope), addresses_(addresses), types_(types),
          functions_(scope.counts("pdb.function_type", "Emitted PROC and inline instances")),
          signatures_(scope.counts("pdb.signature", "Function and call site signature decodes")),
          sites_(scope.counts("pdb.callsite", "CodeView S_CALLSITEINFO records")),
          callers_(scope.counts("pdb.callers", "CodeView S_CALLERS IPI entries")),
          callees_(scope.counts("pdb.callees", "CodeView S_CALLEES IPI entries")),
          thunks_(scope.counts("pdb.thunk", "CodeView S_THUNK32 and S_TRAMPOLINE records")) {}

    void function(const index::Function& fn, std::uint32_t off, std::uint32_t type,
                  std::span<const PdbParameter> locals,
                  std::optional<index::Win64Frame> frame = {}) {
        ++functions_.read;
        index::FunctionType result;
        if (signature(off, fn.start, fn.size, type, result.signature, locals) &&
            fn.kind == "standalone" && fn.size)
            result.complete_entry = fn.start;
        if (!type) {
            ++functions_.skipped;
            return;
        }
        result.locator = fn.locator + ":type";
        result.unit = fn.unit;
        result.function = fn.locator;
        result.frame = frame;
        types_.calls->function_type(result);
        ++functions_.emitted;
    }

    [[nodiscard]] bool symbol(std::uint32_t off, std::uint16_t kind, Bytes data,
                              const PdbOwner* owner) {
        if (kind == kSCallSiteInfo)
            return call_site(off, data, owner);
        if (kind == kSCallers || kind == kSCallees)
            return relations(off, data, owner, kind == kSCallers);
        return thunk(off, data, kind == kSTrampoline);
    }

    void finish() const {
        for (const auto* counts :
             {&functions_, &signatures_, &sites_, &callers_, &callees_, &thunks_})
            scope_.sink.counts(*counts);
    }
};

class PdbSymbolVisitor {
    using Bytes = std::span<const std::uint8_t>;

    const MsfMemoryReader& msf_;
    const PdbAddressMap& addresses_;
    const PdbTypeIndex& types_;
    const DbiModule& module_;
    PdbC13* c13_;
    PdbScope scope_;
    index::Counts procedures_, publics_, sites_, extents_, fragments_;
    std::vector<PdbOwner> owners_;
    std::size_t active_extents_{};
    std::uint32_t unresolved_inline_end_{};
    std::optional<PdbCallVisitor> calls_;
    struct Physical {
        std::uint32_t record;
        std::uint64_t start;
        std::string name, compiler_id;
    };
    std::optional<Physical> physical_;

    [[nodiscard]] static bool procedure(std::uint16_t kind) {
        return kind == kSGProc32 || kind == kSLProc32 || kind == kSGProc32Id ||
               kind == kSLProc32Id || kind == kSLProc32Dpc || kind == kSLProc32DpcId;
    }

    void malformed(index::Counts& counts, std::uint32_t off, const char* code) const {
        ++counts.malformed;
        scope_.gap(counts.family, off, code,
                   "Complete CodeView symbol record and valid image range");
    }

    [[nodiscard]] bool scope_end(std::uint32_t end, std::uint32_t next, bool site) const {
        if (end < next || end > module_.symbols || module_.symbols - end < 4u)
            return false;
        std::vector<std::uint8_t> scratch;
        const auto header = msf_.window(module_.stream, end, 4u, scratch);
        if (header.empty() || load_u16_le(header, 0u) != 2u)
            return false;
        const auto kind = load_u16_le(header, 2u);
        return site ? kind == kSInlineSiteEnd : (kind == kSEnd || kind == kSProcIdEnd);
    }

    // Look ahead once per validated scope, not once per disjoint inline extent.
    // Only the main walk counts records. Skip nested scopes by their checked ends.
    [[nodiscard]] std::vector<PdbParameter>
    parameters(const PdbOwner& owner, std::uint32_t pos,
               std::optional<index::Win64Frame>* layout = nullptr) const {
        std::vector<PdbParameter> result;
        std::vector<PdbParameter> homes;
        std::optional<std::uint32_t> frame;
        std::optional<std::uint32_t> first_local;
        bool saw_frame = false;
        const bool x64 = !owner.inlinee && addresses_.image.architecture() == Architecture::X86_64;
        std::vector<std::uint8_t> scratch;
        detail::ParseBudget work{kIndexSignatureBytes};
        while (pos < owner.end) {
            if (owner.end - pos < 4u)
                return {};
            const auto header = msf_.window(module_.stream, pos, 4u, scratch);
            const auto length = load_u16_le(header, 0u);
            const auto kind = load_u16_le(header, 2u);
            if (length < 2u || length + 2u > owner.end - pos || !work.charge(length + 2u))
                return {};
            const auto next = pos + length + 2u;
            const bool site = kind == kSInlineSite || kind == kSInlineSite2;
            if (site || kind == kSBlock32 || kind == kSSepCode || kind == kSThunk32) {
                if (length < 10u)
                    return {};
                const auto scope = msf_.window(module_.stream, pos + 4u, 8u, scratch);
                const auto end = load_u32_le(scope, 4u);
                if (load_u32_le(scope, 0u) != owner.record || end > owner.end - 4u ||
                    !scope_end(end, next, site))
                    return {};
                pos = end + 4u;
                continue;
            }
            if (procedure(kind) || kind == kSEnd || kind == kSProcIdEnd || kind == kSInlineSiteEnd)
                return {};
            if (x64 && kind == kSFrameProc) {
                const auto data = msf_.window(module_.stream, pos + 4u, length - 2u, scratch);
                if (data.size() < 26u || saw_frame)
                    return {};
                saw_frame = true;
                const auto flags = load_u32_le(data, 22u);
                if ((flags & 1u) == 0 && ((flags >> 16u) & 3u) == 1u)
                    frame = load_u32_le(data, 0u);
            } else if (kind == kSRegRel32 && frame && result.empty()) {
                // Unoptimized x64 often records only frame-relative symbols. Match
                // complete typed home slots above the return address, never locals.
                const auto data = msf_.window(module_.stream, pos + 4u, length - 2u, scratch);
                if (data.size() < 11u)
                    return {};
                const auto off = load_u32_le(data, 0u);
                if (load_u16_le(data, 8u) == 335u && off < *frame &&
                    (!first_local || off < *first_local))
                    first_local = off;
                if (load_u16_le(data, 8u) == 335u && off > *frame && off <= INT32_MAX) {
                    const auto delta = off - *frame;
                    if (delta % 8u || !work.charge(sizeof(PdbParameter)))
                        return {};
                    std::size_t cursor = 10u;
                    auto name = read_cstr(data, cursor);
                    if (!name || name->empty())
                        return {};
                    homes.push_back({load_u32_le(data, 4u), std::move(*name), delta / 8u - 1u});
                }
            } else if (kind == kSLocal) {
                const auto data = msf_.window(module_.stream, pos + 4u, length - 2u, scratch);
                if (data.size() < 7u)
                    return {};
                const auto flags = load_u16_le(data, 4u);
                if (flags & 1u) { // CV_LVARFLAGS.fIsParam
                    // A component, alias or return slot is not a source formal.
                    constexpr auto indirect = 0x10u | 0x40u | 0x80u;
                    if ((flags & indirect) || !work.charge(sizeof(PdbParameter)))
                        return {};
                    std::size_t cursor = 6u;
                    auto name = read_cstr(data, cursor);
                    if (!name || (*name == "this" && !result.empty()))
                        return {};
                    result.push_back({load_u32_le(data, 0u), std::move(*name)});
                }
            }
            pos = next;
        }
        if (layout && frame && pos == owner.end)
            *layout = index::Win64Frame{*frame, first_local};
        if (result.empty() && !homes.empty()) {
            std::ranges::sort(homes, {}, &PdbParameter::home_slot);
            for (std::size_t i = 0; i < homes.size(); ++i)
                if (homes[i].home_slot != i)
                    return {};
            return homes;
        }
        return result;
    }

    void compiland(auto& fn) const {
        fn.unit = scope_.unit;
        fn.object = module_.name;
        if (has_archive_library_extension(module_.object))
            fn.library = module_.object;
        else if (fn.object.empty())
            fn.object = module_.object;
    }

    void emit(index::Function& fn, std::string locator, index::Counts& counts) const {
        fn.locator = std::move(locator);
        compiland(fn);
        scope_.sink.function(fn);
        ++counts.emitted;
    }

    void site(std::uint32_t off, std::uint32_t next, std::uint16_t kind, Bytes data) {
        ++sites_.read;
        const auto header = kind == kSInlineSite ? 12u : 16u;
        if (data.size() < header) {
            malformed(sites_, off, "truncated-inline-site");
            return;
        }
        const auto parent = load_u32_le(data, 0u);
        const auto end = load_u32_le(data, 4u);
        const auto id = load_u32_le(data, 8u);
        if (off < unresolved_inline_end_ || owners_.empty() || end >= owners_.back().end ||
            owners_.back().end - end < 4u || !scope_end(end, next, true)) {
            ++sites_.unsupported;
            scope_.gap(sites_.family, off, "unresolved-inline-site",
                       "Direct CodeView parent and matching inline scope end");
            return;
        }
        // Until this site is published, its nested records cannot be attributed
        // to the outer scope merely because the site's ranges were unavailable.
        unresolved_inline_end_ = end;
        if (owners_.back().record != parent) {
            ++sites_.unsupported;
            scope_.gap(sites_.family, off, "unresolved-inline-site", "Direct CodeView parent");
            return;
        }
        if (owners_.size() >= kIndexScopeDepth) {
            ++sites_.unsupported;
            scope_.resource(sites_.family, off, "Inline scope depth over 1024 including procedure");
            return;
        }
        PdbOwner child{off, end, owners_.back().base, {}, {}, id};
        std::vector<InlineLine> positions;
        const auto program = inline_extents(data.subspan(header), child,
                                            scope_.sink.wants_line_spans() ? &positions : nullptr);
        if (program == InlineProgram::Malformed) {
            malformed(sites_, off, "invalid-inline-annotations");
            return;
        }
        if (program != InlineProgram::Complete) {
            ++sites_.unsupported;
            if (program == InlineProgram::Separated)
                scope_.gap(sites_.family, off, "separated-inline-base",
                           "Verified separated-code chunk mapping");
            else if (program == InlineProgram::Incomplete)
                scope_.gap(sites_.family, off, "incomplete-inline-annotations",
                           "Explicit end of the last inline range");
            else
                scope_.gap(sites_.family, off, "unsupported-inline-annotations",
                           "Supported CodeView binary annotation program");
            return;
        }
        extents_.read += child.size();
        if (child.more.capacity() > kIndexTableBytes / sizeof(PdbExtent) - active_extents_) {
            ++sites_.unsupported;
            extents_.unsupported += child.size();
            scope_.resource(sites_.family, off, "Active disjoint inline extents over 32 MiB");
            return;
        }
        // Validate the entire program before publishing any instance. In particular,
        // a child's range may not straddle disjoint instances of its lexical parent.
        const auto& enclosing = owners_.back();
        for (std::size_t i = 0; i < child.size(); ++i) {
            const auto range = child.extent(i);
            if (!enclosing.containing(range.start, range.limit)) {
                ++sites_.unsupported;
                extents_.unsupported += child.size();
                scope_.gap(sites_.family, off, "inline-outside-parent",
                           "Each annotation extent within one contiguous parent range");
                return;
            }
        }
        index::Function fn;
        fn.kind = "inline";
        fn.inline_copy = scope_.at(off);
        auto inlinee = types_.ipi.function(id);
        fn.name = std::move(inlinee.name);
        if (fn.name.empty()) {
            ++sites_.unsupported;
            extents_.unsupported += child.size();
            for (std::size_t i = 0; i < child.size(); ++i) {
                const auto range = child.extent(i);
                scope_.gap(sites_.family, off, "missing-inlinee", "IPI LF_FUNC_ID or LF_MFUNC_ID",
                           child.base + range.start, child.base + range.limit);
            }
            return;
        }
        fn.compiler_id = std::format("ipi:{}", id);
        if (c13_)
            c13_->inline_source(id, fn);
        std::vector<PdbParameter> locals;
        if (calls_ && inlinee.type)
            locals = parameters(child, next);
        for (std::size_t i = 0; i < child.size(); ++i) {
            const auto range = child.extent(i);
            fn.start = child.base + range.start;
            fn.size = range.limit - range.start;
            fn.parent = enclosing.locator(scope_, *enclosing.containing(range.start, range.limit));
            if (!fn.line)
                scope_.gap(sites_.family, off, "missing-inlinee-source", "C13 DEBUG_S_INLINEELINES",
                           fn.start, fn.start + fn.size);
            emit(fn, child.locator(scope_, i), extents_);
            if (calls_)
                calls_->function(fn, off, inlinee.type, locals);
        }
        if (c13_ && !positions.empty())
            c13_->inline_lines(child, fn, positions);
        ++sites_.emitted;
        active_extents_ += child.more.capacity();
        owners_.push_back(std::move(child));
        unresolved_inline_end_ = 0u;
    }

    void separated(std::uint32_t off, Bytes data) {
        ++fragments_.read;
        if (data.size() < 28u) {
            malformed(fragments_, off, "truncated-separated-code");
            return;
        }
        const auto parent = load_u32_le(data, 0u);
        const auto size = load_u32_le(data, 8u);
        const auto offset = load_u32_le(data, 16u);
        const auto segment = load_u16_le(data, 24u);
        const auto start = addresses_.range(segment, offset, size);
        const auto origin = addresses_.range(load_u16_le(data, 26u), load_u32_le(data, 20u), 0u);
        // SEPCODE describes both a lexical owner and an address. Do not attach
        // by proximity or by RVA alone (several folded procedures can share it).
        if (!physical_ || physical_->record != parent || origin != physical_->start || !size ||
            !start) {
            ++fragments_.unsupported;
            scope_.gap(fragments_.family, off, "unresolved-separated-code",
                       "Matching PROC parent record and address, and contiguous fragment range");
            return;
        }
        index::Function fn;
        fn.kind = "fragment";
        fn.parent = scope_.at(parent);
        fn.start = *start;
        fn.size = size;
        fn.name = physical_->name;
        fn.compiler_id = physical_->compiler_id;
        if (c13_)
            c13_->procedure(segment, offset, off, fn);
        emit(fn, scope_.at(off), fragments_);
    }

    void data_symbol(std::uint32_t off, std::uint16_t kind, Bytes data,
                     index::Counts& framing) const {
        // DATA32 has the same address fields as PUB32, but starts with a
        // type index, not flags. Its display name is not a class identity.
        std::size_t pos = 10u;
        auto name = read_cstr(data, pos);
        if (!name) {
            if (c13_ && scope_.sink.wants_vtable_points())
                malformed(framing, off, "invalid-data-name");
            else
                scope_.gap("data_variable", off, "invalid-data-name", "Terminated DATA32 name");
            return;
        }
        const bool table = name->ends_with("::`vftable'");
        if (table ? !c13_ || !scope_.sink.wants_vtable_points()
                  : !scope_.sink.wants_data_variables() || name->empty())
            return;
        const auto rva = addresses_.omap
                             ? std::nullopt
                             : addresses_.range(load_u16_le(data, 8u), load_u32_le(data, 4u), 0u);
        if (table) {
            if (addresses_.omap) {
                ++framing.unsupported;
                scope_.gap(framing.family, off, "omap-unmapped", "Range-aware OMAP translation");
                return;
            }
            if (!rva) {
                malformed(framing, off, "invalid-symbol-rva");
                return;
            }
            scope_.sink.vtable_point(*rva, std::move(*name), scope_.at(off));
            ++framing.emitted;
        } else {
            // A declaration can survive without an address. Its availability
            // must not affect the existing symbol/receiver completeness gates.
            index::PdbData variable;
            compiland(variable);
            variable.name = std::move(*name);
            variable.locator = scope_.at(off);
            variable.rva = rva;
            variable.type = load_u32_le(data, 0u);
            variable.global = kind == kSGData32;
            if (!owners_.empty()) {
                variable.procedure = scope_.at(owners_.front().record);
                if (off >= unresolved_inline_end_)
                    variable.scope = scope_.at(owners_.back().record);
            }
            scope_.sink.data_variable(variable);
        }
    }

    void symbol(std::uint32_t off, std::uint32_t next, std::uint16_t kind, Bytes data) {
        const bool pub = kind == kSPub32;
        auto& counts = pub ? publics_ : procedures_;
        ++counts.read;
        if (!pub) {
            owners_.clear();
            active_extents_ = 0;
            unresolved_inline_end_ = 0u;
            physical_.reset();
        }
        std::size_t name_pos = pub ? 10u : 35u;
        auto name = read_cstr(data, name_pos);
        if (!name || name->empty()) {
            malformed(counts, off, "invalid-symbol-name");
            return;
        }
        const bool data_public = pub && !(load_u32_le(data, 0u) & (kPubSymFlagFunction | 1u));
        if (data_public && scope_.sink.wants_vtable_points() && !name->starts_with("??_7") &&
            !name->starts_with("??_S") && !name->starts_with("??_8")) {
            ++counts.coalesced;
            return;
        }
        if (data_public && !scope_.sink.wants_vtable_points()) {
            ++counts.skipped;
            scope_.gap(counts.family, off, "noncode-public", "Code or function flag on S_PUB32");
            return;
        }
        const auto segment = load_u16_le(data, pub ? 8u : 32u);
        const auto offset = load_u32_le(data, pub ? 4u : 28u);
        const auto size = pub ? 0u : load_u32_le(data, 12u);
        if (addresses_.omap) {
            ++counts.unsupported;
            return;
        }
        const auto rva = addresses_.range(segment, offset, size);
        if (!rva) {
            malformed(counts, off, "invalid-symbol-rva");
            return;
        }
        if (data_public) {
            if (name->starts_with("??_8"))
                scope_.sink.vbtable(*rva, std::move(*name), scope_.at(off));
            else
                scope_.sink.vtable_point(*rva, std::move(*name), scope_.at(off));
            ++counts.coalesced;
            return;
        }
        index::Function fn;
        fn.name = std::move(*name);
        fn.start = *rva;
        fn.size = size;
        if (pub) {
            fn.kind = "public";
            fn.linkage = fn.name;
        } else {
            if (kind == kSGProc32Id || kind == kSLProc32Id || kind == kSLProc32DpcId) {
                const auto id = load_u32_le(data, 24u);
                if (id)
                    fn.compiler_id = std::format("ipi:{}", id);
            }
            if (c13_)
                c13_->procedure(segment, offset, off, fn);
            physical_ = Physical{off, *rva, fn.name, fn.compiler_id};
            const auto end = load_u32_le(data, 4u);
            if (scope_end(end, next, false))
                owners_.push_back({off, end, *rva, {0u, size}, {}});
        }
        emit(fn, scope_.at(off), counts);
        if (calls_ && !pub) {
            const auto id = load_u32_le(data, 24u);
            const auto type = fn.compiler_id.empty() ? id : types_.ipi.function(id).type;
            std::vector<PdbParameter> locals;
            std::optional<index::Win64Frame> frame;
            if (type && !owners_.empty() && owners_.back().record == off)
                locals = parameters(owners_.back(), next, &frame);
            calls_->function(fn, off, type, locals, frame);
        }
    }

  public:
    PdbSymbolVisitor(const MsfMemoryReader& msf, const PdbAddressMap& addresses,
                     const PdbTypeIndex& types, const DbiModule& module, PdbC13* c13,
                     index::Sink& sink)
        : msf_(msf), addresses_(addresses), types_(types), module_(module), c13_(c13),
          scope_(sink, module.stream),
          procedures_(scope_.counts("pdb.proc", "CodeView PROC records")),
          publics_(scope_.counts("pdb.public", sink.wants_vtable_points()
                                                   ? "CodeView S_PUB32; non-code publics counted "
                                                     "together, vftable points retained for RTTI"
                                                   : "CodeView S_PUB32 records")),
          sites_(scope_.counts("pdb.inline", "CodeView S_INLINESITE and S_INLINESITE2 records")),
          extents_(scope_.counts("pdb.inline_extent", "Disjoint decoded inline extents")),
          fragments_(scope_.counts("pdb.fragment", "CodeView S_SEPCODE records")) {
        if (types_.calls)
            calls_.emplace(scope_, addresses_, types_);
    }

    void walk() {
        std::vector<std::uint8_t> scratch;
        std::uint32_t cursor = c13_ ? 4u : 0u;
        auto framing = scope_.counts("pdb.symbol", "Framed CodeView symbol records");
        if (c13_ && module_.symbols) {
            const auto sig = msf_.window(module_.stream, 0u, 4u, scratch);
            if (module_.symbols < 4u || sig.empty() || load_u32_le(sig, 0u) != kCvSignatureC13) {
                scope_.gap("pdb.symbol", 0u, "invalid-cv-signature", "C13 module signature");
                cursor = module_.symbols;
                ++framing.malformed;
            }
        }
        while (cursor < module_.symbols) {
            const auto off = cursor;
            const auto left = module_.symbols - off;
            const auto header = msf_.window(module_.stream, off, std::min(left, 4u), scratch);
            const auto length = header.size() < 4u ? 0u : load_u16_le(header, 0u);
            if (length < 2u || length + 2u > left) {
                if (!length) {
                    while (cursor < module_.symbols) {
                        const auto chunk =
                            msf_.window(module_.stream, cursor,
                                        std::min(4096u, module_.symbols - cursor), scratch);
                        if (chunk.empty() || !std::ranges::all_of(chunk, [](auto b) { return !b; }))
                            break;
                        cursor += static_cast<std::uint32_t>(chunk.size());
                    }
                    if (cursor == module_.symbols)
                        break;
                }
                scope_.gap("pdb.symbol", off, "truncated-symbol-stream",
                           "Complete CodeView framing; remaining record counts unknown");
                ++framing.malformed;
                break;
            }
            ++framing.read;
            const auto kind = load_u16_le(header, 2u);
            cursor += length + 2u;
            while (!owners_.empty() && off >= owners_.back().end) {
                active_extents_ -= owners_.back().more.capacity();
                owners_.pop_back();
            }
            if (kind == kSPub32 || procedure(kind)) {
                symbol(off, cursor, kind,
                       msf_.window(module_.stream, off + 4u, length - 2u, scratch));
            } else if ((kind == kSLData32 || kind == kSGData32) &&
                       ((c13_ && scope_.sink.wants_vtable_points()) ||
                        scope_.sink.wants_data_variables())) {
                data_symbol(off, kind, msf_.window(module_.stream, off + 4u, length - 2u, scratch),
                            framing);
            } else if (kind == kSInlineSite || kind == kSInlineSite2) {
                site(off, cursor, kind,
                     msf_.window(module_.stream, off + 4u, length - 2u, scratch));
            } else if (kind == kSSepCode) {
                separated(off, msf_.window(module_.stream, off + 4u, length - 2u, scratch));
            } else if (calls_ && (kind == kSCallSiteInfo || kind == kSCallers ||
                                  kind == kSCallees || kind == kSThunk32 || kind == kSTrampoline)) {
                const auto data = msf_.window(module_.stream, off + 4u, length - 2u, scratch);
                const PdbOwner* owner = nullptr;
                if (off >= unresolved_inline_end_ && !owners_.empty() &&
                    cursor <= owners_.back().end)
                    owner = &owners_.back();
                if (calls_->symbol(off, kind, data, owner))
                    ++framing.emitted;
            } else if (kind == kSThunk32) {
                ++framing.unsupported;
                scope_.gap("pdb.symbol", off, "unsupported-code-fragment", "Thunk range decoder");
            }
        }
        framing.emitted +=
            procedures_.emitted + publics_.emitted + sites_.emitted + fragments_.emitted;
        scope_.sink.counts(framing);
        for (auto* counts : {&procedures_, &publics_, &sites_, &extents_, &fragments_}) {
            if (addresses_.omap && counts->unsupported) {
                scope_.gap(counts->family, 0u, "omap-unmapped", "Range-aware OMAP translation");
            }
            scope_.sink.counts(*counts);
        }
        if (calls_)
            calls_->finish();
    }
};

Result<SectionRvaTranslator> index_translator(const MsfMemoryReader& msf,
                                              const DbiLayout<MsfSlice>& layout,
                                              const IBinaryImage& image) {
    std::vector<std::uint64_t> sections;
    if (const auto id = layout.stream(5u); id && id != kInvalidStreamIndex16) {
        if (msf.stream_size(id) % 40u)
            return make_error("Invalid PDB section header stream length");
        const auto raw = msf.read_stream_prefix(id, 40u * 0xffffu);
        if (!raw)
            return std::unexpected(raw.error());
        auto parsed = SectionRvaTranslator::parse_section_header_stream(*raw);
        if (!parsed)
            return std::unexpected(parsed.error());
        sections = std::move(*parsed);
    }
    return SectionRvaTranslator::from_streams_or_fallback(std::move(sections), {}, {},
                                                          image.sections(), image.image_base());
}

Result<std::uint32_t> module_symbol_bytes(const MsfMemoryReader& msf, MsfSlice modules,
                                          std::uint32_t stream) {
    if (stream <= 3u || stream >= kInvalidStreamIndex16 || !msf.has_stream(stream))
        return make_error("Invalid module stream in procedure locator");
    for (std::size_t pos = 0; pos < modules.size();) {
        const auto module = read_dbi_module(
            modules, pos, [](MsfSlice data, std::size_t& cursor) -> Result<std::string> {
                std::string path;
                if (index_path(data, cursor, path, true) == PdbSource::Invalid)
                    return make_error("Unterminated DBI module name");
                return path;
            });
        if (!module)
            return std::unexpected(module.error());
        if (module->stream != stream)
            continue;
        if (module->size() > msf.stream_size(stream) || module->symbols < 4u ||
            load_u32_le(MsfSlice(msf, stream), 0u) != kCvSignatureC13)
            return make_error("Invalid C13 module symbol substream");
        return module->symbols;
    }
    return make_error("No DBI module for selected stream");
}

void variable_types(const MsfMemoryReader& msf, index::VariableRecords& records,
                    std::string_view local) {
    detail::ParseBudget work{kIndexTableBytes};
    const PdbTypeRecords tpi(msf, 2u, work);
    for (auto& variable : records.variables) {
        if (!local.empty() && variable.name != local)
            continue;
        if (!work.exhausted())
            PdbCallDecoder(tpi).variable(variable);
        if (variable.type_name.empty() || !work.charge(variable.type_name.size())) {
            variable.type_name.clear();
            variable.pointer.reset();
            records.losses.push_back({variable.offset, variable.scope, variable.offset,
                                      variable.record_kind,
                                      work.exhausted() ? "type-budget" : "unavailable-type",
                                      "Supported TPI leaf and bounded type-index offset bucket"});
        }
    }
}

void variable_inlines(index::VariableRecords& records, std::span<const std::uint8_t> packet) {
    const auto& root = records.scopes.front();
    const auto base = root.range->start;
    // The packet decoder creates scopes in record order and checks every parent.
    const auto scope_at = [&](std::uint32_t offset) -> const index::VariableScope& {
        return *std::ranges::lower_bound(records.scopes, offset, {}, &index::VariableScope::offset);
    };
    const auto covers = [](const index::VariableScope& scope, index::VariableRange range) {
        if (scope.range)
            return scope.range->start <= range.start && range.end <= scope.range->end;
        const auto after =
            std::ranges::upper_bound(scope.extents, range.start, {}, &index::VariableRange::start);
        return after != scope.extents.begin() && range.end <= std::prev(after)->end;
    };
    detail::ParseBudget extents{kIndexTableBytes};
    for (auto& scope : records.scopes) {
        if (!scope.parent)
            continue;
        const auto& parent = scope_at(*scope.parent);
        if (!scope.inlinee) {
            if (scope.range && !covers(parent, *scope.range)) {
                scope.range.reset();
                records.losses.push_back({scope.offset,
                                          scope.offset,
                                          {},
                                          scope.record_kind,
                                          "block-outside-parent",
                                          "Block within one parent extent"});
            }
            continue;
        }
        const auto data = packet.subspan(scope.offset - root.offset);
        const auto header = scope.record_kind == kSInlineSite ? 12u : 16u;
        const auto program = data.subspan(4u + header, load_u16_le(data, 0u) - 2u - header);
        PdbOwner owner{scope.offset, 0u, base, {}, {}};
        if (inline_extents(program, owner) == InlineProgram::Complete &&
            extents.charge(owner.size() * sizeof(index::VariableRange))) {
            for (std::size_t i = 0; i < owner.size(); ++i) {
                const auto r = owner.extent(i);
                if (!covers(parent, {base + r.start, base + r.limit})) {
                    scope.extents.clear();
                    break;
                }
                scope.extents.push_back({base + r.start, base + r.limit});
            }
        }
        if (scope.extents.empty()) {
            records.losses.push_back({scope.offset,
                                      scope.offset,
                                      {},
                                      scope.record_kind,
                                      "unknown-inline-range",
                                      "Complete inline annotations inside the lexical parent"});
        }
    }
    for (auto& variable : records.variables) {
        const auto& scope = scope_at(variable.scope);
        for (auto& home : variable.locations) {
            if (home.range && !covers(scope, *home.range)) {
                home.range.reset();
                home.gaps.clear();
                records.losses.push_back(
                    {home.offset, scope.offset, variable.offset, home.record_kind,
                     "location-outside-scope",
                     "Location wholly contained by a recorded lexical extent"});
            }
        }
    }
}

class PdbLayoutAccess final : public TypeAccess {
  public:
    explicit PdbLayoutAccess(const MsfMemoryReader& msf)
        : msf_(msf), tpi_(msf, 2u, work_, &types_), ipi_(msf, 4u, work_, &items_) {}

    Leaf lookup(std::uint32_t id, std::vector<std::uint8_t>& scratch, bool ipi) override {
        return (ipi ? ipi_ : tpi_).lookup(id, scratch);
    }

    Status scan(bool ipi, const Visitor& visit, index::TypeRecord& stopped) override {
        return (ipi ? ipi_ : tpi_).scan(visit, stopped);
    }

    Status signature(std::uint32_t id, index::CallSignature& sig) override {
        return PdbCallDecoder(tpi_).read(id, sig, {});
    }

    Status describe(index::TypeRef& type) override { return PdbCallDecoder(tpi_).describe(type); }

    std::string filename(std::uint32_t offset) override {
        if (!names_) {
            names_.emplace();
            const auto info = parse_pdb_info_stream(
                MsfSlice(msf_, 1u), [&](MsfSlice data, std::size_t& cursor) -> Result<std::string> {
                    std::string key;
                    if (index_path(data, cursor, key) != PdbSource::Found ||
                        !work_.charge(key.size() + 1u))
                        return make_error("Invalid or excessive named stream keys");
                    return key;
                });
            if (info && info->names_stream_index && *info->names_stream_index) {
                const MsfSlice raw(msf_, *info->names_stream_index);
                if (const auto size = PdbNamesTable::string_bytes(raw))
                    *names_ = raw.subspan(12u, *size);
            }
        }
        std::size_t pos = offset;
        std::string path;
        const auto status = index_path(*names_, pos, path);
        if (!work_.charge(pos - offset) || status != PdbSource::Found)
            return {};
        return path;
    }

    [[nodiscard]] bool limited() const override {
        return work_.exhausted() || types_.frames.exhausted() || types_.bytes.exhausted() ||
               items_.frames.exhausted() || items_.bytes.exhausted();
    }

  private:
    const MsfMemoryReader& msf_;
    detail::ParseBudget work_{64u << 20};
    PdbTypeRecords::Search types_, items_;
    PdbTypeRecords tpi_, ipi_;
    std::optional<MsfSlice> names_;
};
} // namespace

std::optional<codeview::Integer> codeview::integer(std::span<const std::uint8_t> data,
                                                   std::size_t& cursor) {
    if (cursor > data.size() || data.size() - cursor < 2u)
        return {};
    const auto tag = load_u16_le(data, cursor);
    if (tag >= kLfReal32 && tag <= kLfReal128)
        return {};
    const auto value = read_cv_numeric(data, cursor);
    if (!value)
        return {};
    return Integer{value->uval, value->is_signed};
}

struct index::PdbTypeReader::Impl {
    MsfMemoryReader msf;
};

index::PdbTypeReader::PdbTypeReader(std::shared_ptr<const Impl> impl) : impl_(std::move(impl)) {}

Result<index::PdbTypeReader> index::PdbTypeReader::open(std::span<const std::uint8_t> pdb) {
    auto msf = MsfMemoryReader::open(pdb, MsfAccess::Windowed);
    if (!msf)
        return std::unexpected(msf.error());
    return PdbTypeReader(std::make_shared<Impl>(std::move(*msf)));
}

index::TypeDetails index::PdbTypeReader::find(std::uint32_t type_id, bool sources) const {
    PdbLayoutAccess access(impl_->msf);
    return codeview::read_types(access, type_id, {}, sources);
}

index::TypeDetails index::PdbTypeReader::find(std::string_view name, bool sources) const {
    PdbLayoutAccess access(impl_->msf);
    return codeview::read_types(access, {}, name, sources);
}

Result<std::vector<index::TablePublic>>
index::PdbTypeReader::table_publics(const IBinaryImage& image, std::uint64_t rva) const {
    const auto& msf = impl_->msf;
    const MsfSlice dbi(msf, 3u);
    const auto layout = parse_dbi_layout(dbi);
    if (!layout)
        return std::unexpected(layout.error());
    for (const auto slot : {3u, 4u})
        if (const auto id = layout->stream(slot); id && id != kInvalidStreamIndex16)
            return make_error("OMAP translation for decorated public names");
    const auto translator = index_translator(msf, *layout, image);
    if (!translator)
        return std::unexpected(translator.error());
    const PdbAddressMap addresses{*translator, image, false};
    const auto stream = load_u16_le(dbi, 20u);
    const MsfSlice psi(msf, load_u16_le(dbi, 16u));
    if (psi.size() < 28u || stream <= 3u || !msf.has_stream(stream))
        return make_error("Public symbol index and symbol records");
    const auto bytes = load_u32_le(psi, 4u);
    const auto map = psi.subspan(28ull + load_u32_le(psi, 0u), bytes);
    if (map.empty() || bytes % 4u)
        return make_error("Complete public address map");

    // The PSI address map orders offsets into the global symbol stream by
    // section:offset. Seek just the equal range, not the whole public stream.
    using Key = std::pair<std::uint16_t, std::uint32_t>;
    std::optional<Key> wanted;
    for (std::size_t i = 0; i < image.sections().size() && i < 0xffffu; ++i) {
        const auto segment = static_cast<std::uint16_t>(i + 1u);
        const auto base = translator->to_rva(segment, 0);
        if (!base || rva < *base || rva - *base > UINT32_MAX)
            continue;
        const auto offset = static_cast<std::uint32_t>(rva - *base);
        if (addresses.range(segment, offset, 1u) != rva)
            continue;
        if (wanted)
            return make_error("Unique public symbol section");
        wanted.emplace(segment, offset);
    }
    if (!wanted)
        return make_error("Mapped public symbol address");
    const MsfSlice symbols(msf, stream);
    const auto key = [&](std::size_t i) -> std::optional<Key> {
        const auto off = load_u32_le(map, i * 4u);
        const auto record = symbols.subspan(off);
        if (record.size() < 15u || load_u16_le(record, 2u) != kSPub32)
            return {};
        const auto size = load_u16_le(record, 0u) + 2u;
        if (size < 15u || size > record.size())
            return {};
        return Key{load_u16_le(record, 12u), load_u32_le(record, 8u)};
    };
    std::size_t lo = 0, hi = bytes / 4u;
    while (lo < hi) {
        const auto mid = lo + (hi - lo) / 2u;
        const auto at = key(mid);
        if (!at)
            return make_error("Valid PSI address entry");
        if (*at < *wanted)
            lo = mid + 1u;
        else
            hi = mid;
    }
    std::vector<TablePublic> results;
    std::vector<std::uint8_t> scratch;
    detail::ParseBudget names{64u << 10};
    for (std::size_t i = lo; i < bytes / 4u; ++i) {
        const auto at = key(i);
        if (!at || *at < *wanted)
            return make_error("Ordered PSI address entries");
        if (*at != *wanted)
            break;
        const auto off = load_u32_le(map, i * 4u);
        const auto size = load_u16_le(symbols, off) + 2u;
        if (i - lo >= 16u || !names.charge(size))
            return make_error("At most 16 public records and 64 KiB at one address");
        std::size_t pos = 14u;
        auto name = read_cstr(msf.window(stream, off, size, scratch), pos);
        if (!name)
            return std::unexpected(name.error());
        if (name->starts_with("??_7") || name->starts_with("??_S"))
            results.push_back({stream, off, std::move(*name)});
    }
    return results;
}

Result<index::VariableRecords>
index::read_pdb_variables(std::span<const std::uint8_t> pdb, const IBinaryImage& image,
                          std::uint32_t stream, std::uint32_t procedure, VariableRange expected,
                          std::string_view local) {
    auto msf = MsfMemoryReader::open(pdb, MsfAccess::Windowed);
    if (!msf)
        return std::unexpected(msf.error());
    const auto layout = parse_dbi_layout(MsfSlice(*msf, 3u));
    if (!layout)
        return std::unexpected(layout.error());
    for (const auto slot : {3u, 4u})
        if (const auto id = layout->stream(slot); id && id != kInvalidStreamIndex16)
            return make_error("Range-aware OMAP translation required for variable locations");
    const auto size = module_symbol_bytes(*msf, layout->modules, stream);
    if (!size)
        return std::unexpected(size.error());
    if (procedure < 4u || procedure > *size || *size - procedure < 12u)
        return make_error("Procedure locator outside module symbols");
    const auto end = load_u32_le(MsfSlice(*msf, stream), procedure + 8u);
    if (end <= procedure || end > *size - 4u || end - procedure > max_procedure_bytes - 4u)
        return make_error("Invalid procedure end or procedure exceeds 8 MiB");
    const auto translator = index_translator(*msf, *layout, image);
    if (!translator)
        return std::unexpected(translator.error());
    const PdbAddressMap addresses{*translator, image, false};
    std::vector<std::uint8_t> scratch;
    const auto packet = msf->window(stream, procedure, end - procedure + 4u, scratch);
    auto records = read_variable_records(packet, procedure, [&](auto section, auto offset, auto n) {
        return addresses.range(section, offset, n);
    });
    if (!records)
        return std::unexpected(records.error());
    const auto actual = records->scopes.front().range;
    if (!actual || actual->start != expected.start || actual->end != expected.end)
        return make_error("Procedure range does not match indexed instance");
    variable_inlines(*records, packet);
    variable_types(*msf, *records, local);
    return records;
}

Result<void> index::visit_pdb(std::span<const std::uint8_t> bytes, const IBinaryImage& image,
                              index::Sink& sink) {
    bool resource_limit = false;
    auto msf = MsfMemoryReader::open(bytes, MsfAccess::Windowed, &resource_limit);
    if (!msf) {
        if (!resource_limit)
            return std::unexpected(msf.error());
        sink.gap({"pdb.msf", {}, "msf:directory", "resource-limit", msf.error().message, {}, {}});
        sink.counts({"pdb.msf", {}, "MSF directory", 1u, 0u, 0u, 0u, 0u, 1u});
        return {};
    }
    const PdbScope dbi_scope(sink, 3u);
    const PdbTypeIndex types(*msf, sink);
    types.tpi.layouts(sink);

    MsfSlice names;
    bool names_limited = false;
    const auto info = parse_pdb_info_stream(
        MsfSlice(*msf, 1u),
        [&](MsfSlice data, std::size_t& cursor) -> Result<std::string> {
            std::string key;
            const auto status = index_path(data, cursor, key);
            if (status == PdbSource::Resource) {
                names_limited = true;
                return make_error("Named stream key exceeds 64 KiB");
            }
            if (status == PdbSource::Invalid)
                return make_error("Unterminated PDB named stream key");
            return key;
        },
        &names_limited);
    if (!info) {
        if (!names_limited)
            return std::unexpected(info.error());
        PdbScope(sink, 1u).resource("pdb.line", 28u, info.error().message);
    } else if (info->names_stream_index) {
        const auto id = *info->names_stream_index;
        const MsfSlice raw(*msf, id);
        if (!id || raw.empty()) {
            PdbScope(sink, 1u).gap("pdb.line", 28u, "missing-names", "PDB /names stream");
        } else {
            const auto size = PdbNamesTable::string_bytes(raw);
            if (size)
                names = raw.subspan(12u, *size);
            else
                PdbScope(sink, id).gap("pdb.line", 0u, "invalid-names", size.error().message);
        }
    }

    const MsfSlice dbi(*msf, 3u);
    if (!msf->has_stream(3u)) {
        dbi_scope.gap("pdb.module", 0u, "missing-dbi", "DBI module directory");
        return make_error("Missing DBI module directory");
    }
    const auto layout = parse_dbi_layout(dbi);
    if (!layout) {
        dbi_scope.gap("pdb.module", 0u, "invalid-dbi", layout.error().message);
        return std::unexpected(layout.error());
    }
    if (load_u16_le(dbi, 56u) & 2u)
        dbi_scope.gap("pdb.module", 56u, "stripped-pdb", "PDB with private symbols");
    else if (info && info->minimal_debug_info)
        PdbScope(sink, 1u).gap("pdb.module", 28u, "minimal-pdb", "Full, non-FASTLINK PDB");
    else if (!info)
        PdbScope(sink, 1u).gap("pdb.module", 28u, "unknown-pdb-features",
                               "Complete PDB Info feature signatures");
    const auto valid = [](std::uint16_t s) { return s && s != kInvalidStreamIndex16; };
    const bool omap = valid(layout->stream(3u)) || valid(layout->stream(4u));
    if (omap)
        dbi_scope.gap("pdb.address", 48u, "omap-present", "Range-aware OMAP translation");
    const auto translator = index_translator(*msf, *layout, image);
    if (!translator)
        return std::unexpected(translator.error());
    const PdbAddressMap addresses{*translator, image, omap};
    std::vector<bool> claimed(msf->num_streams());
    const auto globals = load_u16_le(dbi, 20u);
    if (valid(globals)) {
        if (globals > 3u && msf->has_stream(globals)) {
            claimed[globals] = true;
            DbiModule global;
            global.stream = globals;
            global.symbols = msf->stream_size(globals);
            PdbSymbolVisitor(*msf, addresses, types, global, nullptr, sink).walk();
        } else {
            dbi_scope.gap("pdb.public", 20u, "missing-symbol-stream", "DBI SymRecordStream");
        }
    }

    auto modules = dbi_scope.counts("pdb.module", "DBI ModInfo records");
    for (std::size_t pos = 0u; pos < layout->modules.size();) {
        const auto record = 64u + pos;
        const auto module = read_dbi_module(
            layout->modules, pos, [&](MsfSlice data, std::size_t& cursor) -> Result<std::string> {
                const auto off = cursor;
                std::string path;
                const auto status = index_path(data, cursor, path, true);
                if (status == PdbSource::Invalid)
                    return make_error("Unterminated DBI module path");
                if (status == PdbSource::Resource) {
                    dbi_scope.resource(modules.family, 64u + off, "DBI module path over 64 KiB");
                }
                return path;
            });
        if (!module) {
            ++modules.malformed;
            dbi_scope.gap(modules.family, record, "truncated-modinfo", module.error().message);
            break;
        }
        ++modules.read;
        const auto stream = module->stream;
        if (!valid(stream) && !module->size()) {
            ++modules.skipped;
            dbi_scope.gap(modules.family, record, "no-module-stream", "Module CodeView data");
            continue;
        }
        if (stream <= 3u || !valid(stream) || !msf->has_stream(stream) || claimed[stream] ||
            module->size() > msf->stream_size(stream)) {
            ++modules.malformed;
            dbi_scope.gap(modules.family, record, "invalid-module-stream",
                          "Distinct module stream covering declared symbol, C11 and C13 bytes");
            continue;
        }
        claimed[stream] = true;
        const PdbScope scope(sink, stream);
        if (module->c11) {
            scope.gap("pdb.line", module->symbols, "unsupported-c11", "C11 source line decoder");
        }
        const auto base = module->symbols + module->c11;
        PdbC13 c13(scope, base, MsfSlice(*msf, stream).subspan(base, module->c13), names,
                   names_limited);
        PdbSymbolVisitor(*msf, addresses, types, *module, &c13, sink).walk();
        if (sink.wants_line_spans())
            c13.emit(addresses);
        ++modules.emitted;
    }
    sink.counts(modules);
    const auto publics = load_u16_le(dbi, 16u);
    if (types.calls && valid(publics)) {
        if (publics > 3u && msf->has_stream(publics) && !claimed[publics])
            visit_public_thunks(PdbScope(sink, publics), MsfSlice(*msf, publics), addresses,
                                *types.calls);
        else
            dbi_scope.gap("pdb.ilt", 16u, "invalid-publics-stream", "Distinct DBI publics stream");
    }
    return {};
}

bool has_msf7_signature(std::span<const std::uint8_t> bytes) noexcept {
    if (bytes.size() < kMsf7Magic.size()) {
        return false;
    }
    return std::equal(kMsf7Magic.begin(), kMsf7Magic.end(), bytes.begin());
}

IdentityVerdict compare_pdb_identity(const PdbIdentity& id, const IBinaryImage& image) {
    if (image.format() != Format::PE)
        return IdentityVerdict::Mismatched;
    if (const auto* pe = image.pe_header();
        pe && pe->machine && id.machine && pe->machine != id.machine)
        return IdentityVerdict::Mismatched;
    bool any = false;
    for (const auto& debug : image.pe_debug_directories()) {
        if (!std::ranges::any_of(debug.codeview_guid, [](auto b) { return b != 0; }))
            continue;
        any = true;
        if (std::ranges::equal(id.guid, debug.codeview_guid) &&
            (id.info_age == debug.codeview_age || id.dbi_age == debug.codeview_age))
            return IdentityVerdict::Verified;
    }
    return any ? IdentityVerdict::Mismatched : IdentityVerdict::Unproven;
}

IdentityVerdict compare_pdb_identity(const PdbIdentity& id, const ImageIdentity& module) {
    if (module.codeview_guid_hex.empty()) {
        return IdentityVerdict::Unproven;
    }
    std::string guid;
    for (const std::uint8_t byte : id.guid) {
        guid += std::format("{:02x}", byte);
    }
    const bool same = guid == module.codeview_guid_hex &&
                      (id.info_age == module.codeview_age || id.dbi_age == module.codeview_age);
    return same ? IdentityVerdict::Verified : IdentityVerdict::Mismatched;
}

Result<PdbIdentity> read_pdb_identity(std::span<const std::uint8_t> bytes) {
    auto msf = MsfMemoryReader::open(bytes, MsfAccess::Windowed);
    if (!msf) {
        return std::unexpected(msf.error());
    }
    if (!msf->has_stream(1u) || msf->stream_size(1u) < 28u) {
        return make_error("PDB Stream 1 (PdbInfo) is absent or truncated");
    }

    auto s1_hdr = msf->read_stream_prefix(1u, 28u);
    if (!s1_hdr) {
        return std::unexpected(s1_hdr.error());
    }

    PdbIdentity id{};
    id.version = load_u32_le(*s1_hdr, 0u);
    id.signature = load_u32_le(*s1_hdr, 4u);
    id.info_age = load_u32_le(*s1_hdr, 8u);
    std::copy_n(s1_hdr->data() + 12u, 16u, id.guid.data());

    if (msf->has_stream(3u) && msf->stream_size(3u) >= 12u) {
        if (auto s3_hdr = msf->read_stream_prefix(3u, msf->stream_size(3u) >= 60u ? 60u : 12u);
            s3_hdr.has_value()) {
            id.dbi_age = load_u32_le(*s3_hdr, 8u);
            if(s3_hdr->size()>=60u)id.machine=load_u16_le(*s3_hdr,58u);
        }
    }

    return id;
}

Result<PdbIdentity> read_pdb_identity(const std::filesystem::path& path) {
    auto ref = storage::NativeSource::local(path);
    if (!ref) return std::unexpected(storage::to_error(ref.error()));
    return read_pdb_identity(*ref);
}
Result<PdbIdentity> read_pdb_identity(const storage::NativeSource& source) {
    auto file = storage::NativeByteReader{}.open(source, storage::ReadPolicy{kMaxPdbFileBytes});
    if (!file) return std::unexpected(storage::to_error(file.error()));
    const auto file_size = (*file)->revision().size;
    auto read_at = [&](std::uint64_t offset, std::span<std::uint8_t> output) {
        auto range = (*file)->read({offset, output.size()}, {});
        if (!range) return false;
        auto bytes = range->complete();
        if (!bytes || bytes->size() != output.size()) return false;
        std::ranges::copy(bytes->bytes(), output.begin());
        return true;
    };
    std::array<std::uint8_t, kMsf7SuperBlockSize> sb_bytes{};
    if (!read_at(0, sb_bytes)) return make_error("Failed reading MSF 7.00 SuperBlock");

    auto sb = parse_msf7_superblock(sb_bytes, file_size);
    if (!sb) {
        return std::unexpected(sb.error());
    }

    const std::size_t num_dir_blocks = static_cast<std::size_t>(
        (static_cast<std::uint64_t>(sb->num_directory_bytes) + sb->block_size - 1ull) /
        sb->block_size);
    const std::uint64_t block_map_off =
        static_cast<std::uint64_t>(sb->block_map_addr) * sb->block_size;

    std::vector<std::uint8_t> dir_map_bytes(num_dir_blocks * 4u);
    if (!read_at(block_map_off, dir_map_bytes)) {
        return make_error("Failed reading MSF 7.00 directory block map");
    }

    std::vector<std::uint8_t> dir_bytes(sb->num_directory_bytes);
    std::size_t copied = 0u;
    for (std::size_t i = 0; i < num_dir_blocks; ++i) {
        const std::uint32_t blk = load_u32_le(dir_map_bytes, i * 4u);
        if (blk == 0u || blk >= sb->num_blocks) {
            return make_error("MSF 7.00 directory block index out of bounds");
        }
        const std::size_t chunk =
            std::min<std::size_t>(sb->block_size, dir_bytes.size() - copied);
        if (!read_at(static_cast<std::uint64_t>(blk) * sb->block_size,
                     std::span{dir_bytes}.subspan(copied, chunk))) {
            return make_error("Failed reading MSF 7.00 directory block");
        }
        copied += chunk;
    }

    auto dir = parse_msf7_directory_bytes(*sb, dir_bytes);
    if (!dir) {
        return std::unexpected(dir.error());
    }

    if (dir->streams.size() < 2u || !dir->streams[1u].present ||
        dir->streams[1u].byte_size < 28u || dir->streams[1u].block_count == 0u) {
        return make_error("PDB Stream 1 (PdbInfo) is absent or truncated");
    }

    const auto read_prefix_from_file =
        [&](const MsfStreamEntry& entry, std::size_t count) -> Result<std::vector<std::uint8_t>> {
        std::vector<std::uint8_t> buf(count);
        std::size_t pos = 0u;
        for (std::size_t i = 0; i < entry.block_count && pos < count; ++i) {
            const std::uint32_t blk = dir->block_indices[entry.first_block_index + i];
            const std::size_t chunk = std::min<std::size_t>(sb->block_size, count - pos);
            if (!read_at(static_cast<std::uint64_t>(blk) * sb->block_size,
                         std::span{buf}.subspan(pos, chunk))) {
                return make_error("Failed reading PDB header stream block");
            }
            pos += chunk;
        }
        return buf;
    };

    auto s1_hdr = read_prefix_from_file(dir->streams[1u], 28u);
    if (!s1_hdr) {
        return std::unexpected(s1_hdr.error());
    }

    PdbIdentity id{};
    id.version = load_u32_le(*s1_hdr, 0u);
    id.signature = load_u32_le(*s1_hdr, 4u);
    id.info_age = load_u32_le(*s1_hdr, 8u);
    std::copy_n(s1_hdr->data() + 12u, 16u, id.guid.data());

    if (dir->streams.size() >= 4u && dir->streams[3u].present &&
        dir->streams[3u].byte_size >= 12u && dir->streams[3u].block_count > 0u) {
        if (auto s3_hdr = read_prefix_from_file(dir->streams[3u],
                                                dir->streams[3u].byte_size >= 60u ? 60u : 12u);
            s3_hdr.has_value()) {
            id.dbi_age = load_u32_le(*s3_hdr, 8u);
            if(s3_hdr->size()>=60u)id.machine=load_u16_le(*s3_hdr,58u);
        }
    }

    return id;
}

Result<PdbDebugData> parse_pdb_bytes(std::span<const std::uint8_t> bytes,
                                     std::span<const Section> fallback_pe_sections,
                                     std::uint64_t fallback_image_base) {
    auto msf = MsfMemoryReader::open(bytes);
    if (!msf) {
        return std::unexpected(msf.error());
    }

    // 1. Stream 1: PDB Info + Named Stream Map (`/names`).
    auto s1_bytes = msf->read_stream(1u);
    if (!s1_bytes) {
        return std::unexpected(s1_bytes.error());
    }
    auto pdb_info = parse_pdb_info_stream(std::span<const std::uint8_t>(*s1_bytes), read_cstr);
    if (!pdb_info) {
        return std::unexpected(pdb_info.error());
    }

    PdbDebugData result{};
    result.source_sha256 = sha256_hex(bytes);
    result.identity = pdb_info->identity;
    detail::ParseBudget output(pdb_output_limit(bytes.size()));
    const auto note_if_truncated = [&] {
        if (output.exhausted()) {
            result.warnings.emplace_back(
                "PDB records exceed the output limit; remaining types, symbols and lines skipped");
        }
    };

    std::optional<PdbNamesTable> names_table{};
    if (pdb_info->names_stream_index.has_value()) {
        const std::uint32_t names_idx = *pdb_info->names_stream_index;
        if (names_idx == 0u || !msf->has_stream(names_idx)) {
            return make_error("PDB Named Stream Map references invalid /names stream index");
        }
        auto names_raw = msf->read_stream(names_idx);
        if (!names_raw) {
            return std::unexpected(names_raw.error());
        }
        if (!names_raw->empty()) {
            auto parsed_names = PdbNamesTable::parse(*names_raw);
            if (!parsed_names) {
                return std::unexpected(parsed_names.error());
            }
            names_table = std::move(*parsed_names);
        }
    }

    // 2. Stream 2: CodeView TPI types.
    TpiTable tpi{};
    if (msf->has_stream(2u) && msf->stream_size(2u) > 0u) {
        auto s2_bytes = msf->read_stream(2u);
        if (!s2_bytes) {
            return std::unexpected(s2_bytes.error());
        }
        auto parsed_tpi = TpiTable::parse(*s2_bytes);
        if (!parsed_tpi) {
            return std::unexpected(parsed_tpi.error());
        }
        tpi = std::move(*parsed_tpi);
        if (auto layout_res = tpi.populate_layouts(result.types, result.enums, output); !layout_res) {
            return std::unexpected(layout_res.error());
        }
    }

    // 3. Stream 3: DBI header, Optional Debug Header (section headers + OMAP), ModInfo, symbols & C13 lines.
    if (!msf->has_stream(3u) || msf->stream_size(3u) == 0u) {
        note_if_truncated();
        return result;
    }

    auto s3_bytes = msf->read_stream(3u);
    if (!s3_bytes) {
        return std::unexpected(s3_bytes.error());
    }
    const std::span<const std::uint8_t> dbi = *s3_bytes;
    const auto layout = parse_dbi_layout(dbi);
    if (!layout)
        return std::unexpected(layout.error());
    result.identity.dbi_age = load_u32_le(dbi, 8u);
    const std::uint16_t sym_record_stream = load_u16_le(dbi, 20u);
    result.machine = load_u16_le(dbi, 58u);
    result.identity.machine=result.machine;
    const std::uint16_t omap_from_src_idx = layout->stream(4u);
    const std::uint16_t section_hdr_idx = layout->stream(5u);
    const std::uint16_t section_hdr_orig_idx = layout->stream(10u);

    std::vector<std::uint64_t> section_hdr_rvas{};
    if (section_hdr_idx != 0u && section_hdr_idx != kInvalidStreamIndex16) {
        auto sh_bytes = msf->read_stream(section_hdr_idx);
        if (!sh_bytes) {
            return std::unexpected(sh_bytes.error());
        }
        auto sh_rvas = SectionRvaTranslator::parse_section_header_stream(*sh_bytes);
        if (!sh_rvas) {
            return std::unexpected(sh_rvas.error());
        }
        section_hdr_rvas = std::move(*sh_rvas);
    }

    std::vector<std::uint64_t> section_hdr_orig_rvas{};
    if (section_hdr_orig_idx != 0u && section_hdr_orig_idx != kInvalidStreamIndex16) {
        auto sh_orig_bytes = msf->read_stream(section_hdr_orig_idx);
        if (!sh_orig_bytes) {
            return std::unexpected(sh_orig_bytes.error());
        }
        auto orig_rvas = SectionRvaTranslator::parse_section_header_stream(*sh_orig_bytes);
        if (!orig_rvas) {
            return std::unexpected(orig_rvas.error());
        }
        section_hdr_orig_rvas = std::move(*orig_rvas);
    }

    std::vector<OmapEntry> omap_from_src{};
    if (omap_from_src_idx != 0u && omap_from_src_idx != kInvalidStreamIndex16) {
        auto omap_bytes = msf->read_stream(omap_from_src_idx);
        if (!omap_bytes) {
            return std::unexpected(omap_bytes.error());
        }
        auto parsed_omap = SectionRvaTranslator::parse_omap_stream(*omap_bytes);
        if (!parsed_omap) {
            return std::unexpected(parsed_omap.error());
        }
        omap_from_src = std::move(*parsed_omap);
    }

    const SectionRvaTranslator rva_translator = SectionRvaTranslator::from_streams_or_fallback(
        std::move(section_hdr_rvas),
        std::move(section_hdr_orig_rvas),
        std::move(omap_from_src),
        fallback_pe_sections,
        fallback_image_base);

    // 4. Global / Public Symbol Record Stream (`SymRecordStream`).
    if (sym_record_stream != 0u && sym_record_stream != kInvalidStreamIndex16) {
        auto sym_raw = msf->read_stream(sym_record_stream);
        if (!sym_raw) {
            return std::unexpected(sym_raw.error());
        }
        if (auto sym_res = parse_cv_symbol_stream(
                *sym_raw, rva_translator, tpi, result.machine, {}, {}, result.symbols, output);
            !sym_res) {
            return std::unexpected(sym_res.error());
        }
    }

    // 5. Module Info Substream -> per-module symbol streams and C13 line info.
    const auto mod_sub = layout->modules;
    std::size_t mod_cursor = 0u;
    while (mod_cursor < mod_sub.size() && !output.exhausted()) {
        const auto mod = read_dbi_module(mod_sub, mod_cursor, read_cstr);
        if (!mod)
            return std::unexpected(mod.error());
        const auto& [mod_stream_idx, sym_byte_size, c11_byte_size, c13_byte_size, mod_name,
                     obj_name] = *mod;
        if (mod_stream_idx == 0u || mod_stream_idx == kInvalidStreamIndex16) {
            continue;
        }

        auto mod_raw = msf->read_stream(mod_stream_idx);
        if (!mod_raw) {
            return std::unexpected(mod_raw.error());
        }

        if (mod->size() > mod_raw->size()) {
            return make_error("DBI ModInfo sym/c11/c13 byte sizes exceed module stream length");
        }

        const std::string lib_name =
            has_archive_library_extension(obj_name) ? obj_name : std::string{};

        if (sym_byte_size >= 4u) {
            const std::uint32_t cv_sig = load_u32_le(*mod_raw, 0u);
            if (cv_sig == kCvSignatureC13 && sym_byte_size > 4u) {
                const auto mod_syms = std::span<const std::uint8_t>(*mod_raw).subspan(
                    4u, sym_byte_size - 4u);
                if (auto sym_res =
                        parse_cv_symbol_stream(mod_syms, rva_translator, tpi, result.machine,
                                               mod_name, lib_name, result.symbols, output);
                    !sym_res) {
                    return std::unexpected(sym_res.error());
                }
            }
        }

        if (c13_byte_size > 0u) {
            const std::size_t c13_off =
                static_cast<std::size_t>(sym_byte_size) + static_cast<std::size_t>(c11_byte_size);
            const auto c13_span =
                std::span<const std::uint8_t>(*mod_raw).subspan(c13_off, c13_byte_size);
            const PdbNamesTable* names_ptr = names_table.has_value() ? &*names_table : nullptr;
            if (auto line_res = parse_c13_module_lines(
                    c13_span, names_ptr, rva_translator, result.lines, output);
                !line_res) {
                return std::unexpected(line_res.error());
            }
        }
    }

    merge_and_deduplicate_pdb_symbols(result.symbols, output);
    note_if_truncated();

    std::ranges::sort(result.lines, [](const PdbLineEntry& a, const PdbLineEntry& b) {
        if (a.relative_address != b.relative_address) {
            return a.relative_address < b.relative_address;
        }
        if (a.line != b.line) {
            return a.line < b.line;
        }
        return a.column < b.column;
    });
    const auto dup_lines = std::ranges::unique(
        result.lines, [](const PdbLineEntry& a, const PdbLineEntry& b) {
            return a.relative_address == b.relative_address && a.line == b.line &&
                   a.column == b.column && a.file_path == b.file_path;
        });
    result.lines.erase(dup_lines.begin(), dup_lines.end());

    return result;
}

Result<PdbDebugData> parse_pdb_file(const std::filesystem::path& path,
                                    std::span<const Section> fallback_pe_sections,
                                    std::uint64_t fallback_image_base) {
    auto file = storage::load_file(path, storage::ReadPolicy{kMaxPdbFileBytes});
    if (!file) return std::unexpected(file.error());
    return parse_pdb_bytes(file->bytes(), fallback_pe_sections, fallback_image_base);
}

} // namespace peelf
