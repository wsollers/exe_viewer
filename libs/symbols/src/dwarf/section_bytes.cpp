#include "section_bytes.hpp"

#include <peelf/foundation/endian_reader.hpp>

#include <algorithm>
#include <limits>
#include <memory>
#include <optional>
#include <utility>

#include <zlib.h>
#include <zstd.h>

namespace peelf::dwarf {
namespace {

constexpr std::uint64_t kShfCompressed = 0x800;
constexpr std::uint32_t kCompressZlib = 1;
constexpr std::uint32_t kCompressZstd = 2;

struct CompressionHeader {
    std::uint32_t type = 0;
    std::uint64_t expanded_size = 0;
    std::size_t header_size = 0;
};

[[nodiscard]] std::optional<CompressionHeader>
read_compression_header(std::span<const std::uint8_t> stored, bool is_64bit, Endianness endian) {
    const EndianReader reader(stored, endian);
    const auto type = reader.read_u32(0);
    if (!type) {
        return std::nullopt;
    }
    if (is_64bit) {
        const auto size = reader.read_u64(8);
        constexpr std::size_t kHeaderSize = 24;
        if (!size || stored.size() < kHeaderSize) {
            return std::nullopt;
        }
        return CompressionHeader{*type, *size, kHeaderSize};
    }
    const auto size = reader.read_u32(4);
    constexpr std::size_t kHeaderSize = 12;
    if (!size || stored.size() < kHeaderSize) {
        return std::nullopt;
    }
    return CompressionHeader{*type, *size, kHeaderSize};
}

// The expanded size comes from the file, so memory grows only as real data arrives.
class GrowingOutput {
  public:
    explicit GrowingOutput(std::size_t limit) : limit_(limit) {}

    [[nodiscard]] std::span<std::uint8_t> next_chunk() {
        constexpr std::size_t kFirstChunk = 256u * 1024u;
        if (used_ == bytes_.size()) {
            bytes_.resize(std::min(limit_, std::max(kFirstChunk, bytes_.size() * 2u)));
        }
        return std::span(bytes_).subspan(used_);
    }
    void commit(std::size_t count) noexcept { used_ += count; }
    [[nodiscard]] std::size_t used() const noexcept { return used_; }
    [[nodiscard]] std::vector<std::uint8_t> take() && {
        bytes_.resize(used_);
        return std::move(bytes_);
    }

  private:
    std::vector<std::uint8_t> bytes_;
    std::size_t used_ = 0;
    std::size_t limit_;
};

[[nodiscard]] std::vector<std::uint8_t> expand_zlib(std::span<const std::uint8_t> input,
                                                    std::size_t expanded_size) {
    if (input.size() > std::numeric_limits<uInt>::max()) {
        return {};
    }
    z_stream stream{};
    stream.next_in = const_cast<Bytef*>(input.data()); // zlib never writes through next_in
    stream.avail_in = static_cast<uInt>(input.size());
    if (inflateInit(&stream) != Z_OK) {
        return {};
    }
    const std::unique_ptr<z_stream, decltype([](z_stream* s) { (void)inflateEnd(s); })> cleanup(
        &stream);

    GrowingOutput output(expanded_size);
    while (output.used() < expanded_size) {
        const auto chunk = output.next_chunk();
        stream.next_out = chunk.data();
        stream.avail_out = static_cast<uInt>(chunk.size());
        const int status = inflate(&stream, Z_NO_FLUSH);
        const std::size_t produced = chunk.size() - stream.avail_out;
        output.commit(produced);
        if (status == Z_STREAM_END && stream.avail_in == 0 && output.used() == expanded_size) {
            return std::move(output).take();
        }
        if (status != Z_OK || produced == 0) {
            return {};
        }
    }
    // Filling the output buffer does not prove that the stream and its checksum were complete.
    return {};
}

[[nodiscard]] std::vector<std::uint8_t> expand_zstd(std::span<const std::uint8_t> input,
                                                    std::size_t expanded_size) {
    const std::unique_ptr<ZSTD_DStream, decltype([](ZSTD_DStream* s) { ZSTD_freeDStream(s); })>
        stream(ZSTD_createDStream());
    if (!stream) {
        return {};
    }
    ZSTD_inBuffer in{input.data(), input.size(), 0};
    GrowingOutput output(expanded_size);
    while (output.used() < expanded_size) {
        const auto chunk = output.next_chunk();
        ZSTD_outBuffer out{chunk.data(), chunk.size(), 0};
        const std::size_t consumed_before = in.pos;
        const std::size_t status = ZSTD_decompressStream(stream.get(), &out, &in);
        if (ZSTD_isError(status) != 0 || (out.pos == 0 && in.pos == consumed_before)) {
            return {};
        }
        output.commit(out.pos);
        if (status == 0 && in.pos == in.size && output.used() == expanded_size) {
            return std::move(output).take();
        }
    }
    return {};
}

} // namespace

std::vector<std::uint8_t> section_bytes(const IBinaryImage& image, const Section& section,
                                        std::span<const std::uint8_t> file_bytes,
                                        std::size_t max_bytes) {
    if (section.file_offset >= file_bytes.size()) {
        return {};
    }
    const auto available = file_bytes.subspan(static_cast<std::size_t>(section.file_offset));
    const auto stored = available.first(
        static_cast<std::size_t>(std::min<std::uint64_t>(section.file_size, available.size())));

    if (image.format() != Format::ELF || (section.raw_flags & kShfCompressed) == 0) {
        const auto kept = stored.first(std::min(stored.size(), max_bytes));
        return {kept.begin(), kept.end()};
    }
    const auto header = read_compression_header(stored, image.is_64bit(), image.endianness());
    if (!header || header->expanded_size == 0 || header->expanded_size > max_bytes) {
        return {};
    }
    const auto input = stored.subspan(header->header_size);
    const auto expanded_size = static_cast<std::size_t>(header->expanded_size);
    switch (header->type) {
    case kCompressZlib:
        return expand_zlib(input, expanded_size);
    case kCompressZstd:
        return expand_zstd(input, expanded_size);
    default:
        return {};
    }
}

} // namespace peelf::dwarf
