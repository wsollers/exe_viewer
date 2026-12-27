#pragma once

#include <array>
#include <memory>
#include <peelf/storage/source.hpp>
#include <span>
#include <stop_token>

namespace peelf::storage {

struct ByteRange {
    std::uint64_t offset;
    std::uint64_t length;
};

class ByteLease {
  public:
    ByteLease() noexcept = default;
    [[nodiscard]] static ByteLease adopt(std::vector<std::uint8_t> bytes);
    ByteLease(const ByteLease&) noexcept = default;
    ByteLease& operator=(const ByteLease&) noexcept = default;
    ByteLease(ByteLease&& other) noexcept;            // leaves `other` empty
    ByteLease& operator=(ByteLease&& other) noexcept; // leaves `other` empty
    ~ByteLease() = default;

    [[nodiscard]] std::span<const std::uint8_t> bytes() const& noexcept { return view_; }
    [[nodiscard]] auto begin() const& noexcept { return view_.begin(); }
    [[nodiscard]] auto end() const& noexcept { return view_.end(); }
    [[nodiscard]] auto data() const& noexcept { return view_.data(); }
    auto begin() const&& = delete;
    auto end() const&& = delete;
    auto data() const&& = delete;
    [[nodiscard]] auto size() const noexcept { return view_.size(); }
    [[nodiscard]] std::uint8_t operator[](std::size_t i) const noexcept { return view_[i]; }
    [[nodiscard]] bool empty() const noexcept { return view_.empty(); }
    std::span<const std::uint8_t> bytes() const&& = delete;
    [[nodiscard]] std::string_view text() const& noexcept;
    std::string_view text() const&& = delete;
    [[nodiscard]] StorageResult<ByteLease> slice(ByteRange range) const; // shares ownership

  private:
    friend class DiskSource;
    friend Result<ByteLease> map_file(const std::filesystem::path&);
    std::shared_ptr<const void> owner_;
    std::span<const std::uint8_t> view_;
};

// Read-only data mapping for large, immutable offline inputs. Never maps executable pages.
[[nodiscard]] Result<ByteLease> map_file(const std::filesystem::path&);

enum class HoleReason : std::uint8_t { not_captured, unreadable };
struct Hole {
    HoleReason reason;
};
struct Segment {
    ByteRange range;
    std::variant<ByteLease, Hole> data;
};

class RangeRead { // segments in order, covering the requested range exactly
  public:
    explicit RangeRead(std::vector<Segment> segments) noexcept : segments_(std::move(segments)) {}
    [[nodiscard]] std::span<const Segment> segments() const& noexcept { return segments_; }
    std::span<const Segment> segments() const&& = delete;
    [[nodiscard]] StorageResult<ByteLease> complete() const; // `incomplete` if there is a hole

  private:
    std::vector<Segment> segments_;
};

struct SourceRevision {
    std::uint64_t size;
    std::optional<std::array<std::uint8_t, 32>> sha256; // set once all bytes were read
};

class ReadPolicy {
  public:
    explicit constexpr ReadPolicy(std::uint64_t max_bytes) noexcept : max_bytes_(max_bytes) {}
    [[nodiscard]] constexpr std::uint64_t max_bytes() const noexcept { return max_bytes_; }

  private:
    std::uint64_t max_bytes_;
};

class IByteSource {
  public:
    virtual ~IByteSource() = default;
    [[nodiscard]] virtual SourceRevision revision() const noexcept = 0;
    [[nodiscard]] virtual StorageResult<RangeRead> read(ByteRange range,
                                                        std::stop_token stop) const = 0;
};

class IByteReader {
  public:
    virtual ~IByteReader() = default;
    [[nodiscard]] virtual StorageResult<std::unique_ptr<IByteSource>>
    open(const SourceRef& source, ReadPolicy policy, std::stop_token stop) const = 0;
};

// Open, read everything, close. This is what most consumers call.
[[nodiscard]] StorageResult<ByteLease> read_file(const IByteReader& reader, const SourceRef& source,
                                                 ReadPolicy policy, std::stop_token stop);

inline constexpr ReadPolicy image_limit{2ULL << 30};
inline constexpr ReadPolicy text_limit{64ULL << 20};

class NativeByteReader final : public IByteReader {
  public:
    [[nodiscard]] StorageResult<std::unique_ptr<IByteSource>>
    open(const SourceRef&, ReadPolicy, std::stop_token = {}) const override;
};

[[nodiscard]] Result<ByteLease> load_file(const std::filesystem::path& path, ReadPolicy policy,
                                          std::stop_token stop = {},
                                          const IByteReader& reader = NativeByteReader{});

} // namespace peelf::storage
