#pragma once
#include <peelf/images/dependencies/resolution.hpp>
#include <peelf/runtime/contracts/process.hpp>
namespace peelf {
struct ObservedRange {
    std::uint64_t address;
    std::size_t size;
    bool captured;
};
struct FileRange {
    std::uint64_t address, file_offset;
    std::vector<std::uint8_t> bytes;
};
struct CaptureRanges {
    std::string capture_id;
    std::vector<ObservedRange> observed{};
    bool partial{};
    std::optional<ArtifactId> artifact{};
    std::string sha256{};
    std::vector<IdentityEvidence> evidence{};
    std::vector<FileRange> file_backed{};
};
// The caller retains its unmodified sample. Only an explicitly supplied verified
// resolution permits a second, independent view of omitted read-only bytes.
[[nodiscard]] Result<CaptureRanges> describe_capture(const ObservedModule&, std::uint64_t address,
                                                     const MemorySample&,
                                                     std::span<const MemoryRegion> regions,
                                                     const Resolution* overlay = nullptr);
} // namespace peelf
