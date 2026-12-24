#pragma once
#include <peelf/foundation/target_descriptor.hpp>
#include <peelf/images/common/binary_image.hpp>
namespace peelf {
enum class IdentityVerdict : std::uint8_t { Verified, Mismatched, Unproven };
enum class IdentityOrigin : std::uint8_t { ImageBytes, CaptureRecord, CapturedMemory };
struct IdentityEvidence {
    std::string field, candidate, recorded;
    bool equal;
};
/// Build/link identity extracted from an on-disk or memory-mapped binary image.
struct ImageIdentity {
    Format format{Format::Unknown};
    Architecture architecture{Architecture::Unknown};
    AddressWidth address_width{AddressWidth::Bits64};
    Endianness endianness{Endianness::Little};

    // PE build identifiers
    std::optional<std::uint32_t> pe_time_date_stamp{};
    std::optional<std::uint32_t> pe_size_of_image{};
    std::optional<std::uint32_t> pe_checksum{};
    std::string codeview_guid_hex{};
    std::optional<std::uint32_t> codeview_age{};
    /// File name of the PDB, without the folder it was built in. Not proof of identity.
    std::string codeview_pdb_name{};

    // ELF build identifiers
    std::string elf_build_id_hex{};
    std::optional<std::uint32_t> elf_gnu_debuglink_crc32{};

    // Mach-O build identifier (LC_UUID) & slice CPU metadata
    std::string macho_uuid_hex{};
    std::optional<std::uint32_t> macho_cpu_type{};
    std::optional<std::uint32_t> macho_cpu_subtype{};

    std::string file_sha256{};
    IdentityOrigin origin{IdentityOrigin::ImageBytes};
    auto operator<=>(const ImageIdentity&) const = default;
    [[nodiscard]] std::string primary_identifier() const;
};
/// Last part of the PDB path that a linker recorded.
[[nodiscard]] std::string recorded_pdb_name(std::string_view recorded_path);

struct IdentityComparison {
    IdentityVerdict verdict{IdentityVerdict::Unproven};
    std::vector<IdentityEvidence> evidence{};
    std::string disk_identifier{};
    std::string live_identifier{};
    std::string summary{};
    std::vector<std::string> mismatches{};
    [[nodiscard]] bool verified() const noexcept { return verdict == IdentityVerdict::Verified; }
    [[nodiscard]] bool mismatched() const noexcept {
        return verdict == IdentityVerdict::Mismatched;
    }
};
[[nodiscard]] TargetDescriptor describe_image(const IBinaryImage& image);
/// Extract `ImageIdentity` from a parsed `IBinaryImage` and optional raw file bytes.
[[nodiscard]] ImageIdentity
extract_image_identity(const IBinaryImage& image,
                       std::span<const std::uint8_t> raw_file_bytes = {});

/// Compare on-disk vs. live/mapped `ImageIdentity` records and flag build-ID,
/// RSDS GUID+Age, or PE header mismatches so stale/rebuilt disk binaries are never
/// silently conflated with live process memory.
[[nodiscard]] IdentityComparison compare_image_identity(const ImageIdentity& disk_identity,
                                                        const ImageIdentity& live_identity);
} // namespace peelf
