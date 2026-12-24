#include <algorithm>
#include <format>
#include <peelf/foundation/sha256.hpp>
#include <peelf/images/common/image_identity.hpp>
namespace peelf {
namespace {
[[nodiscard]] std::string bytes_to_lower_hex(std::span<const std::uint8_t> bytes) {
    std::string out;
    out.reserve(bytes.size() * 2u);
    for (const std::uint8_t b : bytes) {
        out += std::format("{:02x}", static_cast<unsigned int>(b));
    }
    return out;
}
[[nodiscard]] std::uint32_t read_note_u32(std::span<const std::uint8_t> desc, std::size_t offset,
                                          Endianness endian) noexcept {
    if (offset + 4u > desc.size()) {
        return 0xFFFF'FFFFu;
    }
    if (endian == Endianness::Big) {
        return (static_cast<std::uint32_t>(desc[offset]) << 24u) |
               (static_cast<std::uint32_t>(desc[offset + 1u]) << 16u) |
               (static_cast<std::uint32_t>(desc[offset + 2u]) << 8u) |
               static_cast<std::uint32_t>(desc[offset + 3u]);
    }
    return static_cast<std::uint32_t>(desc[offset]) |
           (static_cast<std::uint32_t>(desc[offset + 1u]) << 8u) |
           (static_cast<std::uint32_t>(desc[offset + 2u]) << 16u) |
           (static_cast<std::uint32_t>(desc[offset + 3u]) << 24u);
}

void classify_elf_abi_and_os(const IBinaryImage& image, TargetDescriptor& profile) {
    const ElfHeader* ehdr = image.elf_header();
    const std::uint8_t os_abi = ehdr != nullptr ? ehdr->os_abi : 0u;
    profile.raw_elf_os_abi = os_abi;

    switch (os_abi) {
    case 3u: // ELFOSABI_GNU / ELFOSABI_LINUX
        profile.os = OsKind::Linux;
        profile.abi = AbiKind::GnuLinux;
        return;
    case 9u: // ELFOSABI_FREEBSD
        profile.os = OsKind::FreeBsd;
        profile.abi = AbiKind::FreeBsd;
        return;
    case 12u: // ELFOSABI_OPENBSD
        profile.os = OsKind::OpenBsd;
        profile.abi = AbiKind::OpenBsd;
        return;
    case 2u: // ELFOSABI_NETBSD
        profile.os = OsKind::NetBsd;
        profile.abi = AbiKind::NetBsd;
        return;
    case 6u: // ELFOSABI_SOLARIS
        profile.os = OsKind::Solaris;
        profile.abi = AbiKind::Solaris;
        return;
    case 64u: // ELFOSABI_ARM_AEABI
        profile.os = OsKind::Unknown;
        profile.abi = AbiKind::ArmEabi;
        break;
    case 255u: // ELFOSABI_STANDALONE
        profile.os = OsKind::BareMetal;
        profile.abi = AbiKind::Standalone;
        return;
    default:
        break;
    }

    // Inspect ELF notes for explicit OS tags (.note.ABI-tag, FreeBSD/OpenBSD/NetBSD/Android notes).
    // Never infer OsKind::Linux when EI_OSABI == ELFOSABI_NONE (0) and no OS note is present!
    for (const ElfNote& note : image.elf_notes()) {
        if ((note.name == "Android" || note.name.starts_with("Android")) && note.type == 1u) {
            profile.os = OsKind::Android;
            profile.abi =
                profile.architecture == Architecture::ARM ? AbiKind::ArmEabi : AbiKind::GnuLinux;
            return;
        }
        if (note.name == "FreeBSD" || note.name.starts_with("FreeBSD")) {
            profile.os = OsKind::FreeBsd;
            profile.abi = AbiKind::FreeBsd;
            return;
        }
        if (note.name == "OpenBSD" || note.name.starts_with("OpenBSD")) {
            profile.os = OsKind::OpenBsd;
            profile.abi = AbiKind::OpenBsd;
            return;
        }
        if (note.name == "NetBSD" || note.name.starts_with("NetBSD")) {
            profile.os = OsKind::NetBsd;
            profile.abi = AbiKind::NetBsd;
            return;
        }
        // NT_GNU_ABI_TAG == 1, owner "GNU": descriptor[0..3] = OS (0=Linux, 1=Hurd, 2=Solaris,
        // 3=FreeBSD, 4=NetBSD)
        if ((note.name == "GNU" || note.name.starts_with("GNU")) && note.type == 1u &&
            note.descriptor.size() >= 16u) {
            const std::uint32_t gnu_os = read_note_u32(note.descriptor, 0u, image.endianness());
            switch (gnu_os) {
            case 0u:
                profile.os = OsKind::Linux;
                profile.abi = AbiKind::GnuLinux;
                return;
            case 2u:
                profile.os = OsKind::Solaris;
                profile.abi = AbiKind::Solaris;
                return;
            case 3u:
                profile.os = OsKind::FreeBsd;
                profile.abi = AbiKind::FreeBsd;
                return;
            case 4u:
                profile.os = OsKind::NetBsd;
                profile.abi = AbiKind::NetBsd;
                return;
            default:
                break;
            }
        }
    }

    // Also inspect PT_INTERP when explicitly pointing to a known dynamic loader ABI,
    // while keeping bare/freestanding ELFOSABI_NONE files at OsKind::Unknown.
    profile.os_basis = FactBasis::Inferred;
    const std::string_view interp = image.elf_interpreter();
    if (!interp.empty()) {
        if (interp.find("ld-linux") != std::string_view::npos ||
            interp.find("ld-musl") != std::string_view::npos) {
            profile.os = OsKind::Linux;
            profile.abi = AbiKind::GnuLinux;
            return;
        }
        if (interp.find("/system/bin/linker") != std::string_view::npos) {
            profile.os = OsKind::Android;
            profile.abi =
                profile.architecture == Architecture::ARM ? AbiKind::ArmEabi : AbiKind::GnuLinux;
            return;
        }
        if (interp.find("ld-elf.so") != std::string_view::npos &&
            interp.find("freebsd") != std::string_view::npos) {
            profile.os = OsKind::FreeBsd;
            profile.abi = AbiKind::FreeBsd;
            return;
        }
    }

    profile.os = OsKind::Unknown;
    if (profile.abi == AbiKind::Unknown) {
        if (profile.architecture == Architecture::ARM) {
            profile.abi = AbiKind::ArmEabi;
        } else if (profile.architecture == Architecture::ARM64) {
            profile.abi = AbiKind::AArch64SysV;
        } else if (os_abi == 0u) {
            profile.abi = AbiKind::SysV;
        }
    }
}

} // namespace
TargetDescriptor describe_image(const IBinaryImage& input) {
    const auto* image = &input;
    TargetDescriptor p;
    p.layout_basis = FactBasis::Declared;
    p.os_basis = FactBasis::Declared;
    p.abi_basis = FactBasis::Declared;
    if (image->is_universal_slice())
        p.slice_index = image->container_slice_index();
    p.format = image->format();
    p.image_kind = image->kind();
    p.architecture = image->architecture();
    p.endianness = image->endianness();
    p.address_width = image->is_64bit() ? AddressWidth::Bits64 : AddressWidth::Bits32;

    if (p.format == Format::PE) {
        // PE Subsystem == 1 (NATIVE) may represent kernel/boot drivers; user-mode PE targets
        // Windows.
        const PeHeader* pe = image->pe_header();
        if (pe != nullptr && (pe->subsystem >= 10u && pe->subsystem <= 13u)) {
            p.os = OsKind::BareMetal; // EFI application / driver / ROM
        } else {
            p.os = OsKind::Windows;
        }
        p.abi =
            p.address_width == AddressWidth::Bits64 ? AbiKind::PeWindows64 : AbiKind::PeWindows32;
    } else if (p.format == Format::ELF) {
        classify_elf_abi_and_os(*image, p);
    } else if (p.format == Format::MachO) {
        p.os = OsKind::Darwin;
        p.os_basis = FactBasis::Inferred;
        if (const auto* h = image->macho_header()) {
            const auto subtype = h->cpu_subtype & 0xffffffu;
            if (p.architecture == Architecture::ARM64 && subtype == 2)
                p.isa_variant = "arm64e";
            if (p.architecture == Architecture::X86_64 && subtype == 8)
                p.isa_variant = "x86_64h";
        }
        if (p.architecture == Architecture::ARM64) {
            p.abi = AbiKind::AArch64SysV;
        } else if (p.architecture == Architecture::ARM) {
            p.abi = AbiKind::ArmEabi;
        } else {
            p.abi = AbiKind::SysV;
        }
    }

    if (p.os == OsKind::Unknown)
        p.os_basis = FactBasis::Unknown;
    if (p.abi == AbiKind::Unknown)
        p.abi_basis = FactBasis::Unknown;
    else if (p.format == Format::ELF && p.raw_elf_os_abi == 0)
        p.abi_basis = FactBasis::Inferred;
    return p;
}
std::string ImageIdentity::primary_identifier() const {
    if (!elf_build_id_hex.empty()) {
        return std::format("build-id:{}", elf_build_id_hex);
    }
    if (!macho_uuid_hex.empty()) {
        return std::format("uuid:{}", macho_uuid_hex);
    }
    if (!codeview_guid_hex.empty()) {
        return std::format("rsds:{}:{}", codeview_guid_hex, codeview_age.value_or(0u));
    }
    if (pe_time_date_stamp.has_value() && pe_size_of_image.has_value()) {
        return std::format("pe-ts:{:08x}-sz:{:08x}", *pe_time_date_stamp, *pe_size_of_image);
    }
    if (!file_sha256.empty()) {
        return std::format("sha256:{}", file_sha256.substr(0u, 16u));
    }
    return {};
}

std::string recorded_pdb_name(std::string_view recorded_path) {
    return std::string(recorded_path.substr(recorded_path.find_last_of("\\/") + 1u));
}

ImageIdentity extract_image_identity(const IBinaryImage& image,
                                     std::span<const std::uint8_t> raw_file_bytes) {
    ImageIdentity id;
    id.format = image.format();
    id.architecture = image.architecture();
    id.address_width = image.is_64bit() ? AddressWidth::Bits64 : AddressWidth::Bits32;
    id.endianness = image.endianness();

    if (!raw_file_bytes.empty()) {
        id.file_sha256 = sha256_hex(raw_file_bytes);
    }

    if (image.format() == Format::PE) {
        if (const PeHeader* hdr = image.pe_header(); hdr != nullptr) {
            id.pe_time_date_stamp = hdr->time_date_stamp;
            id.pe_size_of_image = hdr->size_of_image;
            id.pe_checksum = hdr->checksum;
        }
        for (const PeDebugDirectory& dbg : image.pe_debug_directories()) {
            // IMAGE_DEBUG_TYPE_CODEVIEW == 2, 'RSDS' == 0x53445352
            if (dbg.type == 2u &&
                std::ranges::any_of(dbg.codeview_guid, [](auto byte) { return byte != 0; })) {
                id.codeview_guid_hex = bytes_to_lower_hex(dbg.codeview_guid);
                id.codeview_age = dbg.codeview_age;
                id.codeview_pdb_name = recorded_pdb_name(dbg.codeview_pdb_path);
                break;
            }
        }
    } else if (image.format() == Format::ELF) {
        for (const ElfNote& note : image.elf_notes()) {
            // NT_GNU_BUILD_ID == 3, owner == "GNU"
            if (note.type == 3u && (note.name == "GNU" || note.name.starts_with("GNU")) &&
                !note.descriptor.empty()) {
                id.elf_build_id_hex = bytes_to_lower_hex(note.descriptor);
                break;
            }
        }
        if (const GnuDebugLink* dlink = image.gnu_debuglink(); dlink != nullptr) {
            id.elf_gnu_debuglink_crc32 = dlink->crc32;
        }
    } else if (image.format() == Format::MachO) {
        if (const MachOHeader* mhdr = image.macho_header(); mhdr != nullptr) {
            id.macho_cpu_type = mhdr->cpu_type;
            id.macho_cpu_subtype = mhdr->cpu_subtype;
        }
        if (const auto uuid = image.macho_uuid(); uuid.has_value()) {
            id.macho_uuid_hex = bytes_to_lower_hex(*uuid);
        }
    }

    return id;
}

IdentityComparison compare_image_identity(const ImageIdentity& disk, const ImageIdentity& live) {
    IdentityComparison result;
    result.disk_identifier = disk.primary_identifier();
    result.live_identifier = live.primary_identifier();
    bool strong = false;
    auto check = [&](std::string field, const auto& a, const auto& b, bool identifier = false) {
        auto& item = result.evidence.emplace_back(std::move(field), std::format("{}", a),
                                                  std::format("{}", b), a == b);
        if (!item.equal)
            result.mismatches.push_back(std::format("{} mismatch: disk={} vs recorded={}",
                                                    item.field, item.candidate, item.recorded));
        strong |= identifier;
    };
    if (disk.format != Format::Unknown && live.format != Format::Unknown)
        check("Format", to_string(disk.format), to_string(live.format));
    if (disk.architecture != Architecture::Unknown && live.architecture != Architecture::Unknown) {
        check("architecture", to_string(disk.architecture), to_string(live.architecture));
        check("Address width", static_cast<int>(disk.address_width),
              static_cast<int>(live.address_width));
        check("Byte order", to_string(disk.endianness), to_string(live.endianness));
    }
    if (!disk.elf_build_id_hex.empty() && !live.elf_build_id_hex.empty())
        check("ELF build ID (.note.gnu.build-id)", disk.elf_build_id_hex, live.elf_build_id_hex,
              true);
    if (!disk.codeview_guid_hex.empty() && !live.codeview_guid_hex.empty()) {
        check("PE CodeView RSDS", disk.codeview_guid_hex, live.codeview_guid_hex);
        if (disk.codeview_age && live.codeview_age)
            check("RSDS age", *disk.codeview_age, *live.codeview_age, true);
    }
    const bool both_sizes = disk.pe_size_of_image && live.pe_size_of_image;
    if (disk.pe_time_date_stamp && live.pe_time_date_stamp)
        check("PE TimeDateStamp", *disk.pe_time_date_stamp, *live.pe_time_date_stamp, both_sizes);
    if (both_sizes)
        check("PE SizeOfImage", *disk.pe_size_of_image, *live.pe_size_of_image);
    if (disk.pe_checksum && live.pe_checksum && *disk.pe_checksum && *live.pe_checksum)
        check("PE checksum", *disk.pe_checksum, *live.pe_checksum);
    if (disk.macho_cpu_type && live.macho_cpu_type)
        check("Mach-O CPU", *disk.macho_cpu_type, *live.macho_cpu_type);
    if (disk.macho_cpu_subtype && live.macho_cpu_subtype)
        check("Mach-O CPU subtype", *disk.macho_cpu_subtype, *live.macho_cpu_subtype);
    if (!disk.macho_uuid_hex.empty() && !live.macho_uuid_hex.empty())
        check("Mach-O LC_UUID", disk.macho_uuid_hex, live.macho_uuid_hex, true);
    if (!disk.file_sha256.empty() && !live.file_sha256.empty())
        check("SHA-256", disk.file_sha256, live.file_sha256, true);
    if (!result.mismatches.empty()) {
        result.verdict = IdentityVerdict::Mismatched;
        result.summary = result.mismatches.front();
    } else if (strong) {
        result.verdict = IdentityVerdict::Verified;
        result.summary = "Backing image identity verified (" + result.live_identifier + ")";
    } else
        result.summary = "No strong build identifier present in both images";
    return result;
}
} // namespace peelf
