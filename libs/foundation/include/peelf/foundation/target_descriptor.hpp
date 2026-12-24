#pragma once
#include <optional>
#include <peelf/foundation/target_layout.hpp>
#include <string>
namespace peelf {
enum class FactBasis : std::uint8_t { Unknown, Declared, Inferred, UserSupplied };
/// Execution or inspection backend hosting the current target.
enum class BackendKind : std::uint8_t {
    StaticFile = 0,
    LiveNativeReadOnly,
    CrashDumpMinidump,
    CrashDumpElfCore,
    CrashDumpMachOCore,
    ActiveDebugger,
    RemoteGdbRsp,
    Unknown,
    GdbRemote = RemoteGdbRsp,
};

using TargetSessionKind = BackendKind;

[[nodiscard]] constexpr std::string_view to_string(BackendKind kind) noexcept {
    switch (kind) {
    case BackendKind::StaticFile:
        return "StaticFile";
    case BackendKind::LiveNativeReadOnly:
        return "LiveNativeReadOnly";
    case BackendKind::CrashDumpMinidump:
        return "CrashDumpMinidump";
    case BackendKind::CrashDumpElfCore:
        return "CrashDumpElfCore";
    case BackendKind::CrashDumpMachOCore:
        return "CrashDumpMachOCore";
    case BackendKind::ActiveDebugger:
        return "ActiveDebugger";
    case BackendKind::RemoteGdbRsp:
        return "RemoteGdbRsp";
    case BackendKind::Unknown:
        return "Unknown";
    }
    return "Unknown";
}

[[nodiscard]] constexpr bool is_crash_dump_backend(BackendKind kind) noexcept {
    return kind == BackendKind::CrashDumpMinidump || kind == BackendKind::CrashDumpElfCore ||
           kind == BackendKind::CrashDumpMachOCore;
}

/// ABI classification for a binary image or live session.
enum class AbiKind : std::uint8_t {
    Unknown = 0,
    PeWindows32,
    PeWindows64,
    SysV,
    GnuLinux,
    ArmEabi,
    AArch64SysV,
    FreeBsd,
    OpenBsd,
    NetBsd,
    Solaris,
    Standalone,
};

[[nodiscard]] constexpr std::string_view to_string(AbiKind abi) noexcept {
    switch (abi) {
    case AbiKind::Unknown:
        return "Unknown";
    case AbiKind::PeWindows32:
        return "PeWindows32";
    case AbiKind::PeWindows64:
        return "PeWindows64";
    case AbiKind::SysV:
        return "SysV";
    case AbiKind::GnuLinux:
        return "GnuLinux";
    case AbiKind::ArmEabi:
        return "ArmEabi";
    case AbiKind::AArch64SysV:
        return "AArch64SysV";
    case AbiKind::FreeBsd:
        return "FreeBsd";
    case AbiKind::OpenBsd:
        return "OpenBsd";
    case AbiKind::NetBsd:
        return "NetBsd";
    case AbiKind::Solaris:
        return "Solaris";
    case AbiKind::Standalone:
        return "Standalone";
    }
    return "Unknown";
}

/// Operating system classification. Never inferred merely from `Format::ELF` without
/// explicit `EI_OSABI`, `.note.ABI-tag`, crash-dump metadata, or a live OS session.
enum class OsKind : std::uint8_t {
    Unknown = 0,
    Windows,
    Linux,
    Darwin,
    FreeBsd,
    OpenBsd,
    NetBsd,
    Solaris,
    Android,
    BareMetal,
};

[[nodiscard]] constexpr std::string_view to_string(OsKind os) noexcept {
    switch (os) {
    case OsKind::Unknown:
        return "Unknown";
    case OsKind::Windows:
        return "Windows";
    case OsKind::Linux:
        return "Linux";
    case OsKind::Darwin:
        return "Darwin";
    case OsKind::FreeBsd:
        return "FreeBsd";
    case OsKind::OpenBsd:
        return "OpenBsd";
    case OsKind::NetBsd:
        return "NetBsd";
    case OsKind::Solaris:
        return "Solaris";
    case OsKind::Android:
        return "Android";
    case OsKind::BareMetal:
        return "BareMetal";
    }
    return "Unknown";
}

/// Complete target profile tuple `(Format, ImageKind, Architecture, Endianness,
/// AddressWidth, AbiKind, OsKind, BackendKind)`.
struct TargetDescriptor {
    Format format{Format::Unknown};
    ImageKind image_kind{ImageKind::Unknown};
    Architecture architecture{Architecture::Unknown};
    Endianness endianness{Endianness::Little};
    AddressWidth address_width{AddressWidth::Bits64};
    AbiKind abi{AbiKind::Unknown};
    OsKind os{OsKind::Unknown};
    BackendKind backend{BackendKind::StaticFile};
    std::uint8_t raw_elf_os_abi{0};

    FactBasis layout_basis{};
    FactBasis os_basis{};
    FactBasis abi_basis{};
    std::optional<std::size_t> slice_index{};
    std::string isa_variant{};
    [[nodiscard]] constexpr std::uint8_t pointer_byte_size() const noexcept {
        return address_width == AddressWidth::Bits64 ? 8u : 4u;
    }

    [[nodiscard]] constexpr bool is_completely_specified() const noexcept {
        return format != Format::Unknown && architecture != Architecture::Unknown &&
               abi != AbiKind::Unknown && os != OsKind::Unknown && backend != BackendKind::Unknown;
    }

    auto operator<=>(const TargetDescriptor&) const = default;
};

} // namespace peelf
