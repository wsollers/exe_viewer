#include <peelf/foundation/target_layout.hpp>

namespace peelf {

std::string_view to_string(Format f) noexcept {
    switch (f) {
        case Format::PE:      return "PE";
        case Format::ELF:     return "ELF";
        case Format::MachO:   return "Mach-O";
        case Format::Unknown: return "Unknown";
    }
    return "Unknown";
}

std::string_view to_string(ImageKind k) noexcept {
    switch (k) {
        case ImageKind::Executable:    return "Executable";
        case ImageKind::SharedLibrary: return "Shared library";
        case ImageKind::Object:        return "Object";
        case ImageKind::Core:          return "Core dump";
        case ImageKind::Unknown:       return "Unknown";
    }
    return "Unknown";
}

std::string_view to_string(Architecture a) noexcept {
    switch (a) {
        case Architecture::X86:       return "x86";
        case Architecture::X86_64:    return "x86-64";
        case Architecture::ARM:       return "ARM";
        case Architecture::ARM64:     return "ARM64";
        case Architecture::RISCV32:   return "RISC-V 32";
        case Architecture::RISCV64:   return "RISC-V 64";
        case Architecture::PowerPC:   return "PowerPC";
        case Architecture::PowerPC64: return "PowerPC64";
        case Architecture::MIPS32:    return "MIPS32";
        case Architecture::MIPS64:    return "MIPS64";
        case Architecture::Unknown:   return "Unknown";
    }
    return "Unknown";
}

std::string_view to_string(Endianness e) noexcept {
    return e == Endianness::Big ? "big-endian" : "little-endian";
}

}  // namespace peelf
