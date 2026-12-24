#pragma once

#include <compare>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace peelf {

enum class Format { Unknown, PE, ELF, MachO };
using BinaryFormat = Format;
enum class ImageKind { Unknown, Executable, SharedLibrary, Object, Core };
enum class Architecture {
    Unknown,
    X86,
    X86_64,
    ARM,
    ARM64,
    RISCV32,
    RISCV64,
    PowerPC,
    PowerPC64,
    MIPS32,
    MIPS64
};
enum class Endianness { Little, Big };

[[nodiscard]] std::string_view to_string(Format f) noexcept;
[[nodiscard]] std::string_view to_string(ImageKind k) noexcept;
[[nodiscard]] std::string_view to_string(Architecture a) noexcept;
[[nodiscard]] std::string_view to_string(Endianness e) noexcept;

enum class AddressWidth : std::uint8_t {
    Bits32 = 32,
    Bits64 = 64,
};

[[nodiscard]] constexpr std::string_view to_string(AddressWidth width) noexcept {
    return width == AddressWidth::Bits64 ? "64-bit" : "32-bit";
}

struct TargetLayout {
    Architecture architecture{Architecture::Unknown};
    AddressWidth address_width{AddressWidth::Bits64};
    Endianness endianness{Endianness::Little};

    [[nodiscard]] constexpr std::size_t pointer_size() const noexcept {
        return address_width == AddressWidth::Bits64 ? 8u : 4u;
    }

    [[nodiscard]] constexpr bool is_64bit() const noexcept {
        return address_width == AddressWidth::Bits64;
    }

    [[nodiscard]] static constexpr TargetLayout from_arch(
        Architecture arch,
        bool is_64bit,
        Endianness endian = Endianness::Little) noexcept {
        return TargetLayout{
            .architecture = arch,
            .address_width = is_64bit ? AddressWidth::Bits64 : AddressWidth::Bits32,
            .endianness = endian,
        };
    }

    // Read only the target identity. Foundation has no dependency on a parser interface.
    template <typename Image>
        requires requires(const Image& image) {
            { image.architecture() } noexcept -> std::same_as<Architecture>;
            { image.is_64bit() } noexcept -> std::same_as<bool>;
            { image.endianness() } noexcept -> std::same_as<Endianness>;
        }
    [[nodiscard]] static constexpr TargetLayout from_image(const Image& image) noexcept {
        return from_arch(image.architecture(), image.is_64bit(), image.endianness());
    }

    auto operator<=>(const TargetLayout&) const = default;
};

}  // namespace peelf
