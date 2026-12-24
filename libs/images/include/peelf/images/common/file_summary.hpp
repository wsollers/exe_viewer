#pragma once

#include <cstdint>
#include <expected>
#include <filesystem>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <source_location>

#include <peelf/foundation/error.hpp>
#include <peelf/images/pe/pe_definitions.h>
#include <peelf/images/elf/elf_definitions.h>


#ifndef PEELF_VERSION_STRING
#define PEELF_VERSION_STRING "1.0.0"
#endif

namespace peelf {

inline constexpr std::string_view kVersionString = PEELF_VERSION_STRING;

enum class FileKind { Unknown, ELF, PE };

struct FileInfo {
    FileKind kind{FileKind::Unknown};
    std::variant<std::monostate, ElfSummary, PeSummary> summary{};
};

// Parse the header bytes of a PE / ELF image into a FileInfo summary.
[[nodiscard]] Result<FileInfo> parse_pe_bytes(std::span<const std::uint8_t> bytes);
[[nodiscard]] Result<FileInfo> parse_elf_bytes(std::span<const std::uint8_t> bytes);

[[nodiscard]] std::string_view to_string(FileKind k) noexcept;


} // namespace peelf
