#pragma once

// Builds a small x86-64 ELF file: a program, or the debug file that belongs to it.

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace peelf_test {

using Bytes = std::vector<std::uint8_t>;

template <class T> void put(Bytes& out, T value) {
    for (std::size_t i = 0; i < sizeof(T); ++i) {
        out.push_back(static_cast<std::uint8_t>(static_cast<std::uint64_t>(value) >> (8u * i)));
    }
}

inline void put_text(Bytes& out, std::string_view text) {
    out.insert(out.end(), text.begin(), text.end());
    out.push_back(0);
}

struct ElfSectionSpec {
    std::string name{};
    std::uint32_t type = 1; // SHT_PROGBITS
    std::uint64_t flags = 0;
    Bytes data{};
    std::uint32_t link = 0;
    std::uint64_t entry_size = 0;
};

struct ElfFunctionSpec {
    std::string name{};
    std::uint64_t address = 0;
    std::uint64_t size = 0;
};

struct DebugElfSpec {
    Bytes build_id{}; ///< The length must be a multiple of four.
    std::vector<ElfFunctionSpec> functions{};
    std::vector<ElfSectionSpec> sections{};
};

inline constexpr std::uint64_t kDebugElfCode = 0x1000; ///< Code covers this page and the next.

/// Code from `kDebugElfCode`, a build ID, and whatever the specification adds. The headers and the
/// build ID fit in the first 512 bytes, like in a program that is mapped into memory.
[[nodiscard]] inline Bytes make_debug_elf(const DebugElfSpec& spec) {
    constexpr std::size_t kHeader = 64;
    constexpr std::size_t kSegment = 56;
    constexpr std::size_t kSegments = 3;
    constexpr std::uint64_t kNotes = kHeader + kSegment * kSegments;

    Bytes note;
    put<std::uint32_t>(note, 4);
    put<std::uint32_t>(note, static_cast<std::uint32_t>(spec.build_id.size()));
    put<std::uint32_t>(note, 3); // NT_GNU_BUILD_ID
    put_text(note, "GNU");
    note.insert(note.end(), spec.build_id.begin(), spec.build_id.end());

    std::vector<ElfSectionSpec> sections = spec.sections;
    if (!spec.functions.empty()) {
        Bytes names{0};
        Bytes symbols(24);
        for (const auto& function : spec.functions) {
            put<std::uint32_t>(symbols, static_cast<std::uint32_t>(names.size()));
            put<std::uint8_t>(symbols, 0x12); // global function
            put<std::uint8_t>(symbols, 0);
            put<std::uint16_t>(symbols, 1);
            put<std::uint64_t>(symbols, function.address);
            put<std::uint64_t>(symbols, function.size);
            put_text(names, function.name);
        }
        // Section numbers start after the empty one.
        const auto strings = static_cast<std::uint32_t>(sections.size() + 2);
        sections.push_back({.name = ".symtab",
                            .type = 2,
                            .data = std::move(symbols),
                            .link = strings,
                            .entry_size = 24});
        sections.push_back({.name = ".strtab", .type = 3, .data = std::move(names)});
    }
    sections.push_back({.name = ".shstrtab", .type = 3});
    Bytes section_names{0};
    std::vector<std::uint32_t> name_offsets;
    for (const auto& section : sections) {
        name_offsets.push_back(static_cast<std::uint32_t>(section_names.size()));
        put_text(section_names, section.name);
    }
    sections.back().data = section_names;

    Bytes body = note;
    std::vector<std::uint64_t> offsets;
    for (const auto& section : sections) {
        offsets.push_back(kNotes + body.size());
        body.insert(body.end(), section.data.begin(), section.data.end());
    }
    const std::uint64_t section_table = kNotes + body.size();

    Bytes elf{0x7f, 'E', 'L', 'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    put<std::uint16_t>(elf, 3);  // ET_DYN
    put<std::uint16_t>(elf, 62); // EM_X86_64
    put<std::uint32_t>(elf, 1);
    put<std::uint64_t>(elf, kDebugElfCode);
    put<std::uint64_t>(elf, kHeader);
    put<std::uint64_t>(elf, section_table);
    put<std::uint32_t>(elf, 0);
    put<std::uint16_t>(elf, kHeader);
    put<std::uint16_t>(elf, kSegment);
    put<std::uint16_t>(elf, kSegments);
    put<std::uint16_t>(elf, 64);
    put<std::uint16_t>(elf, static_cast<std::uint16_t>(sections.size() + 1));
    put<std::uint16_t>(elf, static_cast<std::uint16_t>(sections.size()));

    const auto segment = [&](std::uint32_t type, std::uint32_t flags, std::uint64_t offset,
                             std::uint64_t address, std::uint64_t in_file, std::uint64_t size) {
        put(elf, type);
        put(elf, flags);
        put(elf, offset);
        put(elf, address);
        put(elf, address);
        put(elf, in_file);
        put(elf, size);
        put<std::uint64_t>(elf, 0x1000);
    };
    segment(1, 4, 0, 0, kNotes + note.size(), 0x1000);
    segment(1, 5, 0, kDebugElfCode, 0, 0x2000);
    segment(4, 4, kNotes, kNotes, note.size(), note.size());
    elf.insert(elf.end(), body.begin(), body.end());

    elf.resize(elf.size() + 64); // the empty section
    for (std::size_t i = 0; i < sections.size(); ++i) {
        put<std::uint32_t>(elf, name_offsets[i]);
        put<std::uint32_t>(elf, sections[i].type);
        put<std::uint64_t>(elf, sections[i].flags);
        put<std::uint64_t>(elf, 0);
        put<std::uint64_t>(elf, offsets[i]);
        put<std::uint64_t>(elf, sections[i].data.size());
        put<std::uint32_t>(elf, sections[i].link);
        put<std::uint32_t>(elf, 0);
        put<std::uint64_t>(elf, 1);
        put<std::uint64_t>(elf, sections[i].entry_size);
    }
    return elf;
}

} // namespace peelf_test
