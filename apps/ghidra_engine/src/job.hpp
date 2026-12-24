#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace ghidra_engine {

struct Region {
    std::uint64_t address{};
    std::uint64_t memory_size{};
    std::uint64_t file_offset{};
    std::uint64_t file_size{};
    bool writable{};
    bool executable{};

    [[nodiscard]] bool contains(std::uint64_t value) const noexcept {
        return value >= address && value - address < memory_size;
    }
};

enum class SymbolKind : std::uint8_t {
    Data = 0,
    Function = 1,
    ImportedFunctionSlot = 2, // The loader stores the address of an external function here.
    ImportedDataSlot = 3,     // The loader stores the address of an external variable here.
};

struct Symbol {
    std::uint64_t address{};
    std::uint64_t size{};
    SymbolKind kind{};
    bool thumb{};
    std::string name;
};

struct Member {
    std::uint64_t offset{};
    std::uint64_t size{};
    std::string name;
    std::string type;
};

struct Type {
    std::string name;
    std::uint64_t size{};
    bool is_union{};
    std::vector<Member> members;
};

// What the viewer asks for. Written by GhidraEngineDecompiler in libs/analysis.
struct Job {
    std::string language; // Ghidra language and compiler id, such as x86:LE:64:default:gcc.
    std::uint64_t address{};
    std::uint64_t size{}; // Zero when the end of the function is unknown.
    bool thumb{};
    std::string return_type;
    std::string parameters; // "(int count, char *name)", or empty when unknown.
    std::vector<Region> regions;
    std::vector<Symbol> symbols;
    std::vector<Type> types;
    std::string image;
};

// Throws std::runtime_error on malformed input.
[[nodiscard]] Job read_job(const std::string& job_path, const std::string& image_path);

} // namespace ghidra_engine
