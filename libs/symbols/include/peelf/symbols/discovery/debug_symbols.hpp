#pragma once

#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <peelf/images/common/image_identity.hpp>

#include <peelf/symbols/index/symbol_index.hpp>
#include <peelf/symbols/index/data_types.hpp>
#include <peelf/symbols/index/function_prototype.hpp>

namespace peelf {
struct DwarfSectionViews;
}

namespace viewer {

enum class DebugSymbolLoadStatus : std::uint8_t {
    Loaded,
    FileNotFound,
    UnsupportedFormat,
    BackendUnavailable,
    BackendError,
    IdentityMismatch
};

struct SourceLineMapping {
    std::uint64_t virtual_address = 0;
    std::uint64_t relative_virtual_address = 0;
    std::string file_path{};
    std::string file_name{};
    std::uint32_t line = 0;
    std::uint32_t column = 0;
    bool is_stmt = true;
};

struct DebugVariableRecord {
    std::string name{};
    std::string type_name{};
    std::uint64_t byte_size = 0;
    std::string location{};
    std::optional<std::int64_t> frame_offset{};
    bool is_parameter = false;
    bool is_buffer = false;
};

struct DebugFunctionVariableSet {
    std::string name{};
    std::uint64_t virtual_address = 0;
    std::uint64_t relative_virtual_address = 0;
    std::uint64_t byte_size = 0;
    std::string return_or_signature_type{};
    std::string source_kind{}; // "dwarf" or "pdb"
    // Absent when the debug information leaves out how the function is called.
    std::optional<peelf::FunctionPrototype> prototype{};
    std::vector<DebugVariableRecord> parameters{};
    std::vector<DebugVariableRecord> locals{};
};

enum class PdbProvider : std::uint8_t { Portable, Dia };
struct DebugSymbolLoadResult {
    DebugSymbolLoadStatus status = DebugSymbolLoadStatus::BackendError;
    std::vector<DebugSymbol> symbols{};
    std::vector<DataTypeRecord> types{};
    std::vector<SourceLineMapping> lines{};
    std::vector<DebugFunctionVariableSet> function_variables{};
    std::string diagnostic{};
    peelf::IdentityVerdict identity{peelf::IdentityVerdict::Unproven};
    std::string provider{};
    unsigned provider_version{1};
    // Digest of the input consumed by the portable parser, never a later path read.
    std::string source_sha256{};
};

[[nodiscard]] std::optional<std::filesystem::path>
find_local_codeview_pdb(const peelf::IBinaryImage& image, const std::filesystem::path& image_path,
                        std::span<const std::filesystem::path> symbol_roots = {},
                        const std::filesystem::path& sysroot = {});

[[nodiscard]] std::optional<std::filesystem::path> find_local_elf_debug_file(
    const peelf::IBinaryImage& image,
    const std::filesystem::path& image_path,
    std::span<const std::filesystem::path> extra_search_dirs = {});

[[nodiscard]] std::optional<std::filesystem::path> find_local_debug_symbols_file(
    const peelf::IBinaryImage& image,
    const std::filesystem::path& image_path);

[[nodiscard]] DebugSymbolLoadResult
load_pdb_debug_symbols(const std::filesystem::path& pdb_path, const peelf::IBinaryImage& image,
                       PdbProvider provider = PdbProvider::Portable);

[[nodiscard]] DebugSymbolLoadResult load_dwarf_debug_symbols_from_image(
    const peelf::IBinaryImage& dwarf_source_image,
    std::span<const std::uint8_t> dwarf_source_bytes,
    const peelf::IBinaryImage& target_image,
    std::string_view diagnostic_label = {},
    std::shared_ptr<const peelf::DwarfSectionViews> supplementary = {});

/// Functions and variables in the ELF symbol table of a debug file. Stripping a program moves the
/// table there, and it names functions that have no DWARF, such as those written in assembly.
/// Relative addresses start at the file's own image base.
[[nodiscard]] std::vector<DebugSymbol> symbol_table_names(const peelf::IBinaryImage& debug_image);

[[nodiscard]] DebugSymbolLoadResult load_dwarf_debug_symbols(const std::filesystem::path& debug_path,
                                                             const peelf::IBinaryImage& target_image);

[[nodiscard]] DebugSymbolLoadResult load_debug_symbols_file(const std::filesystem::path& debug_path,
                                                            const peelf::IBinaryImage& target_image);

[[nodiscard]] std::vector<DebugSymbol> rebase_debug_symbols(std::span<const DebugSymbol> symbols,
                                                            std::uint64_t image_base);

// Rebases in place. A function that does not fit in the address space gets address zero.
void rebase_debug_functions(std::span<DebugFunctionVariableSet> functions,
                            std::uint64_t image_base);

[[nodiscard]] std::vector<SourceLineMapping> rebase_source_lines(std::span<const SourceLineMapping> lines,
                                                                 std::uint64_t image_base);

[[nodiscard]] const char* to_string(DebugSymbolLoadStatus status) noexcept;

} // namespace viewer
