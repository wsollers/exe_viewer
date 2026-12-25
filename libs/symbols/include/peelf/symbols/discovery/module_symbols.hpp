#pragma once

#include <peelf/foundation/error.hpp>
#include <peelf/images/common/image_identity.hpp>
#include <peelf/symbols/index/symbol_index.hpp>
#include <peelf/symbols/servers/symbol_server.hpp>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <span>
#include <stop_token>
#include <string>
#include <string_view>
#include <vector>

namespace viewer {

/// A module of a process or crash dump whose own file may not be available.
struct ModuleSymbolTarget {
    std::string name{};
    peelf::ImageIdentity identity{};
    std::uint64_t base_address = 0;
    std::uint64_t size = 0;
};

struct ModuleSymbols {
    std::string name{};
    peelf::ImageIdentity identity{};
    std::uint64_t base_address = 0;
    std::uint64_t size = 0;
    peelf::SymbolFetch fetch{};
    std::vector<DebugSymbol> symbols{}; ///< Sorted by address in the process.
    std::string problem{};              ///< Why an available file gave no symbols.
};

/// Reads the names in a debug file and places them where the module was loaded. Fails when the
/// file does not provably belong to the module.
[[nodiscard]] peelf::Result<std::vector<DebugSymbol>>
load_module_symbols(const std::filesystem::path& debug_file, const peelf::ImageIdentity& module,
                    std::uint64_t base_address);

/// Called from worker threads, one call at a time, after each module.
/// If the callback throws, notifications stop and the caller receives the exception after all
/// joins.
using ModuleSymbolProgress =
    std::function<void(std::size_t done, std::size_t total, const ModuleSymbols& latest)>;

/// Fetches and reads several modules at once. Results keep the order of `targets`.
[[nodiscard]] std::vector<ModuleSymbols>
fetch_module_symbols(peelf::SymbolStore& store, std::span<const ModuleSymbolTarget> targets,
                     std::stop_token stop = {}, const ModuleSymbolProgress& progress = {});

/// Module, name and offset of the symbol that covers `address`. Null when none is close enough.
struct ModuleSymbolMatch {
    const ModuleSymbols* module = nullptr;
    const DebugSymbol* symbol = nullptr;
    std::uint64_t offset = 0;

    /// `module!name+0x10`
    [[nodiscard]] std::string label(bool demangle = true) const;
};
[[nodiscard]] std::optional<ModuleSymbolMatch>
find_module_symbol(std::span<const ModuleSymbols> modules, std::uint64_t address);

} // namespace viewer
