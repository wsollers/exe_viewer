#include <peelf/symbols/discovery/module_symbols.hpp>

#include <peelf/foundation/format_hex.hpp>
#include <peelf/storage/bytes.hpp>
#include <peelf/symbols/demangle/demangle.hpp>
#include <peelf/symbols/discovery/debug_symbols.hpp>
#include <peelf/symbols/dwarf/dwarf.hpp>
#include <peelf/symbols/pdb/pdb.hpp>

#include <algorithm>
#include <atomic>
#include <exception>
#include <mutex>
#include <optional>
#include <ranges>
#include <thread>
#include <tuple>
#include <utility>

namespace viewer {
namespace {

using SymbolList = std::vector<DebugSymbol>;

[[nodiscard]] peelf::Result<SymbolList> load_pdb_names(const std::filesystem::path& path,
                                                       const peelf::ImageIdentity& module) {
    auto pdb = peelf::parse_pdb_file(path);
    if (!pdb) {
        return std::unexpected(pdb.error());
    }
    if (peelf::compare_pdb_identity(pdb->identity, module) != peelf::IdentityVerdict::Verified) {
        return peelf::make_error("The PDB does not belong to this module");
    }
    SymbolList names;
    names.reserve(pdb->symbols.size());
    for (peelf::PdbSymbol& symbol : pdb->symbols) {
        if (symbol.relative_address != 0 && !symbol.name.empty()) {
            names.push_back({.name = std::move(symbol.name),
                             .relative_virtual_address = symbol.relative_address,
                             .size = symbol.byte_size,
                             .function = symbol.is_function,
                             .library = std::move(symbol.library_name)});
        }
    }
    return names;
}

[[nodiscard]] peelf::Result<SymbolList> load_elf_names(const std::filesystem::path& path,
                                                       const peelf::ImageIdentity& module) {
    const auto file = peelf::storage::load_file(path, peelf::storage::image_limit);
    if (!file) {
        return std::unexpected(file.error());
    }
    const auto image = peelf::parse_image(file->bytes());
    if (!image) {
        return std::unexpected(image.error());
    }
    if (peelf::extract_image_identity(**image).elf_build_id_hex != module.elf_build_id_hex) {
        return peelf::make_error("The debug file does not belong to this module");
    }
    // The symbol table names every function and is much faster to read than DWARF.
    if (auto names = symbol_table_names(**image); !names.empty()) {
        return names;
    }
    auto dwarf = load_dwarf_debug_symbols_from_image(**image, file->bytes(), **image);
    if (dwarf.status != DebugSymbolLoadStatus::Loaded) {
        return peelf::make_error(dwarf.diagnostic);
    }
    return std::move(dwarf.symbols);
}

[[nodiscard]] ModuleSymbols fetch_one(peelf::SymbolStore& store, const ModuleSymbolTarget& target,
                                      const std::stop_token& stop) {
    ModuleSymbols result{.name = target.name,
                         .identity = target.identity,
                         .base_address = target.base_address,
                         .size = target.size};
    try {
        if (stop.stop_requested()) {
            result.fetch.status = peelf::SymbolFetchStatus::Cancelled;
            return result;
        }
        result.fetch = store.fetch(target.identity, target.name, stop);
        if (stop.stop_requested()) {
            result.fetch = {.status = peelf::SymbolFetchStatus::Cancelled};
            return result;
        }
        if (!result.fetch.available()) {
            return result;
        }
        auto symbols = load_module_symbols(result.fetch.path, target.identity, target.base_address);
        if (stop.stop_requested()) {
            result.fetch = {.status = peelf::SymbolFetchStatus::Cancelled};
        } else if (symbols) {
            result.symbols = std::move(*symbols);
        } else {
            result.problem = symbols.error().message;
        }
    } catch (const std::exception& error) {
        // Runs on a worker thread. One damaged or huge file must not end the others.
        result.fetch.status = peelf::SymbolFetchStatus::Failed;
        result.fetch.detail = error.what();
    } catch (...) {
        result.fetch.status = peelf::SymbolFetchStatus::Failed;
        result.fetch.detail = "Symbol provider failed";
    }
    return result;
}

} // namespace

peelf::Result<std::vector<DebugSymbol>> load_module_symbols(const std::filesystem::path& debug_file,
                                                            const peelf::ImageIdentity& module,
                                                            std::uint64_t base_address) {
    if (module.codeview_guid_hex.empty() && module.elf_build_id_hex.empty()) {
        return peelf::make_error("The module records no PDB or build ID to compare");
    }
    auto names = module.codeview_guid_hex.empty() ? load_elf_names(debug_file, module)
                                                  : load_pdb_names(debug_file, module);
    if (!names) {
        return names;
    }
    auto placed = rebase_debug_symbols(*names, base_address);
    std::ranges::sort(placed, [](const DebugSymbol& a, const DebugSymbol& b) {
        return std::tie(a.virtual_address, a.name) < std::tie(b.virtual_address, b.name);
    });
    const auto repeated = std::ranges::unique(placed, [](const auto& a, const auto& b) {
        return a.virtual_address == b.virtual_address && a.name == b.name;
    });
    placed.erase(repeated.begin(), repeated.end());
    return placed;
}

std::vector<ModuleSymbols> fetch_module_symbols(peelf::SymbolStore& store,
                                                std::span<const ModuleSymbolTarget> targets,
                                                std::stop_token stop,
                                                const ModuleSymbolProgress& progress) {
    std::vector<ModuleSymbols> results(targets.size());
    std::atomic<std::size_t> next = 0;
    std::mutex progress_mutex;
    std::size_t done = 0;
    std::exception_ptr worker_error;
    const auto work = [&] {
        for (std::size_t i = next++; i < targets.size(); i = next++) {
            try {
                results[i] = fetch_one(store, targets[i], stop);
            } catch (...) {
                // Even constructing a module result can fail before the provider runs.
                const std::scoped_lock lock(progress_mutex);
                if (!worker_error) {
                    worker_error = std::current_exception();
                }
                return;
            }
            const std::scoped_lock lock(progress_mutex);
            if (worker_error) {
                return;
            }
            ++done;
            if (progress) {
                try {
                    progress(done, targets.size(), results[i]);
                } catch (...) {
                    worker_error = std::current_exception();
                    return;
                }
            }
        }
    };
    // Most of the time is spent waiting for servers. Few enough not to burden a public one.
    constexpr std::size_t kMostWorkers = 4;
    {
        std::vector<std::jthread> workers;
        for (std::size_t i = 1; i < std::min(kMostWorkers, targets.size()); ++i) {
            workers.emplace_back(work);
        }
        work();
    }
    if (worker_error) {
        std::rethrow_exception(worker_error);
    }
    return results;
}

std::string ModuleSymbolMatch::label(bool demangle) const {
    auto text =
        module->name + "!" + (demangle ? peelf::demangle_or_raw(symbol->name) : symbol->name);
    if (offset != 0) {
        text += "+" + peelf::format_hex(offset);
    }
    return text;
}

std::optional<ModuleSymbolMatch> find_module_symbol(std::span<const ModuleSymbols> modules,
                                                    std::uint64_t address) {
    // Public PDB symbols have no size, so only a nearby one is believed.
    constexpr std::uint64_t kUnknownSizeReach = 0x4000;
    for (const ModuleSymbols& module : modules) {
        if (address < module.base_address || address - module.base_address >= module.size) {
            continue;
        }
        const auto after =
            std::ranges::upper_bound(module.symbols, address, {}, &DebugSymbol::virtual_address);
        if (after == module.symbols.begin()) {
            continue;
        }
        const std::uint64_t start = std::prev(after)->virtual_address;
        const std::ranges::subrange same_start(
            std::ranges::lower_bound(module.symbols, start, {}, &DebugSymbol::virtual_address),
            after);
        const auto best = std::ranges::max_element(
            same_start, {}, [](const DebugSymbol& s) { return std::pair(s.function, s.size); });
        const std::uint64_t reach = best->size != 0 ? best->size : kUnknownSizeReach;
        if (address - start < reach) {
            return ModuleSymbolMatch{&module, &*best, address - start};
        }
    }
    return std::nullopt;
}

} // namespace viewer
