#include <peelf/analysis/decompile/ghidra_engine_decompiler.hpp>

#include <peelf/analysis/decompile/structured_decompiler.hpp>
#include <peelf/platform/runtime_paths.hpp>
#include <peelf/storage/output.hpp>
#include <peelf/storage/workspace.hpp>

#include <algorithm>
#include <format>
#include <iterator>
#include <map>
#include <set>
#include <unordered_map>
#include <utility>

namespace viewer {
namespace {

enum class SymbolKind : int {
    Data = 0,
    Function = 1,
    ImportedFunctionSlot = 2,
    ImportedDataSlot = 3
};

void append_text(std::string& out, std::string_view text) {
    if (text.empty()) {
        out += '-';
        return;
    }
    for (const char c : text)
        std::format_to(std::back_inserter(out), "{:02x}", static_cast<unsigned char>(c));
}

struct NamedSymbol {
    const SymbolRecord* record{};
    SymbolKind kind{};
    int rank{};
};

[[nodiscard]] bool in_executable_memory(const DecompileImageLayout& layout, std::uint64_t address) {
    return std::ranges::any_of(layout.regions, [&](const DecompileMemoryRegion& region) {
        return region.executable && address >= region.address &&
               address - region.address < region.memory_size;
    });
}

// Several records can describe one address. Prefer a name from the user or from debug
// information, then a function, and only then an entry point or a section label.
[[nodiscard]] std::map<std::uint64_t, NamedSymbol> select_symbols(const DecompileRequest& request) {
    std::map<std::uint64_t, NamedSymbol> selected;
    const auto root = std::ranges::find_if(request.symbols, [&](const SymbolRecord& symbol) {
        return symbol.virtual_address == request.address && !symbol.name.empty();
    });
    for (const auto& symbol : request.symbols) {
        if (!symbol.virtual_address || symbol.name.empty() || symbol.name.starts_with('$'))
            continue;
        const bool known_function = symbol.function.value_or(false);
        // Import records name a loader slot. Those come from the layout instead. A stub in
        // the program that calls an import is a function with the import's name.
        if (symbol.external && !known_function)
            continue;
        // Branch targets inside the function carry its name, but no function starts there.
        if (root != request.symbols.end() && *symbol.virtual_address != request.address &&
            symbol.name == root->name)
            continue;
        const bool function =
            known_function ||
            (!symbol.function && in_executable_memory(request.layout, *symbol.virtual_address));
        if (!function && symbol.size == 0)
            continue;
        int rank = 2;
        if (symbol.source == SymbolSource::DebugSymbol)
            rank = 4;
        else if (known_function && symbol.source != SymbolSource::EntryPoint)
            rank = 3;
        else if (symbol.source == SymbolSource::EntryPoint)
            rank = 1;
        if (symbol.name.starts_with('.'))
            rank = 0;
        const NamedSymbol candidate{&symbol, function ? SymbolKind::Function : SymbolKind::Data,
                                    rank};
        auto [entry, inserted] = selected.try_emplace(*symbol.virtual_address, candidate);
        if (!inserted && entry->second.rank < rank)
            entry->second = candidate;
    }
    return selected;
}

} // namespace

std::string ghidra_language_id(peelf::Architecture architecture, peelf::Endianness endianness,
                               peelf::Format format) {
    using enum peelf::Architecture;
    const bool big = endianness == peelf::Endianness::Big;
    const bool windows = format == peelf::Format::PE;
    const std::string_view order = big ? "BE" : "LE";
    switch (architecture) {
    case X86:
        return windows ? "x86:LE:32:default:windows" : "x86:LE:32:default:gcc";
    case X86_64:
        return windows ? "x86:LE:64:default:windows" : "x86:LE:64:default:gcc";
    case ARM:
        return std::format("ARM:{}:32:v8:{}", order, windows && !big ? "windows" : "default");
    case ARM64:
        return std::format("AARCH64:{}:64:v8A:{}", order, windows && !big ? "windows" : "default");
    case MIPS32:
        return std::format("MIPS:{}:32:default:default", order);
    case MIPS64:
        return std::format("MIPS:{}:64:default:default", order);
    case PowerPC:
        return std::format("PowerPC:{}:32:default:default", order);
    case PowerPC64:
        return std::format("PowerPC:{}:64:default:default", order);
    case RISCV32:
        return big ? "" : "RISCV:LE:32:default:gcc";
    case RISCV64:
        return big ? "" : "RISCV:LE:64:default:gcc";
    case Unknown:
        break;
    }
    return {};
}

std::string encode_ghidra_engine_job(const DecompileRequest& request, std::string_view language) {
    std::string out = "PEELF_ENGINE 1\n";
    const auto append = [&]<typename... Args>(std::format_string<Args...> format, Args&&... args) {
        std::format_to(std::back_inserter(out), format, std::forward<Args>(args)...);
    };
    append_text(out, language);
    append("\n{} {} {}\n", request.address, request.function_size, request.thumb ? 1 : 0);
    append_text(out, request.function_override
                         ? std::string_view(request.function_override->return_type)
                         : "");
    out += ' ';
    append_text(out, request.function_override
                         ? std::string_view(request.function_override->signature_override)
                         : "");

    // Bytes without an image, such as code from a running just-in-time compiler.
    auto regions = request.layout.regions;
    if (regions.empty()) {
        regions.push_back({.address = request.address,
                           .memory_size = request.image_bytes.size(),
                           .file_offset = 0,
                           .file_size = request.image_bytes.size(),
                           .writable = false,
                           .executable = true});
    }
    append("\nregions {}\n", regions.size());
    for (const auto& region : regions) {
        append("{} {} {} {} {} {}\n", region.address, region.memory_size, region.file_offset,
               region.file_size, region.writable ? 1 : 0, region.executable ? 1 : 0);
    }

    const auto symbols = select_symbols(request);
    append("symbols {}\n", symbols.size() + request.layout.import_slots.size());
    const auto symbol = [&](std::uint64_t address, std::uint64_t size, SymbolKind kind, bool thumb,
                            std::string_view name) {
        append("{} {} {} {} ", address, size, static_cast<int>(kind), thumb ? 1 : 0);
        append_text(out, name);
        out += '\n';
    };
    for (const auto& [address, entry] : symbols)
        symbol(address, entry.record->size, entry.kind, entry.record->thumb, entry.record->name);
    for (const auto& slot : request.layout.import_slots)
        symbol(slot.address, 0,
               slot.data ? SymbolKind::ImportedDataSlot : SymbolKind::ImportedFunctionSlot, false,
               slot.name);

    // Large C++ programs repeat the same long type names in many thousands of functions.
    std::unordered_map<std::string_view, std::size_t> type_numbers;
    std::vector<std::string_view> type_names;
    const auto type_number = [&](std::string_view name) {
        const auto [entry, added] = type_numbers.try_emplace(name, type_names.size());
        if (added)
            type_names.push_back(name);
        return entry->second;
    };
    std::string prototypes;
    const auto append_types = [&](std::string_view type, std::string_view storage_type) {
        // Compilers differ in which argument of a call they evaluate first.
        const auto type_index = type_number(type);
        const auto storage_index = type_number(storage_type);
        std::format_to(std::back_inserter(prototypes), " {} {}", type_index, storage_index);
    };
    for (const auto& [address, prototype] : request.prototypes) {
        std::format_to(std::back_inserter(prototypes), "{} {} ", address,
                       prototype.variadic ? 1 : 0);
        append_text(prototypes, prototype.calling_convention);
        append_types(prototype.return_type, prototype.return_storage_type);
        std::format_to(std::back_inserter(prototypes), " parameters {}",
                       prototype.parameters.size());
        for (const auto& parameter : prototype.parameters) {
            prototypes += ' ';
            append_text(prototypes, parameter.name);
            append_types(parameter.type, parameter.storage_type);
        }
        prototypes += '\n';
    }
    append("type_names {}\n", type_names.size());
    for (const auto name : type_names) {
        append_text(out, name);
        out += '\n';
    }
    append("prototypes {}\n", request.prototypes.size());
    out += prototypes;
    append("types {}\n", request.types.size());
    for (const auto& type : request.types) {
        append_text(out, type.name);
        append(" {} {} members {}\n", type.size, type.is_union ? 1 : 0, type.members.size());
        for (const auto& member : type.members) {
            // The engine lays out whole bytes. Leaving a bit field out keeps it unnamed.
            append("{} {} ", member.offset, member.bit_width != 0 ? 0 : member.size);
            append_text(out, member.name);
            out += ' ';
            append_text(out, member.type);
            out += '\n';
        }
    }
    return out;
}

DecompileImageLayout describe_image_layout(const peelf::IBinaryImage& image,
                                           const SymbolIndex& symbols) {
    constexpr std::uint32_t pt_load = 1;
    constexpr std::uint8_t stt_object = 1;
    constexpr std::uint8_t stt_tls = 6;
    DecompileImageLayout layout{.format = image.format(), .regions = {}, .import_slots = {}};
    const auto add = [&](const auto& range) {
        const auto memory_size = std::max(range.virtual_size, range.file_size);
        if (memory_size == 0)
            return;
        // The parser knows about slices and live images, where offsets differ from the headers.
        const auto offset = range.file_size == 0
                                ? std::nullopt
                                : image.virtual_address_to_file_offset(range.virtual_address);
        layout.regions.push_back({.address = range.virtual_address,
                                  .memory_size = memory_size,
                                  .file_offset = offset.value_or(range.file_offset),
                                  .file_size = range.file_size,
                                  .writable = range.writable,
                                  .executable = range.executable});
    };
    for (const auto& segment : image.segments()) {
        if (image.format() != peelf::Format::ELF || segment.type == pt_load)
            add(segment);
    }
    if (layout.regions.empty()) {
        for (const auto& section : image.sections()) {
            if (section.readable || section.executable)
                add(section);
        }
    }

    std::set<std::string_view> variables;
    std::set<std::uint64_t> defined;
    for (const auto& symbol : image.elf_symbols()) {
        if (symbol.type == stt_object || symbol.type == stt_tls) {
            variables.insert(symbol.name);
            if (symbol.value != 0)
                defined.insert(symbol.value);
        }
    }
    std::set<std::uint64_t> seen;
    for (const auto& symbol : symbols.records()) {
        if (symbol.source != SymbolSource::Import || !symbol.virtual_address ||
            symbol.name.empty() ||
            // The loader copies some variables into the program. The symbol there is not a slot.
            defined.contains(*symbol.virtual_address) ||
            !seen.insert(*symbol.virtual_address).second)
            continue;
        const std::string_view name = symbol.name;
        layout.import_slots.push_back({.address = *symbol.virtual_address,
                                       .name = symbol.name,
                                       .data = variables.contains(name) ||
                                               variables.contains(name.substr(0, name.find('@')))});
    }
    return layout;
}

GhidraEngineDecompiler::Location
GhidraEngineDecompiler::bundled(const std::filesystem::path& executable_directory) {
#ifdef _WIN32
    constexpr std::string_view name = "peelf_ghidra_engine.exe";
#else
    constexpr std::string_view name = "peelf_ghidra_engine";
#endif
    return {.executable = executable_directory / name,
            .languages = resolve_viewer_resources_directory(executable_directory) / "ghidra"};
}

bool GhidraEngineDecompiler::available() const {
    std::error_code ec;
    return std::filesystem::is_regular_file(location_.executable, ec) &&
           std::filesystem::is_directory(location_.languages, ec);
}

DecompiledUnit GhidraEngineDecompiler::decompile(const DecompileRequest& request,
                                                 std::stop_token stop) const {
    const auto failure = [](DecompileStatus status, std::string message) {
        DecompiledUnit unit;
        unit.status = status;
        unit.provider = provider_name;
        unit.diagnostic = std::move(message);
        return unit;
    };
    if (stop.stop_requested())
        return failure(DecompileStatus::Cancelled, "Decompilation cancelled");
    if (!available())
        return failure(DecompileStatus::Unavailable,
                       "This build does not include the Ghidra engine");
    const auto language =
        ghidra_language_id(request.architecture, request.endianness, request.layout.format);
    if (language.empty())
        return failure(DecompileStatus::Unsupported,
                       "The Ghidra engine does not support this processor");
    if (request.image_bytes.empty())
        return failure(DecompileStatus::Failed, "Empty binary snapshot");

    auto workspace = peelf::storage::NativeWorkspaceFactory{}.create();
    if (!workspace)
        return failure(DecompileStatus::Failed,
                       peelf::storage::to_error(workspace.error()).message);
    const auto job = workspace->folder() / "job.txt";
    const auto image = workspace->folder() / "image.bin";
    const auto output = workspace->folder() / "result.txt";
    if (!peelf::storage::save_file(job, encode_ghidra_engine_job(request, language),
                                   peelf::storage::report_output, stop) ||
        !peelf::storage::save_file(image, request.image_bytes, peelf::storage::report_output,
                                   stop)) {
        if (stop.stop_requested())
            return failure(DecompileStatus::Cancelled, "Decompilation cancelled");
        return failure(DecompileStatus::Failed, "Cannot write the decompiler input");
    }

    std::vector<std::string> arguments;
    for (const auto& path : {location_.languages, job, image, output})
        arguments.push_back(peelf::storage::native_path_to_utf8(path).value_or(""));
    const auto process = runner_.run(location_.executable, arguments, timeout_, stop);
    if (process.cancelled)
        return failure(DecompileStatus::Cancelled, "Decompilation cancelled");
    if (process.timed_out)
        return failure(
            DecompileStatus::Timeout,
            std::format("The Ghidra engine needed more than {} seconds", timeout_.count()));
    std::error_code ec;
    if (process.exit_code != 0 || !std::filesystem::is_regular_file(output, ec))
        return failure(
            process.exit_code < 0 ? DecompileStatus::Unavailable : DecompileStatus::Failed,
            std::format("The Ghidra engine stopped unexpectedly (exit {})", process.exit_code));
    auto file = workspace->read("result.txt", peelf::storage::ReadPolicy{4u << 20}, stop);
    if (stop.stop_requested())
        return failure(DecompileStatus::Cancelled, "Decompilation cancelled");
    if (!file)
        return failure(DecompileStatus::Failed, "Cannot read the Ghidra engine output");

    auto unit = parse_decompiler_output(file->text());
    unit.provider = provider_name;
    if (unit.status != DecompileStatus::Ready)
        return unit;
    unit.types = request.types;
    if (request.function_override && !request.function_override->empty())
        apply_decompiler_overrides(unit, *request.function_override);
    return unit;
}

DecompiledUnit GhidraEngineWithFallback::decompile(const DecompileRequest& request,
                                                   std::stop_token stop) const {
    auto unit = engine_.decompile(request, stop);
    if (unit.status == DecompileStatus::Ready || unit.status == DecompileStatus::Cancelled)
        return unit;
    auto fallback = StructuredPseudoCDecompiler{}.decompile(request, stop);
    if (fallback.status != DecompileStatus::Ready)
        return unit;
    fallback.diagnostic =
        std::format("{}. Showing the built-in decompiler's result instead.", unit.diagnostic);
    return fallback;
}

} // namespace viewer
