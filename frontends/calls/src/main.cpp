// SPDX-License-Identifier: BSD-2-Clause
#include "output.hpp"

#include <peelf/analysis/operations/disassembly.hpp>
#include <peelf/analysis/operations/function_resolver.hpp>
#include <peelf/analysis/operations/snapshot.hpp>
#include <peelf/lua/scripting.hpp>
#include <peelf/storage/paths.hpp>

#include <charconv>
#include <filesystem>
#include <stdexcept>

namespace viewer::calls {
namespace {
using namespace peelf::operations;
using VA = std::uint64_t;

constexpr std::string_view usage =
    "peelf_calls IMAGE [--focus SYMBOL|0xVA] [--symbols FILE] [--depth 1..8] "
    "[--thumb] [--scan-mib 1..64] [--json | --tui | --lua FILE]\n";

std::optional<unsigned> number(std::string_view text) {
    unsigned value{};
    const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (ec == std::errc{} && end == text.data() + text.size()) return value;
    return std::nullopt;
}

void inspect(const Snapshot& snapshot, VA va, bool thumb) {
    OperationRequest<RangeDisassemble> request{
        .request_id = "call-site", .snapshot = snapshot,
        .input = AddressRange{AddressSpace::VirtualAddress, va, InstructionCount{5}}};
    if (thumb) request.input.decode_mode = DecodeMode::Thumb;
    const auto code = disassemble_range(request);
    if (!code.value) {
        std::cout << "No executable bytes at " << hex(va) << '\n';
        return;
    }
    for (const auto& row : code.value->instructions)
        std::cout << hex(row.address) << "  " << printable(row.mnemonic) << " " << printable(row.operands) << '\n';
}

void browse(const Snapshot& snapshot, const CallInputs& inputs, VA address, CallLimits limits, bool thumb) {
    std::vector<VA> history;
    while (true) {
        auto graph = call_neighborhood(inputs, address, limits);
        display(graph);
        std::cout << "[N] focus neighbor   [s N] inspect site   [d] disassemble   [b] back   [q] quit\n> " << std::flush;
        std::string line;
        if (!std::getline(std::cin, line) || line == "q") return;
        if (line == "b") {
            if (!history.empty()) {
                address = history.back();
                history.pop_back();
            }
        } else if (line == "d") {
            inspect(snapshot, address, thumb);
        } else {
            const bool site = line.starts_with("s ");
            const auto n = number(std::string_view(line).substr(site ? 2 : 0));
            if (!n || !*n || *n > graph.links.size()) {
                std::cout << "Choose a listed row.\n";
                continue;
            }
            const auto& link = graph.links[*n - 1u];
            if (site) {
                if (link.site) inspect(snapshot, *link.site, thumb);
                else std::cout << "No call instruction for this evidence.\n";
                continue;
            }
            const auto next = link.incoming ? std::optional{link.from} : link.to;
            if (!next) {
                std::cout << "Unknown target. Inspect the site instead.\n";
                continue;
            }
            if (history.size() == 256u) history.erase(history.begin());
            history.push_back(address);
            address = *next;
        }
    }
}

int run(std::span<const std::string> args) {
    if (args.empty() || args.front() == "--help") {
        std::cout << usage;
        return args.empty() ? 2 : 0;
    }
    CallLimits limits;
    std::vector<std::filesystem::path> files;
    std::optional<std::filesystem::path> script;
    std::optional<std::string> focus;
    bool json = false, tui = false, thumb = false;
    std::size_t budget = ReferenceIndex::kDefaultByteBudget;
    for (std::size_t i = 1; i < args.size(); ++i) {
        const auto& arg = args[i];
        const auto value = [&]() -> const std::string& {
            if (++i == args.size() || args[i].empty()) throw std::invalid_argument("Missing value for " + arg);
            return args[i];
        };
        if (arg == "--focus") focus = value();
        else if (arg == "--symbols") files.push_back(peelf::storage::argument_path(value()));
        else if (arg == "--depth") {
            limits.depth = number(value()).value_or(0);
            if (!limits.depth || limits.depth > 8) throw std::invalid_argument("Depth must be 1 through 8");
        } else if (arg == "--scan-mib") {
            const auto mib = number(value()).value_or(0);
            if (!mib || mib > 64) throw std::invalid_argument("Scan budget must be 1 through 64 MiB");
            budget = static_cast<std::size_t>(mib) << 20;
        } else if (arg == "--thumb") thumb = true;
        else if (arg == "--json") json = true;
        else if (arg == "--tui") tui = true;
        else if (arg == "--lua") script = peelf::storage::argument_path(value());
        else throw std::invalid_argument("Unknown option " + arg);
    }
    if ((json && tui) || (script && (json || tui))) throw std::invalid_argument("Choose one output mode");
    auto opened = AnalysisSnapshot::open_local(peelf::storage::argument_path(args.front()), {}, files);
    if (!opened) throw std::runtime_error(opened.error().message);
    const auto& snapshot = *opened;
    const auto& image = snapshot->image();
    VA address = image.entry_point();
    if (focus) {
        const auto found = resolve_symbol_query(*snapshot, *focus, SymbolIntent::CrossReference);
        if (!found) throw std::invalid_argument(found.error().message);
        if (!found->virtual_address) throw std::invalid_argument("Selection has no address");
        address = *found->virtual_address;
    }
    if (snapshot->raw_bytes().size() > 256u * 1024u * 1024u)
        throw std::runtime_error("Image exceeds the 256 MiB terminal scan limit");
    const auto refs = ReferenceIndex::build(image, snapshot->raw_bytes(), thumb,
                                             budget, &snapshot->symbol_index());
    const auto handlers = peelf::inspect_handlers(&image, snapshot->raw_bytes());
    const CallInputs inputs{snapshot->function_index().entries(), refs, &snapshot->symbol_index(),
                            snapshot->source_lines(), handlers.entries};
    if (tui) {
        browse(snapshot, inputs, address, limits, thumb);
        return 0;
    }
    const auto graph = call_neighborhood(inputs, address, limits);
    if (script) {
        const auto bytes = peelf::storage::load_file(*script, peelf::storage::ReadPolicy{1u << 20u});
        if (!bytes) throw std::runtime_error(bytes.error().message);
        peelf::ScriptContext context{.allow_mutations = false, .is_read_only = true};
        const auto source = "local graph=" + serialize(graph, true) + "\n" + std::string(bytes->text());
        const auto result = peelf::LuaScriptingEngine{}.execute(source, context, {}, {}, "calls.lua");
        if (!result.ok) throw std::runtime_error(result.error_message);
        if (result.output_truncated) throw std::runtime_error("Lua output exceeded its quota");
        std::cout << result.output;
    } else if (json) std::cout << serialize(graph, false) << '\n';
    else display(graph);
    return std::cout ? 0 : 1;
}
} // namespace
} // namespace viewer::calls

#ifdef _WIN32
int wmain(int argc, wchar_t** argv) try {
#else
int main(int argc, char** argv) try {
#endif
    std::vector<std::string> args;
    for (int i = 1; i < argc; ++i) {
#ifdef _WIN32
        auto text = peelf::storage::native_path_to_utf8(argv[i]);
        if (!text) throw std::invalid_argument("Invalid Unicode argument");
        args.push_back(std::move(*text));
#else
        args.emplace_back(argv[i]);
#endif
    }
    return viewer::calls::run(args);
} catch (const std::exception& error) {
    std::cerr << viewer::calls::printable(error.what()) << '\n';
    return 1;
}
