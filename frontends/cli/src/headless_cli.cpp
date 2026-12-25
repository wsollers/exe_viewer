#include <peelf/cli/headless_cli.hpp>

#include "symbol_download_arguments.hpp"

#include <peelf/analysis/decompile/ghidra_engine_decompiler.hpp>
#include <peelf/analysis/dissection/binary_dissection.hpp>
#include <peelf/analysis/operations/decompile.hpp>
#include <peelf/platform/runtime_paths.hpp>
#include <peelf/cli/inspection_cli.hpp>
#include <peelf/lua/scripting.hpp>
#include <peelf/foundation/text.hpp>
#include <peelf/application/operations/batch.hpp>
#include <peelf/storage/output.hpp>
#include <peelf/analysis/audit/security_audit.hpp>

#include <algorithm>
#include <charconv>
#include <chrono>
#include <iostream>
#include <limits>
#include <utility>

namespace viewer {
namespace {
using peelf::lower_ascii;

void print_help_usage(std::ostream& stdout_stream) {
    stdout_stream
        << "PE/ELF Explorer\n"
        << "Usage:\n"
        << "  peelf_viewer                                  Launch Vulkan/ImGui desktop viewer\n"
        << "  peelf_viewer --headless                       Smoke check without loading GUI (exits 0)\n"
        << "  peelf_viewer --headless <binary> [options]    Run headless static, security, or Lua inspection\n"
        << "  peelf_viewer ps | top | monitor [options]     Watch processes (see: peelf_viewer monitor --help)\n"
        << "  peelf_viewer --processes [--rates] [--samples N] [--interval-ms N]\n"
        << "      [--format json|text|csv|tui] [--record FILE | --replay FILE] [--script FILE]\n"
        << "\nHeadless Inspection Options:\n"
        << "  --slice <index|arch>         Select Universal Mach-O slice by 0-based index or arch name\n"
        << "  --compare <other_binary>     Include static binary & relocation-tolerant function diff\n"
        << "  --format <json|sarif|csv|text>\n"
        << "                               Output format (default: json for audit, text for --script)\n"
        << "  --output <path>              Write report atomically to <path> (default: stdout)\n"
        << "  --pdb-provider <native|dia>  Portable reader by default, DIA on request\n"
        << "  --module-root <dir>          Verified dump module copies (repeatable)\n"
        << "  --symbol-root <dir>          Verified PDB or DWARF files (repeatable)\n"
        << peelf::cli::SymbolDownloadArguments::kHelp
        << "  --sysroot <dir>              Map a supplied folder as target / or C:/\n"
        << "  --loader-profile glibc       Search target glibc default folders\n"
        << "  --system-folder <target>     PE system directory in target view\n"
        << "  --target-cwd <target>        Target working directory\n"
        << "  --target-ld-path <target>    Target ELF library folder (repeatable)\n"
        << "  --search-root <dir>          Extra dependency search directory (repeatable)\n"
        << "  --rules <path>               Evaluate custom YARA-lite rule file (repeatable)\n"
        << "  --no-builtin-rules           Disable built-in YARA-lite starter rule pack\n"
        << "  --include-strings            Include extracted printable ASCII/UTF-16 strings\n"
        << "  --min-string-len <N>         Minimum character length for extracted strings (default: 4)\n"
        << "  --clr                        Include .NET / CLR ECMA-335 metadata, AssemblyRefs & P/Invoke imports\n"
        << "  --rtti                       Recover C++ RTTI class hierarchies (MSVC & Itanium) and vtables\n"
        << "  --debug-file <path>          Explicit external .pdb or DWARF .debug/.dSYM path (repeatable)\n"
        << "  --fail-on <none|error|warning>\n"
        << "                               CI policy gate (exit 2 on security findings or missing deps)\n"
        << "\nHeadless Code-Flow Graph Options (--graph):\n"
        << "  --graph <entry|fanout|cfg>   Export entry call graph, symbol fan-out, or function CFG (comma-list/repeatable)\n"
        << "  --symbol <name-or-va>        Target function name or hex VA (0x..., repeatable)\n"
        << "  --symbols-file <path>        File of target symbols/VAs (one per line, # comments ignored)\n"
        << "  --graph-depth <N>            Call-graph traversal depth for entry/fanout (default: 3)\n"
        << "  --graph-max-nodes <N>        Maximum nodes emitted in exported graph (default: 64)\n"
        << "  --graph-format <dot|svg|png|json>\n"
        << "                               Graph export format (default: json for batch, else --output ext / dot)\n"
        << "\nHeadless Decompilation, Xrefs, Call-Chain Trace & LLM Dissection:\n"
        << "  --decompile <symbol|0xVA>    Decompile function(s) with built-in StructuredPseudoC (repeatable / --symbols-file)\n"
        << "  --provider <structured|ghidra-engine>\n"
        << "                               Decompiler for --decompile (default: structured, the built-in one)\n"
        << "  --xrefs <sym|0xVA|substr>    Harvest incoming (xrefs_to) & outgoing (xrefs_from) cross-references\n"
        << "  --trace-to <sink|0xVA>       Trace shortest call chains from entry points to sink (repeatable)\n"
        << "  --from <entry|0xVA>          Explicit entry function(s) for --trace-to (repeatable)\n"
        << "  --max-depth <1..16>          Maximum call-chain depth for --trace-to (default: 8)\n"
        << "  --dissect <symbol|0xVA>      Emit unified peelf_dissection/1 LLM review bundle (repeatable / --symbols-file)\n"
        << "  --max-instructions <1..4096> Cap annotated disassembly instructions in --dissect (default: 256)\n"
        << "  --max-xrefs <1..512>         Cap incoming/outgoing xrefs per target (default: 256 for --xrefs, 64 for --dissect)\n"
        << "\nHeadless Lua Scripting Options (--script):\n"
        << "  --script <file.lua>          Execute sandboxed Lua 5.4 script against <binary> (read-only default)\n"
        << "  --script-allow-mutations     Allow script to stage/commit patches, labels, comments & bookmarks\n"
        << "  --allow-modified-binary      Allow loading a .peproj whose source SHA-256 differs from <binary>\n"
        << "  --output-binary <out_path>   Write patched binary atomically when script calls peelf.commit()\n"
        << "  --project <workspace.peproj> Load/save PEELF_PROJECT v2 annotations, bookmarks & byte patches\n"
        << "  --script-max-instructions <N> Override Lua VM instruction quota (default: 1000000)\n"
        << "  --script-timeout-ms <ms>     Override Lua script wall-clock timeout in ms (default: 5000)\n"
        << "  -V, --version                Print version (peelf_viewer " PEELF_VERSION_STRING ") and exit 0\n"
        << "  -h, --help                   Show this help\n";
}

[[nodiscard]] std::optional<HeadlessGraphKind> parse_headless_graph_kind(std::string_view raw) noexcept {
    const std::string low = lower_ascii(raw);
    if (low == "entry") return HeadlessGraphKind::Entry;
    if (low == "fanout" || low == "fan-out") return HeadlessGraphKind::Fanout;
    if (low == "cfg") return HeadlessGraphKind::Cfg;
    return std::nullopt;
}

[[nodiscard]] std::optional<HeadlessGraphFormat> parse_headless_graph_format(std::string_view raw) noexcept {
    const std::string low = lower_ascii(raw);
    if (low == "dot" || low == "gv") return HeadlessGraphFormat::Dot;
    if (low == "svg") return HeadlessGraphFormat::Svg;
    if (low == "png") return HeadlessGraphFormat::Png;
    if (low == "json") return HeadlessGraphFormat::Json;
    return std::nullopt;
}

} // namespace

std::optional<int> try_run_headless_or_help_cli(
    std::span<const std::string_view> args,
    std::ostream& stdout_stream,
    std::ostream& stderr_stream) {
    bool headless = false;
    bool help = false;
    bool version = false;
    bool has_script_flag = false;
    bool has_explicit_graph_flag = false;
    bool has_symbol_selector_flag = false;
    bool has_decompile_flag = false;
    bool has_xrefs_flag = false;
    bool has_trace_flag = false;
    bool has_dissect_flag = false;

    for (const std::string_view arg : args) {
        if (arg == "--headless") {
            headless = true;
        } else if (arg == "--help" || arg == "-h") {
            help = true;
        } else if (arg == "--version" || arg == "-V") {
            version = true;
        } else if (arg == "--script" || arg.starts_with("--script=") ||
                   arg == "--script-allow-mutations" ||
                   arg.starts_with("--script-allow-mutations=") ||
                   arg == "--allow-modified-binary" ||
                   arg.starts_with("--allow-modified-binary=") ||
                   arg == "--output-binary" || arg.starts_with("--output-binary=") ||
                   arg == "--project" || arg.starts_with("--project=") ||
                   arg == "--script-max-instructions" || arg.starts_with("--script-max-instructions=") ||
                   arg == "--script-timeout-ms" || arg.starts_with("--script-timeout-ms=")) {
            has_script_flag = true;
        } else if (arg == "--graph" || arg.starts_with("--graph=") ||
                   arg == "--graph-depth" || arg.starts_with("--graph-depth=") ||
                   arg == "--graph-max-nodes" || arg.starts_with("--graph-max-nodes=") ||
                   arg == "--graph-format" || arg.starts_with("--graph-format=")) {
            has_explicit_graph_flag = true;
        } else if (arg == "--symbol" || arg.starts_with("--symbol=") ||
                   arg == "--function" || arg.starts_with("--function=") ||
                   arg == "--symbols-file" || arg.starts_with("--symbols-file=")) {
            has_symbol_selector_flag = true;
        } else if (arg == "--decompile" || arg.starts_with("--decompile=")) {
            has_decompile_flag = true;
        } else if (arg == "--xrefs" || arg.starts_with("--xrefs=")) {
            has_xrefs_flag = true;
        } else if (arg == "--trace-to" || arg.starts_with("--trace-to=") ||
                   arg == "--from" || arg.starts_with("--from=")) {
            has_trace_flag = true;
        } else if (arg == "--dissect" || arg.starts_with("--dissect=")) {
            has_dissect_flag = true;
        }
    }

    if (help) {
        print_help_usage(stdout_stream);
        return 0;
    }

    if (!args.empty() && (args.front() == "--processes" ||
        (args.front() == "--headless" && args.size() > 1 && args[1] == "--processes"))) {
        return run_process_cli(args, std::cin, stdout_stream, stderr_stream);
    }

    if (version) {
        stdout_stream << "peelf_viewer " << PEELF_VERSION_STRING << '\n';
        stdout_stream.flush();
        return 0;
    }

    const bool has_graph_flag =
        has_explicit_graph_flag ||
        (has_symbol_selector_flag && !has_decompile_flag && !has_dissect_flag &&
         !has_xrefs_flag && !has_trace_flag);

    if (!headless) {
        if (has_script_flag) {
            stderr_stream << "Error: --script options require --headless\n";
            return 1;
        }
        if (has_graph_flag) {
            stderr_stream << "Error: --graph options require --headless\n";
            return 1;
        }
        if (has_decompile_flag) {
            stderr_stream << "Error: --decompile requires --headless\n";
            return 1;
        }
        if (has_xrefs_flag) {
            stderr_stream << "Error: --xrefs requires --headless\n";
            return 1;
        }
        if (has_trace_flag) {
            stderr_stream << "Error: --trace-to requires --headless\n";
            return 1;
        }
        if (has_dissect_flag) {
            stderr_stream << "Error: --dissect requires --headless\n";
            return 1;
        }
        return std::nullopt;
    }

    const int mode_count =
        (has_script_flag ? 1 : 0) + (has_graph_flag ? 1 : 0) +
        (has_decompile_flag ? 1 : 0) + (has_xrefs_flag ? 1 : 0) +
        (has_trace_flag ? 1 : 0) + (has_dissect_flag ? 1 : 0);
    if (mode_count > 1) {
        stderr_stream << "Error: conflicting headless primary modes (--graph, --script, --decompile, --xrefs, --trace-to, --dissect cannot be combined)\n";
        return 1;
    }

    if (has_graph_flag) {
        HeadlessOptions gopts{};
        peelf::cli::SymbolDownloadArguments downloads;
        bool has_positional_binary = false;
        bool saw_graph_kind = false;

        for (std::size_t i = 0u; i < args.size(); ++i) {
            const std::string_view raw_arg = args[i];
            if (raw_arg == "--headless") continue;
            std::string_view flag = raw_arg;
            std::optional<std::string_view> inline_val{};
            if (raw_arg.starts_with("--")) {
                if (const std::size_t eq = raw_arg.find('='); eq != std::string_view::npos) {
                    flag = raw_arg.substr(0u, eq);
                    inline_val = raw_arg.substr(eq + 1u);
                }
            }

            auto require_next = [&](std::string_view name) -> std::optional<std::string_view> {
                if (inline_val.has_value()) return *inline_val;
                if ((i + 1u) >= args.size()) {
                    stderr_stream << "Error: missing value after " << name << "\n";
                    return std::nullopt;
                }
                return args[++i];
            };

            if (flag == "--graph") {
                auto val = require_next(flag);
                if (!val.has_value()) return 1;
                if (val->empty()) {
                    stderr_stream << "Error: --graph requires at least one kind (entry, fanout, or cfg)\n";
                    return 1;
                }
                std::string_view rem = *val;
                while (!rem.empty()) {
                    const std::size_t cm = rem.find(',');
                    const std::string_view tok =
                        (cm == std::string_view::npos) ? rem : rem.substr(0u, cm);
                    auto parsed_kind = parse_headless_graph_kind(tok);
                    if (!parsed_kind.has_value()) {
                        stderr_stream << "Error: unsupported --graph '" << tok
                                      << "' (expected entry, fanout, or cfg)\n";
                        return 1;
                    }
                    if (std::ranges::find(gopts.graph_kinds, *parsed_kind) == gopts.graph_kinds.end()) {
                        gopts.graph_kinds.push_back(*parsed_kind);
                    }
                    gopts.graph_kind = gopts.graph_kinds.front();
                    saw_graph_kind = true;
                    if (cm == std::string_view::npos) break;
                    rem.remove_prefix(cm + 1u);
                }
            } else if (flag == "--symbol" || flag == "--function") {
                auto val = require_next(flag);
                if (!val.has_value()) return 1;
                if (val->empty()) {
                    stderr_stream << "Error: " << flag << " requires a symbol name or hex VA\n";
                    return 1;
                }
                gopts.symbol = std::string(*val);
                gopts.symbols.emplace_back(*val);
            } else if (flag == "--symbols-file") {
                auto val = require_next(flag);
                if (!val.has_value()) return 1;
                if (val->empty()) {
                    stderr_stream << "Error: --symbols-file requires a file path\n";
                    return 1;
                }
                gopts.symbols_file = peelf::storage::argument_path(*val);
            } else if (flag == "--debug-file") {
                auto val = require_next(flag);
                if (!val.has_value()) return 1;
                if (val->empty()) {
                    stderr_stream << "Error: --debug-file requires a file path\n";
                    return 1;
                }
                gopts.debug_file_paths.emplace_back(peelf::storage::argument_path(*val));
            } else if (peelf::cli::SymbolDownloadArguments::owns(flag)) {
                if (!downloads.accept(flag, inline_val, require_next, stderr_stream)) return 1;
            } else if (flag == "--graph-depth") {
                auto val = require_next(flag);
                if (!val.has_value()) return 1;
                if (val->starts_with('-')) {
                    stderr_stream << "Error: invalid --graph-depth '" << *val << "' (expected positive integer)\n";
                    return 1;
                }
                std::size_t parsed = 0u;
                const auto [ptr, ec] = std::from_chars(val->data(), val->data() + val->size(), parsed);
                if (ec != std::errc{} || ptr != val->data() + val->size() || parsed == 0u || parsed > 64u) {
                    stderr_stream << "Error: invalid --graph-depth '" << *val << "' (expected integer in 1..64)\n";
                    return 1;
                }
                gopts.graph_depth = parsed;
            } else if (flag == "--graph-max-nodes") {
                auto val = require_next(flag);
                if (!val.has_value()) return 1;
                if (val->starts_with('-')) {
                    stderr_stream << "Error: invalid --graph-max-nodes '" << *val << "' (expected positive integer)\n";
                    return 1;
                }
                std::size_t parsed = 0u;
                const auto [ptr, ec] = std::from_chars(val->data(), val->data() + val->size(), parsed);
                if (ec != std::errc{} || ptr != val->data() + val->size() || parsed == 0u || parsed > 8192u) {
                    stderr_stream << "Error: invalid --graph-max-nodes '" << *val << "' (expected integer in 1..8192)\n";
                    return 1;
                }
                gopts.graph_max_nodes = parsed;
            } else if (flag == "--graph-format" || flag == "--format") {
                auto val = require_next(flag);
                if (!val.has_value()) return 1;
                auto parsed_fmt = parse_headless_graph_format(*val);
                if (!parsed_fmt.has_value()) {
                    stderr_stream << "Error: unsupported " << flag << " '" << *val
                                  << "' (expected dot, svg, png, or json)\n";
                    return 1;
                }
                gopts.graph_format = *parsed_fmt;
            } else if (flag == "--slice") {
                auto val = require_next(flag);
                if (!val.has_value()) return 1;
                if (val->empty()) {
                    stderr_stream << "Error: --slice requires a slice index or architecture name\n";
                    return 1;
                }
                gopts.slice_selector = std::string(*val);
            } else if (flag == "--output") {
                auto val = require_next(flag);
                if (!val.has_value()) return 1;
                if (val->empty()) {
                    stderr_stream << "Error: --output requires a file path\n";
                    return 1;
                }
                gopts.output_path = peelf::storage::argument_path(*val);
            } else if (flag.starts_with('-')) {
                stderr_stream << "Error: unknown or incompatible --graph option '" << flag << "'\n";
                return 1;
            } else if (!has_positional_binary) {
                gopts.binary_path = peelf::storage::argument_path(raw_arg);
                has_positional_binary = true;
            } else {
                stderr_stream << "Error: unexpected extra positional argument '" << raw_arg << "'\n";
                return 1;
            }
        }

        if (!saw_graph_kind) {
            stderr_stream << "Error: --graph <entry|fanout|cfg> is required when using graph options\n";
            return 1;
        }
        if (!has_positional_binary) {
            stderr_stream << "Error: missing target <binary> path for --headless --graph\n";
            return 1;
        }

        if (!downloads.finish(stderr_stream)) return 1;
        peelf::cli::add_downloaded_debug_file(downloads.options(), gopts.binary_path,
                                              gopts.debug_file_paths, stderr_stream);

        if (auto res = export_headless_graph(gopts, stdout_stream); !res.has_value()) {
            stderr_stream << "Error: " << res.error().message << "\n";
            return 1;
        }
        return 0;
    }

    if (has_decompile_flag || has_xrefs_flag || has_trace_flag || has_dissect_flag) {
        std::filesystem::path binary_path{};
        bool has_positional_binary = false;
        std::optional<std::string> slice_selector{};
        std::vector<std::filesystem::path> debug_files{};
        peelf::cli::SymbolDownloadArguments downloads;
        std::optional<std::filesystem::path> symbols_file{};
        std::optional<std::filesystem::path> output_path{};
        std::optional<std::string> raw_format{};
        std::vector<std::string> targets{};
        std::vector<std::string> from_entries{};
        std::size_t max_depth = 8u;
        std::size_t max_instructions = 256u;
        std::optional<std::size_t> max_xrefs_override{};
        bool use_ghidra_engine = false;

        for (std::size_t i = 0u; i < args.size(); ++i) {
            const std::string_view raw_arg = args[i];
            if (raw_arg == "--headless") continue;
            std::string_view flag = raw_arg;
            std::optional<std::string_view> inline_val{};
            if (raw_arg.starts_with("--")) {
                if (const std::size_t eq = raw_arg.find('='); eq != std::string_view::npos) {
                    flag = raw_arg.substr(0u, eq);
                    inline_val = raw_arg.substr(eq + 1u);
                }
            }

            auto require_next = [&](std::string_view name) -> std::optional<std::string_view> {
                if (inline_val.has_value()) return *inline_val;
                if ((i + 1u) >= args.size()) {
                    stderr_stream << "Error: missing value after " << name << "\n";
                    return std::nullopt;
                }
                return args[++i];
            };

            auto parse_bounded_size = [&](std::string_view name,
                                          std::size_t min_v,
                                          std::size_t max_v,
                                          std::size_t& dst) -> bool {
                auto val = require_next(name);
                if (!val.has_value()) return false;
                if (val->starts_with('-')) {
                    stderr_stream << "Error: invalid " << name << " '" << *val << "'\n";
                    return false;
                }
                std::size_t parsed = 0u;
                const auto [ptr, ec] = std::from_chars(val->data(), val->data() + val->size(), parsed);
                if (ec != std::errc{} || ptr != val->data() + val->size() ||
                    parsed < min_v || parsed > max_v) {
                    stderr_stream << "Error: invalid " << name << " '" << *val
                                  << "' (expected integer in " << min_v << ".." << max_v << ")\n";
                    return false;
                }
                dst = parsed;
                return true;
            };

            if (flag == "--decompile" || flag == "--dissect") {
                if (inline_val.has_value()) {
                    if (inline_val->empty()) {
                        stderr_stream << "Error: " << flag << " requires a non-empty symbol or 0xVA\n";
                        return 1;
                    }
                    targets.emplace_back(*inline_val);
                } else if ((i + 1u) < args.size() && !args[i + 1u].starts_with('-')) {
                    targets.emplace_back(args[++i]);
                }
                // Bare `--decompile` / `--dissect` followed by `--symbols-file` is allowed!
            } else if (flag == "--xrefs" || flag == "--trace-to" ||
                       flag == "--symbol" || flag == "--function") {
                auto val = require_next(flag);
                if (!val.has_value()) return 1;
                if (val->empty()) {
                    stderr_stream << "Error: " << flag << " requires a non-empty target\n";
                    return 1;
                }
                targets.emplace_back(*val);
            } else if (flag == "--from") {
                auto val = require_next(flag);
                if (!val.has_value()) return 1;
                if (val->empty()) {
                    stderr_stream << "Error: --from requires a symbol name or 0xVA\n";
                    return 1;
                }
                from_entries.emplace_back(*val);
            } else if (flag == "--symbols-file") {
                auto val = require_next(flag);
                if (!val.has_value()) return 1;
                if (val->empty()) {
                    stderr_stream << "Error: --symbols-file requires a file path\n";
                    return 1;
                }
                symbols_file = peelf::storage::argument_path(*val);
            } else if (flag == "--debug-file") {
                auto val = require_next(flag);
                if (!val.has_value()) return 1;
                if (val->empty()) {
                    stderr_stream << "Error: --debug-file requires a file path\n";
                    return 1;
                }
                debug_files.emplace_back(peelf::storage::argument_path(*val));
            } else if (peelf::cli::SymbolDownloadArguments::owns(flag)) {
                if (!downloads.accept(flag, inline_val, require_next, stderr_stream)) return 1;
            } else if (flag == "--slice") {
                auto val = require_next(flag);
                if (!val.has_value()) return 1;
                if (val->empty()) {
                    stderr_stream << "Error: --slice requires a slice index or architecture name\n";
                    return 1;
                }
                slice_selector = std::string(*val);
            } else if (flag == "--output") {
                auto val = require_next(flag);
                if (!val.has_value()) return 1;
                if (val->empty()) {
                    stderr_stream << "Error: --output requires a file path\n";
                    return 1;
                }
                output_path = peelf::storage::argument_path(*val);
            } else if (flag == "--format") {
                auto val = require_next(flag);
                if (!val.has_value()) return 1;
                raw_format = lower_ascii(*val);
            } else if (flag == "--provider" && has_decompile_flag) {
                auto val = require_next(flag);
                if (!val.has_value()) return 1;
                use_ghidra_engine = *val == GhidraEngineDecompiler::provider_id;
                if (!use_ghidra_engine && *val != "structured") {
                    stderr_stream << "Error: unsupported --provider '" << *val
                                  << "' (expected structured or " << GhidraEngineDecompiler::provider_id << ")\n";
                    return 1;
                }
            } else if (flag == "--max-depth") {
                if (!parse_bounded_size(flag, 1u, 16u, max_depth)) return 1;
            } else if (flag == "--max-instructions") {
                if (!parse_bounded_size(flag, 1u, 4096u, max_instructions)) return 1;
            } else if (flag == "--max-xrefs") {
                std::size_t mx = 0u;
                if (!parse_bounded_size(flag, 1u, 512u, mx)) return 1;
                max_xrefs_override = mx;
            } else if (flag.starts_with('-')) {
                stderr_stream << "Error: unknown or incompatible headless option '" << flag << "'\n";
                return 1;
            } else if (!has_positional_binary) {
                binary_path = peelf::storage::argument_path(raw_arg);
                has_positional_binary = true;
            } else {
                stderr_stream << "Error: unexpected extra positional argument '" << raw_arg << "'\n";
                return 1;
            }
        }

        if (!has_positional_binary) {
            stderr_stream << "Error: missing target <binary> path\n";
            return 1;
        }

        if (symbols_file.has_value()) {
            auto file_syms = parse_symbols_list_file(*symbols_file);
            if (!file_syms.has_value()) {
                stderr_stream << "Error: " << file_syms.error().message << "\n";
                return 1;
            }
            for (std::string& s : *file_syms) {
                targets.push_back(std::move(s));
            }
        }

        if (targets.empty()) {
            stderr_stream << "Error: at least one target symbol/VA (or --symbols-file) is required\n";
            return 1;
        }

        bool want_json = true;
        if (has_decompile_flag) {
            want_json = false;
            if (output_path.has_value() && lower_ascii(output_path->extension().string()) == ".json") {
                want_json = true;
            }
        }
        if (raw_format.has_value()) {
            if (*raw_format == "json") {
                want_json = true;
            } else if (*raw_format == "text" || (has_decompile_flag && *raw_format == "c")) {
                want_json = false;
            } else {
                stderr_stream << "Error: unsupported --format '" << *raw_format
                              << "' (expected json" << (has_decompile_flag ? ", text, or c" : " or text") << ")\n";
                return 1;
            }
        }

        if (!downloads.finish(stderr_stream)) return 1;
        peelf::cli::add_downloaded_debug_file(downloads.options(), binary_path, debug_files,
                                              stderr_stream);
        auto session = BinaryDissectionSession::open(binary_path, slice_selector, debug_files);
        if (!session.has_value()) {
            stderr_stream << "Error: " << session.error().message << "\n";
            return 1;
        }

        std::string payload{};
        bool all_failed = false;
        std::string first_error{};

        if (has_decompile_flag) {
            HeadlessDecompileReport rpt{};
            rpt.binary_path = binary_path;
            rpt.architecture = session->image().architecture();
            const BackendRunner runner;
            const GhidraEngineDecompiler engine(
                GhidraEngineDecompiler::bundled(current_executable_directory()), runner);
            if (use_ghidra_engine && !engine.available()) {
                stderr_stream << "Error: this build does not include the Ghidra engine\n";
                return 1;
            }
            const GhidraEngineWithFallback engine_or_builtin(engine);
            const peelf::operations::DecompileBinding binding{
                .info = {.id = std::string(GhidraEngineDecompiler::provider_id), .version = "1",
                         .state = peelf::operations::ProviderState::Usable},
                .implementation = &engine_or_builtin,
                .needs_image_bytes = true};
            for (const std::string& q : targets) {
                auto item = session->decompile_function(q, use_ghidra_engine ? &binding : nullptr);
                if (item.has_value()) {
                    if (use_ghidra_engine && item->provider != GhidraEngineDecompiler::provider_name)
                        stderr_stream << "Note: " << q << ": " << item->diagnostic << "\n";
                    rpt.functions.push_back(std::move(*item));
                } else {
                    if (first_error.empty()) first_error = item.error().message;
                    rpt.errors.push_back(XrefsQueryError{.query = q, .error = item.error().message});
                }
            }
            all_failed = rpt.functions.empty() && !rpt.errors.empty();
            payload = want_json ? format_decompile_report_json(rpt)
                                : format_decompile_report_text(rpt);
        } else if (has_xrefs_flag) {
            HeadlessXrefsReport rpt{};
            rpt.binary_path = binary_path;
            rpt.architecture = session->image().architecture();
            const std::size_t mx = max_xrefs_override.value_or(256u);
            for (const std::string& q : targets) {
                auto item = session->harvest_xrefs(q, mx);
                if (item.has_value()) {
                    rpt.targets.push_back(std::move(*item));
                } else {
                    if (first_error.empty()) first_error = item.error().message;
                    rpt.errors.push_back(XrefsQueryError{.query = q, .error = item.error().message});
                }
            }
            all_failed = rpt.targets.empty() && !rpt.errors.empty();
            payload = want_json ? format_xrefs_report_json(rpt)
                                : format_xrefs_report_text(rpt);
        } else if (has_trace_flag) {
            HeadlessTraceReport rpt = session->trace_to_sinks(targets, from_entries, max_depth, 32u);
            if (!rpt.errors.empty()) first_error = rpt.errors.front().error;
            all_failed = rpt.traces.empty() && !rpt.errors.empty();
            payload = want_json ? format_trace_report_json(rpt)
                                : format_trace_report_text(rpt);
        } else {
            HeadlessDissectionReport rpt{};
            rpt.binary_path = binary_path;
            rpt.architecture = session->image().architecture();
            const std::size_t mx = max_xrefs_override.value_or(64u);
            for (const std::string& q : targets) {
                auto item = session->dissect_function(q, max_instructions, mx);
                if (item.has_value()) {
                    rpt.functions.push_back(std::move(*item));
                } else {
                    if (first_error.empty()) first_error = item.error().message;
                    rpt.errors.push_back(XrefsQueryError{.query = q, .error = item.error().message});
                }
            }
            all_failed = rpt.functions.empty() && !rpt.errors.empty();
            payload = want_json ? format_dissection_report_json(rpt)
                                : format_dissection_report_text(rpt);
        }

        if (all_failed && !symbols_file.has_value() && targets.size() == 1u) {
            stderr_stream << "Error: " << first_error << "\n";
            return 1;
        }

        if (output_path.has_value()) {
            if (auto wr = peelf::storage::save_file(*output_path, payload, peelf::storage::report_output); !wr.has_value()) {
                stderr_stream << "Error: " << wr.error().message << "\n";
                return 1;
            }
        } else {
            stdout_stream << payload;
            stdout_stream.flush();
        }
        return all_failed ? 1 : 0;
    }

    if (!has_script_flag) {
        return peelf::try_run_headless_or_help_cli(args, stdout_stream, stderr_stream);
    }

    HeadlessScriptCliOptions opts{};
    bool has_positional_binary = false;
    bool saw_script_path = false;

    for (std::size_t i = 0u; i < args.size(); ++i) {
        const std::string_view raw_arg = args[i];
        if (raw_arg == "--headless") {
            continue;
        }

        std::string_view flag = raw_arg;
        std::optional<std::string_view> inline_val{};
        if (raw_arg.starts_with("--")) {
            if (const std::size_t eq = raw_arg.find('='); eq != std::string_view::npos) {
                flag = raw_arg.substr(0u, eq);
                inline_val = raw_arg.substr(eq + 1u);
            }
        }

        auto require_next = [&](std::string_view name) -> std::optional<std::string_view> {
            if (inline_val.has_value()) {
                return *inline_val;
            }
            if ((i + 1u) >= args.size()) {
                stderr_stream << "Error: missing value after " << name << "\n";
                return std::nullopt;
            }
            return args[++i];
        };

        if (flag == "--script") {
            auto val = require_next(flag);
            if (!val.has_value()) return 1;
            if (val->empty()) {
                stderr_stream << "Error: --script requires a non-empty .lua path\n";
                return 1;
            }
            opts.script_path = peelf::storage::argument_path(*val);
            saw_script_path = true;
        } else if (flag == "--slice") {
            auto val = require_next(flag);
            if (!val.has_value()) return 1;
            if (val->empty()) {
                stderr_stream << "Error: --slice requires a slice index or architecture name\n";
                return 1;
            }
            opts.slice_selector = std::string(*val);
        } else if (flag == "--script-allow-mutations") {
            if (inline_val.has_value()) {
                stderr_stream << "Error: --script-allow-mutations does not take a value\n";
                return 1;
            }
            opts.allow_mutations = true;
        } else if (flag == "--allow-modified-binary") {
            if (inline_val.has_value()) {
                stderr_stream << "Error: --allow-modified-binary does not take a value\n";
                return 1;
            }
            opts.allow_modified_binary = true;
        } else if (flag == "--output-binary") {
            auto val = require_next(flag);
            if (!val.has_value()) return 1;
            if (val->empty()) {
                stderr_stream << "Error: --output-binary requires a file path\n";
                return 1;
            }
            opts.output_binary_path = peelf::storage::argument_path(*val);
        } else if (flag == "--project") {
            auto val = require_next(flag);
            if (!val.has_value()) return 1;
            if (val->empty()) {
                stderr_stream << "Error: --project requires a .peproj file path\n";
                return 1;
            }
            opts.project_path = peelf::storage::argument_path(*val);
        } else if (flag == "--output") {
            auto val = require_next(flag);
            if (!val.has_value()) return 1;
            opts.output_report_path = peelf::storage::argument_path(*val);
        } else if (flag == "--format") {
            auto val = require_next(flag);
            if (!val.has_value()) return 1;
            const std::string low = lower_ascii(*val);
            if (low == "text") {
                opts.format = HeadlessScriptOutputFormat::Text;
            } else if (low == "json") {
                opts.format = HeadlessScriptOutputFormat::Json;
            } else {
                stderr_stream << "Error: unsupported --format '" << *val
                              << "' for --script (expected text or json)\n";
                return 1;
            }
        } else if (flag == "--script-max-instructions") {
            auto val = require_next(flag);
            if (!val.has_value()) return 1;
            std::uint64_t parsed = 0u;
            const auto [ptr, ec] = std::from_chars(val->data(), val->data() + val->size(), parsed);
            if (ec != std::errc{} || ptr != val->data() + val->size() || parsed == 0u) {
                stderr_stream << "Error: invalid --script-max-instructions '" << *val
                              << "' (expected positive integer)\n";
                return 1;
            }
            opts.limits.max_instructions = parsed;
        } else if (flag == "--script-timeout-ms") {
            auto val = require_next(flag);
            if (!val.has_value()) return 1;
            if (val->starts_with('-')) {
                stderr_stream << "Error: invalid --script-timeout-ms '" << *val
                              << "' (expected positive integer)\n";
                return 1;
            }
            std::uint64_t parsed = 0u;
            const auto [ptr, ec] = std::from_chars(val->data(), val->data() + val->size(), parsed);
            constexpr auto kMaxTimeoutMs =
                static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());
            if (ec != std::errc{} || ptr != val->data() + val->size() || parsed == 0u ||
                parsed > kMaxTimeoutMs) {
                stderr_stream << "Error: invalid --script-timeout-ms '" << *val
                              << "' (expected positive integer <= " << kMaxTimeoutMs << ")\n";
                return 1;
            }
            opts.limits.wall_clock_timeout =
                std::chrono::milliseconds(static_cast<std::int64_t>(parsed));
        } else if (flag.starts_with('-')) {
            stderr_stream << "Error: unknown or incompatible --script option '" << flag << "'\n";
            return 1;
        } else if (!has_positional_binary) {
            opts.binary_path = peelf::storage::argument_path(raw_arg);
            has_positional_binary = true;
        } else {
            stderr_stream << "Error: unexpected extra positional argument '" << raw_arg << "'\n";
            return 1;
        }
    }

    if (!saw_script_path) {
        stderr_stream << "Error: --script <file.lua> is required when using script options\n";
        return 1;
    }
    if (!has_positional_binary) {
        stderr_stream << "Error: missing target <binary> path for --headless --script\n";
        return 1;
    }

    auto run_res = run_headless_script(opts, peelf::execute_lua_script);
    if (!run_res.has_value()) {
        stderr_stream << "Error: " << run_res.error().message << "\n";
        return 1;
    }

    const std::string formatted =
        (opts.format == HeadlessScriptOutputFormat::Json)
            ? format_headless_script_report_json(*run_res)
            : format_headless_script_report_text(*run_res);

    if (opts.output_report_path.has_value()) {
        if (auto wr = peelf::storage::save_file(*opts.output_report_path, formatted, peelf::storage::report_output);
            !wr.has_value()) {
            stderr_stream << "Error: " << wr.error().message << "\n";
            return 1;
        }
    } else {
        stdout_stream << formatted;
    }

    if (!run_res->execution.ok) {
        stderr_stream << "Script failed ["
                      << peelf::to_string(run_res->execution.error_kind)
                      << "]: " << run_res->execution.error_message << "\n";
        return 1;
    }

    return 0;
}

} // namespace viewer
