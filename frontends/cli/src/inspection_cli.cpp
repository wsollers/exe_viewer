#include <peelf/cli/inspection_cli.hpp>

#include "symbol_download_arguments.hpp"

#include <peelf/analysis/audit/security_audit.hpp>
#include <peelf/images/common/file_summary.hpp>
#include <peelf/reports/inspection.hpp>
#include <peelf/storage/output.hpp>

#include <algorithm>
#include <cctype>
#include <charconv>
#include <filesystem>
#include <ostream>
#include <string>
#include <system_error>

namespace peelf {
namespace {

[[nodiscard]] std::string normalized_option(std::string_view value) {
    std::string result(value);
    std::ranges::transform(result, result.begin(), [](unsigned char ch) {
        return static_cast<char>(std::tolower(ch));
    });
    return result;
}

} // namespace

std::optional<int> try_run_headless_or_help_cli(
    std::span<const std::string_view> args,
    std::ostream& stdout_stream,
    std::ostream& stderr_stream) {
    bool headless = false;
    bool help = false;
    bool version = false;
    for (std::string_view arg : args) {
        if (arg == "--headless") headless = true;
        if (arg == "--help" || arg == "-h") help = true;
        if (arg == "--version" || arg == "-V") version = true;
    }

    if (help) {
        stdout_stream
            << "PE/ELF Explorer\n"
            << "Usage:\n"
            << "  peelf_viewer                                  Launch Vulkan/ImGui desktop "
               "viewer\n"
            << "  peelf_viewer --headless                       Smoke check without loading GUI "
               "(exits 0)\n"
            << "  peelf_viewer --headless <binary> [options]    Run headless static & security "
               "inspection\n"
            << "\nHeadless Options:\n"
            << "  --slice <index|arch>         Select Universal Mach-O slice by 0-based index or "
               "arch name\n"
            << "  --compare <other_binary>     Include static binary & relocation-tolerant "
               "function diff\n"
            << "  --format <json|sarif|csv|text>\n"
            << "                               Output format (default: json; sarif emits SARIF "
               "2.1.0; csv emits RFC 4180)\n"
            << "  --output <path>              Write report atomically to <path> (default: "
               "stdout)\n"
            << "  --pdb-provider <native|dia>  Portable reader by default, DIA on request\n"
            << "  --module-root <dir>          Verified dump module copies (repeatable)\n"
            << "  --symbol-root <dir>          Verified PDB or DWARF files (repeatable)\n"
            << cli::SymbolDownloadArguments::kHelp
            << "  --sysroot <dir>              Map a supplied folder as target / or C:/\n"
            << "  --loader-profile glibc       Search target glibc default folders\n"
            << "  --system-folder <target>     PE system directory in target view\n"
            << "  --target-cwd <target>        Target working directory\n"
            << "  --target-ld-path <target>    Target ELF library folder (repeatable)\n"
            << "  --search-root <dir>          Extra dependency search directory (repeatable)\n"
            << "  --rules <path>               Evaluate custom YARA-lite rule file (repeatable)\n"
            << "  --no-builtin-rules           Disable built-in YARA-lite starter rule pack\n"
            << "  --include-strings            Include extracted printable ASCII/UTF-16 strings\n"
            << "  --min-string-len <N>         Minimum character length for extracted strings "
               "(default: 4)\n"
            << "  --clr                        Include .NET / CLR ECMA-335 metadata, AssemblyRefs "
               "& P/Invoke imports\n"
            << "  --rtti                       Recover C++ RTTI class hierarchies (MSVC & Itanium) "
               "and vtables\n"
            << "  --fail-on <none|error|warning>\n"
            << "                               CI policy gate (exit 2 on security findings or "
               "missing deps)\n"
            << "  -V, --version                Print version (peelf_viewer " << kVersionString
            << ") and exit 0\n"
            << "  -h, --help                   Show this help\n";
        return 0;
    }

    if (version) {
        stdout_stream << "peelf_viewer " << kVersionString << '\n';
        stdout_stream.flush();
        return 0;
    }

    if (!headless) {
        return std::nullopt;
    }

    HeadlessCliOptions opts;
    cli::SymbolDownloadArguments downloads;
    bool has_positional_binary = false;

    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string_view raw_arg = args[i];
        if (raw_arg == "--headless") {
            continue;
        }
        std::string_view a = raw_arg;
        std::optional<std::string_view> inline_val;
        if (raw_arg.starts_with("--")) {
            if (const std::size_t eq = raw_arg.find('='); eq != std::string_view::npos) {
                a = raw_arg.substr(0u, eq);
                inline_val = raw_arg.substr(eq + 1u);
            }
        }
        auto require_next = [&](std::string_view flag) -> std::optional<std::string_view> {
            if (inline_val.has_value()) {
                return *inline_val;
            }
            if (i + 1u >= args.size()) {
                stderr_stream << "Error: missing value after " << flag << "\n";
                return std::nullopt;
            }
            return args[++i];
        };

        if (a == "--compare") {
            auto val = require_next(a);
            if (!val) return 1;
            opts.compare_path = peelf::storage::argument_path(*val);
        } else if (a == "--slice") {
            auto val = require_next(a);
            if (!val) return 1;
            if (val->empty()) {
                stderr_stream << "Error: --slice requires a slice index or architecture name\n";
                return 1;
            }
            opts.slice_selector = std::string(*val);
        } else if (a == "--format") {
            auto val = require_next(a);
            if (!val) return 1;
            const std::string low = normalized_option(*val);
            if (low == "json") {
                opts.format = HeadlessExportFormat::Json;
            } else if (low == "sarif") {
                opts.format = HeadlessExportFormat::Sarif;
            } else if (low == "csv") {
                opts.format = HeadlessExportFormat::Csv;
            } else if (low == "text") {
                opts.format = HeadlessExportFormat::Text;
            } else {
                stderr_stream << "Error: unsupported --format '" << *val << "' (expected json, sarif, csv, or text)\n";
                return 1;
            }
        } else if (a == "--output") {
            auto val = require_next(a);
            if (!val) return 1;
            opts.output_path = peelf::storage::argument_path(*val);
        } else if (a == "--pdb-provider") {
            auto val = require_next(a);
            if (!val)
                return 1;
            if (*val == "dia")
                opts.use_dia = true;
            else if (*val == "native" || *val == "auto")
                opts.use_dia = false;
            else {
                stderr_stream << "Unknown PDB provider\n";
                return 1;
            }
        } else if (a == "--module-root" || a == "--symbol-root") {
            auto val = require_next(a);
            if (!val || val->empty())
                return 1;
            (a == "--module-root" ? opts.module_roots : opts.symbol_roots)
                .push_back(peelf::storage::argument_path(*val));
        } else if (cli::SymbolDownloadArguments::owns(a)) {
            if (!downloads.accept(a, inline_val, require_next, stderr_stream))
                return 1;
        } else if (a == "--sysroot" || a == "--target-cwd" || a == "--target-ld-path" ||
                   a == "--loader-profile" || a == "--system-folder") {
            auto val = require_next(a);
            if (!val || val->empty())
                return 1;
            if (a == "--sysroot")
                opts.sysroot = peelf::storage::argument_path(*val);
            else if (a == "--system-folder")
                opts.system_folder = *val;
            else if (a == "--target-cwd")
                opts.target_cwd = *val;
            else if (a == "--target-ld-path")
                opts.target_ld_paths.emplace_back(*val);
            else if (*val == "glibc")
                opts.loader = peelf::LoaderProfile::Glibc;
            else {
                stderr_stream << "Unknown target loader profile\n";
                return 1;
            }
        } else if (a == "--search-root") {
            auto val = require_next(a);
            if (!val) return 1;
            opts.search_roots.emplace_back(peelf::storage::argument_path(*val));
        } else if (a == "--debug-file") {
            auto val = require_next(a);
            if (!val) return 1;
            if (val->empty()) {
                stderr_stream << "Error: --debug-file requires a non-empty path\n";
                return 1;
            }
            opts.debug_file_paths.emplace_back(peelf::storage::argument_path(*val));
        } else if (a == "--rules") {
            auto val = require_next(a);
            if (!val) return 1;
            if (val->empty()) {
                stderr_stream << "Error: --rules requires a non-empty rule file path\n";
                return 1;
            }
            opts.rule_paths.emplace_back(peelf::storage::argument_path(*val));
        } else if (a == "--no-builtin-rules") {
            opts.include_builtin_rules = false;
        } else if (a == "--include-strings") {
            opts.include_strings = true;
        } else if (a == "--min-string-len") {
            auto val = require_next(a);
            if (!val) return 1;
            std::size_t parsed_len = 0u;
            const auto [ptr, ec] = std::from_chars(val->data(), val->data() + val->size(), parsed_len);
            if (ec != std::errc{} || ptr != val->data() + val->size() || parsed_len == 0u) {
                stderr_stream << "Error: invalid --min-string-len '" << *val << "' (expected positive integer)\n";
                return 1;
            }
            opts.min_string_length = parsed_len;
        } else if (a == "--fail-on") {
            auto val = require_next(a);
            if (!val) return 1;
            const std::string low = normalized_option(*val);
            if (low == "none") {
                opts.fail_on = HeadlessFailPolicy::None;
            } else if (low == "error") {
                opts.fail_on = HeadlessFailPolicy::Error;
            } else if (low == "warning") {
                opts.fail_on = HeadlessFailPolicy::Warning;
            } else {
                stderr_stream << "Error: unsupported --fail-on '" << *val << "' (expected none, error, or warning)\n";
                return 1;
            }
        } else if (a == "--summary") {
            if (inline_val.has_value()) {
                stderr_stream << "Error: --summary does not take a value\n";
                return 1;
            }
        } else if (a == "--clr") {
            if (inline_val.has_value()) {
                stderr_stream << "Error: --clr does not take a value\n";
                return 1;
            }
            opts.include_clr = true;
        } else if (a == "--rtti") {
            if (inline_val.has_value()) {
                stderr_stream << "Error: --rtti does not take a value\n";
                return 1;
            }
            opts.include_rtti = true;
        } else if (a.starts_with('-')) {
            stderr_stream << "Error: unknown headless option '" << a << "'\n";
            return 1;
        } else if (!has_positional_binary) {
            opts.binary_path = peelf::storage::argument_path(a);
            has_positional_binary = true;
        } else {
            stderr_stream << "Error: unexpected extra positional argument '" << a << "'\n";
            return 1;
        }
    }

    if (!downloads.finish(stderr_stream)) {
        return 1;
    }
    opts.symbol_download = downloads.options();

    // Bare `peelf_viewer --headless` (no input binary) exits 0 cleanly for smoke tests!
    if (!has_positional_binary) {
        return 0;
    }

    auto analysis = analyze_binary_headless(opts);
    if (!analysis.has_value()) {
        stderr_stream << "Error: " << analysis.error().message << "\n";
        return 1;
    }

    std::string serialized;
    switch (opts.format) {
        case HeadlessExportFormat::Json:
            serialized = format_headless_report_json(*analysis);
            break;
        case HeadlessExportFormat::Sarif:
            serialized = format_headless_report_sarif(*analysis);
            break;
        case HeadlessExportFormat::Csv:
            serialized = format_headless_report_csv(*analysis);
            break;
        case HeadlessExportFormat::Text:
            serialized = format_headless_report_text(*analysis);
            break;
    }

    if (opts.output_path.has_value()) {
        if (auto wr = peelf::storage::save_file(*opts.output_path, serialized, peelf::storage::report_output);
            !wr.has_value()) {
            stderr_stream << "Error: " << wr.error().message << "\n";
            return 1;
        }
    } else {
        stdout_stream << serialized;
        stdout_stream.flush();
    }

    return evaluate_headless_policy_exit_code(*analysis, opts.fail_on);
}

} // namespace peelf
