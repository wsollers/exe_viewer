// SPDX-License-Identifier: BSD-2-Clause
#include "database.hpp"
#include "schema.hpp"

#include <charconv>
#include <iostream>
#include <set>

namespace peelf::index {
namespace {
std::uint64_t number(std::string_view input, std::uint64_t maximum = UINT64_MAX) {
    std::uint64_t value{};
    const auto result = std::from_chars(input.data(), input.data() + input.size(), value);
    if (result.ec != std::errc{} || result.ptr != input.data() + input.size() || value > maximum)
        throw std::runtime_error("invalid numeric option");
    return value;
}

int run(const std::vector<std::string>& args) {
    if (args.size() == 2 && args[1] == "--capabilities") {
        std::cout
            << R"({"schema_version":)" << schema_version
            << R"(,"modes":["audit","functions"],)"
               R"("validation":{"version":1,"default":"full","modes":["full","deferred"],"command":"validate"},)"
#ifdef _WIN64
               R"("validation-io":{"version":1,"default":"buffered","modes":["buffered","mapped"],)"
               R"("mapped_hard_max_bytes":1073741824},)"
#endif
               R"("provider-metadata":{"version":2,"mode":"functions","format":"PE","manifest":"images[].extraction",)"
               R"("max_stub_probes":null,"stub_probes":"distinct_unowned_rvas","direct_jump_chains":true},)"
               R"("code-provenance":{"version":1,"categories":["application","windows_os","microsoft_runtime","third_party","unknown"],)"
               R"("manifest":["code_owner","code_owners"],"runtime_proof":false},)"
               R"("call-endpoints":{"version":1,"dispatch":true,"coordinates":"image-relative-byte-rva-hex16"},)"
               R"("import-providers":{"version":1,"format":"PE","manifest":"loader_contexts",)"
               R"("filters":["library","name","ordinal","import_id","context"],)"
               R"("call_targets":"loader_predictions","runtime_proof":false},)"
               R"("lookup-variable":{"version":1,"companion":"pdb","selectors":["name","rva"]},)"
               R"("symbol-detail":{"version":1,)"
               R"("mode":"functions","format":"PE","backend":"builtin","lazy":true,)"
               R"("inputs":["--image","--debug"],"companion":"pdb","scope":"image",)"
               R"("selectors":["name","definition_id","instance_id","body_id"],)"
               R"("filters":["local","rva"],"value_flow":false},)"
               R"("type-detail":{"version":1,"mode":"functions","format":"PE","lazy":true,)"
               R"("inputs":["--image","--debug"],"companion":"pdb","scope":"image",)"
               R"("selectors":["name","type_id"],"type_id":"tpi:<decimal>","filters":["site"],)"
               R"("facts":["fields","bases","methods","sources","vfptrs","image_layout"],)"
               R"("template_arguments":"spelling_only","max_definitions":64,"max_declarations":64,)"
               R"("max_tables":64,"max_join_rows":4096,"max_field_lists":64,"max_wrapper_depth":16,)"
               R"("dispatch":{"arch":"x64","model":"local_constructor_spilled_slot",)"
               R"("max_instructions_per_procedure":128,"max_receivers":2,"runtime_proof":false}},)"
               R"("unresolved-sites":{"version":1,"mode":"functions","format":"PE","arch":"x64",)"
               R"("inputs":["--image","--debug"],"companion":"pdb","scope":"image",)"
               R"("resolutions":["unresolved","unresolved_thunk"],"flow_depth":4,)"
               R"("models":["value-flow","type-detail"],"runtime_proof":false},)"
               R"("value-flow":{"version":1,"mode":"functions","format":"PE","arch":"x64",)"
               R"("inputs":["--image","--debug"],"companion":"pdb","scope":"image",)"
               R"("selectors":["name","definition_id","instance_id","body_id"],)"
               R"("required":["local"],"default_depth":4,"max_depth":8,"max_context_steps":64,)"
               R"("max_incoming":16,"max_instances_per_page":16,"max_prefix_instructions":128,)"
               R"("model":"straight_line_to_first_call","pointee":false,"runtime_proof":false}})"
            << '\n';
        return 0;
    }
    if (args.size() == 2 && args[1] == "--version") {
        std::cout << "{\"schema_version\":" << schema_version
                  << ",\"backend\":\"builtin\",\"version\":" << quote(version)
                  << ",\"commit\":" << quote(commit)
                  << ",\"sqlite_version\":" << quote(sqlite3_libversion())
                  << ",\"capstone_version\":\"5.0.6\"}\n";
        return 0;
    }
    if (args.size() < 2 || args[1] == "--help") {
        std::cout
            << "peelf-index export|merge --output DIR (--image FILE [--debug FILE] | "
               "--manifest FILE)\n"
               "    [--mode audit|functions] [--threads N] [--shards N] [--output-map JSON] "
               "[--shard K/N] "
               "[--max-records N] [--timings phases] (JSONL to stderr)\n"
               "    [--validation full|deferred] final export/merge only; full by default\n"
               "    deferred publishes a provisional index without final integrity and FK checks\n"
               "    functions manifest: images[].extraction = full (default) or metadata\n"
               "    metadata: PE providers only, no body scan; probe each distinct unowned "
               "x86/x64\n"
               "      export, virtual slot and thunk destination and follow direct jump chains\n"
               "peelf-index validate --output DIR\n"
               "    run both checks offline, print a SHA-256-bound result; no republishing\n"
#ifdef _WIN64
               "export, merge and validate: [--validation-io buffered|mapped]\n"
               "    measured committed reads; mapped caps process working set at 1 GiB or less\n"
               "    I/O summaries go to stderr unless --timings phases is in use\n"
#endif
               "peelf-index query --output DIR [--image PE --debug PDB] < requests.jsonl\n"
               "    import-providers: candidate modules for PE imports, and the provider\n"
               "      inferred for each target process declared in manifest loader_contexts\n"
               "    lookup-variable: indexed PDB data by name or rva (16 hex RVA)\n"
               "    symbol-detail: opt-in functions query; exact pair required, no value flow\n"
               "    type-detail: functions index, exact PE/PDB, qualified name or tpi:<decimal>\n"
               "      type_id from symbol-detail; optional site (16 hex RVA) for bounded x64\n"
               "      local virtual dispatch; layout evidence, not runtime object identity\n"
               "    unresolved-sites: matched x64 PE/PDB, functions image scope; stream "
               "unresolved\n"
               "      and unresolved_thunk sites with operand flow and virtual dispatch evidence\n"
               "    value-flow: matched x64 PE/PDB, functions index, function selector + local;\n"
               "      static copies to first call per procedure, depth 1..8 (default 4)\n"
               "peelf-index --capabilities\n"
               "peelf-index import-run --output DIR --dataset DB --report FILE\n"
               "peelf-index test-observation --output DIR --dataset DB < requests.jsonl\n"
               "peelf-index compare --output DIR --other DIR < requests.jsonl\n";
        return args.size() < 2 ? 1 : 0;
    }
    Options opts;
    const auto& command = args[1];
    opts.merge = command == "merge";
    const bool producing = command == "export" || opts.merge;
    std::set<std::string> seen;
    std::optional<unsigned> denominator;
    for (std::size_t i = 2; i < args.size(); i += 2) {
        const auto& option = args[i];
        if (i + 1 >= args.size() || !seen.insert(option).second)
            throw std::runtime_error("missing value or repeated option: " + option);
        const std::string_view value = args[i + 1];
        const fs::path path(
            std::u8string_view(reinterpret_cast<const char8_t*>(value.data()), value.size()));
        if (option == "--output")
            opts.output = path;
        else if ((producing || command == "query") && option == "--image")
            opts.image = path;
        else if ((producing || command == "query") && option == "--debug")
            opts.debug = path;
        else if (producing && option == "--manifest")
            opts.manifest = path;
        else if (producing && option == "--output-map")
            opts.map = path;
        else if (producing && option == "--mode") {
            if (value != "functions" && value != "audit")
                throw std::runtime_error("expected --mode audit or functions");
            opts.functions = value == "functions";
        } else if (producing && option == "--threads")
            opts.threads = static_cast<unsigned>(number(value, 256));
        else if (producing && option == "--shards")
            opts.shards = static_cast<unsigned>(number(value, 256));
        else if (producing && option == "--max-records")
            opts.max_records = number(value);
        else if (producing && option == "--timings" && value == "phases")
            opts.timings = true;
        else if ((producing || command == "validate") && option == "--validation-io") {
#ifdef _WIN64
            if (value != "buffered" && value != "mapped")
                throw std::runtime_error("expected --validation-io buffered or mapped");
            opts.validation_io = value == "mapped" ? ValidationIo::mapped : ValidationIo::buffered;
#else
            throw std::runtime_error("--validation-io requires 64-bit Windows");
#endif
        } else if (producing && option == "--validation") {
            if (value != "full" && value != "deferred")
                throw std::runtime_error("expected --validation full or deferred");
            opts.defer_validation = value == "deferred";
        } else if (command == "export" && option == "--shard") {
            const auto slash = value.find('/');
            if (slash == value.npos)
                throw std::runtime_error("expected zero-based shard K/N");
            opts.single = static_cast<unsigned>(number(value.substr(0, slash), 255));
            denominator = static_cast<unsigned>(number(value.substr(slash + 1), 256));
        } else if ((command == "import-run" || command == "test-observation") &&
                   option == "--dataset")
            opts.dataset = path;
        else if (command == "import-run" && option == "--report")
            opts.report = path;
        else if (command == "compare" && option == "--other")
            opts.other = path;
        else
            throw std::runtime_error("unknown or inapplicable option: " + option);
    }
    if (opts.output.empty())
        throw std::runtime_error("--output required");
    if (producing) {
        if (opts.single && seen.contains("--validation"))
            throw std::runtime_error("--validation only applies to a final export or merge");
        if (denominator && !seen.contains("--shards"))
            opts.shards = *denominator;
        if (opts.image.empty() == opts.manifest.empty() ||
            (!opts.manifest.empty() && !opts.debug.empty()) || !opts.threads || !opts.shards ||
            (denominator && (*denominator != opts.shards || *opts.single >= *denominator)))
            throw std::runtime_error(
                "invalid input selection, thread count or shard specification");
        return export_index(opts);
    }
    if (command == "validate") {
        const Published validated(opts.output, Published::Use::validate, opts.validation_io);
        std::cout << R"({"validation":"passed","integrity_check":"ok",)"
                     R"("foreign_key_check":"ok","sha256":)"
                  << quote(validated.sha256) << "}\n";
        return std::cout.flush() ? 0 : 1;
    }
    Published index(opts.output);
    if (index.functions && command != "query")
        throw std::runtime_error("observations and comparisons require audit indexes");
    if (command == "query") {
        if (opts.image.empty() != opts.debug.empty())
            throw std::invalid_argument("query requires both --image and --debug or neither");
        query(index.db.get(), index.digest, index.functions, opts, std::cin, std::cout);
    } else if (command == "import-run" && !opts.dataset.empty() && !opts.report.empty())
        import_run(index.db.get(), index.digest, opts.report, opts.dataset);
    else if (command == "test-observation" && !opts.dataset.empty())
        observation(index.db.get(), index.digest, opts.dataset, std::cin, std::cout);
    else if (command == "compare" && !opts.other.empty()) {
        Published other(opts.other);
        if (other.functions)
            throw std::runtime_error("comparisons require two audit indexes");
        compare(index.db.get(), other.db.get(), std::cin, std::cout);
    } else
        throw std::runtime_error("unknown command or missing argument");
    return std::cin.bad() || !std::cout.flush() ? 1 : 0;
}
} // namespace
} // namespace peelf::index

#ifdef _WIN32
int wmain(int argc, wchar_t** argv) {
#else
int main(int argc, char** argv) {
#endif
    try {
        std::vector<std::string> args;
        for (int i = 0; i < argc; ++i)
            args.push_back(peelf::index::utf8(argv[i]));
        return peelf::index::run(args);
    } catch (const std::exception& error) {
        std::cerr << "peelf-index: " << error.what() << '\n';
        return 1;
    }
}
