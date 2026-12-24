#include <peelf/storage/paths.hpp>
#include <peelf/reports/inspection.hpp>

#include <peelf/images/common/file_summary.hpp>
#include <peelf/foundation/json.hpp>
#include <peelf/symbols/demangle/demangle.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <format>
#include <initializer_list>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace peelf {
namespace {

[[nodiscard]] bool is_dangerous_pinvoke_target(std::string_view entry_name) {
    std::string low(entry_name);
    std::ranges::transform(low, low.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    if (const std::size_t at = low.find('@'); at != std::string::npos && !low.starts_with("?")) {
        low.erase(at);
    }
    static constexpr std::array<std::string_view, 38> kDangerousApis = {
        "virtualalloc", "virtualallocex", "virtualprotect", "virtualprotectex",
        "writeprocessmemory", "readprocessmemory", "createremotethread", "createremotethreadex",
        "ntallocatevirtualmemory", "ntprotectvirtualmemory", "ntwritevirtualmemory", "ntcreatethreadex",
        "queueuserapc", "rtlmovememory", "rtlcopymemory", "loadlibrary", "loadlibrarya", "loadlibraryw",
        "loadlibraryexa", "loadlibraryexw", "getprocaddress", "winexec",
        "shellexecute", "shellexecutea", "shellexecutew", "shellexecuteexa", "shellexecuteexw",
        "createprocess", "createprocessa", "createprocessw", "createprocessasuserw",
        "system", "popen", "_popen", "execve", "dlopen", "dlsym", "mprotect",
    };
    return std::ranges::find(kDangerousApis, std::string_view(low)) != kDangerousApis.end();
}

[[nodiscard]] std::string symbol_download_detail(const viewer::ModuleSymbols& module) {
    return module.problem.empty() ? module.fetch.detail : module.problem;
}

/// Names come from the examined file, so control characters must not reach a terminal.
[[nodiscard]] std::string printable(std::string text) {
    std::ranges::replace_if(
        text, [](char c) { return static_cast<unsigned char>(c) < 0x20u || c == '\x7f'; }, '?');
    return text;
}

} // namespace

std::string format_headless_report_json(const HeadlessAnalysisReport& report) {
    const IBinaryImage* img = report.image.get();
    ICrashDumpSession* dump = report.crash_dump.get();
    std::string out;
    out.reserve(16384u);

    auto key = [&](std::string_view k) {
        append_json_escaped(out, k);
        out += ": ";
    };

    out += "{\n";
    out += "  \"schema_version\": 1,\n";

    auto target_text = [&](std::string_view name) {
        if (storage::native_path_from_utf8(name)) {
            append_json_escaped(out, name);
        } else {
            std::string escaped;
            for (char c : name)
                escaped += std::format("\\x{:02x}", static_cast<unsigned char>(c));
            append_json_escaped(out, escaped);
        }
    };
    auto trace_json = [&](const std::vector<CandidateTrace>& candidates) {
        out += '[';
        bool comma = false;
        for (const auto& candidate : candidates) {
            if (comma)
                out += ',';
            comma = true;
            out += "{\"step\":";
            append_json_escaped(out, candidate.step);
            out += ",\"path\":";
            target_text(candidate.path.bytes);
            out += ",\"outcome\":";
            append_json_escaped(out, to_string(candidate.outcome));
            if (candidate.artifact) {
                out += ",\"artifact\":";
                append_json_escaped(out, candidate.artifact->text());
            }
            out += ",\"evidence\":[";
            for (std::size_t i = 0; i < candidate.evidence.size(); ++i) {
                const auto& item = candidate.evidence[i];
                if (i)
                    out += ',';
                out += "{\"identifier\":";
                append_json_escaped(out, item.field);
                out += ",\"candidate\":";
                append_json_escaped(out, item.candidate);
                out += ",\"recorded\":";
                append_json_escaped(out, item.recorded);
                out += item.equal ? ",\"equal\":true}" : ",\"equal\":false}";
            }
            out += "]}";
        }
        out += ']';
    };
    if (report.module_resolution) {
        const auto& resolved = *report.module_resolution;
        out += "  \"module_resolution\":{\"status\":";
        switch (resolved.status) {
        case ResolutionStatus::Resolved:
            out += "\"verified\"";
            break;
        case ResolutionStatus::NotFound:
            out += "\"not_found\"";
            break;
        case ResolutionStatus::Ambiguous:
            out += "\"ambiguous\"";
            break;
        case ResolutionStatus::Mismatched:
            out += "\"mismatched\"";
            break;
        case ResolutionStatus::Unproven:
            out += "\"unproven\"";
            break;
        }
        if (resolved.selected) {
            out += ",\"origin\":\"DiskFile\",\"artifact\":";
            append_json_escaped(out, resolved.selected->id.text());
            out += ",\"sha256\":";
            append_json_escaped(out, resolved.selected->identity.file_sha256);
            out += std::format(",\"length\":{}", resolved.selected->length);
        }
        out += ",\"candidates\":";
        trace_json(resolved.candidates);
        out += "},\n";
    }
    // Binary / dump identity
    out += "  \"binary\": {\n";
    const auto label = storage::path_label(report.binary_path);
    out += "    "; key("path"); append_json_escaped(out, label.text); out += ",\n";
    if (!label.exact) {
        const auto record = storage::record_path(report.binary_path);
        std::string hex;
        for (char byte : record.bytes) hex += std::format("{:02x}", static_cast<unsigned char>(byte));
        out += std::format("    \"recorded_path\": {{\"flavor\":\"{}\",\"hex\":\"{}\"}},\n",
                           record.flavor == PathFlavor::Posix ? "posix" : "windows", hex);
    }
    out += "    "; key("sha256"); append_json_escaped(out, report.sha256); out += ",\n";
    out += std::format("    \"size\": {},\n", report.file_size);
    if (dump != nullptr) {
        const CrashDumpSummary& cs = dump->crash_summary();
        const std::string_view fmt_str =
            cs.kind == CrashDumpKind::WindowsMinidump
                ? "Minidump"
                : (cs.kind == CrashDumpKind::MachOCore ? "Mach-O" : "ELF");
        out += "    "; key("format"); append_json_escaped(out, fmt_str); out += ",\n";
        out += "    "; key("kind"); append_json_escaped(out, "CrashDump"); out += ",\n";
        out += "    "; key("arch"); append_json_escaped(out, to_string(cs.layout.architecture)); out += ",\n";
        out += std::format("    \"bits\": {},\n", cs.layout.address_width == AddressWidth::Bits64 ? 64 : 32);
        out += "    "; key("endianness"); append_json_escaped(out, to_string(cs.layout.endianness)); out += ",\n";
        const std::uint64_t ep = img != nullptr
            ? img->entry_point()
            : (cs.exception.has_value() ? cs.exception->instruction_pointer.value_or(0u) : 0u);
        const std::uint64_t ib = img != nullptr ? img->image_base() : 0u;
        out += std::format("    \"entry_point\": {},\n", ep);
        out += std::format("    \"image_base\": {}\n", ib);
    } else {
        out += "    "; key("format"); append_json_escaped(out, to_string(img->format())); out += ",\n";
        out += "    "; key("kind"); append_json_escaped(out, to_string(img->kind())); out += ",\n";
        out += "    "; key("arch"); append_json_escaped(out, to_string(img->architecture())); out += ",\n";
        out += std::format("    \"bits\": {},\n", img->is_64bit() ? 64 : 32);
        out += "    "; key("endianness"); append_json_escaped(out, to_string(img->endianness())); out += ",\n";
        out += std::format("    \"entry_point\": {},\n", img->entry_point());
        out += std::format("    \"image_base\": {},\n", img->image_base());
        out += std::format("    \"universal_container\": {},\n",
                           report.container_info.is_universal_container ? "true" : "false");
        out += std::format("    \"slice_count\": {},\n",
                           std::max<std::size_t>(report.container_info.slices.size(), 1u));
        out += std::format("    \"selected_slice_index\": {},\n", report.selected_slice_index);
        out += "    "; key("selected_slice_arch"); append_json_escaped(out, report.selected_slice_arch); out += ",\n";
        out += std::format("    \"selected_slice_offset\": {},\n", img->container_slice_offset());
        out += std::format("    \"selected_slice_size\": {}\n",
                           img->container_slice_size() != 0u ? img->container_slice_size() : report.file_size);
    }
    out += "  },\n";

    // Target profile, capture provenance, and validated capability matrix (WU-21)
    out += "  \"target_profile\": {\n";
    out += "    "; key("format"); append_json_escaped(out, to_string(report.target_profile.format)); out += ",\n";
    out += "    "; key("architecture"); append_json_escaped(out, to_string(report.target_profile.architecture)); out += ",\n";
    out += "    "; key("endianness"); append_json_escaped(out, to_string(report.target_profile.endianness)); out += ",\n";
    out += std::format("    \"address_width_bits\": {},\n",
                       report.target_profile.address_width == AddressWidth::Bits64 ? 64 : 32);
    auto basis = [](FactBasis value) {
        switch (value) {
        case FactBasis::Declared:
            return "declared";
        case FactBasis::Inferred:
            return "inferred";
        case FactBasis::UserSupplied:
            return "supplied";
        default:
            return "unknown";
        }
    };
    out +=
        std::format("    \"basis\":{{\"layout\":\"{}\",\"os\":\"{}\",\"abi\":\"{}\"}},\n",
                    basis(report.target_profile.layout_basis),
                    basis(report.target_profile.os_basis), basis(report.target_profile.abi_basis));
    out += "    "; key("abi"); append_json_escaped(out, to_string(report.target_profile.abi)); out += ",\n";
    out += "    "; key("os"); append_json_escaped(out, to_string(report.target_profile.os)); out += ",\n";
    out += "    "; key("backend"); append_json_escaped(out, to_string(report.target_profile.backend)); out += ",\n";
    out += std::format("    \"completely_specified\": {}\n",
                       report.target_profile.is_completely_specified() ? "true" : "false");
    out += "  },\n";

    out += "  \"provenance\": {\n";
    out += "    "; key("primary_source"); append_json_escaped(out, to_string(report.primary_provenance)); out += ",\n";
    out += std::format("    \"snapshot_revision\": {},\n", report.analysis_stamp.snapshot_revision);
    out += "    "; key("captured_at_utc"); append_json_escaped(out, report.analysis_stamp.captured_at_utc); out += ",\n";
    out += std::format("    \"target_paused\": {},\n", report.analysis_stamp.target_paused ? "true" : "false");
    out += "    "; key("availability"); append_json_escaped(out, to_string(report.analysis_stamp.availability)); out += ",\n";
    out += "    \"target_instance\": {\n";
    out += "      "; key("backend"); append_json_escaped(out, to_string(report.analysis_stamp.target_id.backend)); out += ",\n";
    out += std::format("      \"pid\": {},\n",
                       report.analysis_stamp.target_id.process.has_value()
                           ? std::to_string(report.analysis_stamp.target_id.process->instance.pid)
                           : (report.crash_dump && report.crash_dump->pid() != 0u
                                  ? std::to_string(report.crash_dump->pid())
                                  : "null"));
    out += std::format("      \"creation_identity\": {},\n",
                       report.analysis_stamp.target_id.process.has_value()
                           ? std::to_string(report.analysis_stamp.target_id.process->instance.creation.value)
                           : "null");
    out += "      "; key("image_sha256"); append_json_escaped(out, report.analysis_stamp.target_id.image_sha256); out += ",\n";
    out += "      "; key("build_id_or_pdb_guid"); append_json_escaped(out, report.analysis_stamp.target_id.build_id_or_pdb_guid); out += "\n";
    out += "    }\n";
    out += "  },\n";

    out += "  \"capabilities\": [\n";
    const auto cap_entries = report.capabilities.entries();
    for (std::size_t i = 0; i < cap_entries.size(); ++i) {
        const Capability& cap = cap_entries[i];
        out += "    { ";
        key("operation"); append_json_escaped(out, to_string(cap.operation)); out += ", ";
        key("state"); append_json_escaped(out, to_string(cap.state));
        out += std::format(", \"provider_available\": {}, \"usable_now\": {}, ",
                           cap.provider_available ? "true" : "false",
                           cap.is_usable_now() ? "true" : "false");
        key("reason"); append_json_escaped(out, cap.reason);
        out += (i + 1u < cap_entries.size()) ? " },\n" : " }\n";
    }
    out += "  ],\n";

    static const std::vector<Section> kEmptySecs{};
    static const std::vector<ImportEntry> kEmptyImps{};
    static const std::vector<ExportEntry> kEmptyExps{};
    static const std::vector<Symbol> kEmptySyms{};

    // Sections
    out += "  \"sections\": [";
    const auto& secs = img != nullptr ? img->sections() : kEmptySecs;
    for (std::size_t i = 0; i < secs.size(); ++i) {
        const Section& s = secs[i];
        out += (i == 0u) ? "\n" : ",\n";
        out += "    { ";
        key("name"); append_json_escaped(out, s.name);
        out += std::format(", \"virtual_address\": {}, \"virtual_size\": {}, \"file_offset\": {}, \"file_size\": {}, \"raw_flags\": {}, \"readable\": {}, \"writable\": {}, \"executable\": {} }}",
                           s.virtual_address,
                           s.virtual_size,
                           s.file_offset,
                           s.file_size,
                           s.raw_flags,
                           s.readable ? "true" : "false",
                           s.writable ? "true" : "false",
                           s.executable ? "true" : "false");
    }
    if (!secs.empty()) out += "\n  ";
    out += "],\n";

    // Imports
    out += "  \"imports\": [";
    const auto& imps = img != nullptr ? img->imports() : kEmptyImps;
    for (std::size_t i = 0; i < imps.size(); ++i) {
        const ImportEntry& imp = imps[i];
        out += (i == 0u) ? "\n" : ",\n";
        out += "    { ";
        key("library"); append_json_escaped(out, imp.library); out += ", ";
        key("name"); append_json_escaped(out, imp.name);
        out += std::format(", \"ordinal\": {}, \"address\": {}, \"import_by_ordinal\": {}, \"delay_load\": {} }}",
                           imp.ordinal,
                           imp.address,
                           imp.import_by_ordinal ? "true" : "false",
                           imp.delay_load ? "true" : "false");
    }
    if (!imps.empty()) out += "\n  ";
    out += "],\n";

    // Exports
    out += "  \"exports\": [";
    const auto& exps = img != nullptr ? img->exports() : kEmptyExps;
    for (std::size_t i = 0; i < exps.size(); ++i) {
        const ExportEntry& exp = exps[i];
        out += (i == 0u) ? "\n" : ",\n";
        out += "    { ";
        key("name"); append_json_escaped(out, exp.name);
        out += std::format(", \"ordinal\": {}, \"virtual_address\": {}, ", exp.ordinal, exp.virtual_address);
        key("forwarder"); append_json_escaped(out, exp.forwarder);
        out += " }";
    }
    if (!exps.empty()) out += "\n  ";
    out += "],\n";

    // Dependency resolution (`WU-10`)
    const DependencySummary& ds = report.dependencies.summary;
    out += "  \"dependencies\": {\n";
    out += std::format("    \"direct_dependencies\": {},\n", ds.direct_dependencies);
    out += std::format("    \"transitive_dependencies\": {},\n", ds.transitive_dependencies);
    out += std::format("    \"resolved_count\": {},\n", ds.resolved_count);
    out += std::format("    \"virtual_api_sets\": {},\n", ds.virtual_api_sets);
    out += std::format("    \"system_shared_cache\": {},\n", ds.system_shared_cache);
    out += std::format("    \"missing_libraries\": {},\n", ds.missing_libraries);
    out += std::format("    \"architecture_mismatches\": {},\n", ds.architecture_mismatches);
    out += std::format("    \"cycle_edges\": {},\n", ds.cycle_edges);
    out += std::format("    \"unresolved_symbols\": {},\n", ds.unresolved_symbols);
    out += "    \"nodes\": [";
    for (std::size_t i = 0; i < report.dependencies.nodes.size(); ++i) {
        const DependencyNode& n = report.dependencies.nodes[i];
        out += (i == 0u) ? "\n" : ",\n";
        out += "      { ";
        key("requested_name"); target_text(n.requested_name); out += ", ";
        key("status"); append_json_escaped(out, to_string(n.status)); out += ", ";
        key("resolved_path");
        target_text(n.resolved_path);
        out += ", ";
        key("resolution_reason");
        target_text(n.resolution_reason);
        out += std::format(", \"unresolved_symbol_count\": {} }}", n.unresolved_symbols.size());
    }
    if (!report.dependencies.nodes.empty()) out += "\n    ";
    out += "],\n    \"predictions\":[";
    for (std::size_t i = 0; i < report.dependencies.edges.size(); ++i) {
        const auto& edge = report.dependencies.edges[i];
        if (i)
            out += ',';
        out += std::format("\n      {{\"from\":{},\"to\":{},\"name\":", edge.parent_node_id,
                           edge.child_node_id);
        target_text(edge.requested_name);
        out += ",\"observation\":";
        append_json_escaped(out, edge.observation);
        if (edge.artifact) {
            out += ",\"artifact\":";
            append_json_escaped(out, edge.artifact->text());
            out += ",\"sha256\":";
            append_json_escaped(out, edge.content_sha256);
            if (edge.slice_index)
                out += std::format(",\"slice_index\":{}", *edge.slice_index);
        }
        out += ",\"candidates\":";
        trace_json(edge.trace);
        out += '}';
    }
    out += "]\n  },\n";

    // Symbols with demangled names (`WU-05` + `--debug-file` hydration)
    out += "  \"symbols\": [";
    std::vector<Symbol> combined_syms;
    if (img != nullptr) {
        combined_syms = img->symbols();
    }
    if (!report.hydrated_debug_symbols.empty()) {
        for (const Symbol& debug_symbol : report.hydrated_debug_symbols) {
            const bool exists = std::ranges::any_of(combined_syms, [&](const Symbol& ex) {
                return ex.virtual_address == debug_symbol.virtual_address && ex.name == debug_symbol.name;
            });
            if (!exists) {
                combined_syms.push_back(debug_symbol);
            }
        }
    }
    const auto& syms = combined_syms;
    for (std::size_t i = 0; i < syms.size(); ++i) {
        const Symbol& s = syms[i];
        const DemangleResult dem = demangle_symbol(s.name);
        out += (i == 0u) ? "\n" : ",\n";
        out += "    { ";
        key("name"); append_json_escaped(out, s.name); out += ", ";
        key("demangled_name"); append_json_escaped(out, dem.succeeded ? dem.demangled : s.name); out += ", ";
        key("mangling_scheme"); append_json_escaped(out, to_string(dem.scheme));
        out += std::format(", \"virtual_address\": {}, \"size\": {}, \"binding\": {}, \"type\": {}, \"dynamic\": {} }}",
                           s.virtual_address,
                           s.size,
                           s.binding,
                           s.type,
                           s.dynamic ? "true" : "false");
    }
    if (!syms.empty()) out += "\n  ";
    out += "],\n";

    // Offline Crash Dump Summary (`WU-14`)
    if (dump != nullptr) {
        const CrashDumpSummary& cs = dump->crash_summary();
        out += "  \"crash_dump\": {\n";
        out += "    "; key("kind"); append_json_escaped(out, to_string(cs.kind)); out += ",\n";
        out += "    "; key("os_summary"); append_json_escaped(out, cs.os_summary); out += ",\n";
        out += "    "; key("cpu_summary"); append_json_escaped(out, cs.cpu_summary); out += ",\n";
        out += std::format("    \"pid\": {},\n", cs.pid);
        out += std::format("    \"parent_pid\": {},\n", cs.parent_pid);
        out += "    "; key("process_name"); append_json_escaped(out, cs.process_name); out += ",\n";
        out += "    "; key("command_line"); append_json_escaped(out, cs.command_line); out += ",\n";

        out += "    \"exception\": ";
        if (cs.exception.has_value()) {
            const CrashExceptionInfo& ex = *cs.exception;
            out += "{\n";
            out += std::format("      \"thread_id\": {},\n",
                               ex.thread_id.has_value() ? std::to_string(*ex.thread_id) : "null");
            out += std::format("      \"code\": {},\n", ex.fault_code);
            out += "      "; key("name"); append_json_escaped(out, ex.fault_name); out += ",\n";
            out += std::format("      \"fault_address\": {},\n",
                               ex.fault_address.has_value() ? std::to_string(*ex.fault_address) : "null");
            out += std::format("      \"instruction_pointer\": {},\n",
                               ex.instruction_pointer.has_value() ? std::to_string(*ex.instruction_pointer) : "null");
            out += "      "; key("access_operation"); append_json_escaped(out, ex.access_operation); out += ",\n";
            out += "      "; key("description"); append_json_escaped(out, ex.description); out += "\n";
            out += "    },\n";
        } else {
            out += "null,\n";
        }

        const auto mods = dump->modules();
        out += "    \"modules\": [";
        if (mods.has_value()) {
            for (std::size_t i = 0; i < mods->size(); ++i) {
                const ModuleInfo& m = (*mods)[i];
                out += (i == 0u) ? "\n" : ",\n";
                out += "      { ";
                key("name"); append_json_escaped(out, m.name); out += ", ";
                key("path"); append_json_escaped(out, storage::path_label(m.path).text);
                out += std::format(", \"base_address\": {}, \"size\": {}, \"entry_point\": {}, \"is_main_module\": {} }}",
                                   m.base_address,
                                   m.size,
                                   m.entry_point,
                                   m.is_main_module ? "true" : "false");
            }
            if (!mods->empty()) out += "\n    ";
        }
        out += "],\n";

        const auto ths = dump->threads();
        out += "    \"threads\": [";
        if (ths.has_value()) {
            for (std::size_t i = 0; i < ths->size(); ++i) {
                const ThreadInfo& th = (*ths)[i];
                const ThreadContext ctx = dump->thread_context(th.tid);
                out += (i == 0u) ? "\n" : ",\n";
                out += "      { ";
                out += std::format("\"tid\": {}, ", th.tid);
                key("name"); append_json_escaped(out, th.name); out += ", ";
                key("state"); append_json_escaped(out, to_string(th.state));
                out += std::format(", \"instruction_pointer\": {}, \"stack_pointer\": {}, \"frame_pointer\": {}, \"tls_base\": {}, \"registers\": [",
                                   ctx.instruction_pointer,
                                   ctx.stack_pointer,
                                   ctx.frame_pointer,
                                   th.tls_base.value_or(0u));
                for (std::size_t r = 0; r < ctx.registers.size(); ++r) {
                    const RegisterValue& rv = ctx.registers[r];
                    if (r > 0u) out += ", ";
                    out += "{ ";
                    key("name"); append_json_escaped(out, rv.name);
                    out += std::format(", \"value\": {} }}", rv.value_u64);
                }
                out += "] }";
            }
            if (!ths->empty()) out += "\n    ";
        }
        out += "],\n";

        const auto regs = dump->memory_regions();
        out += "    \"memory_regions\": [";
        if (regs.has_value()) {
            for (std::size_t i = 0; i < regs->size(); ++i) {
                const MemoryRegion& reg = (*regs)[i];
                out += (i == 0u) ? "\n" : ",\n";
                out += std::format("      {{ \"start_address\": {}, \"end_address\": {}, \"size\": {}, ",
                                   reg.start_address,
                                   reg.end_address,
                                   reg.size());
                key("protection"); append_json_escaped(out, format_protection(reg.protection)); out += ", ";
                key("kind"); append_json_escaped(out, to_string(reg.kind)); out += ", ";
                key("pathname"); append_json_escaped(out, reg.pathname);
                out += std::format(", \"file_offset\": {} }}", reg.file_offset);
            }
            if (!regs->empty()) out += "\n    ";
        }
        out += "]\n  },\n";
    }

    // Unified Executable & Settings Overview (`WU-22` / `WU-23`)
    out += "  \"executable_settings\": ";
    out += format_executable_settings_json(report.executable_settings, 2u);
    out += ",\n";

    // Security Audit (`WU-13`)
    out += "  \"security_audit\": {\n";
    out += std::format("    \"pass_count\": {},\n", report.security.pass_count);
    out += std::format("    \"note_count\": {},\n", report.security.note_count);
    out += std::format("    \"warning_count\": {},\n", report.security.warning_count);
    out += std::format("    \"error_count\": {},\n", report.security.error_count);
    out += "    \"findings\": [";
    for (std::size_t i = 0; i < report.security.findings.size(); ++i) {
        const SecurityFinding& f = report.security.findings[i];
        out += (i == 0u) ? "\n" : ",\n";
        out += "      { ";
        key("rule_id"); append_json_escaped(out, f.rule_id); out += ", ";
        key("rule_name"); append_json_escaped(out, f.rule_name); out += ", ";
        key("domain"); append_json_escaped(out, to_string(f.domain)); out += ", ";
        key("severity"); append_json_escaped(out, to_string(f.severity)); out += ", ";
        key("subject"); append_json_escaped(out, f.subject); out += ", ";
        key("summary"); append_json_escaped(out, f.summary); out += ", ";
        key("evidence"); append_json_escaped(out, f.evidence); out += ", ";
        key("remediation"); append_json_escaped(out, f.remediation); out += ", ";
        out += "\"virtual_address\": ";
        out += f.virtual_address.has_value() ? std::to_string(*f.virtual_address) : "null";
        out += ", \"file_offset\": ";
        out += f.file_offset.has_value() ? std::to_string(*f.file_offset) : "null";
        out += " }";
    }
    if (!report.security.findings.empty()) out += "\n    ";
    out += "]\n  },\n";

    // PE Rich Header (`WU-38`)
    out += "  \"pe_rich_header\": ";
    if (report.pe_rich_header.has_value()) {
        const PeRichHeader& rh = *report.pe_rich_header;
        out += "{\n";
        out += std::format("    \"dans_offset\": {},\n", rh.dans_offset);
        out += std::format("    \"rich_offset\": {},\n", rh.rich_offset);
        out += std::format("    \"byte_length\": {},\n", rh.byte_length);
        out += std::format("    \"xor_key\": {},\n", rh.xor_key);
        out += std::format("    \"computed_checksum\": {},\n", rh.computed_checksum);
        out += std::format("    \"checksum_valid\": {},\n", rh.checksum_valid ? "true" : "false");
        out += std::format("    \"padding_valid\": {},\n", rh.padding_valid ? "true" : "false");
        out += "    "; key("diagnostic"); append_json_escaped(out, rh.diagnostic); out += ",\n";
        out += "    \"entries\": [";
        for (std::size_t i = 0u; i < rh.entries.size(); ++i) {
            const PeRichCompIdEntry& e = rh.entries[i];
            out += (i == 0u) ? "\n" : ",\n";
            out += std::format("      {{ \"prod_id\": {}, \"build_number\": {}, \"use_count\": {}, ",
                               e.prod_id,
                               e.build_number,
                               e.use_count);
            key("tool_category"); append_json_escaped(out, e.tool_category);
            out += std::format(", \"file_offset\": {} }}", e.file_offset);
        }
        if (!rh.entries.empty()) out += "\n    ";
        out += "]\n  },\n";
    } else {
        out += "null,\n";
    }

    // Crypto, Hash, Compression & Packer Constant Hits (`WU-38`)
    out += "  \"crypto_signatures\": [";
    for (std::size_t i = 0u; i < report.crypto_hits.size(); ++i) {
        const CryptoSignatureHit& ch = report.crypto_hits[i];
        out += (i == 0u) ? "\n" : ",\n";
        out += "    { ";
        key("id"); append_json_escaped(out, ch.id); out += ", ";
        key("category"); append_json_escaped(out, ch.category); out += ", ";
        key("algorithm"); append_json_escaped(out, ch.algorithm); out += ", ";
        key("summary"); append_json_escaped(out, ch.summary); out += ", ";
        key("confidence"); append_json_escaped(out, ch.confidence);
        out += std::format(", \"file_offset\": {}, \"virtual_address\": {}, \"byte_length\": {}, ",
                           ch.file_offset.has_value() ? std::to_string(*ch.file_offset) : "null",
                           ch.virtual_address.has_value() ? std::to_string(*ch.virtual_address) : "null",
                           ch.byte_length);
        key("section_name"); append_json_escaped(out, ch.section_name);
        out += " }";
    }
    if (!report.crypto_hits.empty()) out += "\n  ";
    out += "],\n";

    // YARA-Lite Signature Rule Matches (`WU-38`)
    out += "  \"rule_matches\": [";
    for (std::size_t i = 0u; i < report.rule_matches.size(); ++i) {
        const SignatureRuleMatch& rm = report.rule_matches[i];
        out += (i == 0u) ? "\n" : ",\n";
        out += "    {\n";
        out += "      "; key("rule_name"); append_json_escaped(out, rm.rule_name); out += ",\n";
        out += "      \"tags\": [";
        for (std::size_t t = 0u; t < rm.tags.size(); ++t) {
            if (t > 0u) out += ", ";
            append_json_escaped(out, rm.tags[t]);
        }
        out += "],\n";
        out += "      "; key("description"); append_json_escaped(out, rm.description); out += ",\n";
        out += "      "; key("severity"); append_json_escaped(out, rm.severity); out += ",\n";
        out += "      "; key("author"); append_json_escaped(out, rm.author); out += ",\n";
        out += "      "; key("source_name"); append_json_escaped(out, rm.source_name); out += ",\n";
        out += std::format("      \"total_match_count\": {},\n", rm.total_match_count);
        out += "      \"string_matches\": [";
        for (std::size_t sm_i = 0u; sm_i < rm.string_matches.size(); ++sm_i) {
            const SignatureStringMatch& sm = rm.string_matches[sm_i];
            out += (sm_i == 0u) ? "\n" : ",\n";
            out += "        { ";
            key("identifier"); append_json_escaped(out, sm.identifier);
            out += std::format(", \"file_offset\": {}, \"virtual_address\": {}, \"byte_length\": {}, ",
                               sm.file_offset.has_value() ? std::to_string(*sm.file_offset) : "null",
                               sm.virtual_address.has_value() ? std::to_string(*sm.virtual_address) : "null",
                               sm.byte_length);
            key("section_name"); append_json_escaped(out, sm.section_name); out += ", ";
            key("matched_preview"); append_json_escaped(out, sm.matched_preview);
            out += " }";
        }
        if (!rm.string_matches.empty()) out += "\n      ";
        out += "]\n    }";
    }
    if (!report.rule_matches.empty()) out += "\n  ";
    out += "]";

    // Optional strings (`--include-strings`)
    if (report.strings_included) {
        out += ",\n  \"strings\": [";
        for (std::size_t i = 0; i < report.strings.size(); ++i) {
            const HeadlessExtractedString& st = report.strings[i];
            out += (i == 0u) ? "\n" : ",\n";
            out += "    { ";
            key("value"); append_json_escaped(out, st.value); out += ", ";
            key("encoding"); append_json_escaped(out, st.encoding); out += ", ";
            key("section"); append_json_escaped(out, st.section_name);
            out += std::format(", \"virtual_address\": {}, \"file_offset\": {}, \"byte_length\": {} }}",
                               st.virtual_address,
                               st.file_offset,
                               st.byte_length);
        }
        if (!report.strings.empty()) out += "\n  ";
        out += "]";
    }

    // Optional .NET / CLR ECMA-335 Metadata (`--clr` from `WU-47`)
    if (report.clr_included) {
        out += ",\n  \"clr\": {\n";
        out += std::format("    \"present\": {},\n", report.clr_metadata.has_value() ? "true" : "false");
        out += "    "; key("diagnostic"); append_json_escaped(out, report.clr_diagnostic);
        if (report.clr_metadata.has_value()) {
            const ClrMetadata& clr = *report.clr_metadata;
            out += ",\n";
            out += "    "; key("cor20_runtime_version");
            append_json_escaped(out, std::format("{}.{}", clr.cor20_major_runtime_version, clr.cor20_minor_runtime_version));
            out += ",\n";
            out += std::format("    \"cor20_flags\": {},\n", clr.cor20_flags);
            out += "    "; key("cor20_flags_summary"); append_json_escaped(out, clr.cor20_flags_summary); out += ",\n";
            out += std::format("    \"entry_point_token\": {},\n", clr.entry_point_token_or_rva);
            out += std::format("    \"metadata_rva\": {},\n", clr.metadata_rva);
            out += std::format("    \"metadata_size\": {},\n", clr.metadata_size);
            out += "    "; key("runtime_version"); append_json_escaped(out, clr.runtime_version); out += ",\n";
            out += std::format("    \"compressed_tables\": {},\n", clr.compressed_tables ? "true" : "false");
            out += "    \"module\": { ";
            const std::string mod_name = clr.module.has_value() ? clr.module->name : std::string{};
            const std::string mod_mvid = clr.module.has_value() ? clr.module->mvid_guid : std::string{};
            key("name"); append_json_escaped(out, mod_name); out += ", ";
            key("mvid"); append_json_escaped(out, mod_mvid);
            out += " },\n";
            out += "    \"assembly\": ";
            if (clr.assembly.has_value()) {
                const ClrAssemblyInfo& asm_info = *clr.assembly;
                out += "{ ";
                key("name"); append_json_escaped(out, asm_info.name); out += ", ";
                key("version"); append_json_escaped(out, asm_info.version_string()); out += ", ";
                key("culture"); append_json_escaped(out, asm_info.culture.empty() ? "neutral" : asm_info.culture); out += ", ";
                out += std::format("\"flags\": {}, ", asm_info.flags);
                key("public_key_hex"); append_json_escaped(out, asm_info.public_key_hex);
                out += " },\n";
            } else {
                out += "null,\n";
            }
            out += std::format("    \"type_ref_count\": {},\n", clr.type_refs.size());
            out += std::format("    \"type_def_count\": {},\n", clr.type_defs.size());
            out += std::format("    \"field_count\": {},\n", clr.fields.size());
            out += std::format("    \"method_def_count\": {},\n", clr.methods.size());
            out += std::format("    \"member_ref_count\": {},\n", clr.member_refs.size());
            out += std::format("    \"user_string_count\": {},\n", clr.user_strings.size());
            out += std::format("    \"assembly_ref_count\": {},\n", clr.assembly_refs.size());
            out += "    \"assembly_refs\": [";
            for (std::size_t i = 0u; i < clr.assembly_refs.size(); ++i) {
                const ClrAssemblyRef& ar = clr.assembly_refs[i];
                out += (i == 0u) ? "\n" : ",\n";
                out += "      { ";
                out += std::format("\"token\": {}, ", ar.token);
                key("name"); append_json_escaped(out, ar.name); out += ", ";
                key("version"); append_json_escaped(out, ar.version_string()); out += ", ";
                key("culture"); append_json_escaped(out, ar.culture.empty() ? "neutral" : ar.culture); out += ", ";
                key("public_key_or_token_hex"); append_json_escaped(out, ar.public_key_or_token_hex);
                out += " }";
            }
            if (!clr.assembly_refs.empty()) out += "\n    ";
            out += "],\n";
            out += std::format("    \"pinvoke_count\": {},\n", clr.pinvoke_entries.size());
            out += "    \"pinvoke_imports\": [";
            for (std::size_t i = 0u; i < clr.pinvoke_entries.size(); ++i) {
                const ClrPInvokeEntry& pi = clr.pinvoke_entries[i];
                out += (i == 0u) ? "\n" : ",\n";
                out += "      { ";
                out += std::format("\"method_token\": {}, ", pi.method_token);
                key("method_name"); append_json_escaped(out, pi.method_full_name); out += ", ";
                key("module_name"); append_json_escaped(out, pi.module_name); out += ", ";
                key("entry_point_name"); append_json_escaped(out, pi.entry_point_name); out += ", ";
                out += std::format("\"mapping_flags\": {}, ", pi.mapping_flags);
                key("flags_summary"); append_json_escaped(out, pi.flags_summary());
                out += " }";
            }
            if (!clr.pinvoke_entries.empty()) out += "\n    ";
            out += "],\n";
            out += "    \"warnings\": [";
            for (std::size_t i = 0u; i < clr.diagnostics.size(); ++i) {
                if (i > 0u) out += ", ";
                append_json_escaped(out, clr.diagnostics[i]);
            }
            out += "]";
        }
        out += "\n  }";
    }

    // Optional C++ RTTI & VTable Recovery (`--rtti` from `WU-49`)
    if (report.rtti_included) {
        const RttiReport& rtti = report.rtti;
        const bool present = !rtti.classes.empty() || !rtti.orphan_vtables.empty();
        out += ",\n  \"rtti\": {\n";
        out += std::format("    \"present\": {},\n", present ? "true" : "false");
        out += "    "; key("diagnostic"); append_json_escaped(out, report.rtti_diagnostic); out += ",\n";
        out += std::format("    \"class_count\": {},\n", rtti.classes.size());
        out += std::format("    \"orphan_vtable_count\": {},\n", rtti.orphan_vtables.size());
        out += std::format("    \"total_vtable_slots\": {},\n", rtti.total_vtable_slots);
        out += "    \"warnings\": [";
        for (std::size_t wi = 0; wi < rtti.warnings.size(); ++wi) {
            out += (wi == 0u) ? "\n      " : ",\n      ";
            append_json_escaped(out, rtti.warnings[wi]);
        }
        if (!rtti.warnings.empty()) out += "\n    ";
        out += "],\n";

        auto append_vtable_json = [&](const RecoveredVtable& vt, std::string_view indent) {
            out += std::format("{}{{ \"vtable_va\": {}, \"vtable_file_offset\": {}, \"meta_or_typeinfo_va\": {}, \"offset_to_top\": {}, \"subobject_offset\": {}, \"slots\": [",
                               indent,
                               vt.vtable_va,
                               vt.vtable_file_offset.has_value() ? std::to_string(*vt.vtable_file_offset) : "null",
                               vt.meta_or_typeinfo_va,
                               vt.offset_to_top,
                               vt.subobject_offset);
            for (std::size_t si = 0; si < vt.slots.size(); ++si) {
                const VtableMethodSlot& sl = vt.slots[si];
                out += (si == 0u) ? "\n" : ",\n";
                out += std::format("{}  {{ \"slot_index\": {}, \"slot_va\": {}, \"slot_file_offset\": {}, \"target_va\": {}, ",
                                   indent,
                                   sl.slot_index,
                                   sl.slot_va,
                                   sl.slot_file_offset.has_value() ? std::to_string(*sl.slot_file_offset) : "null",
                                   sl.target_va);
                key("resolved_symbol_name"); append_json_escaped(out, sl.resolved_symbol_name); out += ", ";
                key("synthesized_name"); append_json_escaped(out, sl.synthesized_name);
                out += std::format(", \"is_pure_virtual\": {} }}", sl.is_pure_virtual ? "true" : "false");
            }
            if (!vt.slots.empty()) {
                out += "\n";
                out += indent;
            }
            out += "] }";
        };

        out += "    \"classes\": [";
        for (std::size_t ci = 0; ci < rtti.classes.size(); ++ci) {
            const RecoveredClassRecord& cls = rtti.classes[ci];
            out += (ci == 0u) ? "\n" : ",\n";
            out += "      {\n        ";
            key("demangled_name"); append_json_escaped(out, cls.demangled_name); out += ",\n        ";
            key("raw_type_name"); append_json_escaped(out, cls.raw_type_name); out += ",\n        ";
            key("abi"); append_json_escaped(out, to_string(cls.abi)); out += ",\n";
            out += std::format("        \"is_struct\": {},\n        ", cls.is_struct ? "true" : "false");
            key("inheritance"); append_json_escaped(out, to_string(cls.inheritance_kind)); out += ",\n";
            out += std::format("        \"type_descriptor_va\": {},\n", cls.type_descriptor_va);
            out += std::format("        \"hierarchy_descriptor_va\": {},\n", cls.hierarchy_descriptor_va);
            out += "        \"bases\": [";
            for (std::size_t bi = 0; bi < cls.bases.size(); ++bi) {
                const RttiBaseClassEntry& b = cls.bases[bi];
                out += (bi == 0u) ? "\n" : ",\n";
                out += "          { ";
                key("base_name"); append_json_escaped(out, b.base_name); out += ", ";
                key("raw_base_name"); append_json_escaped(out, b.raw_name);
                out += std::format(", \"type_descriptor_va\": {}, \"offset_bytes\": {}, \"pdisp\": {}, \"vdisp\": {}, \"num_contained_bases\": {}, \"is_virtual\": {}, \"is_public\": {} }}",
                                   b.type_descriptor_va,
                                   b.offset_bytes,
                                   b.pdisp,
                                   b.vdisp,
                                   b.num_contained_bases,
                                   b.is_virtual ? "true" : "false",
                                   b.is_public ? "true" : "false");
            }
            if (!cls.bases.empty()) out += "\n        ";
            out += "],\n        \"vtables\": [";
            for (std::size_t vi = 0; vi < cls.vtables.size(); ++vi) {
                out += (vi == 0u) ? "\n" : ",\n";
                append_vtable_json(cls.vtables[vi], "          ");
            }
            if (!cls.vtables.empty()) out += "\n        ";
            out += "]\n      }";
        }
        if (!rtti.classes.empty()) out += "\n    ";
        out += "],\n    \"orphan_vtables\": [";
        for (std::size_t oi = 0; oi < rtti.orphan_vtables.size(); ++oi) {
            out += (oi == 0u) ? "\n" : ",\n";
            append_vtable_json(rtti.orphan_vtables[oi], "      ");
        }
        if (!rtti.orphan_vtables.empty()) out += "\n    ";
        out += "]\n  }";
    }

    // Optional binary comparison (`--compare` from `WU-12`)
    if (report.comparison.has_value()) {
        const BinaryDiffReport& c = *report.comparison;
        out += ",\n  \"comparison\": {\n";
        out += "    "; key("lhs_label"); append_json_escaped(out, c.header.lhs_label); out += ",\n";
        out += "    "; key("rhs_label"); append_json_escaped(out, c.header.rhs_label); out += ",\n";
        out += std::format("    \"identical_files\": {},\n", c.header.identical_files ? "true" : "false");
        out += "    "; key("lhs_sha256"); append_json_escaped(out, c.header.lhs_sha256); out += ",\n";
        out += "    "; key("rhs_sha256"); append_json_escaped(out, c.header.rhs_sha256); out += ",\n";
        out += std::format("    \"sections_added\": {},\n", c.sections_added);
        out += std::format("    \"sections_removed\": {},\n", c.sections_removed);
        out += std::format("    \"sections_modified\": {},\n", c.sections_modified);
        out += std::format("    \"sections_unchanged\": {},\n", c.sections_unchanged);
        out += std::format("    \"imports_added\": {},\n", c.imports_added);
        out += std::format("    \"imports_removed\": {},\n", c.imports_removed);
        out += std::format("    \"exports_added\": {},\n", c.exports_added);
        out += std::format("    \"exports_removed\": {},\n", c.exports_removed);
        out += std::format("    \"exports_modified\": {},\n", c.exports_modified);
        out += std::format("    \"functions_identical\": {},\n", c.functions_identical);
        out += std::format("    \"functions_relocated_identical\": {},\n", c.functions_relocated);
        out += std::format("    \"functions_modified\": {},\n", c.functions_modified);
        out += std::format("    \"functions_added\": {},\n", c.functions_added);
        out += std::format("    \"functions_removed\": {},\n", c.functions_removed);
        out += std::format("    \"total_changed_bytes\": {},\n", c.total_changed_bytes);
        out += "    \"functions\": [";
        for (std::size_t i = 0; i < c.functions.size(); ++i) {
            const FunctionDiffEntry& fn = c.functions[i];
            out += (i == 0u) ? "\n" : ",\n";
            out += "      { ";
            key("display_name"); append_json_escaped(out, fn.display_name); out += ", ";
            key("status"); append_json_escaped(out, to_string(fn.status)); out += ", ";
            key("match_basis"); append_json_escaped(out, fn.match_basis);
            out += std::format(", \"similarity\": {:.4f}, \"size_delta\": {}, \"lhs_va\": {}, \"rhs_va\": {} }}",
                               fn.similarity,
                               fn.size_delta,
                               fn.lhs_va.has_value() ? std::to_string(*fn.lhs_va) : "null",
                               fn.rhs_va.has_value() ? std::to_string(*fn.rhs_va) : "null");
        }
        if (!c.functions.empty()) out += "\n    ";
        out += "]\n  }";
    }

    if (!report.debug_files_loaded.empty()) {
        out += ",\n  \"debug_info\": {\n    \"files\": [";
        for (std::size_t i = 0; i < report.debug_files_loaded.size(); ++i) {
            out += (i == 0u) ? "\n      " : ",\n      ";
            append_json_escaped(out, report.debug_files_loaded[i]);
        }
        out += "],\n    \"providers\":[";
        for (std::size_t i = 0; i < report.debug_providers.size(); ++i) {
            if (i)
                out += ',';
            append_json_escaped(out, report.debug_providers[i]);
        }
        if (!report.debug_file_warnings.empty()) {
            out += "\n    ],\n    \"warnings\": [";
            for (std::size_t i = 0; i < report.debug_file_warnings.size(); ++i) {
                out += (i == 0u) ? "\n      " : ",\n      ";
                append_json_escaped(out, report.debug_file_warnings[i]);
            }
        }
        out += std::format("\n    ],\n    \"hydrated_symbol_count\": {},\n    \"line_entry_count\": {}\n  }}",
                           report.hydrated_debug_symbols.size(),
                           report.debug_line_count);
    }

    if (!report.module_symbols.empty()) {
        out += ",\n  \"symbol_downloads\": [";
        for (std::size_t i = 0; i < report.module_symbols.size(); ++i) {
            const viewer::ModuleSymbols& module = report.module_symbols[i];
            out += (i == 0u) ? "\n    { " : ",\n    { ";
            key("module"); target_text(module.name);
            out += std::format(", \"base_address\": {}, ", module.base_address);
            key("status"); append_json_escaped(out, to_string(module.fetch.status)); out += ", ";
            key("file"); append_json_escaped(out, storage::path_label(module.fetch.path).text); out += ", ";
            key("source"); append_json_escaped(out, module.fetch.source); out += ", ";
            key("detail"); append_json_escaped(out, symbol_download_detail(module));
            out += std::format(", \"symbol_count\": {} }}", module.symbols.size());
        }
        out += "\n  ]";
    }
    if (!report.call_stacks.empty()) {
        out += ",\n  \"call_stacks\": [";
        for (std::size_t i = 0; i < report.call_stacks.size(); ++i) {
            const viewer::NamedCallStack& stack = report.call_stacks[i];
            out += (i == 0u) ? "\n    " : ",\n    ";
            out += std::format("{{ \"thread_id\": {}, \"frames\": [", stack.thread_id);
            for (std::size_t f = 0; f < stack.frames.size(); ++f) {
                out += (f == 0u) ? "\n      " : ",\n      ";
                out += std::format("{{ \"address\": {}, ", stack.frames[f].address);
                key("label"); target_text(stack.frames[f].label);
                out += std::format(", \"guess\": {}", stack.frames[f].guess);
                out += " }";
            }
            out += "] }";
        }
        out += "\n  ]";
    }

    out += "\n}\n";
    return out;
}

std::string format_headless_report_sarif(const HeadlessAnalysisReport& report) {
    std::string out;
    out.reserve(12288u);

    auto key = [&](std::string_view k) {
        append_json_escaped(out, k);
        out += ": ";
    };

    auto sarif_level = [](SecuritySeverity sev) noexcept -> std::string_view {
        switch (sev) {
            case SecuritySeverity::Pass:    return "none";
            case SecuritySeverity::Note:    return "note";
            case SecuritySeverity::Warning: return "warning";
            case SecuritySeverity::Error:   return "error";
        }
        return "note";
    };

    struct SarifDriverRuleEntry {
        std::string id{};
        std::string name{};
        std::string short_description{};
        std::string help_text{};
        std::string default_level{};
    };

    const auto catalog = security_rule_catalog();
    std::unordered_map<std::string, std::size_t> rule_index_by_id;
    std::vector<SarifDriverRuleEntry> active_rules;
    for (const SecurityFinding& f : report.security.findings) {
        for (const SecurityRuleDescriptor& desc : catalog) {
            if (desc.id == f.rule_id && !rule_index_by_id.contains(std::string(desc.id))) {
                rule_index_by_id.emplace(std::string(desc.id), active_rules.size());
                active_rules.push_back(SarifDriverRuleEntry{
                    .id = std::string(desc.id),
                    .name = std::string(desc.name),
                    .short_description = std::string(desc.short_description),
                    .help_text = std::string(desc.help_text),
                    .default_level = std::string(sarif_level(desc.default_failure_severity)),
                });
                break;
            }
        }
    }
    for (const SignatureRuleMatch& rm : report.rule_matches) {
        if (!rule_index_by_id.contains(rm.rule_name)) {
            rule_index_by_id.emplace(rm.rule_name, active_rules.size());
            const std::string desc_text = rm.description.empty()
                                              ? std::format("YARA-lite signature rule {}", rm.rule_name)
                                              : rm.description;
            const std::string help_str = std::format(
                "YARA-lite signature rule '{}' (source: '{}') matched target binary.",
                rm.rule_name,
                rm.source_name.empty() ? "builtin" : rm.source_name);
            active_rules.push_back(SarifDriverRuleEntry{
                .id = rm.rule_name,
                .name = rm.rule_name,
                .short_description = desc_text,
                .help_text = help_str,
                .default_level = std::string(sarif_level(signature_finding_severity(rm.severity))),
            });
        }
    }

    auto ensure_sarif_rule = [&](std::string_view id,
                                 std::string_view name,
                                 std::string_view short_desc,
                                 std::string_view help_txt,
                                 std::string_view default_lvl) -> std::size_t {
        const std::string key_id(id);
        if (const auto it = rule_index_by_id.find(key_id); it != rule_index_by_id.end()) {
            return it->second;
        }
        const std::size_t idx = active_rules.size();
        rule_index_by_id.emplace(key_id, idx);
        active_rules.push_back(SarifDriverRuleEntry{
            .id = key_id,
            .name = std::string(name),
            .short_description = std::string(short_desc),
            .help_text = std::string(help_txt),
            .default_level = std::string(default_lvl),
        });
        return idx;
    };

    struct ExtraSarifSignal {
        std::string rule_id{};
        std::size_t rule_index{0};
        std::string level{};
        std::string message{};
        std::optional<std::uint64_t> virtual_address{};
        std::optional<std::uint64_t> file_offset{};
        std::string location_name{};
        std::string logical_name{};
        std::string logical_kind{};
    };
    std::vector<ExtraSarifSignal> extra_signals;

    const std::uint64_t sarif_image_base = report.image != nullptr ? report.image->image_base() : 0u;
    if (report.clr_included && report.clr_metadata.has_value()) {
        const ClrMetadata& clr = *report.clr_metadata;
        for (const ClrPInvokeEntry& pv : clr.pinvoke_entries) {
            const bool dangerous = is_dangerous_pinvoke_target(pv.entry_point_name);
            const std::size_t ridx = dangerous
                ? ensure_sarif_rule(
                      "CLR5001",
                      "ClrDangerousPInvoke",
                      "Managed-to-native P/Invoke targets a sensitive memory, process, or code-loading API",
                      "Inspect ECMA-335 ImplMap P/Invoke call sites into native memory allocation, protection, process execution, or dynamic loader APIs for input validation and marshaling safety.",
                      "warning")
                : ensure_sarif_rule(
                      "CLR5002",
                      "ClrNativePInvokeImport",
                      "Managed-to-native ECMA-335 ImplMap P/Invoke transition",
                      "Review marshaling types, buffer bounds, and unmanaged library resolution for managed-to-native P/Invoke imports.",
                      "note");

            std::optional<std::uint64_t> va;
            std::optional<std::uint64_t> foff;
            for (const ClrMethodDef& m : clr.methods) {
                if (m.token == pv.method_token) {
                    if (m.rva != 0u) {
                        va = sarif_image_base + m.rva;
                    }
                    foff = m.file_offset;
                    break;
                }
            }
            if (!va.has_value() && clr.metadata_rva != 0u) {
                va = sarif_image_base + clr.metadata_rva;
            }
            if (!foff.has_value() && clr.metadata_file_offset != 0u) {
                foff = clr.metadata_file_offset;
            }

            extra_signals.push_back(ExtraSarifSignal{
                .rule_id = dangerous ? "CLR5001" : "CLR5002",
                .rule_index = ridx,
                .level = dangerous ? "warning" : "note",
                .message = std::format(
                    "Managed method '{}' (token 0x{:08X}) imports unmanaged '{}' from '{}' via P/Invoke ({}).",
                    pv.method_full_name,
                    pv.method_token,
                    pv.entry_point_name,
                    pv.module_name,
                    pv.flags_summary()),
                .virtual_address = va,
                .file_offset = foff,
                .location_name = std::format("{}!{}", pv.module_name, pv.entry_point_name),
                .logical_name = pv.method_full_name,
                .logical_kind = "function",
            });
        }
        for (const std::string& diag : clr.diagnostics) {
            const std::size_t ridx = ensure_sarif_rule(
                "CLR5003",
                "ClrMetadataAnomaly",
                "ECMA-335 CLR metadata structural diagnostic",
                "Malformed or truncated ECMA-335 metadata streams or tables were encountered during clean-room parsing.",
                "warning");
            extra_signals.push_back(ExtraSarifSignal{
                .rule_id = "CLR5003",
                .rule_index = ridx,
                .level = "warning",
                .message = std::format("CLR metadata anomaly: {}", diag),
                .virtual_address = clr.metadata_rva != 0u ? std::optional<std::uint64_t>(sarif_image_base + clr.metadata_rva) : std::nullopt,
                .file_offset = clr.metadata_file_offset != 0u ? std::optional<std::uint64_t>(clr.metadata_file_offset) : std::nullopt,
                .location_name = "BSJB",
                .logical_name = "IMAGE_COR20_HEADER",
                .logical_kind = "module",
            });
        }
    }

    if (report.rtti_included) {
        const RttiReport& rtti = report.rtti;
        constexpr std::size_t kMaxSarifRttiSignals = 64u;
        for (std::size_t wi = 0u; wi < rtti.warnings.size() && wi < kMaxSarifRttiSignals; ++wi) {
            const std::size_t ridx = ensure_sarif_rule(
                "RTTI6001",
                "RttiStructuralAnomaly",
                "C++ RTTI or virtual method table structural recovery anomaly",
                "Recovered C++ RTTI descriptors or vtable chains exhibited cyclic bases, truncated arrays, or out-of-bounds pointers.",
                "warning");
            extra_signals.push_back(ExtraSarifSignal{
                .rule_id = "RTTI6001",
                .rule_index = ridx,
                .level = "warning",
                .message = std::format("C++ RTTI recovery anomaly: {}", rtti.warnings[wi]),
                .virtual_address = std::nullopt,
                .file_offset = std::nullopt,
                .location_name = "rtti",
                .logical_name = "rtti",
                .logical_kind = "type",
            });
        }
        for (std::size_t oi = 0u; oi < rtti.orphan_vtables.size() && oi < kMaxSarifRttiSignals; ++oi) {
            const RecoveredVtable& vt = rtti.orphan_vtables[oi];
            const std::size_t ridx = ensure_sarif_rule(
                "RTTI6002",
                "RttiOrphanVtableRecovered",
                "Virtual method table recovered without C++ RTTI type descriptor (-fno-rtti)",
                "Unattributed virtual dispatch tables lack compile-time RTTI type descriptors; audit indirect virtual call sites for type confusion.",
                "note");
            const std::string logical = std::format("Orphan_0x{:X}::vftable", vt.vtable_va);
            extra_signals.push_back(ExtraSarifSignal{
                .rule_id = "RTTI6002",
                .rule_index = ridx,
                .level = "note",
                .message = std::format(
                    "Orphan C++ virtual method table at VA 0x{:X} ({} slots, offset_to_top={:+d}) lacks RTTI metadata.",
                    vt.vtable_va,
                    vt.slots.size(),
                    vt.offset_to_top),
                .virtual_address = vt.vtable_va != 0u ? std::optional<std::uint64_t>(vt.vtable_va) : std::nullopt,
                .file_offset = vt.vtable_file_offset,
                .location_name = logical,
                .logical_name = logical,
                .logical_kind = "object",
            });
        }
        std::size_t emitted_complex_classes = 0u;
        for (const RecoveredClassRecord& cls : rtti.classes) {
            if (emitted_complex_classes >= kMaxSarifRttiSignals) break;
            if (cls.inheritance_kind != RttiInheritanceKind::Multiple &&
                cls.inheritance_kind != RttiInheritanceKind::Virtual &&
                cls.inheritance_kind != RttiInheritanceKind::DiamondOrVmi) {
                continue;
            }
            const std::size_t ridx = ensure_sarif_rule(
                "RTTI6003",
                "RttiComplexPolymorphicHierarchy",
                "C++ multiple, virtual, or diamond inheritance hierarchy with subobject vtables",
                "Classes using multiple or virtual inheritance adjust 'this' pointers across subobject vtables; verify static_cast/reinterpret_cast safety.",
                "note");
            std::optional<std::uint64_t> va =
                !cls.vtables.empty() ? std::optional<std::uint64_t>(cls.vtables.front().vtable_va)
                : (cls.type_descriptor_va != 0u ? std::optional<std::uint64_t>(cls.type_descriptor_va) : std::nullopt);
            std::optional<std::uint64_t> foff =
                !cls.vtables.empty() ? cls.vtables.front().vtable_file_offset
                : (va.has_value() && report.image != nullptr ? report.image->virtual_address_to_file_offset(*va) : std::nullopt);
            extra_signals.push_back(ExtraSarifSignal{
                .rule_id = "RTTI6003",
                .rule_index = ridx,
                .level = "note",
                .message = std::format(
                    "Polymorphic C++ {} '{}' ({} ABI) uses {} inheritance ({} bases, {} vtables).",
                    cls.is_struct ? "struct" : "class",
                    cls.demangled_name,
                    to_string(cls.abi),
                    to_string(cls.inheritance_kind),
                    cls.bases.size(),
                    cls.vtables.size()),
                .virtual_address = va,
                .file_offset = foff,
                .location_name = cls.demangled_name,
                .logical_name = cls.demangled_name,
                .logical_kind = "type",
            });
            ++emitted_complex_classes;
        }
    }

    const std::string artifact_uri = peelf::storage::path_label(report.binary_path).text;

    out += "{\n";
    out += "  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n";
    out += "  \"version\": \"2.1.0\",\n";
    out += "  \"runs\": [\n";
    out += "    {\n";
    out += "      \"tool\": {\n";
    out += "        \"driver\": {\n";
    out += "          \"name\": \"peelf_viewer\",\n";
    out += "          "; key("version"); append_json_escaped(out, kVersionString); out += ",\n";
    out += "          \"informationUri\": \"https://github.com/wsollers/exe_viewer\",\n";
    out += "          \"rules\": [";
    for (std::size_t i = 0; i < active_rules.size(); ++i) {
        const SarifDriverRuleEntry& r = active_rules[i];
        out += (i == 0u) ? "\n" : ",\n";
        out += "            {\n";
        out += "              "; key("id"); append_json_escaped(out, r.id); out += ",\n";
        out += "              "; key("name"); append_json_escaped(out, r.name); out += ",\n";
        out += "              \"shortDescription\": { "; key("text"); append_json_escaped(out, r.short_description); out += " },\n";
        out += "              \"help\": { "; key("text"); append_json_escaped(out, r.help_text); out += " },\n";
        out += "              \"defaultConfiguration\": { ";
        key("level"); append_json_escaped(out, r.default_level);
        out += " }\n";
        out += "            }";
    }
    if (!active_rules.empty()) out += "\n          ";
    out += "]\n";
    out += "        }\n";
    out += "      },\n";

    // Artifacts
    out += "      \"artifacts\": [\n";
    out += "        {\n";
    out += "          \"location\": { "; key("uri"); append_json_escaped(out, artifact_uri); out += " },\n";
    out += std::format("          \"length\": {},\n", report.file_size);
    out += "          \"hashes\": { "; key("sha-256"); append_json_escaped(out, report.sha256); out += " }\n";
    out += "        }\n";
    out += "      ],\n";

    // Results
    out += "      \"results\": [";
    for (std::size_t i = 0; i < report.security.findings.size(); ++i) {
        const SecurityFinding& f = report.security.findings[i];
        out += (i == 0u) ? "\n" : ",\n";
        out += "        {\n";
        out += "          "; key("ruleId"); append_json_escaped(out, f.rule_id); out += ",\n";
        if (auto it = rule_index_by_id.find(f.rule_id); it != rule_index_by_id.end()) {
            out += std::format("          \"ruleIndex\": {},\n", it->second);
        }
        if (f.severity == SecuritySeverity::Pass) {
            out += "          \"kind\": \"pass\",\n";
            out += "          \"level\": \"none\",\n";
        } else {
            out += "          \"kind\": \"fail\",\n";
            out += "          "; key("level"); append_json_escaped(out, sarif_level(f.severity)); out += ",\n";
        }
        const std::string msg = std::format("{} Evidence: {} Remediation: {}",
                                            f.summary,
                                            f.evidence,
                                            f.remediation);
        out += "          \"message\": { "; key("text"); append_json_escaped(out, msg); out += " },\n";
        out += "          \"locations\": [\n";
        out += "            {\n";
        out += "              \"physicalLocation\": {\n";
        out += "                \"artifactLocation\": { ";
        key("uri"); append_json_escaped(out, artifact_uri);
        out += ", \"index\": 0 }";
        if (f.virtual_address.has_value() || f.file_offset.has_value() || !f.subject.empty()) {
            out += ",\n                \"address\": { ";
            bool need_comma = false;
            if (f.virtual_address.has_value()) {
                out += std::format("\"absoluteAddress\": {}", *f.virtual_address);
                need_comma = true;
            }
            if (f.file_offset.has_value()) {
                if (need_comma) out += ", ";
                out += std::format("\"offsetFromParent\": {}", *f.file_offset);
                need_comma = true;
            }
            if (!f.subject.empty()) {
                if (need_comma) out += ", ";
                key("name"); append_json_escaped(out, f.subject);
            }
            out += " }";
        }
        out += "\n              }\n";
        out += "            }\n";
        out += "          ]\n";
        out += "        }";
    }
    bool emitted_any_result = !report.security.findings.empty();
    for (std::size_t i = 0u; i < report.rule_matches.size(); ++i) {
        const SignatureRuleMatch& rm = report.rule_matches[i];
        out += (!emitted_any_result && i == 0u) ? "\n" : ",\n";
        emitted_any_result = true;
        out += "        {\n";
        out += "          "; key("ruleId"); append_json_escaped(out, rm.rule_name); out += ",\n";
        if (auto it = rule_index_by_id.find(rm.rule_name); it != rule_index_by_id.end()) {
            out += std::format("          \"ruleIndex\": {},\n", it->second);
        }
        out += "          \"kind\": \"fail\",\n";
        out += "          "; key("level"); append_json_escaped(out, sarif_level(signature_finding_severity(rm.severity))); out += ",\n";
        std::string msg = rm.description.empty()
                              ? std::format("Signature rule '{}' matched.", rm.rule_name)
                              : rm.description;
        if (!rm.string_matches.empty()) {
            const SignatureStringMatch& sm = rm.string_matches.front();
            if (sm.file_offset.has_value()) {
                msg += std::format(" First match: {} @ offset 0x{:X} ({}).",
                                   sm.identifier,
                                   *sm.file_offset,
                                   sm.matched_preview);
            } else if (sm.virtual_address.has_value()) {
                msg += std::format(" First match: {} @ VA 0x{:X} ({}).",
                                   sm.identifier,
                                   *sm.virtual_address,
                                   sm.matched_preview);
            }
        }
        out += "          \"message\": { "; key("text"); append_json_escaped(out, msg); out += " },\n";
        out += "          \"locations\": [\n";
        out += "            {\n";
        out += "              \"physicalLocation\": {\n";
        out += "                \"artifactLocation\": { ";
        key("uri"); append_json_escaped(out, artifact_uri);
        out += ", \"index\": 0 }";
        if (!rm.string_matches.empty()) {
            const SignatureStringMatch& sm = rm.string_matches.front();
            if (sm.virtual_address.has_value() || sm.file_offset.has_value() || !sm.section_name.empty()) {
                out += ",\n                \"address\": { ";
                bool need_comma = false;
                if (sm.virtual_address.has_value()) {
                    out += std::format("\"absoluteAddress\": {}", *sm.virtual_address);
                    need_comma = true;
                }
                if (sm.file_offset.has_value()) {
                    if (need_comma) out += ", ";
                    out += std::format("\"offsetFromParent\": {}", *sm.file_offset);
                    need_comma = true;
                }
                if (!sm.section_name.empty()) {
                    if (need_comma) out += ", ";
                    key("name"); append_json_escaped(out, sm.section_name);
                }
                out += " }";
            }
        }
        out += "\n              }\n";
        out += "            }\n";
        out += "          ]\n";
        out += "        }";
    }
    for (const ExtraSarifSignal& sig : extra_signals) {
        out += (!emitted_any_result) ? "\n" : ",\n";
        emitted_any_result = true;
        out += "        {\n";
        out += "          "; key("ruleId"); append_json_escaped(out, sig.rule_id); out += ",\n";
        out += std::format("          \"ruleIndex\": {},\n", sig.rule_index);
        out += "          \"kind\": \"fail\",\n";
        out += "          "; key("level"); append_json_escaped(out, sig.level); out += ",\n";
        out += "          \"message\": { "; key("text"); append_json_escaped(out, sig.message); out += " },\n";
        out += "          \"locations\": [\n";
        out += "            {\n";
        out += "              \"physicalLocation\": {\n";
        out += "                \"artifactLocation\": { ";
        key("uri"); append_json_escaped(out, artifact_uri);
        out += ", \"index\": 0 }";
        if (sig.virtual_address.has_value() || sig.file_offset.has_value() || !sig.location_name.empty()) {
            out += ",\n                \"address\": { ";
            bool need_comma = false;
            if (sig.virtual_address.has_value()) {
                out += std::format("\"absoluteAddress\": {}", *sig.virtual_address);
                need_comma = true;
            }
            if (sig.file_offset.has_value()) {
                if (need_comma) out += ", ";
                out += std::format("\"offsetFromParent\": {}", *sig.file_offset);
                need_comma = true;
            }
            if (!sig.location_name.empty()) {
                if (need_comma) out += ", ";
                key("name"); append_json_escaped(out, sig.location_name);
            }
            out += " }";
        }
        out += "\n              }";
        if (!sig.logical_name.empty()) {
            out += ",\n              \"logicalLocations\": [\n                { ";
            key("name"); append_json_escaped(out, sig.logical_name); out += ", ";
            key("fullyQualifiedName"); append_json_escaped(out, sig.logical_name); out += ", ";
            key("kind"); append_json_escaped(out, sig.logical_kind);
            out += " }\n              ]";
        }
        out += "\n            }\n";
        out += "          ]\n";
        out += "        }";
    }
    if (emitted_any_result) out += "\n      ";
    out += "]";

    // Optional properties block carrying dependency & comparison summary for CI tooling
    out += ",\n      \"properties\": {\n";
    out += std::format("        \"universalContainer\": {},\n",
                       report.container_info.is_universal_container ? "true" : "false");
    out += std::format("        \"selectedSliceIndex\": {},\n", report.selected_slice_index);
    out += "        "; key("selectedSliceArch"); append_json_escaped(out, report.selected_slice_arch); out += ",\n";
    out += std::format("        \"cryptoSignatureCount\": {},\n", report.crypto_hits.size());
    out += std::format("        \"ruleMatchCount\": {},\n", report.rule_matches.size());
    out += std::format("        \"systemSharedCacheLibraries\": {},\n", report.dependencies.summary.system_shared_cache);
    out += std::format("        \"missingLibraries\": {},\n", report.dependencies.summary.missing_libraries);
    out += std::format("        \"architectureMismatches\": {},\n", report.dependencies.summary.architecture_mismatches);
    out += std::format("        \"unresolvedSymbols\": {}", report.dependencies.summary.unresolved_symbols);
    if (report.clr_included) {
        out += std::format(",\n        \"clrPInvokeCount\": {}",
                           report.clr_metadata.has_value() ? report.clr_metadata->pinvoke_entries.size() : 0u);
    }
    if (report.rtti_included) {
        out += std::format(",\n        \"rttiClassCount\": {},\n        \"rttiOrphanVtableCount\": {},\n        \"rttiWarningCount\": {}",
                           report.rtti.classes.size(),
                           report.rtti.orphan_vtables.size(),
                           report.rtti.warnings.size());
    }
    if (report.comparison.has_value()) {
        out += std::format(",\n        \"comparisonIdenticalFiles\": {},\n",
                           report.comparison->header.identical_files ? "true" : "false");
        out += std::format("        \"comparisonModifiedFunctions\": {}",
                           report.comparison->functions_modified);
    }
    out += "\n      }\n";

    out += "    }\n";
    out += "  ]\n";
    out += "}\n";
    return out;
}

std::string format_headless_report_csv(const HeadlessAnalysisReport& report) {
    auto append_csv_field = [](std::string& out, std::string_view field) {
        bool needs_quotes = false;
        for (const char ch : field) {
            if (ch == ',' || ch == '"' || ch == '\r' || ch == '\n') {
                needs_quotes = true;
                break;
            }
        }
        if (!needs_quotes) {
            out += field;
            return;
        }
        out.push_back('"');
        for (const char ch : field) {
            if (ch == '"') {
                out += "\"\"";
            } else {
                out.push_back(ch);
            }
        }
        out.push_back('"');
    };

    auto append_csv_row = [&](std::string& out,
                              std::initializer_list<std::string_view> columns) {
        bool first = true;
        for (const std::string_view col : columns) {
            if (!first) {
                out.push_back(',');
            }
            first = false;
            append_csv_field(out, col);
        }
        out += "\r\n";
    };

    std::string out;
    out.reserve(4096u);
    append_csv_row(out, {
        "record_type",
        "target_path",
        "format",
        "architecture",
        "id_or_name",
        "library_or_category",
        "severity_or_flags",
        "address_hex",
        "size_bytes",
        "detail",
    });

    const std::string target_path = peelf::storage::path_label(report.binary_path).text;
    const IBinaryImage* img = report.image.get();
    const ICrashDumpSession* dump = report.crash_dump.get();

    std::string fmt_name;
    std::string arch_name;
    std::string kind_name;
    std::string endian_name;
    std::uint64_t entry_va = 0u;

    if (img != nullptr) {
        fmt_name = std::string(to_string(img->format()));
        arch_name = std::string(to_string(img->architecture()));
        kind_name = std::string(to_string(img->kind()));
        endian_name = std::string(to_string(img->endianness()));
        entry_va = img->entry_point();
    } else if (dump != nullptr) {
        const CrashDumpSummary& cs = dump->crash_summary();
        fmt_name = std::string(to_string(cs.kind));
        arch_name = std::string(to_string(cs.layout.architecture));
        kind_name = "CrashDump";
        endian_name = std::string(to_string(cs.layout.endianness));
        entry_va = cs.exception.has_value() ? cs.exception->instruction_pointer.value_or(0u) : 0u;
    } else {
        fmt_name = std::string(to_string(report.target_profile.format));
        arch_name = std::string(to_string(report.target_profile.architecture));
        kind_name = "Unknown";
        endian_name = std::string(to_string(report.target_profile.endianness));
    }

    static const std::vector<Section> kEmptySecs{};
    static const std::vector<ImportEntry> kEmptyImps{};
    static const std::vector<ExportEntry> kEmptyExps{};
    const auto& secs = img != nullptr ? img->sections() : kEmptySecs;
    const auto& imps = img != nullptr ? img->imports() : kEmptyImps;
    const auto& exps = img != nullptr ? img->exports() : kEmptyExps;

    const std::string entry_hex = std::format("0x{:x}", entry_va);
    const std::string file_size_str = std::to_string(report.file_size);
    const std::string summary_detail = std::format(
        "sections={};imports={};exports={};findings={};rules={};crypto={}",
        secs.size(),
        imps.size(),
        exps.size(),
        report.security.findings.size(),
        report.rule_matches.size(),
        report.crypto_hits.size());
    append_csv_row(out, {
        "summary",
        target_path,
        fmt_name,
        arch_name,
        report.sha256,
        kind_name,
        endian_name,
        entry_hex,
        file_size_str,
        summary_detail,
    });

    for (const Section& s : secs) {
        std::string perms;
        perms.push_back(s.readable ? 'r' : '-');
        perms.push_back(s.writable ? 'w' : '-');
        perms.push_back(s.executable ? 'x' : '-');
        const std::string va_hex = std::format("0x{:x}", s.virtual_address);
        const std::string vsize_str = std::to_string(s.virtual_size);
        const std::string detail = std::format("file_offset=0x{:x};file_size={};raw_flags=0x{:x}",
                                               s.file_offset,
                                               s.file_size,
                                               s.raw_flags);
        append_csv_row(out, {
            "section",
            target_path,
            fmt_name,
            arch_name,
            s.name,
            "section",
            perms,
            va_hex,
            vsize_str,
            detail,
        });
    }

    for (const ImportEntry& imp : imps) {
        std::string flags = imp.delay_load ? "delay_load" : "eager";
        if (imp.import_by_ordinal) {
            flags += "|ordinal";
        }
        const std::string addr_hex = std::format("0x{:x}", imp.address);
        const std::string detail = std::format("ordinal={}", imp.ordinal);
        append_csv_row(out, {
            "import",
            target_path,
            fmt_name,
            arch_name,
            imp.name,
            imp.library,
            flags,
            addr_hex,
            "0",
            detail,
        });
    }

    for (const ExportEntry& exp : exps) {
        const std::string flags = exp.forwarder.empty() ? "direct" : "forwarded";
        const std::string va_hex = std::format("0x{:x}", exp.virtual_address);
        std::string detail = std::format("ordinal={}", exp.ordinal);
        if (!exp.forwarder.empty()) {
            detail += ";forwarder=" + exp.forwarder;
        }
        append_csv_row(out, {
            "export",
            target_path,
            fmt_name,
            arch_name,
            exp.name,
            "export",
            flags,
            va_hex,
            "0",
            detail,
        });
    }

    for (const SecurityFinding& f : report.security.findings) {
        const std::string domain_str(to_string(f.domain));
        const std::string sev_str(to_string(f.severity));
        const std::string va_hex = f.virtual_address.has_value()
                                       ? std::format("0x{:x}", *f.virtual_address)
                                       : std::string{};
        std::string detail = f.subject.empty() ? f.summary : (f.subject + ": " + f.summary);
        if (!f.evidence.empty()) {
            detail += " [" + f.evidence + "]";
        }
        append_csv_row(out, {
            "finding",
            target_path,
            fmt_name,
            arch_name,
            f.rule_id,
            domain_str,
            sev_str,
            va_hex,
            "0",
            detail,
        });
    }

    for (const SignatureRuleMatch& rm : report.rule_matches) {
        std::string va_hex;
        if (!rm.string_matches.empty() && rm.string_matches.front().virtual_address.has_value()) {
            va_hex = std::format("0x{:x}", *rm.string_matches.front().virtual_address);
        }
        const std::string count_str = std::to_string(rm.total_match_count);
        append_csv_row(out, {
            "rule_match",
            target_path,
            fmt_name,
            arch_name,
            rm.rule_name,
            rm.source_name,
            rm.severity,
            va_hex,
            count_str,
            rm.description,
        });
    }

    for (const CryptoSignatureHit& ch : report.crypto_hits) {
        const std::string va_hex = ch.virtual_address.has_value()
                                       ? std::format("0x{:x}", *ch.virtual_address)
                                       : std::string{};
        const std::string len_str = std::to_string(ch.byte_length);
        const std::string detail = ch.algorithm + ": " + ch.summary;
        append_csv_row(out, {
            "crypto_signature",
            target_path,
            fmt_name,
            arch_name,
            ch.id,
            ch.category,
            ch.confidence,
            va_hex,
            len_str,
            detail,
        });
    }

    if (report.clr_included) {
        if (report.clr_metadata.has_value()) {
            const ClrMetadata& clr = *report.clr_metadata;
            const std::string mod_name = clr.module.has_value() ? clr.module->name : std::string{};
            const std::string mod_mvid = clr.module.has_value() ? clr.module->mvid_guid : std::string{};
            const std::string asm_name = clr.assembly.has_value() && !clr.assembly->name.empty()
                                             ? clr.assembly->name
                                             : mod_name;
            const std::string asm_ver = clr.assembly.has_value()
                                            ? clr.assembly->version_string()
                                            : std::string("0.0.0.0");
            const std::string md_rva_hex = std::format("0x{:x}", clr.metadata_rva);
            const std::string md_size_str = std::to_string(clr.metadata_size);
            const std::string clr_detail = std::format(
                "version={};mvid={};assembly_refs={};typedefs={};methods={};pinvoke={}",
                asm_ver,
                mod_mvid,
                clr.assembly_refs.size(),
                clr.type_defs.size(),
                clr.methods.size(),
                clr.pinvoke_entries.size());
            append_csv_row(out, {
                "clr_summary",
                target_path,
                fmt_name,
                arch_name,
                asm_name,
                clr.runtime_version,
                clr.cor20_flags_summary,
                md_rva_hex,
                md_size_str,
                clr_detail,
            });
            for (const ClrAssemblyRef& ar : clr.assembly_refs) {
                const std::string tok_hex = std::format("0x{:08x}", ar.token);
                const std::string ver_str = ar.version_string();
                const std::string detail = std::format(
                    "culture={};pkt={}",
                    ar.culture.empty() ? "neutral" : ar.culture,
                    ar.public_key_or_token_hex);
                append_csv_row(out, {
                    "clr_assembly_ref",
                    target_path,
                    fmt_name,
                    arch_name,
                    ar.name,
                    "assembly_ref",
                    ver_str,
                    tok_hex,
                    "0",
                    detail,
                });
            }
            for (const ClrPInvokeEntry& pi : clr.pinvoke_entries) {
                const std::string tok_hex = std::format("0x{:08x}", pi.method_token);
                const std::string detail = std::format("managed_method={}", pi.method_full_name);
                const std::string flags_str = pi.flags_summary();
                append_csv_row(out, {
                    "clr_pinvoke",
                    target_path,
                    fmt_name,
                    arch_name,
                    pi.entry_point_name,
                    pi.module_name,
                    flags_str,
                    tok_hex,
                    "0",
                    detail,
                });
            }
        } else {
            append_csv_row(out, {
                "clr_summary",
                target_path,
                fmt_name,
                arch_name,
                "<none>",
                "clr",
                "absent",
                "0x0",
                "0",
                report.clr_diagnostic,
            });
        }
    }

    if (report.rtti_included) {
        const RttiReport& rtti = report.rtti;
        const bool present = !rtti.classes.empty() || !rtti.orphan_vtables.empty();
        const std::string abi_str =
            !rtti.classes.empty() ? std::string(to_string(rtti.classes.front().abi))
                                  : (!rtti.orphan_vtables.empty() ? std::string("Itanium") : std::string("None"));
        const std::string rtti_summary_detail = std::format(
            "classes={};orphan_vtables={};total_slots={};warnings={};diagnostic={}",
            rtti.classes.size(),
            rtti.orphan_vtables.size(),
            rtti.total_vtable_slots,
            rtti.warnings.size(),
            report.rtti_diagnostic);
        append_csv_row(out, {
            "rtti_summary",
            target_path,
            fmt_name,
            arch_name,
            abi_str,
            "rtti",
            present ? "present" : "absent",
            "0x0",
            std::to_string(rtti.classes.size()),
            rtti_summary_detail,
        });

        for (const RecoveredClassRecord& cls : rtti.classes) {
            const std::string td_hex = std::format("0x{:x}", cls.type_descriptor_va);
            const std::string cls_detail = std::format(
                "raw={};kind={};bases={};vtables={}",
                cls.raw_type_name,
                cls.is_struct ? "struct" : "class",
                cls.bases.size(),
                cls.vtables.size());
            append_csv_row(out, {
                "rtti_class",
                target_path,
                fmt_name,
                arch_name,
                cls.demangled_name,
                std::string(to_string(cls.abi)),
                std::string(to_string(cls.inheritance_kind)),
                td_hex,
                std::to_string(cls.vtables.size()),
                cls_detail,
            });

            for (const RttiBaseClassEntry& b : cls.bases) {
                const std::string b_va = std::format("0x{:x}", b.type_descriptor_va);
                const std::string b_flags = std::format(
                    "{}{}",
                    b.is_virtual ? "virtual|" : "",
                    b.is_public ? "public" : "non-public");
                const std::string b_detail = std::format(
                    "derived={};offset={};pdisp={};vdisp={}",
                    cls.demangled_name,
                    b.offset_bytes,
                    b.pdisp,
                    b.vdisp);
                append_csv_row(out, {
                    "rtti_base",
                    target_path,
                    fmt_name,
                    arch_name,
                    b.base_name,
                    cls.demangled_name,
                    b_flags,
                    b_va,
                    std::to_string(b.num_contained_bases),
                    b_detail,
                });
            }

            for (const RecoveredVtable& vt : cls.vtables) {
                for (const VtableMethodSlot& sl : vt.slots) {
                    const std::string_view sym_label =
                        !sl.resolved_symbol_name.empty()
                            ? std::string_view(sl.resolved_symbol_name)
                            : std::string_view(sl.synthesized_name);
                    const std::string sl_va = std::format("0x{:x}", sl.slot_va);
                    const std::string sl_detail = std::format(
                        "vtable=0x{:x};slot={};target=0x{:x};subobject_offset={};offset_to_top={}",
                        vt.vtable_va,
                        sl.slot_index,
                        sl.target_va,
                        vt.subobject_offset,
                        vt.offset_to_top);
                    append_csv_row(out, {
                        "rtti_vtable_slot",
                        target_path,
                        fmt_name,
                        arch_name,
                        std::string(sym_label),
                        cls.demangled_name,
                        sl.is_pure_virtual ? "pure_virtual" : "virtual_method",
                        sl_va,
                        std::to_string(sl.slot_index),
                        sl_detail,
                    });
                }
            }
        }

        for (const RecoveredVtable& vt : rtti.orphan_vtables) {
            for (const VtableMethodSlot& sl : vt.slots) {
                const std::string_view sym_label =
                    !sl.resolved_symbol_name.empty()
                        ? std::string_view(sl.resolved_symbol_name)
                        : std::string_view(sl.synthesized_name);
                const std::string sl_va = std::format("0x{:x}", sl.slot_va);
                const std::string sl_detail = std::format(
                    "vtable=0x{:x};slot={};target=0x{:x};offset_to_top={}",
                    vt.vtable_va,
                    sl.slot_index,
                    sl.target_va,
                    vt.offset_to_top);
                append_csv_row(out, {
                    "rtti_vtable_slot",
                    target_path,
                    fmt_name,
                    arch_name,
                    std::string(sym_label),
                    "<orphan>",
                    sl.is_pure_virtual ? "pure_virtual" : "virtual_method",
                    sl_va,
                    std::to_string(sl.slot_index),
                    sl_detail,
                });
            }
        }
    }

    return out;
}

std::string format_headless_report_text(const HeadlessAnalysisReport& report) {
    const IBinaryImage* img = report.image.get();
    const ICrashDumpSession* dump = report.crash_dump.get();
    std::string out;
    out.reserve(2048u);

    out += std::format("Target: {}\n", peelf::storage::path_label(report.binary_path).text);
    out += std::format("SHA-256: {}\n", report.sha256);
    out += std::format("Size: {} bytes\n", report.file_size);
    if (img != nullptr) {
        out += std::format("Format: {} ({}, {}-bit, {})\n",
                           to_string(img->format()),
                           to_string(img->architecture()),
                           img->is_64bit() ? 64 : 32,
                           to_string(img->endianness()));
        out += std::format("Entry Point: 0x{:X} | Image Base: 0x{:X}\n",
                           img->entry_point(),
                           img->image_base());
        out += std::format("Sections: {} | Imports: {} | Exports: {} | Symbols: {}\n",
                           img->sections().size(),
                           img->imports().size(),
                           img->exports().size(),
                           img->symbols().size());
    } else if (dump != nullptr) {
        const CrashDumpSummary& cs = dump->crash_summary();
        out += std::format("Format: CrashDump ({}, {})\n",
                           to_string(cs.kind),
                           to_string(cs.layout.architecture));
    }
    out += std::format("Security Findings: {} error(s), {} warning(s), {} note(s), {} pass\n",
                       report.security.error_count,
                       report.security.warning_count,
                       report.security.note_count,
                       report.security.pass_count);

    if (report.clr_included) {
        out += "\n[.NET / CLR Metadata]\n";
        if (!report.clr_metadata.has_value()) {
            out += std::format("  Status: unavailable ({})\n",
                               report.clr_diagnostic.empty() ? "not a .NET image" : report.clr_diagnostic);
        } else {
            const ClrMetadata& clr = *report.clr_metadata;
            out += std::format("  CLR Header Version: {}.{} | Flags: 0x{:08X} ({})\n",
                               clr.cor20_major_runtime_version,
                               clr.cor20_minor_runtime_version,
                               clr.cor20_flags,
                               clr.cor20_flags_summary);
            out += std::format("  Metadata Runtime: {} ({} stream)\n",
                               clr.runtime_version,
                               clr.compressed_tables ? "#~" : "#-");
            const std::string mod_name =
                (clr.module.has_value() && !clr.module->name.empty()) ? clr.module->name : "<unnamed>";
            const std::string mod_mvid =
                (clr.module.has_value() && !clr.module->mvid_guid.empty()) ? clr.module->mvid_guid : "<none>";
            out += std::format("  Module: {} (MVID: {})\n", mod_name, mod_mvid);
            if (clr.assembly.has_value()) {
                const ClrAssemblyInfo& asm_info = *clr.assembly;
                out += std::format("  Assembly: {}, Version={}, Culture={}, PublicKey={}\n",
                                   asm_info.name,
                                   asm_info.version_string(),
                                   asm_info.culture.empty() ? "neutral" : asm_info.culture,
                                   asm_info.public_key_hex.empty() ? "null" : asm_info.public_key_hex);
            } else {
                out += "  Assembly: <module-only / no Assembly row>\n";
            }
            out += std::format("  Counts: TypeDefs={} | TypeRefs={} | MethodDefs={} | Fields={} | MemberRefs={} | #US={}\n",
                               clr.type_defs.size(),
                               clr.type_refs.size(),
                               clr.methods.size(),
                               clr.fields.size(),
                               clr.member_refs.size(),
                               clr.user_strings.size());
            out += std::format("  AssemblyRefs ({}):\n", clr.assembly_refs.size());
            for (const ClrAssemblyRef& ar : clr.assembly_refs) {
                out += std::format("    - {} (Version={}, Culture={}, PKT={})\n",
                                   ar.name,
                                   ar.version_string(),
                                   ar.culture.empty() ? "neutral" : ar.culture,
                                   ar.public_key_or_token_hex.empty() ? "null" : ar.public_key_or_token_hex);
            }
            out += std::format("  P/Invoke Imports ({}):\n", clr.pinvoke_entries.size());
            for (const ClrPInvokeEntry& pi : clr.pinvoke_entries) {
                out += std::format("    - {}!{} -> {} (0x{:08X}, {})\n",
                                   pi.module_name,
                                   pi.entry_point_name,
                                   pi.method_full_name,
                                   pi.method_token,
                                   pi.flags_summary());
            }
        }
    }

    if (report.rtti_included) {
        const RttiReport& rtti = report.rtti;
        out += "\n[C++ Classes & VTables]\n";
        if (rtti.classes.empty() && rtti.orphan_vtables.empty()) {
            out += std::format("  Status: none ({})\n",
                               report.rtti_diagnostic.empty()
                                   ? "no RTTI or vtables detected"
                                   : report.rtti_diagnostic);
        } else {
            out += std::format("  Classes: {} | Orphan VTables: {} | Total Slots: {}\n",
                               rtti.classes.size(),
                               rtti.orphan_vtables.size(),
                               rtti.total_vtable_slots);
            for (const RecoveredClassRecord& cls : rtti.classes) {
                out += std::format("  {} {} [ABI={}, Inheritance={}, TD=0x{:X}]\n",
                                   cls.is_struct ? "struct" : "class",
                                   cls.demangled_name,
                                   to_string(cls.abi),
                                   to_string(cls.inheritance_kind),
                                   cls.type_descriptor_va);
                for (const RttiBaseClassEntry& b : cls.bases) {
                    out += std::format("    base: {} (offset={:+d}, {}{})\n",
                                       b.base_name,
                                       b.offset_bytes,
                                       b.is_virtual ? "virtual " : "",
                                       b.is_public ? "public" : "non-public");
                }
                for (const RecoveredVtable& vt : cls.vtables) {
                    out += std::format("    vtable @ 0x{:X} (subobject={:+d}, offset_to_top={:+d}, {} slots)\n",
                                       vt.vtable_va,
                                       vt.subobject_offset,
                                       vt.offset_to_top,
                                       vt.slots.size());
                    for (const VtableMethodSlot& sl : vt.slots) {
                        const std::string_view mname =
                            !sl.resolved_symbol_name.empty()
                                ? std::string_view(sl.resolved_symbol_name)
                                : std::string_view(sl.synthesized_name);
                        out += std::format("      [{}] 0x{:X} -> 0x{:X} {}{}\n",
                                           sl.slot_index,
                                           sl.slot_va,
                                           sl.target_va,
                                           mname,
                                           sl.is_pure_virtual ? " [pure]" : "");
                    }
                }
            }
            for (const RecoveredVtable& vt : rtti.orphan_vtables) {
                out += std::format("  orphan vtable @ 0x{:X} (offset_to_top={:+d}, {} slots)\n",
                                   vt.vtable_va,
                                   vt.offset_to_top,
                                   vt.slots.size());
                for (const VtableMethodSlot& sl : vt.slots) {
                    const std::string_view mname =
                        !sl.resolved_symbol_name.empty()
                            ? std::string_view(sl.resolved_symbol_name)
                            : std::string_view(sl.synthesized_name);
                    out += std::format("    [{}] 0x{:X} -> 0x{:X} {}{}\n",
                                       sl.slot_index,
                                       sl.slot_va,
                                       sl.target_va,
                                       mname,
                                       sl.is_pure_virtual ? " [pure]" : "");
                }
            }
        }
    }

    if (!report.debug_files_loaded.empty()) {
        out += std::format("\n[External Debug Files]\n  Loaded: {} | Hydrated Symbols: {} | Line Entries: {}\n",
                           report.debug_files_loaded.size(),
                           report.hydrated_debug_symbols.size(),
                           report.debug_line_count);
    }

    if (!report.module_symbols.empty()) {
        out += "\n[Symbol Downloads]\n";
        for (const viewer::ModuleSymbols& module : report.module_symbols) {
            const auto detail = symbol_download_detail(module);
            out += std::format("  {}: {}{}{}\n", printable(module.name),
                               to_string(module.fetch.status), detail.empty() ? "" : " - ",
                               printable(detail));
        }
    }
    for (const viewer::NamedCallStack& stack : report.call_stacks) {
        out += std::format("\n[Call Stack of Thread {}]\n", stack.thread_id);
        for (const viewer::NamedFrame& frame : stack.frames) {
            out += std::format("  0x{:016X} {}{}\n", frame.address, printable(frame.label),
                               frame.guess ? " (guess)" : "");
        }
    }

    return out;
}

} // namespace peelf
