// SPDX-License-Identifier: BSD-2-Clause
#pragma once
#include <peelf/analysis/operations/snapshot.hpp>
#include <utility>

#include <peelf/analysis/functions/function_index.hpp>
#include <peelf/analysis/references/reference_index.hpp>
#include <peelf/analysis/strings/strings_index.hpp>
#include <peelf/analysis/graphs/call_graph.hpp>
#include <peelf/symbols/index/data_types.hpp>
#include <peelf/symbols/discovery/debug_symbols.hpp>
#include <peelf/symbols/index/symbol_index.hpp>

#include <peelf/images/common/binary_image.hpp>
#include <peelf/foundation/error.hpp>
#include <peelf/analysis/types/rtti.hpp>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace peelf::operations {
struct DecompileBinding;
}

namespace viewer {

struct ResolvedSourceSpan {
    std::string source_file{};
    std::uint32_t line_start = 0;
    std::uint32_t line_end = 0;
};

struct DissectedVariable {
    std::string name{};
    std::string type{};
    std::uint64_t byte_size = 0;
    std::string location_or_offset{};
    bool is_buffer = false;
    std::string source{}; // "dwarf", "pdb", or "stack_analysis"
};

struct FunctionPostureSummary {
    std::uint64_t stack_frame_bytes = 0;
    bool has_stack_canary = false;
    bool has_indirect_branch_tracking = false;
    std::vector<std::string> dangerous_callees{};
};

struct IncomingXrefItem {
    std::uint64_t site_va = 0;
    std::uint64_t target_va = 0;
    std::string kind{};       // "call", "jump", or "data_ref"
    std::string confidence{}; // "direct", "pointer_slot", "indirect_table", "heuristic_constant", "vtable_slot"
    std::string instruction{};
    std::string caller_symbol{};
    std::optional<std::uint64_t> caller_va{};
    std::string source_file{};
    std::uint32_t source_line = 0;
};

struct OutgoingCallXref {
    std::uint64_t site_va = 0;
    std::uint64_t target_va = 0;
    std::string symbol{};
    std::string library{};
    std::string instruction{};
    std::string source_file{};
    std::uint32_t source_line = 0;
};

struct OutgoingStringXref {
    std::uint64_t site_va = 0;
    std::uint64_t target_va = 0;
    std::string value{};
    std::string encoding{};
    std::string section{};
    std::string instruction{};
    std::string source_file{};
    std::uint32_t source_line = 0;
};

struct OutgoingGlobalXref {
    std::uint64_t site_va = 0;
    std::uint64_t target_va = 0;
    std::string symbol{};
    std::string section{};
    std::string kind{}; // "global", "vtable", or "rtti"
    std::string instruction{};
    std::string source_file{};
    std::uint32_t source_line = 0;
};

struct OutgoingXrefsBundle {
    std::vector<OutgoingCallXref> calls{};
    std::vector<OutgoingCallXref> imports{};
    std::vector<OutgoingStringXref> strings{};
    std::vector<OutgoingGlobalXref> globals{};
};

struct XrefsTargetResult {
    std::string query{};
    std::string target_kind{}; // "function", "import", "symbol", "vtable", "string", or "address"
    std::string symbol{};
    std::string matched_string{};
    std::uint64_t virtual_address = 0;
    std::optional<std::uint64_t> file_offset{};
    std::uint64_t size = 0;
    std::string source_file{};
    std::uint32_t source_line = 0;
    std::size_t xrefs_to_total = 0;
    bool xrefs_to_truncated = false;
    std::vector<IncomingXrefItem> xrefs_to{};
    bool has_xrefs_from = false;
    OutgoingXrefsBundle xrefs_from{};
};

struct XrefsQueryError {
    std::string query{};
    std::string error{};
};

struct HeadlessXrefsReport {
    std::filesystem::path binary_path{};
    peelf::Architecture architecture = peelf::Architecture::Unknown;
    std::vector<XrefsTargetResult> targets{};
    std::vector<XrefsQueryError> errors{};
};

struct GuardBranchSummary {
    std::uint64_t address = 0;
    std::string comparison{};
    std::string branch{};
    std::string arm_toward_target{}; // "taken", "fallthrough", or ""
    std::optional<std::uint64_t> taken_target{};
    std::optional<std::uint64_t> fallthrough_target{};
    std::string source_file{};
    std::uint32_t source_line = 0;
};

struct TraceCallHop {
    std::string caller{};
    std::uint64_t caller_va = 0;
    std::uint64_t call_site_va = 0;
    std::string callee{};
    std::uint64_t callee_va = 0;
    std::string source_file{};
    std::uint32_t source_line = 0;
    std::vector<GuardBranchSummary> dominating_guards{};
};

struct TraceCallPath {
    std::string entry_symbol{};
    std::uint64_t entry_va = 0;
    std::string sink_symbol{};
    std::uint64_t sink_va = 0;
    std::vector<TraceCallHop> hops{};
};

struct SinkTraceResult {
    std::string sink_query{};
    std::string sink_symbol{};
    std::uint64_t sink_va = 0;
    bool is_import = false;
    std::size_t entry_roots_considered = 0;
    std::size_t direct_caller_count = 0;
    bool paths_truncated = false;
    std::vector<TraceCallPath> paths{};
};

struct HeadlessTraceReport {
    std::filesystem::path binary_path{};
    peelf::Architecture architecture = peelf::Architecture::Unknown;
    std::size_t max_depth = 8;
    std::vector<std::string> entry_roots{};
    std::vector<SinkTraceResult> traces{};
    std::vector<XrefsQueryError> errors{};
};

struct DecompiledFunctionItem {
    std::string query{};
    std::string symbol{};
    std::string raw_symbol{};
    std::uint64_t virtual_address = 0;
    std::optional<std::uint64_t> file_offset{};
    std::uint64_t size = 0;
    std::string source_file{};
    std::uint32_t source_line = 0;
    std::string provider{};
    std::string pseudo_c{};
    std::string diagnostic{};
};

struct HeadlessDecompileReport {
    std::filesystem::path binary_path{};
    peelf::Architecture architecture = peelf::Architecture::Unknown;
    std::vector<DecompiledFunctionItem> functions{};
    std::vector<XrefsQueryError> errors{};
};

struct CfgSummaryInfo {
    std::size_t block_count = 0;
    std::size_t edge_count = 0;
    std::size_t cyclomatic_complexity = 1;
    std::vector<std::uint64_t> loop_headers{};
    std::vector<GuardBranchSummary> guard_branches{};
};

struct AnnotatedDisasmLine {
    std::uint64_t address = 0;
    std::string mnemonic{};
    std::string operands{};
    std::string target_symbol{};
    std::string string_preview{};
    std::string source_file{};
    std::uint32_t source_line = 0;
};

struct FunctionDissectionRecord {
    std::string query{};
    std::string symbol{};
    std::string raw_symbol{};
    std::string demangled_symbol{};
    std::uint64_t virtual_address = 0;
    std::optional<std::uint64_t> file_offset{};
    std::uint64_t size = 0;
    std::string source_file{};
    std::uint32_t source_line_start = 0;
    std::uint32_t source_line_end = 0;
    FunctionPostureSummary posture{};
    std::vector<DissectedVariable> parameters{};
    std::vector<DissectedVariable> locals{};
    std::size_t xrefs_to_total = 0;
    bool xrefs_to_truncated = false;
    std::vector<IncomingXrefItem> xrefs_to{};
    OutgoingXrefsBundle xrefs_from{};
    CfgSummaryInfo cfg_summary{};
    std::string pseudo_c{};
    std::size_t instruction_total = 0;
    bool disassembly_truncated = false;
    std::vector<AnnotatedDisasmLine> annotated_disassembly{};
};

struct HeadlessDissectionReport {
    std::filesystem::path binary_path{};
    peelf::Architecture architecture = peelf::Architecture::Unknown;
    std::vector<FunctionDissectionRecord> functions{};
    std::vector<XrefsQueryError> errors{};
};

[[nodiscard]] peelf::Result<std::vector<std::string>> parse_symbols_list_file(
    const std::filesystem::path& path);

class BinaryDissectionSession {
public:
    [[nodiscard]] static peelf::Result<BinaryDissectionSession> open(
        const std::filesystem::path& binary_path,
        const std::optional<std::string>& slice_selector = std::nullopt,
        std::span<const std::filesystem::path> explicit_debug_files = {});

    [[nodiscard]] const std::filesystem::path& binary_path() const noexcept { return binary_path_; }
    [[nodiscard]] peelf::operations::Snapshot snapshot() const noexcept { return snapshot_; }
    [[nodiscard]] std::span<const std::uint8_t> raw_bytes() const noexcept { return snapshot_->raw_bytes(); }
    [[nodiscard]] const peelf::IBinaryImage& image() const noexcept { return snapshot_->image(); }
    [[nodiscard]] const SymbolIndex& symbol_index() const noexcept { return snapshot_->symbol_index(); }
    [[nodiscard]] const FunctionIndex& function_index() const noexcept { return snapshot_->function_index(); }
    [[nodiscard]] const peelf::RttiReport& rtti_report() const noexcept { return snapshot_->rtti_report(); }
    [[nodiscard]] std::span<const SourceLineMapping> source_lines() const noexcept { return snapshot_->source_lines(); }
    [[nodiscard]] std::span<const DataTypeRecord> debug_types() const noexcept { return snapshot_->debug_types(); }
    [[nodiscard]] std::span<const std::filesystem::path> loaded_debug_files() const noexcept {
        return snapshot_->loaded_debug_files();
    }

    [[nodiscard]] peelf::Result<SymbolRecord> resolve_symbol(
        std::string_view query,
        bool require_code) const;

    [[nodiscard]] ResolvedSourceSpan resolve_function_source_span(
        std::uint64_t fn_va,
        std::uint64_t fn_size) const noexcept;

    [[nodiscard]] const SourceLineMapping* resolve_instruction_source_line(
        std::uint64_t insn_va,
        std::uint64_t fn_start_va = 0,
        std::uint64_t max_delta = 64) const noexcept;

    void hydrate_call_graph_source_lines(CallGraph& graph) const;

    [[nodiscard]] peelf::Result<DecompiledFunctionItem> decompile_function(
        std::string_view query,
        const peelf::operations::DecompileBinding* provider = nullptr) const;

    [[nodiscard]] peelf::Result<XrefsTargetResult> harvest_xrefs(
        std::string_view query,
        std::size_t max_xrefs = 256);

    [[nodiscard]] HeadlessTraceReport trace_to_sinks(
        std::span<const std::string> sink_queries,
        std::span<const std::string> from_queries = {},
        std::size_t max_depth = 8,
        std::size_t max_paths_per_sink = 32);

    [[nodiscard]] peelf::Result<FunctionDissectionRecord> dissect_function(
        std::string_view query,
        std::size_t max_instructions = 256,
        std::size_t max_xrefs = 64);

private:
    void ensure_xrefs_and_strings();
    [[nodiscard]] const CallGraph& cached_function_cfg(const SymbolRecord& sym);

    BinaryDissectionSession(std::filesystem::path path, peelf::operations::Snapshot snapshot)
        : binary_path_(std::move(path)), snapshot_(std::move(snapshot)) {}

    std::filesystem::path binary_path_{};
    peelf::operations::Snapshot snapshot_;

    bool indices_built_ = false;
    ReferenceIndex reference_index_{};
    StringsIndex strings_index_{};
    // Maps PLT/IAT stub VA -> underlying import slot VA, and import slot VA -> all stub VAs.
    std::unordered_map<std::uint64_t, std::uint64_t> thunk_to_import_va_{};
    std::unordered_map<std::uint64_t, std::vector<std::uint64_t>> import_to_thunk_vas_{};
    std::map<std::uint64_t, CallGraph> cfg_cache_{};
};

[[nodiscard]] std::string format_decompile_report_text(const HeadlessDecompileReport& report);
[[nodiscard]] std::string format_decompile_report_json(const HeadlessDecompileReport& report);

[[nodiscard]] std::string format_xrefs_report_text(const HeadlessXrefsReport& report);
[[nodiscard]] std::string format_xrefs_report_json(const HeadlessXrefsReport& report);

[[nodiscard]] std::string format_trace_report_text(const HeadlessTraceReport& report);
[[nodiscard]] std::string format_trace_report_json(const HeadlessTraceReport& report);

[[nodiscard]] std::string format_dissection_report_text(const HeadlessDissectionReport& report);
[[nodiscard]] std::string format_dissection_report_json(const HeadlessDissectionReport& report);

} // namespace viewer
