#pragma once

#include <peelf/analysis/comparison/binary_diff.hpp>
#include <peelf/images/common/binary_image.hpp>
#include <peelf/runtime/contracts/capability_matrix.hpp>
#include <peelf/analysis/languages/clr_metadata.hpp>
#include <peelf/analysis/debuginfo/process_symbols.hpp>
#include <peelf/runtime/dumps/crash_dump.hpp>
#include <peelf/images/dependencies/dependency_tree.hpp>
#include <peelf/foundation/error.hpp>
#include <peelf/runtime/internals/executable_settings.hpp>
#include <peelf/foundation/forgiving.hpp>
#include <peelf/runtime/contracts/process.hpp>
#include <peelf/runtime/processes/common/process_internals.hpp>
#include <peelf/runtime/contracts/provenance.hpp>
#include <peelf/analysis/types/rtti.hpp>
#include <peelf/analysis/signatures/signatures.hpp>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace peelf {

enum class SecuritySeverity : std::uint8_t {
    Pass = 0,
    Note = 1,
    Warning = 2,
    Error = 3,
};

[[nodiscard]] constexpr std::string_view to_string(SecuritySeverity severity) noexcept {
    switch (severity) {
        case SecuritySeverity::Pass:    return "Pass";
        case SecuritySeverity::Note:    return "Note";
        case SecuritySeverity::Warning: return "Warning";
        case SecuritySeverity::Error:   return "Error";
    }
    return "Note";
}

enum class SecurityRuleDomain : std::uint8_t {
    PE = 0,
    ELF = 1,
    MachO = 2,
    LiveProcess = 3,
};

[[nodiscard]] constexpr std::string_view to_string(SecurityRuleDomain domain) noexcept {
    switch (domain) {
        case SecurityRuleDomain::PE:          return "PE";
        case SecurityRuleDomain::ELF:         return "ELF";
        case SecurityRuleDomain::MachO:       return "MachO";
        case SecurityRuleDomain::LiveProcess: return "LiveProcess";
    }
    return "PE";
}

struct SecurityRuleDescriptor {
    std::string_view id{};
    std::string_view name{};
    SecurityRuleDomain domain{SecurityRuleDomain::PE};
    SecuritySeverity default_failure_severity{SecuritySeverity::Warning};
    std::string_view short_description{};
    std::string_view help_text{};
};

struct SecurityFinding {
    std::string rule_id{};
    std::string rule_name{};
    SecurityRuleDomain domain{SecurityRuleDomain::PE};
    SecuritySeverity severity{SecuritySeverity::Pass};
    std::string subject{};
    std::string summary{};
    std::string evidence{};
    std::string remediation{};
    std::optional<std::uint64_t> virtual_address{};
    std::optional<std::uint64_t> file_offset{};
};

struct SecurityAuditReport {
    Format target_format{Format::Unknown};
    bool includes_live_process{false};
    std::size_t pass_count{0};
    std::size_t note_count{0};
    std::size_t warning_count{0};
    std::size_t error_count{0};
    std::vector<SecurityFinding> findings{};
    SubsystemStatus status{};
};

/// Returns the catalog of formalized security & hardening rules (`PE1001..PE1008`,
/// `ELF2001..ELF2008`, `MACHO4001..MACHO4006`, `LIVE3001..LIVE3003`).
[[nodiscard]] std::span<const SecurityRuleDescriptor> security_rule_catalog() noexcept;

/// Evaluates static PE (`PE1001..PE1008`), ELF (`ELF2001..ELF2008`), or Mach-O
/// (`MACHO4001..MACHO4006`) security rules against `image` (plus optional
/// `LIVE3001..LIVE3003` when `live_session != nullptr`).
[[nodiscard]] SecurityAuditReport audit_security(
    const IBinaryImage& image,
    std::span<const std::uint8_t> raw_bytes = {},
    IProcessSession* live_session = nullptr,
    const ProcessSecurityProfile* preloaded_security_profile = nullptr);

/// Evaluates live-process security rules (`LIVE3001..LIVE3003`) against an attached session.
[[nodiscard]] SecurityAuditReport audit_live_process_security(
    IProcessSession& session,
    const ProcessSecurityProfile* preloaded_security_profile = nullptr);

// ---------------------------------------------------------------------------
// Headless CLI Inspection, Comparison & Export (`WU-13`)
// ---------------------------------------------------------------------------

enum class HeadlessExportFormat : std::uint8_t {
    Json = 0,
    Sarif = 1,
    Csv = 2,
    Text = 3,
};

[[nodiscard]] constexpr std::string_view to_string(HeadlessExportFormat fmt) noexcept {
    switch (fmt) {
        case HeadlessExportFormat::Json:  return "json";
        case HeadlessExportFormat::Sarif: return "sarif";
        case HeadlessExportFormat::Csv:   return "csv";
        case HeadlessExportFormat::Text:  return "text";
    }
    return "json";
}

enum class HeadlessFailPolicy : std::uint8_t {
    None = 0,
    Error = 1,
    Warning = 2,
};

[[nodiscard]] constexpr std::string_view to_string(HeadlessFailPolicy policy) noexcept {
    switch (policy) {
        case HeadlessFailPolicy::None:    return "none";
        case HeadlessFailPolicy::Error:   return "error";
        case HeadlessFailPolicy::Warning: return "warning";
    }
    return "none";
}

struct HeadlessExtractedString {
    std::string value{};
    std::string encoding{}; // "ASCII" or "UTF-16LE" / "UTF-16BE"
    std::string section_name{};
    std::uint64_t virtual_address{0};
    std::uint64_t file_offset{0};
    std::size_t byte_length{0};
};

struct SymbolDownloadOptions {
    SymbolServerSettings settings{};
    viewer::SymbolScope scope{viewer::SymbolScope::CallStacks};
};

struct HeadlessCliOptions {
    std::filesystem::path binary_path{};
    std::optional<std::filesystem::path> compare_path{};
    std::optional<std::filesystem::path> output_path{};
    std::optional<std::string> slice_selector{};
    std::vector<std::filesystem::path> search_roots{};
    std::filesystem::path sysroot{};
    std::vector<std::filesystem::path> module_roots{}, symbol_roots{};
    bool use_dia{false};
    LoaderProfile loader{};
    std::string target_cwd{}, system_folder{};
    std::vector<std::string> target_ld_paths{};
    std::vector<std::filesystem::path> rule_paths{};
    std::vector<std::filesystem::path> debug_file_paths{};
    /// Nothing is ever downloaded without this.
    std::optional<SymbolDownloadOptions> symbol_download{};
    HeadlessExportFormat format{HeadlessExportFormat::Json};
    HeadlessFailPolicy fail_on{HeadlessFailPolicy::None};
    bool include_builtin_rules{true};
    bool include_strings{false};
    bool include_clr{false};
    bool include_rtti{false};
    std::size_t min_string_length{4};
    std::size_t max_strings{4096};
};

struct HeadlessAnalysisReport {
    std::filesystem::path binary_path{};
    std::string sha256{};
    std::uint64_t file_size{0};
    BinaryContainerInfo container_info{};
    std::size_t selected_slice_index{0};
    std::string selected_slice_arch{};
    std::shared_ptr<const IBinaryImage> image{};
    std::optional<Resolution> module_resolution{};
    std::vector<std::string> debug_providers{};
    std::unique_ptr<ICrashDumpSession> crash_dump{};
    TargetDescriptor target_profile{};
    TargetCapabilityMatrix capabilities{};
    CaptureStamp analysis_stamp{};
    ProvenanceTag primary_provenance{ProvenanceTag::DiskFile};
    DependencyGraph dependencies{};
    ExecutableSettingsReport executable_settings{};
    SecurityAuditReport security{};
    std::optional<PeRichHeader> pe_rich_header{};
    std::vector<CryptoSignatureHit> crypto_hits{};
    std::vector<SignatureRuleMatch> rule_matches{};
    bool strings_included{false};
    std::vector<HeadlessExtractedString> strings{};
    bool clr_included{false};
    std::optional<ClrMetadata> clr_metadata{};
    std::string clr_diagnostic{};
    bool rtti_included{false};
    RttiReport rtti{};
    std::string rtti_diagnostic{};
    std::vector<std::string> debug_files_loaded{};
    std::vector<std::string> debug_file_warnings{};
    std::vector<Symbol> hydrated_debug_symbols{};
    std::vector<viewer::ModuleSymbols> module_symbols{}; ///< Only when a download or folder was given.
    std::vector<viewer::NamedCallStack> call_stacks{};   ///< Only for a dump, with the same.
    std::size_t debug_line_count{0};
    std::optional<BinaryDiffReport> comparison{};
};

/// Extracts printable ASCII and UTF-16 strings from mapped sections of `image`.
[[nodiscard]] std::vector<HeadlessExtractedString> extract_headless_strings(
    const IBinaryImage& image,
    std::span<const std::uint8_t> raw_bytes,
    std::size_t min_length = 4,
    std::size_t max_strings = 4096);

/// Performs complete headless static analysis (identity, sections, imports, exports,
/// demangled symbols, `WU-10` dependency graph, `WU-13` security audit, optional strings,
/// and optional `WU-12` binary comparison).
[[nodiscard]] Result<HeadlessAnalysisReport> analyze_binary_headless(
    const HeadlessCliOptions& options);

/// Maps signature-rule severity labels to the same levels for CI policy and reports.
[[nodiscard]] SecuritySeverity signature_finding_severity(std::string_view label) noexcept;

/// Evaluates deterministic CI exit code (`0` = clean, `2` = policy violation triggered by `fail_on`).
[[nodiscard]] int evaluate_headless_policy_exit_code(
    const HeadlessAnalysisReport& report,
    HeadlessFailPolicy fail_on) noexcept;

} // namespace peelf
