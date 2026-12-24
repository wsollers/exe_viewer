#pragma once

#include <peelf/analysis/audit/security_audit.hpp>

#include <string>

namespace peelf {

/// Serializes `report` to deterministic JSON.
[[nodiscard]] std::string format_headless_report_json(
    const HeadlessAnalysisReport& report);

/// Serializes `report` to valid OASIS SARIF 2.1.0 JSON for CI / GitHub Code Scanning.
[[nodiscard]] std::string format_headless_report_sarif(
    const HeadlessAnalysisReport& report);

/// Serializes `report` to RFC 4180 CSV summary rows (summary, sections, imports, exports,
/// security findings, YARA-lite rule matches, crypto/packer constant hits, and optional `--clr` rows).
[[nodiscard]] std::string format_headless_report_csv(
    const HeadlessAnalysisReport& report);

/// Serializes `report` to deterministic human-readable plain text (including `.NET / CLR` summary when `--clr` is enabled).
[[nodiscard]] std::string format_headless_report_text(
    const HeadlessAnalysisReport& report);

} // namespace peelf
