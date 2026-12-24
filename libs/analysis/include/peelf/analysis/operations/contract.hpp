// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <peelf/analysis/graphs/call_graph.hpp>
#include <peelf/runtime/contracts/provenance.hpp>

#include <array>
#include <chrono>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace peelf::operations {

// Stable content identity. A session's generation is checked separately on publication.
struct SnapshotId {
    std::string image_sha256{};
    std::uint32_t slice_index{};
    std::uint64_t edit_revision{};
    std::string symbols_sha256{};
    std::string annotations_sha256{};

    bool operator==(const SnapshotId&) const = default;
};

class AnalysisSnapshot;
using Snapshot = std::shared_ptr<const AnalysisSnapshot>;

struct OperationLimits {
    // Unset limits inherit the enclosing job's budget. Callers may only narrow it.
    std::optional<std::chrono::steady_clock::time_point> deadline{};
    std::optional<std::chrono::milliseconds> per_item_timeout{};
    std::optional<std::uint64_t> result_bytes{};
    std::optional<std::uint64_t> pseudo_c_bytes_per_item{};
    std::uint64_t function_bytes{65'536};
    std::uint32_t instructions{256};
    std::uint32_t unique_functions{4096};
};

enum class AddressSpace : std::uint8_t { VirtualAddress, RelativeVirtualAddress, FileOffset };
enum class AddressMatch : std::uint8_t { Entry, Containing };
enum class DecodeMode : std::uint8_t { Default, Thumb };

struct NameSelector {
    std::string name{};
    bool allow_partial{};
};

struct AddressSelector {
    AddressSpace space{AddressSpace::VirtualAddress};
    std::uint64_t value{};
    AddressMatch match{AddressMatch::Entry};
    std::optional<DecodeMode> decode_mode{};
};

using FunctionSelector = std::variant<NameSelector, AddressSelector>;

struct FunctionRef {
    viewer::FunctionExtent extent{};
    DecodeMode decode_mode{DecodeMode::Default};
    std::string name{};
    std::vector<std::string> aliases{};

    // One source of truth, even when the selector was an interior address.
    [[nodiscard]] std::uint64_t entry_va() const noexcept { return extent.virtual_address; }
};

enum class OutcomeStatus : std::uint8_t { Complete, Partial, Failed, Cancelled, Stale };

[[nodiscard]] constexpr std::string_view to_string(OutcomeStatus status) noexcept {
    switch (status) {
        case OutcomeStatus::Complete: return "complete";
        case OutcomeStatus::Partial: return "partial";
        case OutcomeStatus::Failed: return "failed";
        case OutcomeStatus::Cancelled: return "cancelled";
        case OutcomeStatus::Stale: return "stale";
    }
    return {};
}

// Only the text is part of the wire contract. Never serialize the enum ordinal.
enum class ErrorCode : std::uint8_t {
    RequestInvalid, InputUnreadable, InputUnsupportedFormat,
    SymbolsNotFound, SymbolsUnsupportedFormat, SymbolsIdentityMismatch,
    SelectorNotFound, SelectorAmbiguous, SelectorNotAnEntry, AddressUnmapped,
    ProviderUnavailable, ProviderUnsupported, ProviderNoFunction, ProviderFailed,
    ProviderTimeout, LimitExceeded, JobCancelled, JobDeadlineExceeded,
    SnapshotStale, ExportExists, ExportFailed, Internal
};

inline constexpr auto error_codes = std::to_array<std::string_view>({
    "request.invalid", "input.unreadable", "input.unsupported_format",
    "symbols.not_found", "symbols.unsupported_format", "symbols.identity_mismatch",
    "selector.not_found", "selector.ambiguous", "selector.not_an_entry", "address.unmapped",
    "provider.unavailable", "provider.unsupported", "provider.no_function", "provider.failed",
    "provider.timeout", "limit.exceeded", "job.cancelled", "job.deadline_exceeded",
    "snapshot.stale", "export.exists", "export.failed", "internal"
});
static_assert(error_codes.size() == static_cast<std::size_t>(ErrorCode::Internal) + 1);

[[nodiscard]] constexpr std::string_view to_string(ErrorCode code) noexcept {
    const auto index = static_cast<std::size_t>(code);
    return index < error_codes.size() ? error_codes[index] : std::string_view{};
}

[[nodiscard]] constexpr std::optional<ErrorCode> parse_error_code(std::string_view name) noexcept {
    for (std::size_t index = 0; index < error_codes.size(); ++index) {
        if (error_codes[index] == name) return static_cast<ErrorCode>(index);
    }
    return std::nullopt;
}

struct OperationError {
    ErrorCode code{ErrorCode::Internal};
    std::string message{};
    std::string stage{};
    bool retryable{}; // caller policy, never permission to replay an effect
    std::vector<FunctionRef> candidates{};
    std::vector<Evidence> evidence{};
    std::string provider{};
    std::optional<SnapshotId> current_snapshot{};
};

enum class Severity : std::uint8_t { Info, Warning, Error };

struct Diagnostic {
    std::string code{};
    Severity severity{Severity::Info};
    std::string message{};
    std::vector<Evidence> evidence{};
};

template<class InputType, class ValueType, class OptionsType = std::monostate>
struct Operation {
    using Input = InputType;
    using Value = ValueType;
    using Options = OptionsType;
    static constexpr std::uint32_t version = 1;
};

// The operation type fixes both sides of a call, including its stable ID and version.
// A worker receives the snapshot ID instead of a pointer. Only the owner binds
// that ID to an immutable snapshot after verifying it.
template<class Op, class SnapshotRef = Snapshot>
    requires (std::same_as<SnapshotRef, Snapshot> || std::same_as<SnapshotRef, SnapshotId> ||
              std::same_as<SnapshotRef, std::string>)
struct OperationRequest {
    static constexpr auto operation = Op::id;
    static constexpr auto version = Op::version;

    std::string request_id{};
    SnapshotRef snapshot{};
    typename Op::Input input{};
    typename Op::Options options{};
    OperationLimits limits{};
};

template<class Op>
struct OperationResult {
    static constexpr auto operation = Op::id;
    static constexpr auto version = Op::version;

    std::string request_id{};
    SnapshotId snapshot{};
    OutcomeStatus status{OutcomeStatus::Failed};
    std::optional<typename Op::Value> value{};
    std::optional<OperationError> error{};
    std::vector<Diagnostic> diagnostics{};

    [[nodiscard]] bool valid_outcome() const noexcept {
        switch (status) {
            case OutcomeStatus::Complete: return value.has_value() && !error;
            case OutcomeStatus::Partial: return value.has_value();
            case OutcomeStatus::Failed: return !value && error.has_value();
            case OutcomeStatus::Cancelled: return true;
            case OutcomeStatus::Stale:
                return !value && error && error->code == ErrorCode::SnapshotStale;
        }
        return false;
    }
};

} // namespace peelf::operations
