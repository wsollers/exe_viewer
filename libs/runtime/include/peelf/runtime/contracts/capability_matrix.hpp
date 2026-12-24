#pragma once

#include <peelf/foundation/target_layout.hpp>
#include <peelf/foundation/endian_reader.hpp>
#include <peelf/runtime/contracts/process.hpp>
#include <peelf/runtime/contracts/provenance.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

#include <peelf/foundation/target_descriptor.hpp>
namespace peelf {
/// Runtime availability of host/external tool providers, kept strictly distinct from
/// whether `peelf` has validated support for the target tuple.
struct ProviderFacts {
    OsKind host_os{OsKind::Unknown};
    Architecture host_arch{Architecture::Unknown};
    bool capstone_available{true};
    bool asmtk_available{true};
    bool llvm_mc_available{false};
    bool graphviz_dot_available{false};
    bool dia_sdk_available{false};
    bool ghidra_available{false};
    bool retdec_available{false};
    bool binary_ninja_available{false};
    bool native_process_attach_available{false};
    bool native_debugger_available{false};
    bool remote_gdb_stub_available{false};
    bool syscall_or_etw_trace_available{false};

    [[nodiscard]] static ProviderFacts detect_host_providers(
        std::string_view ghidra_install_dir = {},
        std::string_view retdec_decompiler_path = {},
        std::string_view binary_ninja_python = {});

    auto operator<=>(const ProviderFacts&) const = default;
};

/// Distinct analysis, inspection, editing, and debugging operations gated by `TargetCapabilityMatrix`.
enum class Operation : std::uint8_t {
    ImageParsing = 0,
    ExecutableSettings,
    Disassembly,
    ControlFlowGraph,
    ReferenceScan,
    StructuredDecompile,
    ExternalGhidraDecompile,
    ExternalRetDecDecompile,
    ExternalBinaryNinjaDecompile,
    InProcessAssemble,
    ExternalLlvmAssemble,
    StaticPatching,
    DebugSymbolsPdb,
    DebugSymbolsDwarf,
    SecurityAudit,
    LiveProcessAttach,
    DiskVsLiveDiff,
    StackUnwind,
    ThreadLocals,
    RuntimeStructures,
    ProcessInternals,
    ProcessSnapshotDiff,
    SoftwareBreakpoints,
    HardwareWatchpoints,
    ExecutionTimeline,
    SyscallOrEtwTimeline,
};

inline constexpr std::size_t kOperationCount = 26u;

[[nodiscard]] constexpr std::string_view to_string(Operation op) noexcept {
    switch (op) {
        case Operation::ImageParsing:                 return "ImageParsing";
        case Operation::ExecutableSettings:           return "ExecutableSettings";
        case Operation::Disassembly:                  return "Disassembly";
        case Operation::ControlFlowGraph:             return "ControlFlowGraph";
        case Operation::ReferenceScan:                return "ReferenceScan";
        case Operation::StructuredDecompile:          return "StructuredDecompile";
        case Operation::ExternalGhidraDecompile:      return "ExternalGhidraDecompile";
        case Operation::ExternalRetDecDecompile:      return "ExternalRetDecDecompile";
        case Operation::ExternalBinaryNinjaDecompile: return "ExternalBinaryNinjaDecompile";
        case Operation::InProcessAssemble:            return "InProcessAssemble";
        case Operation::ExternalLlvmAssemble:         return "ExternalLlvmAssemble";
        case Operation::StaticPatching:               return "StaticPatching";
        case Operation::DebugSymbolsPdb:              return "DebugSymbolsPdb";
        case Operation::DebugSymbolsDwarf:            return "DebugSymbolsDwarf";
        case Operation::SecurityAudit:                return "SecurityAudit";
        case Operation::LiveProcessAttach:            return "LiveProcessAttach";
        case Operation::DiskVsLiveDiff:               return "DiskVsLiveDiff";
        case Operation::StackUnwind:                  return "StackUnwind";
        case Operation::ThreadLocals:                 return "ThreadLocals";
        case Operation::RuntimeStructures:            return "RuntimeStructures";
        case Operation::ProcessInternals:             return "ProcessInternals";
        case Operation::ProcessSnapshotDiff:          return "ProcessSnapshotDiff";
        case Operation::SoftwareBreakpoints:          return "SoftwareBreakpoints";
        case Operation::HardwareWatchpoints:          return "HardwareWatchpoints";
        case Operation::ExecutionTimeline:            return "ExecutionTimeline";
        case Operation::SyscallOrEtwTimeline:         return "SyscallOrEtwTimeline";
    }
    return "ImageParsing";
}

/// Validation level for a `(TargetDescriptor, Operation)` pair.
enum class SupportState : std::uint8_t {
    Unsupported = 0,
    Partial,
    SupportedExperimental,
    SupportedValidated,
};

using SupportLevel = SupportState;

[[nodiscard]] constexpr std::string_view to_string(SupportState state) noexcept {
    switch (state) {
        case SupportState::Unsupported:           return "Unsupported";
        case SupportState::Partial:               return "Partial";
        case SupportState::SupportedExperimental: return "SupportedExperimental";
        case SupportState::SupportedValidated:    return "SupportedValidated";
    }
    return "Unsupported";
}

/// Capability entry separating target validation (`state`) from host provider readiness (`provider_available`).
struct Capability {
    Operation operation{Operation::ImageParsing};
    SupportState state{SupportState::Unsupported};
    bool provider_available{false};
    std::string provider_name{};
    std::string reason{};

    [[nodiscard]] constexpr bool is_supported() const noexcept {
        return state != SupportState::Unsupported;
    }

    [[nodiscard]] constexpr bool is_validated() const noexcept {
        return state == SupportState::SupportedValidated;
    }

    [[nodiscard]] constexpr bool can_execute() const noexcept {
        return is_supported() && provider_available;
    }

    [[nodiscard]] constexpr bool is_usable_now() const noexcept {
        return can_execute();
    }
};

/// Single source of truth for what operations are validated, partial, experimental, or
/// unsupported on a `TargetDescriptor`, alongside runtime `ProviderFacts`.
class TargetCapabilityMatrix {
public:
    TargetCapabilityMatrix();
    TargetCapabilityMatrix(TargetDescriptor profile,
                           ProviderFacts facts,
                           std::array<Capability, kOperationCount> entries);

    [[nodiscard]] const TargetDescriptor& profile() const noexcept { return profile_; }
    [[nodiscard]] const ProviderFacts& provider_facts() const noexcept { return facts_; }

    [[nodiscard]] const Capability& get(Operation op) const noexcept;
    [[nodiscard]] const Capability& operator[](Operation op) const noexcept { return get(op); }

    [[nodiscard]] std::span<const Capability> entries() const noexcept { return entries_; }

    [[nodiscard]] std::size_t validated_count() const noexcept;
    [[nodiscard]] std::size_t supported_count() const noexcept;
    [[nodiscard]] std::size_t missing_provider_count() const noexcept;

private:
    TargetDescriptor profile_{};
    ProviderFacts facts_{};
    std::array<Capability, kOperationCount> entries_{};
};

/// Derive an honest `TargetDescriptor` from a parsed `IBinaryImage` and/or `IProcessSession`.
/// Never assumes `OsKind::Linux` merely because `image->format() == Format::ELF`.
[[nodiscard]] TargetDescriptor derive_target_descriptor(
    const IBinaryImage* image,
    const IProcessSession* session = nullptr,
    bool active_debugger = false,
    bool remote_gdb_rsp = false);

/// Evaluate the full `TargetCapabilityMatrix` for `profile` and `facts`.
/// Unknown or contradictory `(Format, Architecture, Endianness, AddressWidth, AbiKind, OsKind, BackendKind)`
/// combinations default strictly to `SupportState::Unsupported`.
[[nodiscard]] TargetCapabilityMatrix capabilities_for(
    const TargetDescriptor& profile,
    const ProviderFacts& facts = {});

[[nodiscard]] inline TargetCapabilityMatrix compute_target_capabilities(
    const TargetDescriptor& profile,
    const ProviderFacts& facts = {}) {
    return capabilities_for(profile, facts);
}

} // namespace peelf
