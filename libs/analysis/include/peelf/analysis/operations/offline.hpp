// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <peelf/analysis/operations/contract.hpp>

#include <peelf/analysis/decode/disassembler.hpp>
#include <peelf/analysis/decompile/decompiler.hpp>
#include <peelf/analysis/dissection/binary_dissection.hpp>
#include <peelf/analysis/functions/function_index.hpp>
#include <peelf/images/common/binary_image.hpp>
#include <peelf/symbols/index/symbol_index.hpp>
#include <peelf/storage/source.hpp>

#include <cstdint>
#include <concepts>
#include <filesystem>
#include <map>
#include <optional>
#include <ranges>
#include <string>
#include <string_view>
#include <type_traits>
#include <variant>
#include <vector>

namespace peelf::operations {

struct OpenedImage {
    Snapshot snapshot{};
    BinaryContainerInfo container{};
    Format format{Format::Unknown};
    Architecture architecture{Architecture::Unknown};
};

// Only a source approved by storage or a catalog artifact may cross this boundary.
struct ImageOpen : Operation<storage::SourceRef, OpenedImage, BinaryOpenOptions> {
    static constexpr std::string_view id = "image.open";
};

struct ImageSelectSlice : Operation<BinaryOpenOptions, OpenedImage> {
    static constexpr std::string_view id = "image.select_slice";
};

enum class SearchPolicy : std::uint8_t { Disabled, BesideImage, ListedDirectories };
struct SymbolSearch {
    SearchPolicy search{SearchPolicy::BesideImage};
    std::vector<std::filesystem::path> directories{};
};

enum class SymbolIdentity : std::uint8_t { Verified, Mismatched, Unproven };
struct SymbolFile {
    std::filesystem::path path{};
    SymbolIdentity identity{SymbolIdentity::Unproven};
    std::string identity_basis{};
    std::uint64_t symbols_added{};
    std::optional<OperationError> error{};
    std::string provider{};
    unsigned provider_version{};
};

struct LoadedSymbols {
    Snapshot snapshot{};
    std::vector<SymbolFile> files{}; // includes unsuccessful attempts in search order
    std::uint64_t symbols_added{};
};

struct SymbolsLoad : Operation<std::vector<std::filesystem::path>, LoadedSymbols> {
    static constexpr std::string_view id = "symbols.load";
};

struct SymbolsDiscover : Operation<std::monostate, LoadedSymbols, SymbolSearch> {
    static constexpr std::string_view id = "symbols.discover";
};

struct SymbolsVerify : Operation<std::filesystem::path, SymbolFile> {
    static constexpr std::string_view id = "symbols.verify";
};

struct ListQuery {
    std::string filter{};
    std::uint64_t offset{};
    std::uint32_t limit{256};
};

template<class Row>
struct Page {
    std::vector<Row> entries{};
    std::uint64_t total{};
};

struct SymbolsList : Operation<ListQuery, Page<viewer::SymbolRecord>> {
    static constexpr std::string_view id = "symbols.list";
};

struct AddressConversion {
    AddressSpace from{AddressSpace::VirtualAddress};
    AddressSpace to{AddressSpace::FileOffset};
    std::uint64_t value{};
};

struct AddressConvert : Operation<AddressConversion, std::uint64_t> {
    static constexpr std::string_view id = "address.convert";
};

struct FunctionList : Operation<ListQuery, Page<viewer::FunctionEntry>> {
    static constexpr std::string_view id = "function.list";
};

struct FunctionResolve : Operation<FunctionSelector, FunctionRef> {
    static constexpr std::string_view id = "function.resolve";
};

struct DisassembledFunction {
    FunctionRef function{};
    std::vector<viewer::Instruction> instructions{};
};

struct FunctionDisassemble : Operation<FunctionSelector, DisassembledFunction> {
    static constexpr std::string_view id = "function.disassemble";
};

struct EndAddress {
    std::uint64_t exclusive{};
};
struct InstructionCount {
    std::uint32_t count{};
};
struct AddressRange {
    AddressSpace space{AddressSpace::VirtualAddress};
    std::uint64_t start{};
    std::variant<EndAddress, InstructionCount> until{};
    std::optional<DecodeMode> decode_mode{};
};

enum class StopReason : std::uint8_t { Completed, Unmapped, InvalidInstruction, Limit, Cancelled };
struct DisassembledRange {
    std::vector<viewer::Instruction> instructions{};
    StopReason stop{StopReason::Completed};
};

struct RangeDisassemble : Operation<AddressRange, DisassembledRange> {
    static constexpr std::string_view id = "range.disassemble";
};

struct FunctionCfg : Operation<FunctionSelector, viewer::CallGraph> {
    static constexpr std::string_view id = "function.cfg";
};

struct FunctionInspect : Operation<FunctionSelector, viewer::FunctionDissectionRecord> {
    static constexpr std::string_view id = "function.inspect";
};

struct DecompileOptions {
    std::string provider{"structured"};
    std::map<std::string, std::string> settings{};
    bool force_reanalyze{};
};

struct ProviderIdentity {
    std::string id{};
    std::string version{};
    std::string options_sha256{};
};

struct DecompiledFunction {
    FunctionRef function{};
    viewer::DecompiledUnit unit{};
    ProviderIdentity provider{};
};

struct FunctionDecompile : Operation<FunctionSelector, DecompiledFunction, DecompileOptions> {
    static constexpr std::string_view id = "function.decompile";
};

struct BatchItem {
    std::uint32_t ordinal{};
    OutcomeStatus status{OutcomeStatus::Failed};
    // Resolution can succeed even if the provider fails.
    std::optional<FunctionRef> function{};
    std::optional<viewer::DecompiledUnit> unit{};
    std::optional<OperationError> error{};
    std::vector<Diagnostic> diagnostics{};
    std::optional<std::uint32_t> same_as_ordinal{};
};

struct DecompileBatch {
    ProviderIdentity provider{};
    std::vector<BatchItem> items{};
    std::uint32_t unique_work_items{};

    // Repeated selectors retain their own outcomes even if the executor
    // coalesced the underlying work. Aliases always refer backwards.
    [[nodiscard]] bool has_ordered_outcomes(std::size_t requested) const noexcept {
        if (items.size() != requested || unique_work_items > requested) return false;
        for (std::size_t i = 0; i < items.size(); ++i) {
            const auto& item = items[i];
            if (item.ordinal != i || (item.same_as_ordinal && *item.same_as_ordinal >= i)) return false;
        }
        return true;
    }
};

struct FunctionDecompileBatch : Operation<std::vector<FunctionSelector>, DecompileBatch, DecompileOptions> {
    static constexpr std::string_view id = "function.decompile_batch";
};

enum class ProviderState : std::uint8_t { Usable, Unavailable, Unsupported };
struct ProviderInfo {
    std::string id{};
    std::string version{};
    ProviderState state{ProviderState::Unavailable};
    std::string reason{};
};

struct DecompilerList : Operation<std::monostate, std::vector<ProviderInfo>> {
    static constexpr std::string_view id = "decompiler.list";
};

struct DecompilerConfigure : Operation<DecompileOptions, ProviderIdentity> {
    static constexpr std::string_view id = "decompiler.configure";
};

struct JobId {
    std::string value{};
};

struct JobCancel : Operation<JobId, std::monostate> {
    static constexpr std::string_view id = "job.cancel";
};

struct JobProgress {
    std::uint64_t completed{};
    std::optional<std::uint64_t> total{};
};

// A poll can report progress without publishing unfinished payloads. A terminal
// poll carries the submitted operation's value, including retained items on
// cancellation. The outer envelope reports its status and any error.
template<class Submitted>
struct JobResult : Operation<JobId, std::variant<JobProgress, typename Submitted::Value>> {
    static constexpr std::string_view id = "job.result";
};

struct ExportInput {
    std::string result_id{};
    std::filesystem::path path{};
    std::string format{};
};

struct ExportOptions {
    bool overwrite{};
};

struct ExportReceipt {
    std::filesystem::path path{};
    std::uint64_t bytes{};
    std::string sha256{};
};

struct ResultExport : Operation<ExportInput, ExportReceipt, ExportOptions> {
    static constexpr std::string_view id = "result.export";
};

} // namespace peelf::operations
