// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <peelf/analysis/operations/decompile.hpp>
#include <peelf/analysis/operations/readers.hpp>
#include <peelf/execution/scheduler/batch_executor.hpp>
#include <peelf/reports/operations/export.hpp>
#include <peelf/storage/bytes.hpp>

#include <functional>
#include <optional>
#include <span>

namespace peelf::operations {

enum class OperationEffect { Compute, ReadImage, ReadSymbols, Provider, WriteReport, JobControl };
struct OperationDescriptor {
    std::string_view id;
    std::uint32_t version;
    std::string_view title;
    OperationEffect effect;
    bool available;
};

[[nodiscard]] std::span<const OperationDescriptor> offline_catalog() noexcept;
[[nodiscard]] const OperationDescriptor* find_operation(std::string_view id, std::uint32_t version) noexcept;

// The caller owns the executor, storage adapters and any external decompiler.
// An external binding must support concurrent calls when used with a pool.
struct OfflineServices {
    std::reference_wrapper<execution::BatchExecutor> executor;
    std::reference_wrapper<const storage::IByteReader> reader;
    std::reference_wrapper<const storage::IOutputStore> output;
    std::optional<DecompileBinding> provider{};
    execution::TaskCost task_cost{.memory_bytes = 8ULL << 20, .result_bytes = 4ULL << 20};
    ReaderCatalog readers{};
};

// Typed, synchronous calls. No frontend state, global result table or implicit file discovery.
class OfflineDispatcher {
  public:
    explicit OfflineDispatcher(OfflineServices services);

    [[nodiscard]] OperationResult<ImageOpen>
    run(const OperationRequest<ImageOpen>& request, std::stop_token stop = {}) const;
    [[nodiscard]] OperationResult<ImageSelectSlice>
    run(const OperationRequest<ImageSelectSlice>& request, std::stop_token stop = {}) const;
    [[nodiscard]] OperationResult<SymbolsLoad>
    run(const OperationRequest<SymbolsLoad>& request, std::stop_token stop = {}) const;
    [[nodiscard]] OperationResult<SymbolsVerify>
    run(const OperationRequest<SymbolsVerify>& request, std::stop_token stop = {}) const;
    [[nodiscard]] OperationResult<SymbolsList>
    run(const OperationRequest<SymbolsList>& request, std::stop_token stop = {}) const;
    [[nodiscard]] OperationResult<AddressConvert>
    run(const OperationRequest<AddressConvert>& request, std::stop_token stop = {}) const;
    [[nodiscard]] OperationResult<FunctionList>
    run(const OperationRequest<FunctionList>& request, std::stop_token stop = {}) const;
    [[nodiscard]] OperationResult<FunctionResolve>
    run(const OperationRequest<FunctionResolve>& request, std::stop_token stop = {}) const;
    [[nodiscard]] OperationResult<FunctionDisassemble>
    run(const OperationRequest<FunctionDisassemble>& request, std::stop_token stop = {}) const;
    [[nodiscard]] OperationResult<RangeDisassemble>
    run(const OperationRequest<RangeDisassemble>& request, std::stop_token stop = {}) const;
    [[nodiscard]] OperationResult<FunctionDecompile>
    run(const OperationRequest<FunctionDecompile>& request, std::stop_token stop = {}) const;
    [[nodiscard]] OperationResult<DecompilerList>
    run(const OperationRequest<DecompilerList>& request, std::stop_token stop = {}) const;
    [[nodiscard]] OperationResult<DecompilerConfigure>
    run(const OperationRequest<DecompilerConfigure>& request, std::stop_token stop = {}) const;
    // The image path authorizes discovery beside a local image. Catalog artifacts
    // have no implicit host directory. ListedDirectories only consults those roots.
    [[nodiscard]] OperationResult<SymbolsDiscover>
    run(const OperationRequest<SymbolsDiscover>& request, const std::filesystem::path& image_path,
        std::stop_token stop = {}) const;
    [[nodiscard]] execution::BatchResult
    run(const execution::BatchRequest& request, const execution::BatchControl& control = {}) const;
    [[nodiscard]] OperationResult<ResultExport>
    run(const OperationRequest<ResultExport>& request, AnalysisReport report, std::stop_token stop = {}) const;

  private:
    OfflineServices services_;
    [[nodiscard]] const DecompileBinding* binding() const noexcept;
};

} // namespace peelf::operations
