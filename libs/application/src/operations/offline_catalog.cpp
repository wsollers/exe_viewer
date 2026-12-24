// SPDX-License-Identifier: BSD-2-Clause
#include <peelf/application/operations/dispatch.hpp>

#include <algorithm>
#include <array>

namespace peelf::operations {
namespace {
template<class Op>
constexpr OperationDescriptor describe(std::string_view title, OperationEffect effect, bool available = true) {
    return {Op::id, Op::version, title, effect, available};
}

using enum OperationEffect;
constexpr std::array catalog{
    describe<ImageOpen>("Open image", ReadImage),
    describe<ImageSelectSlice>("Select image slice", Compute),
    describe<SymbolsLoad>("Load symbol files", ReadSymbols),
    describe<SymbolsDiscover>("Discover local symbols", ReadSymbols),
    describe<SymbolsVerify>("Verify symbol identity", ReadSymbols),
    describe<SymbolsList>("List symbols", Compute),
    describe<AddressConvert>("Convert address", Compute),
    describe<FunctionList>("List functions", Compute),
    describe<FunctionResolve>("Resolve function", Compute),
    describe<FunctionDisassemble>("Disassemble function", Compute),
    describe<RangeDisassemble>("Disassemble range", Compute),
    describe<FunctionCfg>("Build control-flow graph", Compute, false),
    describe<FunctionInspect>("Inspect function", Compute, false),
    describe<FunctionDecompile>("Decompile function", Provider),
    describe<FunctionDecompileBatch>("Decompile batch", Provider),
    describe<DecompilerList>("List decompilers", Compute),
    describe<DecompilerConfigure>("Check decompiler configuration", Compute),
    describe<JobCancel>("Cancel job", JobControl, false),
    describe<JobResult<FunctionDecompileBatch>>("Poll job", JobControl, false),
    describe<ResultExport>("Export result", WriteReport),
};
} // namespace

std::span<const OperationDescriptor> offline_catalog() noexcept { return catalog; }

const OperationDescriptor* find_operation(std::string_view id, std::uint32_t version) noexcept {
    const auto found = std::ranges::find_if(catalog, [&](const auto& entry) {
        return entry.id == id && entry.version == version;
    });
    return found == catalog.end() ? nullptr : &*found;
}

} // namespace peelf::operations
