// SPDX-License-Identifier: BSD-2-Clause
#include <peelf/analysis/operations/offline.hpp>

#include <gtest/gtest.h>

#include <filesystem>
#include <string>
#include <string_view>
#include <type_traits>

namespace {
namespace op = peelf::operations;

static_assert(std::same_as<op::ImageOpen::Input, peelf::storage::SourceRef>);
static_assert(!std::constructible_from<op::ImageOpen::Input, std::string_view>);

template<class Op>
void check_call(std::string_view expected_id) {
    auto request = [] {
        if constexpr (std::same_as<Op, op::ImageOpen>) {
            return op::OperationRequest<Op>{.input = peelf::ArtifactId::parse("artifact:fixture").value()};
        } else {
            return op::OperationRequest<Op>{};
        }
    }();
    request.request_id = "r1";
    EXPECT_EQ(request.operation, expected_id);
    EXPECT_EQ(request.version, 1U);
    EXPECT_FALSE(request.snapshot);

    op::OperationResult<Op> result;
    result.request_id = request.request_id;
    result.status = op::OutcomeStatus::Complete;
    result.value.emplace();
    EXPECT_TRUE(result.valid_outcome());
    EXPECT_EQ(result.operation, request.operation);
    EXPECT_EQ(result.version, request.version);
}

TEST(OperationContract, ConstructsEveryNonPresentationOperationWithoutASession) {
    check_call<op::ImageOpen>("image.open");
    check_call<op::ImageSelectSlice>("image.select_slice");
    check_call<op::SymbolsLoad>("symbols.load");
    check_call<op::SymbolsDiscover>("symbols.discover");
    check_call<op::SymbolsVerify>("symbols.verify");
    check_call<op::SymbolsList>("symbols.list");
    check_call<op::AddressConvert>("address.convert");
    check_call<op::FunctionList>("function.list");
    check_call<op::FunctionResolve>("function.resolve");
    check_call<op::FunctionDisassemble>("function.disassemble");
    check_call<op::RangeDisassemble>("range.disassemble");
    check_call<op::FunctionCfg>("function.cfg");
    check_call<op::FunctionInspect>("function.inspect");
    check_call<op::FunctionDecompile>("function.decompile");
    check_call<op::FunctionDecompileBatch>("function.decompile_batch");
    check_call<op::DecompilerList>("decompiler.list");
    check_call<op::DecompilerConfigure>("decompiler.configure");
    check_call<op::JobCancel>("job.cancel");
    check_call<op::JobResult<op::FunctionDecompileBatch>>("job.result");
    check_call<op::ResultExport>("result.export");
}

TEST(OperationContract, IdentityIncludesEveryRevisionAndTheWholeImage) {
    static_assert(std::is_const_v<op::Snapshot::element_type>);
    const op::SnapshotId original{"file", 2, 4, "symbols", "annotations"};
    op::OperationRequest<op::FunctionResolve, op::SnapshotId> request;
    request.snapshot = original;
    EXPECT_EQ(request.snapshot, original);
    for (const auto field : {&op::SnapshotId::image_sha256, &op::SnapshotId::symbols_sha256,
                             &op::SnapshotId::annotations_sha256}) {
        auto copy = original;
        (copy.*field).append(" changed");
        EXPECT_NE(copy, original);
    }
    auto copy = original;
    ++copy.slice_index;
    EXPECT_NE(copy, original);
    copy = original;
    ++copy.edit_revision;
    EXPECT_NE(copy, original);
}

TEST(OperationContract, ExplicitDefaultsAndOwnedInputs) {
    op::OperationRequest<op::FunctionDecompileBatch> request;
    EXPECT_EQ(request.limits.function_bytes, 65'536U);
    EXPECT_EQ(request.limits.unique_functions, 4096U);
    EXPECT_EQ(request.options.provider, "structured");
    EXPECT_EQ(op::SymbolSearch{}.search, op::SearchPolicy::BesideImage);
    EXPECT_FALSE(op::ExportOptions{}.overwrite);

    std::string selector = "entry";
    request.input.emplace_back(op::NameSelector{selector});
    request.input.emplace_back(op::AddressSelector{op::AddressSpace::FileOffset, 0x1'0000'0001ULL});
    selector.clear();
    const auto& name = std::get<op::NameSelector>(request.input.front());
    EXPECT_EQ(name.name, "entry");
    EXPECT_FALSE(name.allow_partial);
    const auto& address = std::get<op::AddressSelector>(request.input.back());
    EXPECT_EQ(address.match, op::AddressMatch::Entry);
    EXPECT_EQ(address.value, 0x1'0000'0001ULL);
    EXPECT_FALSE(address.decode_mode.has_value());
}

TEST(OperationContract, RejectsSuccessWithoutValueAndDiscardedOutcomesWithData) {
    op::OperationResult<op::FunctionDecompileBatch> result;
    EXPECT_FALSE(result.valid_outcome());
    result.error.emplace().code = op::ErrorCode::SelectorNotFound;
    EXPECT_TRUE(result.valid_outcome());
    result.status = op::OutcomeStatus::Stale;
    EXPECT_FALSE(result.valid_outcome());
    result.error->code = op::ErrorCode::SnapshotStale;
    EXPECT_TRUE(result.valid_outcome());
    result.value.emplace();
    EXPECT_FALSE(result.valid_outcome());
    result.status = op::OutcomeStatus::Failed;
    EXPECT_FALSE(result.valid_outcome());
    result.status = op::OutcomeStatus::Cancelled;
    result.error->code = op::ErrorCode::JobCancelled;
    EXPECT_TRUE(result.valid_outcome());
    result.status = op::OutcomeStatus::Partial;
    EXPECT_TRUE(result.valid_outcome());
    result.status = op::OutcomeStatus::Complete;
    EXPECT_FALSE(result.valid_outcome());
    result.error.reset();
    EXPECT_TRUE(result.valid_outcome());
    result.value.reset();
    EXPECT_FALSE(result.valid_outcome());
}

TEST(OperationContract, StableErrorCodesRoundTripWithoutMessageMatching) {
    EXPECT_EQ(op::error_codes.size(), 22U);
    for (std::size_t index = 0; index < op::error_codes.size(); ++index) {
        const auto code = static_cast<op::ErrorCode>(index);
        const auto text = op::to_string(code);
        EXPECT_FALSE(text.empty());
        EXPECT_EQ(op::parse_error_code(text), code);
    }
    EXPECT_FALSE(op::parse_error_code("selector.bad_name"));
    EXPECT_FALSE(op::parse_error_code(""));
    EXPECT_TRUE(op::to_string(static_cast<op::ErrorCode>(255)).empty());
}

TEST(OperationContract, PollSeparatesProgressFromTerminalBatchAndPreservesDuplicates) {
    using Poll = op::JobResult<op::FunctionDecompileBatch>;
    op::OperationResult<Poll> result;
    result.value.emplace(op::JobProgress{1, 3});
    EXPECT_FALSE(std::holds_alternative<op::DecompileBatch>(*result.value));
    auto& batch = result.value->emplace<op::DecompileBatch>();
    batch.items.resize(3);
    batch.items[1].ordinal = 1;
    batch.items[2].ordinal = 2;
    batch.items[2].same_as_ordinal = 0;
    batch.unique_work_items = 2;
    EXPECT_TRUE(batch.has_ordered_outcomes(3));
    EXPECT_FALSE(batch.has_ordered_outcomes(4));
    batch.items[1].ordinal = 2;
    EXPECT_FALSE(batch.has_ordered_outcomes(3));
    batch.items[1].ordinal = 1;
    batch.items[2].same_as_ordinal = 2;
    EXPECT_FALSE(batch.has_ordered_outcomes(3));
}
} // namespace
