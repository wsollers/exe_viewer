// SPDX-License-Identifier: BSD-2-Clause
#include <peelf/analysis/operations/decompile.hpp>
#include <peelf/analysis/operations/disassembly.hpp>
#include <peelf/analysis/operations/offline.hpp>
#include <peelf/foundation/json.hpp>
#include <peelf/foundation/sha256.hpp>
#include <peelf/reports/operations/export.hpp>

#include "test_temp_dir.hpp"

#include <gtest/gtest.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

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

namespace storage = peelf::storage;
using BatchResult = op::OperationResult<op::FunctionDecompileBatch>;

BatchResult sample_batch() {
    BatchResult result{.request_id = "r3", .snapshot = {.image_sha256 = "image", .edit_revision = 9},
                       .status = op::OutcomeStatus::Partial};
    auto& batch = result.value.emplace();
    batch.provider = {"structured", "1", "options"};
    batch.unique_work_items = 1;
    op::BatchItem first{.status = op::OutcomeStatus::Complete};
    first.function.emplace().name = "leaf";
    first.function->extent.virtual_address = 0xFFFFFFFFFFFFFFFEULL;
    first.function->decode_mode = op::DecodeMode::Thumb;
    first.function->aliases = {"a\"b", "c\\d"};
    auto& unit = first.unit.emplace();
    unit.status = viewer::DecompileStatus::Ready;
    unit.lines.push_back({0, "return \"value\";\n", {{0, 2}, {4, 8}}});
    auto& type = unit.types.emplace_back();
    type.name = "Kind";
    type.enum_constants.push_back({"negative", -1});
    batch.items.push_back(first);
    auto& failed = batch.items.emplace_back();
    failed.ordinal = 1;
    failed.error.emplace().code = op::ErrorCode::SelectorAmbiguous;
    failed.error->candidates.push_back(*first.function);
    failed.error->evidence.push_back({.source = "fixture", .file_offset = 0});
    first.ordinal = 2;
    first.same_as_ordinal = 0;
    batch.items.push_back(std::move(first));
    return result;
}

TEST(OperationExport, MixedBatchPreservesMappingsEvidenceDuplicatesAndExactBytes) {
    const auto source = sample_batch();
    const auto encoded = op::serialize_result(source);
    ASSERT_TRUE(encoded);
    const auto doc = peelf::parse_json(*encoded);
    ASSERT_TRUE(doc);
    ASSERT_NE(doc->as_object(), nullptr);
    const auto& root = *doc->as_object();
    EXPECT_EQ(*root.at("schema").as_string(), "peelf_operation_result/1");
    EXPECT_EQ(*root.at("operation").as_string(), "function.decompile_batch");
    EXPECT_EQ(root.at("counts").as_object()->at("complete").as_u64(), 2u);
    EXPECT_EQ(root.at("counts").as_object()->at("failed").as_u64(), 1u);
    const auto& items = *root.at("items").as_array();
    ASSERT_EQ(items.size(), 3u);
    EXPECT_EQ(items[2].as_object()->at("same_as_ordinal").as_u64(), 0u);
    const auto& failed = *items[1].as_object()->at("error").as_object();
    EXPECT_EQ(*failed.at("code").as_string(), "selector.ambiguous");
    EXPECT_EQ(failed.at("candidates").as_array()->size(), 1u);
    EXPECT_EQ(failed.at("evidence").as_array()->size(), 1u);
    const auto& unit = *items[0].as_object()->at("unit").as_object();
    const auto& line = *unit.at("lines").as_array()->front().as_object();
    EXPECT_EQ(*line.at("text").as_string(), "return \"value\";\n");
    EXPECT_EQ(*line.at("address").as_string(), "0x0");
    EXPECT_EQ(line.at("ranges").as_array()->size(), 2u);
    EXPECT_TRUE(encoded->contains("\"entry_va\":\"0xFFFFFFFFFFFFFFFE\""));
    EXPECT_TRUE(encoded->contains("\"value\":-1"));
    op::OperationLimits limit{.result_bytes = encoded->size()};
    EXPECT_EQ(op::serialize_result(source, "json", limit).value(), *encoded);
    --*limit.result_bytes;
    const auto limited = op::serialize_result(source, "json", limit);
    ASSERT_FALSE(limited);
    EXPECT_EQ(limited.error().code, op::ErrorCode::LimitExceeded);
    EXPECT_FALSE(op::serialize_result(source, "c"));
    const auto listing = op::serialize_result(source, "text");
    ASSERT_TRUE(listing);
    EXPECT_TRUE(listing->contains("[1] failed"));
    auto cached = source;
    cached.value->items.back().unit->cache_source = viewer::DecompileCacheSource::MemoryCacheHit;
    EXPECT_EQ(op::serialize_result(cached).value(), *encoded);
}

TEST(OperationExport, RejectsInvalidOutcomesAndBadText) {
    auto source = sample_batch();
    source.value->items[2].same_as_ordinal = 2;
    EXPECT_FALSE(op::serialize_result(source));
    source = sample_batch();
    source.value->items[0].unit.reset();
    EXPECT_FALSE(op::serialize_result(source));
    source = sample_batch();
    source.value->items[0].function->name = "\xed\xa0\x80";
    EXPECT_FALSE(op::serialize_result(source));
    source = sample_batch();
    source.value->items[1].error->message = std::string(4095, 'x') + "\xf0\x9f\x98\x80";
    const auto encoded = op::serialize_result(source);
    ASSERT_TRUE(encoded);
    EXPECT_TRUE(encoded->contains("\xf0\x9f\x98\x80"));
    EXPECT_FALSE(op::serialize_result(source, "unknown"));
}

TEST(OperationExport, FrozenImageProducesDisassemblyAndPseudoCWithoutAFrontend) {
    const auto path = std::filesystem::path(PEELF_BIN_MATRIX_DIR) / "elf-linux-x86_64-64-le-callgraph.elf";
    const auto session = viewer::BinaryDissectionSession::open(path);
    ASSERT_TRUE(session);
    const auto snapshot = session->snapshot();
    const auto dis = op::disassemble_function({.snapshot = snapshot, .input = op::NameSelector{"first"}});
    ASSERT_TRUE(dis.value);
    const auto json = op::serialize_result(dis);
    ASSERT_TRUE(json);
    EXPECT_TRUE(peelf::parse_json(*json));
    EXPECT_TRUE(json->contains("\"instructions\":[{\"address\":"));
    EXPECT_FALSE(op::serialize_result(dis, "c"));
    const auto range = op::disassemble_range({.snapshot = snapshot,
        .input = {.start = dis.value->function.entry_va(), .until = op::InstructionCount{1}}});
    ASSERT_TRUE(range.value);
    ASSERT_EQ(range.value->instructions.size(), 1u);
    EXPECT_TRUE(op::serialize_result(range, "text").value().contains(range.value->instructions[0].mnemonic));
    EXPECT_TRUE(op::serialize_result(range).value().contains("\"stop\":\"completed\""));

    const auto decompiled = op::decompile_function({.snapshot = snapshot, .input = op::NameSelector{"first"}});
    ASSERT_EQ(decompiled.status, op::OutcomeStatus::Complete);
    const auto legacy = session->decompile_function("first");
    ASSERT_TRUE(legacy);
    EXPECT_EQ(op::serialize_result(decompiled, "c").value(), legacy->pseudo_c);
    EXPECT_TRUE(peelf::parse_json(op::serialize_result(decompiled).value()));
}

std::string contents_of(const std::filesystem::path& path) {
    std::ifstream file(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(file), {}};
}

TEST(OperationExport, UnicodeNoClobberAndFailedReplacementPreserveDestination) {
    peelf_test::ScopedTempDir temp("operation_export");
    const auto path = temp.path() / "nested" / std::filesystem::path(u8"\u62a5\u544a.json");
    auto source = sample_batch();
    op::OperationRequest<op::ResultExport> request{
        .request_id = "r4", .input = {"result:r3", path, "json"}};
    const auto first = op::export_result(request, source);
    ASSERT_TRUE(first.value) << first.error->message;
    EXPECT_EQ(first.snapshot, source.snapshot);
    EXPECT_EQ(first.request_id, "r4");
    EXPECT_EQ(first.value->path, path);
    const auto original = contents_of(path);
    EXPECT_EQ(original, op::serialize_result(source).value());
    EXPECT_EQ(first.value->sha256, peelf::sha256_hex(original));
    EXPECT_EQ(first.value->bytes, original.size());

    source.value->items.front().unit->lines.front().text.assign(100000, 'x');
    const auto duplicate = op::export_result(request, source);
    ASSERT_TRUE(duplicate.error);
    EXPECT_EQ(duplicate.error->code, op::ErrorCode::ExportExists);
    request.options.overwrite = true;
    request.limits.result_bytes = 65536;
    const auto limited = op::export_result(request, source);
    ASSERT_TRUE(limited.error);
    EXPECT_EQ(limited.error->code, op::ErrorCode::LimitExceeded);
    EXPECT_EQ(contents_of(path), original);
    request.limits = {};
    const auto replaced = op::export_result(request, source);
    ASSERT_TRUE(replaced.value);
    EXPECT_EQ(contents_of(path), op::serialize_result(source).value());
    EXPECT_EQ(replaced.value->sha256, peelf::sha256_hex(contents_of(path)));
    EXPECT_EQ(std::distance(std::filesystem::directory_iterator(path.parent_path()),
                            std::filesystem::directory_iterator{}), 1);
}

class InterruptibleStore final : public storage::IOutputStore {
  public:
    enum class Step { Write, Prepare, Publish, Fail };
    explicit InterruptibleStore(Step step) : step_(step) {}
    mutable std::stop_source stop;
    mutable bool discarded{};
    mutable bool published{};

    storage::StorageResult<storage::StagedOutput> stage(const storage::NativeSource&,
                                                        storage::OutputPolicy) const override {
        return storage::StagedOutput{std::make_unique<Transaction>(*this)};
    }

  private:
    Step step_;
    class Transaction final : public storage::IOutputTransaction {
      public:
        explicit Transaction(const InterruptibleStore& store) : store_(store) {}
        storage::StorageResult<void> write(std::span<const std::uint8_t> bytes, std::stop_token) override {
            EXPECT_LE(bytes.size(), 32768u);
            size_ += bytes.size();
            if (store_.step_ == Step::Write) store_.stop.request_stop();
            return {};
        }
        storage::StorageResult<void> prepare() override {
            if (store_.step_ == Step::Prepare) store_.stop.request_stop();
            return {};
        }
        storage::StorageResult<storage::CommitReceipt> publish() override {
            if (store_.step_ == Step::Fail)
                return std::unexpected(storage::StorageError{storage::StorageErrc::replace_failed});
            store_.stop.request_stop();
            store_.published = true;
            return storage::CommitReceipt{true, size_, storage::Durability::visible, {}, {}};
        }
        storage::StorageResult<void> discard() override {
            store_.discarded = true;
            return {};
        }

      private:
        const InterruptibleStore& store_;
        std::uint64_t size_{};
    };
};

TEST(OperationExport, OnlyCancellationBeforeCommitWins) {
    using enum InterruptibleStore::Step;
    auto source = sample_batch();
    source.value->items.front().unit->lines.front().text.assign(80000, 'x');
    const op::OperationRequest<op::ResultExport> request{.input = {"r3", "test.json", "json"}};
    for (const auto step : {Write, Prepare, Fail, Publish}) {
        InterruptibleStore store(step);
        const auto result = op::export_result(request, source, store.stop.get_token(), store);
        EXPECT_TRUE(result.valid_outcome());
        EXPECT_EQ(store.published, step == Publish);
        EXPECT_EQ(store.discarded, step != Publish);
        if (step == Publish) {
            ASSERT_TRUE(result.value);
            EXPECT_EQ(result.value->sha256, peelf::sha256_hex(op::serialize_result(source).value()));
        } else {
            ASSERT_TRUE(result.error);
            EXPECT_EQ(result.error->code, step == Fail ? op::ErrorCode::ExportFailed : op::ErrorCode::JobCancelled);
            EXPECT_EQ(result.error->stage, "result.export");
        }
    }
}

TEST(OperationExport, RejectsWrongHandleOrExpiredRequestBeforeStaging) {
    const auto source = sample_batch();
    InterruptibleStore store(InterruptibleStore::Step::Publish);
    op::OperationRequest<op::ResultExport> request{.input = {"result:r2", "test.json", "json"}};
    auto result = op::export_result(request, source, {}, store);
    ASSERT_TRUE(result.error);
    EXPECT_EQ(result.error->code, op::ErrorCode::RequestInvalid);
    request.input.result_id = "r3";
    request.limits.deadline = std::chrono::steady_clock::time_point{};
    result = op::export_result(request, source, {}, store);
    ASSERT_TRUE(result.error);
    EXPECT_EQ(result.error->code, op::ErrorCode::JobDeadlineExceeded);
    request.limits = {};
    auto stale = source;
    stale.value.reset();
    stale.status = op::OutcomeStatus::Stale;
    stale.error.emplace().code = op::ErrorCode::SnapshotStale;
    result = op::export_result(request, stale, {}, store);
    EXPECT_EQ(result.status, op::OutcomeStatus::Stale);
    EXPECT_TRUE(result.valid_outcome());
    EXPECT_FALSE(store.discarded);
    EXPECT_FALSE(store.published);
}
} // namespace
