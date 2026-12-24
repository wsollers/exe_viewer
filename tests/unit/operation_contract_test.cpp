// SPDX-License-Identifier: BSD-2-Clause
#include <peelf/analysis/operations/decompile.hpp>
#include <peelf/analysis/operations/disassembly.hpp>
#include <peelf/analysis/operations/offline.hpp>
#include <peelf/application/operations/dispatch.hpp>
#include <peelf/foundation/json.hpp>
#include <peelf/foundation/sha256.hpp>
#include <peelf/reports/operations/export.hpp>

#include "test_temp_dir.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <future>
#include <iterator>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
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

namespace exec = peelf::execution;

TEST(OfflineDispatch, CatalogMatchesEveryNonPresentationInventoryVersion) {
    const auto path = std::filesystem::path(PEELF_BIN_MATRIX_DIR).parent_path() /
                      "docs/architecture/operations/inventory.json";
    const auto inventory = peelf::parse_json(contents_of(path));
    ASSERT_TRUE(inventory);
    const auto& operations = *inventory->as_object()->at("operations").as_array();
    std::size_t count = 0;
    for (const auto& entry : operations) {
        const auto& object = *entry.as_object();
        const auto& id = *object.at("id").as_string();
        const auto version = object.at("version").as_u64().value();
        ASSERT_LE(version, UINT32_MAX);
        const auto* descriptor = op::find_operation(id, static_cast<std::uint32_t>(version));
        if (*object.at("kind").as_string() == "presentation") {
            EXPECT_EQ(descriptor, nullptr);
            continue;
        }
        ++count;
        ASSERT_NE(descriptor, nullptr) << id;
        EXPECT_FALSE(descriptor->title.empty());
        EXPECT_EQ(op::find_operation(id, 0), nullptr);
    }
    EXPECT_EQ(count, op::offline_catalog().size());
    EXPECT_EQ(op::find_operation("nonexistent", 1), nullptr);
}

class DispatchFixture : public ::testing::Test {
  protected:
    const std::filesystem::path matrix{PEELF_BIN_MATRIX_DIR};
    const std::filesystem::path image = matrix / "elf-linux-x86_64-64-le-callgraph.elf";
    const std::filesystem::path debug = matrix / "elf-linux-x86_64-64-le-callgraph.debug";
    storage::NativeByteReader reader;
    storage::NativeOutputStore output;
    exec::SerialExecutor serial;
    op::OfflineDispatcher dispatcher{{serial, reader, output}};
    op::Snapshot snapshot;
    void SetUp() override {
        const auto file = storage::NativeSource::local(image);
        ASSERT_TRUE(file);
        const auto opened = dispatcher.run(op::OperationRequest<op::ImageOpen>{.request_id = "open", .input = *file});
        ASSERT_TRUE(opened.value) << opened.error->message;
        EXPECT_EQ(opened.value->format, peelf::Format::ELF);
        EXPECT_EQ(opened.snapshot, opened.value->snapshot->id());
        snapshot = opened.value->snapshot;
    }
};

class FixtureByteSource final : public storage::IByteSource {
  public:
    explicit FixtureByteSource(storage::ByteLease bytes) : bytes_(std::move(bytes)) {}
    storage::SourceRevision revision() const noexcept override { return {bytes_.size(), {}}; }
    storage::StorageResult<storage::RangeRead> read(storage::ByteRange range,
                                                   std::stop_token stop) const override {
        if (stop.stop_requested())
            return std::unexpected(storage::StorageError{storage::StorageErrc::cancelled});
        auto part = bytes_.slice(range);
        if (!part) return std::unexpected(part.error());
        return storage::RangeRead{{storage::Segment{range, std::move(*part)}}};
    }

  private:
    storage::ByteLease bytes_;
};

// Change only the magic byte, keeping offsets, addresses and executable bytes intact.
class FixtureBytes final : public storage::IByteReader {
  public:
    explicit FixtureBytes(std::span<const std::uint8_t> elf) {
        std::vector<std::uint8_t> encoded(elf.begin(), elf.end());
        encoded.at(0) = '!';
        bytes_ = storage::ByteLease::adopt(std::move(encoded));
    }

    storage::StorageResult<std::unique_ptr<storage::IByteSource>>
    open(const storage::SourceRef& source, storage::ReadPolicy policy, std::stop_token) const override {
        const auto* artifact = std::get_if<peelf::ArtifactId>(&source);
        if (!artifact || artifact->text() != "artifact:fixture")
            return std::unexpected(storage::StorageError{storage::StorageErrc::access_denied});
        if (bytes_.size() > policy.max_bytes())
            return std::unexpected(storage::StorageError{storage::StorageErrc::too_large});
        return std::make_unique<FixtureByteSource>(bytes_);
    }

  private:
    storage::ByteLease bytes_;
};

op::ImageReader fixture_image(std::string id = "image.fixture") {
    return {
        .identity = {std::move(id)},
        .probe = [](std::span<const std::uint8_t> prefix) {
            return prefix.size() >= 4 && prefix.front() == '!';
        },
        .open = [](std::span<const std::uint8_t> file, const peelf::BinaryOpenOptions& options,
                   std::stop_token) -> peelf::Result<op::ImageRead> {
            std::vector<std::uint8_t> decoded(file.begin(), file.end());
            decoded.at(0) = 0x7f;
            auto image = peelf::open_binary_image(decoded, options);
            if (!image) return std::unexpected(image.error());
            auto metadata = peelf::inspect_binary_container(decoded);
            if (!metadata) return std::unexpected(metadata.error());
            return op::ImageRead{std::move(*image), std::move(*metadata)};
        }};
}

op::SidecarReader fixture_sidecar(std::string name) {
    return {
        .identity = {"symbols." + name, 3},
        .load = [name](const std::filesystem::path& path, const peelf::IBinaryImage& image,
                       std::stop_token) {
            viewer::DebugSymbolLoadResult result;
            result.status = viewer::DebugSymbolLoadStatus::Loaded;
            result.identity = path == "wrong" ? peelf::IdentityVerdict::Mismatched
                                              : peelf::IdentityVerdict::Verified;
            if (path != "missing-digest") result.source_sha256 = peelf::sha256_hex("same sidecar");
            result.symbols.push_back({.name = name, .virtual_address = image.entry_point()});
            return result;
        }};
}

op::OperationRequest<op::ImageOpen> fixture_request() {
    return {.input = peelf::ArtifactId::parse("artifact:fixture").value()};
}

TEST_F(DispatchFixture, CustomReaderOwnsContainerAndSurvivesCatalogLifetime) {
    op::Snapshot opened;
    {
        FixtureBytes bytes(snapshot->raw_bytes());
        auto catalog = op::ReaderCatalog::create({fixture_image()});
        ASSERT_TRUE(catalog);
        op::OfflineDispatcher local{{.executor = serial, .reader = bytes, .output = output,
                                     .readers = std::move(*catalog)}};
        const auto result = local.run(fixture_request());
        ASSERT_TRUE(result.value) << result.error->message;
        EXPECT_EQ(result.value->format, peelf::Format::ELF);
        ASSERT_EQ(result.value->container.slices.size(), 1u);
        opened = result.value->snapshot;
        ASSERT_TRUE(opened->image_reader());
        EXPECT_EQ(opened->image_reader()->identity.id, "image.fixture");
        EXPECT_EQ(opened->id().image_sha256, peelf::sha256_hex(opened->raw_bytes()));
        EXPECT_EQ(peelf::detect_format(opened->raw_bytes()), peelf::Format::Unknown);
    }
    const auto selected = dispatcher.run(op::OperationRequest<op::ImageSelectSlice>{.snapshot = opened});
    ASSERT_TRUE(selected.value) << selected.error->message;
    EXPECT_EQ(selected.snapshot, opened->id());
    const auto page = dispatcher.run(op::OperationRequest<op::SymbolsList>{
        .snapshot = selected.value->snapshot, .input = {.filter = "first"}});
    ASSERT_TRUE(page.value);
    EXPECT_GT(page.value->total, 0u);
}

TEST_F(DispatchFixture, CatalogRejectsDuplicatesAmbiguityAndIncompatibleOverrides) {
    EXPECT_FALSE(op::ReaderCatalog::create({fixture_image(), fixture_image()}));
    EXPECT_FALSE(op::ReaderCatalog::create({fixture_image()}, {}, "absent"));
    auto invalid = fixture_image();
    invalid.identity.contract = 2;
    EXPECT_FALSE(op::ReaderCatalog::create({invalid}));
    invalid = fixture_image();
    invalid.open = {};
    EXPECT_FALSE(op::ReaderCatalog::create({invalid}));

    FixtureBytes bytes(snapshot->raw_bytes());
    auto images = std::vector{fixture_image(), fixture_image("image.other")};
    const auto catalog = op::ReaderCatalog::create(images).value();
    op::OfflineDispatcher local{{.executor = serial, .reader = bytes, .output = output,
                                 .readers = catalog}};
    const auto conflict = local.run(fixture_request());
    ASSERT_TRUE(conflict.error);
    EXPECT_EQ(conflict.error->code, op::ErrorCode::RequestInvalid);
    EXPECT_NE(conflict.error->message.find("image.other"), std::string::npos);
    auto chosen = op::ReaderCatalog::create(images, {}, "image.other").value();
    const auto incompatible = chosen.select(snapshot->raw_bytes());
    ASSERT_FALSE(incompatible);
    EXPECT_EQ(incompatible.error().code, op::ErrorCode::ProviderUnsupported);
    op::OfflineDispatcher pinned{{.executor = serial, .reader = bytes, .output = output,
                                  .readers = std::move(chosen)}};
    const auto opened = pinned.run(fixture_request());
    ASSERT_TRUE(opened.value);
    EXPECT_EQ(opened.value->snapshot->image_reader()->identity.id, "image.other");
}

TEST_F(DispatchFixture, ReaderRemovalStorageErrorsAndCancellationNeverPublish) {
    FixtureBytes bytes(snapshot->raw_bytes());
    op::OfflineDispatcher empty{{serial, bytes, output}};
    const auto unsupported = empty.run(fixture_request());
    ASSERT_TRUE(unsupported.error);
    EXPECT_EQ(unsupported.error->code, op::ErrorCode::InputUnsupportedFormat);
    EXPECT_FALSE(unsupported.value);

    std::stop_source stop;
    auto custom = fixture_image();
    std::size_t observed{};
    custom.probe = [&](auto prefix) {
        observed = prefix.size();
        stop.request_stop();
        return true;
    };
    op::OfflineDispatcher local{{.executor = serial, .reader = bytes, .output = output,
        .readers = op::ReaderCatalog::create({custom}).value()}};
    auto denied = fixture_request();
    denied.input = peelf::ArtifactId::parse("artifact:denied").value();
    const auto failed = local.run(denied);
    ASSERT_TRUE(failed.error);
    EXPECT_EQ(failed.error->code, op::ErrorCode::InputUnreadable);
    EXPECT_EQ(observed, 0u);
    const auto cancelled = local.run(fixture_request(), stop.get_token());
    EXPECT_EQ(observed, std::min<std::size_t>(snapshot->raw_bytes().size(), 4096));
    EXPECT_EQ(cancelled.status, op::OutcomeStatus::Cancelled);
    EXPECT_FALSE(cancelled.value);
}

TEST_F(DispatchFixture, InvalidImageAndThrowingProbeReturnProviderErrors) {
    FixtureBytes bytes(snapshot->raw_bytes());
    auto custom = fixture_image();
    custom.open = [](auto, const auto&, auto) -> peelf::Result<op::ImageRead> {
        return op::ImageRead{};
    };
    for (int attempt = 0; attempt < 2; ++attempt) {
        op::OfflineDispatcher local{{.executor = serial, .reader = bytes, .output = output,
            .readers = op::ReaderCatalog::create({custom}).value()}};
        const auto invalid = local.run(fixture_request());
        ASSERT_TRUE(invalid.error);
        EXPECT_EQ(invalid.error->code, op::ErrorCode::ProviderFailed);
        EXPECT_EQ(invalid.error->provider, "image.fixture");
        EXPECT_FALSE(invalid.value);
        custom.probe = [](auto) -> bool { throw std::runtime_error("probe failure"); };
    }
}

TEST_F(DispatchFixture, SidecarReaderHandlesDiscoveryVerificationAndIdentityFailures) {
    auto symbols = fixture_sidecar("custom_name");
    symbols.find = [](const auto&, const auto&, auto) { return std::filesystem::path{"custom.sym"}; };
    op::OfflineDispatcher local{{.executor = serial, .reader = reader, .output = output,
        .readers = op::ReaderCatalog::create({}, symbols).value()}};
    const auto verified = local.run(op::OperationRequest<op::SymbolsVerify>{
        .snapshot = snapshot, .input = "custom.sym"});
    ASSERT_TRUE(verified.value);
    EXPECT_EQ(verified.value->provider, "symbols.custom_name");
    EXPECT_EQ(verified.value->provider_version, 3u);
    EXPECT_EQ(verified.snapshot, snapshot->id());
    const auto found = local.run(op::OperationRequest<op::SymbolsDiscover>{.snapshot = snapshot}, image);
    ASSERT_TRUE(found.value);
    ASSERT_EQ(found.value->files.size(), 1u);
    EXPECT_EQ(found.value->files.front().path, "custom.sym");
    EXPECT_NE(found.snapshot, snapshot->id());
    const auto mismatch = local.run(op::OperationRequest<op::SymbolsLoad>{
        .snapshot = snapshot, .input = {"custom.sym", "wrong"}});
    ASSERT_TRUE(mismatch.error);
    EXPECT_EQ(mismatch.error->code, op::ErrorCode::SymbolsIdentityMismatch);
    EXPECT_EQ(mismatch.snapshot, snapshot->id());
    EXPECT_FALSE(mismatch.value);
    const auto bad = local.run(op::OperationRequest<op::SymbolsVerify>{
        .snapshot = snapshot, .input = "missing-digest"});
    ASSERT_TRUE(bad.error);
    EXPECT_EQ(bad.error->code, op::ErrorCode::ProviderFailed);
    EXPECT_TRUE(snapshot->loaded_debug_files().empty());
}

TEST_F(DispatchFixture, AutomaticSelectionPreservesBuiltInErrorsAndRejectsOutOfRangeSlices) {
    auto custom = fixture_image();
    custom.probe = [](auto) { return true; };
    custom.open = [open = custom.open](auto file, const auto& options, auto stop) {
        auto result = open(file, options, stop);
        if (result) result->container.slices.front().container_offset = file.size();
        return result;
    };
    auto catalog = op::ReaderCatalog::create({custom}).value();
    const std::array<std::uint8_t, 4> malformed{0x7f, 'E', 'L', 'F'};
    const auto builtin = catalog.select(malformed);
    ASSERT_TRUE(builtin);
    EXPECT_FALSE(*builtin);

    FixtureBytes bytes(snapshot->raw_bytes());
    op::OfflineDispatcher local{{.executor = serial, .reader = bytes, .output = output,
                                 .readers = std::move(catalog)}};
    const auto invalid = local.run(fixture_request());
    ASSERT_TRUE(invalid.error);
    EXPECT_EQ(invalid.error->code, op::ErrorCode::ProviderFailed);
    EXPECT_EQ(invalid.error->provider, "image.fixture");
    EXPECT_FALSE(invalid.value);
}

TEST_F(DispatchFixture, MissingSymbolBackendCannotFallBackToAnInstalledReader) {
    auto unavailable = fixture_sidecar("optional");
    unavailable.load = [](const auto&, const auto&, auto) {
        viewer::DebugSymbolLoadResult result;
        result.status = viewer::DebugSymbolLoadStatus::BackendUnavailable;
        result.diagnostic = "Optional SDK missing";
        return result;
    };
    op::OfflineDispatcher local{{.executor = serial, .reader = reader, .output = output,
        .readers = op::ReaderCatalog::create({}, unavailable).value()}};
    const op::OperationRequest<op::SymbolsLoad> request{.snapshot = snapshot, .input = {debug}};
    ASSERT_TRUE(dispatcher.run(request).value);
    const auto result = local.run(request);
    ASSERT_TRUE(result.error);
    EXPECT_EQ(result.error->code, op::ErrorCode::ProviderUnavailable);
    EXPECT_EQ(result.error->provider, "symbols.optional");
    EXPECT_EQ(result.error->message, "Optional SDK missing");
    EXPECT_EQ(result.snapshot, snapshot->id());
    EXPECT_FALSE(result.value);
    const auto discovery = local.run(op::OperationRequest<op::SymbolsDiscover>{.snapshot = snapshot}, image);
    ASSERT_TRUE(discovery.value);
    EXPECT_TRUE(discovery.value->files.empty());
}

TEST_F(DispatchFixture, ConcurrentCatalogsIsolateImageAndSidecarReaders) {
    FixtureBytes bytes(snapshot->raw_bytes());
    const auto run = [&bytes](const std::string& name) {
        exec::SerialExecutor executor;
        storage::NativeOutputStore store;
        op::OfflineDispatcher local{{.executor = executor, .reader = bytes, .output = store,
            .readers = op::ReaderCatalog::create({fixture_image("image." + name)},
                                                  fixture_sidecar(name)).value()}};
        auto opened = local.run(fixture_request()).value.value().snapshot;
        auto loaded = local.run(op::OperationRequest<op::SymbolsLoad>{
            .snapshot = opened, .input = {"same.sym"}}).value.value().snapshot;
        auto page = local.run(op::OperationRequest<op::SymbolsList>{
            .snapshot = loaded, .input = {.filter = "catalog_only_"}}).value.value();
        return std::tuple{opened, loaded, page};
    };
    auto pending = std::async(std::launch::async, run, "catalog_only_alpha");
    const auto [second, beta, right] = run("catalog_only_beta");
    const auto [first, alpha, left] = pending.get();
    EXPECT_EQ(first->id().image_sha256, second->id().image_sha256);
    EXPECT_NE(first->id(), second->id());
    EXPECT_NE(alpha->id(), beta->id());
    EXPECT_EQ(alpha->image_reader(), first->image_reader());
    ASSERT_EQ(left.entries.size(), 1u);
    ASSERT_EQ(right.entries.size(), 1u);
    EXPECT_EQ(left.entries.front().name, "catalog_only_alpha");
    EXPECT_EQ(right.entries.front().name, "catalog_only_beta");
}

TEST_F(DispatchFixture, SerialAndThreadedWorkflowPublishIdenticalMixedResults) {
    const auto original = snapshot->id();
    auto loaded = dispatcher.run(op::OperationRequest<op::SymbolsLoad>{
        .request_id = "symbols", .snapshot = snapshot, .input = {debug}});
    ASSERT_TRUE(loaded.value) << loaded.error->message;
    ASSERT_EQ(loaded.value->files.size(), 1u);
    EXPECT_EQ(loaded.value->files.front().path, debug);
    EXPECT_EQ(loaded.value->files.front().identity, op::SymbolIdentity::Verified);
    EXPECT_EQ(loaded.snapshot, loaded.value->snapshot->id());
    EXPECT_NE(loaded.snapshot.symbols_sha256, original.symbols_sha256);
    EXPECT_EQ(snapshot->id(), original);
    snapshot = loaded.value->snapshot;

    const auto listing = dispatcher.run(op::OperationRequest<op::FunctionList>{
        .snapshot = snapshot, .input = {.filter = "first", .limit = 1}});
    ASSERT_TRUE(listing.value);
    ASSERT_EQ(listing.value->entries.size(), 1u);
    const auto resolved = dispatcher.run(op::OperationRequest<op::FunctionResolve>{
        .snapshot = snapshot, .input = op::NameSelector{"first"}});
    ASSERT_TRUE(resolved.value);
    const auto va = resolved.value->entry_va();
    auto offset = dispatcher.run(op::OperationRequest<op::AddressConvert>{
        .snapshot = snapshot, .input = {.value = va}});
    ASSERT_TRUE(offset.value);
    EXPECT_EQ(*offset.value, resolved.value->extent.file_offset);
    const auto decoded = dispatcher.run(op::OperationRequest<op::FunctionDisassemble>{
        .snapshot = snapshot, .input = op::NameSelector{"first"}});
    ASSERT_TRUE(decoded.value);
    ASSERT_FALSE(decoded.value->instructions.empty());
    EXPECT_EQ(decoded.value->instructions.front().address, va);

    exec::ThreadPoolExecutor pool({.slots = 2});
    op::OfflineDispatcher threaded({pool, reader, output});
    exec::BatchRequest batch{.request_id = "work", .snapshot = snapshot,
        .input = {op::NameSelector{"first"}, op::NameSelector{"no_such_function"},
                  op::NameSelector{"second"}, op::AddressSelector{.value = va}}};
    batch.options.force_reanalyze = false;
    const auto reference = dispatcher.run(batch);
    ASSERT_TRUE(reference.value);
    ASSERT_EQ(reference.status, op::OutcomeStatus::Partial);
    const auto parallel = threaded.run(batch);
    ASSERT_TRUE(parallel.value);
    ASSERT_TRUE(parallel.value->has_ordered_outcomes(4));
    EXPECT_EQ(parallel.value->unique_work_items, 2u);
    EXPECT_EQ(parallel.value->items[3].same_as_ordinal, 0u);
    ASSERT_TRUE(parallel.value->items[1].error);
    EXPECT_EQ(parallel.value->items[1].error->code, op::ErrorCode::SelectorNotFound);
    ASSERT_TRUE(parallel.value->items[0].unit);
    ASSERT_TRUE(parallel.value->items[2].unit);
    const auto single = dispatcher.run(op::OperationRequest<op::FunctionDecompile>{
        .snapshot = snapshot, .input = batch.input.front()});
    ASSERT_TRUE(single.value);
    EXPECT_EQ(single.value->provider.options_sha256, parallel.value->provider.options_sha256);
    EXPECT_EQ(single.value->unit.lines.size(), parallel.value->items[0].unit->lines.size());

    peelf_test::ScopedTempDir temp("dispatch");
    const auto file = temp.path() / "batch.json";
    const auto saved = threaded.run(op::OperationRequest<op::ResultExport>{
        .request_id = "export", .snapshot = snapshot, .input = {"result:work", file, "json"}}, parallel);
    ASSERT_TRUE(saved.value) << saved.error->message;
    const auto expected = op::serialize_result(reference);
    ASSERT_TRUE(expected);
    EXPECT_EQ(contents_of(file), *expected);
    EXPECT_EQ(saved.value->sha256, peelf::sha256_hex(*expected));
    EXPECT_GE(pool.usage().peak_running_slots, 1u);
}

TEST_F(DispatchFixture, FailedSymbolLoadCannotReplaceASnapshotOrSilentlyFallback) {
    const auto id = snapshot->id();
    const auto mismatch = dispatcher.run(op::OperationRequest<op::SymbolsLoad>{
        .snapshot = snapshot, .input = {debug, matrix / "elf-linux-x86-32-le-callgraph.debug"}});
    ASSERT_TRUE(mismatch.error);
    EXPECT_EQ(mismatch.error->code, op::ErrorCode::SymbolsIdentityMismatch);
    EXPECT_FALSE(mismatch.value);
    EXPECT_EQ(mismatch.snapshot, id);
    EXPECT_TRUE(snapshot->loaded_debug_files().empty());
    op::OperationRequest<op::SymbolsDiscover> discover{.snapshot = snapshot};
    discover.options.search = op::SearchPolicy::Disabled;
    EXPECT_EQ(dispatcher.run(discover, image).value.value().snapshot, snapshot);
    peelf_test::ScopedTempDir empty("empty_symbols");
    discover.options = {.search = op::SearchPolicy::ListedDirectories, .directories = {empty.path()}};
    const auto absent = dispatcher.run(discover, image);
    ASSERT_TRUE(absent.value);
    EXPECT_TRUE(absent.value->files.empty());
    EXPECT_EQ(absent.snapshot, id);
    const auto verified = dispatcher.run(op::OperationRequest<op::SymbolsVerify>{
        .snapshot = snapshot, .input = debug});
    ASSERT_TRUE(verified.value);
    EXPECT_EQ(verified.value->symbols_added, 0u);
    EXPECT_EQ(verified.snapshot, id);
}

TEST_F(DispatchFixture, ListsAndConvertsFromTheSelectedSlice) {
    const auto selected = dispatcher.run(op::OperationRequest<op::ImageSelectSlice>{.snapshot = snapshot});
    ASSERT_TRUE(selected.value);
    const auto frozen = selected.value->snapshot;
    const auto page = dispatcher.run(op::OperationRequest<op::SymbolsList>{
        .snapshot = frozen, .input = {.filter = "first", .limit = 0}});
    ASSERT_TRUE(page.value);
    EXPECT_GT(page.value->total, 0u);
    EXPECT_TRUE(page.value->entries.empty());
    const auto va = frozen->image().entry_point();
    const auto offset = frozen->image().virtual_address_to_file_offset(va);
    ASSERT_TRUE(offset);
    const auto range = dispatcher.run(op::OperationRequest<op::RangeDisassemble>{
        .snapshot = frozen, .input = {.space = op::AddressSpace::FileOffset,
                                     .start = *offset, .until = op::InstructionCount{1}}});
    ASSERT_TRUE(range.value);
    ASSERT_EQ(range.value->instructions.size(), 1u);
    EXPECT_EQ(range.value->instructions.front().address, va);
    const auto bad = dispatcher.run(op::OperationRequest<op::AddressConvert>{
        .snapshot = frozen, .input = {.from = op::AddressSpace::FileOffset, .value = UINT64_MAX}});
    ASSERT_TRUE(bad.error);
    EXPECT_EQ(bad.error->code, op::ErrorCode::AddressUnmapped);
}

TEST_F(DispatchFixture, InjectedBindingIsIdenticalForConfigurationAndExecution) {
    class TestDecompiler final : public viewer::IDecompiler {
      public:
        viewer::DecompiledUnit decompile(const viewer::DecompileRequest& input, std::stop_token) const override {
            return {.status = viewer::DecompileStatus::Ready, .provider = "test",
                    .lines = {{.address = input.address, .text = "result"}}};
        }
    } provider;
    op::DecompileBinding binding{.info = {"test", "42", op::ProviderState::Usable, {}},
                                 .implementation = &provider, .settings = {{"mode", "fast"}}};
    op::OfflineDispatcher custom({serial, reader, output, binding});
    const auto providers = custom.run(op::OperationRequest<op::DecompilerList>{.snapshot = snapshot});
    ASSERT_TRUE(providers.value);
    ASSERT_EQ(providers.value->size(), 2u);
    EXPECT_EQ(providers.value->back().id, "test");
    const op::DecompileOptions options{.provider = "test", .settings = binding.settings};
    const auto configured = custom.run(op::OperationRequest<op::DecompilerConfigure>{
        .snapshot = snapshot, .input = options});
    ASSERT_TRUE(configured.value);
    const auto batch = custom.run(exec::BatchRequest{.snapshot = snapshot,
        .input = {op::NameSelector{"first"}}, .options = options});
    ASSERT_TRUE(batch.value);
    ASSERT_EQ(batch.status, op::OutcomeStatus::Complete);
    EXPECT_EQ(batch.value->provider.options_sha256, configured.value->options_sha256);
    ASSERT_EQ(batch.value->items.size(), 1u);
    ASSERT_TRUE(batch.value->items[0].unit);
    EXPECT_EQ(batch.value->items[0].unit->provider, "test");
}

TEST_F(DispatchFixture, ProviderSelectionCancellationAndLimitsReachTheExecutor) {
    exec::BatchRequest batch{.request_id = "work", .snapshot = snapshot,
        .input = {op::NameSelector{"first"}, op::NameSelector{"first"}}};
    batch.options.provider = "missing";
    const auto missing = dispatcher.run(batch);
    ASSERT_TRUE(missing.error);
    EXPECT_EQ(missing.error->code, op::ErrorCode::ProviderUnavailable);
    batch.options.provider.clear();
    std::stop_source cancelled;
    cancelled.request_stop();
    const auto stopped = dispatcher.run(batch, {.cancel = cancelled.get_token()});
    EXPECT_EQ(stopped.status, op::OutcomeStatus::Cancelled);
    ASSERT_TRUE(stopped.value);
    EXPECT_TRUE(stopped.value->has_ordered_outcomes(batch.input.size()));
    const auto mixed = dispatcher.run(batch, {.cancel_items = {cancelled.get_token(), {}}});
    ASSERT_TRUE(mixed.value);
    ASSERT_EQ(mixed.value->items.size(), 2u);
    EXPECT_EQ(mixed.value->items.front().status, op::OutcomeStatus::Cancelled);
    EXPECT_TRUE(mixed.value->items.back().unit);
    batch.options.force_reanalyze = true;
    const auto forced = dispatcher.run(batch);
    ASSERT_TRUE(forced.value);
    EXPECT_EQ(forced.value->unique_work_items, 2u);
    batch.limits.unique_functions = 1;
    const auto limited = dispatcher.run(batch);
    ASSERT_TRUE(limited.value);
    ASSERT_TRUE(limited.value->items.back().error);
    EXPECT_EQ(limited.value->items.back().error->code, op::ErrorCode::LimitExceeded);
}
} // namespace
