#include <fstream>
#include <future>
#include <gtest/gtest.h>
#include <peelf/analysis/comparison/binary_diff.hpp>
#include <peelf/analysis/dissection/binary_dissection.hpp>
#include <peelf/analysis/signatures/signatures.hpp>
#include <peelf/application/operations/batch.hpp>
#include <peelf/application/sessions/binary_model.hpp>
#include <peelf/editing/patches/patch_bundle.hpp>
#include <peelf/foundation/sha256.hpp>
#include <peelf/lua/scripting.hpp>
#include <peelf/storage/bytes.hpp>
#include <peelf/storage/output.hpp>
#include <peelf/storage/workspace.hpp>
#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace {
namespace fs = std::filesystem;
using namespace peelf::storage;

TEST(StoragePaths, UnicodePathRoundTrips) {
    auto ws = NativeWorkspaceFactory{}.create();
    ASSERT_TRUE(ws);
    const fs::path path = ws->folder() / u8"日本-Übung.bin";
    auto text = native_path_to_utf8(path);
    ASSERT_TRUE(text);
    EXPECT_EQ(native_path_from_utf8(*text).value(), path);
    ASSERT_TRUE(save_file(path, "content", report_output));
    auto file = load_file(path, text_limit);
    ASSERT_TRUE(file);
    EXPECT_EQ(file->text(), "content");
}
TEST(StoragePaths, DecodesOnlyTheProvidedUtf8SliceAndUsesGenericSeparators) {
    std::string text = "bin/input-tail";
    auto path = native_path_from_utf8(std::string_view{text}.substr(0, 9));
    ASSERT_TRUE(path);
    EXPECT_EQ(path->generic_string(), "bin/input");
    EXPECT_EQ(native_path_from_utf8({}).error().code, StorageErrc::empty_path);
    EXPECT_EQ(native_path_from_utf8(std::string_view{"x\0y", 3}).error().code,
              StorageErrc::embedded_nul);
    EXPECT_EQ(native_path_from_utf8("\xc0\xaf").error().code, StorageErrc::invalid_utf8);
    EXPECT_EQ(native_path_from_utf8("\xed\xa0\x80").error().code, StorageErrc::invalid_utf8);
#ifdef _WIN32
    const fs::path raw{std::wstring(1, static_cast<wchar_t>(0xd800))};
    EXPECT_EQ(path_label(raw).text, "\\uD800");
#else
    const fs::path raw{"caf\xe9"};
    EXPECT_EQ(path_label(raw).text, "caf\\xE9");
#endif
    EXPECT_FALSE(native_path_to_utf8(raw));
    auto record = record_path(raw);
    EXPECT_EQ(restore_path(record).value(), raw);
    record.flavor = record.flavor == peelf::PathFlavor::Windows ? peelf::PathFlavor::Posix
                                                                : peelf::PathFlavor::Windows;
    EXPECT_EQ(restore_path(record).error().code, StorageErrc::foreign_path);
}
TEST(StorageReader, EmptyMissingBoundedAndCancelled) {
    auto ws = NativeWorkspaceFactory{}.create();
    ASSERT_TRUE(ws);
    auto ref = ws->source("data");
    ASSERT_TRUE(ref);
    NativeByteReader reader;
    EXPECT_EQ(reader.open(*ref, text_limit).error().code, StorageErrc::not_found);
    ASSERT_TRUE(save_file(ref->path(), "", report_output));
    auto empty = reader.open(*ref, ReadPolicy{0});
    ASSERT_TRUE(empty);
    EXPECT_TRUE((*empty)->read({0, 0}, {}));
    EXPECT_EQ((*empty)->read({0, UINT64_MAX}, {}).error().code, StorageErrc::out_of_range);
    EXPECT_EQ((*empty)->revision().sha256, peelf::sha256_bytes(""));
    empty->reset();
    ASSERT_TRUE(save_file(ref->path(), "abc", report_output));
    EXPECT_EQ(reader.open(*ref, ReadPolicy{2}).error().code, StorageErrc::too_large);
    auto source = reader.open(*ref, ReadPolicy{3});
    ASSERT_TRUE(source);
    std::stop_source stop;
    stop.request_stop();
    EXPECT_EQ(reader.open(*ref, text_limit, stop.get_token()).error().code, StorageErrc::cancelled);
    EXPECT_EQ((*source)->read({0, 3}, stop.get_token()).error().code, StorageErrc::cancelled);
    EXPECT_EQ((*source)->read({1, UINT64_MAX}, {}).error().code, StorageErrc::out_of_range);
    EXPECT_TRUE((*source)->read({3, 0}, {}));
    ASSERT_TRUE((*source)->read({0, 3}, {}));
    EXPECT_EQ((*source)->revision().sha256, peelf::sha256_bytes("abc"));
    auto id = peelf::ArtifactId::parse("artifact:unknown");
    ASSERT_TRUE(id);
    EXPECT_EQ(reader.open(*id, text_limit).error().code, StorageErrc::unknown_artifact);
    EXPECT_FALSE(peelf::ArtifactId::parse("artifact:../host"));
}
TEST(StorageReader, LeaseSurvivesReplacementAndHolesStayMissing) {
    auto lease = ByteLease::adopt({1, 2, 3});
    auto sub = lease.slice({1, 2});
    ASSERT_TRUE(sub);
    auto moved = std::move(*sub);
    EXPECT_TRUE(sub->empty());
    EXPECT_EQ(moved.data(), lease.data() + 1);
    auto job = std::async(std::launch::deferred, [part = moved] { return part[1]; });
    lease = ByteLease{};
    moved = ByteLease{};
    EXPECT_EQ(job.get(), 3);
    RangeRead gap{{{{0, 1}, ByteLease::adopt({42})}, {{1, 1}, Hole{HoleReason::not_captured}}}};
    EXPECT_EQ(gap.complete().error().code, StorageErrc::incomplete);
    RangeRead joined{{{{10, 1}, ByteLease::adopt({65})}, {{11, 1}, ByteLease::adopt({66})}}};
    auto complete = joined.complete();
    ASSERT_TRUE(complete);
    EXPECT_EQ(complete->text(), "AB");
}
TEST(StorageReader, ConsumersRejectDirectoriesAndPipes) {
    auto ws = NativeWorkspaceFactory{}.create();
    ASSERT_TRUE(ws);
    auto script = ws->folder() / "script.lua";
    ASSERT_TRUE(save_file(script, "print(1)", report_output));
    auto check = [&](const fs::path& path) {
        auto src = NativeSource::local(path);
        ASSERT_TRUE(src);
        EXPECT_EQ(NativeByteReader{}.open(*src, image_limit).error().code,
                  StorageErrc::not_a_regular_file);
        EXPECT_FALSE(peelf::load_ips_patch_file(path));
        EXPECT_FALSE(peelf::load_signature_rules_file(path));
        EXPECT_FALSE(peelf::compare_binary_files(path, path));
        EXPECT_FALSE(viewer::BinaryDissectionSession::open(path));
        viewer::BinaryModel model;
        EXPECT_FALSE(model.load_file(native_path_to_utf8(path).value()));
        viewer::HeadlessScriptCliOptions options;
        options.binary_path = path;
        options.script_path = script;
        EXPECT_FALSE(viewer::run_headless_script(options, peelf::execute_lua_script));
    };
    check(ws->folder());
#ifndef _WIN32
    const auto pipe = ws->folder() / "fifo";
    ASSERT_EQ(::mkfifo(pipe.c_str(), 0600), 0);
    check(pipe);
#endif
}
TEST(StorageReader, EditorUsesOneRevisionAcrossPages) {
    auto ws = NativeWorkspaceFactory{}.create();
    ASSERT_TRUE(ws);
    auto input = ws->folder() / "original";
    auto output = ws->folder() / "saved";
    std::string data(10000, 'a');
    ASSERT_TRUE(save_file(input, data, report_output));
    auto editor = peelf::PagedBinaryImage::open(input);
    ASSERT_TRUE(editor);
    const std::array<std::uint8_t, 1> patch{'p'};
    ASSERT_TRUE(editor->apply_patch(0, patch, "first byte"));
    ASSERT_TRUE(save_file(input, std::string(10000, 'b'), report_output));
    ASSERT_TRUE(editor->save_as(output, false));
    auto saved = load_file(output, text_limit);
    ASSERT_TRUE(saved);
    data[0] = 'p';
    EXPECT_EQ(saved->text(), data);
}
TEST(StorageWorkspace, RejectsEscapesAndLimitsToolOutput) {
    auto ws = NativeWorkspaceFactory{}.create();
    ASSERT_TRUE(ws);
    for (auto leaf : {"", ".", "..", "a/b", "a\\b", "c:foo"})
        EXPECT_FALSE(ws->child(leaf));
    auto root = ApprovedRoot::approve(ws->folder());
    ASSERT_TRUE(root);
    EXPECT_FALSE(NativeSource::within(*root, "../other"));
    ASSERT_TRUE(save_file(ws->folder() / "result", "abcd", report_output));
    EXPECT_EQ(ws->read("result", ReadPolicy{3}).error().code, StorageErrc::too_large);
    const auto path = ws->folder();
    ASSERT_TRUE(std::move(*ws).close());
    EXPECT_FALSE(fs::exists(path));
}
TEST(StorageOutput, PublishDiscardCompeteAndCancel) {
    auto ws = NativeWorkspaceFactory{}.create();
    ASSERT_TRUE(ws);
    const auto path = ws->folder() / "output";
    auto ref = NativeSource::local(path);
    ASSERT_TRUE(ref);
    NativeOutputStore store;
    constexpr OutputPolicy create{Publish::create_new, Durability::durable, Parents::must_exist};
    const std::array<std::uint8_t, 3> bytes{'n', 'e', 'w'};
    auto first = store.stage(*ref, create);
    ASSERT_TRUE(first);
    ASSERT_TRUE(first->write(bytes, {}));
    auto ready = std::move(*first).prepare({});
    ASSERT_TRUE(ready);
    EXPECT_FALSE(fs::exists(path));
    ASSERT_TRUE(save_file(path, "previous", create));
    EXPECT_EQ(std::move(*ready).commit({}).error().code, StorageErrc::already_exists);
    auto second = store.stage(*ref, project_output);
    ASSERT_TRUE(second);
    ASSERT_TRUE(second->write(bytes, {}));
    auto cancelled = std::move(*second).prepare({});
    ASSERT_TRUE(cancelled);
    std::stop_source stop;
    stop.request_stop();
    EXPECT_EQ(std::move(*cancelled).commit(stop.get_token()).error().code, StorageErrc::cancelled);
    auto third = store.stage(*ref, project_output);
    ASSERT_TRUE(third);
    ASSERT_TRUE(std::move(*third).discard());
    EXPECT_FALSE(third->write(bytes, {}));
    auto prior = load_file(path, text_limit);
    ASSERT_TRUE(prior);
    EXPECT_EQ(prior->text(), "previous");
    auto receipt = save_file(store, *ref, project_output, bytes, {});
    ASSERT_TRUE(receipt);
    EXPECT_TRUE(receipt->replaced);
    EXPECT_EQ(receipt->bytes, 3u);
    EXPECT_TRUE(receipt->achieved == Durability::durable || receipt->folder_sync);
    EXPECT_EQ(std::distance(fs::directory_iterator(ws->folder()), fs::directory_iterator{}), 1);
}
#ifndef _WIN32
TEST(StorageOutput, PreservesSymlinkAndRestrictsRoot) {
    auto ws = NativeWorkspaceFactory{}.create();
    ASSERT_TRUE(ws);
    const auto target = ws->folder() / std::string(240, 'x');
    const auto sub = ws->folder() / "sub";
    ASSERT_TRUE(fs::create_directory(sub));
    ASSERT_TRUE(save_file(target, "before", report_output));
    auto link = sub / "alias";
    fs::create_symlink(target, link);
    auto root = ApprovedRoot::approve(sub);
    ASSERT_TRUE(root);
    auto src = NativeSource::within(*root, "alias");
    ASSERT_TRUE(src);
    EXPECT_EQ(NativeByteReader{}.open(*src, text_limit).error().code,
              StorageErrc::outside_authority);
    ASSERT_TRUE(save_file(link, "after", project_output));
    EXPECT_TRUE(fs::is_symlink(link));
    auto file = load_file(target, text_limit);
    ASSERT_TRUE(file);
    EXPECT_EQ(file->text(), "after");
}
#endif

class MemorySource final : public IByteSource {
  public:
    explicit MemorySource(ByteLease lease) : lease_(std::move(lease)) {}
    SourceRevision revision() const noexcept override {
        return {lease_.size(), peelf::sha256_bytes(lease_.bytes())};
    }
    StorageResult<RangeRead> read(ByteRange range, std::stop_token stop) const override {
        if (stop.stop_requested())
            return std::unexpected(StorageError{StorageErrc::cancelled});
        auto part = lease_.slice(range);
        if (!part)
            return std::unexpected(part.error());
        return RangeRead{{Segment{range, std::move(*part)}}};
    }

  private:
    ByteLease lease_;
};
class MemoryReader final : public IByteReader {
  public:
    StorageResult<std::unique_ptr<IByteSource>> open(const SourceRef& ref, ReadPolicy policy,
                                                     std::stop_token stop) const override {
        if (stop.stop_requested())
            return std::unexpected(StorageError{StorageErrc::cancelled});
        auto id = std::get_if<peelf::ArtifactId>(&ref);
        if (!id || id->text() != "artifact:fixture")
            return std::unexpected(StorageError{StorageErrc::unknown_artifact});
        if (policy.max_bytes() < 3)
            return std::unexpected(StorageError{StorageErrc::too_large});
        return std::make_unique<MemorySource>(ByteLease::adopt({1, 2, 3}));
    }
};

TEST(StorageReader, ArtifactHasNoHostFallback) {
    const auto id = peelf::ArtifactId::parse("artifact:fixture").value();
    MemoryReader reader;
    EXPECT_EQ(read_file(reader, id, ReadPolicy{2}, {}).error().code, StorageErrc::too_large);
    auto bytes = read_file(reader, id, ReadPolicy{3}, {});
    ASSERT_TRUE(bytes);
    EXPECT_EQ((*bytes)[2], 3);
    EXPECT_EQ(read_file(NativeByteReader{}, id, text_limit, {}).error().code,
              StorageErrc::unknown_artifact);
}

struct MemoryFile {
    std::string contents = "previous";
    std::optional<StorageErrc> fault;
    bool fail_cleanup = false;
    bool discarded = false;
    std::stop_source stop;
};
class MemoryTransaction final : public IOutputTransaction {
  public:
    explicit MemoryTransaction(std::shared_ptr<MemoryFile> file) : file_(std::move(file)) {}
    StorageResult<void> write(std::span<const std::uint8_t> bytes, std::stop_token) override {
        for (auto byte : bytes) {
            staged_ += static_cast<char>(byte);
            if (file_->fault == StorageErrc::write_failed)
                return std::unexpected(StorageError{StorageErrc::write_failed});
        }
        return {};
    }
    StorageResult<void> prepare() override {
        if (file_->fault == StorageErrc::flush_failed)
            return std::unexpected(StorageError{StorageErrc::flush_failed});
        return {};
    }
    StorageResult<CommitReceipt> publish() override {
        file_->stop.request_stop(); // too late to cancel
        if (file_->fault == StorageErrc::replace_failed)
            return std::unexpected(StorageError{StorageErrc::replace_failed});
        file_->contents = staged_;
        return CommitReceipt{true,
                             staged_.size(),
                             Durability::visible,
                             std::make_error_code(std::errc::io_error),
                             {}};
    }
    StorageResult<void> discard() override {
        file_->discarded = true;
        if (file_->fail_cleanup)
            return std::unexpected(StorageError{StorageErrc::write_failed, {}, "temp"});
        return {};
    }

  private:
    std::shared_ptr<MemoryFile> file_;
    std::string staged_;
};
class MemoryStore final : public IOutputStore {
  public:
    std::shared_ptr<MemoryFile> file = std::make_shared<MemoryFile>();
    StorageResult<StagedOutput> stage(const NativeSource&, OutputPolicy) const override {
        return StagedOutput{std::make_unique<MemoryTransaction>(file)};
    }
};
TEST(StorageOutput, FailedStagesCannotPublishOrHideCleanupFailure) {
    const auto ref = NativeSource::local("memory").value();
    const std::array<std::uint8_t, 3> bytes{'a', 'b', 'c'};
    for (auto error :
         {StorageErrc::write_failed, StorageErrc::flush_failed, StorageErrc::replace_failed}) {
        MemoryStore store;
        store.file->fault = error;
        store.file->fail_cleanup = true;
        auto result = save_file(store, ref, project_output, bytes, {});
        ASSERT_FALSE(result);
        EXPECT_EQ(result.error().code, error);
        EXPECT_EQ(result.error().residue, std::vector<std::string>{"temp"});
        EXPECT_EQ(store.file->contents, "previous");
        EXPECT_TRUE(store.file->discarded);
    }
    MemoryStore store;
    auto writer = store.stage(ref, project_output);
    ASSERT_TRUE(writer);
    store.file->fault = StorageErrc::write_failed;
    EXPECT_FALSE(writer->write(bytes, {}));
    EXPECT_EQ(std::move(*writer).prepare({}).error().code, StorageErrc::stage_closed);
    store.file->fault.reset();
    auto receipt = save_file(store, ref, project_output, bytes, store.file->stop.get_token());
    ASSERT_TRUE(receipt);
    EXPECT_EQ(store.file->contents, "abc");
    EXPECT_TRUE(store.file->stop.stop_requested());
    EXPECT_EQ(receipt->achieved, Durability::visible);
    EXPECT_TRUE(receipt->folder_sync);
}

#ifndef _WIN32
TEST(StorageReader, DetectsTruncationBetweenOpenAndRead) {
    auto ws = NativeWorkspaceFactory{}.create();
    ASSERT_TRUE(ws);
    auto ref = ws->source("data");
    ASSERT_TRUE(ref);
    ASSERT_TRUE(save_file(ref->path(), "before", report_output));
    auto source = NativeByteReader{}.open(*ref, text_limit);
    ASSERT_TRUE(source);
    fs::resize_file(ref->path(), 2);
    EXPECT_EQ((*source)->read({0, 2}, {}).error().code, StorageErrc::source_changed);
}
#else
TEST(StorageOutput, LockedWindowsDestinationStaysIntact) {
    auto ws = NativeWorkspaceFactory{}.create();
    ASSERT_TRUE(ws);
    const auto path = ws->folder() / "locked";
    ASSERT_TRUE(save_file(path, "previous", report_output));
    {
        std::ifstream locked(path, std::ios::binary);
        ASSERT_TRUE(locked);
        EXPECT_FALSE(save_file(path, "replacement", report_output));
    }
    auto file = load_file(path, text_limit);
    ASSERT_TRUE(file);
    EXPECT_EQ(file->text(), "previous");
}
#endif

} // namespace
