// Symbol servers: names, cache, identity checks and the debug files that Linux servers send.

#include "../debug_elf_builder.hpp"
#include "../pdb_builder.hpp"
#include "../test_temp_dir.hpp"

#include <peelf/application/operations/symbol_download.hpp>
#include <peelf/application/sessions/binary_model.hpp>
#include <peelf/storage/bytes.hpp>
#include <peelf/storage/output.hpp>
#include <peelf/symbols/discovery/debug_symbols.hpp>
#include <peelf/symbols/discovery/module_symbols.hpp>
#include <peelf/symbols/dwarf/dwarf.hpp>
#include <peelf/symbols/servers/symbol_server.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace {

using namespace peelf;
using peelf_test::Bytes;
using peelf_test::ElfSectionSpec;
using peelf_test::make_debug_elf;
using peelf_test::put;
using peelf_test::put_text;

constexpr std::string_view kMicrosoft = "https://ms.test/symbols";
constexpr std::string_view kDebuginfod = "https://elf.test";

[[nodiscard]] std::string text_of(const Bytes& bytes) { return {bytes.begin(), bytes.end()}; }

/// Answers from memory and counts what was asked.
class FakeServer final : public IDownloader {
  public:
    std::map<std::string, DownloadResult> answers;

    [[nodiscard]] DownloadResult get(const DownloadRequest& request,
                                     std::stop_token stop) const override {
        const std::scoped_lock lock(mutex_);
        asked_.push_back(request.url);
        if (stop.stop_requested()) {
            return {.problem = "Cancelled", .cancelled = true};
        }
        const auto found = answers.find(request.url);
        return found == answers.end() ? DownloadResult{.status = 404} : found->second;
    }
    [[nodiscard]] std::vector<std::string> asked() const {
        const std::scoped_lock lock(mutex_);
        return asked_;
    }

  private:
    mutable std::mutex mutex_;
    mutable std::vector<std::string> asked_;
};

constexpr std::array<std::uint8_t, 16> kGuid{0x78, 0x56, 0x34, 0x12, 0xbc, 0x9a, 0xf0, 0xde,
                                             0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
constexpr std::string_view kPdbUrl =
    "https://ms.test/symbols/demo.pdb/123456789ABCDEF001020304050607082A/demo.pdb";

[[nodiscard]] Bytes make_pdb(const std::array<std::uint8_t, 16>& guid, std::uint32_t age) {
    using namespace peelf_test::pdb;
    Msf7Builder msf(512u);
    ByteWriter headers{};
    headers.bytes(make_image_section_header(".text", 0x2000u, 0x1000u));
    const auto header_stream = msf.add_stream(headers.take());
    ByteWriter symbols{};
    symbols.bytes(make_pub32_sym(0x02u, 1u, 0x20u, "FirstFunction"));
    symbols.bytes(make_pub32_sym(0x02u, 1u, 0x80u, "SecondFunction"));
    const auto symbol_stream = msf.add_stream(symbols.take());
    msf.set_stream(1u, make_pdb_info_stream(guid, age));
    msf.set_stream(2u, make_tpi_stream({}));
    msf.set_stream(3u, make_dbi_stream(age, static_cast<std::uint16_t>(symbol_stream), {},
                                       static_cast<std::uint16_t>(header_stream)));
    return msf.build(false);
}

[[nodiscard]] ImageIdentity pdb_module() {
    ImageIdentity module;
    module.format = Format::PE;
    module.codeview_guid_hex = "78563412bc9af0de0102030405060708";
    module.codeview_age = 0x2a;
    module.codeview_pdb_name = "demo.pdb";
    return module;
}

const Bytes kBuildId{0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89};
constexpr std::string_view kBuildIdText = "abcdef0123456789";
const Bytes kSharedId{0x99, 0x88, 0x77, 0x66};
constexpr std::string_view kSharedIdText = "99887766";

[[nodiscard]] ImageIdentity elf_module() {
    ImageIdentity module;
    module.format = Format::ELF;
    module.elf_build_id_hex = kBuildIdText;
    return module;
}

[[nodiscard]] std::string debuginfod_url(std::string_view id) {
    return std::string(kDebuginfod) + "/buildid/" + std::string(id) + "/debuginfo";
}

[[nodiscard]] Bytes read_all(const std::filesystem::path& path) {
    const auto file = storage::load_file(path, storage::image_limit);
    return file ? Bytes(file->begin(), file->end()) : Bytes{};
}

class SymbolStoreTest : public testing::Test {
  protected:
    peelf_test::ScopedTempDir folder_{"symbol_store"};
    std::shared_ptr<FakeServer> server_ = std::make_shared<FakeServer>();
    SymbolServerSettings settings_{
        .servers = {{SymbolServerKind::Microsoft, std::string(kMicrosoft)},
                    {SymbolServerKind::Debuginfod, std::string(kDebuginfod)}},
        .cache = folder_.path() / "cache"};

    [[nodiscard]] SymbolStore store() const { return SymbolStore(settings_, server_); }
};

// Compressed sections. Stored blocks are valid zlib and zstd data without a compressor.

[[nodiscard]] Bytes compression_header(std::uint32_t type, std::uint64_t size) {
    Bytes out;
    put(out, type);
    put<std::uint32_t>(out, 0);
    put(out, size);
    put<std::uint64_t>(out, 1);
    return out;
}

[[nodiscard]] Bytes zlib_section(const Bytes& data) {
    Bytes out = compression_header(1, data.size());
    out.insert(out.end(), {0x78, 0x01, 0x01});
    put(out, static_cast<std::uint16_t>(data.size()));
    put(out, static_cast<std::uint16_t>(~data.size()));
    out.insert(out.end(), data.begin(), data.end());
    std::uint32_t a = 1;
    std::uint32_t b = 0;
    for (const auto byte : data) {
        a = (a + byte) % 65521u;
        b = (b + a) % 65521u;
    }
    for (const std::uint32_t part : {b >> 8u, b, a >> 8u, a}) {
        out.push_back(static_cast<std::uint8_t>(part));
    }
    return out;
}

[[nodiscard]] Bytes zstd_section(const Bytes& data) {
    Bytes out = compression_header(2, data.size());
    out.insert(out.end(), {0x28, 0xb5, 0x2f, 0xfd, 0xa0});
    put(out, static_cast<std::uint32_t>(data.size()));
    const auto block = static_cast<std::uint32_t>(data.size() << 3u | 1u);
    out.insert(out.end(), {static_cast<std::uint8_t>(block), static_cast<std::uint8_t>(block >> 8u),
                           static_cast<std::uint8_t>(block >> 16u)});
    out.insert(out.end(), data.begin(), data.end());
    return out;
}

[[nodiscard]] Bytes debug_info_unit(const Bytes& entries) {
    Bytes unit;
    put(unit, static_cast<std::uint32_t>(entries.size() + 7u));
    put<std::uint16_t>(unit, 4);
    put<std::uint32_t>(unit, 0);
    put<std::uint8_t>(unit, 8);
    unit.insert(unit.end(), entries.begin(), entries.end());
    return unit;
}

/// One function, whose name and return type are in the file that dwz shares between programs.
[[nodiscard]] std::vector<ElfSectionSpec> function_with_shared_type() {
    Bytes link;
    put_text(link, "/anywhere/on/the/build/machine");
    link.insert(link.end(), kSharedId.begin(), kSharedId.end());
    Bytes entries{1};
    put_text(entries, "demo.c");
    entries.push_back(2);
    put<std::uint32_t>(entries, 12); // name, in the shared strings
    put<std::uint64_t>(entries, peelf_test::kDebugElfCode);
    put<std::uint32_t>(entries, 0x20);
    put<std::uint32_t>(entries, 12); // type, in the shared entries
    entries.push_back(0);
    return {{.name = ".debug_abbrev",
             .data = {1,    0x11, 1,    0x03, 0x08, 0,    0,    2,    0x2e, 0, 0x03, 0xa1,
                      0x3e, 0x11, 0x01, 0x12, 0x06, 0x49, 0xa0, 0x3e, 0,    0, 0}},
            {.name = ".debug_info", .data = debug_info_unit(entries)},
            {.name = ".gnu_debugaltlink", .data = link}};
}

[[nodiscard]] Bytes shared_debug_file() {
    Bytes strings{0};
    put_text(strings, "shared_int");
    put_text(strings, "shared_name");
    Bytes entries{1, 2};
    put<std::uint32_t>(entries, 1);
    entries.insert(entries.end(), {4, 5, 0});
    return make_debug_elf({.build_id = kSharedId,
                           .sections = {{.name = ".debug_abbrev",
                                         .data = {1, 0x3c, 1, 0, 0, 2, 0x24, 0, 0x03, 0x0e, 0x0b,
                                                  0x0b, 0x3e, 0x0b, 0, 0, 0}},
                                        {.name = ".debug_info", .data = debug_info_unit(entries)},
                                        {.name = ".debug_str", .data = strings}}});
}

} // namespace

TEST(SymbolServerNames, FollowTheLayoutOfEachServer) {
    const auto pdb = symbol_file_key(pdb_module());
    ASSERT_TRUE(pdb);
    EXPECT_EQ(pdb->kind, SymbolServerKind::Microsoft);
    EXPECT_EQ(pdb->parts, (std::vector<std::string>{
                              "demo.pdb", "123456789ABCDEF001020304050607082A", "demo.pdb"}));

    const auto elf = symbol_file_key(elf_module());
    ASSERT_TRUE(elf);
    EXPECT_EQ(elf->kind, SymbolServerKind::Debuginfod);
    EXPECT_EQ(elf->parts,
              (std::vector<std::string>{"buildid", std::string(kBuildIdText), "debuginfo"}));

    EXPECT_FALSE(symbol_file_key(ImageIdentity{}));
}

TEST(SymbolServerNames, KeepOnlyTheFileNameThatALinkerRecorded) {
    EXPECT_EQ(recorded_pdb_name(R"(D:\a\_work\1\s\ntdll.pdb)"), "ntdll.pdb");
    EXPECT_EQ(recorded_pdb_name("/build/x/demo.pdb"), "demo.pdb");
    EXPECT_EQ(recorded_pdb_name("demo.pdb"), "demo.pdb");
    EXPECT_EQ(recorded_pdb_name(R"(C:\folder\)"), "");
}

TEST(SymbolServerNames, RejectRecordsThatAreNotPlainFileNames) {
    for (const std::string name :
         {"", ".", "..", ".hidden", "a/b.pdb", "a\\b.pdb", "C:evil.pdb", "a.pdb.", "a.pdb ", "NUL",
          "nul.pdb", "Com1.pdb", "LPT9", "com\xc2\xb9.pdb", "CON .pdb", "a\nb.pdb", "a*.pdb",
          "a\xff.pdb", "a?.pdb"}) {
        auto module = pdb_module();
        module.codeview_pdb_name = name;
        EXPECT_FALSE(symbol_file_key(module)) << name;
    }
    auto module = pdb_module();
    module.codeview_pdb_name = std::string(300, 'a');
    EXPECT_FALSE(symbol_file_key(module));
    for (const std::string name : {"common.pdb", "console.pdb", "wkernel32.pdb", "a b.pdb"}) {
        module.codeview_pdb_name = name;
        EXPECT_TRUE(symbol_file_key(module)) << name;
    }

    auto elf = elf_module();
    for (const std::string id : {"ab", "../../../../etc", "ABCDEF0123", "abcdef01/x"}) {
        elf.elf_build_id_hex = id;
        EXPECT_FALSE(symbol_file_key(elf)) << id;
    }
}

TEST(SymbolServerSettingsTest, ReadTheVariablesOfOtherDebuggers) {
    EXPECT_EQ(urls_in_nt_symbol_path(
                  R"(C:\mine;srv*C:\symbols*https://msdl.example/symbols/;cache*D:\c;srv*\\s\x)"),
              std::vector<std::string>{"https://msdl.example/symbols"});
    EXPECT_EQ(urls_in_debuginfod_list("https://a.example/ ima:enforcing\thttp://b.example:8002"),
              (std::vector<std::string>{"https://a.example", "http://b.example:8002"}));
    EXPECT_TRUE(urls_in_debuginfod_list("").empty());
}

TEST(SymbolServerSettingsTest, ParseServersFromTheCommandLine) {
    const auto microsoft = parse_symbol_server("microsoft=https://a.example/s/");
    ASSERT_TRUE(microsoft);
    EXPECT_EQ(*microsoft, (SymbolServer{SymbolServerKind::Microsoft, "https://a.example/s"}));
    EXPECT_TRUE(parse_symbol_server("debuginfod=http://localhost:8002"));
    for (const std::string_view text :
         {"https://a.example", "other=https://a.example", "microsoft=", "microsoft=file:///etc",
          "microsoft=https://", "microsoft=https://user:pw@a.example", "debuginfod=-o/tmp/x",
          "microsoft=https://a.example/a b"}) {
        EXPECT_FALSE(parse_symbol_server(text)) << text;
    }
}

TEST_F(SymbolStoreTest, DownloadsOnceAndThenUsesTheCache) {
    const auto pdb = make_pdb(kGuid, 0x2a);
    server_->answers[std::string(kPdbUrl)] = {.status = 200, .body = text_of(pdb)};

    const auto first = store().fetch(pdb_module());
    ASSERT_EQ(first.status, SymbolFetchStatus::Downloaded) << first.detail;
    EXPECT_EQ(first.source, kPdbUrl);
    EXPECT_EQ(first.path, settings_.cache / "microsoft" / "demo.pdb" /
                              "123456789ABCDEF001020304050607082A" / "demo.pdb");
    EXPECT_EQ(read_all(first.path), pdb);
    // Downloaded files must not be committed when the cache is inside a source tree.
    EXPECT_EQ(text_of(read_all(settings_.cache / "microsoft" / ".gitignore")), "*\n");

    const auto second = store().fetch(pdb_module());
    EXPECT_EQ(second.status, SymbolFetchStatus::Cached);
    EXPECT_EQ(second.path, first.path);
    EXPECT_EQ(server_->asked().size(), 1u);
}

TEST_F(SymbolStoreTest, KeepsNoFileThatBelongsToAnotherBuild) {
    settings_.servers.insert(settings_.servers.begin(),
                             {SymbolServerKind::Microsoft, "https://wrong.test"});
    const std::string wrong_url =
        "https://wrong.test" + std::string(kPdbUrl.substr(kMicrosoft.size()));
    for (const auto& body :
         {text_of(make_pdb(kGuid, 0x2b)), std::string("<html>sign in</html>"), std::string()}) {
        server_->answers[wrong_url] = {.status = 200, .body = body};
        const auto result = store().fetch(pdb_module());
        EXPECT_EQ(result.status, SymbolFetchStatus::Failed);
        EXPECT_NE(result.detail.find("does not belong"), std::string::npos) << result.detail;
        EXPECT_FALSE(std::filesystem::exists(settings_.cache));
    }
    server_->answers[std::string(kPdbUrl)] = {.status = 200,
                                              .body = text_of(make_pdb(kGuid, 0x2a))};
    EXPECT_EQ(store().fetch(pdb_module()).status, SymbolFetchStatus::Downloaded);
}

TEST_F(SymbolStoreTest, CancelledRequestsSkipServersAndCachedFiles) {
    std::stop_source stop;
    stop.request_stop();
    auto symbols = store();
    EXPECT_EQ(symbols.fetch(pdb_module(), {}, stop.get_token()).status,
              SymbolFetchStatus::Cancelled);
    EXPECT_TRUE(server_->asked().empty());

    server_->answers[std::string(kPdbUrl)] = {.status = 200,
                                              .body = text_of(make_pdb(kGuid, 0x2a))};
    ASSERT_EQ(symbols.fetch(pdb_module()).status, SymbolFetchStatus::Downloaded);
    EXPECT_EQ(symbols.fetch(pdb_module(), {}, stop.get_token()).status,
              SymbolFetchStatus::Cancelled);
}

TEST_F(SymbolStoreTest, EnforcesTheDownloadLimitEvenForACustomReader) {
    const auto pdb = make_pdb(kGuid, 0x2a);
    server_->answers[std::string(kPdbUrl)] = {.status = 200, .body = text_of(pdb)};
    settings_.max_file_bytes = pdb.size() - 1;
    EXPECT_EQ(store().fetch(pdb_module()).status, SymbolFetchStatus::Failed);
    EXPECT_FALSE(std::filesystem::exists(settings_.cache));
    settings_.max_file_bytes = pdb.size();
    EXPECT_EQ(store().fetch(pdb_module()).status, SymbolFetchStatus::Downloaded);
}

TEST_F(SymbolStoreTest, MissingDownloaderStillAllowsCacheHits) {
    SymbolStore offline(settings_, nullptr);
    EXPECT_EQ(offline.fetch(pdb_module()).status, SymbolFetchStatus::Failed);
    server_->answers[std::string(kPdbUrl)] = {.status = 200,
                                              .body = text_of(make_pdb(kGuid, 0x2a))};
    ASSERT_EQ(store().fetch(pdb_module()).status, SymbolFetchStatus::Downloaded);
    EXPECT_EQ(offline.fetch(pdb_module()).status, SymbolFetchStatus::Cached);
}

TEST_F(SymbolStoreTest, ReplacesADamagedCacheFile) {
    const auto pdb = make_pdb(kGuid, 0x2a);
    server_->answers[std::string(kPdbUrl)] = {.status = 200, .body = text_of(pdb)};
    const auto path = store().fetch(pdb_module()).path;
    ASSERT_TRUE(storage::save_file(path, std::string_view("cut off"), storage::report_output));
    EXPECT_EQ(store().fetch(pdb_module()).status, SymbolFetchStatus::Downloaded);
    EXPECT_EQ(read_all(path), pdb);
}

TEST_F(SymbolStoreTest, TellsAMissingFileFromAServerThatDoesNotAnswer) {
    EXPECT_EQ(store().fetch(pdb_module()).status, SymbolFetchStatus::NotFound);
    EXPECT_EQ(store().fetch(ImageIdentity{}).status, SymbolFetchStatus::NotIdentifiable);

    server_->answers[std::string(kPdbUrl)] = {.problem = "Could not resolve host"};
    auto same_store = store();
    const auto before = server_->asked().size();
    for (int i = 0; i < 3; ++i) {
        const auto result = same_store.fetch(pdb_module());
        EXPECT_EQ(result.status, SymbolFetchStatus::Failed);
        EXPECT_NE(result.detail.find("Could not resolve host"), std::string::npos);
    }
    EXPECT_EQ(server_->asked().size(), before + 1u);

    server_->answers[std::string(kPdbUrl)] = {.status = 500};
    EXPECT_NE(store().fetch(pdb_module()).detail.find("500"), std::string::npos);
}

TEST_F(SymbolStoreTest, FindsFilesInFoldersOfTheUserWithoutAskingAServer) {
    const auto mine = folder_.path() / "mine";
    settings_.folders = {mine};
    settings_.servers.clear();
    EXPECT_EQ(store().fetch(pdb_module()).status, SymbolFetchStatus::NotFound);

    ASSERT_TRUE(
        storage::save_file(mine / "demo.pdb", make_pdb(kGuid, 0x2a), storage::report_output));
    const auto pdb = store().fetch(pdb_module());
    EXPECT_EQ(pdb.status, SymbolFetchStatus::Local);
    EXPECT_EQ(pdb.path, mine / "demo.pdb");

    // An unstripped copy of the program itself also has the names.
    ASSERT_TRUE(storage::save_file(mine / "demo", make_debug_elf({.build_id = kBuildId}),
                                   storage::report_output));
    EXPECT_EQ(store().fetch(elf_module(), "demo").path, mine / "demo");
    EXPECT_FALSE(store().fetch(elf_module(), "../mine/demo").available());
    EXPECT_TRUE(server_->asked().empty());
}

TEST_F(SymbolStoreTest, FetchesTheSharedDebugFileAndResolvesItsTypes) {
    const auto program = make_debug_elf({.build_id = kBuildId});
    const auto image = parse_image(program);
    ASSERT_TRUE(image) << image.error().message;
    ASSERT_EQ(extract_image_identity(**image).elf_build_id_hex, kBuildIdText);
    server_->answers[debuginfod_url(kBuildIdText)] = {
        .status = 200,
        .body = text_of(
            make_debug_elf({.build_id = kBuildId, .sections = function_with_shared_type()}))};

    // Without it the function is still there.
    const auto alone = store().fetch(elf_module());
    ASSERT_TRUE(alone.available()) << alone.detail;
    EXPECT_NE(alone.detail.find("shared types"), std::string::npos);
    EXPECT_NE(viewer::load_debug_symbols_file(alone.path, **image).diagnostic.find(kSharedIdText),
              std::string::npos);

    server_->answers[debuginfod_url(kSharedIdText)] = {.status = 200,
                                                       .body = text_of(shared_debug_file())};
    const auto result = store().fetch(elf_module());
    ASSERT_TRUE(result.available());
    EXPECT_TRUE(result.detail.empty()) << result.detail;
    const auto symbols = viewer::load_debug_symbols_file(result.path, **image);
    ASSERT_EQ(symbols.status, viewer::DebugSymbolLoadStatus::Loaded) << symbols.diagnostic;
    ASSERT_EQ(symbols.symbols.size(), 1u);
    EXPECT_EQ(symbols.symbols[0].name, "shared_name");
    EXPECT_EQ(symbols.symbols[0].size, 0x20u);
    ASSERT_EQ(symbols.function_variables.size(), 1u);
    EXPECT_EQ(symbols.function_variables[0].return_or_signature_type, "shared_int");
}

TEST_F(SymbolStoreTest, RetriesReadingDebugInfoAfterAnUnavailableFile) {
    const auto file = folder_.path() / "demo";
    ASSERT_TRUE(
        storage::save_file(file, make_debug_elf({.build_id = kBuildId}), storage::report_output));
    viewer::BinaryModel model;
    ASSERT_TRUE(model.load_file(file.string())) << model.last_diagnostic();
    const auto targets = model.symbol_download_targets(viewer::SymbolScope::AllModules);
    ASSERT_EQ(targets.size(), 1u);
    viewer::ModuleSymbols found{
        .identity = targets.front().identity,
        .base_address = targets.front().base_address,
        .fetch = {.status = SymbolFetchStatus::Cached, .path = folder_.path() / "missing.debug"}};
    model.apply_module_symbols({found});
    EXPECT_TRUE(model.debug_functions().empty());

    server_->answers[debuginfod_url(kBuildIdText)] = {
        .status = 200,
        .body = text_of(
            make_debug_elf({.build_id = kBuildId, .sections = function_with_shared_type()}))};
    server_->answers[debuginfod_url(kSharedIdText)] = {.status = 200,
                                                       .body = text_of(shared_debug_file())};
    found.fetch = store().fetch(elf_module());
    ASSERT_TRUE(found.fetch.available()) << found.fetch.detail;
    model.apply_module_symbols({found});
    model.apply_module_symbols({found});
    ASSERT_EQ(model.debug_functions().size(), 1u);
    EXPECT_EQ(model.debug_functions().front().return_or_signature_type, "shared_int");
}

TEST(CompressedDebugSections, AreExpanded) {
    const auto plain = function_with_shared_type();
    for (const auto compress : {zlib_section, zstd_section}) {
        auto sections = plain;
        for (auto& section : sections) {
            section.data = compress(section.data);
            section.flags = 0x800;
        }
        const auto file = make_debug_elf({.build_id = kBuildId, .sections = sections});
        const auto image = parse_image(file);
        ASSERT_TRUE(image);
        const auto views = read_dwarf_sections(**image, file);
        EXPECT_EQ(views.debug_abbrev, plain[0].data);
        EXPECT_EQ(views.debug_info, plain[1].data);
        EXPECT_EQ(supplementary_build_id(**image, file), kSharedIdText);
    }
}

TEST(CompressedDebugSections, DamagedOrOversizedOnesAreLeftOut) {
    const Bytes data(1000, 7);
    std::vector<Bytes> damaged;
    for (const auto compress : {zlib_section, zstd_section}) {
        auto cut = compress(data);
        cut.resize(cut.size() / 2);
        damaged.push_back(cut);
        auto claims_less = compress(data);
        --claims_less[8]; // Output reaches the declared size before the stream ends.
        damaged.push_back(claims_less);
        auto claims_more = compress(data);
        claims_more[9] = 0xff; // expanded size
        damaged.push_back(claims_more);
        auto claims_huge = compress(data);
        claims_huge[14] = 0xff;
        damaged.push_back(claims_huge);
        auto scrambled = compress(data);
        scrambled[24] ^= 0xffu;
        damaged.push_back(scrambled);
    }
    auto missing_checksum = zlib_section(data);
    missing_checksum.pop_back();
    damaged.push_back(missing_checksum);
    auto missing_last_block = zstd_section(data);
    missing_last_block[33] &= 0xfeu; // Clear the last-block bit without removing any output.
    damaged.push_back(missing_last_block);
    damaged.push_back(compression_header(3, 1000)); // unknown method
    damaged.push_back({1, 0, 0});
    for (std::size_t i = 0; i < damaged.size(); ++i) {
        const auto file = make_debug_elf(
            {.build_id = kBuildId,
             .sections = {{.name = ".debug_info", .flags = 0x800, .data = damaged[i]}}});
        const auto image = parse_image(file);
        ASSERT_TRUE(image);
        EXPECT_TRUE(read_dwarf_sections(**image, file).debug_info.empty()) << i;
    }
}

TEST(SeparateDebugFile, SymbolTableNamesFunctionsThatHaveNoDwarf) {
    const peelf_test::ScopedTempDir folder("symtab");
    const auto path = folder.path() / "demo.debug";
    const auto program = make_debug_elf({.build_id = kBuildId});
    const auto image = parse_image(program);
    ASSERT_TRUE(image);
    for (const auto& sections : {function_with_shared_type(), std::vector<ElfSectionSpec>{}}) {
        ASSERT_TRUE(
            storage::save_file(path,
                               make_debug_elf({.build_id = kBuildId,
                                               .functions = {{"written_in_assembly", 0x1100, 0x10}},
                                               .sections = sections}),
                               storage::report_output));
        const auto loaded = viewer::load_debug_symbols_file(path, **image);
        ASSERT_EQ(loaded.status, viewer::DebugSymbolLoadStatus::Loaded) << loaded.diagnostic;
        EXPECT_EQ(loaded.diagnostic.contains("neither"), sections.empty()) << loaded.diagnostic;
        const auto found =
            std::ranges::find(loaded.symbols, "written_in_assembly", &viewer::DebugSymbol::name);
        ASSERT_NE(found, loaded.symbols.end());
        EXPECT_EQ(found->virtual_address, 0x1100u);
        EXPECT_TRUE(found->function);
    }
}

TEST_F(SymbolStoreTest, NamesAddressesInModulesOfADump) {
    server_->answers[std::string(kPdbUrl)] = {.status = 200,
                                              .body = text_of(make_pdb(kGuid, 0x2a))};
    server_->answers[debuginfod_url(kBuildIdText)] = {
        .status = 200,
        .body = text_of(make_debug_elf(
            {.build_id = kBuildId,
             .functions = {{"_ZN4demo3runEv", 0x1000, 0x40}, {"tail", 0x1080, 0x10}}}))};
    const std::vector<viewer::ModuleSymbolTarget> targets{
        {.name = "demo.dll",
         .identity = pdb_module(),
         .base_address = 0x7ff600000000,
         .size = 0x9000},
        {.name = "unknown.dll", .identity = {}, .base_address = 0x10000, .size = 0x1000},
        {.name = "libdemo.so",
         .identity = elf_module(),
         .base_address = 0x7f0000000000,
         .size = 0x3000}};
    auto shared_store = store();
    std::size_t reported = 0;
    const auto modules = viewer::fetch_module_symbols(
        shared_store, targets, {},
        [&](std::size_t done, std::size_t total, const viewer::ModuleSymbols&) {
            EXPECT_EQ(done, ++reported);
            EXPECT_EQ(total, 3u);
        });
    ASSERT_EQ(modules.size(), 3u);
    EXPECT_EQ(reported, 3u);
    EXPECT_EQ(modules[0].name, "demo.dll");
    EXPECT_EQ(modules[0].symbols.size(), 2u);
    EXPECT_EQ(modules[1].fetch.status, SymbolFetchStatus::NotIdentifiable);

    const auto label = [&](std::uint64_t address, bool demangle = true) {
        const auto match = viewer::find_module_symbol(modules, address);
        return match ? match->label(demangle) : std::string{};
    };
    EXPECT_EQ(label(0x7ff600001020), "demo.dll!FirstFunction");
    EXPECT_EQ(label(0x7ff600001090), "demo.dll!SecondFunction+0x10");
    EXPECT_EQ(label(0x7ff600001000), "");          // before the first name
    EXPECT_EQ(label(0x7ff600001080 + 0x4000), ""); // too far to be believed
    EXPECT_EQ(label(0x7f0000001004), "libdemo.so!demo::run()+0x4");
    EXPECT_EQ(label(0x7f0000001004, false), "libdemo.so!_ZN4demo3runEv+0x4");
    EXPECT_EQ(label(0x7f0000001050), ""); // between two functions of known size
    EXPECT_EQ(label(0x7f0000003000), "");
    EXPECT_EQ(label(0), "");
}

TEST_F(SymbolStoreTest, ProgressFailureReturnsToTheCallerAfterWorkersJoin) {
    auto symbols = store();
    const std::vector<viewer::ModuleSymbolTarget> targets(16);
    std::size_t calls = 0;
    const auto report = [&](std::size_t, std::size_t, const viewer::ModuleSymbols&) {
        ++calls;
        throw std::runtime_error("progress failed");
    };
    EXPECT_THROW((void)viewer::fetch_module_symbols(symbols, targets, {}, report),
                 std::runtime_error);
    EXPECT_EQ(calls, 1u);
}

TEST_F(SymbolStoreTest, NamesOfAnotherBuildAreRefused) {
    const auto path = folder_.path() / "demo.pdb";
    ASSERT_TRUE(storage::save_file(path, make_pdb(kGuid, 0x2b), storage::report_output));
    EXPECT_FALSE(viewer::load_module_symbols(path, pdb_module(), 0x1000));
    EXPECT_FALSE(viewer::load_module_symbols(path, elf_module(), 0x1000));
    EXPECT_FALSE(viewer::load_module_symbols(path, ImageIdentity{}, 0x1000));
}

TEST_F(SymbolStoreTest, BackgroundDownloadHandsOverItsResultOnce) {
    server_->answers[std::string(kPdbUrl)] = {.status = 200,
                                              .body = text_of(make_pdb(kGuid, 0x2a))};
    const std::vector<viewer::ModuleSymbolTarget> targets{
        {.name = "demo.dll", .identity = pdb_module(), .base_address = 0x10000, .size = 0x9000}};
    const auto question = viewer::describe_symbol_request(targets, settings_);
    EXPECT_NE(question.find(kMicrosoft), std::string::npos) << question;
    EXPECT_EQ(question.find(kDebuginfod), std::string::npos) << question;

    viewer::SymbolDownload download(server_);
    EXPECT_FALSE(download.running());
    const auto wait = [&] {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (std::chrono::steady_clock::now() < deadline) {
            if (auto modules = download.take_finished()) {
                return *modules;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        return std::vector<viewer::ModuleSymbols>{};
    };
    download.start(targets, settings_);
    const auto modules = wait();
    ASSERT_EQ(modules.size(), 1u);
    EXPECT_EQ(modules[0].symbols.size(), 2u);
    EXPECT_EQ(download.finished_modules(), 1u);
    EXPECT_FALSE(download.running());
    EXPECT_FALSE(download.take_finished());

    download.start({100, targets[0]}, settings_);
    download.cancel();
    EXPECT_EQ(wait().size(), 100u); // ends early, and says so for each module
}

namespace {

#ifdef _WIN32
using Socket = SOCKET;
using ByteCount = int;
constexpr Socket kNoSocket = INVALID_SOCKET;
void close_socket(Socket s) { ::closesocket(s); }
#else
using Socket = int;
using ByteCount = std::size_t;
constexpr Socket kNoSocket = -1;
void close_socket(Socket s) { ::close(s); }
#endif

/// Gives the same answer to every request on 127.0.0.1.
class OneAnswerServer {
  public:
    explicit OneAnswerServer(std::string answer) : answer_(std::move(answer)) {
#ifdef _WIN32
        WSADATA data{};
        (void)::WSAStartup(MAKEWORD(2, 2), &data);
#endif
        listener_ = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        socklen_t length = sizeof(address);
        if (listener_ == kNoSocket ||
            ::bind(listener_, reinterpret_cast<const sockaddr*>(&address), length) != 0 ||
            ::listen(listener_, 4) != 0 ||
            ::getsockname(listener_, reinterpret_cast<sockaddr*>(&address), &length) != 0) {
            return;
        }
        port_ = ntohs(address.sin_port);
        worker_ = std::jthread([this](std::stop_token stop) { serve(stop); });
    }
    ~OneAnswerServer() {
        worker_ = {};
        if (listener_ != kNoSocket) {
            close_socket(listener_);
        }
#ifdef _WIN32
        ::WSACleanup();
#endif
    }
    OneAnswerServer(const OneAnswerServer&) = delete;
    OneAnswerServer& operator=(const OneAnswerServer&) = delete;

    [[nodiscard]] std::string url() const {
        return "http://127.0.0.1:" + std::to_string(port_) + "/file";
    }

  private:
    void serve(const std::stop_token& stop) const {
        while (!stop.stop_requested()) {
#ifdef _WIN32
            WSAPOLLFD waiting{listener_, POLLIN, 0};
            const int ready = ::WSAPoll(&waiting, 1, 20);
#else
            pollfd waiting{listener_, POLLIN, 0};
            const int ready = ::poll(&waiting, 1, 20);
#endif
            if (ready <= 0) {
                continue;
            }
            const Socket client = ::accept(listener_, nullptr, nullptr);
            if (client == kNoSocket) {
                continue;
            }
            std::array<char, 4096> request{};
            (void)::recv(client, request.data(), static_cast<ByteCount>(request.size()), 0);
            (void)::send(client, answer_.data(), static_cast<ByteCount>(answer_.size()), 0);
            close_socket(client);
        }
    }

    std::string answer_;
    Socket listener_ = kNoSocket;
    std::uint16_t port_ = 0;
    std::jthread worker_;
};

[[nodiscard]] std::string http_answer(std::string_view status, std::string_view body,
                                      std::string_view extra = {}) {
    return "HTTP/1.1 " + std::string(status) +
           "\r\nContent-Length: " + std::to_string(body.size()) + "\r\nConnection: close\r\n" +
           std::string(extra) + "\r\n" + std::string(body);
}

[[nodiscard]] DownloadResult download(const std::string& url, std::size_t limit = 1000) {
    return CurlDownloader{}.get({url, limit, std::chrono::seconds{20}}, {});
}

} // namespace

TEST(CurlDownloaderTest, ReturnsBinaryDataAndStatus) {
    const std::string body("PK\0\r\n\xff\x1a end", 11);
    const OneAnswerServer server(http_answer("200 OK", body));
    const auto result = download(server.url());
    EXPECT_EQ(result.status, 200) << result.problem;
    EXPECT_EQ(result.body, body);
    EXPECT_TRUE(result.problem.empty()) << result.problem;
}

TEST(CurlDownloaderTest, ReportsMissingFilesLimitsAndFailures) {
    {
        const OneAnswerServer server(http_answer("404 Not Found", "nothing"));
        const auto result = download(server.url());
        EXPECT_EQ(result.status, 404);
        EXPECT_TRUE(result.problem.empty()) << result.problem;
    }
    {
        const OneAnswerServer server(http_answer("200 OK", std::string(2000, 'x')));
        const auto result = download(server.url(), 100);
        EXPECT_FALSE(result.problem.empty());
        EXPECT_TRUE(result.body.empty());
    }
    {
        // No length, so only the count of received bytes shows that it is too large.
        const OneAnswerServer server("HTTP/1.0 200 OK\r\n\r\n" + std::string(2000, 'x'));
        const auto result = download(server.url(), 100);
        EXPECT_FALSE(result.problem.empty());
        EXPECT_TRUE(result.body.empty());
    }
    {
        const OneAnswerServer server(
            http_answer("302 Found", "", "Location: file:///etc/hostname\r\n"));
        const auto result = download(server.url());
        EXPECT_FALSE(result.problem.empty());
        EXPECT_TRUE(result.body.empty());
    }
    std::string closed;
    {
        const OneAnswerServer server("");
        closed = server.url();
    }
    const auto refused = download(closed);
    EXPECT_EQ(refused.status, 0);
    EXPECT_FALSE(refused.problem.empty());
    EXPECT_FALSE(download("file:///etc/hostname").problem.empty());
    EXPECT_FALSE(download("--version").problem.empty());
}

TEST(CurlDownloaderTest, RejectsOverflowingLimitsBeforeStartingCurl) {
    const std::string url = "https://example.invalid/test";
    for (const auto& request : {
             DownloadRequest{url, 1, std::chrono::seconds::max()},
             DownloadRequest{url, 1, std::chrono::seconds::zero()},
             DownloadRequest{url, std::numeric_limits<std::size_t>::max()},
         }) {
        EXPECT_EQ(CurlDownloader{}.get(request, {}).problem, "Invalid download limits");
    }
}

TEST(CurlDownloaderTest, StopsWhenAsked) {
    std::stop_source stop;
    stop.request_stop();
    const OneAnswerServer server(http_answer("200 OK", "x"));
    const auto result =
        CurlDownloader{}.get({server.url(), 1000, std::chrono::seconds{20}}, stop.get_token());
    EXPECT_TRUE(result.cancelled);
}
