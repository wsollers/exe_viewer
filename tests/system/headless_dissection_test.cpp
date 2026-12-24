// SPDX-License-Identifier: BSD-2-Clause
#include <gtest/gtest.h>

#include <peelf/analysis/dissection/binary_dissection.hpp>
#include <peelf/cli/headless_cli.hpp>
#include <peelf/analysis/operations/function_resolver.hpp>
#include <peelf/analysis/operations/decompile.hpp>
#include <chrono>
#include <future>
#include <stdexcept>
#include <iterator>
#include <limits>
#include "test_temp_dir.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace {

constexpr std::array<std::uint8_t, 4> kEndbr64{0xF3, 0x0F, 0x1E, 0xFA};

[[nodiscard]] int run_cli(std::initializer_list<std::string_view> args,
                          std::string& out_stdout,
                          std::string& out_stderr) {
    std::vector<std::string_view> vec(args);
    std::ostringstream out_ss;
    std::ostringstream err_ss;
    const auto rc = viewer::try_run_headless_or_help_cli(vec, out_ss, err_ss);
    out_stdout = out_ss.str();
    out_stderr = err_ss.str();
    return rc.value_or(-999);
}

} // namespace

TEST(HeadlessDissectionCli, GraphJsonEmitsSourceFileAndSourceLineAndPreservesSingleGraphSchema) {
    const std::string fixture = PEELF_DISSECTION_FIXTURE_EXE;
    std::string out{};
    std::string err{};
    const int rc = run_cli(
        {"--headless", fixture, "--graph", "cfg", "--symbol", "guarded_sink_runner", "--graph-format", "json"},
        out,
        err);
    ASSERT_EQ(rc, 0) << err;
    // Single-graph top-level schema preserved (no peelf_graph_batch/1 wrapper)
    EXPECT_EQ(out.find("\"schema\": \"peelf_graph_batch/1\""), std::string::npos);
    EXPECT_NE(out.find("\"kind\": \"cfg\""), std::string::npos);
    EXPECT_NE(out.find("\"root\": \"guarded_sink_runner\""), std::string::npos);
    EXPECT_NE(out.find("\"source_file\":"), std::string::npos);
    EXPECT_NE(out.find("dissection_fixture.cpp"), std::string::npos);
    EXPECT_NE(out.find("\"source_line\":"), std::string::npos);
}

TEST(HeadlessDissectionCli, GraphBatchSupportsMultiKindMultiSymbolAndSymbolsFileInSinglePass) {
    const std::string fixture = PEELF_DISSECTION_FIXTURE_EXE;
    const peelf_test::ScopedTempDir tmp("graph_batch");
    const std::filesystem::path syms_file = tmp.path() / "targets.txt";
    {
        std::ofstream ofs(syms_file);
        ASSERT_TRUE(ofs.good());
        ofs << "# Comment line ignored\n\n"
            << "dispatch_request\n"
            << "guarded_sink_runner\n"
            << "nonexistent_missing_symbol\n";
    }
    const std::string syms_arg = syms_file.string();

    std::string out{};
    std::string err{};
    const int rc = run_cli(
        {"--headless", fixture, "--graph", "fanout,cfg", "--symbols-file", syms_arg, "--graph-format", "json"},
        out,
        err);
    ASSERT_EQ(rc, 0) << err;
    EXPECT_NE(out.find("\"schema\": \"peelf_graph_batch/1\""), std::string::npos);
    EXPECT_NE(out.find("\"kind\": \"fanout\""), std::string::npos);
    EXPECT_NE(out.find("\"kind\": \"cfg\""), std::string::npos);
    EXPECT_NE(out.find("\"root\": \"dispatch_request\""), std::string::npos);
    EXPECT_NE(out.find("\"root\": \"guarded_sink_runner\""), std::string::npos);
    EXPECT_NE(out.find("dissection_fixture.cpp"), std::string::npos);
    // Partial missing symbol recorded in errors[] without dropping valid graphs
    EXPECT_NE(out.find("\"symbol\": \"nonexistent_missing_symbol\""), std::string::npos);
}

TEST(HeadlessDissectionCli, DecompileCliSupportsTextCAndJsonWithDwarfTypeHydration) {
    const std::string fixture = PEELF_DISSECTION_FIXTURE_EXE;

    // 1. --format c / text
    {
        std::string out{};
        std::string err{};
        const int rc = run_cli(
            {"--headless", fixture, "--decompile", "guarded_sink_runner", "--format", "c"},
            out,
            err);
        ASSERT_EQ(rc, 0) << err;
        EXPECT_NE(out.find("/* Function: guarded_sink_runner"), std::string::npos);
        EXPECT_NE(out.find("dissection_fixture.cpp"), std::string::npos);
        EXPECT_NE(out.find("guarded_sink_runner("), std::string::npos);
        EXPECT_NE(out.find("cmd_buf"), std::string::npos);
    }

    // 2. Repeatable --decompile + --format json
    {
        std::string out{};
        std::string err{};
        const int rc = run_cli(
            {"--headless",
             fixture,
             "--decompile",
             "dispatch_request",
             "--decompile",
             "guarded_sink_runner",
             "--format",
             "json"},
            out,
            err);
        ASSERT_EQ(rc, 0) << err;
        EXPECT_NE(out.find("\"schema\": \"peelf_decompile/1\""), std::string::npos);
        EXPECT_NE(out.find("\"symbol\": \"dispatch_request\""), std::string::npos);
        EXPECT_NE(out.find("\"symbol\": \"guarded_sink_runner\""), std::string::npos);
        EXPECT_NE(out.find("\"pseudo_c\":"), std::string::npos);
        EXPECT_NE(out.find("dissection_fixture.cpp"), std::string::npos);
    }
}

TEST(HeadlessDissectionCli, ExplicitDebugFileHydratesStrippedBinaryFromSeparateDirectoryAndFailsClosedOnMissing) {
    const std::filesystem::path matrix_dir{PEELF_BIN_MATRIX_DIR};
    const std::filesystem::path stripped_src = matrix_dir / "elf-linux-x86_64-64-le-callgraph.elf";
    const std::filesystem::path debug_src = matrix_dir / "elf-linux-x86_64-64-le-callgraph.debug";
    ASSERT_TRUE(std::filesystem::exists(stripped_src));
    ASSERT_TRUE(std::filesystem::exists(debug_src));

    const peelf_test::ScopedTempDir tmp("explicit_debug_file");
    const std::filesystem::path bin_dir = tmp.path() / "bin_sandbox";
    const std::filesystem::path dbg_dir = tmp.path() / "separate_symstore";
    std::filesystem::create_directories(bin_dir);
    std::filesystem::create_directories(dbg_dir);

    const std::filesystem::path isolated_elf = bin_dir / "target_stripped.bin";
    const std::filesystem::path isolated_dbg = dbg_dir / "external_symbols.dbg";
    {
        // Read stripped_src and scrub symbol "first" from .symtab/.strtab so only external DWARF has it!
        std::ifstream ifs(stripped_src, std::ios::binary | std::ios::ate);
        ASSERT_TRUE(ifs.good());
        std::vector<char> buf(static_cast<std::size_t>(ifs.tellg()));
        ifs.seekg(0, std::ios::beg);
        ASSERT_TRUE(ifs.read(buf.data(), static_cast<std::streamsize>(buf.size())));
        const std::string_view needle{"\0first\0", 7u};
        const std::string_view scrub{"\0zzzzz\0", 7u};
        auto pos = std::search(buf.begin(), buf.end(), needle.begin(), needle.end());
        while (pos != buf.end()) {
            std::copy(scrub.begin(), scrub.end(), pos);
            pos = std::search(pos + 7, buf.end(), needle.begin(), needle.end());
        }
        std::ofstream ofs(isolated_elf, std::ios::binary);
        ASSERT_TRUE(ofs.good());
        ofs.write(buf.data(), static_cast<std::streamsize>(buf.size()));
    }
    std::filesystem::copy_file(debug_src, isolated_dbg);

    const std::string elf_s = isolated_elf.string();
    const std::string dbg_s = isolated_dbg.string();

    // Without --debug-file, stripped binary cannot resolve `first` by symbol name
    {
        std::string out{};
        std::string err{};
        const int rc = run_cli(
            {"--headless", elf_s, "--decompile", "first", "--format", "json"}, out, err);
        EXPECT_NE(rc, 0);
    }

    // With --debug-file, standard --headless audit, --graph, --decompile, and --dissect all resolve `first` + source lines!
    {
        std::string out{};
        std::string err{};
        const int rc = run_cli(
            {"--headless", elf_s, "--debug-file", dbg_s, "--format", "json"}, out, err);
        ASSERT_EQ(rc, 0) << err;
        EXPECT_NE(out.find("\"debug_info\":"), std::string::npos);
        EXPECT_NE(out.find("\"first\""), std::string::npos);
    }
    {
        std::string out{};
        std::string err{};
        const int rc = run_cli(
            {"--headless", elf_s, "--graph", "cfg", "--symbol", "first", "--debug-file", dbg_s, "--graph-format", "json"},
            out,
            err);
        ASSERT_EQ(rc, 0) << err;
        EXPECT_NE(out.find("\"root\": \"first\""), std::string::npos);
        EXPECT_NE(out.find("cross_callgraph_fixture.c"), std::string::npos);
    }
    {
        std::string out{};
        std::string err{};
        const int rc = run_cli(
            {"--headless", elf_s, "--decompile", "first", "--debug-file", dbg_s, "--format", "json"},
            out,
            err);
        ASSERT_EQ(rc, 0) << err;
        EXPECT_NE(out.find("\"symbol\": \"first\""), std::string::npos);
        EXPECT_NE(out.find("cross_callgraph_fixture.c"), std::string::npos);
    }

    // Missing --debug-file fails closed with exit code 1
    {
        const std::string missing = (dbg_dir / "does_not_exist.debug").string();
        std::string out{};
        std::string err{};
        const int rc = run_cli(
            {"--headless", elf_s, "--decompile", "first", "--debug-file", missing}, out, err);
        EXPECT_EQ(rc, 1);
        EXPECT_NE(err.find("does_not_exist.debug"), std::string::npos);
    }
}

TEST(HeadlessDissectionCli, MismatchedDebugFileStopsEveryModeWithoutOutput) {
    const std::filesystem::path matrix_dir{PEELF_BIN_MATRIX_DIR};
    const std::string elf = (matrix_dir / "elf-linux-x86_64-64-le-callgraph.elf").string();
    const std::string wrong = (matrix_dir / "elf-linux-x86-32-le-callgraph.debug").string();
    const auto expect_rejected = [](std::initializer_list<std::string_view> args) {
        std::string out{};
        std::string err{};
        EXPECT_EQ(run_cli(args, out, err), 1);
        EXPECT_TRUE(out.empty()) << out;
        EXPECT_NE(err.find("architecture"), std::string::npos) << err;
    };
    expect_rejected({"--headless", elf, "--format", "json", "--debug-file", wrong});
    expect_rejected({"--headless", elf, "--decompile", "first", "--debug-file", wrong});
    expect_rejected({"--headless", elf, "--dissect", "first", "--debug-file", wrong});
    expect_rejected({"--headless", elf, "--graph", "cfg", "--symbol", "first", "--debug-file", wrong});
}

TEST(HeadlessDissectionCli, XrefsHarvestsFunctionCallersOutgoingStringsGlobalsImportsAndStringSubstrings) {
    const std::string fixture = PEELF_DISSECTION_FIXTURE_EXE;

    // 1. Function xrefs (incoming caller `dispatch_request` + outgoing import `snprintf`, string, global)
    {
        std::string out{};
        std::string err{};
        const int rc = run_cli(
            {"--headless", fixture, "--xrefs", "guarded_sink_runner", "--format", "json"},
            out,
            err);
        ASSERT_EQ(rc, 0) << err;
        EXPECT_NE(out.find("\"schema\": \"peelf_xrefs/1\""), std::string::npos);
        EXPECT_NE(out.find("\"caller_symbol\": \"dispatch_request\""), std::string::npos);
        EXPECT_NE(out.find("DISSECT_TAG_PREFIX:"), std::string::npos);
        EXPECT_NE(out.find("g_dissect_counter"), std::string::npos);
        EXPECT_NE(out.find("snprintf"), std::string::npos);
    }

    // 2. String literal substring xrefs (`DISSECT_TAG_PREFIX`) resolves back to `guarded_sink_runner`
    {
        std::string out{};
        std::string err{};
        const int rc = run_cli(
            {"--headless", fixture, "--xrefs", "DISSECT_TAG_PREFIX", "--format", "json"},
            out,
            err);
        ASSERT_EQ(rc, 0) << err;
        EXPECT_NE(out.find("\"target_kind\": \"string\""), std::string::npos);
        EXPECT_NE(out.find("\"caller_symbol\": \"guarded_sink_runner\""), std::string::npos);
    }

    // 3. Import xrefs (`snprintf`) resolves PLT/IAT call site inside `guarded_sink_runner`
    {
        std::string out{};
        std::string err{};
        const int rc = run_cli(
            {"--headless", fixture, "--xrefs", "snprintf", "--format", "json"},
            out,
            err);
        ASSERT_EQ(rc, 0) << err;
        EXPECT_NE(out.find("\"caller_symbol\": \"guarded_sink_runner\""), std::string::npos);
    }
}

TEST(HeadlessDissectionCli, TraceToFindsEntryToSinkCallChainsWithDominatingGuardSummaries) {
    const std::string fixture = PEELF_DISSECTION_FIXTURE_EXE;

    // Automatic entry-root discovery (`main` -> `dispatch_request` -> `guarded_sink_runner` -> `snprintf`)
    {
        std::string out{};
        std::string err{};
        const int rc = run_cli(
            {"--headless", fixture, "--trace-to", "snprintf", "--max-depth", "6", "--format", "json"},
            out,
            err);
        ASSERT_EQ(rc, 0) << err;
        EXPECT_NE(out.find("\"schema\": \"peelf_trace/1\""), std::string::npos);
        EXPECT_NE(out.find("\"caller\": \"main\""), std::string::npos);
        EXPECT_NE(out.find("\"caller\": \"dispatch_request\""), std::string::npos);
        EXPECT_NE(out.find("\"caller\": \"guarded_sink_runner\""), std::string::npos);
        EXPECT_NE(out.find("\"dominating_guards\":"), std::string::npos);
        EXPECT_NE(out.find("\"arm_toward_call\":"), std::string::npos);
    }

    // Explicit `--from dispatch_request`
    {
        std::string out{};
        std::string err{};
        const int rc = run_cli(
            {"--headless",
             fixture,
             "--trace-to",
             "guarded_sink_runner",
             "--from",
             "dispatch_request",
             "--format",
             "text"},
            out,
            err);
        ASSERT_EQ(rc, 0) << err;
        EXPECT_NE(out.find("dispatch_request"), std::string::npos);
        EXPECT_NE(out.find("guarded_sink_runner"), std::string::npos);
        EXPECT_NE(out.find("guard @"), std::string::npos);
    }
}

TEST(HeadlessDissectionCli, DissectEmitsUnifiedPeelfDissectionV1BundleWithPostureLocalsXrefsCfgAndDisasm) {
    const std::string fixture = PEELF_DISSECTION_FIXTURE_EXE;

    std::string out{};
    std::string err{};
    const int rc = run_cli(
        {"--headless",
         fixture,
         "--dissect",
         "guarded_sink_runner",
         "--max-instructions",
         "24",
         "--format",
         "json"},
        out,
        err);
    ASSERT_EQ(rc, 0) << err;
    EXPECT_NE(out.find("\"schema\": \"peelf_dissection/1\""), std::string::npos);
    EXPECT_NE(out.find("\"symbol\": \"guarded_sink_runner\""), std::string::npos);
    EXPECT_NE(out.find("dissection_fixture.cpp"), std::string::npos);
    // Stack frame >= 640 bytes, stack canary enabled (-fstack-protector-all), dangerous callee `snprintf`
    EXPECT_NE(out.find("\"has_stack_canary\": true"), std::string::npos);
    EXPECT_NE(out.find("\"dangerous_callees\": ["), std::string::npos);
    EXPECT_NE(out.find("\"snprintf\""), std::string::npos);
    // DWARF or PDB parameters (`input_msg`, `max_len`) and 640-byte local buffer (`cmd_buf`)
    EXPECT_NE(out.find("\"name\": \"input_msg\""), std::string::npos);
    EXPECT_NE(out.find("\"name\": \"max_len\""), std::string::npos);
    EXPECT_NE(out.find("\"name\": \"cmd_buf\""), std::string::npos);
    EXPECT_NE(out.find("\"byte_size\": 640"), std::string::npos);
    EXPECT_NE(out.find("\"is_buffer\": true"), std::string::npos);
    // Xrefs, CFG summary, Pseudo-C, and bounded annotated disassembly
    EXPECT_NE(out.find("\"xrefs_to\":"), std::string::npos);
    EXPECT_NE(out.find("\"xrefs_from\":"), std::string::npos);
    EXPECT_NE(out.find("\"cfg_summary\":"), std::string::npos);
    EXPECT_NE(out.find("\"guard_branches\":"), std::string::npos);
    EXPECT_NE(out.find("\"pseudo_c\":"), std::string::npos);
    EXPECT_NE(out.find("\"annotated_disassembly\":"), std::string::npos);
    EXPECT_NE(out.find("\"disassembly_truncated\": true"), std::string::npos);

    // Direct C++ session check on stack_frame_bytes & IBT
    auto session = viewer::BinaryDissectionSession::open(fixture);
    ASSERT_TRUE(session.has_value()) << session.error().message;
    auto rec = session->dissect_function("guarded_sink_runner");
    ASSERT_TRUE(rec.has_value()) << rec.error().message;
    EXPECT_GE(rec->posture.stack_frame_bytes, 640u);
    EXPECT_TRUE(rec->posture.has_stack_canary);
    // The host compiler may omit ENDBR64 even for an x86-64 target.
    if (session->image().architecture() == peelf::Architecture::X86_64) {
        ASSERT_TRUE(rec->file_offset.has_value());
        const auto bytes = session->raw_bytes();
        ASSERT_LE(*rec->file_offset, bytes.size());
        const auto entry = bytes.subspan(static_cast<std::size_t>(*rec->file_offset));
        ASSERT_GE(entry.size(), kEndbr64.size());
        EXPECT_EQ(rec->posture.has_indirect_branch_tracking,
                  std::ranges::equal(entry.first(kEndbr64.size()), kEndbr64));
    }
}

TEST(HeadlessDissectionCli, DetectsEndbr64AtKnownElfFunctionEntryOnEveryHost) {
    const auto fixture = std::filesystem::path{PEELF_TEST_FIXTURES_DIR} / "hello.elf";
    auto session = viewer::BinaryDissectionSession::open(fixture);
    ASSERT_TRUE(session.has_value()) << session.error().message;
    auto rec = session->dissect_function("main");
    ASSERT_TRUE(rec.has_value()) << rec.error().message;
    ASSERT_EQ(rec->file_offset, 0x1161u);
    const auto bytes = session->raw_bytes();
    ASSERT_GE(bytes.size(), 0x1161u + kEndbr64.size());
    ASSERT_TRUE(std::ranges::equal(bytes.subspan(0x1161u, kEndbr64.size()), kEndbr64));
    EXPECT_TRUE(rec->posture.has_indirect_branch_tracking);
}

namespace {
using namespace peelf::operations;

std::filesystem::path matrix_elf(std::string_view arch) {
    return std::filesystem::path(PEELF_BIN_MATRIX_DIR) /
           ("elf-linux-" + std::string(arch) + "-le-callgraph.elf");
}

TEST(OfflineDecompile, SharedItemMatchesCliTextAndKeepsAddressRanges) {
    for (const auto& path : {matrix_elf("x86_64-64"), std::filesystem::path(PEELF_CALLGRAPH_FIXTURE_EXE)}) {
        auto session = viewer::BinaryDissectionSession::open(path);
        ASSERT_TRUE(session) << session.error().message;
        OperationRequest<FunctionDecompile> req{
            .request_id = "one", .snapshot = session->snapshot(), .input = NameSelector{"main"}};
        const auto result = decompile_function(req);
        ASSERT_TRUE(result.valid_outcome());
        ASSERT_TRUE(result.value) << result.error->message;
        EXPECT_EQ(result.request_id, "one");
        EXPECT_EQ(result.snapshot, req.snapshot->id());
        EXPECT_EQ(result.value->provider.id, "structured");
        EXPECT_FALSE(result.value->provider.version.empty());
        EXPECT_EQ(result.value->provider.options_sha256.size(), 64u);
        const auto& unit = result.value->unit;
        EXPECT_EQ(unit.status, viewer::DecompileStatus::Ready);
        EXPECT_TRUE(std::ranges::any_of(unit.lines, [](const auto& line) {
            return line.address && !line.ranges.empty();
        }));
        std::string text;
        for (const auto& line : unit.lines) text += line.text + "\n";
        const auto legacy = session->decompile_function("main");
        ASSERT_TRUE(legacy) << legacy.error().message;
        EXPECT_EQ(legacy->pseudo_c, text);
        EXPECT_EQ(legacy->virtual_address, result.value->function.entry_va());

        req.options.provider.clear();
        req.input = AddressSelector{.value = result.value->function.entry_va() + 1u, .match = AddressMatch::Containing};
        const auto ordinal = decompile_item(req, 7);
        ASSERT_TRUE(ordinal.item.unit);
        EXPECT_EQ(ordinal.item.ordinal, 7u);
        EXPECT_EQ(ordinal.provider.options_sha256, result.value->provider.options_sha256);
        EXPECT_EQ(ordinal.item.unit->lines.size(), unit.lines.size());
    }
}

TEST(OfflineDecompile, SnapshotNamesTypesAndRevisionSurviveTheOperation) {
    auto image = peelf::storage::load_file(std::filesystem::path(PEELF_TEST_FIXTURES_DIR) /
                                           "known-win-x64.exe", peelf::storage::image_limit);
    ASSERT_TRUE(image);
    const auto original = AnalysisSnapshot::from_bytes(*image);
    ASSERT_TRUE(original);
    SnapshotAnnotations annotations;
    annotations.names.emplace((*original)->image().entry_point(), "custom_entry");
    annotations.types.emplace_back().name = "CustomRecord";
    const auto edited = AnalysisSnapshot::from_bytes(*image, {}, 9, std::move(annotations));
    ASSERT_TRUE(edited);
    OperationRequest<FunctionDecompile> request{.snapshot = *edited, .input = NameSelector{"custom_entry"}};
    const auto renamed = decompile_function(request);
    ASSERT_TRUE(renamed.value) << renamed.error->message;
    EXPECT_EQ(renamed.snapshot.edit_revision, 9u);
    EXPECT_EQ(renamed.value->function.name, "custom_entry");
    ASSERT_FALSE(renamed.value->unit.types.empty());
    EXPECT_EQ(renamed.value->unit.types.front().name, "CustomRecord");
    EXPECT_TRUE(std::ranges::any_of(renamed.value->unit.lines, [](const auto& line) {
        return line.text.contains("custom_entry");
    }));
    request.snapshot = *original;
    const auto unchanged = decompile_function(request);
    ASSERT_TRUE(unchanged.error);
    EXPECT_EQ(unchanged.error->code, ErrorCode::SelectorNotFound);
}

TEST(OfflineDecompile, LimitsReturnOnlyWholeLinesAndKeepInstructionDiagnostics) {
    auto session = viewer::BinaryDissectionSession::open(matrix_elf("x86_64-64"));
    ASSERT_TRUE(session);
    OperationRequest<FunctionDecompile> req{.snapshot = session->snapshot(), .input = NameSelector{"first"}};
    const auto full = decompile_function(req);
    ASSERT_TRUE(full.value);
    ASSERT_GT(full.value->unit.lines.size(), 1u);
    const auto& first = full.value->unit.lines.front();
    req.limits.pseudo_c_bytes_per_item = first.text.size() + 1u;
    const auto one = decompile_function(req);
    ASSERT_TRUE(one.value);
    EXPECT_EQ(one.status, OutcomeStatus::Partial);
    ASSERT_EQ(one.value->unit.lines.size(), 1u);
    EXPECT_EQ(one.value->unit.lines.front().address, first.address);
    EXPECT_EQ(one.value->unit.lines.front().text, first.text);
    ASSERT_FALSE(one.diagnostics.empty());
    EXPECT_EQ(one.diagnostics.front().code, "limit.exceeded");
    req.limits.result_bytes = 0;
    const auto empty = decompile_function(req);
    ASSERT_TRUE(empty.value);
    EXPECT_TRUE(empty.value->unit.lines.empty());
    EXPECT_TRUE(empty.value->unit.types.empty());

    req.limits = {};
    req.limits.instructions = 1;
    const auto prefix = decompile_function(req);
    ASSERT_TRUE(prefix.value);
    EXPECT_EQ(prefix.status, OutcomeStatus::Partial);
    EXPECT_FALSE(prefix.diagnostics.empty());
    req.limits.instructions = 0;
    const auto zero = decompile_function(req);
    ASSERT_TRUE(zero.error);
    EXPECT_EQ(zero.error->code, ErrorCode::LimitExceeded);
}

class StubDecompiler final : public viewer::IDecompiler {
public:
    viewer::DecompileStatus status{viewer::DecompileStatus::Ready};
    bool throws{};
    std::stop_source* cancel{};
    Snapshot expected_image{};
    viewer::DecompiledUnit decompile(const viewer::DecompileRequest& input, std::stop_token token) const override {
        EXPECT_FALSE(input.fallback_graph.nodes.empty());
        EXPECT_FALSE(input.binary_sha256.empty());
        EXPECT_FALSE(input.symbols.empty());
        EXPECT_TRUE(input.force_reanalyze);
        if (expected_image) {
            const auto bytes = expected_image->raw_bytes();
            EXPECT_TRUE(std::ranges::equal(input.image_bytes, bytes));
            EXPECT_NE(input.image_bytes.data(), bytes.data());
        } else {
            EXPECT_TRUE(input.image_bytes.empty());
        }
        if (throws) throw std::runtime_error("backend error");
        if (cancel) {
            cancel->request_stop();
            EXPECT_TRUE(token.stop_requested());
        }
        return {.status = status, .provider = "stub", .diagnostic = "provider message",
                .lines = {{.address = input.address, .text = "test", .ranges = {{input.address, 1}}}},
                .types = {{.name = "T"}}};
    }
};

TEST(OfflineDecompile, OnlyCompleteRecordsConsumeTheSharedPayloadBudget) {
    auto session = viewer::BinaryDissectionSession::open(matrix_elf("x86_64-64"));
    ASSERT_TRUE(session);
    OperationRequest<FunctionDecompile> req{.snapshot = session->snapshot(), .input = NameSelector{"first"}};
    req.options = {.provider = "stub", .force_reanalyze = true};
    StubDecompiler stub;
    stub.expected_image = req.snapshot;
    DecompileBinding binding{.info = {"stub", "2", ProviderState::Usable, {}},
                              .implementation = &stub, .needs_image_bytes = true};
    // "test" and newline + address + one range. Type T has a size, four flags and one name byte.
    constexpr auto line_bytes = 5u + 8u + 16u;
    constexpr auto type_bytes = 8u + 4u + 1u;
    for (const auto budget : {type_bytes - 1, type_bytes, line_bytes - 1, line_bytes,
                              line_bytes + type_bytes - 1, line_bytes + type_bytes}) {
        req.limits.result_bytes = budget;
        const auto result = decompile_function(req, {}, &binding);
        ASSERT_TRUE(result.value);
        const auto& unit = result.value->unit;
        EXPECT_EQ(unit.lines.size(), budget >= line_bytes ? 1u : 0u);
        const auto remaining = budget >= line_bytes ? budget - line_bytes : budget;
        EXPECT_EQ(unit.types.size(), remaining >= type_bytes ? 1u : 0u);
        if (budget < line_bytes + type_bytes) EXPECT_EQ(result.status, OutcomeStatus::Partial);
    }
}

TEST(OfflineDecompile, ExplicitProviderNeverFallsBackAndErrorsKeepTheirStage) {
    using enum viewer::DecompileStatus;
    auto session = viewer::BinaryDissectionSession::open(matrix_elf("x86_64-64"));
    ASSERT_TRUE(session);
    OperationRequest<FunctionDecompile> req{.snapshot = session->snapshot(), .input = NameSelector{"first"}};
    req.options = {.provider = "stub", .force_reanalyze = true};
    const auto missing = decompile_function(req);
    ASSERT_TRUE(missing.error);
    EXPECT_EQ(missing.error->code, ErrorCode::ProviderUnavailable);
    StubDecompiler stub;
    DecompileBinding binding{.info = {"stub", "2", ProviderState::Unsupported, "wrong ISA"},
                              .implementation = &stub};
    const auto unsupported = decompile_function(req, {}, &binding);
    ASSERT_TRUE(unsupported.error);
    EXPECT_EQ(unsupported.error->code, ErrorCode::ProviderUnsupported);
    binding.info.state = ProviderState::Usable;
    for (const auto& [native, code] : std::array{
             std::pair{Unavailable, ErrorCode::ProviderUnavailable},
             std::pair{Unsupported, ErrorCode::ProviderUnsupported},
             std::pair{NoFunction, ErrorCode::ProviderNoFunction},
             std::pair{Timeout, ErrorCode::ProviderTimeout},
             std::pair{Cancelled, ErrorCode::JobCancelled},
             std::pair{Failed, ErrorCode::ProviderFailed}}) {
        stub.status = native;
        const auto result = decompile_item(req, 3, {}, &binding);
        ASSERT_TRUE(result.item.function);
        ASSERT_TRUE(result.item.unit);
        ASSERT_TRUE(result.item.error);
        EXPECT_EQ(result.item.unit->status, native);
        EXPECT_EQ(result.item.error->code, code);
        EXPECT_EQ(result.item.error->provider, "stub");
        EXPECT_EQ(result.item.error->stage, "function.decompile");
        EXPECT_EQ(result.item.error->message, "provider message");
        EXPECT_EQ(result.provider.version, "2");
    }
    stub.status = Ready;
    req.options.settings["flavor"] = "second";
    const auto unmatched = decompile_function(req, {}, &binding);
    ASSERT_TRUE(unmatched.error);
    EXPECT_EQ(unmatched.error->code, ErrorCode::RequestInvalid);
    binding.settings = req.options.settings;
    const auto configured = decompile_function(req, {}, &binding);
    ASSERT_TRUE(configured.value);
    req.options.settings.clear();
    binding.settings.clear();
    const auto defaults = decompile_function(req, {}, &binding);
    ASSERT_TRUE(defaults.value);
    EXPECT_NE(configured.value->provider.options_sha256, defaults.value->provider.options_sha256);
    stub.throws = true;
    const auto failure = decompile_function(req, {}, &binding);
    ASSERT_TRUE(failure.error);
    EXPECT_EQ(failure.error->code, ErrorCode::ProviderFailed);
    EXPECT_FALSE(failure.value);
    stub.throws = false;
    stub.status = Ready;
    std::stop_source cancel;
    stub.cancel = &cancel;
    const auto late = decompile_function(req, cancel.get_token(), &binding);
    EXPECT_EQ(late.status, OutcomeStatus::Cancelled);
    EXPECT_FALSE(late.value);
}

TEST(OfflineDecompile, RequestErrorsAndConcurrentSnapshotReaders) {
    OperationRequest<FunctionDecompile> req{.input = NameSelector{"first"}};
    const auto invalid = decompile_function(req);
    ASSERT_TRUE(invalid.error);
    EXPECT_EQ(invalid.error->code, ErrorCode::RequestInvalid);
    {
        auto session = viewer::BinaryDissectionSession::open(matrix_elf("x86_64-64"));
        ASSERT_TRUE(session);
        req.snapshot = session->snapshot();
    }
    std::stop_source source;
    source.request_stop();
    const auto cancelled = decompile_function(req, source.get_token());
    ASSERT_TRUE(cancelled.error);
    EXPECT_EQ(cancelled.error->code, ErrorCode::JobCancelled);
    req.limits.per_item_timeout = std::chrono::milliseconds{0};
    const auto expired = decompile_function(req);
    ASSERT_TRUE(expired.error);
    EXPECT_EQ(expired.error->code, ErrorCode::JobDeadlineExceeded);
    req.limits = {};
    req.input = NameSelector{"this_name_does_not_exist"};
    const auto absent = decompile_function(req);
    ASSERT_TRUE(absent.error);
    EXPECT_EQ(absent.error->code, ErrorCode::SelectorNotFound);
    req.input = NameSelector{"first"};
    std::array<std::future<OperationResult<FunctionDecompile>>, 8> readers;
    for (auto& reader : readers)
        reader = std::async(std::launch::async, [req] { return decompile_function(req); });
    const auto expected = decompile_function(req);
    ASSERT_TRUE(expected.value);
    for (auto& reader : readers) {
        const auto result = reader.get();
        ASSERT_TRUE(result.value);
        EXPECT_EQ(result.snapshot, expected.snapshot);
        const auto& lines = result.value->unit.lines;
        ASSERT_EQ(lines.size(), expected.value->unit.lines.size());
        for (std::size_t i = 0; i < lines.size(); ++i) {
            EXPECT_EQ(lines[i].address, expected.value->unit.lines[i].address);
            EXPECT_EQ(lines[i].text, expected.value->unit.lines[i].text);
        }
    }
}

TEST(FunctionResolve, DuplicateExactEntriesAreOrderedAndFailAcrossConsumers) {
    const peelf_test::ScopedTempDir dir("duplicate_function");
    const auto path = dir.path() / "duplicates.elf";
    std::ifstream input(matrix_elf("x86_64-64"), std::ios::binary);
    std::string bytes(std::istreambuf_iterator<char>{input}, {});
    const auto first = bytes.find(std::string_view{"\0first\0", 7});
    ASSERT_NE(first, std::string::npos);
    bytes.replace(first + 1, 5, "leaf\0", 5);
    {
        std::ofstream file(path, std::ios::binary);
        ASSERT_TRUE(file.write(bytes.data(), static_cast<std::streamsize>(bytes.size())));
    }
    auto session = viewer::BinaryDissectionSession::open(path);
    ASSERT_TRUE(session) << session.error().message;
    OperationRequest<FunctionResolve> request{.request_id = "duplicate", .snapshot = session->snapshot(),
                                              .input = NameSelector{"leaf"}};
    auto result = resolve_function(request);
    ASSERT_TRUE(result.valid_outcome());
    ASSERT_TRUE(result.error);
    EXPECT_EQ(result.error->code, ErrorCode::SelectorAmbiguous);
    ASSERT_EQ(result.error->candidates.size(), 2u);
    EXPECT_LT(result.error->candidates.front().entry_va(), result.error->candidates.back().entry_va());
    for (const auto& candidate : result.error->candidates) {
        EXPECT_EQ(candidate.name, "leaf");
        EXPECT_NE(candidate.extent.size, 0u);
    }
    const auto rejected = decompile_function({.snapshot = request.snapshot, .input = request.input});
    ASSERT_TRUE(rejected.error);
    EXPECT_FALSE(rejected.value);
    EXPECT_EQ(rejected.error->code, ErrorCode::SelectorAmbiguous);
    ASSERT_EQ(rejected.error->candidates.size(), result.error->candidates.size());
    for (std::size_t i = 0; i < result.error->candidates.size(); ++i)
        EXPECT_EQ(rejected.error->candidates[i].entry_va(), result.error->candidates[i].entry_va());

    request.limits.unique_functions = 1;
    const auto limited = resolve_function(request);
    ASSERT_TRUE(limited.error);
    EXPECT_EQ(limited.error->code, ErrorCode::SelectorAmbiguous);
    ASSERT_EQ(limited.error->candidates.size(), 1u);
    EXPECT_EQ(limited.error->candidates.front().entry_va(), result.error->candidates.front().entry_va());
    request.input = NameSelector{"lea", true};
    ASSERT_TRUE(resolve_function(request).error);
    EXPECT_EQ(resolve_function(request).error->code, ErrorCode::SelectorAmbiguous);
    request.input = NameSelector{"lea"};
    ASSERT_TRUE(resolve_function(request).error);
    EXPECT_EQ(resolve_function(request).error->code, ErrorCode::SelectorNotFound);

    const auto path_text = path.string();
    std::string out, err;
    const auto check = [&](std::initializer_list<std::string_view> args) {
        (void)run_cli(args, out, err);
        EXPECT_NE((out + err).find("selector.ambiguous"), std::string::npos) << out << err;
    };
    check({"--headless", path_text, "--graph", "cfg", "--symbol", "leaf", "--graph-format", "json"});
    check({"--headless", path_text, "--decompile", "leaf", "--format", "json"});
    check({"--headless", path_text, "--dissect", "leaf", "--format", "json"});
    const auto xrefs = session->harvest_xrefs("leaf");
    ASSERT_FALSE(xrefs);
    EXPECT_NE(xrefs.error().message.find("selector.ambiguous"), std::string::npos);
}

TEST(FunctionResolve, EntryAndContainingDifferAndAddressSpacesAgree) {
    auto session = viewer::BinaryDissectionSession::open(matrix_elf("x86_64-64"));
    ASSERT_TRUE(session);
    OperationRequest<FunctionResolve> req{.request_id = "first", .snapshot = session->snapshot(),
                                         .input = NameSelector{"first"}};
    const auto named = resolve_function(req);
    ASSERT_TRUE(named.value);
    EXPECT_EQ(named.request_id, req.request_id);
    EXPECT_EQ(named.snapshot, req.snapshot->id());
    const auto va = named.value->entry_va();
    ASSERT_GT(named.value->extent.size, 1u);
    req.input = AddressSelector{.value = va + 1};
    auto inside = resolve_function(req);
    ASSERT_TRUE(inside.error);
    EXPECT_EQ(inside.error->code, ErrorCode::SelectorNotAnEntry);
    ASSERT_EQ(inside.error->candidates.size(), 1u);
    EXPECT_EQ(inside.error->candidates.front().entry_va(), va);
    req.input = AddressSelector{.value = va + 1, .match = AddressMatch::Containing};
    req.limits.function_bytes = 1;
    auto containing = resolve_function(req);
    ASSERT_TRUE(containing.value);
    EXPECT_EQ(containing.value->entry_va(), va);
    EXPECT_TRUE(containing.value->extent.truncated);
    EXPECT_EQ(containing.value->extent.size, 1u);
    req.input = AddressSelector{AddressSpace::FileOffset, named.value->extent.file_offset};
    auto by_offset = resolve_function(req);
    ASSERT_TRUE(by_offset.value);
    EXPECT_EQ(by_offset.value->entry_va(), va);
    req.input = AddressSelector{AddressSpace::RelativeVirtualAddress, va - session->image().image_base()};
    auto by_rva = resolve_function(req);
    ASSERT_TRUE(by_rva.value);
    EXPECT_EQ(by_rva.value->entry_va(), va);
    req.input = AddressSelector{AddressSpace::RelativeVirtualAddress, std::numeric_limits<std::uint64_t>::max()};
    const auto overflow = resolve_function(req);
    ASSERT_TRUE(overflow.error);
    EXPECT_EQ(overflow.error->code, ErrorCode::AddressUnmapped);
    req.input = AddressSelector{.value = va, .decode_mode = DecodeMode::Thumb};
    const auto wrong_mode = resolve_function(req);
    ASSERT_TRUE(wrong_mode.error);
    EXPECT_EQ(wrong_mode.error->code, ErrorCode::RequestInvalid);
}

TEST(FunctionResolve, UserNameWinsAndEntryPointRemainsAnAlias) {
    auto image = peelf::storage::load_file(std::filesystem::path(PEELF_TEST_FIXTURES_DIR) /
                                           "known-win-x64.exe", peelf::storage::image_limit);
    ASSERT_TRUE(image);
    auto original = AnalysisSnapshot::from_bytes(*image);
    ASSERT_TRUE(original);
    OperationRequest<FunctionResolve> req{.snapshot = *original, .input = NameSelector{"Entry Point"}};
    const auto entry = resolve_function(req);
    ASSERT_TRUE(entry.value);
    EXPECT_EQ(entry.value->name, "known_export");
    EXPECT_TRUE(std::ranges::contains(entry.value->aliases, "Entry Point"));
    SnapshotAnnotations labels;
    labels.names.emplace(entry.value->entry_va(), "my_entry");
    const auto edited = AnalysisSnapshot::from_bytes(*image, {}, 0, std::move(labels));
    ASSERT_TRUE(edited);
    req.snapshot = *edited;
    req.input = NameSelector{"known_export"};
    auto renamed = resolve_function(req);
    ASSERT_TRUE(renamed.value);
    EXPECT_EQ(renamed.value->name, "my_entry");
    EXPECT_TRUE(std::ranges::contains(renamed.value->aliases, "known_export"));
    req.input = NameSelector{"my_entry"};
    const auto user = resolve_function(req);
    ASSERT_TRUE(user.value);
    EXPECT_EQ(user.value->entry_va(), entry.value->entry_va());
    req.limits.deadline = std::chrono::steady_clock::time_point{};
    const auto late = resolve_function(req);
    ASSERT_TRUE(late.error);
    EXPECT_EQ(late.error->code, ErrorCode::JobDeadlineExceeded);
}

TEST(FunctionResolve, SyntheticEntryIsBoundedByTheNextKnownSymbol) {
    auto session = viewer::BinaryDissectionSession::open(
        std::filesystem::path(PEELF_TEST_FIXTURES_DIR) / "hello.elf");
    ASSERT_TRUE(session);
    // The start routine ends at 0x1086. Padding precedes the next function at 0x1090.
    OperationRequest<FunctionResolve> req{.snapshot = session->snapshot(),
        .input = AddressSelector{.value = 0x1088}};
    const auto result = resolve_function(req);
    ASSERT_TRUE(result.value) << result.error->message;
    EXPECT_EQ(result.value->name, "sub_1088");
    EXPECT_EQ(result.value->extent.source, viewer::FunctionExtentSource::Synthetic);
    EXPECT_LE(result.value->extent.size, 8u);
    EXPECT_GT(result.value->extent.size, 0u);
}

TEST(OfflineDecompile, ThumbAddressSelectsTheSameBytesAsExplicitMode) {
    auto session = viewer::BinaryDissectionSession::open(matrix_elf("arm-32"));
    ASSERT_TRUE(session);
    const auto entry = session->image().entry_point() & ~std::uint64_t{1};
    OperationRequest<FunctionDecompile> req{.snapshot = session->snapshot(),
                                            .input = AddressSelector{.value = entry | 1u}};
    const auto tagged = decompile_function(req);
    ASSERT_TRUE(tagged.value) << tagged.error->message;
    EXPECT_EQ(tagged.value->function.entry_va(), entry);
    EXPECT_EQ(tagged.value->function.decode_mode, DecodeMode::Thumb);
    req.input = AddressSelector{.value = entry, .decode_mode = DecodeMode::Thumb};
    const auto explicit_mode = decompile_function(req);
    ASSERT_TRUE(explicit_mode.value) << explicit_mode.error->message;
    const auto& lines = tagged.value->unit.lines;
    ASSERT_FALSE(lines.empty());
    ASSERT_EQ(lines.size(), explicit_mode.value->unit.lines.size());
    for (std::size_t i = 0; i < lines.size(); ++i) {
        EXPECT_EQ(lines[i].address, explicit_mode.value->unit.lines[i].address);
        EXPECT_EQ(lines[i].text, explicit_mode.value->unit.lines[i].text);
    }
}

TEST(FunctionResolve, ArmLowBitSelectsThumbWithoutShiftingTheBytes) {
    auto session = viewer::BinaryDissectionSession::open(matrix_elf("arm-32"));
    ASSERT_TRUE(session);
    auto odd = session->image().entry_point() | 1u;
    OperationRequest<FunctionResolve> req{.snapshot = session->snapshot(), .input = AddressSelector{.value = odd}};
    const auto selected = resolve_function(req);
    ASSERT_TRUE(selected.value) << selected.error->message;
    EXPECT_EQ(selected.value->entry_va(), odd - 1);
    EXPECT_EQ(selected.value->decode_mode, DecodeMode::Thumb);
    EXPECT_EQ(selected.value->extent.file_offset, session->image().virtual_address_to_file_offset(odd - 1));
    req.input = AddressSelector{.value = odd, .decode_mode = DecodeMode::Default};
    const auto conflict = resolve_function(req);
    ASSERT_TRUE(conflict.error);
    EXPECT_EQ(conflict.error->code, ErrorCode::RequestInvalid);
}
} // namespace
