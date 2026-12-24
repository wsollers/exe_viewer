// SPDX-License-Identifier: BSD-2-Clause
#include <gtest/gtest.h>

#include <peelf/analysis/dissection/binary_dissection.hpp>
#include <peelf/cli/headless_cli.hpp>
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
