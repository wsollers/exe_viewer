// The bundled Ghidra engine: the adapter in the viewer, and the real helper program.
#include <gtest/gtest.h>

#include "test_temp_dir.hpp"

#include <peelf/analysis/decompile/ghidra_engine_decompiler.hpp>
#include <peelf/images/common/binary_image.hpp>
#include <peelf/symbols/index/symbol_index.hpp>

#include <algorithm>
#include <array>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <string>
#include <vector>

using namespace viewer;

namespace {

std::string joined(const DecompiledUnit& unit) {
    std::string text;
    for (const auto& line : unit.lines)
        text += line.text + '\n';
    return text;
}

class StubRunner final : public IBackendRunner {
  public:
    BackendProcessResult response{0, false, false};
    std::string output;
    mutable std::string job;
    mutable std::vector<std::string> arguments;
    BackendProcessResult run(const std::filesystem::path&, const std::vector<std::string>& args,
                             std::chrono::milliseconds timeout, std::stop_token) const override {
        EXPECT_EQ(timeout, GhidraEngineDecompiler::default_timeout);
        arguments = args;
        if (args.size() != 4)
            return {-1, false, false};
        std::ifstream file(args[1], std::ios::binary);
        job.assign(std::istreambuf_iterator<char>(file), {});
        if (!output.empty())
            std::ofstream(args[3], std::ios::binary) << output;
        return response;
    }
};

// A location that passes the availability check. The stub runner never starts it.
GhidraEngineDecompiler::Location placeholder(const std::filesystem::path& folder) {
    std::filesystem::create_directories(folder / "languages");
    std::ofstream(folder / "engine") << "placeholder";
    return {.executable = folder / "engine", .languages = folder / "languages"};
}

DecompileRequest return_42_request() {
    DecompileRequest request;
    request.architecture = peelf::Architecture::X86_64;
    request.address = 0x401000;
    request.image_bytes = {0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3}; // mov eax, 42; ret
    request.function_size = request.image_bytes.size();
    return request;
}

} // namespace

TEST(GhidraEngine, ChoosesTheLanguageForEveryProcessor) {
    using enum peelf::Architecture;
    using enum peelf::Endianness;
    EXPECT_EQ(ghidra_language_id(X86_64, Little, peelf::Format::ELF), "x86:LE:64:default:gcc");
    EXPECT_EQ(ghidra_language_id(X86_64, Little, peelf::Format::PE), "x86:LE:64:default:windows");
    EXPECT_EQ(ghidra_language_id(ARM, Big, peelf::Format::ELF), "ARM:BE:32:v8:default");
    EXPECT_EQ(ghidra_language_id(MIPS64, Big, peelf::Format::ELF), "MIPS:BE:64:default:default");
    EXPECT_EQ(ghidra_language_id(RISCV64, Little, peelf::Format::ELF), "RISCV:LE:64:default:gcc");
    EXPECT_TRUE(ghidra_language_id(RISCV64, Big, peelf::Format::ELF).empty());
    EXPECT_TRUE(ghidra_language_id(Unknown, Little, peelf::Format::ELF).empty());
}

TEST(GhidraEngine, JobDescribesMemorySymbolsAndTypes) {
    auto request = return_42_request();
    request.layout.regions = {{.address = 0x400000,
                               .memory_size = 0x2000,
                               .file_offset = 0,
                               .file_size = 0x1800,
                               .writable = false,
                               .executable = true}};
    request.layout.import_slots = {{.address = 0x403000, .name = "puts", .data = false}};
    request.symbols.push_back(
        {.name = "root", .virtual_address = 0x401000, .size = 6, .function = true});
    request.symbols.push_back(
        {.name = "root", .virtual_address = 0x401004, .function = true}); // A branch target.
    request.symbols.push_back({.name = "a b\n", .virtual_address = 0x401100, .function = true});
    request.types.push_back({.name = "Pair",
                             .size = 8,
                             .members = {{.name = "low", .type = "int", .offset = 0, .size = 4}}});
    request.prototypes.push_back(
        {.address = 0x401100,
         .prototype = {.return_type = "int",
                       .return_storage_type = {},
                       .parameters = {{.name = "p", .type = "int", .storage_type = "int"}},
                       .variadic = true,
                       .calling_convention = {}}});
    const auto job = encode_ghidra_engine_job(request, "x86:LE:64:default:gcc");
    EXPECT_TRUE(job.starts_with("PEELF_ENGINE 1\n")) << job;
    EXPECT_NE(job.find("\n4198400 6 0\n"), std::string::npos) << job;
    EXPECT_NE(job.find("regions 1\n4194304 8192 0 6144 0 1\n"), std::string::npos) << job;
    EXPECT_NE(job.find("symbols 3\n"), std::string::npos) << job;
    // Names are hexadecimal, so spaces and line breaks cannot change the format.
    EXPECT_NE(job.find("4198656 0 1 0 6120620a\n"), std::string::npos) << job;
    EXPECT_NE(job.find("4206592 0 2 0 70757473\n"), std::string::npos) << job;
    // Each type name is written once: "int" is number 0 and the empty name is number 1.
    EXPECT_NE(job.find("type_names 2\n696e74\n-\n"
                       "prototypes 1\n4198656 1 - 0 1 parameters 1 70 0 0\n"),
              std::string::npos)
        << job;
    EXPECT_NE(job.find("types 1\n50616972 8 0 members 1\n0 4 6c6f77 696e74\n"), std::string::npos)
        << job;
}

TEST(GhidraEngine, AdapterReportsEveryOutcome) {
    peelf_test::ScopedTempDir folder("peelf_engine_adapter");
    StubRunner runner;
    const auto request = return_42_request();
    EXPECT_EQ(GhidraEngineDecompiler({folder / "missing", folder / "missing"}, runner)
                  .decompile(request)
                  .status,
              DecompileStatus::Unavailable);

    const GhidraEngineDecompiler engine(placeholder(folder.path()), runner);
    runner.output = "PEELF_DECOMPILE 2 ready \"\" 1 4198400 \"return 42;\"";
    const auto unit = engine.decompile(request);
    EXPECT_EQ(unit.status, DecompileStatus::Ready) << unit.diagnostic;
    EXPECT_EQ(unit.provider, GhidraEngineDecompiler::provider_name);
    EXPECT_TRUE(runner.job.starts_with("PEELF_ENGINE 1\n"));
    ASSERT_EQ(runner.arguments.size(), 4u);
    EXPECT_FALSE(std::filesystem::exists(runner.arguments[1]))
        << "the temporary input must be removed";

    runner.output = "garbage";
    EXPECT_EQ(engine.decompile(request).status, DecompileStatus::Failed);
    runner.output.clear();
    EXPECT_EQ(engine.decompile(request).status, DecompileStatus::Failed);
    runner.response = {-1, true, false};
    EXPECT_EQ(engine.decompile(request).status, DecompileStatus::Timeout);
    runner.response = {-1, false, true};
    EXPECT_EQ(engine.decompile(request).status, DecompileStatus::Cancelled);
    runner.response = {-1, false, false};
    EXPECT_EQ(engine.decompile(request).status, DecompileStatus::Unavailable);

    auto unsupported = request;
    unsupported.architecture = peelf::Architecture::Unknown;
    EXPECT_EQ(engine.decompile(unsupported).status, DecompileStatus::Unsupported);
    auto empty = request;
    empty.image_bytes.clear();
    EXPECT_EQ(engine.decompile(empty).status, DecompileStatus::Failed);
    std::stop_source stop;
    stop.request_stop();
    EXPECT_EQ(engine.decompile(request, stop.get_token()).status, DecompileStatus::Cancelled);
}

TEST(GhidraEngine, FallbackExplainsWhyTheEngineWasNotUsed) {
    peelf_test::ScopedTempDir folder("peelf_engine_fallback");
    StubRunner runner;
    runner.response = {-1, true, false};
    const GhidraEngineDecompiler engine(placeholder(folder.path()), runner);
    auto request = return_42_request();
    request.fallback_graph.nodes.push_back(
        {.id = "bb0",
         .label = "entry",
         .instructions = {{0x401000, "mov", "eax, 0x2a"}, {0x401005, "ret", ""}}});
    const auto unit = GhidraEngineWithFallback(engine).decompile(request);
    ASSERT_EQ(unit.status, DecompileStatus::Ready) << unit.diagnostic;
    EXPECT_NE(unit.provider, GhidraEngineDecompiler::provider_name);
    EXPECT_NE(unit.diagnostic.find("60 seconds"), std::string::npos) << unit.diagnostic;

    runner.response = {-1, false, true};
    EXPECT_EQ(GhidraEngineWithFallback(engine).decompile(request).status,
              DecompileStatus::Cancelled);
}

TEST(GhidraEngine, SettingsRememberTheProvider) {
    peelf_test::ScopedTempDir folder("peelf_engine_settings");
    DecompilerSettings settings;
    EXPECT_NE(settings.provider, DecompilerProvider::GhidraEngine)
        << "the default provider must not change";
    settings.provider = DecompilerProvider::GhidraEngine;
    ASSERT_TRUE(save_decompiler_settings(folder / "settings.ini", settings));
    const auto restored = read_decompiler_settings(folder / "settings.ini");
    ASSERT_TRUE(restored);
    EXPECT_EQ(restored->provider, DecompilerProvider::GhidraEngine);
}

#ifdef PEELF_GHIDRA_ENGINE_EXECUTABLE
namespace {

GhidraEngineDecompiler::Location real_engine() {
    const std::filesystem::path executable = PEELF_GHIDRA_ENGINE_EXECUTABLE;
    return {.executable = executable, .languages = executable.parent_path() / "resources/ghidra"};
}

DecompiledUnit run_engine(const DecompileRequest& request) {
    const BackendRunner runner;
    return GhidraEngineDecompiler(real_engine(), runner).decompile(request);
}

class GhidraEngineFixtures : public ::testing::TestWithParam<const char*> {};

} // namespace

TEST_P(GhidraEngineFixtures, NamesTheCallAndTheParameter) {
    const auto path = std::filesystem::path(PEELF_BIN_MATRIX_DIR) / GetParam();
    DecompileRequest request;
    std::ifstream file(path, std::ios::binary);
    request.image_bytes.assign(std::istreambuf_iterator<char>(file), {});
    const auto image = peelf::open_binary_image(request.image_bytes);
    ASSERT_TRUE(image) << image.error().message;
    const auto symbols = SymbolIndex::build(**image);
    const auto* first = symbols.find_by_name("first");
    ASSERT_TRUE(first != nullptr && first->virtual_address);
    request.address = *first->virtual_address;
    request.function_size = first->size;
    request.architecture = (*image)->architecture();
    request.endianness = (*image)->endianness();
    request.symbols.assign(symbols.records().begin(), symbols.records().end());
    request.layout = describe_image_layout(**image, symbols);
    const auto unit = run_engine(request);
    ASSERT_EQ(unit.status, DecompileStatus::Ready) << unit.diagnostic;
    const auto text = joined(unit);
    EXPECT_NE(text.find("leaf("), std::string::npos) << text;
    EXPECT_NE(text.find("+ 1"), std::string::npos) << text;
    EXPECT_TRUE(std::ranges::any_of(unit.lines, [&](const auto& line) {
        return line.address && *line.address >= request.address;
    })) << text;
}
INSTANTIATE_TEST_SUITE_P(
    BinMatrix, GhidraEngineFixtures,
    ::testing::Values("elf-linux-arm-32-le-callgraph.elf", "elf-linux-arm-32-le-callgraph.so",
                      "elf-linux-arm64-64-le-callgraph.elf", "elf-linux-arm64-64-le-callgraph.so",
                      "elf-linux-mips-32-be-callgraph.elf", "elf-linux-mips-32-be-callgraph.so",
                      "elf-linux-mips64-64-be-callgraph.elf", "elf-linux-mips64-64-be-callgraph.so",
                      "elf-linux-ppc-32-be-callgraph.elf", "elf-linux-ppc-32-be-callgraph.so",
                      "elf-linux-ppc64-64-be-callgraph.elf", "elf-linux-ppc64-64-be-callgraph.so",
                      "elf-linux-riscv64-64-le-callgraph.elf",
                      "elf-linux-riscv64-64-le-callgraph.so", "elf-linux-x86-32-le-callgraph.elf",
                      "elf-linux-x86-32-le-callgraph.so", "elf-linux-x86_64-64-le-callgraph.elf",
                      "elf-linux-x86_64-64-le-callgraph.so", "pe-windows-x86-32-le-callgraph.dll",
                      "pe-windows-x86_64-64-le-callgraph.dll"));

TEST(GhidraEngineProgram, DecompilesBytesWithoutAnImage) {
    const auto unit = run_engine(return_42_request());
    ASSERT_EQ(unit.status, DecompileStatus::Ready) << unit.diagnostic;
    EXPECT_NE(joined(unit).find("return 0x2a;"), std::string::npos) << joined(unit);
}

TEST(GhidraEngineProgram, StopsAfterACallThatNeverReturns) {
    auto request = return_42_request();
    request.image_bytes = {
        0xe8, 0x0b, 0x00, 0x00, 0x00,                         // 401000: call 401010 (exit)
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,       // Padding.
        0x90, 0x90, 0x90, 0xb8, 0x99, 0x00, 0x00, 0x00, 0xc3, // 401010: mov eax, 0x99; ret
    };
    request.function_size = 5;
    request.symbols.push_back(
        {.name = "stop_now", .virtual_address = 0x401000, .size = 5, .function = true});
    request.symbols.push_back({.name = "exit", .virtual_address = 0x401010, .function = true});
    const auto unit = run_engine(request);
    ASSERT_EQ(unit.status, DecompileStatus::Ready) << unit.diagnostic;
    const auto text = joined(unit);
    EXPECT_NE(text.find("exit("), std::string::npos) << text;
    EXPECT_EQ(text.find("0x99"), std::string::npos) << text;
}

TEST(GhidraEngineProgram, StopsAtTheNextFunctionAfterAnIndirectCall) {
    auto request = return_42_request();
    request.image_bytes = {
        0xff, 0xd0,                         // 401000: call rax
        0x66, 0x90,                         // Padding.
        0xb8, 0x99, 0x00, 0x00, 0x00, 0xc3, // 401004: another function
    };
    request.function_size = 2;
    request.symbols.push_back(
        {.name = "report", .virtual_address = 0x401000, .size = 2, .function = true});
    request.symbols.push_back(
        {.name = "next", .virtual_address = 0x401004, .size = 6, .function = true});
    const auto unit = run_engine(request);
    ASSERT_EQ(unit.status, DecompileStatus::Ready) << unit.diagnostic;
    EXPECT_EQ(joined(unit).find("0x99"), std::string::npos) << joined(unit);
}

TEST(GhidraEngineProgram, RejectsAddressesOutsideTheImage) {
    auto request = return_42_request();
    request.layout.regions = {{.address = 0x500000,
                               .memory_size = 0x1000,
                               .file_offset = 0,
                               .file_size = 6,
                               .writable = false,
                               .executable = true}};
    const auto unit = run_engine(request);
    EXPECT_NE(unit.status, DecompileStatus::Ready);
    EXPECT_FALSE(unit.diagnostic.empty());
}

TEST(GhidraEngineProgram, SurvivesMalformedInput) {
    peelf_test::ScopedTempDir folder("peelf_engine_malformed");
    const auto job = folder / "job.txt";
    const auto image = folder / "image.bin";
    const auto output = folder / "result.txt";
    std::ofstream(image, std::ios::binary) << "\xc3";
    const auto valid = encode_ghidra_engine_job(return_42_request(), "x86:LE:64:default:gcc");
    const auto location = real_engine();
    const BackendRunner runner;
    for (const std::string& text :
         {std::string{}, std::string("PEELF_ENGINE 9\n"), valid.substr(0, valid.size() / 2),
          std::string("PEELF_ENGINE 1\n7838\n1 1 0\n- -\nregions 99999999999\n")}) {
        std::filesystem::remove(output);
        std::ofstream(job, std::ios::binary | std::ios::trunc) << text;
        const auto process =
            runner.run(location.executable,
                       {location.languages.string(), job.string(), image.string(), output.string()},
                       std::chrono::seconds(20), {});
        EXPECT_FALSE(process.timed_out);
        std::ifstream file(output, std::ios::binary);
        const std::string result{std::istreambuf_iterator<char>(file), {}};
        EXPECT_NE(parse_decompiler_output(result).status, DecompileStatus::Ready) << text;
    }
}

#ifdef PEELF_VIEWER_EXE
TEST(GhidraEngineProgram, CommandLineUsesTheBundledEngine) {
    peelf_test::ScopedTempDir folder("peelf_engine_cli");
    const auto output = folder / "out.c";
    const auto fixture =
        std::filesystem::path(PEELF_BIN_MATRIX_DIR) / "elf-linux-x86_64-64-le-callgraph.so";
    const BackendRunner runner;
    const auto run = [&](const std::string& provider) {
        return runner
            .run(PEELF_VIEWER_EXE,
                 {"--headless", fixture.string(), "--decompile", "first", "--provider", provider,
                  "--output", output.string()},
                 std::chrono::seconds(60), {})
            .exit_code;
    };
    ASSERT_EQ(run("ghidra-engine"), 0);
    std::ifstream file(output);
    const std::string text{std::istreambuf_iterator<char>(file), {}};
    EXPECT_NE(text.find("provider=Ghidra engine (bundled)"), std::string::npos) << text;
    EXPECT_NE(run("no-such-provider"), 0);
}
#endif
#endif
