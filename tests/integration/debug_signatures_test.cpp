// Function declarations from DWARF and PDB files, and how the decompilers use them for a
// program on disk and for one inside a core file or a Windows crash dump.
#include <gtest/gtest.h>

#include "test_temp_dir.hpp"

#include <peelf/analysis/decompile/debug_signatures.hpp>
#include <peelf/analysis/decompile/ghidra_engine_decompiler.hpp>
#include <peelf/application/sessions/binary_model.hpp>
#include <peelf/images/common/binary_image.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <regex>
#include <string>
#include <string_view>
#include <vector>

using namespace viewer;

namespace {

using Bytes = std::vector<std::uint8_t>;

std::filesystem::path fixture(std::string_view name) {
    return std::filesystem::path(PEELF_TEST_FIXTURES_DIR) / "debug_calls" / name;
}

Bytes read_bytes(const std::filesystem::path& path) {
    std::ifstream file(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(file), {}};
}

void write_bytes(const std::filesystem::path& path, const Bytes& bytes) {
    std::ofstream(path, std::ios::binary)
        .write(reinterpret_cast<const char*>(bytes.data()),
               static_cast<std::streamsize>(bytes.size()));
}

void put(Bytes& out, std::uint64_t value, std::size_t size) {
    for (std::size_t i = 0; i < size; ++i)
        out.push_back(static_cast<std::uint8_t>(value >> (8 * i)));
}

void put_at(Bytes& out, std::size_t offset, std::uint64_t value, std::size_t size) {
    for (std::size_t i = 0; i < size; ++i)
        out.at(offset + i) = static_cast<std::uint8_t>(value >> (8 * i));
}

std::uint32_t read_u32(const Bytes& bytes, std::size_t offset) {
    std::uint32_t value = 0;
    for (std::size_t i = 0; i < 4; ++i)
        value |= static_cast<std::uint32_t>(bytes.at(offset + i)) << (8 * i);
    return value;
}

// The program as the loader places it in memory, from its first byte on.
Bytes mapped(const Bytes& file) {
    const auto image = peelf::open_binary_image(file);
    EXPECT_TRUE(image);
    Bytes memory(file.begin(), file.begin() + 0x400);
    const auto place = [&](std::uint64_t address, std::uint64_t memory_size, std::uint64_t offset,
                           std::uint64_t file_size) {
        const auto at = static_cast<std::size_t>(address - (*image)->image_base());
        memory.resize(std::max(memory.size(), at + static_cast<std::size_t>(memory_size)));
        std::copy_n(file.begin() + static_cast<std::ptrdiff_t>(offset),
                    std::min(file_size, memory_size),
                    memory.begin() + static_cast<std::ptrdiff_t>(at));
    };
    if ((*image)->format() == peelf::Format::ELF) {
        for (const auto& segment : (*image)->segments()) {
            if (segment.type == 1)
                place(segment.virtual_address, segment.virtual_size, segment.file_offset,
                      segment.file_size);
        }
    } else {
        for (const auto& section : (*image)->sections())
            place(section.virtual_address, section.virtual_size, section.file_offset,
                  section.file_size);
    }
    memory.resize((memory.size() + 0xfff) / 0x1000 * 0x1000);
    return memory;
}

Bytes core_file(const Bytes& memory, std::uint64_t base, const std::string& path) {
    Bytes notes;
    const auto note = [&](std::uint32_t type, const Bytes& content) {
        put(notes, 5, 4);
        put(notes, content.size(), 4);
        put(notes, type, 4);
        for (const char c : std::string_view("CORE\0\0\0\0", 8))
            notes.push_back(static_cast<std::uint8_t>(c));
        notes.insert(notes.end(), content.begin(), content.end());
        notes.resize((notes.size() + 3) / 4 * 4);
    };
    Bytes status(336);
    put_at(status, 32, 42, 4);             // Thread.
    put_at(status, 112 + 16 * 8, base, 8); // Instruction pointer.
    note(1, status);
    Bytes files;
    for (const std::uint64_t value :
         {std::uint64_t{1}, std::uint64_t{4096}, base, base + memory.size(), std::uint64_t{0}})
        put(files, value, 8);
    files.insert(files.end(), path.begin(), path.end());
    files.push_back(0);
    note(0x46494c45, files);

    Bytes core{0x7f, 'E', 'L', 'F', 2, 1, 1};
    core.resize(16);
    put(core, 4, 2);  // A core file
    put(core, 62, 2); // of an x86-64 process.
    put(core, 1, 4);
    put(core, 0, 8);
    put(core, 64, 8);
    put(core, 0, 8); // no sections
    put(core, 0, 4);
    for (const std::uint64_t value : {64u, 56u, 2u, 64u, 0u, 0u})
        put(core, value, 2);
    const std::uint64_t notes_at = 64 + 2 * 56;
    const auto header = [&](std::uint32_t type, std::uint32_t flags, std::uint64_t offset,
                            std::uint64_t address, std::uint64_t size) {
        put(core, type, 4);
        put(core, flags, 4);
        for (const std::uint64_t value : {offset, address, std::uint64_t{0}, size, size})
            put(core, value, 8);
        put(core, 4096, 8);
    };
    header(4, 4, notes_at, 0, notes.size());
    header(1, 5, notes_at + notes.size(), base, memory.size());
    core.insert(core.end(), notes.begin(), notes.end());
    core.insert(core.end(), memory.begin(), memory.end());
    return core;
}

Bytes windows_dump(const Bytes& file, const Bytes& memory, std::uint64_t base,
                   const std::string& path) {
    const auto headers = static_cast<std::size_t>(read_u32(file, 0x3c));
    const bool wide = file.at(headers + 4) == 0x64;
    Bytes dump;
    put(dump, 0x504d444d, 4);
    put(dump, 0xa793, 4);
    put(dump, 3, 4);
    put(dump, 32, 4);
    dump.resize(32 + 3 * 12);
    auto stream = [&, index = std::size_t{0}](std::uint32_t type, const Bytes& content) mutable {
        const std::size_t entry = 32 + 12 * index++;
        put_at(dump, entry, type, 4);
        put_at(dump, entry + 4, content.size(), 4);
        put_at(dump, entry + 8, dump.size(), 4);
        dump.insert(dump.end(), content.begin(), content.end());
    };
    const std::size_t name_at = dump.size();
    put(dump, path.size() * 2, 4);
    for (const char c : path)
        put(dump, static_cast<std::uint8_t>(c), 2);
    put(dump, 0, 2);
    // The record that names the PDB file, with its unique number.
    static constexpr std::string_view signature = "RSDS";
    const auto record = std::search(file.begin(), file.end(), signature.begin(), signature.end());
    EXPECT_NE(record, file.end());
    const auto record_end = std::find(record + 24, file.end(), std::uint8_t{0}) + 1;
    const std::size_t record_at = dump.size();
    dump.insert(dump.end(), record, record_end);

    Bytes system(56);
    put_at(system, 0, wide ? 9 : 0, 2);
    put_at(system, 8, 10, 4);
    put_at(system, 16, 22631, 4);
    put_at(system, 20, 2, 4);
    stream(7, system);
    Bytes module(4 + 108);
    put_at(module, 0, 1, 4);
    put_at(module, 4, base, 8);
    put_at(module, 4 + 8, memory.size(), 4);
    put_at(module, 4 + 16, read_u32(file, headers + 8), 4);
    put_at(module, 4 + 20, name_at, 4);
    put_at(module, 4 + 76, static_cast<std::uint64_t>(record_end - record), 4);
    put_at(module, 4 + 80, record_at, 4);
    stream(4, module);
    Bytes list;
    put(list, 1, 8);
    put(list, dump.size() + 32, 8);
    put(list, base, 8);
    put(list, memory.size(), 8);
    stream(9, list);
    dump.insert(dump.end(), memory.begin(), memory.end());
    return dump;
}

// What the Decompiler panel sends for the function called `name`.
DecompileRequest request_for(const BinaryModel& model, std::string_view name) {
    DecompileRequest request;
    const auto* image = model.image();
    if (image == nullptr) {
        ADD_FAILURE() << model.last_diagnostic();
        return request;
    }
    const auto& symbols = model.symbol_index();
    const auto* function = symbols.find_by_name(name);
    if (function == nullptr || !function->virtual_address) {
        ADD_FAILURE() << "no function " << name;
        return request;
    }
    request.address = *function->virtual_address;
    request.function_size = function->size;
    request.architecture = image->architecture();
    request.endianness = image->endianness();
    request.symbols.assign(symbols.records().begin(), symbols.records().end());
    request.types.assign(model.debug_types().begin(), model.debug_types().end());
    request.layout = describe_image_layout(*image, symbols);
    request.prototypes = describe_function_prototypes(model.debug_functions());
    const auto bytes = model.is_live_process() ? model.analysis_image_bytes() : model.bytes();
    request.image_bytes.assign(bytes.begin(), bytes.end());
    if (const auto* debug = find_debug_function(model.debug_functions(), request.address, name))
        request.debug_function = *debug;
    return request;
}

struct Program {
    std::string_view name;
    std::uint64_t dump_base; // Zero: open the file itself.

    friend std::ostream& operator<<(std::ostream& out, const Program& program) {
        return out << program.name << (program.dump_base != 0 ? " in a dump" : "");
    }
};

// Opens the program, or a dump of a process that ran it at another address than it prefers.
void open_program(const Program& program, const std::filesystem::path& folder, BinaryModel& model) {
    const auto path = fixture(program.name);
    auto opened = path;
    if (program.dump_base != 0) {
        const auto file = read_bytes(path);
        opened = folder / "crash.dmp";
        write_bytes(opened,
                    program.name.ends_with(".elf")
                        ? core_file(mapped(file), program.dump_base, path.string())
                        : windows_dump(file, mapped(file), program.dump_base, path.string()));
    }
    ASSERT_TRUE(model.load_file(opened.string())) << model.last_diagnostic();
    EXPECT_EQ(model.is_crash_dump(), program.dump_base != 0);
    if (program.dump_base != 0) {
        // The viewer never opens the files that a dump names. The user chooses the symbols.
        ASSERT_TRUE(model.image()) << model.last_diagnostic();
        const auto symbols = program.name.ends_with(".elf")
                                 ? path
                                 : std::filesystem::path(path).replace_extension(".pdb");
        const auto loaded = load_debug_symbols_file(symbols, *model.image());
        ASSERT_EQ(loaded.status, DebugSymbolLoadStatus::Loaded) << loaded.diagnostic;
        EXPECT_EQ(loaded.identity, peelf::IdentityVerdict::Verified);
        model.apply_debug_symbol_result(loaded);
    }
}

class DebugSignatures : public ::testing::TestWithParam<Program> {
  protected:
    peelf_test::ScopedTempDir folder{"peelf_debug_signatures"};
    BinaryModel model;
};

} // namespace

TEST_P(DebugSignatures, DescribeEveryKindOfFunction) {
    ASSERT_NO_FATAL_FAILURE(open_program(GetParam(), folder.path(), model));
    const auto prototype_of = [&](std::string_view name) {
        const auto* function = model.symbol_index().find_by_name(name);
        const auto* debug = function == nullptr
                                ? nullptr
                                : find_debug_function(model.debug_functions(),
                                                      function->virtual_address.value_or(0), name);
        EXPECT_NE(debug, nullptr) << name;
        return debug == nullptr ? std::nullopt : debug->prototype;
    };
    const auto list_find = prototype_of("list_find");
    ASSERT_TRUE(list_find);
    EXPECT_EQ(list_find->return_type, "node*");
    ASSERT_EQ(list_find->parameters.size(), 2u);
    EXPECT_EQ(list_find->parameters[0].name, "head");
    EXPECT_EQ(list_find->parameters[0].type, "node*");
    EXPECT_EQ(list_find->parameters[1].name, "key");
    EXPECT_FALSE(list_find->variadic);

    const auto log_line = prototype_of("log_line");
    ASSERT_TRUE(log_line);
    EXPECT_EQ(log_line->parameters.size(), 2u);
    EXPECT_TRUE(log_line->variadic);

    const auto apply = prototype_of("apply");
    ASSERT_TRUE(apply);
    ASSERT_EQ(apply->parameters.size(), 3u);
    EXPECT_EQ(apply->parameters[0].storage_type, "void*") << "a pointer to a function";

    const auto scale = prototype_of("scale");
    ASSERT_TRUE(scale);
    ASSERT_EQ(scale->parameters.size(), 3u);
    EXPECT_TRUE(scale->parameters[2].storage_type.contains("int32_t")) << "an enumeration";

    EXPECT_FALSE(prototype_of("specialized")) << "the optimizer removed one parameter";
}

TEST_P(DebugSignatures, NameTheParametersInTheBuiltInDecompiler) {
    ASSERT_NO_FATAL_FAILURE(open_program(GetParam(), folder.path(), model));
    const auto shown = text_override(request_for(model, "log_line"));
    ASSERT_TRUE(shown);
    EXPECT_TRUE(shown->return_type.starts_with("int")) << shown->return_type;
    EXPECT_TRUE(shown->signature_override.ends_with("* format, ...)")) << shown->signature_override;
    EXPECT_TRUE(shown->signature_override.contains(" level, ")) << shown->signature_override;
}

#ifdef PEELF_GHIDRA_ENGINE_EXECUTABLE
TEST_P(DebugSignatures, GiveTheGhidraEngineTheCalledFunctions) {
    ASSERT_NO_FATAL_FAILURE(open_program(GetParam(), folder.path(), model));
    const std::filesystem::path executable = PEELF_GHIDRA_ENGINE_EXECUTABLE;
    const BackendRunner runner;
    const auto unit =
        GhidraEngineDecompiler(
            {.executable = executable, .languages = executable.parent_path() / "resources/ghidra"},
            runner)
            .decompile(request_for(model, "driver"));
    ASSERT_EQ(unit.status, DecompileStatus::Ready) << unit.diagnostic;
    std::string text;
    for (const auto& line : unit.lines)
        text += line.text + '\n';
    const auto matches = [&](const char* pattern) {
        return std::regex_search(text, std::regex(pattern));
    };
    EXPECT_TRUE(matches(R"(driver\(node \*head,int count\))")) << text;
    EXPECT_TRUE(matches(R"(list_find\(head,count\))")) << text;
    EXPECT_TRUE(matches(R"re(log_line\(2,"%d %d",[^;]*->next->key,.*count\);)re")) << text;
    EXPECT_TRUE(matches(R"(scale\(\(double\)count \+ \(double\)count,1\.5,2\))")) << text;
    EXPECT_TRUE(matches(R"(apply\(\w+,count,9\))")) << text;
    EXPECT_TRUE(matches(R"(difference\(count,3\))")) << text;
    if (!GetParam().name.contains("x86"))
        EXPECT_TRUE(matches(R"(specialized\(count,[^,]*\);)")) << text;
}
#endif

INSTANTIATE_TEST_SUITE_P(Programs, DebugSignatures,
                         ::testing::Values(Program{"debug_calls-x64.elf", 0},
                                           Program{"debug_calls-x64.exe", 0},
                                           Program{"debug_calls-x86.exe", 0},
                                           Program{"debug_calls-x64.elf", 0x7f1234560000},
                                           Program{"debug_calls-x64.exe", 0x7ff612340000},
                                           Program{"debug_calls-x86.exe", 0x400000}));
