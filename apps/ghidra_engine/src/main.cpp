// Usage: peelf_ghidra_engine <language directory> <job file> <image file> <output file>
//
// Writes PEELF_DECOMPILE 3, the format of the other external decompilers.
#include "engine.hpp"

#include <exception>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <new>
#include <span>
#include <sstream>
#include <string_view>

#ifndef _WIN32
#include <sys/resource.h>
#endif

namespace {

constexpr std::size_t maximum_output = 4u << 20u;
constexpr std::size_t maximum_lines = 100'000;

// An unusual function must fail here instead of using up the computer's memory.
void limit_memory() {
#ifndef _WIN32
    constexpr rlim_t maximum = 4ull << 30u;
    rlimit limit{};
    if (getrlimit(RLIMIT_AS, &limit) == 0 &&
        (limit.rlim_cur == RLIM_INFINITY || limit.rlim_cur > maximum)) {
        limit.rlim_cur = maximum;
        (void)setrlimit(RLIMIT_AS, &limit);
    }
#endif
}

[[nodiscard]] std::string failed(std::string_view message) {
    std::ostringstream out;
    out << "PEELF_DECOMPILE 3\nfailed " << std::quoted(message) << "\n0\n0\n";
    return out.str();
}

[[nodiscard]] std::string encode(const std::vector<ghidra_engine::Line>& lines) {
    std::ostringstream out;
    out << "PEELF_DECOMPILE 3\nready "
        << std::quoted("Decompiled with Ghidra " PEELF_GHIDRA_VERSION
                       ". Line addresses are approximate.")
        << '\n'
        << lines.size() << '\n';
    for (const auto& line : lines) {
        out << line.ranges.size();
        for (const auto& range : line.ranges)
            out << ' ' << range.address << ' ' << range.size;
        out << ' ' << std::quoted(line.text) << '\n';
    }
    out << "0\n";
    return out.str();
}

[[nodiscard]] std::string run(std::span<char*> arguments) {
    try {
        const auto job = ghidra_engine::read_job(arguments[2], arguments[3]);
        const auto lines = ghidra_engine::decompile(job, arguments[1]);
        if (lines.empty())
            return failed("The engine returned no code");
        if (lines.size() > maximum_lines)
            return failed("The function exceeds the line limit");
        auto text = encode(lines);
        return text.size() > maximum_output ? failed("The output exceeds 4 MiB") : text;
    } catch (const std::bad_alloc&) {
        return failed("The function needs too much memory");
    } catch (const std::exception& error) {
        return failed(error.what());
    }
}

} // namespace

int main(int argc, char** argv) {
    const std::span arguments(argv, static_cast<std::size_t>(argc));
    if (arguments.size() == 2 && std::string_view(arguments[1]) == "--version") {
        std::cout << "peelf_ghidra_engine (Ghidra " PEELF_GHIDRA_VERSION ")\n";
        return 0;
    }
    if (arguments.size() != 5) {
        std::cerr << "Usage: peelf_ghidra_engine <language directory> <job> <image> <output>\n";
        return 2;
    }
    limit_memory();
    const auto text = run(arguments);
    std::ofstream file(arguments[4], std::ios::binary | std::ios::trunc);
    file << text;
    file.close();
    return file ? 0 : 1;
}
