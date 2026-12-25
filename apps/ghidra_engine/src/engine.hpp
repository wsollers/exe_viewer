#pragma once

#include "job.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace ghidra_engine {

struct Line {
    struct Range {
        std::uint64_t address{};
        std::uint64_t size{};
    };
    std::string text;
    std::vector<Range> ranges; // The machine instructions that this line came from.
};

// Throws std::runtime_error with a readable reason when the engine cannot decompile.
[[nodiscard]] std::vector<Line> decompile(const Job& job, const std::string& language_directory);

} // namespace ghidra_engine
