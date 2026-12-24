#pragma once

#include <cstdint>
#include <string>

namespace peelf {

enum class PathFlavor : std::uint8_t { Posix, Windows };
struct RecordedPath { // lossless, from this host or from a target
    PathFlavor flavor;
    std::string bytes; // raw POSIX bytes, or WTF-8 for Windows UTF-16 units
    bool operator==(const RecordedPath&) const = default;
};

} // namespace peelf
