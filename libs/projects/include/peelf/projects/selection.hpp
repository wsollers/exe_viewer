#pragma once

#include <peelf/symbols/index/symbol_index.hpp>

#include <cstdint>
#include <optional>
#include <string>

namespace viewer {

// Persistent navigation data shared by the project codec and the session.
enum class PreferredView : std::uint8_t {
    Details,
    Hex,
    Disassembly,
    Graph
};

enum class SelectionKind : std::uint8_t {
    None,
    Image,
    Header,
    Section,
    Segment,
    Import,
    Export,
    Symbol,
    Relocation,
    DebugDirectory,
    RuntimeFunction,
    TlsDirectory,
    Certificate,
    LoadConfig,
    BoundImport,
    ResourceDirectory,
    ResourceData,
    ClrHeader,
    DynamicEntry,
    Note,
    HashTable,
    Interpreter,
    CallGraphNode,
    Patch,
    ByteRange,
    Process,
    ProcessModule,
    MemoryRegion,
    Group,
    ProcessThread,
    ProcessHandle,
    SecurityFinding,
    RttiClass
};

inline constexpr SelectionKind kMaxSelectionKind = SelectionKind::RttiClass;

struct ViewerSelection {
    SelectionKind kind = SelectionKind::None;
    std::string label{};
    std::optional<std::uint64_t> file_offset{};
    std::optional<std::uint64_t> virtual_address{};
    std::uint64_t size = 0;
    std::uint64_t object_index = 0;
    PreferredView preferred_view = PreferredView::Details;
    // Keep the analysis origin independently of the selected interior instruction.
    std::optional<SymbolRecord> graph_root{};
};

} // namespace viewer
