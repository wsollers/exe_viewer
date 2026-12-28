// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <peelf/foundation/error.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace peelf {
class IBinaryImage;
}

namespace peelf::index {

// All record references are absolute offsets of length fields in one module stream.
// Address ranges (including gaps) are half-open RVAs.
struct VariableRange {
    std::uint64_t start{}, end{};
};

struct VariableScope {
    std::uint32_t offset{};
    std::optional<std::uint32_t> parent;
    std::string kind, name; // procedure, block, inline
    std::optional<std::uint32_t> inlinee;
    std::optional<VariableRange> range;
    std::uint16_t record_kind{};
    std::vector<VariableRange> extents;
};

struct VariableLocation {
    std::uint32_t offset{};
    std::string kind; // register, bp_relative, frame_relative, frame_relative_full_scope,
                      // register_relative, subfield_register
    std::optional<std::uint16_t> register_id;
    std::optional<std::int32_t> displacement;
    std::optional<std::uint32_t> subfield_offset;
    std::optional<VariableRange> range;
    std::vector<VariableRange> gaps;
    std::uint16_t attributes{}, record_kind{};
};

struct VariableRecord {
    std::uint32_t offset{}, scope{}, type_id{};
    std::string kind, name; // parameter, local, unknown (legacy homes without flags)
    std::optional<std::uint16_t> flags;
    bool optimized_out{};
    std::vector<VariableLocation> locations;
    std::uint16_t record_kind{};
    std::string type_name;
    std::optional<bool> pointer;
};

struct VariableLoss {
    std::uint32_t offset{}, scope{};
    std::optional<std::uint32_t> variable;
    std::uint16_t record_kind{};
    std::string code, needed;
};

struct ProcedureFrame {
    std::uint32_t offset{}, bytes{}, saved_register_bytes{}, flags{};
};

struct FrameCookie {
    std::uint32_t offset{};
    std::int32_t displacement{};
    std::uint16_t register_id{};
    std::uint8_t kind{}, flags{};
};

struct VariableRecords {
    std::vector<VariableScope> scopes;
    std::vector<VariableRecord> variables;
    std::vector<VariableLoss> losses;
    std::optional<std::uint32_t> rsp_frame;
    // Physical procedure records, not properties of each inlinee or variable.
    std::vector<ProcedureFrame> procedure_frames;
    std::vector<FrameCookie> frame_cookies;
};

inline constexpr std::size_t max_procedure_bytes = 8u << 20;

// Exactly one PROC through its closing record. Map must translate a complete,
// contiguous extent. A missing range is not evidence of liveness. Framing or
// resource failures reject the packet; recoverable losses retain their context.
[[nodiscard]] Result<VariableRecords> read_variable_records(
    std::span<const std::uint8_t> records, std::uint32_t proc_offset,
    const std::function<std::optional<std::uint64_t>(std::uint16_t segment, std::uint32_t offset,
                                                     std::uint32_t length)>& map);

// The caller must match both files to the publication first. Only the selected
// procedure and the referenced type buckets are decoded, never the global visitor.
[[nodiscard]] Result<VariableRecords>
read_pdb_variables(std::span<const std::uint8_t> pdb, const IBinaryImage& image,
                   std::uint32_t stream, std::uint32_t procedure, VariableRange expected,
                   std::string_view local = {});

} // namespace peelf::index
