#pragma once

#include <peelf/application/sessions/binary_model.hpp>
#include <peelf/analysis/disassembly/linear_disassembly.hpp>
#include <peelf/projects/selection.hpp>

namespace viewer {

[[nodiscard]] std::string format_hex_row_address(
    AddressDisplayMode mode,
    std::uint64_t window_offset,
    const BinaryModel& model);

[[nodiscard]] HexAvailabilityStatus evaluate_hex_selection_availability(
    const BinaryModel& model,
    const ViewerSelection& selection);

// The session owns the backing bytes. Clear the view before releasing the session.
[[nodiscard]] bool sync_disassembly(
    LinearDisassemblyView& view,
    const BinaryModel& model,
    bool thumb_mode,
    bool force_thumb_override = false);

} // namespace viewer
