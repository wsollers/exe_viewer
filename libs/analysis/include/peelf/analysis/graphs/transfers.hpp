// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <peelf/foundation/error.hpp>
#include <peelf/images/common/binary_image.hpp>

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace peelf::index {

// Half-open physical body range in image-relative bytes, not a source-level instance.
struct Extent {
    std::uint64_t start{}, end{};
};

// The raw transfer operand remains intact. These are reaching instruction
// facts, not proof that a table is virtual or that a call executed.
struct IndirectOperand {
    std::optional<std::uint64_t> guard_slot, address, storage, vfptr_load, slot_load, slot_offset,
        spill, definition, receiver_entry;
};

enum class X64Abi { unsupported, windows, sysv };
[[nodiscard]] X64Abi x64_abi(const IBinaryImage& image);

// Reaching locations, not a formal argument list. Indexes are zero-based
// within each bank. Stack offsets are bytes above RSP at the transfer.
struct AbiInput {
    std::string_view bank, kind, source_bank;
    std::uint64_t index{}, width{}, definition{};
    std::optional<std::uint64_t> stack_offset, source_position, value, spill;
    std::optional<std::int64_t> displacement;
};

struct Transfer {
    std::uint64_t site{};
    std::optional<std::uint64_t> target;
    std::string kind, resolution, mnemonic;
    std::optional<std::int64_t> displacement{};
    std::string base_register{}, index_register{};
    // Pointer locations only, never the contents or the call target.
    std::optional<std::uint64_t> slot{};        // Transfer's own memory operand RVA.
    std::optional<std::uint64_t> loaded_slot{}; // Adjacent MOV's source RVA for a register call.
    std::uint64_t instruction_size{};
    std::optional<IndirectOperand> operand{};
    std::vector<AbiInput> inputs{};
};

// A possible address materialized by code, not a transfer or a known function.
struct CodeAddressUse {
    std::uint64_t site{}, target{};
    std::string kind; // "lea" or "mov_immediate".
};

struct PointerSelector {
    std::uint64_t site{};
    std::string operation;
    bool taken{}; // Branch taken or conditional move performed.
};

// An ABI register value is not necessarily a formal parameter. A bounded
// indexed location includes both endpoints, in byte strides. For a frame
// location, base identifies the start of the shared stack-coordinate system.
// A source of kind "pointee" or "result_field" was loaded through the pointer
// in the image slot base, or through the result of the call at base. The
// loaded_* fields describe a written, passed or returned value the same way,
// and next is the offset of a second load through the first one.
struct PointerFact {
    std::uint64_t site{};
    std::string_view role, kind;
    std::optional<std::uint64_t> entry, definition, position, base, last, value, source_position;
    std::optional<std::int64_t> offset;
    std::optional<std::uint64_t> stride, bound_site, step_site, backedge;
    std::optional<PointerSelector> selector;
    std::string_view loaded_kind{};
    std::optional<std::uint64_t> loaded_base{}, loaded_parameter{};
    std::optional<std::int64_t> loaded_offset{}, next{};
};

// Control flow that instructions do not show, such as exception metadata. A
// handler is a funclet that runs on the frame of another function.
struct ControlHints {
    std::vector<std::uint64_t> labels;                // Entered from elsewhere in the function.
    std::map<std::uint64_t, std::uint64_t> fragments; // Separated part to its function.
    std::set<std::uint64_t> handlers;
    std::set<std::uint64_t> opaque; // Functions whose handler data is not understood.
    std::map<std::uint64_t, std::vector<std::uint64_t>> functions; // Function to its handlers.
    // A label, or a handler that resumes at one, to the code that can lead there.
    std::map<std::uint64_t, Extent> guarded;
};

// Code whose incoming paths are not all known. A value found in it can be a
// possibility, never the only one. The reason is "unresolved_switch" or
// "exception_handler".
struct OpenFlow {
    std::uint64_t start{}, end{};
    std::string_view reason;
};

struct ScanStats {
    std::uint64_t processed{}, unread{}, instructions{};
    std::vector<OpenFlow> open{}; // Ordered by start, without overlaps.
};

// Byte bounds from the caller's RSP at the call, including shadow space.
// Only a verified direct register-only callee can preserve address bindings.
struct Win64CallBounds {
    std::optional<std::uint32_t> frame_bytes, outgoing_bytes;
    bool register_only{};
    bool implicit_member_call{};
};
using CallBounds = std::function<Win64CallBounds(std::uint64_t entry, std::uint64_t site,
                                                 std::optional<std::uint64_t> target)>;

// sorted contains distinct extents ordered by start; overlaps are allowed. processed
// counts decoded bytes and unread counts skipped bytes, including file-backed
// executable ELF PT_LOAD bytes outside executable sections. Callbacks are synchronous,
// receive RVAs and may throw to abort the scan. processed_range receives maximal
// half-open spans of successfully decoded bytes. use receives static x86/x64
// LEA and pointer-width MOV immediate operands; the caller checks entry matches.
// With workers > 1, bounds must be safe for concurrent reads. Output callbacks
// still run one at a time in scan order, but may run on different threads.
// See docs/index/transfers.md.
[[nodiscard]] Result<ScanStats> scan_transfers(
    const IBinaryImage& image, std::span<const std::uint8_t> image_bytes,
    std::span<const Extent> sorted, const std::function<void(const Transfer&)>& emit,
    const std::function<void(std::uint64_t start, std::uint64_t end, std::string_view reason)>& gap,
    const std::function<void(std::uint64_t start, std::uint64_t end)>& processed_range = {},
    const std::function<void(const CodeAddressUse&)>& use = {},
    const std::function<void(const PointerFact&)>& pointer = {}, const CallBounds& bounds = {},
    const ControlHints& hints = {}, unsigned workers = 1);

// Scan only the union of recorded body RVAs, accounting for unmapped portions as
// gaps. Exact aliases count once; other overlaps retain ambiguous ownership.
// Emits calls, tail candidates, unresolved unconditional jumps (unknown_jump)
// and static-slot jump stubs (dispatch). Same callback concurrency as scan_transfers.
[[nodiscard]] Result<ScanStats> scan_function_transfers(
    const IBinaryImage& image, std::span<const std::uint8_t> image_bytes,
    std::span<const Extent> sorted, const std::function<void(const Transfer&)>& emit,
    const std::function<void(std::uint64_t start, std::uint64_t end, std::string_view reason)>& gap,
    const std::function<void(std::uint64_t start, std::uint64_t end)>& processed_range = {},
    const std::function<void(const CodeAddressUse&)>& use = {},
    const std::function<void(const PointerFact&)>& pointer = {}, const CallBounds& bounds = {},
    const ControlHints& hints = {}, unsigned workers = 1);

// For a referenced, unowned destination selected by the caller. Inspect just
// the instruction at rva, without resynchronizing or claiming coverage. Only
// an x86/x64 near JMP with a direct target or static pointer slot qualifies.
[[nodiscard]] Result<std::optional<Transfer>>
decode_jump_stub(const IBinaryImage& image, std::span<const std::uint8_t> image_bytes,
                 std::uint64_t rva);

} // namespace peelf::index
