// SPDX-License-Identifier: BSD-2-Clause
#include <peelf/analysis/operations/disassembly.hpp>

#include "selection_address.hpp"

#include <peelf/analysis/disassembly/linear_disassembly.hpp>
#include <peelf/analysis/operations/function_resolver.hpp>
#include <peelf/analysis/operations/snapshot.hpp>

#include <algorithm>
#include <chrono>
#include <concepts>
#include <format>
#include <iterator>
#include <limits>
#include <utility>

namespace peelf::operations {
namespace {

using Clock = std::chrono::steady_clock;
using Size = std::uint64_t;
constexpr Size unlimited = std::numeric_limits<Size>::max();

struct Window {
    Size va;
    Size offset;
    Size bytes;
    std::optional<DecodeMode> mode;
    std::optional<std::uint32_t> count{};
    StopReason end{StopReason::Completed};
};

// A successful start translation alone says nothing about the following bytes.
// Intersect the executable region, loader mapping, selected slice and owned input.
Size available(const AnalysisSnapshot& snapshot, const Window& window) {
    const auto& image = snapshot.image();
    const auto size = snapshot.raw_bytes().size();
    if (!detail::in_slice(image, size, window.offset)) return 0;
    Size remaining = size - window.offset;
    if (image.is_universal_slice()) {
        remaining = std::min(remaining,
            image.container_slice_size() - (window.offset - image.container_slice_offset()));
    }
    if (window.va != 0) remaining = std::min(remaining, unlimited - window.va + 1);

    if (image.format() == Format::ELF) {
        bool missing_load_mapping = false;
        for (const auto& segment : image.segments()) {
            if (segment.type != 1) continue; // PT_LOAD
            missing_load_mapping = true;
            if (window.va < segment.virtual_address) continue;
            const auto delta = window.va - segment.virtual_address;
            const auto backed = std::min(segment.file_size, segment.virtual_size);
            if (delta >= backed) continue;
            if (!segment.executable || window.offset < segment.file_offset ||
                window.offset - segment.file_offset != delta) return 0;
            remaining = std::min(remaining, backed - delta);
            missing_load_mapping = false;
            break;
        }
        if (missing_load_mapping) return 0;
    }

    for (const auto& region : viewer::executable_file_spans(image, size)) {
        if (!region.file_offset || window.offset < *region.file_offset ||
            window.va < region.virtual_address) continue;
        const auto delta = window.offset - *region.file_offset;
        if (delta == window.va - region.virtual_address && delta < region.byte_size)
            return std::min(remaining, region.byte_size - delta);
    }
    return 0;
}

template<class Op>
void fail(OperationResult<Op>& result, ErrorCode code, std::string message) {
    result.status = OutcomeStatus::Failed;
    result.value.reset();
    result.error = OperationError{.code = code, .message = std::move(message), .stage = std::string(Op::id)};
}

template<class Op>
void finish(OperationResult<Op>& result, StopReason reason, std::string message = {}) {
    if constexpr (std::same_as<Op, RangeDisassemble>) result.value->stop = reason;
    if (reason == StopReason::Completed) {
        result.status = OutcomeStatus::Complete;
        return;
    }
    result.status = OutcomeStatus::Partial;
    const auto code = reason == StopReason::Limit ? "limit.exceeded" :
                      reason == StopReason::Unmapped ? "address.unmapped" : "disassembly.invalid_instruction";
    result.diagnostics.push_back({.code = code, .severity = Severity::Warning, .message = std::move(message)});
}

struct Budget {
    const OperationLimits& limits;
    std::stop_token stop;
    Clock::time_point started{Clock::now()};

    template<class Op>
    bool interrupted(OperationResult<Op>& result) const {
        const auto now = Clock::now();
        const bool cancelled = stop.stop_requested();
        if (!cancelled && (!limits.deadline || now < *limits.deadline) &&
            (!limits.per_item_timeout ||
             std::chrono::duration_cast<std::chrono::milliseconds>(now - started) < *limits.per_item_timeout))
            return false;
        result.status = OutcomeStatus::Cancelled;
        result.error = OperationError{
            .code = cancelled ? ErrorCode::JobCancelled : ErrorCode::JobDeadlineExceeded,
            .message = cancelled ? "Disassembly cancelled" : "Disassembly deadline exceeded",
            .stage = std::string(Op::id), .retryable = true};
        if constexpr (std::same_as<Op, RangeDisassemble>) {
            if (!result.value) result.value.emplace();
            result.value->stop = StopReason::Cancelled;
        }
        return true;
    }
};

// Charge the owned instruction payload, independent of the host's STL layout.
// Transport framing and allocation reservations belong to the writer and scheduler.
bool charge(Size& left, const viewer::Instruction& instruction) {
    const auto bytes = sizeof(instruction.address) + instruction.bytes.size() +
        instruction.mnemonic.size() + instruction.operands.size() + instruction.comment.size();
    if (bytes > left) return false;
    left -= bytes;
    return true;
}

template<class Op>
void decode(OperationResult<Op>& result, const AnalysisSnapshot& snapshot, Window window,
            const Budget& budget) {
    const auto& image = snapshot.image();
    const auto backed = available(snapshot, window);
    if (budget.interrupted(result)) return;
    if (!backed) return fail(result, ErrorCode::AddressUnmapped, "No file-backed executable bytes at start");
    if (backed < window.bytes) {
        window.bytes = backed;
        window.end = StopReason::Unmapped;
    }
    if (budget.limits.function_bytes < window.bytes) {
        window.bytes = budget.limits.function_bytes;
        window.end = StopReason::Limit;
    }

    const auto arch = viewer::to_disassembler_architecture(image.architecture());
    if (!arch) return fail(result, ErrorCode::ProviderUnsupported, "Unsupported instruction architecture");
    viewer::Disassembler decoder;
    if (!decoder.init(*arch, viewer::to_disassembler_endianness(image.endianness())))
        return fail(result, ErrorCode::ProviderUnavailable, "Could not initialize Capstone");

    const bool arm = image.architecture() == Architecture::ARM;
    std::vector<viewer::ArmThumbRangeHint> hints;
    if (arm && !window.mode) hints = viewer::extract_arm_thumb_hints(image);
    auto remaining = snapshot.raw_bytes().subspan(static_cast<std::size_t>(window.offset),
                                                   static_cast<std::size_t>(window.bytes));
    auto& instructions = result.value->instructions;
    auto payload = budget.limits.result_bytes.value_or(unlimited);
    bool thumb = false;
    for (;;) {
        if (budget.interrupted(result)) return;
        if (window.count && instructions.size() == *window.count)
            return finish(result, StopReason::Completed);
        const auto consumed = window.bytes - remaining.size();
        if (remaining.empty()) {
            if (window.end == StopReason::Completed) return finish(result, window.end);
            return finish(result, window.end, std::format("{} after {} bytes",
                window.end == StopReason::Limit ? "Extent or byte limit reached" : "Executable mapping ended",
                consumed));
        }
        if (instructions.size() >= budget.limits.instructions)
            return finish(result, StopReason::Limit, "Instruction limit reached");

        const auto pc = window.va + consumed;
        auto block = remaining;
        if (arm) {
            bool next_thumb = window.mode == DecodeMode::Thumb;
            if (!hints.empty()) {
                const auto next = std::ranges::upper_bound(hints, pc, {}, &viewer::ArmThumbRangeHint::start_va);
                if (next != hints.begin()) {
                    const auto& hint = *std::prev(next);
                    if (pc < hint.end_va) {
                        next_thumb = hint.thumb;
                        block = block.first(static_cast<std::size_t>(std::min<Size>(hint.end_va - pc, block.size())));
                    }
                }
                if (next != hints.end() && next->start_va - pc < block.size())
                    block = block.first(static_cast<std::size_t>(next->start_va - pc));
            }
            if (next_thumb != thumb && !decoder.set_thumb_mode(next_thumb))
                return fail(result, ErrorCode::ProviderUnsupported, "Could not switch ARM decode mode");
            thumb = next_thumb;
        }

        // Capstone interprets count zero as unlimited. Never pass zero or ask it
        // to allocate a result sized by an unchecked request.
        constexpr std::size_t chunk = 64;
        const auto limit = std::min(window.count.value_or(budget.limits.instructions),
                                    budget.limits.instructions);
        const auto count = std::min(chunk, static_cast<std::size_t>(limit) - instructions.size());
        auto decoded = decoder.disassemble_count(block.data(), block.size(), pc, count);
        if (decoded.empty()) {
            if (block.size() == remaining.size() && window.end == StopReason::Limit)
                return finish(result, StopReason::Limit, std::format("Byte limit before a complete instruction at 0x{:X}", pc));
            return finish(result, StopReason::InvalidInstruction,
                          std::format("Invalid or incomplete instruction at 0x{:X}", pc));
        }
        for (auto& instruction : decoded) {
            if (budget.interrupted(result)) return;
            const auto length = instruction.bytes.size();
            if (length == 0 || length > remaining.size() || instruction.address != window.va + (window.bytes - remaining.size()))
                return fail(result, ErrorCode::ProviderFailed, "Inconsistent decoder output");
            if (!charge(payload, instruction))
                return finish(result, StopReason::Limit, "Instruction result byte limit reached");
            remaining = remaining.subspan(length);
            instructions.push_back(std::move(instruction));
        }
    }
}

template<class Op>
bool begin(const OperationRequest<Op>& request, OperationResult<Op>& result, const Budget& budget) {
    result.request_id = request.request_id;
    if (!request.snapshot) {
        fail(result, ErrorCode::RequestInvalid, "Missing analysis snapshot");
        return false;
    }
    result.snapshot = request.snapshot->id();
    return !budget.interrupted(result);
}

} // namespace

std::expected<std::uint64_t, ErrorCode>
convert_address(const AnalysisSnapshot& snapshot, const AddressConversion& conversion) {
    const auto& image = snapshot.image();
    const auto mapped = detail::map_address(image, snapshot.raw_bytes().size(), conversion.from,
                                             conversion.value, {});
    if (!mapped) return std::unexpected(mapped.error());
    switch (conversion.to) {
        case AddressSpace::FileOffset: return mapped->offset;
        case AddressSpace::VirtualAddress: return mapped->va;
        case AddressSpace::RelativeVirtualAddress:
            if (mapped->va < image.image_base()) return std::unexpected(ErrorCode::AddressUnmapped);
            return mapped->va - image.image_base();
    }
    return std::unexpected(ErrorCode::RequestInvalid);
}

OperationResult<FunctionDisassemble> disassemble_function(
        const OperationRequest<FunctionDisassemble>& request, std::stop_token stop) {
    const Budget budget{request.limits, stop};
    OperationResult<FunctionDisassemble> result;
    if (!begin(request, result, budget)) return result;
    auto resolved = resolve_function({.request_id = request.request_id, .snapshot = request.snapshot,
                                      .input = request.input, .limits = request.limits});
    if (budget.interrupted(result)) return result;
    if (!resolved.value) {
        result.error = std::move(resolved.error);
        return result;
    }
    auto& function = result.value.emplace().function;
    function = std::move(*resolved.value);
    const auto& extent = function.extent;
    const Window window{.va = extent.virtual_address, .offset = extent.file_offset,
                        .bytes = extent.size, .mode = function.decode_mode,
                        .end = extent.truncated ? StopReason::Limit : StopReason::Completed};
    decode(result, *request.snapshot, window, budget);
    return result;
}

OperationResult<RangeDisassemble> disassemble_range(
        const OperationRequest<RangeDisassemble>& request, std::stop_token stop) {
    const Budget budget{request.limits, stop};
    OperationResult<RangeDisassemble> result;
    if (!begin(request, result, budget)) return result;
    const auto& range = request.input;
    const auto& image = request.snapshot->image();
    const auto start = detail::map_address(image, request.snapshot->raw_bytes().size(),
                                           range.space, range.start, range.decode_mode);
    if (!start) {
        fail(result, start.error(), start.error() == ErrorCode::AddressUnmapped
            ? "Range starts outside the mapped image" : "Invalid address space or decode mode");
        return result;
    }

    Window window{.va = start->va, .offset = start->offset, .bytes = unlimited, .mode = start->mode};
    if (const auto* end = std::get_if<EndAddress>(&range.until)) {
        Size first = start->va;
        if (range.space == AddressSpace::FileOffset) first = start->offset;
        if (range.space == AddressSpace::RelativeVirtualAddress) {
            if (first < image.image_base()) {
                fail(result, ErrorCode::AddressUnmapped, "Normalized address precedes the image base");
                return result;
            }
            first -= image.image_base();
        }
        if (end->exclusive <= first ||
            (range.space == AddressSpace::RelativeVirtualAddress && end->exclusive > unlimited - image.image_base())) {
            fail(result, ErrorCode::RequestInvalid, "Invalid exclusive range end");
            return result;
        }
        window.bytes = end->exclusive - first;
    } else {
        window.count = std::get<InstructionCount>(range.until).count;
        if (!*window.count) {
            fail(result, ErrorCode::RequestInvalid, "Range requires a positive instruction count");
            return result;
        }
    }
    result.value.emplace();
    decode(result, *request.snapshot, window, budget);
    return result;
}

} // namespace peelf::operations
