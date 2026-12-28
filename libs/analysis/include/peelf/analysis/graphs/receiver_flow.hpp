// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <peelf/foundation/error.hpp>

#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace peelf::index {

struct ReceiverPath {
    std::uint32_t frame{};
    std::int64_t entry_rsp_offset{}; // Complete object, relative to RSP at procedure entry.
    std::uint64_t object_capacity{}; // Bytes until the next object or end of the local frame.
    std::uint64_t constructor_address_site{}, constructor_site{}, constructor_target{};
    std::uint64_t receiver_site{}, receiver_load{}, vfptr_load{}, slot_load{};
    std::uint64_t spill_site{}, rcx_load{};
    std::uint64_t vfptr_offset{}, slot_offset{}; // Object bytes vs. table bytes.
    std::optional<std::uint64_t> selector_site;  // Conditional branch RVA, if present.
    bool taken{};
};

struct VfptrStore {
    std::uint64_t vfptr_offset{}, table_rva{}, address_site{}, store_site{};
    std::optional<std::uint64_t> base_call_site, base_call_target;
    std::uint64_t required_object_bytes{}; // End of all explicit writes, including initializers.
};

// MS x64 only. Pass a single bounded procedure starting at entry; all sites and targets are RVAs.
// At most 128 instructions, 64 KiB of stack, object or table offsets. No partial results.
// One local or both arms of a forward selector, fallthrough first. Verify ALL
// constructor identities and object extents (class size <= object_capacity) before using any path.
[[nodiscard]] Result<std::vector<ReceiverPath>>
receiver_dispatch(std::span<const std::uint8_t> code, std::uint64_t entry, std::uint64_t site);

// Final RIP-relative pointer stores through the incoming this, through a balanced return.
// Verify the table and object layout, including any preceding base calls, independently.
[[nodiscard]] Result<std::vector<VfptrStore>> constructor_stores(std::span<const std::uint8_t> code,
                                                                 std::uint64_t entry);

} // namespace peelf::index
