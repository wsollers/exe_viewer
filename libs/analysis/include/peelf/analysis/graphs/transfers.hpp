// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <peelf/foundation/error.hpp>
#include <peelf/images/common/binary_image.hpp>

#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace peelf::index {

// Half-open physical body range in image-relative bytes, not a source-level instance.
struct Extent {
    std::uint64_t start{}, end{};
};

struct Transfer {
    std::uint64_t site{};
    std::optional<std::uint64_t> target;
    std::string kind, resolution, mnemonic;
    std::optional<std::int64_t> displacement{};
    std::string base_register{}, index_register{};
    std::optional<std::uint64_t> slot{}; // Pointer location RVA, not the loaded target.
};

struct ScanStats {
    std::uint64_t processed{}, unread{}, instructions{};
};

// sorted contains distinct extents ordered by start; overlaps are allowed. processed
// counts decoded bytes and unread counts skipped bytes, including file-backed
// executable ELF PT_LOAD bytes outside executable sections. Callbacks are synchronous,
// receive RVAs and may throw to abort the scan. processed_range receives maximal
// half-open spans of successfully decoded bytes. See docs/index/transfers.md.
[[nodiscard]] Result<ScanStats> scan_transfers(
    const IBinaryImage& image, std::span<const std::uint8_t> image_bytes,
    std::span<const Extent> sorted, const std::function<void(const Transfer&)>& emit,
    const std::function<void(std::uint64_t start, std::uint64_t end, std::string_view reason)>& gap,
    const std::function<void(std::uint64_t start, std::uint64_t end)>& processed_range = {});

} // namespace peelf::index
