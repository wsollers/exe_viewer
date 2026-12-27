// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <peelf/images/common/binary_image.hpp>

namespace peelf {
// Parse immutable on-disk PE/ELF bytes, retaining their owner instead of copying the file.
[[nodiscard]] Result<std::unique_ptr<IBinaryImage>>
parse_shared_image(std::shared_ptr<const std::uint8_t[]> bytes, std::size_t size);
} // namespace peelf
