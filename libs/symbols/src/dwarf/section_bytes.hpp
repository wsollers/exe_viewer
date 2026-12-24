#pragma once

#include <peelf/images/common/binary_image.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace peelf::dwarf {

/// Copies one debug section out of its file, expanding it when it is stored compressed.
/// Returns nothing when the section is empty, damaged, or would expand past `max_bytes`.
[[nodiscard]] std::vector<std::uint8_t> section_bytes(const IBinaryImage& image,
                                                      const Section& section,
                                                      std::span<const std::uint8_t> file_bytes,
                                                      std::size_t max_bytes);

} // namespace peelf::dwarf
