// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <peelf/analysis/operations/contract.hpp>

#include <expected>
#include <limits>

namespace peelf::operations::detail {

struct MappedAddress {
    std::uint64_t va;
    std::uint64_t offset;
    std::optional<DecodeMode> mode;
};

inline bool in_slice(const IBinaryImage& image, std::uint64_t size, std::uint64_t offset) {
    return offset < size && (!image.is_universal_slice() ||
        (offset >= image.container_slice_offset() &&
         offset - image.container_slice_offset() < image.container_slice_size()));
}

// Use one address convention for entry selection and arbitrary ranges. File offsets
// are container-relative. The ARM tag is removed before mapping instruction bytes.
inline std::expected<MappedAddress, ErrorCode> map_address(
    const IBinaryImage& image, std::uint64_t size, AddressSpace space,
    std::uint64_t address, std::optional<DecodeMode> mode) {
    constexpr auto unmapped = std::unexpected(ErrorCode::AddressUnmapped);
    auto va = address;
    if (space == AddressSpace::FileOffset) {
        if (!in_slice(image, size, address)) return unmapped;
        const auto mapped = image.file_offset_to_va(address);
        if (!mapped || image.virtual_address_to_file_offset(*mapped) != address) return unmapped;
        va = *mapped;
    } else if (space == AddressSpace::RelativeVirtualAddress) {
        if (address > std::numeric_limits<std::uint64_t>::max() - image.image_base()) return unmapped;
        va += image.image_base();
    } else if (space != AddressSpace::VirtualAddress) {
        return std::unexpected(ErrorCode::RequestInvalid);
    }
    const bool arm = image.architecture() == Architecture::ARM;
    if ((!arm && mode == DecodeMode::Thumb) || (arm && (va & 1u) && mode == DecodeMode::Default))
        return std::unexpected(ErrorCode::RequestInvalid);
    if (arm && (va & 1u)) {
        mode = DecodeMode::Thumb;
        --va;
    }
    const auto offset = image.virtual_address_to_file_offset(va);
    if (!offset || !in_slice(image, size, *offset)) return unmapped;
    return MappedAddress{va, *offset, mode};
}

} // namespace peelf::operations::detail
