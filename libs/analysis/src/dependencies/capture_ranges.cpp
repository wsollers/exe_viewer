#include <algorithm>
#include <peelf/analysis/dependencies/capture_ranges.hpp>
namespace peelf {
Result<CaptureRanges> describe_capture(const ObservedModule& module, std::uint64_t address,
                                       const MemorySample& sample,
                                       std::span<const MemoryRegion> regions,
                                       const Resolution* overlay) {
    const auto count = sample.valid.size();
    if (sample.bytes.size() != count || count > 64u << 20 || address < module.load_base ||
        count > UINT64_MAX - address || count > module.mapped_size ||
        address - module.load_base > module.mapped_size - count)
        return make_error("Invalid captured module range");
    CaptureRanges result{module.capture_id};
    for (std::size_t start = 0; start < count;) {
        if (result.observed.size() >= 65536)
            return make_error("Too many capture gaps");
        const bool captured = sample.valid[start] != 0;
        auto end = start + 1;
        while (end < count && (sample.valid[end] != 0) == captured)
            ++end;
        result.observed.push_back({address + start, end - start, captured});
        result.partial |= !captured;
        start = end;
    }
    if (!result.partial || !overlay || overlay->status != ResolutionStatus::Resolved ||
        !overlay->selected)
        return result;
    const auto& facts = *overlay->selected;
    auto comparison = compare_image_identity(facts.identity, module.identity);
    if (!comparison.verified() || !facts.image || facts.identity.file_sha256.empty() ||
        facts.image->image_base() != module.load_base)
        return result;
    const auto& image = *facts.image;
    result.artifact = facts.id;
    result.sha256 = facts.identity.file_sha256;
    result.evidence = std::move(comparison.evidence);
    std::uint64_t previous_end = 0;
    for (const auto& region : regions) {
        if (region.start_address < previous_end || region.end_address < region.start_address)
            return make_error("Capture regions must be sorted and disjoint");
        previous_end = region.end_address;
    }
    std::size_t work = 1u << 20;
    for (const auto& gap : result.observed) {
        if (gap.captured)
            continue;
        for (const auto& region : regions) {
            if (work-- == 0)
                return make_error("Capture mapping budget exhausted");
            if (region.protection.writable || region.protection.guarded ||
                !region.protection.readable)
                continue;
            const auto lo = std::max(gap.address, region.start_address);
            const auto hi = std::min(gap.address + gap.size, region.end_address);
            if (lo >= hi)
                continue;
            auto project = [&](const auto& parts) -> Result<void> {
                for (const auto& part : parts) {
                    if (work-- == 0)
                        return make_error("Image mapping budget exhausted");
                    if constexpr (requires { part.type; })
                        if (part.type != 1)
                            continue;
                    if (part.writable || !part.readable)
                        continue;
                    const auto start = std::max(lo, part.virtual_address);
                    const auto size = std::min(part.virtual_size, part.file_size);
                    const auto delta = start - part.virtual_address;
                    if (start >= hi || delta >= size || delta > UINT64_MAX - part.file_offset)
                        continue;
                    auto length = std::min(hi - start, size - delta);
                    auto offset = image.virtual_address_to_file_offset(start);
                    if (!offset || *offset != part.file_offset + delta || *offset > facts.length ||
                        length > facts.length - *offset)
                        continue;
                    if (!result.file_backed.empty()) {
                        const auto& previous = result.file_backed.back();
                        if (start < previous.address + previous.bytes.size())
                            return make_error("Overlapping image mappings");
                    }
                    auto bytes =
                        image.read_bytes_at_offset(*offset, static_cast<std::size_t>(length));
                    if (!bytes)
                        return std::unexpected(bytes.error());
                    result.file_backed.push_back({start, *offset, std::move(*bytes)});
                }
                return {};
            };
            auto status = image.format() == Format::ELF ? project(image.segments())
                                                        : project(image.sections());
            if (!status)
                return std::unexpected(status.error());
        }
    }
    return result;
}
} // namespace peelf
