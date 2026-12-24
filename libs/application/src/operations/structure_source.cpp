#include <peelf/application/operations/structure_source.hpp>

#include <algorithm>
#include <format>
#include <limits>

namespace viewer {

peelf::MemorySample BinaryModelStructureByteSource::read_bytes(std::uint64_t address,
                                                               bool is_file_offset,
                                                               std::size_t size) const {
    peelf::MemorySample sample;
    sample.bytes.assign(size, 0u);
    sample.valid.assign(size, 0u);
    if (size == 0) {
        return sample;
    }

    if (model_.is_live_process()) {
        if (is_file_offset) {
            if (auto s = model_.read_window_sample(address, size)) {
                return std::move(*s);
            }
            return sample;
        }
        // If inside the active window, `read_window_sample` includes staged overlay patches too!
        if (const auto win_off = model_.virtual_address_to_offset(address);
            win_off && *win_off + size <= model_.view_size()) {
            if (auto s = model_.read_window_sample(*win_off, size)) {
                return std::move(*s);
            }
        }
        if (auto sess = model_.shared_process_session()) {
            LiveProcessStructureByteSource live_src(*sess, model_.memory_regions());
            return live_src.read_bytes(address, false, size);
        }
        return sample;
    }

    // Static file mode (honoring staged patches via `read_window_sample` / `read_virtual_bytes`)
    if (is_file_offset) {
        if (auto s = model_.read_window_sample(address, size)) {
            return std::move(*s);
        }
        return sample;
    }

    if (const peelf::IBinaryImage* img = model_.image()) {
        std::size_t i = 0;
        while (i < size) {
            if (address > std::numeric_limits<std::uint64_t>::max() - i) {
                break;
            }
            const std::uint64_t cur = address + i;
            if (const auto foff = img->virtual_address_to_file_offset(cur)) {
                std::size_t run_len = 1;
                while (i + run_len < size &&
                       cur <= std::numeric_limits<std::uint64_t>::max() - run_len) {
                    const auto next_foff = img->virtual_address_to_file_offset(cur + run_len);
                    if (!next_foff.has_value() || *next_foff != *foff + run_len) {
                        break;
                    }
                    ++run_len;
                }
                if (auto win = model_.read_window_sample(*foff, run_len)) {
                    const std::size_t got = std::min(run_len, win->bytes.size());
                    for (std::size_t k = 0; k < got; ++k) {
                        if (k < win->valid.size() && win->valid[k] != 0u) {
                            sample.bytes[i + k] = win->bytes[k];
                            sample.valid[i + k] = 1u;
                            ++sample.readable_count;
                        }
                    }
                }
                i += run_len;
                continue;
            }

            bool in_bss = false;
            for (const peelf::Section& sec : img->sections()) {
                const std::uint64_t sec_va = sec.virtual_address;
                if (sec.virtual_size > sec.file_size && cur >= sec_va) {
                    const std::uint64_t offset_in_sec = cur - sec_va;
                    if (offset_in_sec >= sec.file_size && offset_in_sec < sec.virtual_size) {
                        in_bss = true;
                        break;
                    }
                }
            }
            if (!in_bss && img->sections().empty()) {
                for (const peelf::Segment& seg : img->segments()) {
                    if (seg.virtual_size > seg.file_size && cur >= seg.virtual_address) {
                        const std::uint64_t offset_in_seg = cur - seg.virtual_address;
                        if (offset_in_seg >= seg.file_size && offset_in_seg < seg.virtual_size) {
                            in_bss = true;
                            break;
                        }
                    }
                }
            }
            if (in_bss) {
                sample.bytes[i] = 0u;
                sample.valid[i] = 1u;
                ++sample.readable_count;
            }
            ++i;
        }
        return sample;
    }

    return sample;
}

std::optional<std::uint64_t> BinaryModelStructureByteSource::to_virtual_address(
    std::uint64_t address,
    bool is_file_offset) const noexcept {
    if (!is_file_offset) {
        return address;
    }
    return model_.offset_to_virtual_address(address);
}

std::optional<std::uint64_t> BinaryModelStructureByteSource::to_window_offset(
    std::uint64_t address,
    bool is_file_offset) const noexcept {
    if (is_file_offset) {
        return address < model_.view_size() ? std::optional<std::uint64_t>{address} : std::nullopt;
    }
    return model_.virtual_address_to_offset(address);
}

std::string BinaryModelStructureByteSource::describe_pointer(std::uint64_t target_va) const {
    if (custom_annotator_) {
        if (std::string s = custom_annotator_(target_va); !s.empty()) {
            return s;
        }
    }
    if (std::string sym = model_.resolve_address_symbol(target_va); !sym.empty()) {
        return sym;
    }
    if (model_.is_live_process()) {
        for (const peelf::MemoryRegion& reg : model_.memory_regions()) {
            if (reg.contains(target_va)) {
                const std::string_view label = !reg.module_name.empty()
                                                   ? std::string_view(reg.module_name)
                                                   : (!reg.pathname.empty()
                                                          ? std::string_view(reg.pathname)
                                                          : peelf::to_string(reg.kind));
                return std::format("{}+0x{:X}", label, target_va - reg.start_address);
            }
        }
    } else if (const peelf::IBinaryImage* img = model_.image()) {
        for (const peelf::Section& sec : img->sections()) {
            const std::uint64_t sec_va = sec.virtual_address;
            const std::uint64_t mapped_sz = sec.virtual_size != 0u ? sec.virtual_size : sec.file_size;
            if (target_va >= sec_va && target_va - sec_va < mapped_sz) {
                return std::format("{}+0x{:X}", sec.name, target_va - sec_va);
            }
        }
    }
    return {};
}

} // namespace viewer
