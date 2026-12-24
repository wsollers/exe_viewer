#include <peelf/application/sessions/binary_model.hpp>

#include <algorithm>
#include <utility>

namespace viewer {

    void BinaryModel::add_applied_structure(AppliedStructureBinding binding) {
        if (binding.type_name.empty()) {
            return;
        }
        if (binding.count == 0) {
            binding.count = 1;
        }
        for (AppliedStructureBinding& existing : applied_structures_) {
            if (existing.address == binding.address &&
                existing.is_file_offset == binding.is_file_offset &&
                existing.type_name == binding.type_name) {
                existing.count = binding.count;
                if (!binding.label.empty()) {
                    existing.label = std::move(binding.label);
                }
                ++structure_binding_revision_;
                return;
            }
        }
        applied_structures_.push_back(std::move(binding));
        ++structure_binding_revision_;
    }

    void BinaryModel::remove_applied_structure(std::size_t index) {
        if (index < applied_structures_.size()) {
            applied_structures_.erase(applied_structures_.begin() + static_cast<std::ptrdiff_t>(index));
            ++structure_binding_revision_;
        }
    }

    CLongModel BinaryModel::effective_c_long_model(CTypeAbiMode abi_mode) const noexcept {
        if (format_ == BinaryFormat::PE) {
            return CLongModel::LLP64;
        }
        const bool is_64 = (abi_mode == CTypeAbiMode::Bits64) ||
                           (abi_mode == CTypeAbiMode::AutoTarget && target_layout().is_64bit());
        return is_64 ? CLongModel::LP64 : CLongModel::LLP64;
    }

    CTypeParseResult BinaryModel::compile_and_set_custom_c_types(
        std::string source,
        CTypeAbiMode abi_mode,
        std::span<const DataTypeRecord> extra_known_types) {
        std::vector<DataTypeRecord> combined_known;
        std::span<const DataTypeRecord> known_span = active_debug_types_;
        if (!extra_known_types.empty()) {
            combined_known.reserve(active_debug_types_.size() + extra_known_types.size());
            combined_known.insert(
                combined_known.end(), active_debug_types_.begin(), active_debug_types_.end());
            combined_known.insert(
                combined_known.end(), extra_known_types.begin(), extra_known_types.end());
            known_span = combined_known;
        }

        peelf::TargetLayout eff_layout = target_layout();
        if (abi_mode == CTypeAbiMode::Bits64) {
            eff_layout.address_width = peelf::AddressWidth::Bits64;
        } else if (abi_mode == CTypeAbiMode::Bits32) {
            eff_layout.address_width = peelf::AddressWidth::Bits32;
        }

        const CTypeParseOptions opts{
            .layout = eff_layout,
            .long_model = effective_c_long_model(abi_mode),
            .external_types = known_span,
        };
        CTypeParseResult res = parse_c_types(source, opts);
        if (res.ok()) {
            custom_c_types_source_ = std::move(source);
            custom_c_types_abi_ = abi_mode;
            custom_types_ = res.types;
            ++structure_binding_revision_;
        }
        return res;
    }

    void BinaryModel::set_custom_c_types(std::string source,
                                         std::vector<DataTypeRecord> types,
                                         CTypeAbiMode abi_mode) {
        for (DataTypeRecord& rec : types) {
            rec.is_custom_c = true;
        }
        custom_c_types_source_ = std::move(source);
        custom_c_types_abi_ = abi_mode;
        custom_types_ = std::move(types);
        ++structure_binding_revision_;
    }

    void BinaryModel::clear_custom_c_types() noexcept {
        if (!custom_c_types_source_.empty() || !custom_types_.empty() ||
            custom_c_types_abi_ != CTypeAbiMode::AutoTarget) {
            custom_c_types_source_.clear();
            custom_c_types_abi_ = CTypeAbiMode::AutoTarget;
            custom_types_.clear();
            ++structure_binding_revision_;
        }
    }

    void BinaryModel::add_or_update_bookmark(Bookmark bookmark) {
        for (Bookmark& existing : bookmarks_) {
            if (existing.address == bookmark.address &&
                existing.is_file_offset == bookmark.is_file_offset) {
                existing.label = std::move(bookmark.label);
                if (!bookmark.category.empty()) {
                    existing.category = std::move(bookmark.category);
                }
                if (!bookmark.note.empty()) {
                    existing.note = std::move(bookmark.note);
                }
                ++bookmark_revision_;
                ++annotation_revision_;
                return;
            }
        }
        const auto pos = std::ranges::lower_bound(
            bookmarks_,
            bookmark,
            [](const Bookmark& lhs, const Bookmark& rhs) {
                if (lhs.is_file_offset != rhs.is_file_offset) {
                    return lhs.is_file_offset < rhs.is_file_offset;
                }
                return lhs.address < rhs.address;
            });
        bookmarks_.insert(pos, std::move(bookmark));
        ++bookmark_revision_;
        ++annotation_revision_;
    }

    bool BinaryModel::remove_bookmark_at(std::uint64_t address, bool is_file_offset) {
        const auto it = std::ranges::find_if(bookmarks_, [&](const Bookmark& bm) {
            return bm.address == address && bm.is_file_offset == is_file_offset;
        });
        if (it == bookmarks_.end()) {
            return false;
        }
        bookmarks_.erase(it);
        ++bookmark_revision_;
        ++annotation_revision_;
        return true;
    }

    void BinaryModel::remove_bookmark_index(std::size_t index) {
        if (index < bookmarks_.size()) {
            bookmarks_.erase(bookmarks_.begin() + static_cast<std::ptrdiff_t>(index));
            ++bookmark_revision_;
            ++annotation_revision_;
        }
    }

    const Bookmark* BinaryModel::find_bookmark(std::uint64_t address,
                                               bool is_file_offset) const noexcept {
        const auto it = std::ranges::find_if(bookmarks_, [&](const Bookmark& bm) {
            return bm.address == address && bm.is_file_offset == is_file_offset;
        });
        return it != bookmarks_.end() ? &*it : nullptr;
    }

} // namespace viewer
