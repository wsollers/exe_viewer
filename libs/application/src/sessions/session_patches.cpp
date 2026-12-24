#include <peelf/application/sessions/binary_model.hpp>
#include <peelf/storage/paths.hpp>

#include <algorithm>
#include <limits>
#include <utility>

namespace viewer {

    peelf::Result<void> BinaryModel::apply_patch_bytes(std::uint64_t offset,
                                                       std::span<const std::uint8_t> bytes,
                                                       std::string label,
                                                       std::string note) {
        if (is_live_process()) {
            last_diagnostic_ = "Live process inspection is strictly read-only; target memory is never modified";
            return peelf::make_error(last_diagnostic_);
        }

        if (!editable_image_) {
            return peelf::make_error("no editable binary image is loaded");
        }
        auto result = editable_image_->apply_patch(offset, bytes, std::move(label), std::move(note));
        if (result) ++edit_revision_;
        return result;
    }

    peelf::Result<void> BinaryModel::apply_patch_set(std::span<const peelf::PatchInterval> patches) {
        if (is_live_process()) {
            return peelf::make_error("Live process inspection is strictly read-only");
        }
        if (!editable_image_) return peelf::make_error("No image loaded");
        if (patches.empty()) return {};
        auto transaction = editable_image_->begin_transaction("Restore project patches");
        for (const auto& patch : patches) {
            auto written = transaction.write(patch.offset, patch.patched, patch.note);
            if (!written) return written;
        }
        auto result = transaction.commit();
        if (result) ++edit_revision_;
        return result;
    }

    peelf::Result<void> BinaryModel::reset_static_patches_to_baseline() {
        if (is_live_process()) {
            return peelf::make_error("Live process inspection is strictly read-only");
        }
        if (source_kind_ != BinarySourceKind::StaticFile || file_info_.path.empty()) {
            return peelf::make_error("No static binary image is loaded");
        }
        const bool had_changes =
            editable_image_.has_value() && !editable_image_->changed_intervals().empty();
        auto reopened = peelf::PagedBinaryImage::open(peelf::storage::selected_path(file_info_.path), bytes_);
        if (!reopened.has_value()) {
            return std::unexpected(reopened.error());
        }
        editable_image_ = std::move(*reopened);
        patch_metadata_by_offset_.clear();
        if (had_changes) {
            ++edit_revision_;
        }
        return {};
    }

    void BinaryModel::record_patch_metadata(std::uint64_t offset,
                                            std::string label,
                                            std::optional<std::string> asm_source,
                                            std::string note) {
        if (is_live_process()) {
            return;
        }
        patch_metadata_by_offset_[offset] = PatchEntryMetadata{
            .label = std::move(label),
            .asm_source = std::move(asm_source),
            .note = std::move(note),
        };
    }

    peelf::Result<peelf::PatchBundle> BinaryModel::export_patch_bundle(
        std::string name,
        std::string description) const {
        if (is_live_process()) {
            return peelf::make_error(
                "Live process inspection is strictly read-only; patch bundles can only be exported from static files");
        }
        if (!editable_image_) {
            return peelf::make_error("No editable static binary image is loaded");
        }
        auto bundle_res = peelf::export_patch_bundle_from_image(
            *editable_image_, image_.get(), std::move(name), std::move(description));
        if (!bundle_res.has_value()) {
            return bundle_res;
        }
        for (peelf::PatchBundleEntry& entry : bundle_res->entries) {
            if (const auto it = patch_metadata_by_offset_.find(entry.offset);
                it != patch_metadata_by_offset_.end()) {
                if (!it->second.label.empty()) {
                    entry.label = it->second.label;
                }
                if (it->second.asm_source.has_value()) {
                    entry.asm_source = it->second.asm_source;
                }
                if (!it->second.note.empty()) {
                    entry.note = it->second.note;
                }
            }
        }
        return bundle_res;
    }

    peelf::Result<peelf::PatchBundlePreview> BinaryModel::preview_patch_bundle(
        const peelf::PatchBundle& bundle,
        const peelf::PatchBundleApplyOptions& options) const {
        if (is_live_process()) {
            return peelf::make_error(
                "Live process inspection is strictly read-only; patch bundles cannot be previewed or applied to live memory");
        }
        if (!editable_image_) {
            return peelf::make_error("No editable static binary image is loaded");
        }
        return peelf::preview_patch_bundle(bundle, *editable_image_, options, nullptr);
    }

    peelf::Result<void> BinaryModel::apply_patch_bundle(
        const peelf::PatchBundle& bundle,
        const peelf::PatchBundleApplyOptions& options) {
        if (is_live_process()) {
            last_diagnostic_ =
                "Live process inspection is strictly read-only; patch bundles cannot be applied to live memory";
            return peelf::make_error(last_diagnostic_);
        }
        if (!editable_image_) {
            return peelf::make_error("No editable static binary image is loaded");
        }
        auto applied = peelf::apply_patch_bundle(bundle, *editable_image_, options, nullptr);
        if (applied.has_value()) {
            for (const peelf::PatchBundleEntry& entry : bundle.entries) {
                patch_metadata_by_offset_[entry.offset] = PatchEntryMetadata{
                    .label = entry.label,
                    .asm_source = entry.asm_source,
                    .note = entry.note,
                };
            }
            ++edit_revision_;
        }
        return applied;
    }

    peelf::Result<void> BinaryModel::stage_patch_at_va(std::uint64_t /*virtual_address*/,
                                                       std::span<const std::uint8_t> /*bytes*/,
                                                       std::string /*label*/) {
        last_diagnostic_ = "Live process inspection is strictly read-only; target memory is never modified";
        return peelf::make_error(last_diagnostic_);
    }

    peelf::Result<void> BinaryModel::undo_patch() {
        if (is_live_process()) {
            return peelf::make_error("Live process inspection is strictly read-only");
        }
        if (!editable_image_) {
            return peelf::make_error("no editable binary image is loaded");
        }
        auto result = editable_image_->undo();
        if (result) ++edit_revision_;
        return result;
    }

    peelf::Result<void> BinaryModel::redo_patch() {
        if (is_live_process()) {
            return peelf::make_error("Live process inspection is strictly read-only");
        }
        if (!editable_image_) {
            return peelf::make_error("no editable binary image is loaded");
        }
        auto result = editable_image_->redo();
        if (result) ++edit_revision_;
        return result;
    }

    void BinaryModel::discard_staged_patches() noexcept {
        live_patches_.clear_staged();
    }

    peelf::Result<std::size_t> BinaryModel::commit_patches_to_process(
        peelf::MemoryWriteOptions /*options*/) {
        last_diagnostic_ = "Live process inspection is strictly read-only; committing patches to RAM is disabled";
        return peelf::make_error(last_diagnostic_);
    }

    peelf::Result<std::size_t> BinaryModel::revert_committed_patches(
        peelf::MemoryWriteOptions /*options*/) {
        last_diagnostic_ = "Live process inspection is strictly read-only";
        return peelf::make_error(last_diagnostic_);
    }

    peelf::Result<void> BinaryModel::revert_committed_patch_at(
        std::uint64_t /*virtual_address*/,
        std::uint64_t /*size*/,
        peelf::MemoryWriteOptions /*options*/) {
        last_diagnostic_ = "Live process inspection is strictly read-only";
        return peelf::make_error(last_diagnostic_);
    }

    peelf::Result<void> BinaryModel::save_patched_as(const std::filesystem::path& output_path,
                                                     bool overwrite) const {
        if (!editable_image_) {
            return peelf::make_error("no editable static binary image is loaded");
        }
        return editable_image_->write_effective_to(output_path, overwrite);
    }

    std::vector<peelf::PatchInterval> BinaryModel::changed_intervals() const {
        if (is_live_process()) {
            std::vector<peelf::PatchInterval> window_patches;
            for (peelf::PatchInterval iv : live_patches_.staged_intervals()) {
                if (iv.offset >= live_window_base_ &&
                    (iv.offset - live_window_base_) < live_window_size_) {
                    iv.offset -= live_window_base_;
                    window_patches.push_back(std::move(iv));
                }
            }
            return window_patches;
        }
        if (!editable_image_) {
            return {};
        }
        return editable_image_->changed_intervals();
    }

    std::vector<peelf::PatchInterval> BinaryModel::staged_live_patches() const {
        if (!is_live_process()) {
            return {};
        }
        return live_patches_.staged_intervals();
    }

    std::vector<peelf::PatchInterval> BinaryModel::committed_live_patches() const {
        if (!is_live_process()) {
            return {};
        }
        std::vector<peelf::PatchInterval> out;
        const auto committed = live_patches_.committed_intervals();
        out.reserve(committed.size());
        for (const peelf::CommittedPatchInterval& ci : committed) {
            out.push_back(peelf::PatchInterval{
                .offset = ci.address,
                .original = ci.original,
                .patched = ci.committed,
            });
        }
        return out;
    }

    BytePatchState BinaryModel::byte_patch_state_at_offset(std::uint64_t offset) const noexcept {
        if (is_live_process()) {
            if (offset >= live_window_size_ ||
                offset > std::numeric_limits<std::uint64_t>::max() - live_window_base_) {
                return BytePatchState::Unchanged;
            }
            const std::uint64_t va = live_window_base_ + offset;
            switch (live_patches_.byte_state_at(va)) {
            case peelf::LiveByteState::Staged:
                return BytePatchState::Staged;
            case peelf::LiveByteState::Committed:
                return BytePatchState::Committed;
            case peelf::LiveByteState::Unmodified:
                return BytePatchState::Unchanged;
            }
            return BytePatchState::Unchanged;
        }

        if (editable_image_ && editable_image_->is_patched(offset)) {
            return BytePatchState::Staged;
        }
        return BytePatchState::Unchanged;
    }

    std::optional<std::uint8_t> BinaryModel::original_byte_at_offset(std::uint64_t offset) const {
        if (is_live_process()) {
            if (offset >= live_window_size_ ||
                offset > std::numeric_limits<std::uint64_t>::max() - live_window_base_) {
                return std::nullopt;
            }
            const std::uint64_t va = live_window_base_ + offset;
            for (const peelf::PatchInterval& iv : live_patches_.staged_intervals()) {
                if (va >= iv.offset && va - iv.offset < iv.original.size()) {
                    return iv.original[static_cast<std::size_t>(va - iv.offset)];
                }
            }
            for (const peelf::CommittedPatchInterval& ci : live_patches_.committed_intervals()) {
                if (va >= ci.address && va - ci.address < ci.original.size()) {
                    return ci.original[static_cast<std::size_t>(va - ci.address)];
                }
            }
            return std::nullopt;
        }

        if (offset < bytes_.size()) {
            return bytes_[static_cast<std::size_t>(offset)];
        }
        if (editable_image_) {
            if (const auto orig = editable_image_->read_original(offset, 1u);
                orig.has_value() && !orig->empty()) {
                return (*orig)[0];
            }
        }
        return std::nullopt;
    }

} // namespace viewer
