#include <peelf/execution/scripts/script_transaction.hpp>
#include <algorithm>
#include <format>
#include <utility>

namespace peelf {

// ---------------------------------------------------------------------------
// ProjectWorkspace
// ---------------------------------------------------------------------------

void ProjectWorkspace::set_label(std::uint64_t virtual_address, std::string name) {
    if (name.empty()) {
        labels_.erase(virtual_address);
        return;
    }
    labels_[virtual_address] = std::move(name);
}

std::optional<std::string> ProjectWorkspace::get_label(std::uint64_t virtual_address) const {
    const auto it = labels_.find(virtual_address);
    if (it == labels_.end()) {
        return std::nullopt;
    }
    return it->second;
}

bool ProjectWorkspace::erase_label(std::uint64_t virtual_address) noexcept {
    return labels_.erase(virtual_address) > 0u;
}

void ProjectWorkspace::set_comment(std::uint64_t virtual_address, std::string text) {
    if (text.empty()) {
        comments_.erase(virtual_address);
        return;
    }
    comments_[virtual_address] = std::move(text);
}

std::optional<std::string> ProjectWorkspace::get_comment(std::uint64_t virtual_address) const {
    const auto it = comments_.find(virtual_address);
    if (it == comments_.end()) {
        return std::nullopt;
    }
    return it->second;
}

bool ProjectWorkspace::erase_comment(std::uint64_t virtual_address) noexcept {
    return comments_.erase(virtual_address) > 0u;
}

void ProjectWorkspace::add_bookmark(std::uint64_t virtual_address, std::string label) {
    for (ScriptBookmark& existing : bookmarks_) {
        if (existing.virtual_address == virtual_address) {
            existing.label = std::move(label);
            return;
        }
    }
    bookmarks_.push_back(ScriptBookmark{
        .virtual_address = virtual_address,
        .label = std::move(label),
    });
    std::ranges::sort(bookmarks_, [](const ScriptBookmark& a, const ScriptBookmark& b) noexcept {
        return a.virtual_address < b.virtual_address;
    });
}

void ProjectWorkspace::clear() noexcept {
    labels_.clear();
    comments_.clear();
    bookmarks_.clear();
}

// ---------------------------------------------------------------------------
// ScriptTransaction
// ---------------------------------------------------------------------------

ScriptTransaction::ScriptTransaction(const ProjectWorkspace* baseline_workspace) {
    reset(baseline_workspace);
}

void ScriptTransaction::reset(const ProjectWorkspace* baseline_workspace) {
    baseline_workspace_ = baseline_workspace;
    staged_bytes_.clear();
    staged_labels_.clear();
    staged_comments_.clear();
    staged_bookmarks_.clear();
    if (baseline_workspace_ != nullptr) {
        const auto existing = baseline_workspace_->bookmarks();
        staged_bookmarks_.assign(existing.begin(), existing.end());
    }
    bookmarks_modified_ = false;
    commit_requested_ = false;
    commit_label_ = "Lua script transaction";
}

void ScriptTransaction::rollback() {
    reset(baseline_workspace_);
}

void ScriptTransaction::stage_label(std::uint64_t virtual_address, std::string name) {
    std::map<std::uint64_t, std::optional<std::string>> tmp;
    if (name.empty()) {
        tmp.emplace(virtual_address, std::nullopt);
    } else {
        tmp.emplace(virtual_address, std::move(name));
    }
    const auto existing = staged_labels_.find(virtual_address);
    if (existing != staged_labels_.end()) {
        existing->second = std::move(tmp.begin()->second);
    } else {
        staged_labels_.insert(tmp.extract(tmp.begin()));
    }
}

std::optional<std::string> ScriptTransaction::effective_label(
    std::uint64_t virtual_address) const {
    const auto it = staged_labels_.find(virtual_address);
    if (it != staged_labels_.end()) {
        return it->second;
    }
    if (baseline_workspace_ != nullptr) {
        return baseline_workspace_->get_label(virtual_address);
    }
    return std::nullopt;
}

void ScriptTransaction::stage_comment(std::uint64_t virtual_address, std::string text) {
    std::map<std::uint64_t, std::optional<std::string>> tmp;
    if (text.empty()) {
        tmp.emplace(virtual_address, std::nullopt);
    } else {
        tmp.emplace(virtual_address, std::move(text));
    }
    const auto existing = staged_comments_.find(virtual_address);
    if (existing != staged_comments_.end()) {
        existing->second = std::move(tmp.begin()->second);
    } else {
        staged_comments_.insert(tmp.extract(tmp.begin()));
    }
}

std::optional<std::string> ScriptTransaction::effective_comment(
    std::uint64_t virtual_address) const {
    const auto it = staged_comments_.find(virtual_address);
    if (it != staged_comments_.end()) {
        return it->second;
    }
    if (baseline_workspace_ != nullptr) {
        return baseline_workspace_->get_comment(virtual_address);
    }
    return std::nullopt;
}

void ScriptTransaction::stage_bookmark(std::uint64_t virtual_address, std::string label) {
    bookmarks_modified_ = true;
    for (ScriptBookmark& existing : staged_bookmarks_) {
        if (existing.virtual_address == virtual_address) {
            existing.label = std::move(label);
            return;
        }
    }
    staged_bookmarks_.push_back(ScriptBookmark{
        .virtual_address = virtual_address,
        .label = std::move(label),
    });
    std::ranges::sort(
        staged_bookmarks_,
        [](const ScriptBookmark& a, const ScriptBookmark& b) noexcept {
            return a.virtual_address < b.virtual_address;
        });
}

std::span<const ScriptBookmark> ScriptTransaction::effective_bookmarks() const noexcept {
    return staged_bookmarks_;
}

void ScriptTransaction::stage_byte(std::uint64_t file_offset,
                                   std::uint64_t virtual_address,
                                   std::uint8_t original_byte,
                                   std::uint8_t patched_byte) {
    const auto it = staged_bytes_.find(file_offset);
    if (it != staged_bytes_.end()) {
        it->second.virtual_address = virtual_address;
        it->second.patched = patched_byte;
        return;
    }
    staged_bytes_.emplace(file_offset, ByteCell{
        .virtual_address = virtual_address,
        .original = original_byte,
        .patched = patched_byte,
    });
}

std::optional<std::uint8_t> ScriptTransaction::staged_byte_at_offset(
    std::uint64_t file_offset) const noexcept {
    const auto it = staged_bytes_.find(file_offset);
    if (it == staged_bytes_.end()) {
        return std::nullopt;
    }
    return it->second.patched;
}

std::vector<StagedBytePatch> ScriptTransaction::coalesced_patches() const {
    std::vector<StagedBytePatch> result;
    for (const auto& [off, cell] : staged_bytes_) {
        if (!result.empty()) {
            StagedBytePatch& back = result.back();
            const auto prev_len = static_cast<std::uint64_t>(back.patched_bytes.size());
            if (off > back.file_offset &&
                (off - back.file_offset) == prev_len &&
                cell.virtual_address > back.virtual_address &&
                (cell.virtual_address - back.virtual_address) == prev_len) {
                back.original_bytes.push_back(cell.original);
                back.patched_bytes.push_back(cell.patched);
                continue;
            }
        }
        StagedBytePatch interval{};
        interval.virtual_address = cell.virtual_address;
        interval.file_offset = off;
        interval.original_bytes.push_back(cell.original);
        interval.patched_bytes.push_back(cell.patched);
        result.push_back(std::move(interval));
    }
    return result;
}

void ScriptTransaction::request_commit(std::string label) {
    commit_requested_ = true;
    if (!label.empty()) {
        commit_label_ = std::move(label);
    }
}

Result<void> ScriptTransaction::apply_to_host(PagedBinaryImage* paged_image,
                                              ProjectWorkspace* workspace) const {
    const std::vector<StagedBytePatch> patches = coalesced_patches();
    const bool has_patches = !patches.empty();
    const bool has_annotations = has_staged_annotations();

    if (has_patches && paged_image == nullptr) {
        return make_error(
            "Cannot commit staged byte patches: ScriptContext has no PagedBinaryImage");
    }
    if (has_annotations && workspace == nullptr) {
        return make_error(
            "Cannot commit staged annotations: ScriptContext has no ProjectWorkspace");
    }

    std::optional<ProjectWorkspace> workspace_snapshot{};
    if (has_annotations) {
        workspace_snapshot = *workspace;
        try {
            for (const auto& [va, maybe_label] : staged_labels_) {
                if (maybe_label.has_value() && !maybe_label->empty()) {
                    workspace->set_label(va, *maybe_label);
                } else {
                    workspace->erase_label(va);
                }
            }
            for (const auto& [va, maybe_comment] : staged_comments_) {
                if (maybe_comment.has_value() && !maybe_comment->empty()) {
                    workspace->set_comment(va, *maybe_comment);
                } else {
                    workspace->erase_comment(va);
                }
            }
            if (bookmarks_modified_) {
                for (const ScriptBookmark& bm : staged_bookmarks_) {
                    workspace->add_bookmark(bm.virtual_address, bm.label);
                }
            }
        } catch (...) {
            *workspace = std::move(*workspace_snapshot);
            return make_error("Out of memory applying staged workspace annotations");
        }
    }

    if (has_patches) {
        PatchTransaction patch_tx = paged_image->begin_transaction(commit_label_);
        for (const StagedBytePatch& p : patches) {
            if (auto wr = patch_tx.write(p.file_offset, p.patched_bytes); !wr.has_value()) {
                patch_tx.rollback();
                if (workspace_snapshot.has_value()) {
                    *workspace = std::move(*workspace_snapshot);
                }
                return wr;
            }
        }
        if (auto cm = patch_tx.commit(); !cm.has_value()) {
            patch_tx.rollback();
            if (workspace_snapshot.has_value()) {
                *workspace = std::move(*workspace_snapshot);
            }
            return cm;
        }
    }

    return {};
}

} // namespace peelf
