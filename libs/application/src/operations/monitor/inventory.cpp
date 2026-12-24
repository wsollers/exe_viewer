#include <peelf/application/operations/monitor/inventory.hpp>

#include <algorithm>
#include <utility>
#include <variant>

namespace viewer::monitor {

using peelf::metric_mask;
using peelf::MetricGroup;

ProcessInventory::ProcessInventory(std::shared_ptr<peelf::IFrameSource> source)
    : source_(std::move(source)), fetcher_(source_) {
    auto subscription = source_->subscribe(
        {.groups = metric_mask(MetricGroup::Identity) | metric_mask(MetricGroup::Cpu) |
                   metric_mask(MetricGroup::Memory) | metric_mask(MetricGroup::Threads) |
                   metric_mask(MetricGroup::Objects)});
    if (subscription) {
        subscription_ = std::move(*subscription);
    } else {
        error_ = std::move(subscription.error());
    }
}

bool ProcessInventory::poll() {
    bool changed = false;
    if (subscription_) {
        if (auto delivery = subscription_->try_next()) {
            frame_ = std::move(delivery->frame);
            changed = true;
        }
        error_ = subscription_->last_error();
    }
    while (auto detail = fetcher_.take()) {
        const auto* info =
            detail->result ? std::get_if<peelf::ProcessInfo>(&detail->result->data) : nullptr;
        descriptions_[detail->request.target] = info != nullptr ? *info : peelf::ProcessInfo{};
        changed = true;
    }
    if (changed && frame_) {
        rebuild();
    }
    return changed;
}

void ProcessInventory::refresh() {
    fetcher_.clear();
    descriptions_.clear();
    if (frame_) {
        rebuild();
    }
}

std::optional<peelf::ProcessInstanceKey> ProcessInventory::key(
    const peelf::ProcessInventoryRow& row) const {
    if (!frame_ || !row.creation || !peelf::has_identity_scope(frame_->counters.scope)) {
        return std::nullopt;
    }
    return peelf::ProcessInstanceKey{frame_->counters.scope, {row.pid, *row.creation}};
}

const peelf::ProcessInventoryRow* ProcessInventory::find(
    const peelf::ProcessInstanceKey& key) const {
    const auto it = std::ranges::find(rows_, key.instance.pid, &peelf::ProcessInventoryRow::pid);
    return it != rows_.end() && this->key(*it) == key ? &*it : nullptr;
}

void ProcessInventory::rebuild() {
    auto rows = peelf::inventory_rows(*frame_);
    std::erase_if(rows, [](const peelf::ProcessInventoryRow& row) {
        return row.access == peelf::ProcessAccessStatus::Exited;
    });
    std::map<peelf::ProcessInstanceKey, std::optional<peelf::ProcessInfo>> kept;
    for (auto& row : rows) {
        const auto process = key(row);
        if (!process) {
            continue;
        }
        auto& known = kept[*process];
        if (const auto old = descriptions_.find(*process); old != descriptions_.end()) {
            known = std::move(old->second);
        } else {
            fetcher_.request({.target = *process, .kind = peelf::DetailKind::Descriptor});
        }
        if (known) {
            row.executable_path = known->executable_path;
            row.command_line = known->command_line;
            row.working_directory = known->working_directory;
            row.user = known->user;
            row.uid = known->uid;
            row.architecture = known->architecture;
            row.endianness = known->endianness;
            row.is_64bit = known->is_64bit;
            row.integrity_level = known->integrity_level;
            if (known->access != peelf::ProcessAccessStatus::Unknown) {
                row.access = known->access;
            }
        }
    }
    descriptions_ = std::move(kept);
    rows_ = std::move(rows);
}

bool can_inspect(const peelf::ProcessInventoryRow& row) noexcept {
    return row.access == peelf::ProcessAccessStatus::Accessible ||
           row.access == peelf::ProcessAccessStatus::ReadOnly;
}

} // namespace viewer::monitor
