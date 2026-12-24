#include <peelf/gui/workspace/process_samples.hpp>
#include <peelf/application/sessions/binary_model.hpp>
#include <peelf/storage/paths.hpp>

#include <imgui.h>

namespace viewer {
void ProcessSamplesWindow::draw(BinaryModel& model) {
    if (!visible) {
        if (live_) {
            live_.reset();
            live_end_ns_.reset();
            table_ = {};
            status_.clear();
        }
        return;
    }
    ImGui::SetNextWindowSize(ImVec2(1024, 480), ImGuiCond_FirstUseEver);
    if (!ImGui::Begin("Process Samples", &visible)) {
        ImGui::End();
        return;
    }
    std::optional<peelf::Delivery> next;
    if (loading_.valid() && loading_.wait_for(std::chrono::seconds{0}) == std::future_status::ready) {
        try {
            auto recording = loading_.get();
            if (recording) {
                replay_.emplace(std::move(*recording));
                next = replay_->next();
                status_ = "Offline recording";
            } else {
                status_ = recording.error().message;
            }
        } catch (...) { status_ = "Could not read the recording"; }
    }

    ImGui::BeginDisabled(loading_.valid());
    if (ImGui::Button("Live")) {
        replay_.reset();
        live_end_ns_.reset();
        table_ = {};
        auto sub = model.subscribe_processes();
        if (sub) {
            live_.emplace(std::move(*sub));
            status_ = "Live, one second interval";
        } else { status_ = sub.error().message; }
    }
    ImGui::SameLine();
    ImGui::SetNextItemWidth(320);
    ImGui::InputTextWithHint("##samplepath", "Recording path", path_.data(), path_.size());
    ImGui::SameLine();
    if (ImGui::Button("Open recording")) {
        live_.reset();
        replay_.reset();
        next.reset();
        table_ = {};
        status_ = "Loading recording";
        try {
            loading_ = std::async(std::launch::async,
                [path = peelf::storage::selected_path(path_.data())] {
                    return peelf::ProcessRecording::load(path);
                });
        } catch (...) { status_ = "Could not start recording reader"; }
    }
    if (replay_) {
        ImGui::SameLine();
        if (ImGui::Button("Restart") && replay_->seek(0)) {
            next = replay_->next();
            status_ = "Offline recording";
        }
        ImGui::SameLine();
        if (ImGui::Button("Next frame")) {
            next = replay_->next();
            if (!next) { status_ = "End of recording"; }
        }
    }
    ImGui::EndDisabled();
    if (live_) {
        next = live_->try_next();
        if (const auto failure = live_->failure()) {
            status_ = failure->message;
            table_ = {};
            live_.reset();
            next.reset();
        }
    }
    if (next) {
        table_ = peelf::project_sample(*next);
        live_end_ns_ = next->frame->counters.collection.end_ns;
    }
    if (live_ && live_end_ns_) {
        const auto now = std::chrono::steady_clock::now().time_since_epoch();
        const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(now).count();
        const auto age = peelf::sample_age(*live_end_ns_, static_cast<std::uint64_t>(ns),
                                           std::chrono::seconds{1});
        if (age && age->stale) {
            ImGui::TextColored(ImVec4(1.0f, 0.7f, 0.2f, 1.0f), "Stale data, %.1f seconds old",
                               static_cast<double>(age->age_ns) / 1e9);
        }
    }

    ImGui::SetNextItemWidth(210);
    ImGui::InputTextWithHint("##samplefilter", "Filter PID or name", filter_.data(), filter_.size());
    ImGui::SameLine();
    ImGui::TextUnformatted(status_.c_str());
    if (!table_.metadata.empty() && ImGui::CollapsingHeader("Source and coverage")) {
        for (const auto& [key, value] : table_.metadata) {
            ImGui::Text("%s  %s", key.c_str(), value.c_str());
        }
    }
    constexpr auto flags = ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollX |
                           ImGuiTableFlags_ScrollY | ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV;
    if (!table_.rows.empty() && ImGui::BeginTable("##sampletable",
            static_cast<int>(table_.rows.front().size()), flags)) {
        ImGui::TableSetupScrollFreeze(2, 1);
        for (const auto& field : table_.rows.front()) {
            ImGui::TableSetupColumn(field.first.c_str(), ImGuiTableColumnFlags_WidthFixed,
                                    ImGui::CalcTextSize(field.first.c_str()).x + 65.0f);
        }
        ImGui::TableHeadersRow();
        for (const auto& row : table_.rows) {
            if (!row[0].second.contains(filter_.data()) && !row[1].second.contains(filter_.data())) {
                continue;
            }
            ImGui::TableNextRow();
            for (const auto& field : row) {
                if (ImGui::TableNextColumn()) { ImGui::TextUnformatted(field.second.c_str()); }
            }
        }
        ImGui::EndTable();
    }
    ImGui::End();
}
} // namespace viewer
