#include <peelf/gui/panels/ui_panels_symbol_download.hpp>

#include <peelf/monitoring/query.hpp>
#include <peelf/storage/paths.hpp>

#include <imgui.h>

#include <algorithm>
#include <format>
#include <utility>

namespace viewer {

SymbolDownloadPanel::SymbolDownloadPanel(BinaryModel& model, Apply apply)
    : UiPanel("Download Symbols"), model_(model), apply_(std::move(apply)) {
    set_visible(false);
}

void SymbolDownloadPanel::open() {
    set_visible(true);
    settings_ = peelf::default_symbol_servers();
    cache_label_ = peelf::storage::path_label(settings_.cache).text;
    if (!download_.running()) {
        results_.clear();
    }
    prepare();
}

bool SymbolDownloadPanel::begin() {
    ImGui::SetNextWindowSize(ImVec2(640.0F, 380.0F), ImGuiCond_FirstUseEver);
    return UiPanel::begin();
}

void SymbolDownloadPanel::prepare() {
    prepared_for_ = model_.content_generation();
    targets_ = model_.symbol_download_targets(all_modules_ ? SymbolScope::AllModules
                                                           : SymbolScope::CallStacks);
    request_ = targets_.empty() ? "Open a program, process or crash dump first."
                                : describe_symbol_request(targets_, settings_);
}

void SymbolDownloadPanel::draw_results() const {
    constexpr ImGuiTableFlags kFlags = ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg |
                                       ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY;
    if (results_.empty() || !ImGui::BeginTable("##results", 3, kFlags)) {
        return;
    }
    ImGui::TableSetupColumn("Module");
    ImGui::TableSetupColumn("Names", ImGuiTableColumnFlags_WidthFixed, 80.0F);
    ImGui::TableSetupColumn("Result", ImGuiTableColumnFlags_WidthStretch, 2.0F);
    ImGui::TableSetupScrollFreeze(0, 1);
    ImGui::TableHeadersRow();
    ImGuiListClipper clipper;
    clipper.Begin(static_cast<int>(results_.size()));
    while (clipper.Step()) {
        for (int i = clipper.DisplayStart; i < clipper.DisplayEnd; ++i) {
            const Row& row = results_[static_cast<std::size_t>(i)];
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(row.module.c_str());
            ImGui::TableNextColumn();
            ImGui::Text("%zu", row.names);
            ImGui::TableNextColumn();
            ImGui::TextWrapped("%s", row.outcome.c_str());
        }
    }
    ImGui::EndTable();
}

void SymbolDownloadPanel::draw_contents() {
    if (auto finished = download_.take_finished()) {
        results_.clear();
        for (const ModuleSymbols& module : *finished) {
            const auto& detail = module.problem.empty() ? module.fetch.detail : module.problem;
            results_.push_back(
                {.module = peelf::monitoring::printable(module.name),
                 .outcome = peelf::monitoring::printable(std::format(
                     "{}{}{}", to_string(module.fetch.status), detail.empty() ? "" : ": ", detail)),
                 .names = module.symbols.size()});
        }
        apply_(std::move(*finished));
    }

    if (download_.running()) {
        ImGui::Text("Asking for %zu of %zu...",
                    std::min(download_.finished_modules() + 1, download_.requested_modules()),
                    download_.requested_modules());
        ImGui::SameLine();
        if (ImGui::Button("Cancel")) {
            download_.cancel();
        }
        return;
    }
    if (prepared_for_ != model_.content_generation()) {
        results_.clear();
        prepare();
    }
    if (model_.is_live_process()) {
        const bool stacks = ImGui::RadioButton("Modules on the call stacks", !all_modules_);
        ImGui::SameLine();
        const bool all = ImGui::RadioButton("All modules", all_modules_);
        if (stacks || all) {
            all_modules_ = all;
            prepare();
        }
    }
    ImGui::TextWrapped("%s", request_.c_str());
    ImGui::TextWrapped("Nothing else is sent. Files are kept in %s", cache_label_.c_str());
    ImGui::BeginDisabled(targets_.empty());
    if (ImGui::Button("Download")) {
        results_.clear();
        download_.start(targets_, settings_);
    }
    ImGui::EndDisabled();
    draw_results();
}

} // namespace viewer
