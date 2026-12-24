#include <peelf/application/operations/disassembly_session.hpp>
#include <peelf/gui/workspace/ui_app.hpp>
#include <peelf/application/operations/monitor/problem.hpp>
#include "ui_app_internal.hpp"

#include <peelf/gui/workspace/logger.hpp>
#include <peelf/gui/workspace/panel_helpers.hpp>

#include <peelf/runtime/gdb/gdb_remote.hpp>
#include <peelf/runtime/contracts/process.hpp>

#include <imgui.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <chrono>
#include <cinttypes>
#include <cstdint>
#include <cstring>
#include <format>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace viewer {
namespace {
using detail::activate_panel;
using detail::clamp_to_size_t;

[[nodiscard]] std::string_view trim_ascii_ws(std::string_view sv) noexcept {
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front()))) {
        sv.remove_prefix(1);
    }
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back()))) {
        sv.remove_suffix(1);
    }
    return sv;
}

struct FallbackArchOption {
    const char* label;
    peelf::Architecture arch;
    peelf::Endianness endianness;
};

constexpr std::array<FallbackArchOption, 9> kGdbFallbackArchOptions{{
    {"Auto (target.xml / RSP negotiation)", peelf::Architecture::Unknown, peelf::Endianness::Little},
    {"x86_64 (Little-Endian)", peelf::Architecture::X86_64, peelf::Endianness::Little},
    {"x86 (32-bit Little-Endian)", peelf::Architecture::X86, peelf::Endianness::Little},
    {"ARM64 / AArch64 (Little-Endian)", peelf::Architecture::ARM64, peelf::Endianness::Little},
    {"ARM (32-bit Little-Endian)", peelf::Architecture::ARM, peelf::Endianness::Little},
    {"RISC-V 64 (Little-Endian)", peelf::Architecture::RISCV64, peelf::Endianness::Little},
    {"RISC-V 32 (Little-Endian)", peelf::Architecture::RISCV32, peelf::Endianness::Little},
    {"PowerPC64 (Big-Endian)", peelf::Architecture::PowerPC64, peelf::Endianness::Big},
    {"PowerPC64 ELFv2 (Little-Endian)", peelf::Architecture::PowerPC64, peelf::Endianness::Little},
}};

constexpr std::array<const char*, 9> kGdbFallbackArchLabels{{
    kGdbFallbackArchOptions[0].label,
    kGdbFallbackArchOptions[1].label,
    kGdbFallbackArchOptions[2].label,
    kGdbFallbackArchOptions[3].label,
    kGdbFallbackArchOptions[4].label,
    kGdbFallbackArchOptions[5].label,
    kGdbFallbackArchOptions[6].label,
    kGdbFallbackArchOptions[7].label,
    kGdbFallbackArchOptions[8].label,
}};

[[nodiscard]] ProcessSortColumn process_sort_column_from_user_id(ImGuiID user_id) noexcept {
    switch (static_cast<ProcessSortColumn>(user_id)) {
        case ProcessSortColumn::Pid:
        case ProcessSortColumn::ParentPid:
        case ProcessSortColumn::Name:
        case ProcessSortColumn::Architecture:
        case ProcessSortColumn::User:
        case ProcessSortColumn::Integrity:
        case ProcessSortColumn::Threads:
        case ProcessSortColumn::WorkingSet:
        case ProcessSortColumn::Handles:
        case ProcessSortColumn::CpuPercent:
        case ProcessSortColumn::Access:
        case ProcessSortColumn::Path:
            return static_cast<ProcessSortColumn>(user_id);
    }
    return ProcessSortColumn::Pid;
}

[[nodiscard]] std::string format_user_and_integrity(const peelf::ProcessInventoryRow& proc) {
    std::string safe_user = sanitize_single_line_control_chars(proc.user);
    const std::string safe_il = sanitize_single_line_control_chars(proc.integrity_level);
    if (!safe_user.empty() && !safe_il.empty()) {
        return std::format("{} [{}]", safe_user, safe_il);
    }
    if (!safe_user.empty()) {
        return safe_user;
    }
    if (!safe_il.empty()) {
        return std::format("[{}]", safe_il);
    }
    return "-";
}
} // namespace

void UiApp::open_attach_process_modal() {
    attach_error_message_.clear();
    selected_process_.reset();
    process_inventory_ = std::make_unique<monitor::ProcessInventory>(model_.process_source());
    open_attach_modal_next_frame_ = true;
}

void UiApp::open_monitored_process(const peelf::ProcessInstanceKey& process,
                                   MonitorDestination destination) {
    const auto fail = [&](const peelf::Error& error) {
        Log().error("PID {}: {}", process.instance.pid, error.message);
    };
    const auto show = [](UiPanel& panel) {
        panel.set_visible(true);
        activate_panel(panel.name().c_str());
    };
    if (destination == MonitorDestination::ProgramFile) {
        const auto path = model_.executable_of(process);
        if (!path) {
            fail(path.error());
            return;
        }
        const auto text = peelf::storage::native_path_to_utf8(*path);
        if (text && model_.load_file(*text)) {
            on_file_loaded();
        } else {
            Log().error("Did not load file: {}", peelf::storage::path_label(*path).text);
        }
        return;
    }
    const auto* session = model_.process_session();
    const bool attached = session != nullptr && session->is_alive() &&
                          session->process_key() == process &&
                          destination != MonitorDestination::Debugger;
    if (!attached) {
        const auto opened = destination == MonitorDestination::Debugger
                                ? model_.attach_debug_process(process)
                                : model_.attach_process(process);
        if (!opened) {
            fail(opened.error());
            return;
        }
        on_process_attached();
    }
    switch (destination) {
    case MonitorDestination::Inspector: show(process_internals_panel_); break;
    case MonitorDestination::MemoryMap: show(memory_map_panel_); break;
    case MonitorDestination::Threads:   show(threads_panel_); break;
    case MonitorDestination::Modules:   show(structure_panel_); break;
    case MonitorDestination::Debugger:  show(debugger_panel_); break;
    case MonitorDestination::ProgramFile: break;
    }
}

void UiApp::open_autostart_program(const std::string& path) {
    if (model_.load_file(path)) {
        on_file_loaded();
        return;
    }
    const auto shown = peelf::storage::path_label(peelf::storage::selected_path(path)).text;
    Log().error("Did not load file: {}", shown);
    autostart_panel_.report("The viewer cannot take this file apart: " + model_.last_diagnostic());
}

void UiApp::open_gdb_remote_modal(bool debug_opt_in) {
    gdb_remote_error_message_.clear();
    gdb_remote_modal_debug_mode_ = debug_opt_in;
    if (!debug_opt_in) {
        gdb_remote_consent_acknowledged_ = false;
    }
    open_gdb_remote_modal_next_frame_ = true;
}

void UiApp::render_gdb_remote_modal() {
    const char* popup_title = gdb_remote_modal_debug_mode_
                                  ? "Connect GDB Remote Debugger (Opt-In)"
                                  : "Connect GDB Remote / QEMU (Read-Only)";
    if (open_gdb_remote_modal_next_frame_) {
        ImGui::OpenPopup(popup_title);
        open_gdb_remote_modal_next_frame_ = false;
    }

    bool connected_readonly = false;
    bool connected_debug = false;
    std::optional<bool> switch_to_debug_mode{};

    ImGui::SetNextWindowSize(ImVec2(660.0f, 390.0f), ImGuiCond_FirstUseEver);
    bool modal_open = true;
    if (ImGui::BeginPopupModal(popup_title, &modal_open)) {
        ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.14f, 0.17f, 0.22f, 1.0f));
        if (ImGui::BeginChild("##GdbRemoteBanner", ImVec2(0.0f, 60.0f), ImGuiChildFlags_Borders)) {
            if (!gdb_remote_modal_debug_mode_) {
                ImGui::TextColored(ImVec4(0.40f, 0.90f, 0.55f, 1.0f),
                                   "Read-Only GDB RSP Inspection");
                ImGui::TextWrapped(
                    "Queries target state via read-only RSP packets (qSupported, qXfer, qfThreadInfo, g, m); "
                    "no Z/M/X/P/G/vCont mutations.");
            } else {
                ImGui::TextColored(ImVec4(1.00f, 0.78f, 0.25f, 1.0f),
                                   "Opt-In GDB RSP Debugger (Mutation Consent Required)");
                ImGui::TextWrapped(
                    "Enables vCont/Hc/Ctrl-C control, Z0..Z4 breakpoints/watchpoints, P/G/M writes, and clean detach (z0..z4 + D).");
            }
        }
        ImGui::EndChild();
        ImGui::PopStyleColor();

        ImGui::Spacing();
        ImGui::SetNextItemWidth(320.0f);
        ImGui::InputTextWithHint("Endpoint Host",
                                 "127.0.0.1, ::1, localhost, or remote IP...",
                                 gdb_remote_host_buf_.data(),
                                 gdb_remote_host_buf_.size());

        ImGui::SetNextItemWidth(140.0f);
        if (ImGui::InputInt("TCP Port", &gdb_remote_port_, 1, 100)) {
            gdb_remote_port_ = std::clamp(gdb_remote_port_, 1, 65535);
        }
        ImGui::SameLine();
        ImGui::SetNextItemWidth(140.0f);
        if (ImGui::InputInt("Timeout (ms)", &gdb_remote_timeout_ms_, 250, 1000)) {
            gdb_remote_timeout_ms_ = std::clamp(gdb_remote_timeout_ms_, 250, 60000);
        }

        ImGui::SetNextItemWidth(320.0f);
        ImGui::Combo("Fallback Architecture",
                     &gdb_remote_fallback_arch_idx_,
                     kGdbFallbackArchLabels.data(),
                     static_cast<int>(kGdbFallbackArchLabels.size()));
        if (ImGui::IsItemHovered()) {
            ImGui::SetTooltip("Used only when the remote stub omits qXfer:features:read:target.xml.");
        }

        const std::string_view host_sv = trim_ascii_ws(gdb_remote_host_buf_.data());
        const bool host_valid = !host_sv.empty();
        const bool is_loopback = host_valid && peelf::is_loopback_endpoint_host(host_sv);

        ImGui::Spacing();
        ImGui::Checkbox("Allow unencrypted plaintext RSP TCP connection to non-loopback endpoint",
                        &gdb_remote_allow_unencrypted_);
        if (host_valid && !is_loopback) {
            ImGui::TextColored(
                gdb_remote_allow_unencrypted_
                    ? ImVec4(0.95f, 0.78f, 0.30f, 1.0f)
                    : ImVec4(0.95f, 0.45f, 0.45f, 1.0f),
                "Security notice: '%.*s' is not loopback; GDB RSP transmits memory & registers unencrypted unless SSH-tunneled.",
                static_cast<int>(host_sv.size()),
                host_sv.data());
        }

        if (gdb_remote_modal_debug_mode_) {
            ImGui::Spacing();
            ImGui::Checkbox(
                "I consent to active target mutation (breakpoints, execution step/continue, register & memory writes)",
                &gdb_remote_consent_acknowledged_);
        }

        if (!gdb_remote_error_message_.empty()) {
            ImGui::Spacing();
            ImGui::TextColored(ImVec4(0.95f, 0.42f, 0.42f, 1.0f),
                               "Connection failed: %s",
                               gdb_remote_error_message_.c_str());
        }

        ImGui::Spacing();
        ImGui::Separator();

        const bool unencrypted_ok = is_loopback || gdb_remote_allow_unencrypted_;
        const bool consent_ok = !gdb_remote_modal_debug_mode_ || gdb_remote_consent_acknowledged_;
        const bool can_connect = host_valid && gdb_remote_port_ >= 1 && gdb_remote_port_ <= 65535 &&
                                 unencrypted_ok && consent_ok;

        ImGui::BeginDisabled(!can_connect);
        const char* connect_btn_label = gdb_remote_modal_debug_mode_
                                            ? "Connect Debugger (Opt-In)"
                                            : "Connect Read-Only";
        if (ImGui::Button(connect_btn_label, ImVec2(210.0f, 0.0f))) {
            const std::size_t arch_idx = static_cast<std::size_t>(std::clamp(
                gdb_remote_fallback_arch_idx_,
                0,
                static_cast<int>(kGdbFallbackArchOptions.size()) - 1));
            peelf::GdbRemoteOpenOptions opts{};
            opts.endpoint.host = std::string(host_sv);
            opts.endpoint.port = static_cast<std::uint16_t>(std::clamp(gdb_remote_port_, 1, 65535));
            const auto timeout_ms = std::chrono::milliseconds{
                std::clamp(gdb_remote_timeout_ms_, 250, 60000)};
            opts.endpoint.connect_timeout = timeout_ms;
            opts.endpoint.io_timeout = timeout_ms;
            opts.endpoint.allow_unencrypted_remote_endpoint = gdb_remote_allow_unencrypted_;
            opts.fallback_architecture = kGdbFallbackArchOptions[arch_idx].arch;
            opts.fallback_endianness = kGdbFallbackArchOptions[arch_idx].endianness;

            if (!gdb_remote_modal_debug_mode_) {
                if (auto res = model_.connect_gdb_remote_readonly(opts); res.has_value()) {
                    gdb_remote_error_message_.clear();
                    connected_readonly = true;
                    ImGui::CloseCurrentPopup();
                } else {
                    gdb_remote_error_message_ = res.error().message;
                    Log().error("GDB Remote read-only connect failed: {}", gdb_remote_error_message_);
                }
            } else {
                const peelf::ExplicitDebugConsent consent{
                    .acknowledged_target_mutation = gdb_remote_consent_acknowledged_,
                };
                if (auto res = model_.connect_gdb_remote_debug(opts, consent); res.has_value()) {
                    gdb_remote_error_message_.clear();
                    connected_debug = true;
                    ImGui::CloseCurrentPopup();
                } else {
                    gdb_remote_error_message_ = res.error().message;
                    Log().error("GDB Remote debugger connect failed: {}", gdb_remote_error_message_);
                }
            }
        }
        ImGui::EndDisabled();

        ImGui::SameLine();
        if (!gdb_remote_modal_debug_mode_) {
            if (ImGui::Button("Switch to Opt-In Debugger...")) {
                switch_to_debug_mode = true;
                ImGui::CloseCurrentPopup();
            }
        } else {
            if (ImGui::Button("Use Read-Only Mode Instead")) {
                switch_to_debug_mode = false;
                ImGui::CloseCurrentPopup();
            }
        }

        ImGui::SameLine();
        if (ImGui::Button("Cancel", ImVec2(100.0f, 0.0f))) {
            ImGui::CloseCurrentPopup();
        }

        ImGui::EndPopup();
    }

    // Deferred UI navigation & panel activation strictly outside ImGui popup scope.
    if (switch_to_debug_mode.has_value()) {
        open_gdb_remote_modal(*switch_to_debug_mode);
    }
    if (connected_readonly) {
        on_process_attached();
        Log().info("Connected read-only GDB remote session");
    } else if (connected_debug) {
        debugger_panel_.set_visible(true);
        activate_panel(debugger_panel_.name().c_str());
        on_process_attached();
        Log().info("Connected opt-in GDB remote debug session");
    }
}

void UiApp::render_attach_process_modal() {
    render_gdb_remote_modal();

    if (open_attach_modal_next_frame_) {
        ImGui::OpenPopup("Attach to Process");
        open_attach_modal_next_frame_ = false;
    }

    ImGui::SetNextWindowSize(ImVec2(1080.0f, 580.0f), ImGuiCond_FirstUseEver);
    bool modal_open = true;
    if (!ImGui::BeginPopupModal("Attach to Process", &modal_open)) {
        process_inventory_.reset();
        return;
    }
    if (process_inventory_) {
        process_inventory_->poll();
        if (const auto& problem = process_inventory_->error()) {
            attach_error_message_ = monitor::problem_text(*problem);
        }
        // A recycled PID must not silently inherit the person's selection.
        const auto* selected = selected_process_ ? process_inventory_->find(*selected_process_) : nullptr;
        if (selected == nullptr || (process_accessible_only_ && !monitor::can_inspect(*selected))) {
            selected_process_.reset();
        }
    }
    const auto processes = process_inventory_ ? process_inventory_->rows()
                                              : std::span<const peelf::ProcessInventoryRow>{};

    const auto try_attach = [this](const auto& process, peelf::ProcessId pid) {
        auto attached = model_.attach_process(process);
        if (!attached) {
            attach_error_message_ = std::format("Attach to PID {} failed: {}", pid, attached.error().message);
            Log().error("{}", attach_error_message_);
            return;
        }
        attach_error_message_.clear();
        on_process_attached();
        ImGui::CloseCurrentPopup();
    };

    ImGui::SetNextItemWidth(320.0f);
    ImGui::InputTextWithHint("##ProcSearch",
                             "Filter PID, PPID, name, user, integrity, arch, or path...",
                             process_filter_buf_,
                             sizeof(process_filter_buf_));
    ImGui::SameLine();
    if (ImGui::Button("Refresh") && process_inventory_) {
        process_inventory_->refresh();
    }
    ImGui::SameLine();
    if (ImGui::Button("Attach Self")) {
        try_attach(peelf::current_process_id(), peelf::current_process_id());
    }
    ImGui::SameLine();
    ImGui::Checkbox("Accessible only", &process_accessible_only_);
    ImGui::SameLine();
    ImGui::Checkbox("Tree view (PPID)", &process_tree_hierarchy_);

    ImGui::SetNextItemWidth(130.0f);
    ImGui::InputTextWithHint("##ManualPid", "PID...", manual_pid_buf_, sizeof(manual_pid_buf_), ImGuiInputTextFlags_CharsDecimal);
    ImGui::SameLine();
    if (ImGui::Button("Attach PID")) {
        char* end = nullptr;
        const unsigned long long parsed = std::strtoull(manual_pid_buf_, &end, 10);
        if (end != manual_pid_buf_ && parsed > 0 &&
            parsed <= static_cast<unsigned long long>(std::numeric_limits<peelf::ProcessId>::max())) {
            try_attach(static_cast<peelf::ProcessId>(parsed), static_cast<peelf::ProcessId>(parsed));
        } else {
            attach_error_message_ = "Enter a valid positive numeric PID.";
        }
    }
    ImGui::SameLine();
    ImGui::TextDisabled("%zu enumerated", processes.size());

    if (!attach_error_message_.empty()) {
        ImGui::TextColored(ImVec4(0.86f, 0.25f, 0.25f, 1.0f), "%s", attach_error_message_.c_str());
    }

    ImGui::Separator();

    const std::string_view filter(process_filter_buf_);
    const float footer_height = ImGui::GetFrameHeightWithSpacing() + 6.0f;
    if (ImGui::BeginTable("AttachProcessTable",
                          11,
                          kDenseReTableFlags,
                          ImVec2(0.0f, -footer_height))) {
        ImGui::TableSetupColumn("PID",
                                ImGuiTableColumnFlags_DefaultSort | ImGuiTableColumnFlags_WidthFixed,
                                68.0f,
                                static_cast<ImGuiID>(ProcessSortColumn::Pid));
        ImGui::TableSetupColumn("PPID",
                                ImGuiTableColumnFlags_WidthFixed,
                                64.0f,
                                static_cast<ImGuiID>(ProcessSortColumn::ParentPid));
        ImGui::TableSetupColumn("Name",
                                ImGuiTableColumnFlags_WidthFixed,
                                185.0f,
                                static_cast<ImGuiID>(ProcessSortColumn::Name));
        ImGui::TableSetupColumn("Arch",
                                ImGuiTableColumnFlags_WidthFixed,
                                64.0f,
                                static_cast<ImGuiID>(ProcessSortColumn::Architecture));
        ImGui::TableSetupColumn("Threads",
                                ImGuiTableColumnFlags_WidthFixed,
                                56.0f,
                                static_cast<ImGuiID>(ProcessSortColumn::Threads));
        ImGui::TableSetupColumn("Memory (RSS)",
                                ImGuiTableColumnFlags_WidthFixed,
                                88.0f,
                                static_cast<ImGuiID>(ProcessSortColumn::WorkingSet));
        ImGui::TableSetupColumn("Handles/FDs",
                                ImGuiTableColumnFlags_WidthFixed,
                                78.0f,
                                static_cast<ImGuiID>(ProcessSortColumn::Handles));
        ImGui::TableSetupColumn("CPU",
                                ImGuiTableColumnFlags_WidthFixed,
                                58.0f,
                                static_cast<ImGuiID>(ProcessSortColumn::CpuPercent));
        ImGui::TableSetupColumn("User / Integrity",
                                ImGuiTableColumnFlags_WidthFixed,
                                135.0f,
                                static_cast<ImGuiID>(ProcessSortColumn::User));
        ImGui::TableSetupColumn("Access",
                                ImGuiTableColumnFlags_WidthFixed,
                                78.0f,
                                static_cast<ImGuiID>(ProcessSortColumn::Access));
        ImGui::TableSetupColumn("Executable / Command Line",
                                ImGuiTableColumnFlags_WidthStretch,
                                0.0f,
                                static_cast<ImGuiID>(ProcessSortColumn::Path));
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableHeadersRow();

        ProcessSortColumn sort_col = ProcessSortColumn::Pid;
        bool sort_ascending = true;
        if (ImGuiTableSortSpecs* sort_specs = ImGui::TableGetSortSpecs();
            sort_specs != nullptr && sort_specs->SpecsCount > 0 && sort_specs->Specs != nullptr) {
            sort_col = process_sort_column_from_user_id(sort_specs->Specs[0].ColumnUserID);
            sort_ascending = sort_specs->Specs[0].SortDirection != ImGuiSortDirection_Descending;
            sort_specs->SpecsDirty = false;
        }

        const std::vector<ProcessInventoryRow> rows = build_process_inventory_view(
            processes,
            filter,
            process_accessible_only_,
            sort_col,
            sort_ascending,
            process_tree_hierarchy_);

        ImGuiListClipper clipper;
        clipper.Begin(clamp_imgui_clipper_count(rows.size()));
        while (clipper.Step()) {
            for (int row_idx = clipper.DisplayStart; row_idx < clipper.DisplayEnd; ++row_idx) {
                const ProcessInventoryRow& row = rows[static_cast<std::size_t>(row_idx)];
                if (row.info == nullptr) {
                    continue;
                }
                const peelf::ProcessInventoryRow& proc = *row.info;
                const bool is_accessible = monitor::can_inspect(proc);
                const auto process = process_inventory_->key(proc);
                const bool is_sel = process && selected_process_ == process;
                const std::string pid_str = std::format("{}", proc.pid);

                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                ImGui::PushID(row_idx);
                if (ImGui::Selectable(pid_str.c_str(),
                                      is_sel,
                                      ImGuiSelectableFlags_SpanAllColumns |
                                          ImGuiSelectableFlags_AllowDoubleClick)) {
                    selected_process_ = process;
                    if (process && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left)) {
                        try_attach(*process, proc.pid);
                    }
                }
                ImGui::PopID();

                ImGui::TableNextColumn();
                ImGui::Text("%" PRIu32, proc.parent_pid);

                ImGui::TableNextColumn();
                const std::string base_name = proc.name.empty()
                    ? std::string{"<unknown>"}
                    : sanitize_single_line_control_chars(proc.name);
                if (process_tree_hierarchy_ && row.tree_depth > 0u) {
                    const std::size_t indent = std::min<std::size_t>(row.tree_depth, 12u) * 2u;
                    const std::string indented = std::string(indent, ' ') + "|- " + base_name;
                    ImGui::TextUnformatted(indented.c_str());
                } else {
                    ImGui::TextUnformatted(base_name.c_str());
                }

                ImGui::TableNextColumn();
                const std::string_view arch = peelf::to_string(proc.architecture);
                ImGui::TextUnformatted(arch.data(), arch.data() + arch.size());

                ImGui::TableNextColumn();
                if (proc.thread_count.has_value()) {
                    ImGui::Text("%" PRIu32, *proc.thread_count);
                } else {
                    ImGui::TextDisabled("%s", peelf::to_string(proc.threads_reason).data());
                }

                ImGui::TableNextColumn();
                if (proc.working_set_bytes.has_value()) {
                    const std::string rss_str = format_compact_bytes(*proc.working_set_bytes);
                    ImGui::TextUnformatted(rss_str.c_str());
                } else {
                    ImGui::TextDisabled("%s", peelf::to_string(proc.memory_reason).data());
                }

                ImGui::TableNextColumn();
                if (proc.handle_count.has_value()) {
                    ImGui::Text("%" PRIu64, *proc.handle_count);
                } else {
                    ImGui::TextDisabled("%s", peelf::to_string(proc.objects_reason).data());
                }

                ImGui::TableNextColumn();
                if (proc.cpu_percent.has_value()) {
                    ImGui::Text("%.1f%%", *proc.cpu_percent);
                } else {
                    ImGui::TextDisabled("%s", peelf::to_string(proc.cpu_reason).data());
                }

                ImGui::TableNextColumn();
                const std::string user_il = format_user_and_integrity(proc);
                if (user_il == "-") {
                    ImGui::TextDisabled("-");
                } else {
                    ImGui::TextUnformatted(user_il.c_str());
                }

                ImGui::TableNextColumn();
                const std::string_view access_label = peelf::to_string(proc.access);
                ImGui::TextColored(is_accessible ? ImVec4(0.18f, 0.58f, 0.30f, 1.0f)
                                                 : ImVec4(0.62f, 0.35f, 0.35f, 1.0f),
                                   "%.*s",
                                   static_cast<int>(access_label.size()),
                                   access_label.data());

                ImGui::TableNextColumn();
                const std::string exe_path_str = proc.executable_path.string();
                const std::string raw_detail = !exe_path_str.empty() ? exe_path_str : proc.command_line;
                if (!raw_detail.empty()) {
                    const std::string safe_detail = sanitize_single_line_control_chars(raw_detail);
                    ImGui::TextUnformatted(safe_detail.c_str());
                } else {
                    ImGui::TextDisabled("-");
                }
            }
        }

        ImGui::EndTable();
    }

    ImGui::BeginDisabled(!selected_process_.has_value());
    if (ImGui::Button("Attach", ImVec2(110.0f, 0.0f)) && selected_process_) {
        const auto process = *selected_process_;
        try_attach(process, process.instance.pid);
    }
    ImGui::EndDisabled();
    ImGui::SameLine();
    if (ImGui::Button("Cancel", ImVec2(110.0f, 0.0f))) {
        ImGui::CloseCurrentPopup();
    }

    ImGui::EndPopup();
}

    void UiApp::sync_live_process_view(bool navigate_to_entry) {
        if (!model_.is_live_process() || model_.process_session() == nullptr) {
            return;
        }

        symbol_index_ = model_.symbol_index();
        debug_types_.assign(model_.debug_types().begin(), model_.debug_types().end());
        ++symbol_revision_;
        strings_dirty_ = true;
        references_dirty_ = true;
        const peelf::IProcessSession* sess = model_.process_session();
        if (!model_.has_process_internals() && sess->is_alive()) {
            model_.refresh_process_internals();
        }
        const auto& handles_opt = model_.process_internals().handles.value;
        const std::span<const peelf::ProcessHandleEntry> handles_span =
            handles_opt.has_value()
                ? std::span<const peelf::ProcessHandleEntry>(*handles_opt)
                : std::span<const peelf::ProcessHandleEntry>{};
        structure_tree_ = build_live_process_structure_tree(
            sess->info(),
            model_.process_modules(),
            model_.memory_regions(),
            model_.image(),
            model_.active_module_index(),
            model_.threads(),
            handles_span,
            model_.security_audit().findings,
            &model_.rtti_report());
        live_structure_stamp_ = LiveStructureStamp{
            .modules = model_.process_modules().size(),
            .regions = model_.memory_regions().size(),
            .threads = model_.threads().size(),
            .handles = handles_span.size(),
            .findings = model_.security_audit().findings.size(),
            .active_module = model_.active_module_index(),
            .valid = true,
        };

        pending_call_graph_root_.reset();
        pending_call_graph_delay_frames_ = 0;
        pending_call_graph_request_.reset();
        call_graph_texture_.reset();

        const peelf::Architecture target_arch = model_.architecture() != peelf::Architecture::Unknown
            ? model_.architecture()
            : sess->info().architecture;
        if (const std::optional<viewer::Architecture> arch = to_disassembler_architecture(target_arch)) {
            file_loaded_ = disasm_.init(*arch, to_disassembler_endianness(model_.endianness()));
            thumb_mode_user_forced_ = false;
            if (file_loaded_) {
                (void)viewer::sync_disassembly(linear_disasm_, model_, false, false);
                if (*arch == Architecture::ARM32) {
                    const std::uint64_t ep = model_.image() != nullptr
                        ? model_.image()->entry_point()
                        : model_.view_base_address();
                    thumb_mode_ = ((ep & 1u) != 0u) || linear_disasm_.resolve_thumb_at_address(ep);
                    (void)disasm_.set_thumb_mode(thumb_mode_);
                    model_.set_analysis_thumb_mode(thumb_mode_);
                    linear_disasm_.set_thumb_mode(thumb_mode_, false);
                }
            } else {
                linear_disasm_.clear();
            }
        } else {
            file_loaded_ = false;
            linear_disasm_.clear();
        }

        if (navigate_to_entry) {
            current_instructions_.clear();
            disasm_status_.clear();
            if (structure_tree_) {
                current_selection_ = structure_tree_->selection;
            }
            const peelf::IBinaryImage* img = model_.image();
            std::uint64_t target_va = 0u;
            if (const auto* dump = model_.crash_dump_summary();
                dump != nullptr && dump->exception.has_value() &&
                dump->exception->instruction_pointer.has_value() &&
                *dump->exception->instruction_pointer != 0u) {
                target_va = *dump->exception->instruction_pointer;
            } else if (img != nullptr && img->entry_point() != 0u) {
                target_va = img->entry_point();
            }
            if (target_va != 0u) {
                if (const auto entry_off = model_.virtual_address_to_offset(target_va)) {
                    hex_panel_.navigate_to_range(clamp_to_size_t(*entry_off), 1);
                    disassemble_at_offset(*entry_off, target_va);
                } else {
                    hex_panel_.navigate_to_range(0, 1);
                    disassemble_at_offset(0, model_.view_base_address());
                }
            } else if (model_.view_size() > 0) {
                hex_panel_.navigate_to_range(0, 1);
                disassemble_at_offset(0, model_.view_base_address());
            }
            last_navigation_selection_ = current_selection_;
            call_graph_sample_ = CallGraphSample::LoadedImage;
            call_graph_status_ = model_.is_crash_dump()
                ? "Opened crash dump. Click Loaded Image or Reload to render the call graph."
                : "Attached to live module. Click Loaded Image or Reload to render the call graph.";
        }
    }

    void UiApp::on_process_attached() {
        if (!model_.is_live_process() || model_.process_session() == nullptr) {
            return;
        }
        reset_target_dependent_state();
        sync_live_process_view(true);
        Log().info("Attached to PID {} ({}): {} regions, {} modules, {} symbols",
                   model_.process_session()->pid(),
                   model_.process_session()->info().name,
                   model_.memory_regions().size(),
                   model_.process_modules().size(),
                   model_.symbol_index().size());
    }

} // namespace viewer
