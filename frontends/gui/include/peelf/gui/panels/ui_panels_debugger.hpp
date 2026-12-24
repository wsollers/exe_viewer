#pragma once

#include <peelf/application/operations/monitor/inventory.hpp>
#include <peelf/application/sessions/binary_model.hpp>
#include <peelf/application/navigation/viewer_navigation.hpp>
#include <peelf/gui/panels/ui_panel.hpp>

#include <peelf/runtime/debugger/debugger.hpp>

#include <array>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace viewer {

class DebuggerPanel : public UiPanel {
public:
    using NavigateCallback = std::function<void(std::uint64_t address, PreferredView view)>;
    using SessionChangedCallback = std::function<void()>;
    using ReadOnlyAttachCallback = std::function<void()>;

    DebuggerPanel(BinaryModel& model,
                  NavigateCallback on_navigate = {},
                  SessionChangedCallback on_session_changed = {},
                  ReadOnlyAttachCallback on_open_readonly_attach = {});

    void open_opt_in_modal();
    void render_opt_in_modal();

protected:
    void draw_contents() override;

private:
    void draw_transport_bar();
    void draw_breakpoints_tab();
    void draw_registers_tab();
    void draw_stack_tab();
    void draw_events_tab();

    [[nodiscard]] std::optional<std::uint64_t> parse_address_or_symbol(std::string_view expr) const;

    BinaryModel& model_;
    NavigateCallback on_navigate_;
    SessionChangedCallback on_session_changed_;
    ReadOnlyAttachCallback on_open_readonly_attach_;

    // Opt-in modal state
    bool open_modal_next_frame_{false};
    std::array<char, 1024> launch_exe_buf_{};
    std::array<char, 1024> launch_args_buf_{};
    std::array<char, 1024> launch_cwd_buf_{};
    std::array<char, 128> attach_filter_buf_{};
    std::array<char, 32> manual_pid_buf_{};
    bool attach_accessible_only_{false};
    std::unique_ptr<monitor::ProcessInventory> inventory_{};  ///< Only while the dialog is open.
    std::optional<peelf::ProcessInstanceKey> selected_process_{};
    std::string modal_error_{};

    // Remote GDB RSP opt-in tab state
    std::array<char, 256> remote_host_buf_{"127.0.0.1"};
    int remote_port_{1234};
    int remote_timeout_ms_{3000};
    int remote_fallback_arch_idx_{0};
    bool remote_allow_unencrypted_{false};
    bool remote_consent_acknowledged_{false};

    // Breakpoint editor state
    std::array<char, 256> bp_expr_buf_{};
    std::array<char, 128> bp_label_buf_{};
    int bp_kind_idx_{0};       // 0=Software, 1=HW Exec, 2=HW Write, 3=HW ReadWrite
    int bp_hw_size_idx_{2};    // 0=1B, 1=2B, 2=4B, 3=8B
    std::string status_msg_{};

    // Opt-in register editor state
    std::array<char, 32> edit_reg_name_buf_{};
    std::array<char, 32> edit_reg_val_buf_{};
    bool pass_signal_on_continue_{false};
};

} // namespace viewer
