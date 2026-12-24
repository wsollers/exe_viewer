#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <peelf/runtime/debugger/debugger.hpp>

#ifdef __linux__

#include <peelf/runtime/stacks/stack_tls.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstring>
#include <deque>
#include <filesystem>
#include <format>
#include <fstream>
#include <functional>
#include <future>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include <dirent.h>
#include <elf.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

namespace peelf::debugger {
namespace {

constexpr std::size_t kMaxEventHistory = 512u;
constexpr std::chrono::milliseconds kSiblingStopTimeout{250};
constexpr std::chrono::milliseconds kPauseTimeout{1000};
constexpr std::chrono::milliseconds kTerminateTimeout{2000};

[[nodiscard]] Architecture host_debug_arch() noexcept {
#if defined(__x86_64__)
    return Architecture::X86_64;
#elif defined(__i386__)
    return Architecture::X86;
#elif defined(__aarch64__)
    return Architecture::ARM64;
#elif defined(__arm__)
    return Architecture::ARM;
#elif defined(__riscv) && (__riscv_xlen == 64)
    return Architecture::RISCV64;
#elif defined(__riscv) && (__riscv_xlen == 32)
    return Architecture::RISCV32;
#else
    return Architecture::Unknown;
#endif
}

[[nodiscard]] constexpr Endianness host_debug_endian() noexcept {
    return std::endian::native == std::endian::big ? Endianness::Big : Endianness::Little;
}

[[nodiscard]] std::string lower_ascii_str(std::string_view sv) {
    std::string out(sv.size(), '\0');
    for (std::size_t i = 0; i < sv.size(); ++i) {
        out[i] = static_cast<char>(std::tolower(static_cast<unsigned char>(sv[i])));
    }
    return out;
}

[[nodiscard]] std::string_view signal_short_name(int sig) noexcept {
    switch (sig) {
        case SIGHUP:  return "SIGHUP";
        case SIGINT:  return "SIGINT";
        case SIGQUIT: return "SIGQUIT";
        case SIGILL:  return "SIGILL";
        case SIGTRAP: return "SIGTRAP";
        case SIGABRT: return "SIGABRT";
        case SIGBUS:  return "SIGBUS";
        case SIGFPE:  return "SIGFPE";
        case SIGKILL: return "SIGKILL";
        case SIGSEGV: return "SIGSEGV";
        case SIGPIPE: return "SIGPIPE";
        case SIGALRM: return "SIGALRM";
        case SIGTERM: return "SIGTERM";
        case SIGSTOP: return "SIGSTOP";
        case SIGCONT: return "SIGCONT";
        default:      return "SIGNAL";
    }
}

[[nodiscard]] Result<void> ptrace_read_bytes(ThreadId tid,
                                             std::uint64_t address,
                                             std::span<std::uint8_t> out) {
    if (out.empty()) {
        return {};
    }
    constexpr std::size_t kWord = sizeof(long);
    std::size_t offset = 0u;
    while (offset < out.size()) {
        const std::uint64_t cur = address + offset;
        const std::uint64_t aligned = cur & ~static_cast<std::uint64_t>(kWord - 1u);
        const auto lane = static_cast<std::size_t>(cur - aligned);
        const std::size_t chunk = std::min<std::size_t>(kWord - lane, out.size() - offset);

        errno = 0;
        const long word = ::ptrace(PTRACE_PEEKDATA,
                                   static_cast<pid_t>(tid),
                                   reinterpret_cast<void*>(static_cast<std::uintptr_t>(aligned)),
                                   nullptr);
        if (word == -1L && errno != 0) {
            return make_error(std::format("PTRACE_PEEKDATA failed at 0x{:X}: {}",
                                          aligned,
                                          std::strerror(errno)));
        }
        std::array<std::uint8_t, kWord> raw{};
        std::memcpy(raw.data(), &word, kWord);
        std::copy_n(raw.data() + lane, chunk, out.data() + offset);
        offset += chunk;
    }
    return {};
}

[[nodiscard]] Result<void> ptrace_write_bytes(ThreadId tid,
                                              std::uint64_t address,
                                              std::span<const std::uint8_t> data) {
    if (data.empty()) {
        return {};
    }
    constexpr std::size_t kWord = sizeof(long);
    std::size_t offset = 0u;
    while (offset < data.size()) {
        const std::uint64_t cur = address + offset;
        const std::uint64_t aligned = cur & ~static_cast<std::uint64_t>(kWord - 1u);
        const auto lane = static_cast<std::size_t>(cur - aligned);
        const std::size_t chunk = std::min<std::size_t>(kWord - lane, data.size() - offset);

        std::array<std::uint8_t, kWord> raw{};
        if (chunk < kWord) {
            errno = 0;
            const long orig = ::ptrace(PTRACE_PEEKDATA,
                                       static_cast<pid_t>(tid),
                                       reinterpret_cast<void*>(static_cast<std::uintptr_t>(aligned)),
                                       nullptr);
            if (orig == -1L && errno != 0) {
                return make_error(std::format("PTRACE_PEEKDATA before poke failed at 0x{:X}: {}",
                                              aligned,
                                              std::strerror(errno)));
            }
            std::memcpy(raw.data(), &orig, kWord);
        }
        std::copy_n(data.data() + offset, chunk, raw.data() + lane);

        long modified = 0L;
        std::memcpy(&modified, raw.data(), kWord);
        if (::ptrace(PTRACE_POKEDATA,
                     static_cast<pid_t>(tid),
                     reinterpret_cast<void*>(static_cast<std::uintptr_t>(aligned)),
                     reinterpret_cast<void*>(modified)) == -1L) {
            return make_error(std::format("PTRACE_POKEDATA failed at 0x{:X}: {}",
                                          aligned,
                                          std::strerror(errno)));
        }
        offset += chunk;
    }
    return {};
}

[[nodiscard]] Result<ThreadContext> read_ptrace_thread_context(ThreadId tid) {
    std::array<std::uint8_t, 512> raw_regs{};
    iovec iov{};
    iov.iov_base = raw_regs.data();
    iov.iov_len = raw_regs.size();
    if (::ptrace(PTRACE_GETREGSET, static_cast<pid_t>(tid), reinterpret_cast<void*>(NT_PRSTATUS), &iov) == -1L) {
        return make_error(std::format("PTRACE_GETREGSET failed for TID {}: {}", tid, std::strerror(errno)));
    }
    const TargetLayout host_layout{
        .architecture = host_debug_arch(),
        .address_width = sizeof(void*) == 8u ? AddressWidth::Bits64 : AddressWidth::Bits32,
        .endianness = host_debug_endian(),
    };
    ThreadContext ctx = decode_linux_prstatus_regset(
        tid,
        host_layout,
        std::span<const std::uint8_t>(raw_regs.data(), iov.iov_len));
    if (ctx.status.availability == Availability::Unavailable) {
        return make_error(ctx.status.detail);
    }
    return ctx;
}

#if defined(__x86_64__) || defined(__i386__)
[[nodiscard]] std::optional<std::uint64_t> peek_debug_register(ThreadId tid, std::size_t index) noexcept {
    // PEEKUSER uses offsets in the tracer's ABI. All ones is a valid register value.
    const auto offset = offsetof(user, u_debugreg) + index * sizeof(user::u_debugreg[0]);
    errno = 0;
    const long value = ::ptrace(PTRACE_PEEKUSER, static_cast<pid_t>(tid),
                                reinterpret_cast<void*>(offset), nullptr);
    if (value == -1L && errno != 0) return std::nullopt;
    return static_cast<unsigned long>(value);
}

[[nodiscard]] Result<X86DebugRegisters> read_debug_bank(ThreadId tid) {
    X86DebugRegisters bank;
    for (std::size_t index : std::array<std::size_t, 6>{0, 1, 2, 3, 6, 7}) {
        const auto value = peek_debug_register(tid, index);
        if (!value) {
            const int error = errno;
            return make_error(std::format("PTRACE_PEEKUSER DR{} for TID {} failed: {}",
                                          index, tid, std::strerror(error)));
        }
        if (index == 6u) bank.status = *value;
        else if (index == 7u) bank.control = *value;
        else bank.addresses[index] = *value;
    }
    return bank;
}
#endif

#if defined(__x86_64__)
[[nodiscard]] Result<void> write_ptrace_register_by_name(ThreadId tid,
                                                         std::string_view reg_name,
                                                         std::uint64_t val) {
    user_regs_struct regs{};
    iovec iov{};
    iov.iov_base = &regs;
    iov.iov_len = sizeof(regs);
    if (::ptrace(PTRACE_GETREGSET, static_cast<pid_t>(tid), reinterpret_cast<void*>(NT_PRSTATUS), &iov) == -1L) {
        return make_error(std::format("PTRACE_GETREGSET failed for TID {}: {}", tid, std::strerror(errno)));
    }

    const std::string key = lower_ascii_str(reg_name);
    if (key == "rax" || key == "eax")       regs.rax = val;
    else if (key == "rbx" || key == "ebx")  regs.rbx = val;
    else if (key == "rcx" || key == "ecx")  regs.rcx = val;
    else if (key == "rdx" || key == "edx")  regs.rdx = val;
    else if (key == "rsi" || key == "esi")  regs.rsi = val;
    else if (key == "rdi" || key == "edi")  regs.rdi = val;
    else if (key == "rbp" || key == "ebp")  regs.rbp = val;
    else if (key == "rsp" || key == "esp")  regs.rsp = val;
    else if (key == "r8")                   regs.r8 = val;
    else if (key == "r9")                   regs.r9 = val;
    else if (key == "r10")                  regs.r10 = val;
    else if (key == "r11")                  regs.r11 = val;
    else if (key == "r12")                  regs.r12 = val;
    else if (key == "r13")                  regs.r13 = val;
    else if (key == "r14")                  regs.r14 = val;
    else if (key == "r15")                  regs.r15 = val;
    else if (key == "rip" || key == "eip" || key == "pc") regs.rip = val;
    else if (key == "rflags" || key == "eflags" || key == "flags") regs.eflags = val;
    else if (key == "fs_base")              regs.fs_base = val;
    else if (key == "gs_base")              regs.gs_base = val;
    else {
        return make_error(std::format("Unsupported x86_64 register name '{}' for write_register", reg_name));
    }

    if (::ptrace(PTRACE_SETREGSET, static_cast<pid_t>(tid), reinterpret_cast<void*>(NT_PRSTATUS), &iov) == -1L) {
        return make_error(std::format("PTRACE_SETREGSET failed for TID {}: {}", tid, std::strerror(errno)));
    }
    return {};
}

[[nodiscard]] Result<void> apply_x86_debug_registers(ThreadId tid, const X86DebugRegisterPlan& plan) {
    // Clear DR7 first before updating DR0..DR3
    if (::ptrace(PTRACE_POKEUSER,
                 static_cast<pid_t>(tid),
                 reinterpret_cast<void*>(offsetof(user, u_debugreg[7])),
                 reinterpret_cast<void*>(0UL)) == -1L) {
        return make_error(std::format("Failed to clear DR7 on TID {}: {}", tid, std::strerror(errno)));
    }
    // Clear DR6 status bits
    (void)::ptrace(PTRACE_POKEUSER,
                   static_cast<pid_t>(tid),
                   reinterpret_cast<void*>(offsetof(user, u_debugreg[6])),
                   reinterpret_cast<void*>(0UL));

    for (std::size_t s = 0u; s < 4u; ++s) {
        const auto addr = static_cast<unsigned long>(plan.slot_used[s] ? plan.dr_address[s] : 0ULL);
        if (::ptrace(PTRACE_POKEUSER,
                     static_cast<pid_t>(tid),
                     reinterpret_cast<void*>(offsetof(user, u_debugreg[0]) + s * sizeof(unsigned long)),
                     reinterpret_cast<void*>(addr)) == -1L) {
            return make_error(std::format("Failed to program DR{} on TID {}: {}", s, tid, std::strerror(errno)));
        }
    }

    if (plan.dr7 != 0u) {
        if (::ptrace(PTRACE_POKEUSER,
                     static_cast<pid_t>(tid),
                     reinterpret_cast<void*>(offsetof(user, u_debugreg[7])),
                     reinterpret_cast<void*>(static_cast<unsigned long>(plan.dr7))) == -1L) {
            return make_error(std::format("Failed to program DR7 (0x{:X}) on TID {}: {}",
                                          plan.dr7, tid, std::strerror(errno)));
        }
    }
    return {};
}

[[nodiscard]] std::uint64_t read_x86_dr6(ThreadId tid) noexcept {
    return peek_debug_register(tid, 6u).value_or(0u);
}

void clear_x86_dr6(ThreadId tid) noexcept {
    (void)::ptrace(PTRACE_POKEUSER,
                   static_cast<pid_t>(tid),
                   reinterpret_cast<void*>(offsetof(user, u_debugreg[6])),
                   reinterpret_cast<void*>(0UL));
}
#else
[[nodiscard]] Result<void> write_ptrace_register_by_name(ThreadId tid,
                                                         std::string_view reg_name,
                                                         std::uint64_t val) {
    (void)tid;
    (void)reg_name;
    (void)val;
    return make_error("write_register is not implemented on this host CPU architecture");
}

[[nodiscard]] Result<void> apply_x86_debug_registers(ThreadId, const X86DebugRegisterPlan&) {
    return make_error("x86 DR0..DR7 debug registers are unavailable on non-x86 host");
}

[[nodiscard]] std::uint64_t read_x86_dr6(ThreadId) noexcept { return 0u; }
void clear_x86_dr6(ThreadId) noexcept {}
#endif

[[nodiscard]] std::vector<ThreadId> list_proc_tids(ProcessId pid) {
    class ScopedDir {
    public:
        explicit ScopedDir(DIR* d) noexcept : dir_(d) {}
        ~ScopedDir() noexcept { reset(); }
        ScopedDir(const ScopedDir&) = delete;
        ScopedDir& operator=(const ScopedDir&) = delete;
        ScopedDir(ScopedDir&& other) noexcept : dir_(std::exchange(other.dir_, nullptr)) {}
        ScopedDir& operator=(ScopedDir&& other) noexcept {
            if (this != &other) {
                reset(std::exchange(other.dir_, nullptr));
            }
            return *this;
        }
        [[nodiscard]] DIR* get() const noexcept { return dir_; }
        [[nodiscard]] explicit operator bool() const noexcept { return dir_ != nullptr; }
        void reset(DIR* next = nullptr) noexcept {
            if (dir_ != nullptr) {
                ::closedir(dir_);
            }
            dir_ = next;
        }

    private:
        DIR* dir_{nullptr};
    };

    std::vector<ThreadId> out;
    const std::string dir_path = std::format("/proc/{}/task", pid);
    const ScopedDir dir(::opendir(dir_path.c_str()));
    if (!dir) {
        out.push_back(pid);
        return out;
    }
    while (dirent* ent = ::readdir(dir.get())) {
        if (ent->d_name[0] == '.') {
            continue;
        }
        char* endp = nullptr;
        const unsigned long v = std::strtoul(ent->d_name, &endp, 10);
        if (endp != ent->d_name && *endp == '\0' && v > 0UL) {
            out.push_back(static_cast<ThreadId>(v));
        }
    }
    if (out.empty()) {
        out.push_back(pid);
    }
    std::ranges::sort(out);
    return out;
}

/// Returns true when `va` lies in an executable mapping of `pid`.
[[nodiscard]] bool is_executable_va(ProcessId pid, std::uint64_t va) {
    std::ifstream maps(std::format("/proc/{}/maps", pid));
    std::string line;
    while (std::getline(maps, line)) {
        // "<start>-<end> rwxp ..."
        char* cursor = nullptr;
        const std::uint64_t start = std::strtoull(line.c_str(), &cursor, 16);
        if (*cursor != '-') {
            continue;
        }
        const std::uint64_t end = std::strtoull(cursor + 1, &cursor, 16);
        if (va < start || va >= end) {
            continue;
        }
        const std::string_view perms(cursor);
        return perms.size() > 3u && perms[3] == 'x';
    }
    return false;
}

/// A stop consumed from `waitpid` while another thread's stop was being reported.
struct PendingStop {
    int wstatus{0};
    std::optional<BreakpointId> hardware_bp{};  ///< Owner of the debug register that fired
};

struct InternalTempBreakpoint {
    std::uint64_t address{0};
    SoftwareTrapSpec trap{};
    std::vector<std::uint8_t> original_bytes{};
    bool armed{false};
};

class LinuxDebugSession final : public IDebugSession {
public:
    enum class InitMode : std::uint8_t {
        Launch,
        Attach,
    };

    LinuxDebugSession(InitMode mode,
                      std::filesystem::path executable,
                      std::vector<std::string> args,
                      std::filesystem::path working_dir,
                      ProcessId attach_pid)
        : shadow_session_(*this) {
        std::promise<Result<void>> init_promise;
        auto init_future = init_promise.get_future();

        tracer_thread_ = std::thread(
            &LinuxDebugSession::tracer_main,
            this,
            mode,
            std::move(executable),
            std::move(args),
            std::move(working_dir),
            attach_pid,
            std::move(init_promise));

        init_result_ = init_future.get();
        if (!init_result_.has_value() && tracer_thread_.joinable()) {
            tracer_thread_.join();
        }
    }

    ~LinuxDebugSession() noexcept override {
        const DebugSessionState cur = state_.load(std::memory_order_acquire);
        if (cur == DebugSessionState::Running || cur == DebugSessionState::Paused) {
            try {
                (void)detach();
            } catch (...) {
            }
        }
        {
            std::lock_guard<std::mutex> lk(mutex_);
            shutdown_requested_ = true;
            cmd_cv_.notify_all();
        }
        if (tracer_thread_.joinable()) {
            tracer_thread_.join();
        }
    }

    LinuxDebugSession(const LinuxDebugSession&) = delete;
    LinuxDebugSession& operator=(const LinuxDebugSession&) = delete;

    [[nodiscard]] const Result<void>& init_result() const noexcept { return init_result_; }

    [[nodiscard]] IProcessSession& session() noexcept override { return shadow_session_; }
    [[nodiscard]] const IProcessSession& session() const noexcept override { return shadow_session_; }

    [[nodiscard]] DebugSessionState state() const noexcept override {
        return state_.load(std::memory_order_acquire);
    }

    [[nodiscard]] DebugStopStatus stop_status() const override {
        std::lock_guard<std::mutex> lk(mutex_);
        DebugStopStatus s = stop_status_;
        s.state = state_.load(std::memory_order_acquire);
        return s;
    }

    [[nodiscard]] Result<void> continue_execution(bool pass_signal_or_exception) override {
        return enqueue_command([this, pass_signal_or_exception]() -> Result<void> {
            return tracer_continue(pass_signal_or_exception);
        });
    }

    [[nodiscard]] Result<void> pause_execution() override {
        return enqueue_command([this]() -> Result<void> {
            return tracer_pause();
        });
    }

    [[nodiscard]] Result<void> step_into(std::optional<ThreadId> tid) override {
        return enqueue_command([this, tid]() -> Result<void> {
            return tracer_step_into(tid);
        });
    }

    [[nodiscard]] Result<void> step_over(std::optional<ThreadId> tid) override {
        return enqueue_command([this, tid]() -> Result<void> {
            return tracer_step_over(tid);
        });
    }

    [[nodiscard]] Result<void> step_out(std::optional<ThreadId> tid) override {
        return enqueue_command([this, tid]() -> Result<void> {
            return tracer_step_out(tid);
        });
    }

    [[nodiscard]] Result<DebugStopStatus> wait_for_stop(std::chrono::milliseconds timeout) override {
        std::unique_lock<std::mutex> lk(mutex_);
        const bool ok = state_cv_.wait_for(lk, timeout, [this]() {
            return state_.load(std::memory_order_acquire) != DebugSessionState::Running;
        });
        if (!ok) {
            return make_error("Timed out waiting for debuggee to stop");
        }
        DebugStopStatus st = stop_status_;
        st.state = state_.load(std::memory_order_acquire);
        return st;
    }

    [[nodiscard]] Result<void> detach() override {
        return enqueue_command([this]() -> Result<void> {
            return tracer_detach();
        });
    }

    [[nodiscard]] Result<void> terminate() override {
        return enqueue_command([this]() -> Result<void> {
            return tracer_terminate();
        });
    }

    [[nodiscard]] Result<BreakpointDescriptor> add_software_breakpoint(
        std::uint64_t address,
        std::string label,
        bool thumb_mode) override {
        Result<BreakpointDescriptor> out = make_error("Uninitialized");
        auto rc = enqueue_command([&]() -> Result<void> {
            auto r = tracer_add_software_breakpoint(address, std::move(label), thumb_mode);
            if (!r.has_value()) {
                return std::unexpected(r.error());
            }
            out = std::move(*r);
            return {};
        });
        if (!rc.has_value()) {
            return std::unexpected(rc.error());
        }
        return out;
    }

    [[nodiscard]] ForgivingValue<BreakpointDescriptor> add_hardware_breakpoint(
        std::uint64_t address,
        BreakpointKind kind,
        std::uint8_t byte_size,
        std::string label) override {
        ForgivingValue<BreakpointDescriptor> out{
            std::nullopt,
            SubsystemStatus::unavailable("debugger_hw", "Debugger session not paused"),
        };
        auto rc = enqueue_command([&]() -> Result<void> {
            out = tracer_add_hardware_breakpoint(address, kind, byte_size, std::move(label));
            return {};
        });
        if (!rc.has_value()) {
            return {
                std::nullopt,
                SubsystemStatus::unavailable("debugger_hw", rc.error().message),
            };
        }
        return out;
    }

    [[nodiscard]] Result<void> remove_breakpoint(BreakpointId id) override {
        return enqueue_command([this, id]() -> Result<void> {
            return tracer_remove_breakpoint(id);
        });
    }

    [[nodiscard]] Result<void> set_breakpoint_enabled(BreakpointId id, bool enabled) override {
        return enqueue_command([this, id, enabled]() -> Result<void> {
            return tracer_set_breakpoint_enabled(id, enabled);
        });
    }

    [[nodiscard]] std::vector<BreakpointDescriptor> breakpoints() const override {
        std::lock_guard<std::mutex> lk(mutex_);
        return breakpoints_;
    }

    [[nodiscard]] Result<void> write_register(
        ThreadId tid,
        std::string_view reg_name,
        std::uint64_t value_u64) override {
        const std::string name_copy(reg_name);
        return enqueue_command([this, tid, name_copy, value_u64]() -> Result<void> {
            return tracer_write_register(tid, name_copy, value_u64);
        });
    }

    [[nodiscard]] std::vector<DebugEvent> events() const override {
        std::lock_guard<std::mutex> lk(mutex_);
        return std::vector<DebugEvent>(events_.begin(), events_.end());
    }

    void clear_events() override {
        std::lock_guard<std::mutex> lk(mutex_);
        events_.clear();
    }

private:
    class ShadowProcessSession final : public IProcessSession {
    public:
        explicit ShadowProcessSession(LinuxDebugSession& owner) noexcept : owner_(owner) {}

        [[nodiscard]] const ProcessInfo& info() const noexcept override {
            std::lock_guard<std::mutex> lk(owner_.mutex_);
            if (owner_.inner_session_ != nullptr) {
                return owner_.inner_session_->info();
            }
            return owner_.fallback_info_;
        }

        [[nodiscard]] bool supports_sampling() const noexcept override {
            std::lock_guard<std::mutex> lock(owner_.mutex_);
            return owner_.inner_session_ && owner_.inner_session_->supports_sampling();
        }

        [[nodiscard]] Result<CounterFrame> sample_counters() const override {
            std::lock_guard<std::mutex> lock(owner_.mutex_);
            if (!owner_.inner_session_) { return make_error("process.not_captured"); }
            return owner_.inner_session_->sample_counters();
        }

        [[nodiscard]] std::optional<ProcessInstanceKey> process_key() const override {
            std::lock_guard<std::mutex> lk(owner_.mutex_);
            return owner_.inner_session_ ? owner_.inner_session_->process_key() : std::nullopt;
        }

        [[nodiscard]] bool is_alive() const noexcept override {
            const DebugSessionState st = owner_.state();
            return st == DebugSessionState::Paused || st == DebugSessionState::Running;
        }

        [[nodiscard]] bool is_read_only() const noexcept override { return true; }

        [[nodiscard]] bool is_suspended() const noexcept override {
            return owner_.state() == DebugSessionState::Paused;
        }

        [[nodiscard]] Result<std::vector<MemoryRegion>> memory_regions() override {
            std::unique_lock<std::mutex> lk(owner_.mutex_);
            IProcessSession* inner = owner_.inner_session_.get();
            lk.unlock();
            if (inner == nullptr) {
                return make_error("Debug session has no active process backing");
            }
            return inner->memory_regions();
        }

        [[nodiscard]] Result<std::vector<ModuleInfo>> modules() override {
            std::unique_lock<std::mutex> lk(owner_.mutex_);
            IProcessSession* inner = owner_.inner_session_.get();
            lk.unlock();
            if (inner == nullptr) {
                return make_error("Debug session has no active process backing");
            }
            return inner->modules();
        }

        [[nodiscard]] Result<std::vector<ThreadInfo>> threads() override {
            std::lock_guard<std::mutex> lk(owner_.mutex_);
            if (owner_.state() == DebugSessionState::Paused && !owner_.paused_threads_.empty()) {
                return owner_.paused_threads_;
            }
            if (owner_.inner_session_ != nullptr) {
                return owner_.inner_session_->threads();
            }
            return make_error("No threads available in debug session");
        }

        [[nodiscard]] ThreadContext thread_context(ThreadId tid) override {
            std::lock_guard<std::mutex> lk(owner_.mutex_);
            if (const auto it = owner_.paused_contexts_.find(tid);
                owner_.state() == DebugSessionState::Paused && it != owner_.paused_contexts_.end()) {
                return it->second;
            }
            ThreadContext empty{};
            empty.tid = tid;
            empty.layout = TargetLayout::from_arch(host_debug_arch(), sizeof(void*) == 8u, host_debug_endian());
            empty.status = SubsystemStatus::unavailable(
                "debugger_ptrace",
                owner_.state() == DebugSessionState::Running
                    ? "Pause the debuggee to inspect live thread registers"
                    : std::format("No ptrace register snapshot for TID {}", tid));
            return empty;
        }

        [[nodiscard]] ForgivingValue<std::vector<std::uint8_t>> proc_auxv() override {
            std::unique_lock<std::mutex> lk(owner_.mutex_);
            IProcessSession* inner = owner_.inner_session_.get();
            lk.unlock();
            if (inner != nullptr) {
                return inner->proc_auxv();
            }
            return {std::nullopt, SubsystemStatus::unavailable("debugger_ptrace", "Process not active")};
        }

        [[nodiscard]] ForgivingValue<std::string> proc_status_text() override {
            std::unique_lock<std::mutex> lk(owner_.mutex_);
            IProcessSession* inner = owner_.inner_session_.get();
            lk.unlock();
            if (inner != nullptr) {
                return inner->proc_status_text();
            }
            return {std::nullopt, SubsystemStatus::unavailable("debugger_ptrace", "Process not active")};
        }

        [[nodiscard]] ForgivingValue<std::vector<std::string>> environment_variables() override {
            std::unique_lock<std::mutex> lk(owner_.mutex_);
            IProcessSession* inner = owner_.inner_session_.get();
            lk.unlock();
            if (inner != nullptr) {
                return inner->environment_variables();
            }
            return {std::nullopt, SubsystemStatus::unavailable("debugger_ptrace", "Process not active")};
        }

        [[nodiscard]] ForgivingValue<ProcessMemorySummary> memory_summary(
            std::span<const MemoryRegion> regions) override {
            std::unique_lock<std::mutex> lk(owner_.mutex_);
            IProcessSession* inner = owner_.inner_session_.get();
            lk.unlock();
            if (inner != nullptr) {
                return inner->memory_summary(regions);
            }
            return IProcessSession::memory_summary(regions);
        }

        [[nodiscard]] Result<std::size_t> read_memory(std::uint64_t address,
                                                      std::span<std::uint8_t> buffer) override {
            if (buffer.empty()) {
                return std::size_t{0};
            }

            std::size_t bytes_read = 0u;
            {
                std::unique_lock<std::mutex> lk(owner_.mutex_);
                IProcessSession* inner = owner_.inner_session_.get();
                lk.unlock();
                if (inner != nullptr) {
                    if (auto r = inner->read_memory(address, buffer); r.has_value()) {
                        bytes_read = *r;
                    }
                }
            }

            if (bytes_read == 0u && owner_.state() == DebugSessionState::Paused) {
                // Fallback to tracer-thread `PTRACE_PEEKDATA` when `/proc/<pid>/mem` is restricted
                auto peek_rc = owner_.enqueue_command([&]() -> Result<void> {
                    const ThreadId tid = owner_.active_tid_ != 0u ? owner_.active_tid_ : owner_.pid_;
                    auto pr = ptrace_read_bytes(tid, address, buffer);
                    if (!pr.has_value()) {
                        return pr;
                    }
                    bytes_read = buffer.size();
                    return {};
                });
                if (!peek_rc.has_value()) {
                    return std::unexpected(peek_rc.error());
                }
            }

            if (bytes_read == 0u) {
                return make_error(std::format("Unable to read debuggee memory at 0x{:X}", address));
            }

            // Shadow-filter armed software breakpoints (+ internal step-over temp breakpoint!)
            // so callers NEVER see injected `0xCC` / trap opcodes!
            std::lock_guard<std::mutex> lk(owner_.mutex_);
            apply_software_breakpoint_shadow_filter(
                address, buffer.first(bytes_read), owner_.breakpoints_);
            if (owner_.temp_step_bp_.has_value() && owner_.temp_step_bp_->armed) {
                BreakpointDescriptor tmp{};
                tmp.kind = BreakpointKind::Software;
                tmp.address = owner_.temp_step_bp_->address;
                tmp.armed_in_target = true;
                tmp.original_bytes = owner_.temp_step_bp_->original_bytes;
                const std::array<BreakpointDescriptor, 1> tmp_arr{std::move(tmp)};
                apply_software_breakpoint_shadow_filter(address, buffer.first(bytes_read), tmp_arr);
            }
            return bytes_read;
        }

    private:
        LinuxDebugSession& owner_;
    };

    struct QueuedCommand {
        std::function<Result<void>()> fn;
        std::promise<Result<void>> done;
    };

    template <typename Fn>
    [[nodiscard]] Result<void> enqueue_command(Fn&& fn) {
        if (std::this_thread::get_id() == tracer_thread_.get_id()) {
            return fn();
        }
        auto cmd = std::make_shared<QueuedCommand>();
        cmd->fn = std::forward<Fn>(fn);
        auto fut = cmd->done.get_future();
        {
            std::lock_guard<std::mutex> lk(mutex_);
            if (tracer_exited_) {
                return make_error("Debugger session is no longer active");
            }
            cmd_queue_.push_back(cmd);
        }
        cmd_cv_.notify_one();
        return fut.get();
    }

    void push_event_locked(DebugEvent ev) {
        ev.sequence = ++next_event_seq_;
        ev.pid = pid_;
        events_.push_back(ev);
        while (events_.size() > kMaxEventHistory) {
            events_.pop_front();
        }
        stop_status_.last_event = ev;
    }

    void refresh_paused_snapshot_locked() {
        paused_contexts_.clear();
        paused_threads_.clear();
        for (ThreadId tid : traced_tids_) {
            if (auto ctx = read_ptrace_thread_context(tid); ctx.has_value()) {
#if defined(__x86_64__) || defined(__i386__)
                // Only the tracer thread can read this bank. Capture it at the same stop.
                append_x86_debug_registers(*ctx, read_debug_bank(tid));
#endif
                ThreadInfo ti{};
                ti.tid = tid;
                ti.name = (tid == pid_) ? fallback_info_.name : std::format("LWP {}", tid);
                ti.state = ThreadRunState::Stopped;
                ti.is_suspended = true;
                ti.instruction_pointer = ctx->instruction_pointer;
                ti.stack_pointer = ctx->stack_pointer;
                ti.tls_base = ctx->tls_pointer;
                ti.wait_channel = (tid == active_tid_) ? "Debugger Stopped" : "Stopped";
                ti.status = ctx->status;
                paused_threads_.push_back(std::move(ti));
                paused_contexts_.emplace(tid, std::move(*ctx));
            }
        }
        if (const auto it = paused_contexts_.find(active_tid_); it != paused_contexts_.end()) {
            stop_status_.active_tid = active_tid_;
            stop_status_.instruction_pointer = it->second.instruction_pointer;
        }
        ++stop_status_.stop_revision;
    }

    [[nodiscard]] BreakpointDescriptor* find_armed_software_bp_locked(std::uint64_t addr) noexcept {
        for (BreakpointDescriptor& bp : breakpoints_) {
            if (bp.kind == BreakpointKind::Software && bp.enabled && bp.armed_in_target && bp.address == addr) {
                return &bp;
            }
        }
        return nullptr;
    }

    [[nodiscard]] Result<void> arm_software_bp_locked(BreakpointDescriptor& bp) {
        if (bp.armed_in_target) {
            return {};
        }
        const auto trap = select_software_trap(target_arch_, target_endian_, bp.byte_size == 2u);
        if (!trap.has_value()) {
            return std::unexpected(trap.error());
        }
        const ThreadId tid = active_tid_ != 0u ? active_tid_ : pid_;
        bp.original_bytes.resize(trap->size);
        if (auto rr = ptrace_read_bytes(tid, bp.address, bp.original_bytes); !rr.has_value()) {
            bp.status = SubsystemStatus::unavailable("debugger_bp", rr.error().message);
            return rr;
        }
        if (auto wr = ptrace_write_bytes(tid, bp.address, trap->span()); !wr.has_value()) {
            bp.status = SubsystemStatus::unavailable("debugger_bp", wr.error().message);
            return wr;
        }
        bp.byte_size = trap->size;
        bp.armed_in_target = true;
        bp.status = SubsystemStatus::available(
            "debugger_bp", std::format("Armed {} software trap at 0x{:X}", trap->mnemonic, bp.address));
        return {};
    }

    [[nodiscard]] Result<void> disarm_software_bp_locked(BreakpointDescriptor& bp) {
        if (!bp.armed_in_target || bp.original_bytes.empty()) {
            bp.armed_in_target = false;
            return {};
        }
        const ThreadId tid = active_tid_ != 0u ? active_tid_ : pid_;
        auto wr = ptrace_write_bytes(tid, bp.address, bp.original_bytes);
        if (!wr.has_value()) {
            bp.status = SubsystemStatus::unavailable("debugger_bp", wr.error().message);
            return wr;
        }
        bp.armed_in_target = false;
        bp.status = SubsystemStatus::available("debugger_bp", "Disarmed (original bytes restored)");
        return {};
    }

    [[nodiscard]] Result<void> try_disarm_temp_step_bp_locked() {
        if (!temp_step_bp_.has_value()) {
            return {};
        }
        if (temp_step_bp_->armed && !temp_step_bp_->original_bytes.empty()) {
            const ThreadId tid = active_tid_ != 0u ? active_tid_ : pid_;
            if (auto wr = ptrace_write_bytes(
                    tid, temp_step_bp_->address, temp_step_bp_->original_bytes);
                !wr.has_value()) {
                return wr;
            }
        }
        temp_step_bp_.reset();
        return {};
    }

    void disarm_temp_step_bp_locked() noexcept {
        // Preserve temp_step_bp_ tracking state if restoring original_bytes fails
        // so a live trap instruction in target memory is never orphaned.
        (void)try_disarm_temp_step_bp_locked();
    }

    [[nodiscard]] Result<void> sync_hardware_breakpoints_locked() {
        const auto plan_res = build_x86_debug_register_plan(target_arch_, breakpoints_);
        if (!plan_res.has_value()) {
            return make_error(plan_res.status.detail);
        }
        hw_plan_ = *plan_res.value;
        for (BreakpointDescriptor& bp : breakpoints_) {
            if (!is_hardware_breakpoint(bp.kind)) {
                continue;
            }
            bp.hardware_slot.reset();
            bp.armed_in_target = false;
            if (!bp.enabled) {
                bp.status = SubsystemStatus::available("debugger_hw", "Disabled");
                continue;
            }
            for (std::uint8_t s = 0u; s < 4u; ++s) {
                if (hw_plan_.slot_used[s] && hw_plan_.slot_owner_id[s] == bp.id) {
                    bp.hardware_slot = s;
                    bp.armed_in_target = true;
                    bp.status = SubsystemStatus::available(
                        "debugger_hw", std::format("Armed in DR{} at 0x{:X}", s, bp.address));
                    break;
                }
            }
        }
        for (ThreadId tid : traced_tids_) {
            if (auto r = apply_x86_debug_registers(tid, hw_plan_); !r.has_value()) {
                // The kernel may have accepted only part of a plan.
                refresh_paused_snapshot_locked();
                return r;
            }
        }
        refresh_paused_snapshot_locked();
        return {};
    }

    enum class StepOffOutcome : std::uint8_t {
        SteppedCleanly = 0,
        StoppedOnSignal,
        ProcessExited,
    };

    /// Starts tracking a thread reported by `PTRACE_EVENT_CLONE`. The kernel queues a SIGSTOP for it,
    /// which must not be mistaken for a stop the user asked about.
    void record_clone_event_from_stop_locked(ThreadId parent_tid) {
        unsigned long new_tid = 0UL;
        if (::ptrace(PTRACE_GETEVENTMSG, static_cast<pid_t>(parent_tid), nullptr, &new_tid) != 0L ||
            new_tid == 0UL) {
            return;
        }
        const auto cloned_tid = static_cast<ThreadId>(new_tid);
        if (!traced_tids_.insert(cloned_tid).second) {
            return;
        }
        expected_sigstops_.insert(cloned_tid);
        DebugEvent ev{};
        ev.kind = DebugEventKind::ThreadCreated;
        ev.tid = cloned_tid;
        ev.summary = std::format("Thread {} created", cloned_tid);
        push_event_locked(std::move(ev));
    }

    void forget_thread_locked(ThreadId tid) {
        traced_tids_.erase(tid);
        stopped_tids_.erase(tid);
        expected_sigstops_.erase(tid);
        pending_stops_.erase(tid);
    }

    void clear_thread_tracking_locked() {
        traced_tids_.clear();
        stopped_tids_.clear();
        expected_sigstops_.clear();
        pending_stops_.clear();
        paused_contexts_.clear();
        paused_threads_.clear();
    }

    /// Consumes a SIGSTOP this debugger caused itself (a sibling stop request or a new thread's
    /// initial stop). Returns false for any SIGSTOP that came from elsewhere.
    [[nodiscard]] bool consume_expected_sigstop_locked(ThreadId tid, int wstatus) {
        if (WSTOPSIG(wstatus) != SIGSTOP || expected_sigstops_.erase(tid) == 0u) {
            return false;
        }
        if (hw_plan_.dr7 != 0u) {
            // New threads do not inherit debug registers.
            (void)apply_x86_debug_registers(tid, hw_plan_);
        }
        return true;
    }

    [[nodiscard]] bool resume_thread_locked(ThreadId tid, int signal) {
        if (::ptrace(PTRACE_CONT,
                     static_cast<pid_t>(tid),
                     nullptr,
                     reinterpret_cast<void*>(static_cast<long>(signal))) == -1L) {
            // ESRCH: the thread is gone; its exit status is collected by the event loop.
            const bool gone = errno == ESRCH;
            if (gone) {
                stopped_tids_.erase(tid);
            }
            return gone;
        }
        stopped_tids_.erase(tid);
        return true;
    }

    /// Resumes every stopped thread except those whose stop has not been reported yet.
    [[nodiscard]] Result<void> resume_all_threads_locked(ThreadId signal_tid, int signal) {
        const std::vector<ThreadId> stopped(stopped_tids_.begin(), stopped_tids_.end());
        for (ThreadId t : stopped) {
            if (pending_stops_.contains(t)) {
                continue;
            }
            if (!resume_thread_locked(t, t == signal_tid ? signal : 0)) {
                return make_error(std::format("PTRACE_CONT failed for TID {}: {}", t, std::strerror(errno)));
            }
        }
        return {};
    }

    /// Records a stop collected while another thread's stop is being reported, so nothing is lost:
    /// software breakpoint hits are rewound (the thread hits the breakpoint again once resumed) and
    /// everything else is queued for the next resume.
    void absorb_sibling_stop_locked(ThreadId tid, int wstatus) {
        if (WIFEXITED(wstatus) || WIFSIGNALED(wstatus)) {
            if (tid == pid_) {
                stopped_tids_.insert(tid);
                pending_stops_.insert_or_assign(tid, PendingStop{.wstatus = wstatus});
            } else {
                forget_thread_locked(tid);
            }
            return;
        }
        if (!WIFSTOPPED(wstatus)) {
            return;
        }
        stopped_tids_.insert(tid);

        const unsigned int ptrace_ev = (static_cast<unsigned int>(wstatus) >> 16u) & 0xFFFFu;
        if (ptrace_ev == PTRACE_EVENT_CLONE) {
            record_clone_event_from_stop_locked(tid);
            return;
        }
        if (ptrace_ev == PTRACE_EVENT_EXEC) {
            handle_exec_locked(tid);
            return;
        }
        if (consume_expected_sigstop_locked(tid, wstatus)) {
            return;
        }

        PendingStop stop{.wstatus = wstatus};
        if (WSTOPSIG(wstatus) == SIGTRAP) {
            if (rewind_software_trap_locked(tid).has_value()) {
                return;
            }
            if (const auto slot = match_x86_dr6_triggered_slot(read_x86_dr6(tid), hw_plan_);
                slot.has_value()) {
                clear_x86_dr6(tid);
                stop.hardware_bp = hw_plan_.slot_owner_id[*slot];
            }
        }
        pending_stops_.insert_or_assign(tid, stop);
    }

    /// If `tid` just executed an armed software trap (user or temporary), moves its instruction
    /// pointer back onto the trap address and returns that address.
    [[nodiscard]] std::optional<std::uint64_t> rewind_software_trap_locked(ThreadId tid) {
        const auto ctx = read_ptrace_thread_context(tid);
        const auto trap = select_software_trap(target_arch_, target_endian_, false);
        if (!ctx.has_value() || !trap.has_value()) {
            return std::nullopt;
        }
        const std::uint64_t ip = ctx->instruction_pointer;
        const std::uint64_t trap_va =
            (trap->rewinds_pc_on_hit && ip >= trap->size) ? (ip - trap->size) : ip;
        const bool hit_temp = temp_step_bp_.has_value() && temp_step_bp_->armed &&
                              temp_step_bp_->address == trap_va;
        if (!hit_temp && find_armed_software_bp_locked(trap_va) == nullptr) {
            return std::nullopt;
        }
        if (ip != trap_va && !write_ptrace_register_by_name(tid, "rip", trap_va).has_value()) {
            return std::nullopt;
        }
        return trap_va;
    }

    /// `execve` replaced the address space, so no trap byte or debug register survives. Writing the
    /// saved bytes back would corrupt the new image.
    void handle_exec_locked(ThreadId tid) {
        temp_step_bp_.reset();
        hw_plan_ = X86DebugRegisterPlan{};
        for (BreakpointDescriptor& bp : breakpoints_) {
            bp.enabled = false;
            bp.armed_in_target = false;
            bp.hardware_slot.reset();
            bp.status = SubsystemStatus::unavailable(
                "debugger_bp", "Removed by execve(); enable again to arm it in the new program");
        }
        DebugEvent ev{};
        ev.kind = DebugEventKind::ModuleLoaded;
        ev.tid = tid;
        ev.summary = "Target completed execve()";
        push_event_locked(std::move(ev));
    }

    /// Stops every running traced thread, or as many as respond before `timeout`. A thread that
    /// misses the deadline keeps its outstanding SIGSTOP in `expected_sigstops_`.
    void stop_running_threads_locked(std::chrono::milliseconds timeout) {
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        while (true) {
            bool any_running = false;
            bool progressed = false;
            const std::vector<ThreadId> snapshot(traced_tids_.begin(), traced_tids_.end());
            for (ThreadId tid : snapshot) {
                if (!traced_tids_.contains(tid) || stopped_tids_.contains(tid)) {
                    continue;
                }
                int wstatus = 0;
                const pid_t got = ::waitpid(static_cast<pid_t>(tid), &wstatus, __WALL | WNOHANG);
                if (got == static_cast<pid_t>(tid)) {
                    absorb_sibling_stop_locked(tid, wstatus);
                    progressed = true;
                    continue;
                }
                if (got < 0 && errno == ECHILD) {
                    forget_thread_locked(tid);
                    progressed = true;
                    continue;
                }
                any_running = true;
                if (!expected_sigstops_.contains(tid) &&
                    ::syscall(SYS_tgkill, static_cast<pid_t>(pid_), static_cast<pid_t>(tid), SIGSTOP) == 0) {
                    expected_sigstops_.insert(tid);
                }
            }
            if (!any_running && !progressed) {
                return;
            }
            if (std::chrono::steady_clock::now() >= deadline) {
                return;
            }
            if (!progressed) {
                std::this_thread::sleep_for(std::chrono::microseconds(200));
            }
        }
    }

    [[nodiscard]] bool process_exit_pending_locked() const {
        const auto it = pending_stops_.find(pid_);
        return it != pending_stops_.end() && !WIFSTOPPED(it->second.wstatus);
    }

    /// Reports the stop queued for `tid`, if any. Returns true when there was one, in which case the
    /// caller must not run the thread: doing so would discard the queued signal.
    [[nodiscard]] bool report_pending_stop_locked(ThreadId tid) {
        const auto it = pending_stops_.find(tid);
        if (it == pending_stops_.end()) {
            return false;
        }
        const PendingStop stop = it->second;
        pending_stops_.erase(it);
        handle_wait_event_locked(tid, stop.wstatus, stop.hardware_bp);
        return true;
    }

    /// Single-steps a stopped thread and returns the resulting wait status, skipping stops that
    /// belong to the debugger's own bookkeeping.
    [[nodiscard]] Result<int> single_step_and_wait_locked(ThreadId tid) {
        while (true) {
            if (::ptrace(PTRACE_SINGLESTEP, static_cast<pid_t>(tid), nullptr, reinterpret_cast<void*>(0L)) == -1L) {
                return make_error(std::format("PTRACE_SINGLESTEP failed on TID {}: {}", tid, std::strerror(errno)));
            }
            int wstatus = 0;
            pid_t got = 0;
            do {
                got = ::waitpid(static_cast<pid_t>(tid), &wstatus, __WALL);
            } while (got < 0 && errno == EINTR);
            if (got < 0) {
                return make_error(std::format("waitpid after single-step failed: {}", std::strerror(errno)));
            }
            if (WIFSTOPPED(wstatus)) {
                const unsigned int ptrace_ev = (static_cast<unsigned int>(wstatus) >> 16u) & 0xFFFFu;
                if (ptrace_ev == PTRACE_EVENT_CLONE) {
                    record_clone_event_from_stop_locked(tid);
                    continue;
                }
                if (ptrace_ev == PTRACE_EVENT_EXEC) {
                    handle_exec_locked(tid);
                    continue;
                }
                if (consume_expected_sigstop_locked(tid, wstatus)) {
                    continue;
                }
            }
            return wstatus;
        }
    }

    [[nodiscard]] pid_t poll_tracee_wait_event_locked(int& out_wstatus) {
        if (traced_tids_.empty()) {
            errno = ECHILD;
            return -1;
        }

        const std::vector<ThreadId> snapshot(traced_tids_.begin(), traced_tids_.end());
        const std::size_t n = snapshot.size();
        const std::size_t start = wait_poll_cursor_ % n;
        ++wait_poll_cursor_;

        std::size_t echild_count = 0u;
        for (std::size_t step = 0u; step < n; ++step) {
            const ThreadId tid = snapshot[(start + step) % n];
            const pid_t got = ::waitpid(static_cast<pid_t>(tid), &out_wstatus, __WALL | WNOHANG);
            if (got > 0) {
                return got;
            }
            if (got < 0 && errno == ECHILD) {
                ++echild_count;
            }
        }

        for (ThreadId proc_tid : list_proc_tids(pid_)) {
            if (traced_tids_.contains(proc_tid)) {
                continue;
            }
            const pid_t got = ::waitpid(static_cast<pid_t>(proc_tid), &out_wstatus, __WALL | WNOHANG);
            if (got > 0) {
                // A new thread can report its initial SIGSTOP before its creator's clone event.
                traced_tids_.insert(proc_tid);
                expected_sigstops_.insert(proc_tid);
                return got;
            }
        }

        if (echild_count == n) {
            errno = ECHILD;
            return -1;
        }
        return 0;
    }

    /// Steps `tid` across an armed software breakpoint currently sitting at `ip`, restoring
    /// original bytes -> `PTRACE_SINGLESTEP` -> re-arming the software trap!
    /// If the stepped instruction raises a synchronous fault/signal instead of `SIGTRAP`,
    /// re-inserts the breakpoint byte and reports that signal event immediately.
    [[nodiscard]] Result<StepOffOutcome> step_past_breakpoint_at_ip_locked(ThreadId tid,
                                                                           BreakpointDescriptor& bp) {
        if (auto dr = disarm_software_bp_locked(bp); !dr.has_value()) {
            return std::unexpected(dr.error());
        }

        const auto step_status = single_step_and_wait_locked(tid);
        if (!step_status.has_value()) {
            if (bp.enabled) {
                (void)arm_software_bp_locked(bp);
            }
            return std::unexpected(step_status.error());
        }
        const int wstatus = *step_status;

        if (WIFEXITED(wstatus) || WIFSIGNALED(wstatus)) {
            handle_process_exit_locked(wstatus);
            return StepOffOutcome::ProcessExited;
        }

        if (bp.enabled) {
            (void)arm_software_bp_locked(bp);
        }

        if (WIFSTOPPED(wstatus)) {
            const int sig = WSTOPSIG(wstatus);
            if (sig != SIGTRAP) {
                disarm_temp_step_bp_locked();
                active_tid_ = tid;
                last_stop_signal_ = (sig != SIGSTOP) ? sig : 0;
                refresh_paused_snapshot_locked();
                DebugEvent ev{};
                ev.kind = DebugEventKind::ExceptionOrSignal;
                ev.tid = tid;
                ev.address = stop_status_.instruction_pointer;
                ev.signal_or_exception_code = sig;
                ev.summary = std::format(
                    "Signal {} ({}) raised while stepping off breakpoint #{} at 0x{:X}",
                    signal_short_name(sig),
                    sig,
                    bp.id,
                    stop_status_.instruction_pointer);
                push_event_locked(std::move(ev));
                state_.store(DebugSessionState::Paused, std::memory_order_release);
                state_cv_.notify_all();
                return StepOffOutcome::StoppedOnSignal;
            }
        }
        return StepOffOutcome::SteppedCleanly;
    }

    void handle_process_exit_locked(int wstatus) {
        clear_thread_tracking_locked();
        temp_step_bp_.reset();
        const int code = WIFEXITED(wstatus) ? WEXITSTATUS(wstatus) : -WTERMSIG(wstatus);
        DebugEvent ev{};
        ev.kind = DebugEventKind::ProcessExited;
        ev.tid = active_tid_;
        ev.exit_code = code;
        ev.summary = WIFEXITED(wstatus)
            ? std::format("Process {} exited with code {}", pid_, code)
            : std::format("Process {} terminated by signal {} ({})",
                          pid_, WTERMSIG(wstatus), signal_short_name(WTERMSIG(wstatus)));
        push_event_locked(std::move(ev));
        ++stop_status_.stop_revision;
        state_.store(DebugSessionState::Exited, std::memory_order_release);
        state_cv_.notify_all();
    }

    void handle_wait_event_locked(ThreadId stopped_tid,
                                  int wstatus,
                                  std::optional<BreakpointId> queued_hardware_bp = std::nullopt) {
        if (WIFEXITED(wstatus) || WIFSIGNALED(wstatus)) {
            if (stopped_tid == pid_ || traced_tids_.size() <= 1u) {
                handle_process_exit_locked(wstatus);
            } else {
                forget_thread_locked(stopped_tid);
                if (active_tid_ == stopped_tid) {
                    active_tid_ = pid_;
                }
                DebugEvent ev{};
                ev.kind = DebugEventKind::ThreadExited;
                ev.tid = stopped_tid;
                ev.summary = std::format("Thread {} exited", stopped_tid);
                push_event_locked(std::move(ev));
            }
            return;
        }

        if (!WIFSTOPPED(wstatus)) {
            return;
        }

        traced_tids_.insert(stopped_tid);
        stopped_tids_.insert(stopped_tid);
        const int sig = WSTOPSIG(wstatus);
        const unsigned int ptrace_ev = (static_cast<unsigned int>(wstatus) >> 16u) & 0xFFFFu;

        // Stops that are bookkeeping, not something to show the user.
        if (ptrace_ev == PTRACE_EVENT_CLONE) {
            record_clone_event_from_stop_locked(stopped_tid);
            (void)resume_thread_locked(stopped_tid, 0);
            return;
        }
        if (ptrace_ev == PTRACE_EVENT_EXEC) {
            handle_exec_locked(stopped_tid);
            (void)resume_thread_locked(stopped_tid, 0);
            return;
        }
        if (consume_expected_sigstop_locked(stopped_tid, wstatus)) {
            (void)resume_thread_locked(stopped_tid, 0);
            return;
        }
        if (queued_hardware_bp.has_value() &&
            state_.load(std::memory_order_acquire) == DebugSessionState::Running &&
            std::ranges::none_of(breakpoints_, [&](const BreakpointDescriptor& bp) {
                return bp.id == *queued_hardware_bp && bp.enabled;
            })) {
            // The watchpoint was removed or disabled before its queued hit could be shown.
            (void)resume_thread_locked(stopped_tid, 0);
            return;
        }

        active_tid_ = stopped_tid;
        stop_running_threads_locked(kSiblingStopTimeout);
        last_stop_signal_ = 0;

        auto ctx_res = read_ptrace_thread_context(stopped_tid);
        std::uint64_t ip = ctx_res.has_value() ? ctx_res->instruction_pointer : 0u;

        if (sig == SIGTRAP) {
            // 1. Check user breakpoints and the internal one-shot `step_over` / `step_out` trap.
            const auto trap_va = queued_hardware_bp.has_value() ? std::nullopt
                                                                : rewind_software_trap_locked(stopped_tid);
            if (trap_va.has_value()) {
                ip = *trap_va;
                const bool hit_temp = temp_step_bp_.has_value() && temp_step_bp_->armed &&
                                      temp_step_bp_->address == *trap_va;
                BreakpointDescriptor* hit_user_bp = find_armed_software_bp_locked(*trap_va);
                if (hit_temp) {
                    disarm_temp_step_bp_locked();
                }
                if (hit_user_bp != nullptr) {
                    ++hit_user_bp->hit_count;
                    DebugEvent ev{};
                    ev.kind = DebugEventKind::BreakpointHit;
                    ev.tid = stopped_tid;
                    ev.address = hit_user_bp->address;
                    ev.breakpoint_id = hit_user_bp->id;
                    ev.summary = std::format(
                        "Hit software breakpoint #{} at 0x{:X}{} (hits: {})",
                        hit_user_bp->id,
                        hit_user_bp->address,
                        hit_user_bp->label.empty() ? "" : (" <" + hit_user_bp->label + ">"),
                        hit_user_bp->hit_count);
                    push_event_locked(std::move(ev));
                } else {
                    DebugEvent ev{};
                    ev.kind = DebugEventKind::SingleStepCompleted;
                    ev.tid = stopped_tid;
                    ev.address = ip;
                    ev.summary = std::format("Step completed at 0x{:X}", ip);
                    push_event_locked(std::move(ev));
                }

                refresh_paused_snapshot_locked();
                state_.store(DebugSessionState::Paused, std::memory_order_release);
                state_cv_.notify_all();
                return;
            }

            // 2. Check hardware debug register (`DR6`) hit!
            std::optional<BreakpointId> hardware_bp = queued_hardware_bp;
            if (!hardware_bp.has_value()) {
                if (const auto slot = match_x86_dr6_triggered_slot(read_x86_dr6(stopped_tid), hw_plan_);
                    slot.has_value()) {
                    clear_x86_dr6(stopped_tid);
                    hardware_bp = hw_plan_.slot_owner_id[*slot];
                }
            }
            if (hardware_bp.has_value()) {
                disarm_temp_step_bp_locked();
                const BreakpointId owner_id = *hardware_bp;
                for (BreakpointDescriptor& bp : breakpoints_) {
                    if (bp.id == owner_id) {
                        ++bp.hit_count;
                        DebugEvent ev{};
                        ev.kind = DebugEventKind::BreakpointHit;
                        ev.tid = stopped_tid;
                        ev.address = bp.address;
                        ev.breakpoint_id = bp.id;
                        ev.summary = std::format(
                            "Hit {} breakpoint #{} (DR{}) at 0x{:X} (IP 0x{:X}, hits: {})",
                            to_string(bp.kind),
                            bp.id,
                            bp.hardware_slot.value_or(0u),
                            bp.address,
                            ip,
                            bp.hit_count);
                        push_event_locked(std::move(ev));
                        break;
                    }
                }
                refresh_paused_snapshot_locked();
                state_.store(DebugSessionState::Paused, std::memory_order_release);
                state_cv_.notify_all();
                return;
            }

            // Generic SIGTRAP
            disarm_temp_step_bp_locked();
            DebugEvent ev{};
            ev.kind = DebugEventKind::ExceptionOrSignal;
            ev.tid = stopped_tid;
            ev.address = ip;
            ev.signal_or_exception_code = SIGTRAP;
            ev.summary = std::format("Stopped on SIGTRAP at 0x{:X}", ip);
            push_event_locked(std::move(ev));
            refresh_paused_snapshot_locked();
            state_.store(DebugSessionState::Paused, std::memory_order_release);
            state_cv_.notify_all();
            return;
        }

        // Non-SIGTRAP signal (e.g. SIGSEGV, SIGABRT, or user pause SIGSTOP)
        disarm_temp_step_bp_locked();
        if (sig != SIGSTOP) {
            last_stop_signal_ = sig;
        }
        DebugEvent ev{};
        ev.kind = DebugEventKind::ExceptionOrSignal;
        ev.tid = stopped_tid;
        ev.address = ip;
        ev.signal_or_exception_code = sig;
        ev.summary = std::format("Thread {} stopped with {} ({}) at 0x{:X}",
                                 stopped_tid, signal_short_name(sig), sig, ip);
        push_event_locked(std::move(ev));
        refresh_paused_snapshot_locked();
        state_.store(DebugSessionState::Paused, std::memory_order_release);
        state_cv_.notify_all();
    }

    [[nodiscard]] Result<void> tracer_continue(bool pass_signal) {
        std::lock_guard<std::mutex> lk(mutex_);
        if (state_.load(std::memory_order_acquire) != DebugSessionState::Paused) {
            return make_error("continue_execution requires debuggee to be in Paused state");
        }

        const ThreadId tid = active_tid_ != 0u ? active_tid_ : pid_;
        if (const auto it = paused_contexts_.find(tid);
            it != paused_contexts_.end() && !pending_stops_.contains(tid)) {
            if (BreakpointDescriptor* bp = find_armed_software_bp_locked(it->second.instruction_pointer);
                bp != nullptr) {
                auto stepped = step_past_breakpoint_at_ip_locked(tid, *bp);
                if (!stepped.has_value()) {
                    return std::unexpected(stepped.error());
                }
                if (*stepped != StepOffOutcome::SteppedCleanly) {
                    return {};
                }
            }
        }

        const int deliver_sig = pass_signal ? last_stop_signal_ : 0;
        last_stop_signal_ = 0;
        if (auto rr = resume_all_threads_locked(tid, deliver_sig); !rr.has_value()) {
            return rr;
        }

        last_resume_tp_ = std::chrono::steady_clock::now();
        state_.store(DebugSessionState::Running, std::memory_order_release);
        state_cv_.notify_all();
        return {};
    }

    [[nodiscard]] Result<void> tracer_pause() {
        std::lock_guard<std::mutex> lk(mutex_);
        const DebugSessionState cur = state_.load(std::memory_order_acquire);
        if (cur == DebugSessionState::Paused) {
            return {};
        }
        if (cur != DebugSessionState::Running) {
            return make_error("Cannot pause: debuggee is not running");
        }

        stop_running_threads_locked(kPauseTimeout);
        if (process_exit_pending_locked()) {
            (void)report_pending_stop_locked(pid_);
            return {};
        }
        if (traced_tids_.empty()) {
            handle_process_exit_locked(0);
            return {};
        }
        if (stopped_tids_.empty()) {
            return make_error("Timed out waiting for the debuggee to stop");
        }
        if (!stopped_tids_.contains(active_tid_)) {
            active_tid_ = stopped_tids_.contains(pid_) ? pid_ : *stopped_tids_.begin();
        }
        disarm_temp_step_bp_locked();
        last_stop_signal_ = 0;
        refresh_paused_snapshot_locked();
        DebugEvent ev{};
        ev.kind = DebugEventKind::ExceptionOrSignal;
        ev.tid = active_tid_;
        ev.address = stop_status_.instruction_pointer;
        ev.summary = std::format("Paused execution at 0x{:X}", stop_status_.instruction_pointer);
        push_event_locked(std::move(ev));
        state_.store(DebugSessionState::Paused, std::memory_order_release);
        state_cv_.notify_all();
        return {};
    }

    [[nodiscard]] Result<void> tracer_step_into(std::optional<ThreadId> requested_tid) {
        std::lock_guard<std::mutex> lk(mutex_);
        if (state_.load(std::memory_order_acquire) != DebugSessionState::Paused) {
            return make_error("step_into requires debuggee to be in Paused state");
        }

        const ThreadId tid = requested_tid.value_or(active_tid_ != 0u ? active_tid_ : pid_);
        active_tid_ = tid;
        disarm_temp_step_bp_locked();
        if (report_pending_stop_locked(tid)) {
            return {};
        }

        std::uint64_t cur_ip = 0u;
        if (const auto it = paused_contexts_.find(tid); it != paused_contexts_.end()) {
            cur_ip = it->second.instruction_pointer;
        }

        if (BreakpointDescriptor* bp = find_armed_software_bp_locked(cur_ip); bp != nullptr) {
            auto stepped = step_past_breakpoint_at_ip_locked(tid, *bp);
            if (!stepped.has_value()) {
                return std::unexpected(stepped.error());
            }
            if (*stepped != StepOffOutcome::SteppedCleanly) {
                return {};
            }
        } else {
            const auto step_status = single_step_and_wait_locked(tid);
            if (!step_status.has_value()) {
                return std::unexpected(step_status.error());
            }
            const int wstatus = *step_status;
            if (WIFEXITED(wstatus) || WIFSIGNALED(wstatus)) {
                handle_process_exit_locked(wstatus);
                return {};
            }
            if (WIFSTOPPED(wstatus) && WSTOPSIG(wstatus) != SIGTRAP) {
                last_stop_signal_ = WSTOPSIG(wstatus);
                refresh_paused_snapshot_locked();
                DebugEvent ev{};
                ev.kind = DebugEventKind::ExceptionOrSignal;
                ev.tid = tid;
                ev.address = stop_status_.instruction_pointer;
                ev.signal_or_exception_code = last_stop_signal_;
                ev.summary = std::format("Single-step faulted with {} at 0x{:X}",
                                         signal_short_name(last_stop_signal_),
                                         stop_status_.instruction_pointer);
                push_event_locked(std::move(ev));
                state_cv_.notify_all();
                return {};
            }
        }

        last_stop_signal_ = 0;
        clear_x86_dr6(tid);
        refresh_paused_snapshot_locked();

        // If the new IP landed directly on an enabled user breakpoint, report BreakpointHit!
        if (BreakpointDescriptor* landed = find_armed_software_bp_locked(stop_status_.instruction_pointer);
            landed != nullptr) {
            ++landed->hit_count;
            DebugEvent ev{};
            ev.kind = DebugEventKind::BreakpointHit;
            ev.tid = tid;
            ev.address = landed->address;
            ev.breakpoint_id = landed->id;
            ev.summary = std::format("Stepped onto breakpoint #{} at 0x{:X}", landed->id, landed->address);
            push_event_locked(std::move(ev));
        } else {
            DebugEvent ev{};
            ev.kind = DebugEventKind::SingleStepCompleted;
            ev.tid = tid;
            ev.address = stop_status_.instruction_pointer;
            ev.summary = std::format("Single-stepped TID {} to 0x{:X}", tid, stop_status_.instruction_pointer);
            push_event_locked(std::move(ev));
        }

        state_.store(DebugSessionState::Paused, std::memory_order_release);
        state_cv_.notify_all();
        return {};
    }

    [[nodiscard]] Result<void> arm_temp_breakpoint_and_continue_locked(ThreadId tid,
                                                                       std::uint64_t target_va) {
        if (auto dr = try_disarm_temp_step_bp_locked(); !dr.has_value()) {
            return dr;
        }
        if (report_pending_stop_locked(tid)) {
            return {};
        }

        // Only inject temp trap if no user software breakpoint is already armed at `target_va`.
        if (find_armed_software_bp_locked(target_va) == nullptr) {
            const auto trap = select_software_trap(target_arch_, target_endian_, false);
            if (!trap.has_value()) {
                return std::unexpected(trap.error());
            }
            InternalTempBreakpoint tmp{};
            tmp.address = target_va;
            tmp.trap = *trap;
            tmp.original_bytes.resize(trap->size);
            if (auto rr = ptrace_read_bytes(tid, target_va, tmp.original_bytes); !rr.has_value()) {
                return rr;
            }
            if (auto wr = ptrace_write_bytes(tid, target_va, trap->span()); !wr.has_value()) {
                return wr;
            }
            tmp.armed = true;
            temp_step_bp_ = std::move(tmp);
        }

        // Step past current IP if sitting on an armed user breakpoint
        if (const auto it = paused_contexts_.find(tid); it != paused_contexts_.end()) {
            if (BreakpointDescriptor* bp = find_armed_software_bp_locked(it->second.instruction_pointer);
                bp != nullptr) {
                auto stepped = step_past_breakpoint_at_ip_locked(tid, *bp);
                if (!stepped.has_value()) {
                    disarm_temp_step_bp_locked();
                    return std::unexpected(stepped.error());
                }
                if (*stepped != StepOffOutcome::SteppedCleanly) {
                    return {};
                }
                // Check if that single instruction already reached `target_va`!
                if (auto after_ctx = read_ptrace_thread_context(tid);
                    after_ctx.has_value() && after_ctx->instruction_pointer == target_va) {
                    disarm_temp_step_bp_locked();
                    refresh_paused_snapshot_locked();
                    DebugEvent ev{};
                    ev.kind = DebugEventKind::SingleStepCompleted;
                    ev.tid = tid;
                    ev.address = target_va;
                    ev.summary = std::format("Step completed at 0x{:X}", target_va);
                    push_event_locked(std::move(ev));
                    state_.store(DebugSessionState::Paused, std::memory_order_release);
                    state_cv_.notify_all();
                    return {};
                }
            }
        }

        last_stop_signal_ = 0;
        if (auto rr = resume_all_threads_locked(tid, 0); !rr.has_value()) {
            disarm_temp_step_bp_locked();
            return rr;
        }

        last_resume_tp_ = std::chrono::steady_clock::now();
        state_.store(DebugSessionState::Running, std::memory_order_release);
        state_cv_.notify_all();
        return {};
    }

    [[nodiscard]] Result<void> tracer_step_over(std::optional<ThreadId> requested_tid) {
        ThreadId tid = 0u;
        std::uint64_t ip = 0u;
        std::array<std::uint8_t, 16> clean_insn{};
        std::size_t valid_len = 0u;

        {
            std::lock_guard<std::mutex> lk(mutex_);
            if (state_.load(std::memory_order_acquire) != DebugSessionState::Paused) {
                return make_error("step_over requires debuggee to be in Paused state");
            }
            tid = requested_tid.value_or(active_tid_ != 0u ? active_tid_ : pid_);
            active_tid_ = tid;
            const auto it = paused_contexts_.find(tid);
            if (it == paused_contexts_.end()) {
                return make_error(std::format("No register context for TID {}", tid));
            }
            ip = it->second.instruction_pointer;

            for (std::size_t want : {16u, 8u, 4u, 2u, 1u}) {
                if (ptrace_read_bytes(tid, ip, std::span<std::uint8_t>(clean_insn.data(), want)).has_value()) {
                    valid_len = want;
                    break;
                }
            }
            if (valid_len > 0u) {
                apply_software_breakpoint_shadow_filter(
                    ip, std::span<std::uint8_t>(clean_insn.data(), valid_len), breakpoints_);
            }
        }

        const auto fallthrough = compute_step_over_fallthrough(
            target_arch_,
            target_endian_,
            ip,
            std::span<const std::uint8_t>(clean_insn.data(), valid_len),
            false);

        if (!fallthrough.has_value()) {
            return tracer_step_into(tid);
        }

        std::lock_guard<std::mutex> lk(mutex_);
        return arm_temp_breakpoint_and_continue_locked(tid, *fallthrough);
    }

    /// True when `va` is executable and directly follows a call instruction. Anything else read off
    /// the stack may be plain data, and planting a trap there would corrupt the target.
    [[nodiscard]] bool is_call_return_site_locked(ThreadId tid, std::uint64_t va) {
        const bool x86 = target_arch_ == Architecture::X86 || target_arch_ == Architecture::X86_64;
        const std::size_t min_len = x86 ? 2u : 4u;
        const std::size_t max_len = x86 ? 7u : 4u;
        if (va < max_len || !is_executable_va(pid_, va)) {
            return false;
        }
        for (std::size_t len = min_len; len <= max_len; ++len) {
            std::array<std::uint8_t, 8> insn{};
            const std::span<std::uint8_t> bytes(insn.data(), len);
            const std::uint64_t call_va = va - len;
            if (!ptrace_read_bytes(tid, call_va, bytes).has_value()) {
                continue;
            }
            apply_software_breakpoint_shadow_filter(call_va, bytes, breakpoints_);
            if (compute_step_over_fallthrough(target_arch_, target_endian_, call_va, bytes, false) == va) {
                return true;
            }
        }
        return false;
    }

    enum class FramePhase : std::uint8_t {
        Unknown = 0,
        ReturnOnTop,         ///< At function entry or about to return
        FramePointerPushed,  ///< Between `push rbp` and `mov rbp, rsp`
    };

    [[nodiscard]] FramePhase classify_x86_frame_phase_locked(
        ThreadId tid,
        std::uint64_t ip,
        std::optional<std::uint64_t> return_site_on_top) {
        if (target_arch_ != Architecture::X86 && target_arch_ != Architecture::X86_64) {
            return FramePhase::Unknown;
        }
        const auto read_code = [&](std::uint64_t va, std::span<std::uint8_t> out) {
            if (!ptrace_read_bytes(tid, va, out).has_value()) {
                return false;
            }
            apply_software_breakpoint_shadow_filter(va, out, breakpoints_);
            return true;
        };
        std::array<std::uint8_t, 4> insn{};
        if (!read_code(ip, insn)) {
            return FramePhase::Unknown;
        }
        const bool endbr = insn[0] == 0xF3u && insn[1] == 0x0Fu && insn[2] == 0x1Eu &&
                           (insn[3] == 0xFAu || insn[3] == 0xFBu);
        const bool ret = insn[0] == 0xC3u || insn[0] == 0xC2u || (insn[0] == 0xF3u && insn[1] == 0xC3u);
        if (insn[0] == 0x55u || endbr || ret) {
            return FramePhase::ReturnOnTop;
        }
        const std::size_t op = insn[0] == 0x48u ? 1u : 0u;
        if ((insn[op] == 0x89u && insn[op + 1u] == 0xE5u) || (insn[op] == 0x8Bu && insn[op + 1u] == 0xECu)) {
            return FramePhase::FramePointerPushed;
        }
        // Any other first instruction: recognise it when the direct call that led here targets it.
        std::array<std::uint8_t, 5> call{};
        if (return_site_on_top.has_value() && read_code(*return_site_on_top - call.size(), call) &&
            call[0] == 0xE8u) {
            const EndianReader rd(call, Endianness::Little, AddressWidth::Bits64);
            const auto rel = static_cast<std::int32_t>(rd.read_u32(1u).value_or(0u));
            if (*return_site_on_top + static_cast<std::uint64_t>(static_cast<std::int64_t>(rel)) == ip) {
                return FramePhase::ReturnOnTop;
            }
        }
        return FramePhase::Unknown;
    }

    [[nodiscard]] std::optional<std::uint64_t> resolve_caller_return_va_locked(
        ThreadId tid,
        const ThreadContext& ctx) {
        constexpr std::uint64_t kMaxFrameBytes = 1ULL << 20u;
        constexpr std::size_t kMaxScannedSlots = 64u;
        const bool is_32bit = target_arch_ == Architecture::X86 || target_arch_ == Architecture::ARM ||
                              target_arch_ == Architecture::RISCV32;
        const std::size_t ptr_sz = is_32bit ? 4u : ctx.layout.pointer_size();

        const auto return_site_at = [&](std::uint64_t slot) -> std::optional<std::uint64_t> {
            std::array<std::uint8_t, 8> raw{};
            const std::span<std::uint8_t> bytes(raw.data(), ptr_sz);
            if (!ptrace_read_bytes(tid, slot, bytes).has_value()) {
                return std::nullopt;
            }
            const EndianReader rd(bytes, target_endian_, is_32bit ? AddressWidth::Bits32 : AddressWidth::Bits64);
            const std::uint64_t va = rd.read_pointer(0u).value_or(0u);
            return is_call_return_site_locked(tid, va) ? std::optional<std::uint64_t>{va} : std::nullopt;
        };

        if (ctx.link_register.has_value() && is_call_return_site_locked(tid, *ctx.link_register)) {
            return *ctx.link_register;
        }
        const std::uint64_t sp = ctx.stack_pointer;
        const std::uint64_t fp = ctx.frame_pointer;
        const auto top = return_site_at(sp);
        const auto framed = (fp >= sp && fp - sp <= kMaxFrameBytes && fp % ptr_sz == 0u)
            ? return_site_at(fp + ptr_sz)
            : std::nullopt;

        // 1. Before the callee has built its own frame, the frame pointer still belongs to the caller
        //    and the return address is at (or, after `push rbp`, just above) the top of the stack.
        const FramePhase phase = classify_x86_frame_phase_locked(tid, ctx.instruction_pointer, top);
        if (phase == FramePhase::ReturnOnTop && top.has_value()) {
            return top;
        }
        if (phase == FramePhase::FramePointerPushed) {
            if (const auto va = return_site_at(sp + ptr_sz); va.has_value()) {
                return va;
            }
        }
        // 2. An established frame-pointer chain, then a leaf without one.
        if (framed.has_value()) {
            return framed;
        }
        if (top.has_value()) {
            return top;
        }
        // 3. No frame pointer: the nearest stack slot holding a return site.
        for (std::size_t slot = 1u; slot <= kMaxScannedSlots; ++slot) {
            if (const auto va = return_site_at(sp + slot * ptr_sz); va.has_value()) {
                return va;
            }
        }
        return std::nullopt;
    }

    [[nodiscard]] Result<void> tracer_step_out(std::optional<ThreadId> requested_tid) {
        std::uint64_t return_va = 0u;
        ThreadId tid = 0u;
        {
            std::lock_guard<std::mutex> lk(mutex_);
            if (state_.load(std::memory_order_acquire) != DebugSessionState::Paused) {
                return make_error("step_out requires debuggee to be in Paused state");
            }
            tid = requested_tid.value_or(active_tid_ != 0u ? active_tid_ : pid_);
            active_tid_ = tid;
            const auto it = paused_contexts_.find(tid);
            if (it == paused_contexts_.end()) {
                return make_error(std::format("No register context for TID {}", tid));
            }
            const ThreadContext& ctx = it->second;

            return_va = resolve_caller_return_va_locked(tid, ctx).value_or(0u);
        }

        if (return_va == 0u) {
            return make_error("Unable to determine caller return address for step_out");
        }

        std::lock_guard<std::mutex> lk(mutex_);
        return arm_temp_breakpoint_and_continue_locked(tid, return_va);
    }

    [[nodiscard]] Result<BreakpointDescriptor> tracer_add_software_breakpoint(
        std::uint64_t address,
        std::string label,
        bool thumb_mode) {
        std::lock_guard<std::mutex> lk(mutex_);
        if (state_.load(std::memory_order_acquire) != DebugSessionState::Paused) {
            return make_error("Pause the debuggee before adding a software breakpoint");
        }

        for (const BreakpointDescriptor& existing : breakpoints_) {
            if (existing.kind == BreakpointKind::Software && existing.address == address) {
                return existing;
            }
        }

        const auto trap = select_software_trap(target_arch_, target_endian_, thumb_mode);
        if (!trap.has_value()) {
            return std::unexpected(trap.error());
        }

        BreakpointDescriptor bp{};
        bp.id = ++next_bp_id_;
        bp.kind = BreakpointKind::Software;
        bp.address = address;
        bp.byte_size = trap->size;
        bp.enabled = true;
        bp.label = std::move(label);

        if (auto ar = arm_software_bp_locked(bp); !ar.has_value()) {
            return std::unexpected(ar.error());
        }
        breakpoints_.push_back(bp);
        return bp;
    }

    [[nodiscard]] ForgivingValue<BreakpointDescriptor> tracer_add_hardware_breakpoint(
        std::uint64_t address,
        BreakpointKind kind,
        std::uint8_t byte_size,
        std::string label) {
        std::lock_guard<std::mutex> lk(mutex_);
        if (!is_hardware_breakpoint(kind)) {
            return {
                std::nullopt,
                SubsystemStatus::unavailable("debugger_hw", "Expected HardwareExecute/Write/ReadWrite kind"),
            };
        }
        if (state_.load(std::memory_order_acquire) != DebugSessionState::Paused) {
            return {
                std::nullopt,
                SubsystemStatus::unavailable("debugger_hw", "Pause the debuggee before setting hardware breakpoints"),
            };
        }

        BreakpointDescriptor cand{};
        cand.id = ++next_bp_id_;
        cand.kind = kind;
        cand.address = address;
        cand.byte_size = byte_size;
        cand.enabled = true;
        cand.label = std::move(label);

        std::vector<BreakpointDescriptor> trial = breakpoints_;
        trial.push_back(cand);
        const auto plan = build_x86_debug_register_plan(target_arch_, trial);
        if (!plan.has_value()) {
            return {std::nullopt, plan.status};
        }

        breakpoints_.push_back(cand);
        if (auto sr = sync_hardware_breakpoints_locked(); !sr.has_value()) {
            breakpoints_.pop_back();
            return {
                std::nullopt,
                SubsystemStatus::unavailable("debugger_hw", sr.error().message),
            };
        }
        return {breakpoints_.back(), breakpoints_.back().status};
    }

    [[nodiscard]] Result<void> tracer_remove_breakpoint(BreakpointId id) {
        std::lock_guard<std::mutex> lk(mutex_);
        if (state_.load(std::memory_order_acquire) != DebugSessionState::Paused) {
            return make_error("Pause the debuggee before removing breakpoints");
        }
        const auto it = std::ranges::find_if(breakpoints_, [id](const BreakpointDescriptor& b) {
            return b.id == id;
        });
        if (it == breakpoints_.end()) {
            return make_error(std::format("Breakpoint #{} not found", id));
        }
        const bool was_hw = is_hardware_breakpoint(it->kind);
        if (!was_hw) {
            if (auto dr = disarm_software_bp_locked(*it); !dr.has_value()) {
                return dr;
            }
        }
        breakpoints_.erase(it);
        if (was_hw) {
            return sync_hardware_breakpoints_locked();
        }
        return {};
    }

    [[nodiscard]] Result<void> tracer_set_breakpoint_enabled(BreakpointId id, bool enabled) {
        std::lock_guard<std::mutex> lk(mutex_);
        if (state_.load(std::memory_order_acquire) != DebugSessionState::Paused) {
            return make_error("Pause the debuggee before toggling breakpoints");
        }
        const auto it = std::ranges::find_if(breakpoints_, [id](const BreakpointDescriptor& b) {
            return b.id == id;
        });
        if (it == breakpoints_.end()) {
            return make_error(std::format("Breakpoint #{} not found", id));
        }
        if (it->enabled == enabled) {
            return {};
        }
        if (is_hardware_breakpoint(it->kind)) {
            it->enabled = enabled;
            if (auto sr = sync_hardware_breakpoints_locked(); !sr.has_value()) {
                it->enabled = !enabled;
                return sr;
            }
            return {};
        }
        if (enabled) {
            if (auto ar = arm_software_bp_locked(*it); !ar.has_value()) {
                return ar;
            }
            it->enabled = true;
            return {};
        }
        if (auto dr = disarm_software_bp_locked(*it); !dr.has_value()) {
            return dr;
        }
        it->enabled = false;
        return {};
    }

    [[nodiscard]] Result<void> tracer_write_register(
        ThreadId tid,
        std::string_view reg_name,
        std::uint64_t val) {
        std::lock_guard<std::mutex> lk(mutex_);
        if (state_.load(std::memory_order_acquire) != DebugSessionState::Paused) {
            return make_error("write_register requires debuggee to be in Paused state");
        }
        const ThreadId eff_tid = tid != 0u ? tid : (active_tid_ != 0u ? active_tid_ : pid_);
        if (auto wr = write_ptrace_register_by_name(eff_tid, reg_name, val); !wr.has_value()) {
            return wr;
        }
        refresh_paused_snapshot_locked();
        return {};
    }

    /// Swallows an outstanding debugger SIGSTOP, which would otherwise freeze the process after
    /// detach, and returns the queued target signal that `PTRACE_DETACH` must still deliver.
    [[nodiscard]] int settle_signals_before_detach_locked(ThreadId tid) {
        const auto target_signal = [](int wstatus) {
            return WIFSTOPPED(wstatus) && (wstatus >> 16) == 0 && WSTOPSIG(wstatus) != SIGTRAP
                ? WSTOPSIG(wstatus)
                : 0;
        };
        int signal = 0;
        if (const auto it = pending_stops_.find(tid); it != pending_stops_.end()) {
            signal = target_signal(it->second.wstatus);
            pending_stops_.erase(it);
        }
        const auto deadline = std::chrono::steady_clock::now() + kSiblingStopTimeout;
        while (stopped_tids_.contains(tid) && expected_sigstops_.contains(tid)) {
            // The pending SIGSTOP is taken before the thread returns to user code.
            if (!resume_thread_locked(tid, signal)) {
                return signal;
            }
            signal = 0;
            int wstatus = 0;
            pid_t got = 0;
            while ((got = ::waitpid(static_cast<pid_t>(tid), &wstatus, __WALL | WNOHANG)) == 0 &&
                   std::chrono::steady_clock::now() < deadline) {
                std::this_thread::sleep_for(std::chrono::microseconds(200));
            }
            if (got != static_cast<pid_t>(tid) || !WIFSTOPPED(wstatus)) {
                break;
            }
            stopped_tids_.insert(tid);
            if (!consume_expected_sigstop_locked(tid, wstatus)) {
                signal = target_signal(wstatus);
            }
        }
        return signal;
    }

    [[nodiscard]] Result<void> tracer_detach() {
        std::lock_guard<std::mutex> lk(mutex_);
        const DebugSessionState cur = state_.load(std::memory_order_acquire);
        if (cur == DebugSessionState::Detached || cur == DebugSessionState::Exited) {
            shutdown_requested_ = true;
            return {};
        }

        auto append_err = [](std::string& dst, std::string_view item) {
            if (dst.empty()) {
                dst.assign(item);
            } else {
                dst += "; ";
                dst.append(item);
            }
        };

        // 1. If currently running, stop traced threads first so we can safely restore original code bytes!
        stop_running_threads_locked(kPauseTimeout);
        if (process_exit_pending_locked()) {
            (void)report_pending_stop_locked(pid_);
            shutdown_requested_ = true;
            return {};
        }
        if (traced_tids_.empty()) {
            handle_process_exit_locked(0);
            shutdown_requested_ = true;
            return {};
        }
        if (stopped_tids_.empty()) {
            return make_error("detach failed: the debuggee did not stop in time");
        }
        if (!stopped_tids_.contains(active_tid_)) {
            active_tid_ = stopped_tids_.contains(pid_) ? pid_ : *stopped_tids_.begin();
        }
        if (cur == DebugSessionState::Running) {
            refresh_paused_snapshot_locked();
            state_.store(DebugSessionState::Paused, std::memory_order_release);
            state_cv_.notify_all();
        }

        // 2. Disarm ALL temporary and user software breakpoints (restoring original instruction bytes!)
        //    and clear hardware debug registers (`DR0..DR7`) when armed.
        std::string restore_errors;
        if (auto tr = try_disarm_temp_step_bp_locked(); !tr.has_value()) {
            append_err(restore_errors,
                       std::format("failed to restore temporary step breakpoint at 0x{:X}: {}",
                                   temp_step_bp_->address,
                                   tr.error().message));
        }

        bool any_hw_armed = (hw_plan_.dr7 != 0u);
        for (BreakpointDescriptor& bp : breakpoints_) {
            if (bp.kind == BreakpointKind::Software && bp.armed_in_target) {
                if (auto dr = disarm_software_bp_locked(bp); !dr.has_value()) {
                    append_err(restore_errors,
                               std::format("failed to restore software breakpoint #{} at 0x{:X}: {}",
                                           bp.id,
                                           bp.address,
                                           dr.error().message));
                }
            } else if (is_hardware_breakpoint(bp.kind) && bp.armed_in_target) {
                any_hw_armed = true;
            }
        }

        if (any_hw_armed) {
            const X86DebugRegisterPlan zero_hw{};
            bool hw_clear_failed = false;
            for (ThreadId tid : traced_tids_) {
                if (auto hr = apply_x86_debug_registers(tid, zero_hw); !hr.has_value()) {
                    if (::syscall(SYS_tgkill, static_cast<pid_t>(pid_), static_cast<pid_t>(tid), 0) ==
                            0 ||
                        errno != ESRCH) {
                        hw_clear_failed = true;
                        append_err(
                            restore_errors,
                            std::format("failed to clear hardware debug registers on TID {}: {}",
                                        tid,
                                        hr.error().message));
                    }
                }
            }
            if (!hw_clear_failed) {
                hw_plan_ = zero_hw;
                for (BreakpointDescriptor& bp : breakpoints_) {
                    if (is_hardware_breakpoint(bp.kind)) {
                        bp.armed_in_target = false;
                    }
                }
            }
        }

        if (!restore_errors.empty()) {
            // Preserve attached Paused state and un-restored breakpoint descriptors so callers can
            // recover or terminate rather than detaching with live trap instructions in target memory.
            return make_error("detach aborted before PTRACE_DETACH: " + restore_errors);
        }

        // 3. Detach cleanly from every traced thread without delivering synthetic SIGSTOP.
        std::string detach_errors;
        std::set<ThreadId> remaining_tids;
        const std::vector<ThreadId> detaching(traced_tids_.begin(), traced_tids_.end());
        for (ThreadId tid : detaching) {
            const int queued_signal = settle_signals_before_detach_locked(tid);
            if (::ptrace(PTRACE_DETACH,
                         static_cast<pid_t>(tid),
                         nullptr,
                         reinterpret_cast<void*>(static_cast<long>(queued_signal))) != 0) {
                const int err = errno;
                if (err == ESRCH &&
                    ::syscall(SYS_tgkill, static_cast<pid_t>(pid_), static_cast<pid_t>(tid), 0) !=
                        0 &&
                    errno == ESRCH) {
                    continue;
                }
                remaining_tids.insert(tid);
                append_err(detach_errors,
                           std::format("PTRACE_DETACH(TID {}) failed: {}", tid, std::strerror(err)));
            }
        }
        traced_tids_ = std::move(remaining_tids);
        std::erase_if(stopped_tids_, [this](ThreadId t) { return !traced_tids_.contains(t); });
        std::erase_if(expected_sigstops_, [this](ThreadId t) { return !traced_tids_.contains(t); });

        if (!detach_errors.empty()) {
            if (!traced_tids_.empty() && !traced_tids_.contains(active_tid_)) {
                active_tid_ = *traced_tids_.begin();
            }
            return make_error("detach failed: " + detach_errors);
        }

        clear_thread_tracking_locked();

        DebugEvent ev{};
        ev.kind = DebugEventKind::ProcessExited;
        ev.tid = active_tid_;
        ev.summary = std::format("Detached cleanly from PID {} (all breakpoints disarmed and restored)", pid_);
        push_event_locked(std::move(ev));

        ++stop_status_.stop_revision;
        state_.store(DebugSessionState::Detached, std::memory_order_release);
        shutdown_requested_ = true;
        state_cv_.notify_all();
        cmd_cv_.notify_all();
        return {};
    }

    /// Reaps every thread of a killed process. The kernel reports the thread-group leader's exit only
    /// after all other traced threads have been reaped, so waiting for the leader alone never ends.
    /// The session lock is released between polls so state queries stay responsive.
    [[nodiscard]] bool reap_killed_process_locked(std::unique_lock<std::mutex>& lk) {
        const auto deadline = std::chrono::steady_clock::now() + kTerminateTimeout;
        while (true) {
            std::set<ThreadId> tids = traced_tids_;
            for (ThreadId tid : list_proc_tids(pid_)) {
                tids.insert(tid);
            }
            tids.erase(pid_);
            for (ThreadId tid : tids) {
                int wstatus = 0;
                const pid_t got = ::waitpid(static_cast<pid_t>(tid), &wstatus, __WALL | WNOHANG);
                if ((got > 0 && !WIFSTOPPED(wstatus)) || (got < 0 && errno == ECHILD)) {
                    forget_thread_locked(tid);
                }
            }
            int wstatus = 0;
            const pid_t got = ::waitpid(static_cast<pid_t>(pid_), &wstatus, __WALL | WNOHANG);
            if ((got > 0 && !WIFSTOPPED(wstatus)) || (got < 0 && errno == ECHILD)) {
                return true;
            }
            if (std::chrono::steady_clock::now() >= deadline) {
                return false;
            }
            lk.unlock();
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
            lk.lock();
        }
    }

    [[nodiscard]] Result<void> tracer_terminate() {
        std::unique_lock<std::mutex> lk(mutex_);
        const DebugSessionState cur = state_.load(std::memory_order_acquire);
        if (cur == DebugSessionState::Exited || cur == DebugSessionState::Detached) {
            shutdown_requested_ = true;
            return {};
        }

        if (pid_ > 0u) {
            if (::kill(static_cast<pid_t>(pid_), SIGKILL) != 0 && errno != ESRCH) {
                return make_error(std::format("kill(SIGKILL) failed for PID {}: {}", pid_, std::strerror(errno)));
            }
            stopped_tids_.clear();
            expected_sigstops_.clear();
            pending_stops_.clear();
            if (!reap_killed_process_locked(lk)) {
                // The target is dying but stuck in the kernel; let the event loop collect its exit.
                state_.store(DebugSessionState::Running, std::memory_order_release);
                state_cv_.notify_all();
                return make_error(std::format("PID {} was killed but has not exited yet", pid_));
            }
        }
        clear_thread_tracking_locked();
        temp_step_bp_.reset();

        DebugEvent ev{};
        ev.kind = DebugEventKind::ProcessExited;
        ev.tid = active_tid_;
        ev.exit_code = -SIGKILL;
        ev.summary = std::format("Terminated debuggee PID {}", pid_);
        push_event_locked(std::move(ev));

        ++stop_status_.stop_revision;
        state_.store(DebugSessionState::Exited, std::memory_order_release);
        shutdown_requested_ = true;
        state_cv_.notify_all();
        cmd_cv_.notify_all();
        return {};
    }

    void tracer_main(InitMode mode,
                     std::filesystem::path executable,
                     std::vector<std::string> args,
                     std::filesystem::path working_dir,
                     ProcessId attach_pid,
                     std::promise<Result<void>> init_promise) {
        auto fail_init = [&](std::string msg) {
            std::lock_guard<std::mutex> lk(mutex_);
            state_.store(DebugSessionState::Error, std::memory_order_release);
            tracer_exited_ = true;
            init_promise.set_value(make_error(std::move(msg)));
        };

        if (mode == InitMode::Launch) {
            if (executable.empty()) {
                fail_init("Cannot launch debugger: executable path is empty");
                return;
            }
            int err_pipe[2]{-1, -1};
            if (::pipe2(err_pipe, O_CLOEXEC) != 0) {
                fail_init(std::format("pipe2 failed: {}", std::strerror(errno)));
                return;
            }

            std::vector<std::string> argv_storage;
            argv_storage.reserve(args.size() + 1u);
            argv_storage.push_back(executable.string());
            for (const std::string& a : args) {
                argv_storage.push_back(a);
            }
            std::vector<char*> argv_ptrs;
            argv_ptrs.reserve(argv_storage.size() + 1u);
            for (std::string& s : argv_storage) {
                argv_ptrs.push_back(s.data());
            }
            argv_ptrs.push_back(nullptr);

            const std::string exe_str = executable.string();
            const std::string cwd_str = working_dir.string();

            const pid_t child = ::fork();
            if (child < 0) {
                ::close(err_pipe[0]);
                ::close(err_pipe[1]);
                fail_init(std::format("fork() failed: {}", std::strerror(errno)));
                return;
            }

            if (child == 0) {
                ::close(err_pipe[0]);
                if (!cwd_str.empty() && ::chdir(cwd_str.c_str()) != 0) {
                    const int e = errno;
                    (void)::write(err_pipe[1], &e, sizeof(e));
                    ::_exit(127);
                }
                if (::ptrace(PTRACE_TRACEME, 0, nullptr, nullptr) == -1L) {
                    const int e = errno;
                    (void)::write(err_pipe[1], &e, sizeof(e));
                    ::_exit(127);
                }
                ::execvp(exe_str.c_str(), argv_ptrs.data());
                const int e = errno;
                (void)::write(err_pipe[1], &e, sizeof(e));
                ::_exit(127);
            }

            ::close(err_pipe[1]);
            int child_err = 0;
            const ssize_t nread = ::read(err_pipe[0], &child_err, sizeof(child_err));
            ::close(err_pipe[0]);

            if (nread > 0) {
                int dummy = 0;
                (void)::waitpid(child, &dummy, 0);
                fail_init(std::format("Failed to launch '{}': {}",
                                      exe_str, std::strerror(child_err)));
                return;
            }

            int wstatus = 0;
            if (::waitpid(child, &wstatus, __WALL) < 0) {
                fail_init(std::format("waitpid on launched child failed: {}", std::strerror(errno)));
                return;
            }
            if (!WIFSTOPPED(wstatus)) {
                fail_init(std::format("Launched child '{}' exited before initial trap", exe_str));
                return;
            }

            (void)::ptrace(PTRACE_SETOPTIONS,
                           child,
                           nullptr,
                           reinterpret_cast<void*>(PTRACE_O_TRACECLONE | PTRACE_O_TRACEEXEC));

            {
                std::lock_guard<std::mutex> lk(mutex_);
                pid_ = static_cast<ProcessId>(child);
                active_tid_ = pid_;
                traced_tids_.insert(pid_);
                stopped_tids_.insert(pid_);
                fallback_info_.pid = pid_;
                fallback_info_.name = executable.filename().string();
                fallback_info_.executable_path = executable;
                fallback_info_.architecture = host_debug_arch();
                fallback_info_.endianness = host_debug_endian();
                fallback_info_.is_64bit = (sizeof(void*) == 8u);
                fallback_info_.access = ProcessAccessStatus::ReadOnly;

                auto backend = create_native_process_backend();
                if (auto opened = backend->open_process(pid_); opened.has_value()) {
                    inner_session_ = std::move(*opened);
                    target_arch_ = inner_session_->info().architecture != Architecture::Unknown
                        ? inner_session_->info().architecture
                        : host_debug_arch();
                    target_endian_ = inner_session_->info().endianness;
                } else {
                    target_arch_ = host_debug_arch();
                    target_endian_ = host_debug_endian();
                }

                refresh_paused_snapshot_locked();
                DebugEvent ev{};
                ev.kind = DebugEventKind::ProcessStarted;
                ev.tid = active_tid_;
                ev.address = stop_status_.instruction_pointer;
                ev.summary = std::format("Launched '{}' (PID {}) paused at 0x{:X}",
                                         fallback_info_.name, pid_, stop_status_.instruction_pointer);
                push_event_locked(std::move(ev));
                state_.store(DebugSessionState::Paused, std::memory_order_release);
            }
            init_promise.set_value({});
        } else {
            if (attach_pid == 0u || attach_pid == static_cast<ProcessId>(::getpid())) {
                fail_init("Invalid target PID for opt-in debugger attach");
                return;
            }
            const std::vector<ThreadId> tids = list_proc_tids(attach_pid);
            std::vector<ThreadId> attached;
            for (ThreadId tid : tids) {
                if (::ptrace(PTRACE_ATTACH, static_cast<pid_t>(tid), nullptr, nullptr) == 0L) {
                    int wstatus = 0;
                    if (::waitpid(static_cast<pid_t>(tid), &wstatus, __WALL) > 0 && WIFSTOPPED(wstatus)) {
                        (void)::ptrace(PTRACE_SETOPTIONS,
                                       static_cast<pid_t>(tid),
                                       nullptr,
                                       reinterpret_cast<void*>(PTRACE_O_TRACECLONE | PTRACE_O_TRACEEXEC));
                        attached.push_back(tid);
                    }
                }
            }
            if (attached.empty()) {
                fail_init(std::format("PTRACE_ATTACH failed for PID {}: {}",
                                      attach_pid, std::strerror(errno)));
                return;
            }

            {
                std::lock_guard<std::mutex> lk(mutex_);
                pid_ = attach_pid;
                active_tid_ = attached.front();
                for (ThreadId t : attached) {
                    traced_tids_.insert(t);
                    stopped_tids_.insert(t);
                }
                fallback_info_.pid = pid_;
                fallback_info_.name = std::format("pid_{}", pid_);
                fallback_info_.architecture = host_debug_arch();
                fallback_info_.endianness = host_debug_endian();
                fallback_info_.is_64bit = (sizeof(void*) == 8u);
                fallback_info_.access = ProcessAccessStatus::ReadOnly;

                auto backend = create_native_process_backend();
                if (auto opened = backend->open_process(pid_); opened.has_value()) {
                    inner_session_ = std::move(*opened);
                    fallback_info_ = inner_session_->info();
                    target_arch_ = inner_session_->info().architecture != Architecture::Unknown
                        ? inner_session_->info().architecture
                        : host_debug_arch();
                    target_endian_ = inner_session_->info().endianness;
                } else {
                    target_arch_ = host_debug_arch();
                    target_endian_ = host_debug_endian();
                }

                refresh_paused_snapshot_locked();
                DebugEvent ev{};
                ev.kind = DebugEventKind::ProcessStarted;
                ev.tid = active_tid_;
                ev.address = stop_status_.instruction_pointer;
                ev.summary = std::format("Attached opt-in debugger to '{}' (PID {}) at 0x{:X}",
                                         fallback_info_.name, pid_, stop_status_.instruction_pointer);
                push_event_locked(std::move(ev));
                state_.store(DebugSessionState::Paused, std::memory_order_release);
            }
            init_promise.set_value({});
        }

        // Main tracer event & command loop
        while (true) {
            std::shared_ptr<QueuedCommand> next_cmd;
            {
                std::unique_lock<std::mutex> lk(mutex_);
                if (!cmd_queue_.empty()) {
                    next_cmd = std::move(cmd_queue_.front());
                    cmd_queue_.pop_front();
                } else if (shutdown_requested_) {
                    break;
                } else if (state_.load(std::memory_order_acquire) == DebugSessionState::Running) {
                    // Non-blocking poll for tracee stops + adaptive wait so step/breakpoint hits
                    // complete in microseconds while steady-state running uses ~0% CPU!
                    if (!pending_stops_.empty()) {
                        (void)report_pending_stop_locked(pending_stops_.begin()->first);
                        continue;
                    }
                    int wstatus = 0;
                    const pid_t stopped = poll_tracee_wait_event_locked(wstatus);
                    if (stopped > 0) {
                        handle_wait_event_locked(static_cast<ThreadId>(stopped), wstatus);
                        continue;
                    }
                    if (stopped < 0 && errno == ECHILD) {
                        handle_process_exit_locked(0);
                        continue;
                    }
                    const auto since_resume = std::chrono::steady_clock::now() - last_resume_tp_;
                    const auto sleep_dur = (since_resume < std::chrono::milliseconds(15))
                        ? std::chrono::microseconds(100)
                        : std::chrono::microseconds(1500);
                    cmd_cv_.wait_for(lk, sleep_dur, [this]() {
                        return !cmd_queue_.empty() || shutdown_requested_;
                    });
                    continue;
                } else {
                    cmd_cv_.wait(lk, [this]() {
                        return !cmd_queue_.empty() || shutdown_requested_;
                    });
                    continue;
                }
            }

            if (next_cmd) {
                Result<void> res = next_cmd->fn();
                next_cmd->done.set_value(std::move(res));
            }
        }

        std::lock_guard<std::mutex> lk(mutex_);
        for (ThreadId tid : traced_tids_) {
            (void)::ptrace(PTRACE_DETACH,
                           static_cast<pid_t>(tid),
                           nullptr,
                           reinterpret_cast<void*>(0L));
        }
        traced_tids_.clear();
        while (!cmd_queue_.empty()) {
            cmd_queue_.front()->done.set_value(make_error("Debugger session closed"));
            cmd_queue_.pop_front();
        }
        tracer_exited_ = true;
    }

    mutable std::mutex mutex_;
    std::condition_variable cmd_cv_;
    std::condition_variable state_cv_;
    std::deque<std::shared_ptr<QueuedCommand>> cmd_queue_;
    std::atomic<DebugSessionState> state_{DebugSessionState::Idle};
    bool shutdown_requested_{false};
    bool tracer_exited_{false};
    Result<void> init_result_{};

    ProcessId pid_{0};
    ThreadId active_tid_{0};
    Architecture target_arch_{Architecture::X86_64};
    Endianness target_endian_{Endianness::Little};
    ProcessInfo fallback_info_{};
    std::unique_ptr<IProcessSession> inner_session_{};
    std::set<ThreadId> traced_tids_{};
    std::set<ThreadId> stopped_tids_{};        ///< Traced threads currently in a ptrace stop
    std::set<ThreadId> expected_sigstops_{};   ///< Threads owing a SIGSTOP the debugger caused
    std::map<ThreadId, PendingStop> pending_stops_{};  ///< Stops collected but not yet reported
    std::size_t wait_poll_cursor_{0};
    std::unordered_map<ThreadId, ThreadContext> paused_contexts_{};
    std::vector<ThreadInfo> paused_threads_{};

    BreakpointId next_bp_id_{0};
    std::vector<BreakpointDescriptor> breakpoints_{};
    std::optional<InternalTempBreakpoint> temp_step_bp_{};
    X86DebugRegisterPlan hw_plan_{};

    int last_stop_signal_{0};
    std::uint64_t next_event_seq_{0};
    std::deque<DebugEvent> events_{};
    DebugStopStatus stop_status_{};
    std::chrono::steady_clock::time_point last_resume_tp_{};

    ShadowProcessSession shadow_session_;
    std::thread tracer_thread_;
};

class LinuxDebugBackend final : public IDebugBackend {
public:
    [[nodiscard]] Result<std::unique_ptr<IDebugSession>> launch(
        const std::filesystem::path& executable,
        std::span<const std::string> args,
        const std::filesystem::path& working_dir) override {
        std::vector<std::string> args_vec(args.begin(), args.end());
        auto sess = std::make_unique<LinuxDebugSession>(
            LinuxDebugSession::InitMode::Launch,
            executable,
            std::move(args_vec),
            working_dir,
            ProcessId{0});
        if (!sess->init_result().has_value()) {
            return std::unexpected(sess->init_result().error());
        }
        return sess;
    }

    [[nodiscard]] Result<std::unique_ptr<IDebugSession>> attach(ProcessId pid) override {
        auto sess = std::make_unique<LinuxDebugSession>(
            LinuxDebugSession::InitMode::Attach,
            std::filesystem::path{},
            std::vector<std::string>{},
            std::filesystem::path{},
            pid);
        if (!sess->init_result().has_value()) {
            return std::unexpected(sess->init_result().error());
        }
        return sess;
    }
};

}  // namespace

std::shared_ptr<IDebugBackend> create_native_debug_backend() {
    return std::make_shared<LinuxDebugBackend>();
}

}  // namespace peelf::debugger

#endif  // __linux__
