#include <peelf/runtime/contracts/provenance.hpp>

#include <peelf/images/common/binary_image.hpp>
#include <peelf/foundation/sha256.hpp>

#include <peelf/runtime/dumps/crash_dump.hpp>
#include <peelf/runtime/processes/common/process_internals.hpp>

#include <algorithm>
#include <atomic>
#include <random>
#ifdef __linux__
#include <sys/stat.h>
#endif
#include <array>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <format>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace peelf {
namespace {


// Scope identifiers are opaque, unique per observer run and never OS handles.
[[nodiscard]] const std::string& observer_id() {
    static const auto id = [] {
        std::random_device source;
        return std::format("capture:{:08x}{:08x}{:08x}{:08x}",
                           source(), source(), source(), source());
    }();
    return id;
}

[[nodiscard]] IdentityScope native_scope() {
#ifdef __linux__
    std::ifstream boot("/proc/sys/kernel/random/boot_id");
    std::string boot_id;
    struct stat ns{};
    if (std::getline(boot, boot_id) && !boot_id.empty() &&
        ::stat("/proc/self/ns/pid", &ns) == 0) {
        return HostScope{"host:local", std::move(boot_id), static_cast<std::uint64_t>(ns.st_ino)};
    }
#endif
    // No verified portable boot ID. Never equate different observer lifetimes.
    return CaptureScope{observer_id()};
}

} // namespace

IProcessSession::IProcessSession() noexcept {
    static std::atomic<std::uint64_t> sequence{0};
    capture_sequence_ = sequence.fetch_add(1, std::memory_order_relaxed);
}

CaptureScope IProcessSession::capture_scope() const {
    return {std::format("{}/{}", observer_id(), capture_sequence_)};
}

const IdentityScope& local_observation_scope() {
    static const IdentityScope scope = native_scope();
    return scope;
}

std::optional<ProcessInstanceKey> local_process_key(const ProcessInfo& info) {
    if (!info.creation || info.pid == 0u) {
        return std::nullopt;
    }
    return ProcessInstanceKey{local_observation_scope(), {info.pid, *info.creation}};
}

[[nodiscard]] TargetInstanceId session_target_id(const IProcessSession& session) {
    TargetInstanceId tid{};
    if (const auto* dump_session = dynamic_cast<const ICrashDumpSession*>(&session);
        dump_session != nullptr) {
        const CrashDumpSummary& cs = dump_session->crash_summary();
        if (cs.kind == CrashDumpKind::WindowsMinidump) {
            tid.backend = BackendKind::CrashDumpMinidump;
        } else if (cs.kind == CrashDumpKind::MachOCore) {
            tid.backend = BackendKind::CrashDumpMachOCore;
        } else {
            tid.backend = BackendKind::CrashDumpElfCore;
        }
        if (!cs.sha256.empty() && tid.image_sha256.empty()) {
            tid.image_sha256 = cs.sha256;
        }
    } else if (session.is_crash_dump()) {
        tid.backend = BackendKind::CrashDumpElfCore;
    } else if (session.is_remote()) {
        tid.backend = BackendKind::GdbRemote;
    } else if (!session.is_read_only()) {
        tid.backend = BackendKind::ActiveDebugger;
    } else {
        tid.backend = BackendKind::LiveNativeReadOnly;
    }

    tid.process = session.process_key();
    if (!tid.process) {
        tid.capture = session.capture_scope();
    }
    return tid;
}

std::string format_utc_iso8601_ms(std::uint64_t unix_epoch_ms) {
    const auto whole_seconds = static_cast<std::time_t>(unix_epoch_ms / 1000ull);
    const auto millis = static_cast<unsigned int>(unix_epoch_ms % 1000ull);

    std::tm utc_tm{};
#ifdef _WIN32
    if (::gmtime_s(&utc_tm, &whole_seconds) != 0) {
        return "1970-01-01T00:00:00.000Z";
    }
#else
    if (::gmtime_r(&whole_seconds, &utc_tm) == nullptr) {
        return "1970-01-01T00:00:00.000Z";
    }
#endif

    return std::format("{:04d}-{:02d}-{:02d}T{:02d}:{:02d}:{:02d}.{:03d}Z",
                       utc_tm.tm_year + 1900,
                       utc_tm.tm_mon + 1,
                       utc_tm.tm_mday,
                       utc_tm.tm_hour,
                       utc_tm.tm_min,
                       utc_tm.tm_sec,
                       millis);
}

CaptureStamp CaptureStamp::capture_now(
    const TargetInstanceId& target,
    std::uint64_t revision,
    bool paused,
    CaptureAvailability avail) {
    const auto sys_now = std::chrono::system_clock::now();
    const auto steady_now = std::chrono::steady_clock::now();

    const auto unix_ms = static_cast<std::uint64_t>(
        std::max<std::int64_t>(
            0,
            std::chrono::duration_cast<std::chrono::milliseconds>(
                sys_now.time_since_epoch())
                .count()));
    const auto mono_ns = static_cast<std::uint64_t>(
        std::max<std::int64_t>(
            0,
            std::chrono::duration_cast<std::chrono::nanoseconds>(
                steady_now.time_since_epoch())
                .count()));

    CaptureStamp stamp;
    stamp.target_id = target;
    stamp.snapshot_revision = revision;
    stamp.captured_unix_ms = unix_ms;
    stamp.captured_at_utc = format_utc_iso8601_ms(unix_ms);
    stamp.monotonic_ns = mono_ns;
    stamp.target_paused = paused;
    stamp.availability = avail;
    stamp.capture_started_unix_ms = unix_ms;
    stamp.capture_started_monotonic_ns = mono_ns;
    stamp.capture_completed_unix_ms = unix_ms;
    stamp.capture_completed_monotonic_ns = mono_ns;
    return stamp;
}

CaptureStamp CaptureStamp::capture_interval(
    const CaptureStamp& started,
    CaptureAvailability avail) {
    CaptureStamp completed = capture_now(
        started.target_id,
        started.snapshot_revision,
        started.target_paused,
        avail);
    const std::uint64_t start_unix =
        started.capture_started_unix_ms != 0u
            ? started.capture_started_unix_ms
            : started.captured_unix_ms;
    const std::uint64_t start_mono =
        started.capture_started_monotonic_ns != 0u
            ? started.capture_started_monotonic_ns
            : started.monotonic_ns;
    completed.capture_started_unix_ms = start_unix;
    completed.capture_started_monotonic_ns = start_mono;
    if (completed.capture_completed_unix_ms < start_unix) {
        completed.capture_completed_unix_ms = start_unix;
        completed.captured_unix_ms = start_unix;
        completed.captured_at_utc = format_utc_iso8601_ms(start_unix);
    }
    if (completed.capture_completed_monotonic_ns < start_mono) {
        completed.capture_completed_monotonic_ns = start_mono;
        completed.monotonic_ns = start_mono;
    }
    return completed;
}

std::optional<std::uint64_t> parse_linux_proc_stat_starttime(
    std::string_view proc_stat_line) noexcept {
    return parse_linux_task_stat_sample(proc_stat_line).start_ticks;
}

std::optional<std::uint64_t> query_process_creation_identity(ProcessId pid) noexcept {
    if (pid == 0u) {
        return std::nullopt;
    }
#ifdef __linux__
    try {
        std::ifstream ifs(std::format("/proc/{}/stat", pid));
        if (!ifs) {
            return std::nullopt;
        }
        // Linux permits newlines in comm. Only parse a complete, bounded stat record.
        std::array<char, 4096> record{};
        ifs.read(record.data(), static_cast<std::streamsize>(record.size()));
        if (!ifs.eof() || ifs.bad()) {
            return std::nullopt;
        }
        return parse_linux_proc_stat_starttime(
            {record.data(), static_cast<std::size_t>(ifs.gcount())});
    } catch (...) {
        return std::nullopt;
    }
#elif defined(_WIN32)
    struct ScopedWinHandle {
        HANDLE handle{nullptr};
        explicit ScopedWinHandle(HANDLE h) noexcept : handle(h) {}
        ~ScopedWinHandle() noexcept {
            if (handle != nullptr && handle != INVALID_HANDLE_VALUE) {
                ::CloseHandle(handle);
            }
        }
        ScopedWinHandle(const ScopedWinHandle&) = delete;
        ScopedWinHandle& operator=(const ScopedWinHandle&) = delete;
    };
    const ScopedWinHandle proc(
        ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, static_cast<DWORD>(pid)));
    if (proc.handle == nullptr || proc.handle == INVALID_HANDLE_VALUE) {
        return std::nullopt;
    }
    FILETIME creation_ft{};
    FILETIME exit_ft{};
    FILETIME kernel_ft{};
    FILETIME user_ft{};
    const BOOL ok = ::GetProcessTimes(proc.handle, &creation_ft, &exit_ft, &kernel_ft, &user_ft);
    if (!ok) {
        return std::nullopt;
    }
    const std::uint64_t ticks =
        (static_cast<std::uint64_t>(creation_ft.dwHighDateTime) << 32u) |
        static_cast<std::uint64_t>(creation_ft.dwLowDateTime);
    return ticks != 0u ? std::optional<std::uint64_t>(ticks) : std::nullopt;
#else
    return std::nullopt;
#endif
}

IdentityComparison verify_live_module_backing_identity(
    const IBinaryImage& disk_image,
    std::span<const std::uint8_t> disk_file_bytes,
    IProcessSession& session,
    const ModuleInfo& live_module,
    std::span<const MemoryRegion> regions) {
    const ImageIdentity disk_id = extract_image_identity(disk_image, disk_file_bytes);

    return compare_image_identity(disk_id, captured_module_identity(session, live_module, regions));
}

ImageIdentity captured_module_identity(IProcessSession& session, const ModuleInfo& live_module,
                                       std::span<const MemoryRegion> regions) {
    const auto& recorded = live_module.recorded_identity;
    if (recorded.origin == IdentityOrigin::CaptureRecord &&
        (!recorded.codeview_guid_hex.empty() || recorded.pe_time_date_stamp ||
         !recorded.elf_build_id_hex.empty() || !recorded.macho_uuid_hex.empty() ||
         !recorded.file_sha256.empty()))
        return recorded;
    if (!live_module.base_address)
        return recorded;
    constexpr std::uint64_t kMaxIdentityProbeBytes = 4ull * 1024ull * 1024ull;
    constexpr std::uint64_t kDefaultProbeBytes = 64ull * 1024ull;
    const auto probe_len = static_cast<std::size_t>(std::min<std::uint64_t>(
        live_module.size > 0u ? live_module.size : kDefaultProbeBytes,
        kMaxIdentityProbeBytes));

    const MemorySample sample =
        read_memory_tolerant(session, regions, live_module.base_address, probe_len);
    if (sample.readable_count < 64)
        return recorded;
    const auto prefix = std::ranges::find(sample.valid, 0) - sample.valid.begin();
    auto live_parsed = parse_mapped_image(
        std::span{sample.bytes}.first(static_cast<std::size_t>(prefix)), live_module.base_address);
    if (!live_parsed)
        return recorded;
    auto live_id = extract_image_identity(**live_parsed);
    live_id.origin = IdentityOrigin::CapturedMemory;
    return live_id;
}

} // namespace peelf
