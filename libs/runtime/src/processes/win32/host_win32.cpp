#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <windows.h>
#include <ws2ipdef.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <psapi.h>
#include <winioctl.h>
#include <winternl.h>

#include "../common/native_observer.hpp"

#include <algorithm>
#include <charconv>
#include <expected>
#include <format>
#include <string>
#include <string_view>
#include <vector>

namespace peelf::sampling {
namespace {

struct CloseHandleDeleter {
    void operator()(HANDLE handle) const noexcept { ::CloseHandle(handle); }
};
using UniqueHandle = std::unique_ptr<void, CloseHandleDeleter>;

[[nodiscard]] Reason reason(DWORD error) noexcept {
    switch (error) {
    case ERROR_ACCESS_DENIED: return Reason::Denied;
    case ERROR_INVALID_FUNCTION: case ERROR_NOT_SUPPORTED: return Reason::Unsupported;
    default: return Reason::SourceFailed;
    }
}

[[nodiscard]] std::uint64_t filetime_units(FILETIME time) noexcept {
    return (static_cast<std::uint64_t>(time.dwHighDateTime) << 32u) | time.dwLowDateTime;
}

[[nodiscard]] std::string wide_to_utf8(std::wstring_view text) {
    const auto size = static_cast<int>(text.size());
    if (size == 0) { return {}; }
    std::string out(text.size() * 3, '\0');
    const int used = ::WideCharToMultiByte(CP_UTF8, 0, text.data(), size, out.data(),
                                           static_cast<int>(out.size()), nullptr, nullptr);
    out.resize(static_cast<std::size_t>(std::max(used, 0)));
    return out;
}

void read_cpu(HostCounters& host) {
    FILETIME idle{}, kernel{}, user{};
    if (::GetSystemTimes(&idle, &kernel, &user) == FALSE) {
        const auto missing = Count::missing(reason(::GetLastError()));
        host.cpu = {missing, missing};
        return;
    }
    // Kernel time includes idle time.
    const std::uint64_t total = filetime_units(kernel) + filetime_units(user);
    const std::uint64_t idle_units = filetime_units(idle);
    if (idle_units > total) {
        const auto missing = Count::missing(Reason::SourceFailed);
        host.cpu = {missing, missing};
    } else if (::GetActiveProcessorGroupCount() > 1u) {
        // Above 64 processors the call reports the group of the calling thread only.
        host.cpu = {Count::lower_bound(total - idle_units), Count::lower_bound(total)};
    } else {
        host.cpu = {Count::complete(total - idle_units), Count::complete(total)};
    }
}

/// The query covers the processor group of the calling thread. With several groups its numbers
/// would name the wrong processors, so the list is reported as capped instead.
void read_cores(HostCounters& host) {
    if (::GetActiveProcessorGroupCount() > 1u) {
        host.cores_reason = Reason::SourceCapped;
        return;
    }
    using Query = NTSTATUS(NTAPI*)(SYSTEM_INFORMATION_CLASS, PVOID, ULONG, PULONG);
    const HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
    const auto query = ntdll == nullptr
                           ? nullptr
                           : reinterpret_cast<Query>(reinterpret_cast<void*>(
                                 ::GetProcAddress(ntdll, "NtQuerySystemInformation")));
    if (query == nullptr) {
        host.cores_reason = Reason::Unsupported;
        return;
    }
    std::vector<SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION> times(64);
    ULONG bytes = 0;
    if (query(SystemProcessorPerformanceInformation, times.data(),
              static_cast<ULONG>(times.size() * sizeof(times[0])), &bytes) < 0) {
        host.cores_reason = Reason::SourceFailed;
        return;
    }
    times.resize(std::min<std::size_t>(bytes / sizeof(times[0]), times.size()));
    for (std::uint32_t id = 0; const auto& time : times) {
        CoreTime core{.id = id++};
        const auto kernel = static_cast<std::uint64_t>(time.KernelTime.QuadPart);
        const auto total = kernel + static_cast<std::uint64_t>(time.UserTime.QuadPart);
        const auto idle = static_cast<std::uint64_t>(time.IdleTime.QuadPart);
        core.time = idle > total ? CpuTime{Count::missing(Reason::SourceFailed),
                                           Count::missing(Reason::SourceFailed)}
                                 : CpuTime{Count::complete(total - idle), Count::complete(total)};
        host.cores.push_back(core);
    }
    host.cores_reason = host.cores.empty() ? Reason::SourceFailed : Reason::None;
}

void read_filesystems(HostCounters& host) {
    const DWORD drives = ::GetLogicalDrives();
    if (drives == 0) {
        host.filesystems_reason = reason(::GetLastError());
        return;
    }
    host.filesystems_reason = Reason::None;
    for (unsigned i = 0; i < 26; ++i) {
        if ((drives & (1u << i)) == 0) { continue; }
        const std::wstring root{static_cast<wchar_t>(L'A' + i), L':', L'\\'};
        const UINT type = ::GetDriveTypeW(root.c_str());
        // An empty optical or card reader is not a volume. A network drive may not answer.
        if (type != DRIVE_FIXED && type != DRIVE_RAMDISK && type != DRIVE_REMOTE) { continue; }
        FilesystemUsage row{.name = wide_to_utf8(root)};
        ULARGE_INTEGER available{}, total{};
        std::array<wchar_t, MAX_PATH + 1> format{};
        if (type == DRIVE_REMOTE) {
            row.type = "network";
            row.total_bytes = row.available_bytes = Count::missing(Reason::NotRequested);
        } else {
            if (::GetVolumeInformationW(root.c_str(), nullptr, 0, nullptr, nullptr, nullptr,
                                        format.data(), static_cast<DWORD>(format.size()))) {
                row.type = wide_to_utf8(format.data());
            }
            if (::GetDiskFreeSpaceExW(root.c_str(), &available, &total, nullptr)) {
                row.total_bytes = Count::complete(total.QuadPart);
                row.available_bytes = Count::complete(available.QuadPart);
            } else {
                row.total_bytes = row.available_bytes = Count::missing(reason(::GetLastError()));
            }
        }
        host.filesystems.push_back(std::move(row));
    }
}

struct PageFileUse {
    std::uint64_t total_pages{};
    std::uint64_t used_pages{};
};

BOOL CALLBACK add_page_file(LPVOID context, PENUM_PAGE_FILE_INFORMATION file, LPCWSTR) {
    auto& use = *static_cast<PageFileUse*>(context);
    use.total_pages += file->TotalSize;
    use.used_pages += file->TotalInUse;
    return TRUE;
}

void read_memory(HostCounters& host) {
    MEMORYSTATUSEX status{};
    status.dwLength = sizeof(status);
    if (::GlobalMemoryStatusEx(&status) != FALSE) {
        host.memory_total_bytes = Count::complete(status.ullTotalPhys);
        host.memory_available_bytes = Count::complete(status.ullAvailPhys);
    } else {
        host.memory_total_bytes = Count::missing(reason(::GetLastError()));
        host.memory_available_bytes = host.memory_total_bytes;
    }

    PERFORMANCE_INFORMATION pages{};
    if (::GetPerformanceInfo(&pages, sizeof(pages)) != FALSE) {
        host.commit_limit_bytes = Count::complete(pages.CommitLimit * pages.PageSize);
        host.commit_used_bytes = Count::complete(pages.CommitTotal * pages.PageSize);
    } else {
        host.commit_limit_bytes = host.commit_used_bytes = Count::missing(reason(::GetLastError()));
    }

    // ullTotalPageFile is the commit limit, which includes physical memory. Only the page file
    // list says how much disk space is set aside and in use.
    SYSTEM_INFO machine{};
    ::GetSystemInfo(&machine);
    PageFileUse use;
    if (::EnumPageFilesW(add_page_file, &use) != FALSE) {
        host.swap_total_bytes = Count::complete(use.total_pages * machine.dwPageSize);
        host.swap_used_bytes = Count::complete(use.used_pages * machine.dwPageSize);
    } else {
        host.swap_total_bytes = Count::missing(reason(::GetLastError()));
        host.swap_used_bytes = host.swap_total_bytes;
    }
}

/// Numbers of the \\.\PhysicalDriveN devices, which can have gaps.
[[nodiscard]] std::expected<std::vector<std::uint32_t>, DWORD> physical_drives() {
    constexpr std::size_t kLargestList = 4u << 20u;
    std::vector<wchar_t> names(64u << 10u);
    DWORD length = 0;
    while ((length = ::QueryDosDeviceW(nullptr, names.data(),
                                       static_cast<DWORD>(names.size()))) == 0u) {
        const DWORD error = ::GetLastError();
        if (error != ERROR_INSUFFICIENT_BUFFER || names.size() >= kLargestList) {
            return std::unexpected(error);
        }
        names.resize(names.size() * 2u);
    }

    constexpr std::wstring_view kPrefix = L"PhysicalDrive";
    std::vector<std::uint32_t> drives;
    std::wstring_view rest(names.data(), length);
    while (!rest.empty()) {
        const std::wstring_view name = rest.substr(0, rest.find(L'\0'));
        rest.remove_prefix(std::min(name.size() + 1u, rest.size()));
        if (!name.starts_with(kPrefix)) {
            continue;
        }
        const std::string digits = wide_to_utf8(name.substr(kPrefix.size()));
        std::uint32_t number = 0;
        const auto [end, error] =
            std::from_chars(digits.data(), digits.data() + digits.size(), number);
        if (error == std::errc{} && end == digits.data() + digits.size()) {
            drives.push_back(number);
        }
    }
    std::ranges::sort(drives);
    return drives;
}

[[nodiscard]] Count transfer_counter(LARGE_INTEGER value) noexcept {
    return value.QuadPart >= 0 ? Count::complete(static_cast<std::uint64_t>(value.QuadPart))
                               : Count::missing(ReadingReason::SourceFailed);
}

void read_devices(HostCounters& host) {
    const auto drives = physical_drives();
    if (!drives) {
        host.devices_reason = reason(drives.error());
        return;
    }
    host.devices_reason = ReadingReason::None;
    for (const std::uint32_t number : *drives) {
        // No access rights are requested. The performance query needs none, and an open for
        // reading would need an administrator.
        DeviceCounters device;
        device.name = std::format("PhysicalDrive{}", number);
        const std::wstring path = std::format(L"\\\\.\\PhysicalDrive{}", number);
        const UniqueHandle disk(::CreateFileW(path.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                              nullptr, OPEN_EXISTING, 0, nullptr));
        DISK_PERFORMANCE counters{};
        DWORD returned = 0;
        if (disk && ::DeviceIoControl(disk.get(), IOCTL_DISK_PERFORMANCE, nullptr, 0, &counters,
                                      sizeof(counters), &returned, nullptr) != FALSE) {
            device.read_bytes = transfer_counter(counters.BytesRead);
            device.write_bytes = transfer_counter(counters.BytesWritten);
            device.read_ops = Count::complete(counters.ReadCount);
            device.write_ops = Count::complete(counters.WriteCount);
        } else {
            const DWORD error = ::GetLastError();
            if (error == ERROR_FILE_NOT_FOUND) {
                continue;  // Removed since the list was read.
            }
            const auto missing = Count::missing(reason(error));
            device.read_bytes = device.write_bytes = device.read_ops = device.write_ops = missing;
        }
        host.devices.push_back(std::move(device));
    }
}

void read_interfaces(HostCounters& host) {
    MIB_IF_TABLE2* raw = nullptr;
    if (const DWORD error = ::GetIfTable2(&raw); error != NO_ERROR || raw == nullptr) {
        host.interfaces_reason = reason(error);
        return;
    }
    const std::unique_ptr<MIB_IF_TABLE2, decltype([](MIB_IF_TABLE2* table) {
                              ::FreeMibTable(table);
                          })>
        table(raw);
    host.interfaces_reason = ReadingReason::None;
    const MIB_IF_ROW2* rows = &table->Table[0];
    for (ULONG i = 0; i < table->NumEntries; ++i) {
        const MIB_IF_ROW2& row = rows[i];
        // Each filter driver bound to an adapter repeats the adapter's own traffic.
        if (row.InterfaceAndOperStatusFlags.FilterInterface != 0) {
            continue;
        }
        const std::string alias = wide_to_utf8(row.Alias);
        host.interfaces.push_back({
            .name = alias.empty() ? wide_to_utf8(row.Description) : alias,
            .loopback = row.Type == IF_TYPE_SOFTWARE_LOOPBACK,
            .receive_bytes = Count::complete(row.InOctets),
            .transmit_bytes = Count::complete(row.OutOctets),
            .receive_errors = Count::complete(row.InErrors),
            .transmit_errors = Count::complete(row.OutErrors),
        });
    }
}

}  // namespace

HostCounters collect_host() {
    HostCounters host;
    host.read.begin_ns = now_ns();
    read_cpu(host);
    read_cores(host);
    // The processor clock is the denominator, so its reading decides the interval.
    host.read.end_ns = now_ns();
    read_memory(host);
    const auto unsupported = Count::missing(Reason::Unsupported);
    host.load_1m = host.load_5m = host.load_15m = unsupported;
    host.pressure = {unsupported, unsupported, unsupported, unsupported, unsupported};
    host.uptime_ns = Count::complete(::GetTickCount64() * 1'000'000u);
    read_devices(host);
    read_interfaces(host);
    read_filesystems(host);
    return host;
}
}  // namespace peelf::sampling
#endif  // _WIN32
