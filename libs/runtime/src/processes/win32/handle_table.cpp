#ifdef _WIN32
#include "handle_table.hpp"

#include <ws2tcpip.h>
#include <iphlpapi.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <format>
#include <string_view>

namespace peelf::win32 {
namespace {

constexpr LONG kInfoLengthMismatch = static_cast<LONG>(0xC0000004L);
constexpr ULONG kSystemExtendedHandleInformation = 64;
constexpr ULONG kObjectNameInformation = 1;
constexpr ULONG kObjectTypeInformation = 2;

struct UnicodeString {
    USHORT length;  // In bytes.
    USHORT maximum_length;
    PWSTR buffer;
};
struct SystemHandleInformation {
    ULONG_PTR count;
    ULONG_PTR reserved;
    SystemHandle handles[1];
};

using NtQuerySystemInformationFn = LONG(WINAPI*)(ULONG, PVOID, ULONG, PULONG);
using NtQueryObjectFn = LONG(WINAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
using GetExtendedTcpTableFn = DWORD(WINAPI*)(PVOID, PDWORD, BOOL, ULONG, TCP_TABLE_CLASS, ULONG);
using GetExtendedUdpTableFn = DWORD(WINAPI*)(PVOID, PDWORD, BOOL, ULONG, UDP_TABLE_CLASS, ULONG);

template <typename Function>
[[nodiscard]] Function find_function(HMODULE module, const char* name) {
    return module == nullptr ? nullptr
                             : reinterpret_cast<Function>(
                                   reinterpret_cast<void*>(::GetProcAddress(module, name)));
}

class ScopedModule {
public:
    ScopedModule() noexcept = default;
    explicit ScopedModule(HMODULE mod) noexcept : mod_(mod) {}
    ~ScopedModule() noexcept { reset(); }
    ScopedModule(const ScopedModule&) = delete;
    ScopedModule& operator=(const ScopedModule&) = delete;
    ScopedModule(ScopedModule&& other) noexcept : mod_(std::exchange(other.mod_, nullptr)) {}
    ScopedModule& operator=(ScopedModule&& other) noexcept {
        if (this != &other) {
            reset(std::exchange(other.mod_, nullptr));
        }
        return *this;
    }
    [[nodiscard]] HMODULE get() const noexcept { return mod_; }
    [[nodiscard]] explicit operator bool() const noexcept { return mod_ != nullptr; }
    void reset(HMODULE next = nullptr) noexcept {
        if (mod_ != nullptr) {
            ::FreeLibrary(mod_);
        }
        mod_ = next;
    }

private:
    HMODULE mod_{nullptr};
};

[[nodiscard]] ProcessHandleKind classify_win32_handle_type(std::string_view type_name) noexcept {
    if (type_name == "File") {
        return ProcessHandleKind::File;
    }
    if (type_name == "Directory") {
        return ProcessHandleKind::Directory;
    }
    if (type_name == "Key") {
        return ProcessHandleKind::KeyOrRegistry;
    }
    if (type_name == "Process" || type_name == "Thread" || type_name == "Job") {
        return ProcessHandleKind::ProcessOrThread;
    }
    if (type_name == "Event" || type_name == "Mutant" || type_name == "Semaphore" ||
        type_name == "Timer" || type_name == "WaitCompletionPacket" ||
        type_name == "IoCompletion" || type_name == "ALPC Port") {
        return ProcessHandleKind::SyncObject;
    }
    if (type_name == "Section") {
        return ProcessHandleKind::Memfd;
    }
    return ProcessHandleKind::Unknown;
}

[[nodiscard]] std::string format_win32_ipv4(DWORD net_order_ip, DWORD net_order_port) {
    IN_ADDR addr{};
    addr.S_un.S_addr = net_order_ip;
    std::array<char, INET_ADDRSTRLEN> ip_buf{};
    const std::string_view ip_str =
        ::inet_ntop(AF_INET, &addr, ip_buf.data(), ip_buf.size()) != nullptr
            ? std::string_view(ip_buf.data())
            : std::string_view("0.0.0.0");
    const unsigned port = ::ntohs(static_cast<u_short>(net_order_port));
    return std::format("{}:{}", ip_str, port);
}

[[nodiscard]] std::string format_win32_ipv6(const UCHAR ip6[16], DWORD net_order_port) {
    IN6_ADDR addr{};
    std::copy_n(ip6, 16, addr.u.Byte);
    std::array<char, INET6_ADDRSTRLEN> ip_buf{};
    const std::string_view ip_str =
        ::inet_ntop(AF_INET6, &addr, ip_buf.data(), ip_buf.size()) != nullptr
            ? std::string_view(ip_buf.data())
            : std::string_view("::");
    const unsigned port = ::ntohs(static_cast<u_short>(net_order_port));
    return std::format("[{}]:{}", ip_str, port);
}

[[nodiscard]] std::string win32_tcp_state_name(DWORD state) {
    switch (state) {
        case MIB_TCP_STATE_CLOSED:     return "CLOSED";
        case MIB_TCP_STATE_LISTEN:     return "LISTEN";
        case MIB_TCP_STATE_SYN_SENT:   return "SYN_SENT";
        case MIB_TCP_STATE_SYN_RCVD:   return "SYN_RECV";
        case MIB_TCP_STATE_ESTAB:      return "ESTABLISHED";
        case MIB_TCP_STATE_FIN_WAIT1:  return "FIN_WAIT1";
        case MIB_TCP_STATE_FIN_WAIT2:  return "FIN_WAIT2";
        case MIB_TCP_STATE_CLOSE_WAIT: return "CLOSE_WAIT";
        case MIB_TCP_STATE_CLOSING:    return "CLOSING";
        case MIB_TCP_STATE_LAST_ACK:   return "LAST_ACK";
        case MIB_TCP_STATE_TIME_WAIT:  return "TIME_WAIT";
        case MIB_TCP_STATE_DELETE_TCB: return "DELETE_TCB";
        default:                       return "UNKNOWN";
    }
}

/// Both answers of NtQueryObject used here start with a string.
[[nodiscard]] std::string query_object(HANDLE object, ULONG information) {
    static const auto query =
        find_function<NtQueryObjectFn>(::GetModuleHandleW(L"ntdll.dll"), "NtQueryObject");
    if (query == nullptr) {
        return {};
    }
    std::vector<std::uint64_t> buffer(128);
    for (int attempt = 0; attempt < 3; ++attempt) {
        const auto size = static_cast<ULONG>(buffer.size() * sizeof(std::uint64_t));
        ULONG needed = 0;
        if (query(object, information, buffer.data(), size, &needed) >= 0) {
            const auto* text = reinterpret_cast<const UnicodeString*>(buffer.data());
            return to_utf8(text->buffer, text->length / sizeof(wchar_t));
        }
        constexpr ULONG kLargest = 1U << 20U;
        if (needed <= size || needed > kLargest) {
            break;
        }
        buffer.resize(needed / sizeof(std::uint64_t) + 1);
    }
    return {};
}

/// The names that people use for the registry.
[[nodiscard]] std::string registry_name(std::string name) {
    constexpr std::string_view kMachine = "\\REGISTRY\\MACHINE", kUsers = "\\REGISTRY\\USER";
    const auto replace = [&](std::string_view from, std::string_view to) {
        if (name.starts_with(from) && (name.size() == from.size() || name[from.size()] == '\\')) {
            name.replace(0, from.size(), to);
        }
    };
    replace(kMachine, "HKLM");
    replace(kUsers, "HKU");
    return name;
}

/// Reads one table of the system. It can grow between the question for its size and the read.
template <typename Table, typename Read>
[[nodiscard]] bool read_table(Read read, auto each) {
    constexpr DWORD kLargest = 64U << 20U;
    std::vector<std::uint64_t> buffer;
    DWORD size = 0;
    for (int attempt = 0; attempt < 5; ++attempt) {
        const DWORD error = read(buffer.empty() ? nullptr : buffer.data(), &size);
        if (error == NO_ERROR && !buffer.empty()) {
            const auto* table = reinterpret_cast<const Table*>(buffer.data());
            for (DWORD i = 0; i < table->dwNumEntries; ++i) {
                each(table->table[i]);
            }
            return true;
        }
        if ((error != ERROR_INSUFFICIENT_BUFFER && error != NO_ERROR) || size > kLargest) {
            return false;
        }
        size += 4096;
        buffer.resize(size / sizeof(std::uint64_t) + 1);
    }
    return false;
}

}  // namespace

std::string to_utf8(const wchar_t* text, std::size_t length) {
    if (text == nullptr || length == 0) {
        return {};
    }
    const auto count = static_cast<int>(length);
    const int needed = ::WideCharToMultiByte(CP_UTF8, 0, text, count, nullptr, 0, nullptr, nullptr);
    std::string out(static_cast<std::size_t>(std::max(needed, 0)), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, text, count, out.data(), needed, nullptr, nullptr);
    return out;
}

std::optional<SystemHandleTable> SystemHandleTable::read() {
    const auto query = find_function<NtQuerySystemInformationFn>(::GetModuleHandleW(L"ntdll.dll"),
                                                                 "NtQuerySystemInformation");
    if (query == nullptr) {
        return std::nullopt;
    }
    constexpr std::size_t kLargest = 512U << 20U;
    SystemHandleTable out;
    std::size_t size = 1U << 20U;
    while (size <= kLargest) {
        out.buffer_.resize(size / sizeof(std::uint64_t));
        ULONG needed = 0;
        const LONG status = query(kSystemExtendedHandleInformation, out.buffer_.data(),
                                  static_cast<ULONG>(size), &needed);
        if (status >= 0) {
            const auto* table = reinterpret_cast<const SystemHandleInformation*>(out.buffer_.data());
            const auto room = (size - offsetof(SystemHandleInformation, handles)) / sizeof(SystemHandle);
            out.handles_ = {table->handles, std::min<std::size_t>(table->count, room)};
            return out;
        }
        if (status != kInfoLengthMismatch) {
            return std::nullopt;
        }
        size = std::max<std::size_t>(size * 2, (needed + 65536U) & ~std::size_t{7});
    }
    return std::nullopt;
}

ScopedHandle duplicate(HANDLE process, const SystemHandle& handle) {
    HANDLE copy = nullptr;
    if (::DuplicateHandle(process, reinterpret_cast<HANDLE>(handle.value), ::GetCurrentProcess(),
                          &copy, 0, FALSE, DUPLICATE_SAME_ACCESS) == FALSE) {
        return {};
    }
    return ScopedHandle{copy};
}

std::string object_type(HANDLE object) { return query_object(object, kObjectTypeInformation); }

std::string plain_path(std::string path) {
    constexpr std::string_view kNetwork = R"(\\?\UNC\)", kLocal = R"(\\?\)";
    if (path.starts_with(kNetwork)) {
        path.replace(0, kNetwork.size(), R"(\\)");
    } else if (path.starts_with(kLocal)) {
        path.erase(0, kLocal.size());
    }
    return path;
}

std::string final_path(HANDLE file) {
    std::vector<wchar_t> path(512);
    // A volume without a drive letter still has a device name.
    for (const DWORD form : {DWORD{VOLUME_NAME_DOS}, DWORD{VOLUME_NAME_NT}}) {
        for (int attempt = 0; attempt < 3; ++attempt) {
            const DWORD length = ::GetFinalPathNameByHandleW(
                file, path.data(), static_cast<DWORD>(path.size()), form);
            if (length == 0) {
                break;
            }
            if (length < path.size()) {
                return plain_path(to_utf8(path.data(), length));
            }
            path.resize(static_cast<std::size_t>(length) + 1);
        }
    }
    return {};
}

void describe_object(HANDLE object, ProcessHandleEntry& entry) {
    entry.type_name = object_type(object);
    entry.kind = classify_win32_handle_type(entry.type_name);
    if (entry.type_name != "File") {
        entry.target = query_object(object, kObjectNameInformation);
        if (entry.kind == ProcessHandleKind::KeyOrRegistry) {
            entry.target = registry_name(std::move(entry.target));
        }
        return;
    }
    // Never ask a pipe or character device for its name.
    const DWORD type = ::GetFileType(object);
    if (type == FILE_TYPE_DISK) {
        entry.target = final_path(object);
    } else if (type == FILE_TYPE_PIPE) {
        entry.kind = ProcessHandleKind::Pipe;
        entry.target = "<pipe/socket handle>";
    } else if (type == FILE_TYPE_CHAR) {
        entry.kind = ProcessHandleKind::Device;
        entry.target = "<char device>";
    }
}

SocketTables read_sockets() {
    SocketTables out;
    const ScopedModule library(::LoadLibraryW(L"iphlpapi.dll"));
    const auto tcp = find_function<GetExtendedTcpTableFn>(library.get(), "GetExtendedTcpTable");
    const auto udp = find_function<GetExtendedUdpTableFn>(library.get(), "GetExtendedUdpTable");
    if (tcp == nullptr || udp == nullptr) {
        return out;
    }
    out.available = true;
    const auto read_tcp = [&](ULONG family) {
        return [&, family](PVOID data, PDWORD size) {
            return tcp(data, size, TRUE, family, TCP_TABLE_OWNER_PID_ALL, 0);
        };
    };
    const auto read_udp = [&](ULONG family) {
        return [&, family](PVOID data, PDWORD size) {
            return udp(data, size, TRUE, family, UDP_TABLE_OWNER_PID, 0);
        };
    };
    const auto add = [&](DWORD pid, SocketProtocol protocol, std::string local, std::string remote,
                         std::string state) {
        out.sockets.push_back({pid, {.protocol = protocol,
                                     .local_endpoint = std::move(local),
                                     .remote_endpoint = std::move(remote),
                                     .state = std::move(state)}});
    };
    out.tables += read_table<MIB_TCPTABLE_OWNER_PID>(read_tcp(AF_INET), [&](const auto& row) {
        add(row.dwOwningPid, SocketProtocol::Tcp4, format_win32_ipv4(row.dwLocalAddr, row.dwLocalPort),
            format_win32_ipv4(row.dwRemoteAddr, row.dwRemotePort), win32_tcp_state_name(row.dwState));
    }) ? 1U : 0U;
    out.tables += read_table<MIB_TCP6TABLE_OWNER_PID>(read_tcp(AF_INET6), [&](const auto& row) {
        add(row.dwOwningPid, SocketProtocol::Tcp6, format_win32_ipv6(row.ucLocalAddr, row.dwLocalPort),
            format_win32_ipv6(row.ucRemoteAddr, row.dwRemotePort), win32_tcp_state_name(row.dwState));
    }) ? 1U : 0U;
    out.tables += read_table<MIB_UDPTABLE_OWNER_PID>(read_udp(AF_INET), [&](const auto& row) {
        add(row.dwOwningPid, SocketProtocol::Udp4, format_win32_ipv4(row.dwLocalAddr, row.dwLocalPort),
            "*:*", "UNCONNECTED");
    }) ? 1U : 0U;
    out.tables += read_table<MIB_UDP6TABLE_OWNER_PID>(read_udp(AF_INET6), [&](const auto& row) {
        add(row.dwOwningPid, SocketProtocol::Udp6, format_win32_ipv6(row.ucLocalAddr, row.dwLocalPort),
            "*:*", "UNCONNECTED");
    }) ? 1U : 0U;
    return out;
}

}  // namespace peelf::win32
#endif
