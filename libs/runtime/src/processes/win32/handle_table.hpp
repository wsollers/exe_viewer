#pragma once
#ifdef _WIN32

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <peelf/runtime/processes/common/process_internals.hpp>

#include <winsock2.h>
#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

/// Handles and sockets of all processes, for the inspector of one process and for searches.
namespace peelf::win32 {

struct ScopedHandle {
    HANDLE h{nullptr};
    ScopedHandle() noexcept = default;
    explicit ScopedHandle(HANDLE in) noexcept : h(in) {}
    ~ScopedHandle() noexcept { reset(); }
    ScopedHandle(const ScopedHandle&) = delete;
    ScopedHandle& operator=(const ScopedHandle&) = delete;
    ScopedHandle(ScopedHandle&& other) noexcept : h(std::exchange(other.h, nullptr)) {}
    ScopedHandle& operator=(ScopedHandle&& other) noexcept {
        if (this != &other) {
            reset(std::exchange(other.h, nullptr));
        }
        return *this;
    }
    [[nodiscard]] bool valid() const noexcept { return h != nullptr && h != INVALID_HANDLE_VALUE; }
    void reset(HANDLE next = nullptr) noexcept {
        if (valid()) {
            ::CloseHandle(h);
        }
        h = next;
    }
};

[[nodiscard]] std::string to_utf8(const wchar_t* text, std::size_t length);

/// SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX.
struct SystemHandle {
    PVOID object;
    ULONG_PTR pid;
    ULONG_PTR value;
    ULONG access;
    USHORT creator_back_trace_index;
    USHORT type_index;
    ULONG attributes;
    ULONG reserved;
};

class SystemHandleTable {
public:
    /// Nothing when the system refuses the list.
    [[nodiscard]] static std::optional<SystemHandleTable> read();
    [[nodiscard]] std::span<const SystemHandle> handles() const noexcept { return handles_; }

private:
    std::vector<std::uint64_t> buffer_{};
    std::span<const SystemHandle> handles_{};
};

/// A copy of another process's handle, which keeps the object alive while it is asked for its
/// name. `process` needs PROCESS_DUP_HANDLE.
[[nodiscard]] ScopedHandle duplicate(HANDLE process, const SystemHandle& handle);
[[nodiscard]] std::string object_type(HANDLE object);
/// Fills kind and name. Pipes and character devices stay without a name, because asking for it
/// can block forever. A folder with a pending change notification can block as well, so a caller
/// that needs an answer in time must be able to leave this call behind.
void describe_object(HANDLE object, ProcessHandleEntry& entry);

/// `C:\file` for `\\?\C:\file`, and `\\server\share` for `\\?\UNC\server\share`.
[[nodiscard]] std::string plain_path(std::string path);
/// The path under which the system knows an open file or folder. Empty when it has none.
[[nodiscard]] std::string final_path(HANDLE file);

struct OwnedSocket {
    ProcessId pid{};
    ProcessSocketEntry socket{};
};
struct SocketTables {
    bool available{};       ///< Whether this system has the functions at all.
    std::size_t tables{};   ///< Tables that could be read, out of four.
    std::vector<OwnedSocket> sockets{};
};
[[nodiscard]] SocketTables read_sockets();

}  // namespace peelf::win32
#endif
