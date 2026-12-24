#pragma once

#include <peelf/runtime/contracts/process_sample.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace peelf {

/// How a process uses something.
enum class UseKind : std::uint8_t {
    File,           ///< Open file.
    Folder,         ///< Open folder.
    Mapped,         ///< File in the address space, for example a library. It needs no handle.
    Program,        ///< The program file of the process itself.
    WorkingFolder,
    RootFolder,     ///< Only when it is not the root of the system.
    Device,
    Pipe,
    Socket,         ///< TCP, UDP or Unix socket.
    RegistryKey,
    Object,         ///< Any other open object, such as an event or a section.
};
inline constexpr std::size_t kUseKinds = 11;
[[nodiscard]] std::string_view to_string(UseKind kind) noexcept;
[[nodiscard]] constexpr std::uint32_t use_mask(std::initializer_list<UseKind> kinds) noexcept {
    std::uint32_t mask = 0;
    for (const auto kind : kinds) { mask |= 1u << std::to_underlying(kind); }
    return mask;
}
inline constexpr std::uint32_t kAllUses = (1u << kUseKinds) - 1u;

/// What to look for in every process of this machine.
struct ResourceQuery {
    enum class Target : std::uint8_t {
        Everything,  ///< Only together with `pid`, `listening` or fewer `kinds`.
        Path,        ///< `text` is a file, or a folder with everything below it.
        LocalPort,
        RemotePort,
        Text,        ///< Part of a name, path or network address. Letter case is ignored.
    };
    Target target{Target::Everything};
    std::string text{};
    std::uint16_t port{};
    std::optional<ProcessId> pid{};
    bool listening{};  ///< Only sockets that wait for others.
    std::uint32_t kinds{kAllUses};
    std::size_t max_rows{10'000};
    std::chrono::milliseconds time_limit{std::chrono::seconds{10}};

    [[nodiscard]] bool wants(UseKind kind) const noexcept {
        return (kinds & use_mask({kind})) != 0;
    }
    bool operator==(const ResourceQuery&) const = default;
};

struct ResourceUse {
    /// Who holds a resource, or why nobody is named.
    enum class Holder : std::uint8_t {
        Known,
        Hidden,  ///< Some process that this account may not read.
        None,    ///< Only the system, for example a connection that is closing.
    };
    Holder holder{Holder::Known};
    ProcessId pid{};
    std::optional<CreationStamp> creation{};  ///< Absent when nothing proves the PID later.
    std::string process{};
    std::string owner{};    ///< Account name, or its identifier when it has none. Empty when unknown.
    std::string service{};
    UseKind kind{UseKind::Object};
    std::string type{};     ///< "tcp6", or the system's name for a kind of object.
    std::string target{};   ///< Path, name or local address.
    std::string remote{};
    std::string state{};    ///< Of a connection.
    std::string access{};   ///< "read", "write" or "read+write" when known.
    std::optional<std::uint64_t> handle{};
    bool operator==(const ResourceUse&) const = default;
};

struct ResourceUses {
    IdentityScope scope{};
    ReadInterval read{};
    std::vector<ResourceUse> rows{};
    std::size_t processes{};      ///< Processes looked at.
    std::size_t unreadable{};     ///< Processes that may use it but could not be read.
    std::size_t skipped{};        ///< Handles whose name the system did not return in time.
    bool rows_capped{};
    bool timed_out{};
    bool source_failed{};         ///< A system table could not be read.
    bool administrator{};         ///< The search already ran with all the rights it can get.
    bool path_missing{};          ///< No file or folder has the wanted path now.

    [[nodiscard]] bool complete() const noexcept {
        return unreadable == 0 && skipped == 0 && !rows_capped && !timed_out && !source_failed;
    }
};

/// The port at the end of an address such as `127.0.0.1:80` or `[::1]:80`.
[[nodiscard]] std::optional<std::uint16_t> endpoint_port(std::string_view endpoint) noexcept;

}  // namespace peelf
