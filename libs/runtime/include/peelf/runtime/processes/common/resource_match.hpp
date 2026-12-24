#pragma once

#include <peelf/foundation/error.hpp>
#include <peelf/runtime/contracts/resource_use.hpp>
#include <peelf/runtime/processes/common/process_internals.hpp>

#include <string>
#include <string_view>
#include <vector>

namespace peelf {

/// Refuses a query that would list every handle of the machine, or that contradicts itself.
[[nodiscard]] Result<void> validate(const ResourceQuery& query);

/// Decides whether a name or a socket is what a query asks for. It never reads the system.
class ResourceMatcher {
public:
    /// `paths` are the forms under which the system may report the wanted path.
    ResourceMatcher(const ResourceQuery& query, std::vector<std::string> paths, bool folder,
                    bool ignore_case);

    /// Whether anything but a socket can match.
    [[nodiscard]] bool wants_names() const noexcept;
    [[nodiscard]] bool wants_sockets() const noexcept;
    [[nodiscard]] bool name(UseKind kind, std::string_view target) const;
    [[nodiscard]] bool socket(const ProcessSocketEntry& socket) const;

private:
    [[nodiscard]] bool path(std::string_view target) const;

    ResourceQuery query_;
    std::vector<std::string> paths_;
    bool folder_;
    bool ignore_case_;
};

/// A row for a socket, without its process.
[[nodiscard]] ResourceUse socket_use(const ProcessSocketEntry& socket);
/// "read", "write", "read+write" or nothing.
[[nodiscard]] std::string access_text(bool read, bool write);
/// Listening sockets first, then by process.
void sort_uses(std::vector<ResourceUse>& rows);

/// Files in `/proc/<pid>/maps`, each once.
[[nodiscard]] std::vector<std::string> parse_linux_mapped_files(std::string_view maps);
/// Whether a line of `/proc/<pid>/stat` describes a thread of the kernel.
[[nodiscard]] bool is_linux_kernel_thread(std::string_view stat) noexcept;

}  // namespace peelf
