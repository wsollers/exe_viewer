#include <peelf/runtime/processes/common/resource_match.hpp>

#include <peelf/runtime/contracts/process.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <tuple>
#include <unordered_set>
#include <utility>

namespace peelf {
namespace {

[[nodiscard]] constexpr char lower(char ch) noexcept {
    return ch >= 'A' && ch <= 'Z' ? static_cast<char>(ch - 'A' + 'a') : ch;
}

[[nodiscard]] bool contains_ignoring_case(std::string_view text, std::string_view part) {
    return !std::ranges::search(text, part, {}, lower, lower).empty();
}

[[nodiscard]] bool is_separator(char ch) noexcept { return ch == '/' || ch == '\\'; }

}  // namespace

std::string_view to_string(UseKind kind) noexcept {
    constexpr std::array<std::string_view, kUseKinds> kNames{
        "file", "folder", "mapped", "program", "cwd", "root",
        "device", "pipe", "socket", "registry", "object"};
    const auto index = static_cast<std::size_t>(std::to_underlying(kind));
    return index < kNames.size() ? kNames[index] : std::string_view{};
}

std::optional<std::uint16_t> endpoint_port(std::string_view endpoint) noexcept {
    const auto colon = endpoint.rfind(':');
    if (colon == std::string_view::npos) {
        return std::nullopt;
    }
    const auto digits = endpoint.substr(colon + 1);
    std::uint16_t port = 0;
    const auto [end, error] = std::from_chars(digits.data(), digits.data() + digits.size(), port);
    if (error != std::errc{} || end != digits.data() + digits.size()) {
        return std::nullopt;
    }
    return port;
}

Result<void> validate(const ResourceQuery& query) {
    using enum ResourceQuery::Target;
    constexpr std::size_t kMostRows = 10'000;
    if (query.max_rows == 0 || query.max_rows > kMostRows) {
        return make_error("process.invalid_limit");
    }
    if (query.time_limit <= std::chrono::milliseconds{0} ||
        query.time_limit > std::chrono::minutes{1}) {
        return make_error("The time limit of a search must be between 1 ms and 1 minute");
    }
    if ((query.kinds & kAllUses) == 0) {
        return make_error("Choose at least one kind of resource");
    }
    const bool port = query.target == LocalPort || query.target == RemotePort;
    if (port && query.port == 0) {
        return make_error("A port must be a number from 1 to 65535");
    }
    if ((query.target == Path || query.target == Text) && query.text.empty()) {
        return make_error("Say which file, folder, port or text to look for");
    }
    if ((port || query.listening) && !query.wants(UseKind::Socket)) {
        return make_error("Only sockets have a port or listen");
    }
    if (query.target == Everything && !query.pid && !query.listening &&
        (query.kinds & kAllUses) == kAllUses) {
        return make_error("Say which file, folder, port or text to look for");
    }
    return {};
}

ResourceMatcher::ResourceMatcher(const ResourceQuery& query, std::vector<std::string> paths,
                                 bool folder, bool ignore_case)
    : query_(query), paths_(std::move(paths)), folder_(folder), ignore_case_(ignore_case) {
    for (auto& path : paths_) {
        while (path.size() > 1 && is_separator(path.back())) {
            path.pop_back();
        }
    }
}

bool ResourceMatcher::wants_names() const noexcept {
    using enum ResourceQuery::Target;
    return !query_.listening && query_.target != LocalPort && query_.target != RemotePort &&
           (query_.kinds & kAllUses & ~use_mask({UseKind::Socket})) != 0;
}

bool ResourceMatcher::wants_sockets() const noexcept { return query_.wants(UseKind::Socket); }

bool ResourceMatcher::path(std::string_view target) const {
    const auto file = strip_deleted_proc_suffix(target);
    const auto same = [&](std::string_view a, std::string_view b) {
        return ignore_case_ ? std::ranges::equal(a, b, {}, lower, lower) : a == b;
    };
    return std::ranges::any_of(paths_, [&](std::string_view wanted) {
        for (const std::string_view text : {std::string_view{file}, target}) {
            if (same(text, wanted)) {
                return true;
            }
            if (folder_ && text.size() > wanted.size() &&
                same(text.substr(0, wanted.size()), wanted) &&
                (is_separator(wanted.back()) || is_separator(text[wanted.size()]))) {
                return true;
            }
        }
        return false;
    });
}

bool ResourceMatcher::name(UseKind kind, std::string_view target) const {
    using enum ResourceQuery::Target;
    if (query_.listening || !query_.wants(kind)) {
        return false;
    }
    switch (query_.target) {
    case Everything: return true;
    case Path:       return !target.empty() && path(target);
    case Text:       return contains_ignoring_case(target, query_.text);
    case LocalPort:
    case RemotePort: break;
    }
    return false;
}

bool ResourceMatcher::socket(const ProcessSocketEntry& socket) const {
    using enum ResourceQuery::Target;
    if (!wants_sockets()) {
        return false;
    }
    const bool local = socket.protocol == SocketProtocol::Unix;
    const bool udp = socket.protocol == SocketProtocol::Udp4 || socket.protocol == SocketProtocol::Udp6;
    // A bound UDP socket without a peer receives from everyone.
    if (query_.listening && socket.state != "LISTEN" && !(udp && socket.state == "UNCONNECTED")) {
        return false;
    }
    switch (query_.target) {
    case Everything: return true;
    case Path:       return local && path(socket.local_endpoint);
    case LocalPort:  return !local && endpoint_port(socket.local_endpoint) == query_.port;
    case RemotePort: return !local && endpoint_port(socket.remote_endpoint) == query_.port;
    case Text:
        return contains_ignoring_case(socket.local_endpoint, query_.text) ||
               contains_ignoring_case(socket.remote_endpoint, query_.text);
    }
    return false;
}

ResourceUse socket_use(const ProcessSocketEntry& socket) {
    ResourceUse use{.kind = UseKind::Socket,
                    .target = socket.local_endpoint,
                    .remote = socket.protocol == SocketProtocol::Unix ? std::string{}
                                                                      : socket.remote_endpoint,
                    .state = socket.state,
                    .handle = socket.fd};
    std::ranges::transform(to_string(socket.protocol), std::back_inserter(use.type), lower);
    return use;
}

std::string access_text(bool read, bool write) {
    return read && write ? "read+write" : read ? "read" : write ? "write" : "";
}

void sort_uses(std::vector<ResourceUse>& rows) {
    std::ranges::sort(rows, {}, [](const ResourceUse& row) {
        return std::tuple(row.state != "LISTEN", std::to_underlying(row.holder),
                          std::string_view{row.process}, row.pid, std::to_underlying(row.kind),
                          std::string_view{row.target}, std::string_view{row.remote},
                          std::string_view{row.type}, row.handle.value_or(0));
    });
}

std::vector<std::string> parse_linux_mapped_files(std::string_view maps) {
    std::vector<std::string> out;
    std::unordered_set<std::string_view> seen;
    while (!maps.empty()) {
        const auto end = maps.find('\n');
        const auto line = maps.substr(0, end);
        maps.remove_prefix(end == std::string_view::npos ? maps.size() : end + 1);
        // The range, access, offset, device and inode before the path hold no slash.
        const auto slash = line.find('/');
        if (slash == std::string_view::npos) {
            continue;
        }
        const auto path = line.substr(slash);
        if (seen.insert(path).second) {
            out.emplace_back(path);
        }
    }
    return out;
}

bool is_linux_kernel_thread(std::string_view stat) noexcept {
    constexpr std::uint64_t kKernelThread = 0x00200000;  // PF_KTHREAD in the kernel sources.
    const auto name_end = stat.rfind(')');
    if (name_end == std::string_view::npos) {
        return false;
    }
    stat.remove_prefix(name_end + 1);
    // State, parent, group, session, terminal and its group come before the flags.
    for (int field = 0; field <= 6; ++field) {
        stat.remove_prefix(std::min(stat.find_first_not_of(' '), stat.size()));
        if (field < 6) {
            stat.remove_prefix(std::min(stat.find(' '), stat.size()));
        }
    }
    std::uint64_t flags = 0;
    const auto [end, error] = std::from_chars(stat.data(), stat.data() + stat.size(), flags);
    return error == std::errc{} && (flags & kKernelThread) != 0;
}

}  // namespace peelf
