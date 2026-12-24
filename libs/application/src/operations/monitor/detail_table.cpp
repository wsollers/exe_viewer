#include <peelf/application/operations/monitor/detail_table.hpp>

#include <peelf/application/operations/monitor/problem.hpp>
#include <peelf/storage/paths.hpp>

#include <algorithm>
#include <array>
#include <format>
#include <optional>
#include <utility>

namespace viewer::monitor {
namespace {

constexpr std::string_view kUnknown = "unknown";

[[nodiscard]] std::string text(std::string_view value) {
    return std::string{value.empty() ? kUnknown : value};
}
[[nodiscard]] std::string number(const std::optional<std::uint64_t>& value) {
    return value ? std::to_string(*value) : std::string{kUnknown};
}
[[nodiscard]] std::string address(const std::optional<std::uint64_t>& value) {
    return value ? std::format("0x{:x}", *value) : std::string{kUnknown};
}

void fill(DetailTable& out, const peelf::ProcessInfo& info) {
    out.columns = {"field", "value"};
    out.rows = {
        {"pid", std::to_string(info.pid)},
        // The parent and the name come from the same entry of the process table.
        {"parent_pid", info.name.empty() && info.parent_pid == 0 ? std::string{kUnknown}
                                                                 : std::to_string(info.parent_pid)},
        {"name", text(info.name)},
        {"executable", text(peelf::storage::path_label(info.executable_path).text)},
        {"command_line", text(info.command_line)},
        {"working_directory", text(peelf::storage::path_label(info.working_directory).text)},
        {"user", text(info.user)},
        {"integrity", text(info.integrity_level)},
        {"architecture", std::string{peelf::to_string(info.architecture)}},
        {"access", std::string{peelf::to_string(info.access)}},
    };
}

void fill(DetailTable& out, const std::string& command_line) {
    out.columns = {"field", "value"};
    out.rows = {{"command_line", text(command_line)}};
}

void fill(DetailTable& out, const std::vector<peelf::ThreadInfo>& threads) {
    out.columns = {"tid",           "name",         "state",       "user_time_ns",
                   "kernel_time_ns", "start_address", "waiting_for"};
    for (const auto& thread : threads) {
        out.rows.push_back({std::to_string(thread.tid), text(thread.name),
                            std::string{peelf::to_string(thread.state)},
                            number(thread.user_time_ns), number(thread.kernel_time_ns),
                            address(thread.start_address), text(thread.wait_channel)});
    }
}

void fill(DetailTable& out, const peelf::ProcessMemorySummary& memory) {
    out.columns = {"field", "bytes"};
    out.rows = {
        {"virtual", std::to_string(memory.total_virtual_bytes)},
        {"reserved_only", std::to_string(memory.reserved_only_bytes)},
        {"committed", std::to_string(memory.committed_bytes)},
        {"resident", number(memory.rss_bytes)},
        {"proportional", number(memory.pss_bytes)},
        {"private_commit", number(memory.private_commit_bytes)},
        {"private_resident", number(memory.private_resident_bytes)},
        {"shareable_resident", number(memory.shareable_resident_bytes)},
        {"private_clean", number(memory.private_clean_bytes)},
        {"private_dirty", number(memory.private_dirty_bytes)},
        {"shared_clean", number(memory.shared_clean_bytes)},
        {"shared_dirty", number(memory.shared_dirty_bytes)},
        {"swapped", number(memory.swap_bytes)},
        {"locked", number(memory.locked_bytes)},
    };
}

void fill(DetailTable& out, const std::vector<peelf::MemoryRegion>& regions) {
    out.columns = {"start", "end", "access", "kind", "resident_bytes", "path"};
    for (const auto& region : regions) {
        out.rows.push_back({address(region.start_address), address(region.end_address),
                            peelf::format_protection(region.protection),
                            std::string{peelf::to_string(region.kind)},
                            number(region.usage.rss_bytes), region.pathname});
    }
}

void fill(DetailTable& out, const std::vector<peelf::ProcessHandleEntry>& objects) {
    out.columns = {"handle", "type", "target", "access"};
    for (const auto& object : objects) {
        out.rows.push_back({std::to_string(object.handle_or_fd),
                            object.type_name.empty() ? std::string{peelf::to_string(object.kind)}
                                                     : object.type_name,
                            text(object.target), text(object.access_or_flags)});
    }
}

void fill(DetailTable& out, const std::vector<peelf::ProcessSocketEntry>& sockets) {
    out.columns = {"protocol", "local", "remote", "state"};
    for (const auto& socket : sockets) {
        out.rows.push_back({std::string{peelf::to_string(socket.protocol)},
                            text(socket.local_endpoint), text(socket.remote_endpoint),
                            text(socket.state)});
    }
}

void fill(DetailTable& out, const std::vector<peelf::ModuleInfo>& modules) {
    out.columns = {"name", "base", "size", "path"};
    for (const auto& module : modules) {
        out.rows.push_back({text(module.name), address(module.base_address),
                            std::to_string(module.size), text(peelf::storage::path_label(module.path).text)});
    }
}

} // namespace

DetailTable make_detail_table(const peelf::Result<peelf::ProcessDetail>& detail) {
    DetailTable out;
    if (!detail) {
        out.status = peelf::SubsystemStatus::unavailable("process", problem_text(detail.error()));
        return out;
    }
    out.status = detail->status;
    if (out.status.has_data()) {
        std::visit([&](const auto& data) { fill(out, data); }, detail->data);
    }
    return out;
}

std::string missing_text(const DetailTable& table) {
    if (table.status.ok()) {
        return {};
    }
    const auto what = table.status.has_data() ? "Only a part could be read" : "Not available";
    return table.status.detail.empty()
               ? std::string{what}
               : std::format("{}: {}", what, peelf::monitoring::printable(table.status.detail));
}

peelf::Result<peelf::DetailKind> parse_detail_kind(std::string_view name) {
    using enum peelf::DetailKind;
    std::string known;
    for (const auto kind :
         {Descriptor, Threads, MemoryTotals, Regions, Objects, Endpoints, Modules}) {
        if (peelf::to_string(kind) == name) {
            return kind;
        }
        known += (known.empty() ? "" : ", ") + std::string{peelf::to_string(kind)};
    }
    return peelf::make_error(std::format("There is no detail \"{}\". Use one of: {}.",
                                         peelf::monitoring::printable(name), known));
}

} // namespace viewer::monitor
