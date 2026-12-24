#include <peelf/application/operations/monitor/resource_search.hpp>

#include <peelf/application/operations/monitor/problem.hpp>
#include <peelf/monitoring/query.hpp>
#include <peelf/storage/paths.hpp>

#include <algorithm>
#include <charconv>
#include <filesystem>
#include <format>
#include <ostream>
#include <ranges>
#include <utility>

namespace viewer::monitor {
namespace {

using peelf::make_error;
using peelf::ResourceQuery;
using peelf::ResourceUse;
using peelf::ResourceUses;
using peelf::Result;
using peelf::UseKind;

[[nodiscard]] std::string pid_text(const ResourceUse& use) {
    switch (use.holder) {
    case ResourceUse::Holder::Known:  return std::to_string(use.pid);
    case ResourceUse::Holder::Hidden: return "unknown";
    case ResourceUse::Holder::None:   return "none";
    }
    return {};
}

[[nodiscard]] std::string_view trim(std::string_view text) {
    const auto begin = std::min(text.find_first_not_of(" \t"), text.size());
    text.remove_prefix(begin);
    return text.substr(0, text.find_last_not_of(" \t") + 1);
}

} // namespace

Result<std::uint16_t> parse_port(std::string_view text) {
    std::uint16_t port = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), port);
    if (error != std::errc{} || end != text.data() + text.size() || port == 0) {
        return make_error("A port must be a number from 1 to 65535");
    }
    return port;
}

Result<std::uint32_t> parse_use_kinds(std::string_view text) {
    std::uint32_t mask = 0;
    for (const auto part : text | std::views::split(',')) {
        const std::string_view name{part.begin(), part.end()};
        std::string known;
        bool found = false;
        for (std::size_t i = 0; i < peelf::kUseKinds; ++i) {
            const auto kind = static_cast<UseKind>(i);
            if (peelf::to_string(kind) == name) {
                mask |= peelf::use_mask({kind});
                found = true;
            }
            known += (i == 0 ? "" : ", ") + std::string{peelf::to_string(kind)};
        }
        if (!found) {
            return make_error(std::format("There is no kind \"{}\". Use some of: {}.",
                                          peelf::monitoring::printable(name), known));
        }
    }
    return mask;
}

Result<ResourceQuery> parse_resource_target(std::string_view text) {
    using enum ResourceQuery::Target;
    text = trim(text);
    ResourceQuery query;
    const auto port = [&](ResourceQuery::Target target,
                          std::string_view digits) -> Result<ResourceQuery> {
        const auto number = parse_port(digits);
        if (!number) {
            return std::unexpected(number.error());
        }
        query.target = target;
        query.port = *number;
        return query;
    };
    constexpr std::string_view kRemote = "remote:";
    constexpr std::string_view kDigits = "0123456789";
    if (text.empty()) {
        return make_error("Say which file, folder, port or text to look for");
    }
    if (text == "listening") {
        query.listening = true;
        return query;
    }
    if (text.starts_with(kRemote)) {
        return port(RemotePort, text.substr(kRemote.size()));
    }
    if (text.starts_with(':') && text.find_first_not_of(kDigits, 1) == std::string_view::npos) {
        return port(LocalPort, text.substr(1));
    }
    if (text.find_first_not_of(kDigits) == std::string_view::npos) {
        return port(LocalPort, text);
    }
    std::error_code ignored;
    const bool path = text.find_first_of("/\\") != std::string_view::npos ||
                      std::filesystem::exists(peelf::storage::selected_path(text), ignored);
    query.target = path ? Path : Text;
    query.text = std::string{text};
    return query;
}

DetailTable make_use_table(const ResourceUses& uses, bool compact) {
    DetailTable table;
    table.columns = {"pid",   "process", "owner",  "service", "kind",
                     "target", "remote", "state", "access",  "handle"};
    table.status = uses.complete()
                       ? peelf::SubsystemStatus::available("process")
                       : peelf::SubsystemStatus::partial("process", gap_text(uses));
    for (const auto& use : uses.rows) {
        table.rows.push_back({pid_text(use), use.process, use.owner, use.service,
                              use.type.empty() ? std::string{peelf::to_string(use.kind)} : use.type,
                              compact && use.target.empty() ? "(no name)" : use.target, use.remote, use.state, use.access,
                              use.handle ? std::format("{}", *use.handle) : std::string{}});
    }
    if (compact) {
        for (std::size_t i = table.columns.size(); i-- > 0;) {
            if (std::ranges::all_of(table.rows, [i](const auto& row) { return row[i].empty(); })) {
                const auto at = static_cast<std::ptrdiff_t>(i);
                table.columns.erase(table.columns.begin() + at);
                for (auto& row : table.rows) {
                    row.erase(row.begin() + at);
                }
            }
        }
    }
    return table;
}

std::string found_text(const ResourceUses& uses) {
    if (uses.rows.empty()) {
        return uses.path_missing ? "Nothing uses it, and no file or folder has this path"
                                 : "Nothing uses it";
    }
    std::vector<peelf::ProcessId> pids;
    for (const auto& use : uses.rows) {
        if (use.holder == ResourceUse::Holder::Known) {
            pids.push_back(use.pid);
        }
    }
    std::ranges::sort(pids);
    const auto repeated = std::ranges::unique(pids);
    pids.erase(repeated.begin(), repeated.end());
    return std::format("{} {} in {} {}{}", uses.rows.size(), uses.rows.size() == 1 ? "use" : "uses",
                       pids.size(), pids.size() == 1 ? "process" : "processes",
                       uses.path_missing ? ". No file or folder has this path now" : "");
}

std::string gap_text(const ResourceUses& uses) {
#ifdef _WIN32
    constexpr std::string_view kAdministrator = "Run as administrator";
#else
    constexpr std::string_view kAdministrator = "Run as root";
#endif
    std::string out;
    const auto add = [&](std::string sentence) {
        out += out.empty() ? "" : " ";
        out += sentence;
    };
    if (uses.unreadable > 0) {
        const bool one = uses.unreadable == 1;
        add(std::format("{} {} could not be read completely and may use it too.", uses.unreadable,
                        one ? "process" : "processes"));
        if (!uses.administrator) {
            add(std::format("{} to include {}.", kAdministrator, one ? "it" : "them"));
        }
    }
    if (uses.skipped > 0) {
        add(std::format("The system did not name {} {} in time.", uses.skipped,
                        uses.skipped == 1 ? "handle" : "handles"));
    }
    if (uses.timed_out) {
        add("The time limit was reached before everything was searched.");
    }
    if (uses.rows_capped) {
        add("There are more results than the limit.");
    }
    if (uses.source_failed) {
        add("A table of the system could not be read.");
    }
    return out;
}

Outcome run_find_uses(peelf::IFrameSource& source, const ResourceQuery& query,
                      peelf::monitoring::OutputFormat format, std::ostream& out,
                      std::ostream& diagnostics, std::stop_token stop) {
    const auto uses = source.find_uses(query, stop);
    if (stop.stop_requested()) {
        return Outcome::Cancelled;
    }
    if (!uses) {
        diagnostics << "Error: " << problem_text(uses.error()) << '\n';
        return Outcome::Failed;
    }
    const bool text = format == peelf::monitoring::OutputFormat::Text;
    const auto table = make_use_table(*uses, text);
    if (!text || !table.rows.empty()) {
        out << peelf::monitoring::format_table(table.columns, table.rows, format);
    }
    out << std::flush;
    if (!out) {
        diagnostics << "Error: The output could not be written\n";
        return Outcome::Failed;
    }
    diagnostics << found_text(*uses) << ".\n";
    if (const auto gap = gap_text(*uses); !gap.empty()) {
        diagnostics << "Warning: " << gap << '\n';
        return Outcome::Partial;
    }
    return Outcome::Complete;
}

BackgroundSearch::BackgroundSearch(std::shared_ptr<peelf::IFrameSource> source)
    : source_(std::move(source)) {}
BackgroundSearch::~BackgroundSearch() { cancel(); }

void BackgroundSearch::cancel() {
    stop_.request_stop();
    if (pending_.valid()) {
        pending_.wait();
        pending_ = {};
    }
}

void BackgroundSearch::clear() {
    cancel();
    result_.reset();
}

void BackgroundSearch::start(Result<ResourceQuery> query) {
    clear();
    if (!query) {
        result_ = std::unexpected(std::move(query.error()));
        return;
    }
    stop_ = {};
    pending_ = std::async(std::launch::async,
                          [source = source_, query = *std::move(query), stop = stop_.get_token()] {
                              return source->find_uses(query, stop);
                          });
}

bool BackgroundSearch::poll() {
    if (!pending_.valid() ||
        pending_.wait_for(std::chrono::seconds{0}) != std::future_status::ready) {
        return false;
    }
    result_ = pending_.get();
    return true;
}

} // namespace viewer::monitor
