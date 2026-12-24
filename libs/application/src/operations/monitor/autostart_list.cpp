#include <peelf/application/operations/monitor/autostart_list.hpp>

#include <peelf/application/operations/monitor/problem.hpp>
#include <peelf/monitoring/query.hpp>

#include <algorithm>
#include <format>
#include <ostream>
#include <ranges>
#include <utility>

namespace viewer::monitor {
namespace {

using peelf::AutostartEntry;
using peelf::AutostartKind;
using peelf::ProgramTrust;
using File = AutostartEntry::File;

[[nodiscard]] std::string_view file_text(File file) {
    switch (file) {
    case File::Found:
        return "found";
    case File::Missing:
        return "missing";
    case File::Remote:
        return "other machine";
    case File::Unknown:
        break;
    }
    return "unknown";
}

[[nodiscard]] std::string program_text(const AutostartEntry& entry) {
    if (entry.program.empty()) {
        return entry.command;
    }
    if (entry.launcher) {
        return entry.command; // What the shell runs says more than which shell it is.
    }
    return entry.file == File::Missing ? entry.program + " (missing)" : entry.program;
}

} // namespace

peelf::Result<std::uint32_t> parse_autostart_kinds(std::string_view text) {
    std::uint32_t mask = 0;
    for (const auto part : text | std::views::split(',')) {
        const std::string_view name{part.begin(), part.end()};
        std::string known;
        bool found = false;
        for (std::size_t i = 0; i < peelf::kAutostartKinds; ++i) {
            const auto kind = static_cast<AutostartKind>(i);
            if (peelf::to_string(kind) == name) {
                mask |= peelf::autostart_mask({kind});
                found = true;
            }
            known += (i == 0 ? "" : ", ") + std::string{peelf::to_string(kind)};
        }
        if (!found) {
            return peelf::make_error(std::format("There is no kind \"{}\". Use some of: {}.",
                                                 peelf::monitoring::printable(name), known));
        }
    }
    return mask;
}

DetailTable make_autostart_table(std::span<const AutostartEntry> rows, bool compact) {
    DetailTable table;
    if (compact) {
        table.columns = {"kind", "name", "when", "state", "origin", "publisher", "program"};
    } else {
        table.columns = {"kind",    "name",     "title",     "when",        "state",
                         "account", "origin",   "publisher", "from_system", "program",
                         "file",    "launcher", "command",   "location"};
    }
    const auto yes = [](bool value) { return std::string{value ? "yes" : "no"}; };
    for (const auto& row : rows) {
        const std::string kind{peelf::to_string(row.kind)};
        const std::string state{row.enabled ? "on" : "off"};
        const std::string origin{peelf::to_string(row.trust)};
        if (compact) {
            table.rows.push_back(
                {kind, row.name, row.when, state, origin, row.publisher, program_text(row)});
        } else {
            table.rows.push_back({kind, row.name, row.title, row.when, state, row.account, origin,
                                  row.publisher, yes(row.from_system), row.program,
                                  std::string{file_text(row.file)}, yes(row.launcher), row.command,
                                  row.location});
        }
    }
    return table;
}

std::string autostart_summary(std::span<const AutostartEntry> rows) {
    auto out = std::format("{} {}", rows.size(), rows.size() == 1 ? "entry" : "entries");
    const auto add = [&](auto test, std::string_view what) {
        if (const auto count = std::ranges::count_if(rows, test); count > 0) {
            out += std::format(", {} {}", count, what);
        }
    };
    add([](const auto& row) { return !row.enabled; }, "switched off");
    add([](const auto& row) { return row.trust == ProgramTrust::Unsigned; }, "without a signature");
    add([](const auto& row) { return row.trust == ProgramTrust::Unpackaged; }, "from no package");
    add(
        [](const auto& row) {
            return row.trust == ProgramTrust::Invalid || row.trust == ProgramTrust::Untrusted;
        },
        "with a bad or untrusted signature");
    add([](const auto& row) { return row.file == File::Missing; }, "with a missing file");
    return out;
}

std::string autostart_gaps(const peelf::Autostarts& list) {
    std::string out;
    const auto add = [&](std::string_view sentence) {
        out += out.empty() ? "" : " ";
        out += sentence;
    };
    for (const auto& gap : list.gaps) {
        add(gap);
    }
#ifndef _WIN32
    if (!list.gaps.empty() && !list.administrator) {
        add("Run as root for a full answer.");
    }
#endif
    if (list.timed_out) {
        add("The time limit was reached before everything was checked.");
    }
    if (list.rows_capped) {
        add("There are more entries than the limit.");
    }
    return out;
}

bool can_open(const AutostartEntry& entry) noexcept {
    return entry.file == File::Found && !entry.program.empty();
}

Outcome run_autostart(peelf::IFrameSource& source, const peelf::AutostartQuery& query,
                      peelf::monitoring::OutputFormat format, std::ostream& out,
                      std::ostream& diagnostics, std::stop_token stop) {
    const auto list = source.autostarts(query, stop);
    if (stop.stop_requested()) {
        return Outcome::Cancelled;
    }
    if (!list) {
        diagnostics << "Error: " << problem_text(list.error()) << '\n';
        return Outcome::Failed;
    }
    const bool text = format == peelf::monitoring::OutputFormat::Text;
    const auto table = make_autostart_table(list->rows, text);
    if (!text || !table.rows.empty()) {
        out << peelf::monitoring::format_table(table.columns, table.rows, format);
    }
    out << std::flush;
    if (!out) {
        diagnostics << "Error: The output could not be written\n";
        return Outcome::Failed;
    }
    diagnostics << autostart_summary(list->rows) << ".\n";
    if (const auto gaps = autostart_gaps(*list); !gaps.empty()) {
        diagnostics << "Warning: " << gaps << '\n';
        return Outcome::Partial;
    }
    return Outcome::Complete;
}

} // namespace viewer::monitor
