#include <peelf/cli/monitor_cli.hpp>

#include <peelf/application/operations/monitor/autostart_list.hpp>
#include <peelf/application/operations/monitor/catalog.hpp>
#include <peelf/application/operations/monitor/detail_table.hpp>
#include <peelf/application/operations/monitor/problem.hpp>
#include <peelf/application/operations/monitor/resource_search.hpp>
#include <peelf/application/operations/monitor/run.hpp>
#include <peelf/lua/scripting.hpp>
#include <peelf/runtime/processes/common/resource_match.hpp>
#include <peelf/storage/paths.hpp>
#include <peelf/tui/monitor_tui.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <format>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <map>
#include <memory>
#include <ranges>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <fcntl.h>
#include <io.h>
#include <windows.h>
#endif

namespace viewer {
namespace {

using monitor::Outcome;
using peelf::Result;
using peelf::make_error;
namespace mon = peelf::monitoring;

constexpr std::string_view kHelp =
    R"(Usage:
  peelf_viewer ps [query]                     List processes once
  peelf_viewer top [query] [range]            Repeat the list at every interval
  peelf_viewer monitor [--layout NAME|FILE]   Dashboard in this terminal
  peelf_viewer monitor --format F [query] [range]
  peelf_viewer monitor --summary FIELDS [--pid N] [range]
  peelf_viewer monitor --details KIND --pid N
  peelf_viewer monitor --record FILE [--overwrite] [--include-owners] [range]
  peelf_viewer monitor --stream [--include-owners] [range]
  peelf_viewer monitor --script FILE.lua [--duration 60s]
  peelf_viewer who TARGET [search]            Who is using a file, folder or port
  peelf_viewer autostart [TEXT] [list]        What starts by itself

Query:
  --fields A,B            Columns (unknown names list the available ones)
  --where 'cpu_percent>5' Condition, repeatable. Also name~text, owner=1000, rss_bytes?
  --sort rss_bytes:desc   Order, repeatable
  --group owner           One row for each value of a field
  --limit N               At most N rows
  --tree                  Order as a family tree
  --scope process|host|core|device|filesystem|interface
  --format text|csv|json|ndjson

Search:
  TARGET                  A path, :PORT, remote:PORT, listening, or part of a name or address
  --file P, --port N, --remote-port N, --text T, --listening
                          The same, for a target that would be read as something else
  --pid N                 Only this process. Without a target it lists all that the process uses.
  --kind A,B              file, folder, mapped, program, cwd, root, device, pipe, socket,
                          registry or object
  --limit N, --format F   As for a query

List:
  TEXT, --text T          Only entries with this in their name, program, command or publisher
  --kind A,B              startup, service, driver, task, library or system
  --third-party           Leave out what is proven to come with the system
  --no-signatures         Faster, without checking where the programs come from
  --limit N, --format F   As for a query. All formats but text have every column.

Range:
  --interval 1s           Time between samples (ms, s, m or h)
  --count N, --duration 90s
  --from 35s, --to 48s    Part of a recording, counted from its first sample

Source (this machine unless one is given):
  --replay FILE           A recording. This machine is never read.
  --connect -             A stream on standard input, for example
                          ssh HOST peelf_viewer monitor --stream | peelf_viewer monitor --connect -

Exit codes: 0 complete, 2 invalid request, 3 partial, 4 failed, 130 cancelled.
)";

struct OptionInfo {
    std::string_view name;
    bool has_value;
};
constexpr auto kOptions = std::to_array<OptionInfo>({
    {"--fields", true},
    {"--where", true},
    {"--sort", true},
    {"--group", true},
    {"--limit", true},
    {"--tree", false},
    {"--scope", true},
    {"--format", true},
    {"--interval", true},
    {"--count", true},
    {"--duration", true},
    {"--from", true},
    {"--to", true},
    {"--replay", true},
    {"--connect", true},
    {"--tui", false},
    {"--layout", true},
    {"--record", true},
    {"--stream", false},
    {"--summary", true},
    {"--details", true},
    {"--pid", true},
    {"--script", true},
    {"--overwrite", false},
    {"--include-owners", false},
    {"--file", true},
    {"--port", true},
    {"--remote-port", true},
    {"--text", true},
    {"--kind", true},
    {"--listening", false},
    {"--third-party", false},
    {"--no-signatures", false},
});

using Names = std::vector<std::string_view>;
const Names kQueryOptions{"--fields", "--where", "--sort",  "--group",
                          "--limit",  "--tree",  "--scope", "--format"};
const Names kSourceOptions{"--replay", "--connect"};
const Names kRangeOptions{"--interval", "--count", "--duration", "--from", "--to"};

/// The options of one call. Reading one marks nothing: `only` states what a mode accepts.
class Arguments {
public:
    [[nodiscard]] static Result<Arguments> parse(std::span<const std::string_view> args) {
        Arguments out;
        for (std::size_t i = 0; i < args.size(); ++i) {
            const auto equals = args[i].find('=');
            const auto name = args[i].substr(0, equals);
            const auto option = std::ranges::find(kOptions, name, &OptionInfo::name);
            if (option == kOptions.end()) {
                return make_error(std::format("Unknown option {}", mon::printable(name)));
            }
            const bool inline_value = equals != std::string_view::npos;
            if (inline_value && !option->has_value) {
                return make_error(std::format("{} does not take a value", name));
            }
            std::string_view value;
            if (inline_value) {
                value = args[i].substr(equals + 1);
            } else if (option->has_value && ++i < args.size()) {
                value = args[i];
            }
            if (option->has_value && value.empty()) {
                return make_error(std::format("{} needs a value", name));
            }
            auto& values = out.values_[option->name];
            if (!values.empty() && name != "--where" && name != "--sort") {
                return make_error(std::format("{} was given twice", name));
            }
            values.push_back(value);
        }
        return out;
    }

    [[nodiscard]] bool has(std::string_view name) const { return values_.contains(name); }
    [[nodiscard]] std::string_view get(std::string_view name) const {
        const auto it = values_.find(name);
        return it == values_.end() ? std::string_view{} : it->second.front();
    }
    [[nodiscard]] std::span<const std::string_view> all(std::string_view name) const {
        const auto it = values_.find(name);
        return it == values_.end() ? std::span<const std::string_view>{} : it->second;
    }
    [[nodiscard]] Result<void> only(std::initializer_list<Names> groups) const {
        for (const auto& [name, values] : values_) {
            if (std::ranges::none_of(groups, [&](const Names& group) {
                    return std::ranges::contains(group, name);
                })) {
                return make_error(std::format("{} does not apply here", name));
            }
        }
        return {};
    }

private:
    std::map<std::string_view, std::vector<std::string_view>> values_{};
};

[[nodiscard]] Result<std::uint64_t> parse_count(std::string_view name, std::string_view text) {
    std::uint64_t value = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (error != std::errc{} || end != text.data() + text.size() || value == 0) {
        return make_error(std::format("{} needs a positive whole number", name));
    }
    return value;
}

[[nodiscard]] std::vector<std::string> split(std::string_view text) {
    std::vector<std::string> out;
    for (const auto part : text | std::views::split(',')) {
        out.emplace_back(part.begin(), part.end());
    }
    return out;
}

[[nodiscard]] Result<monitor::QueryOutput> parse_query(const Arguments& args) {
    monitor::QueryOutput out;
    if (args.has("--scope")) {
        const auto scope = mon::parse_scope(args.get("--scope"));
        if (!scope) {
            return std::unexpected(scope.error());
        }
        out.query.scope = *scope;
    }
    if (args.has("--fields")) {
        out.query.fields = split(args.get("--fields"));
    }
    for (const auto text : args.all("--where")) {
        auto predicate = mon::parse_predicate(text);
        if (!predicate) {
            return std::unexpected(std::move(predicate.error()));
        }
        out.query.where.push_back(std::move(*predicate));
    }
    for (const auto text : args.all("--sort")) {
        auto key = mon::parse_sort(text);
        if (!key) {
            return std::unexpected(std::move(key.error()));
        }
        out.query.sort.push_back(std::move(*key));
    }
    if (args.has("--group")) {
        out.query.group_by = std::string{args.get("--group")};
    }
    if (args.has("--limit")) {
        const auto limit = parse_count("--limit", args.get("--limit"));
        if (!limit) {
            return std::unexpected(limit.error());
        }
        out.query.limit = static_cast<std::size_t>(*limit);
    }
    out.query.tree = args.has("--tree");
    if (args.has("--format")) {
        const auto format = mon::parse_output_format(args.get("--format"));
        if (!format) {
            return std::unexpected(format.error());
        }
        out.format = *format;
    }
    if (const auto valid = mon::validate(out.query); !valid) {
        return std::unexpected(valid.error());
    }
    return out;
}

[[nodiscard]] Result<monitor::Range> parse_range(const Arguments& args) {
    monitor::Range range;
    const auto time = [&](std::string_view name, auto& target) -> Result<void> {
        if (args.has(name)) {
            const auto value = monitor::parse_duration(args.get(name));
            if (!value) {
                return make_error(std::format("{}: {}", name, value.error().message));
            }
            target = *value;
        }
        return {};
    };
    for (const auto& result : {time("--interval", range.interval), time("--duration", range.duration),
                               time("--from", range.from), time("--to", range.to)}) {
        if (!result) {
            return std::unexpected(result.error());
        }
    }
    if (range.interval == std::chrono::nanoseconds{0}) {
        return make_error("--interval must be longer than zero");
    }
    if (range.to && *range.to <= range.from) {
        return make_error("--to must come after --from");
    }
    if (args.has("--count")) {
        const auto count = parse_count("--count", args.get("--count"));
        if (!count) {
            return std::unexpected(count.error());
        }
        range.count = *count;
    }
    return range;
}

[[nodiscard]] Result<monitor::SourceChoice> parse_source(const Arguments& args, bool dashboard) {
    if (args.has("--replay") && args.has("--connect")) {
        return make_error("Choose either --replay or --connect");
    }
    if (args.has("--connect")) {
        if (args.get("--connect") != "-") {
            return make_error("--connect only accepts -, which reads a stream from standard input");
        }
        return monitor::StandardInputSource{};
    }
    if (args.has("--replay")) {
        using Pace = mon::ReplaySource::Pace;
        return monitor::RecordedSource{.path = peelf::storage::argument_path(args.get("--replay")),
                                       .pace = dashboard ? Pace::Recorded : Pace::Immediate};
    }
    return monitor::LocalSource{};
}

[[nodiscard]] Result<std::string> read_script(const std::filesystem::path& path) {
    std::ifstream in{path, std::ios::binary};
    std::string text{std::istreambuf_iterator<char>{in}, {}};
    if (!in || text.empty()) {
        return make_error("The script could not be read or is empty");
    }
    return text;
}

[[nodiscard]] Result<monitor::Layout> parse_layout(const Arguments& args) {
    if (!args.has("--layout")) {
        return monitor::built_in_layouts().front();
    }
    const auto name = args.get("--layout");
    auto layout = monitor::find_layout(name);
    if (layout) {
        return layout;
    }
    std::error_code ignored;
    const auto path = peelf::storage::argument_path(name);
    return std::filesystem::is_regular_file(path, ignored) ? monitor::load_layout(path) : layout;
}

/// One parsed command, ready to run against its source.
struct Command {
    monitor::SourceChoice source{};
    std::function<Outcome(const std::shared_ptr<peelf::IFrameSource>&, std::ostream&,
                                    std::ostream&, std::stop_token)>
        run{};
};

[[nodiscard]] Outcome run_script(peelf::IFrameSource& source, const std::string& text,
                                 const std::string& name, std::chrono::nanoseconds time,
                                 std::ostream& out, std::ostream& diagnostics,
                                 std::stop_token stop) {
    peelf::ScriptContext context{.allow_mutations = false, .is_read_only = true,
                                 .monitor = &source};
    const peelf::ScriptLimits limits{
        .max_memory_bytes = 64u << 20u,
        .max_instructions = 100'000'000u,
        .wall_clock_timeout = std::chrono::duration_cast<std::chrono::milliseconds>(time),
        .max_output_bytes = 16u << 20u};
    const auto result = peelf::execute_lua_script(text, context, limits, std::move(stop), name);
    out << result.output << std::flush;
    if (!result.ok) {
        diagnostics << "Error: " << mon::printable(result.error_message) << '\n';
        return result.error_kind == peelf::ScriptErrorKind::Cancelled ? Outcome::Cancelled
                                                                      : Outcome::Failed;
    }
    if (!out) {
        diagnostics << "Error: The output could not be written\n";
        return Outcome::Failed;
    }
    return result.output_truncated ? Outcome::Partial : Outcome::Complete;
}

[[nodiscard]] Result<Command> parse_ps(const Arguments& args) {
    const auto allowed = args.only({kQueryOptions, kSourceOptions, {"--interval"}});
    const auto output = parse_query(args);
    const auto range = parse_range(args);
    const auto source = parse_source(args, false);
    if (!allowed || !output || !range || !source) {
        return std::unexpected(!allowed  ? allowed.error()
                               : !output ? output.error()
                               : !range  ? range.error()
                                         : source.error());
    }
    return Command{*source, [output = *output, range = *range](const auto& frames, auto& out,
                                                               auto& diagnostics, auto stop) {
                       return monitor::run_snapshot(*frames, output, range, out, diagnostics, stop);
                   }};
}

[[nodiscard]] Result<Command> parse_series(const Arguments& args, bool ranked) {
    const auto allowed = args.only({kQueryOptions, kSourceOptions, kRangeOptions});
    auto output = parse_query(args);
    const auto range = parse_range(args);
    const auto source = parse_source(args, false);
    if (!allowed || !output || !range || !source) {
        return std::unexpected(!allowed  ? allowed.error()
                               : !output ? output.error()
                               : !range  ? range.error()
                                         : source.error());
    }
    auto& query = output->query;
    if (ranked && query.scope == mon::FieldScope::Process) {
        if (query.sort.empty() && !query.tree) {
            query.sort.push_back({.field = "cpu_percent", .descending = true});
        }
        if (!args.has("--limit") && output->format == mon::OutputFormat::Text) {
            query.limit = 20;
        }
    }
    return Command{*source, [output = *output, range = *range](const auto& frames, auto& out,
                                                               auto& diagnostics, auto stop) {
                       return monitor::run_series(*frames, output, range, out, diagnostics, stop);
                   }};
}

[[nodiscard]] Result<Command> parse_monitor(const Arguments& args) {
    constexpr std::array<std::string_view, 6> kModes{"--tui",     "--record",  "--stream",
                                                     "--summary", "--details", "--script"};
    const auto chosen =
        std::ranges::count_if(kModes, [&](std::string_view mode) { return args.has(mode); });
    if (chosen > 1) {
        return make_error(
            "Choose one of --tui, --record, --stream, --summary, --details and --script");
    }
    if (chosen == 0 && args.has("--format")) {
        return parse_series(args, false);
    }
    const bool dashboard = chosen == 0 || args.has("--tui");
    auto range = parse_range(args);
    auto source = parse_source(args, dashboard);
    auto format = args.has("--format") ? mon::parse_output_format(args.get("--format"))
                                       : Result<mon::OutputFormat>{mon::OutputFormat::Text};
    std::optional<peelf::ProcessId> pid;
    if (args.has("--pid")) {
        const auto value = parse_count("--pid", args.get("--pid"));
        if (!value || !std::in_range<peelf::ProcessId>(*value)) {
            return make_error("--pid needs a process number");
        }
        pid = static_cast<peelf::ProcessId>(*value);
    }
    if (!range || !source || !format) {
        return std::unexpected(!range    ? range.error()
                               : !source ? source.error()
                                         : format.error());
    }

    Command command{.source = *source};
    Result<void> allowed{};
    if (args.has("--record")) {
        allowed = args.only({kSourceOptions, kRangeOptions,
                             {"--record", "--overwrite", "--include-owners"}});
        monitor::RecordTarget target{.path = peelf::storage::argument_path(args.get("--record")),
                                     .overwrite = args.has("--overwrite")};
        target.options.include_owners = args.has("--include-owners");
        command.run = [target = std::move(target), range = *range](
                          const auto& frames, auto&, auto& diagnostics, auto stop) {
            return monitor::run_record(*frames, target, range, diagnostics, stop);
        };
    } else if (args.has("--stream")) {
        allowed =
            args.only({kSourceOptions, kRangeOptions, {"--stream", "--include-owners"}});
        const peelf::RecordingOptions options{.include_owners = args.has("--include-owners")};
        command.run = [options, range = *range](const auto& frames, auto& out, auto& diagnostics,
                                                auto stop) {
            return monitor::run_stream(*frames, options, range, out, diagnostics, stop);
        };
    } else if (args.has("--summary")) {
        allowed =
            args.only({kSourceOptions, kRangeOptions, {"--summary", "--pid", "--format"}});
        const bool finite = !std::holds_alternative<monitor::LocalSource>(*source) ||
                            range->count || range->duration || range->to;
        if (allowed && !finite) {
            return make_error("--summary needs --count or --duration for a live source");
        }
        command.run = [fields = split(args.get("--summary")), pid, format = *format,
                       range = *range](const auto& frames, auto& out, auto& diagnostics,
                                       auto stop) {
            return monitor::run_summary(*frames, fields, pid, format, range, out, diagnostics, stop);
        };
    } else if (args.has("--details")) {
        allowed = args.only({kSourceOptions, {"--details", "--pid", "--format"}});
        const auto kind = monitor::parse_detail_kind(args.get("--details"));
        if (allowed && (!kind || !pid)) {
            return kind ? make_error("--details needs --pid") : std::unexpected(kind.error());
        }
        command.run = [kind = kind.value_or(peelf::DetailKind::Descriptor), pid = pid.value_or(0),
                       format = *format](const auto& frames, auto& out, auto& diagnostics,
                                         auto stop) {
            return monitor::run_detail(*frames, pid, kind, format, out, diagnostics, stop);
        };
    } else if (args.has("--script")) {
        allowed = args.only({kSourceOptions, {"--script", "--duration"}});
        const auto path = peelf::storage::argument_path(args.get("--script"));
        auto text = read_script(path);
        if (allowed && !text) {
            return std::unexpected(text.error());
        }
        command.run = [text = std::move(text).value_or(""), name = peelf::storage::path_label(path.filename()).text,
                       time = range->duration.value_or(std::chrono::minutes{1})](
                          const auto& frames, auto& out, auto& diagnostics, auto stop) {
            return run_script(*frames, text, name, time, out, diagnostics, stop);
        };
    } else {
        allowed = args.only({kSourceOptions, {"--tui", "--layout", "--interval"}});
        auto layout = parse_layout(args);
        if (allowed && !layout) {
            return std::unexpected(layout.error());
        }
        command.run = [layout = std::move(layout).value_or(monitor::Layout{}),
                       interval = range->interval](const auto& frames, auto&, auto& diagnostics,
                                                   auto stop) {
            if (auto* replay = dynamic_cast<mon::ReplaySource*>(frames.get())) {
                replay->play();
            }
            return tui::run_monitor(frames, layout, interval, diagnostics, stop);
        };
    }
    if (!allowed) {
        return std::unexpected(allowed.error());
    }
    return command;
}

[[nodiscard]] Result<Command> parse_who(std::optional<std::string_view> target,
                                        const Arguments& args) {
    using Target = peelf::ResourceQuery::Target;
    if (const auto allowed = args.only({{"--file", "--port", "--remote-port", "--text", "--listening",
                                         "--pid", "--kind", "--limit", "--format"}});
        !allowed) {
        return std::unexpected(allowed.error());
    }
    constexpr std::array<std::string_view, 4> kTargets{"--file", "--port", "--remote-port",
                                                       "--text"};
    const auto named =
        std::ranges::count_if(kTargets, [&](std::string_view name) { return args.has(name); });
    if (named + (target ? 1 : 0) > 1) {
        return make_error("Search for one file, folder, port or text at a time");
    }
    peelf::ResourceQuery query;
    if (target) {
        auto parsed = monitor::parse_resource_target(*target);
        if (!parsed) {
            return std::unexpected(parsed.error());
        }
        query = *std::move(parsed);
    }
    for (const auto& [name, kind] : {std::pair{"--file", Target::Path}, {"--text", Target::Text}}) {
        if (args.has(name)) {
            query.target = kind;
            query.text = std::string{args.get(name)};
        }
    }
    for (const auto& [name, kind] :
         {std::pair{"--port", Target::LocalPort}, {"--remote-port", Target::RemotePort}}) {
        if (args.has(name)) {
            const auto port = monitor::parse_port(args.get(name));
            if (!port) {
                return std::unexpected(port.error());
            }
            query.target = kind;
            query.port = *port;
        }
    }
    query.listening = query.listening || args.has("--listening");
    if (args.has("--kind")) {
        const auto kinds = monitor::parse_use_kinds(args.get("--kind"));
        if (!kinds) {
            return std::unexpected(kinds.error());
        }
        query.kinds = *kinds;
    }
    if (args.has("--pid")) {
        const auto pid = parse_count("--pid", args.get("--pid"));
        if (!pid || !std::in_range<peelf::ProcessId>(*pid)) {
            return make_error("--pid needs a process number");
        }
        query.pid = static_cast<peelf::ProcessId>(*pid);
    }
    if (args.has("--limit")) {
        const auto limit = parse_count("--limit", args.get("--limit"));
        if (!limit) {
            return std::unexpected(limit.error());
        }
        query.max_rows = static_cast<std::size_t>(*limit);
    }
    auto format = args.has("--format") ? mon::parse_output_format(args.get("--format"))
                                       : Result<mon::OutputFormat>{mon::OutputFormat::Text};
    const auto valid = peelf::validate(query);
    if (!format || !valid) {
        return std::unexpected(!format ? format.error() : valid.error());
    }
    return Command{.run = [query = std::move(query), format = *format](
                              const auto& frames, auto& out, auto& diagnostics, auto stop) {
        return monitor::run_find_uses(*frames, query, format, out, diagnostics, stop);
    }};
}

[[nodiscard]] Result<Command> parse_autostart(std::optional<std::string_view> text,
                                              const Arguments& args) {
    if (const auto allowed = args.only(
            {{"--text", "--kind", "--third-party", "--no-signatures", "--limit", "--format"}});
        !allowed) {
        return std::unexpected(allowed.error());
    }
    if (text && args.has("--text")) {
        return make_error("Search for one text at a time");
    }
    peelf::AutostartQuery query{.text = std::string{text.value_or(args.get("--text"))},
                                .third_party = args.has("--third-party"),
                                .check_trust = !args.has("--no-signatures")};
    if (args.has("--kind")) {
        const auto kinds = monitor::parse_autostart_kinds(args.get("--kind"));
        if (!kinds) {
            return std::unexpected(kinds.error());
        }
        query.kinds = *kinds;
    }
    if (args.has("--limit")) {
        const auto limit = parse_count("--limit", args.get("--limit"));
        if (!limit) {
            return std::unexpected(limit.error());
        }
        query.max_rows = static_cast<std::size_t>(*limit);
    }
    const auto format = args.has("--format") ? mon::parse_output_format(args.get("--format"))
                                             : Result<mon::OutputFormat>{mon::OutputFormat::Text};
    const auto valid = peelf::validate_autostart(query);
    if (!format || !valid) {
        return std::unexpected(!format ? format.error() : valid.error());
    }
    return Command{.run = [query = std::move(query), format = *format](
                              const auto& frames, auto& out, auto& diagnostics, auto stop) {
        return monitor::run_autostart(*frames, query, format, out, diagnostics, stop);
    }};
}

[[nodiscard]] bool is_command(std::span<const std::string_view> args) {
    return !args.empty() && (args[0] == "ps" || args[0] == "top" || args[0] == "monitor" ||
                             args[0] == "who" || args[0] == "autostart");
}

/// Turns the interrupt request of the operating system into a stop request.
class InterruptGuard {
public:
    InterruptGuard();
    ~InterruptGuard();
    InterruptGuard(const InterruptGuard&) = delete;
    InterruptGuard& operator=(const InterruptGuard&) = delete;
    InterruptGuard(InterruptGuard&&) = delete;
    InterruptGuard& operator=(InterruptGuard&&) = delete;

    [[nodiscard]] std::stop_token token() const { return stop_.get_token(); }

private:
    /// All that a handler may touch. A lock-free atomic is safe in a signal handler.
    static inline std::atomic<bool> interrupted_{false};
    static_assert(std::atomic<bool>::is_always_lock_free);

    std::stop_source stop_{};
#ifdef _WIN32
    static BOOL WINAPI on_event(DWORD event) {
        const bool first = !interrupted_.exchange(true);
        return first && (event == CTRL_C_EVENT || event == CTRL_BREAK_EVENT) ? TRUE : FALSE;
    }
#else
    static void on_signal(int) { interrupted_ = true; }
    struct sigaction old_interrupt_{}, old_terminate_{};
#endif
    std::jthread watcher_{};
};

InterruptGuard::InterruptGuard() {
    interrupted_ = false;
#ifdef _WIN32
    ::SetConsoleCtrlHandler(&on_event, TRUE);
#else
    struct sigaction action{};
    action.sa_handler = &on_signal;
    action.sa_flags = static_cast<int>(SA_RESETHAND);  // The second one ends the program.
    ::sigemptyset(&action.sa_mask);
    ::sigaction(SIGINT, &action, &old_interrupt_);
    ::sigaction(SIGTERM, &action, &old_terminate_);
#endif
    watcher_ = std::jthread{[this](const std::stop_token& stop) {
        while (!stop.stop_requested()) {
            if (interrupted_) {
                stop_.request_stop();
                return;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds{20});
        }
    }};
}

InterruptGuard::~InterruptGuard() {
#ifdef _WIN32
    ::SetConsoleCtrlHandler(&on_event, FALSE);
#else
    ::sigaction(SIGINT, &old_interrupt_, nullptr);
    ::sigaction(SIGTERM, &old_terminate_, nullptr);
#endif
}

} // namespace

std::optional<int> try_run_monitor_cli(std::span<const std::string_view> args, std::ostream& out,
                                       std::ostream& diagnostics, std::stop_token stop) {
    if (!is_command(args)) {
        return std::nullopt;
    }
    if (std::ranges::contains(args, "--help") || std::ranges::contains(args, "-h")) {
        out << kHelp;
        return 0;
    }
    const auto finish = [](Outcome outcome) { return static_cast<int>(outcome); };
    const auto refuse = [&](const peelf::Error& error, Outcome outcome) {
        diagnostics << "Error: " << monitor::problem_text(error) << '\n';
        return finish(outcome);
    };
    // Only searches have a target that is not an option.
    const bool searches = args[0] == "who" || args[0] == "autostart";
    const auto target = searches && args.size() > 1 && !args[1].starts_with("--")
                            ? std::optional{args[1]}
                            : std::nullopt;
    const auto options = Arguments::parse(args.subspan(target ? 2 : 1));
    if (!options) {
        return refuse(options.error(), Outcome::InvalidQuery);
    }
    auto command = args[0] == "ps"          ? parse_ps(*options)
                   : args[0] == "top"       ? parse_series(*options, true)
                   : args[0] == "who"       ? parse_who(target, *options)
                   : args[0] == "autostart" ? parse_autostart(target, *options)
                                            : parse_monitor(*options);
    if (!command) {
        return refuse(command.error(), Outcome::InvalidQuery);
    }
    // Nothing is opened before the whole request is known to be valid.
    const auto source = monitor::open_source(command->source);
    if (!source) {
        return refuse(source.error(), Outcome::Failed);
    }
    return finish(command->run(*source, out, diagnostics, std::move(stop)));
}

std::optional<int> try_run_monitor_program(std::span<const std::string_view> args) {
    if (!is_command(args)) {
        return std::nullopt;
    }
#ifdef _WIN32
    ::_setmode(::_fileno(stdin), _O_BINARY);
    const auto code_page = ::GetConsoleOutputCP();
    ::SetConsoleOutputCP(CP_UTF8);
#endif
    mon::use_binary_standard_output();
    std::ios::sync_with_stdio(false);
    const InterruptGuard guard;
    const auto code = try_run_monitor_cli(args, std::cout, std::cerr, guard.token());
#ifdef _WIN32
    ::SetConsoleOutputCP(code_page);
#endif
    return code;
}

} // namespace viewer
