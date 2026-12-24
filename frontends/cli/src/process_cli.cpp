#include <peelf/cli/headless_cli.hpp>
#include <peelf/lua/scripting.hpp>
#include <peelf/monitoring/recording.hpp>
#include <peelf/monitoring/sample_table.hpp>
#include <peelf/foundation/json.hpp>
#include <peelf/storage/bytes.hpp>
#include <peelf/storage/paths.hpp>

#include <algorithm>
#include <charconv>
#include <format>
#include <iostream>

namespace viewer {
namespace {
using namespace peelf;
using Fields = std::vector<SampleTable::Field>;

void json_fields(std::string& text, const Fields& fields) {
    bool first = true;
    for (const auto& [name, value] : fields) {
        if (!first) { text += ','; }
        first = false;
        append_json_escaped(text, name);
        text += ':';
        append_json_escaped(text, value);
    }
}

void render_json(std::ostream& output, const SampleTable& table) {
    std::string text{"{"};
    json_fields(text, table.metadata);
    text += ",\"rows\":[";
    bool first = true;
    for (const auto& row : table.rows) {
        if (!first) { text += ','; }
        first = false;
        text += '{';
        json_fields(text, row);
        text += '}';
    }
    output << text << "]}\n";
}

void csv_field(std::ostream& output, std::string_view text) {
    output << '"';
    if (!text.empty() && std::string_view("=+-@").contains(text.front())) { output << '\''; }
    for (char ch : text) {
        if (ch == '"') { output << '"'; }
        output << ch;
    }
    output << '"';
}
void render_csv(std::ostream& output, const SampleTable& table, bool& header) {
    for (const auto& row : table.rows) {
        auto line = [&](bool names) {
            bool first = true;
            for (const auto* fields : {&table.metadata, &row}) {
                for (const auto& [key, value] : *fields) {
                    if (!first) { output << ','; }
                    first = false;
                    csv_field(output, names ? key : value);
                }
            }
            output << '\n';
        };
        if (header) { line(true); header = false; }
        line(false);
    }
}

void render_text(std::ostream& output, const SampleTable& table, std::string_view filter) {
    for (const auto& [key, value] : table.metadata) {
        if (key == "sequence" || key == "missed_before" || key == "coalesced" ||
            key == "logical_cpus" || key == "rows_capped") {
            output << key << '=' << value << "  ";
        }
    }
    output << "\n     PID  NAME                        CPU %       HOST %     RESIDENT B    THREADS     OBJECTS       READ B/s      WRITE B/s\n";
    for (const auto& row : table.rows) {
        if (!row[1].second.contains(filter) && !row[0].second.contains(filter)) { continue; }
        output << std::format("{:>8}  {:<22} {:>12} {:>12} {:>14} {:>10} {:>11} {:>14} {:>14}\n",
            row[0].second, row[1].second, row[2].second, row[3].second, row[4].second,
            row[5].second, row[6].second, row[7].second, row[8].second);
    }
}
} // namespace

int run_process_cli(std::span<const std::string_view> args, std::istream& input,
                    std::ostream& output, std::ostream& errors) {
    auto fail = [&](std::string_view message) {
        errors << "Process sampling failed: " << message << '\n';
        return 1;
    };
    std::string_view format{"json"};
    std::filesystem::path replay_path, record_path, script_path;
    std::uint32_t count{}, milliseconds = 1000;
    bool rates = false;
    for (std::size_t i{}; i < args.size(); ++i) {
        const auto arg = args[i];
        if (arg == "--headless" || arg == "--processes") { continue; }
        if (arg == "--rates") { rates = true; continue; }
        if (++i == args.size() || args[i].empty()) { return fail("missing option value"); }
        const auto value = args[i];
        if (arg == "--format") { format = value; }
        else if (arg == "--record") { record_path = storage::argument_path(value); }
        else if (arg == "--replay") { replay_path = storage::argument_path(value); }
        else if (arg == "--script") { script_path = storage::argument_path(value); }
        else if (arg == "--samples" || arg == "--interval-ms") {
            auto& number = arg == "--samples" ? count : milliseconds;
            const auto [end, ec] = std::from_chars(value.data(), value.data() + value.size(), number);
            if (ec != std::errc{} || end != value.data() + value.size() || !number) {
                return fail("invalid count or interval");
            }
        } else { return fail(arg); }
    }
    if (count > 4096 || milliseconds < 250 || milliseconds > 60000) {
        return fail("expected 1 to 4096 frames and 250 to 60000 ms");
    }
    const bool terminal = format == "tui";
    if (!terminal && format != "text" && format != "csv" && format != "json") {
        return fail("unknown format");
    }
    if (!replay_path.empty() && !record_path.empty()) { return fail("choose either record or replay"); }
    if (terminal && !script_path.empty()) { return fail("scripts require noninteractive mode"); }
    std::optional<storage::ByteLease> script;
    if (!script_path.empty()) {
        auto bytes = storage::load_file(script_path, storage::ReadPolicy{1u << 20u});
        if (!bytes) { return fail(bytes.error().message); }
        script = std::move(*bytes);
    }
    SampleRequest request{.interval = std::chrono::milliseconds{milliseconds}};
    std::optional<ProcessSampler> sampler;
    std::optional<Subscription> sub;
    std::optional<ProcessReplay> playback;
    std::optional<RecordingWriter> recording;
    if (!replay_path.empty()) {
        auto frames = ProcessRecording::load(replay_path);
        if (!frames) { return fail(frames.error().message); }
        playback.emplace(std::move(*frames));
    } else {
        if (!record_path.empty()) {
            auto writer = RecordingWriter::create(record_path);
            if (!writer) { return fail(writer.error().message); }
            recording.emplace(std::move(*writer));
        }
        sampler.emplace();
        auto subscription = sampler->subscribe(request, record_path.empty() ? 1 : 4);
        if (!subscription) { return fail(subscription.error().message); }
        sub.emplace(std::move(*subscription));
    }
    if (!count) { count = terminal || playback ? 4096u : 1u; }
    bool header = true;
    std::string filter;
    for (std::uint32_t i{}; i < count + (rates ? 1u : 0u); ++i) {
        std::optional<Delivery> delivery;
        if (playback) {
            delivery = playback->next();
            if (!delivery) {
                if (rates && i == 1) { return fail("rate requires two samples"); }
                break;
            }
        } else {
            auto result = sub->wait_next();
            if (!result) {
                // What was recorded so far is still good.
                if (recording && recording->frames()) {
                    (void)recording->commit({RecordingStatus::Partial, result.error().message});
                }
                return fail(result.error().message);
            }
            delivery = std::move(*result);
        }
        if (recording) {
            auto saved = recording->append(*delivery);
            if (!saved) { return fail(saved.error().message); }
            if (!*saved) {
                (void)recording->commit({RecordingStatus::Partial, "process.recording_limit"});
                return fail("process.recording_limit");
            }
        }
        if (rates && !i) { continue; }
        const auto table = project_sample(*delivery);
        if (script) {
            ScriptContext context{.allow_mutations = false, .is_read_only = true};
            const auto result = LuaScriptingEngine{}.execute(script->text(), context, {}, {}, "sample.lua", &table);
            if (!result.ok) { return fail(result.error_message); }
            output << result.output;
        } else if (format == "json") { render_json(output, table); }
        else if (format == "csv") { render_csv(output, table, header); }
        else if (!terminal) { render_text(output, table, {}); }
        else {
            bool quit = false;
            for (;;) {
                output << "\x1b[2J\x1b[H";
                render_text(output, table, filter);
                output << "\nEnter next  /name or /pid filter  / clear  q quit > " << std::flush;
                std::string command;
                if (!std::getline(input, command) || command == "q") { quit = true; break; }
                if (!command.starts_with('/')) { break; }
                filter = command.substr(1);
            }
            if (quit) { break; }
        }
        output.flush();
        if (!output) { return fail("output stream failed"); }
    }
    if (recording) {
        if (auto result = recording->commit({}); !result) { return fail(result.error().message); }
    }
    return 0;
}
} // namespace viewer
