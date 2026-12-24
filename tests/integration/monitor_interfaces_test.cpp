#include "unit/monitoring_test_frames.hpp"

#include <peelf/application/operations/monitor/session.hpp>
#include <peelf/cli/monitor_cli.hpp>
#include <peelf/lua/scripting.hpp>
#include <peelf/monitoring/recording.hpp>
#include <peelf/runtime/contracts/process.hpp>
#include <peelf/monitoring/sources.hpp>
#include <peelf/tui/dashboard.hpp>

#include "test_temp_dir.hpp"

#include <gtest/gtest.h>

#include <chrono>
#include <filesystem>
#include <format>
#include <fstream>
#include <initializer_list>
#include <map>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

/// One recording read through every interface. Nothing here may read this machine.
namespace {

using namespace monitoring_test;
using namespace peelf::monitoring;
using peelf::IFrameSource;
using peelf::ProcessRecording;
using peelf::RecordingStatus;
using peelf::RecordingWriter;
using peelf::SampleFrame;
using peelf::SourceStatus;
using peelf::Subscription;
using namespace std::chrono_literals;
namespace mon = viewer::monitor;

const std::vector<std::string> kFields{"pid",        "name",      "owner",   "rss_bytes",
                                       "cpu_percent", "read_rate", "threads", "objects"};

peelf::CounterFrame lab_frame(std::uint64_t end_ns, std::uint64_t ticks_used) {
    auto frame = counters(end_ns);
    frame.labels = {"1000"};
    auto busy = process(10, 100, "busy", Counter::complete(64u << 20u));
    busy.owner = peelf::Reading<std::uint32_t>::complete(0);
    busy.cpu_user = Counter::complete(ticks_used);
    busy.cpu_kernel = Counter::complete(0);
    busy.io_read_bytes = Counter::missing(Reason::Denied);
    busy.thread_count = Counter::complete(3);
    busy.object_count = Counter::missing(Reason::Denied);
    auto idle = process(20, 200, "idle", Counter::complete(0));  // Measured zeros.
    idle.owner = peelf::Reading<std::uint32_t>::missing(Reason::Unsupported);
    idle.cpu_user = idle.cpu_kernel = idle.io_read_bytes = Counter::complete(0);
    idle.thread_count = Counter::complete(1);
    idle.object_count = Counter::complete(0);
    auto hidden = process(30, 300, "hidden", Counter::missing(Reason::Denied));
    hidden.name = "bad\x1b[2Jname";
    for (auto* row : {&busy, &idle, &hidden}) {
        row->read = {end_ns - 1000, end_ns};
    }
    frame.rows = {busy, idle, hidden};
    return frame;
}

class MonitorInterfacesTest : public testing::Test {
protected:
    void SetUp() override {
        peelf::RecordingOptions options;
        options.include_owners = true;
        auto writer = RecordingWriter::create(path(), options);
        ASSERT_TRUE(writer) << writer.error().message;
        for (std::uint64_t i = 1; i <= 5; ++i) {
            const auto frame = sample(lab_frame(i * kSecond, 100 + 25 * i), i);
            ASSERT_TRUE(writer->append({std::make_shared<SampleFrame>(frame)}));
        }
        ASSERT_TRUE(writer->commit({}));
    }

    [[nodiscard]] std::filesystem::path path() const { return dir_ / "lab.peelfrec"; }
    [[nodiscard]] std::string file() const { return path().string(); }

    [[nodiscard]] std::shared_ptr<IFrameSource> source() const {
        auto opened = mon::open_source(mon::RecordedSource{.path = path()});
        EXPECT_TRUE(opened);
        return opened.value_or(nullptr);
    }

    /// Runs a command and expects its exit code.
    std::string cli(std::initializer_list<std::string_view> args, int code = 0) {
        const std::vector<std::string_view> list{args};
        std::ostringstream out;
        errors_.str({});
        const auto result = viewer::try_run_monitor_cli(list, out, errors_, {});
        EXPECT_EQ(result, code) << errors_.str();
        return std::move(out).str();
    }

    peelf_test::ScopedTempDir dir_{"peelf_monitor"};
    std::ostringstream errors_{};
};

/// Field by field text: the value, or `!` and its reason.
using Cells = std::map<std::pair<std::string, std::string>, std::string>;

Cells session_cells(mon::MonitorSession& session) {
    Cells out;
    const auto& table = session.table();
    EXPECT_TRUE(table);
    for (const auto& row : table->rows) {
        for (std::size_t i = 0; i < row.cells.size(); ++i) {
            const auto& cell = row.cells[i];
            std::string text = "!" + std::string{peelf::to_string(cell.reason)};
            if (cell.value) {
                text = std::visit(
                    []<typename T>(const T& value) {
                        if constexpr (std::is_same_v<T, std::string>) {
                            return value;
                        } else if constexpr (std::is_same_v<T, double>) {
                            return std::format("{:.3f}", value);
                        } else {
                            return std::to_string(value);
                        }
                    },
                    *cell.value);
            }
            out[{std::to_string(row.pid), std::string{table->columns[i]->name}}] = text;
        }
    }
    return out;
}

Cells json_cells(const std::string& text) {
    Cells out;
    const auto document = peelf::parse_json(text);
    EXPECT_TRUE(document) << text;
    for (const auto& row : elements(member(*document, "rows"))) {
        const auto pid = std::to_string(member(row, "pid").as_u64().value_or(0));
        for (const auto& field : kFields) {
            const auto& value = member(member(row, "values"), field);
            const auto& reason = member(member(row, "reasons"), field);
            if (const auto* found = value.as_string()) {
                out[{pid, field}] = *found;
            } else {
                out[{pid, field}] = "!" + as_text(reason);
            }
        }
    }
    return out;
}

}  // namespace

TEST_F(MonitorInterfacesTest, EveryInterfaceShowsTheSameValuesAndReasons) {
    // The state that the desktop and terminal dashboards share.
    auto layout = mon::built_in_layouts().front();
    layout.table = {.fields = kFields, .sort = {{.field = "pid"}}};
    viewer::tui::Dashboard dashboard{source(), layout, 1s};
    auto& session = dashboard.session();
    const auto deadline = std::chrono::steady_clock::now() + 10s;
    while (session.history().size() < 5 && std::chrono::steady_clock::now() < deadline) {
        dashboard.poll();
        std::this_thread::sleep_for(1ms);
    }
    ASSERT_EQ(session.history().size(), 5u);
    const auto expected = session_cells(session);
    ASSERT_EQ(expected.size(), 3 * kFields.size());
    EXPECT_EQ(expected.at({"10", "cpu_percent"}), "25.000");
    EXPECT_EQ(expected.at({"10", "objects"}), "!denied");
    EXPECT_EQ(expected.at({"20", "objects"}), "0");
    EXPECT_EQ(expected.at({"20", "read_rate"}), "0.000");
    EXPECT_EQ(expected.at({"30", "rss_bytes"}), "!denied");

    // Command line, JSON.
    const std::string fields = "pid,name,owner,rss_bytes,cpu_percent,read_rate,threads,objects";
    const auto json = cli({"ps", "--replay", file(), "--fields", fields, "--sort", "pid",
                           "--format", "json"}, 3);  // Two values were denied.
    EXPECT_EQ(json_cells(json), expected) << json;

    // Lua.
    const auto script = dir_ / "cells.lua";
    std::ofstream{script} << R"(
local s = monitor.subscribe{interval = 1}
while s.next() do end
local q = {fields = {"pid","name","owner","rss_bytes","cpu_percent","read_rate","threads","objects"}, sort = "pid"}
local r = monitor.query(q)
for _, row in ipairs(r.rows) do
  for _, field in ipairs(r.columns) do
    local value = row.values[field]
    if math.type(value) == "float" then value = string.format("%.3f", value) end
    print(row.pid .. "\t" .. field .. "\t" .. (value or "!" .. row.missing[field]))
  end
end
)";
    std::istringstream lines{cli({"monitor", "--replay", file(), "--script", script.string()})};
    Cells lua;
    for (std::string line; std::getline(lines, line);) {
        const auto first = line.find('\t');
        const auto second = line.find('\t', first + 1);
        ASSERT_NE(second, std::string::npos) << line;
        lua[{line.substr(0, first), line.substr(first + 1, second - first - 1)}] =
            line.substr(second + 1);
    }
    EXPECT_EQ(lua, expected);

    // Terminal: every cell of the shared table, in the text that people read.
    const auto screen = dashboard.render({.rows = 24, .columns = 200});
    ASSERT_EQ(screen.lines.size(), 24u);
    const auto& table = session.table();
    for (std::size_t row = 0; row < table->rows.size(); ++row) {
        std::size_t from = 0;
        for (std::size_t i = 0; i < table->columns.size(); ++i) {
            const auto text = display_cell(*table->columns[i], table->rows[row].cells[i]);
            const auto at = screen.lines[5 + row].find(text, from);
            ASSERT_NE(at, std::string::npos) << text << " in " << screen.lines[5 + row];
            from = at + text.size();
        }
    }
    for (const auto& line : screen.lines) {
        EXPECT_EQ(line.find('\x1b'), std::string::npos);
    }
}

TEST_F(MonitorInterfacesTest, ALongAccountLeavesRoomForTheOtherColumns) {
    const auto long_path = dir_ / "long.peelfrec";
    auto writer = RecordingWriter::create(long_path, {.include_owners = true});
    ASSERT_TRUE(writer);
    auto frame = lab_frame(kSecond, 100);
    frame.labels = {"S-1-5-21-1111111111-2222222222-3333333333-1001"};
    ASSERT_TRUE(writer->append({std::make_shared<SampleFrame>(sample(frame, 1))}));
    ASSERT_TRUE(writer->commit({}));
    auto opened = mon::open_source(mon::RecordedSource{.path = long_path});
    ASSERT_TRUE(opened);
    viewer::tui::Dashboard dashboard{*opened, *mon::find_layout("overview"), 1s};
    std::string text;
    for (int i = 0; i < 200 && !text.contains("busy"); ++i) {
        std::this_thread::sleep_for(10ms);
        (void)dashboard.poll();
        text.clear();
        for (const auto& line : dashboard.render({30, 120}).lines) { text += line + '\n'; }
    }
    EXPECT_NE(text.find("S-1-5-21-…333333333-1001"), std::string::npos) << text;
    EXPECT_NE(text.find("Threads"), std::string::npos) << text;
}

TEST_F(MonitorInterfacesTest, CommandsReportCompletePartialInvalidAndFailed) {
    // 1 s to 3 s, end not included.
    const auto csv = cli({"top", "--replay", file(), "--from", "1s", "--to", "3s", "--fields",
                          "pid", "--sort", "pid", "--limit", "1", "--format", "csv"});
    EXPECT_EQ(csv, "sequence,time_ns,pid,pid_quality\r\n2,2000000000,10,complete\r\n"
                   "3,3000000000,10,complete\r\n");

    const auto ndjson = cli({"top", "--replay", file(), "--count", "2", "--format", "ndjson",
                             "--fields", "pid,cpu_percent"});
    EXPECT_EQ(std::ranges::count(ndjson, '\n'), 3);
    EXPECT_NE(ndjson.find("{\"type\":\"status\",\"status\":\"complete\",\"frames\":\"2\"}\n"),
              std::string::npos);
    const auto array = peelf::parse_json(
        cli({"monitor", "--replay", file(), "--count", "2", "--format", "json", "--fields", "pid"}));
    ASSERT_TRUE(array);
    EXPECT_EQ(elements(*array).size(), 2u);

    const auto summary = cli({"monitor", "--replay", file(), "--summary",
                              "cpu_percent,rss_bytes,objects", "--pid", "10", "--format", "csv"}, 3);
    EXPECT_NE(summary.find("cpu_percent,25.000,25.000,25.000"), std::string::npos) << summary;
    EXPECT_NE(summary.find("objects,unknown,unknown,unknown"), std::string::npos) << summary;

    // Details were not recorded. That fails and is never a look at this machine.
    static_cast<void>(cli({"monitor", "--replay", file(), "--details", "threads", "--pid", "10"}, 4));
    EXPECT_NE(errors_.str().find("does not contain"), std::string::npos) << errors_.str();

    static_cast<void>(cli({"ps", "--replay", (dir_ / "absent").string()}, 4));
    for (const auto& bad : std::vector<std::vector<std::string_view>>{
             {"ps", "--fields", "rss"},
             {"ps", "--bogus"},
             {"ps", "--limit", "0"},
             {"ps", "--limit", "20000"},
             {"ps", "--count", "3"},
             {"ps", "--tree=1"},
             {"ps", "--fields"},
             {"ps", "--fields=pid", "--fields=name"},
             {"ps", "--replay", "a", "--connect", "-"},
             {"top", "--interval", "1"},
             {"top", "--from", "3s", "--to", "2s"},
             {"top", "--connect", "host:80"},
             {"monitor", "--record", "x", "--stream"},
             {"monitor", "--record", "x", "--format", "json"},
             {"monitor", "--summary", "host_cpu_percent"},
             {"monitor", "--details", "threads"},
             {"monitor", "--layout", "no-such-layout"}}) {
        std::ostringstream out, errors;
        EXPECT_EQ(viewer::try_run_monitor_cli(bad, out, errors, {}), 2) << bad.back();
        EXPECT_TRUE(out.str().empty());
        EXPECT_TRUE(errors.str().starts_with("Error: "));
    }
    std::ostringstream none;
    EXPECT_EQ(viewer::try_run_monitor_cli(std::vector<std::string_view>{"--headless"}, none, none, {}),
              std::nullopt);

    std::stop_source stopped;
    stopped.request_stop();
    EXPECT_EQ(viewer::try_run_monitor_cli(
                  std::vector<std::string_view>{"top", "--replay", file()}, none, none,
                  stopped.get_token()),
              130);
}

TEST_F(MonitorInterfacesTest, RecordingAgainKeepsTheContentAndProtectsExistingFiles) {
    const auto copy = (dir_ / "copy.peelfrec").string();
    static_cast<void>(cli({"monitor", "--replay", file(), "--record", copy, "--include-owners"}));
    EXPECT_EQ(cli({"top", "--replay", file(), "--format", "ndjson"}, 3),
              cli({"top", "--replay", copy, "--format", "ndjson"}, 3));
    static_cast<void>(cli({"monitor", "--replay", file(), "--record", copy}, 4));
    static_cast<void>(cli({"monitor", "--replay", file(), "--record", copy, "--overwrite"}));

    // Without the option the names of owners stay out of the file.
    const auto text = cli({"ps", "--replay", copy, "--fields", "pid,owner", "--format", "csv"});
    EXPECT_NE(text.find("redacted"), std::string::npos) << text;
    EXPECT_EQ(text.find(",1000,"), std::string::npos) << text;
}

TEST_F(MonitorInterfacesTest, AStreamCarriesTheSameFramesToAnotherMachine) {
    const auto stream = cli({"monitor", "--replay", file(), "--stream", "--include-owners"});
    const auto received = std::make_shared<StreamSource>(
        std::make_unique<std::istringstream>(stream), "lab");
    const mon::QueryOutput output{.query = {.fields = kFields}, .format = OutputFormat::Csv};
    std::ostringstream remote, local, errors;
    EXPECT_EQ(mon::run_series(*received, output, {}, remote, errors, {}), mon::Outcome::Partial)  // Denied values.
        << errors.str();
    EXPECT_EQ(mon::run_series(*source(), output, {}, local, errors, {}), mon::Outcome::Partial);
    EXPECT_EQ(remote.str(), local.str());

    // A connection that breaks is reported and never looks complete.
    const auto cut = std::make_shared<StreamSource>(
        std::make_unique<std::istringstream>(stream.substr(0, stream.size() * 2 / 3)), "lab");
    std::ostringstream partial;
    EXPECT_EQ(mon::run_series(*cut, output, {}, partial, errors, {}), mon::Outcome::Partial);
}

TEST_F(MonitorInterfacesTest, ScriptsGetNamedErrorsAndCannotReachBeyondTheSource) {
    const auto run = [&](std::string_view text, peelf::ScriptLimits limits = {}) {
        const auto frames = source();
        peelf::ScriptContext context{.allow_mutations = false, .monitor = frames.get()};
        return peelf::execute_lua_script(text, context, limits);
    };
    for (const auto& [text, problem] : std::vector<std::pair<std::string_view, std::string_view>>{
             {"monitor.query{fields={'pid'}}", "call next"},
             {"monitor.inventory{colour='red'}", "unknown option 'colour'"},
             {"monitor.inventory{limit=0}", "limit must be an integer"},
             {"monitor.inventory{fields={'rss'}}", "Unknown process field"},
             {"monitor.subscribe(print)", "bad argument #1"},
             {"monitor.subscribe{} monitor.subscribe{}", "close the current subscription"},
             {"local s = monitor.subscribe{} s.next() monitor.growth('rss_bytes')", "pin a sample"},
             {"local s = monitor.subscribe{} s.next() monitor.details(999,'threads')",
              "process 999 is not"}}) {
        const auto result = run(text);
        EXPECT_FALSE(result.ok) << text;
        EXPECT_NE(result.error_message.find(problem), std::string::npos) << result.error_message;
    }

    const auto good = run(R"(
        local r = monitor.inventory{fields={"pid","objects"}, where={"objects?"}}
        assert(#r.rows == 1 and r.rows[1].pid == 20 and r.rows[1].values.objects == 0)
        local s = monitor.subscribe{}
        s.next() monitor.pin() while s:next() do end
        assert(#monitor.growth("rss_bytes") == 2)
        for _, row in ipairs(monitor.changes()) do assert(row.pid and row.started ~= nil) end
        assert(math.abs(monitor.range("cpu_percent", {pid = 10}).mean - 25) < 1e-9)
        assert(monitor.range("objects", {pid = 10}).mean == nil)
        local ok, why = pcall(monitor.details, 10, "threads")
        assert(not ok and why:find("does not contain", 1, true))
        assert(monitor.export({fields={"pid"}, limit=1}, "csv"):find("10,complete", 1, true))
        assert(monitor.source().kind == "recording" and #monitor.fields("host") > 3)
        assert(monitor.record == nil and monitor.open == nil)
        s:close()
        assert(not pcall(s.next))
        print("done")
    )");
    EXPECT_TRUE(good.ok) << good.error_message;
    EXPECT_EQ(good.output, "done\n");

    // Without a source there is no table at all.
    peelf::ScriptContext bare{.allow_mutations = false};
    EXPECT_TRUE(peelf::execute_lua_script("assert(monitor == nil)", bare).ok);
}

namespace {

/// A source that never delivers anything.
class SilentSource final : public IFrameSource {
public:
    peelf::Result<Subscription> subscribe(peelf::SampleRequest request, std::size_t capacity) override {
        return replay_.subscribe(std::move(request), capacity);
    }
    peelf::Result<peelf::ProcessDetail> detail(peelf::DetailRequest, std::stop_token) override {
        return peelf::make_error("silent");
    }
    SourceStatus status() const override { return {}; }

private:
    static ProcessRecording one_frame() {
        ProcessRecording recording{1s};
        EXPECT_TRUE(recording.append({std::make_shared<SampleFrame>(sample(counters()))}));
        return recording;
    }
    ReplaySource replay_{one_frame(), "silent", ReplaySource::Pace::Recorded};  // Never played.
};

}  // namespace

TEST(MonitorScriptTest, WaitingForASampleObeysTheTimeLimitAndCancellation) {
    SilentSource source;
    peelf::ScriptContext context{.allow_mutations = false, .monitor = &source};
    const peelf::ScriptLimits limits{.wall_clock_timeout = 150ms};
    for (const auto* text : {"monitor.subscribe{}.next()", "monitor.inventory{fields={'pid'}}",
                             "pcall(monitor.inventory, {fields={'pid'}}) while true do end"}) {
        const auto result = peelf::execute_lua_script(text, context, limits);
        EXPECT_EQ(result.error_kind, peelf::ScriptErrorKind::WallClockTimeout) << text;
        EXPECT_LT(result.elapsed, 3s);
    }
    std::stop_source stop;
    std::jthread cancel{[&] {
        std::this_thread::sleep_for(50ms);
        stop.request_stop();
    }};
    const auto result =
        peelf::execute_lua_script("monitor.subscribe{}.next()", context, {}, stop.get_token());
    EXPECT_EQ(result.error_kind, peelf::ScriptErrorKind::Cancelled);
}

TEST(MonitorLocalTest, CommandsAndScriptsReadDetailsOfThisProcess) {
    const auto pid = std::to_string(peelf::current_process_id());
    for (const std::string_view kind : {"descriptor", "threads", "memory", "modules"}) {
        std::ostringstream out, errors;
        const auto code = viewer::try_run_monitor_cli(
            std::vector<std::string_view>{"monitor", "--details", kind, "--pid", pid}, out, errors, {});
        EXPECT_TRUE(code == 0 || code == 3) << kind << ": " << errors.str();
        EXPECT_FALSE(out.str().empty()) << kind;
    }
    const auto source = mon::open_source(mon::LocalSource{});
    ASSERT_TRUE(source);
    peelf::ScriptContext context{.allow_mutations = false, .monitor = source->get()};
    const auto result = peelf::execute_lua_script(
        std::format("monitor.subscribe{{interval = 0.25}}.next() "
                    "assert(#monitor.details({}, 'threads').rows > 0) "
                    "assert(#monitor.inventory{{scope = 'host'}}.rows == 1)", pid),
        context);
    EXPECT_TRUE(result.ok) << result.error_message;
}
