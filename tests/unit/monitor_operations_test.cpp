#include "monitoring_test_frames.hpp"

#include <peelf/application/operations/monitor/catalog.hpp>
#include <peelf/application/operations/monitor/detail_table.hpp>
#include <peelf/application/operations/monitor/inventory.hpp>
#include <peelf/application/operations/monitor/recorder.hpp>
#include <peelf/application/operations/monitor/session.hpp>
#include <peelf/monitoring/sources.hpp>
#include <peelf/tui/dashboard.hpp>

#include "test_temp_dir.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <format>
#include <fstream>
#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace {

using namespace monitoring_test;
using namespace peelf::monitoring;
using peelf::IFrameSource;
using peelf::ProcessRecording;
using peelf::RecordingStatus;
using peelf::SampleFrame;
using namespace std::chrono_literals;
namespace mon = viewer::monitor;
namespace tui = viewer::tui;

ProcessRecording recording(std::uint64_t frames, std::uint64_t rows = 3) {
    ProcessRecording out{1s};
    for (std::uint64_t i = 1; i <= frames; ++i) {
        auto data = counters(i * kSecond);
        for (std::uint64_t pid = 1; pid <= rows; ++pid) {
            data.rows.push_back(process(static_cast<peelf::ProcessId>(pid), pid * 10,
                                        std::format("p{}", pid),
                                        Counter::complete(pid * 1000 + i * pid)));
            data.rows.back().cpu_user = Counter::complete(i * pid);
            data.rows.back().cpu_kernel = Counter::complete(0);
        }
        const auto added = out.append({std::make_shared<SampleFrame>(sample(std::move(data), i))});
        EXPECT_TRUE(added);
    }
    return out;
}

std::shared_ptr<ReplaySource> replay(std::uint64_t frames, std::uint64_t rows = 3) {
    return std::make_shared<ReplaySource>(recording(frames, rows), "lab",
                                          ReplaySource::Pace::Immediate);
}

bool wait_for(const std::function<bool()>& done) {
    const auto deadline = std::chrono::steady_clock::now() + 10s;
    while (!done()) {
        if (std::chrono::steady_clock::now() > deadline) {
            return false;
        }
        std::this_thread::sleep_for(1ms);
    }
    return true;
}

mon::Layout by_memory() {
    auto layout = mon::built_in_layouts().front();
    layout.table = {.fields = {"pid", "name", "rss_bytes"},
                    .sort = {{.field = "rss_bytes", .descending = true}}};
    return layout;
}

}  // namespace

TEST(MonitorCatalogTest, EveryWidgetAndLayoutIsValidAndUnique) {
    std::vector<std::string_view> ids;
    for (const auto& widget : mon::widget_catalog()) {
        ids.push_back(widget.id);
        EXPECT_FALSE(widget.title.empty());
        EXPECT_EQ(mon::find_widget(widget.id), &widget);
        if (widget.kind != mon::WidgetKind::Detail) {
            const auto valid = validate(widget.query);
            EXPECT_TRUE(valid) << widget.id << ": " << (valid ? "" : valid.error().message);
        }
    }
    std::ranges::sort(ids);
    EXPECT_TRUE(std::ranges::adjacent_find(ids) == ids.end());

    // The same widgets as the published catalog.
    std::vector<std::string> published;
    const auto document = load_document("system-monitor/widgets.json");
    for (const auto& widget : elements(document)) {
        published.push_back(as_text(member(widget, "id")));
    }
    std::ranges::sort(published);
    EXPECT_TRUE(std::ranges::equal(ids, published));

    for (const auto& layout : mon::built_in_layouts()) {
        const auto again = mon::decode_layout(mon::encode_layout(layout));
        ASSERT_TRUE(again) << again.error().message;
        EXPECT_EQ(*again, layout);
        EXPECT_EQ(*mon::find_layout(layout.name), layout);
    }
    EXPECT_FALSE(mon::find_layout("nothing"));
}

TEST(MonitorCatalogTest, ALayoutFileCanOnlySelectWhatIsKnown) {
    auto layout = by_memory();
    layout.name = "mine";
    layout.table.where = {{.field = "rss_bytes", .op = Compare::Greater, .operand = "5"},
                          {.field = "name", .known = true}};
    layout.table.group_by.reset();
    const auto json = mon::encode_layout(layout);
    ASSERT_EQ(mon::decode_layout(json).value_or(mon::Layout{}), layout);

    const auto changed = [&](std::string_view from, std::string_view to) {
        auto text = json;
        const auto at = text.find(from);
        EXPECT_NE(at, std::string::npos) << from << " in " << json;
        text.replace(at, from.size(), to);
        return mon::decode_layout(text).has_value();
    };
    EXPECT_FALSE(changed("\"rss_bytes\"", "\"run_command\""));
    EXPECT_FALSE(changed(std::format("\"{}\"", layout.widgets.front()), "\"shell\""));
    EXPECT_FALSE(changed("peelf-monitor-layout", "other"));
    EXPECT_FALSE(mon::decode_layout("{}"));
    EXPECT_FALSE(mon::decode_layout(""));

    const peelf_test::ScopedTempDir dir{"peelf_layout"};
    ASSERT_TRUE(mon::save_layout(layout, dir / "mine.json"));
    EXPECT_EQ(mon::load_layout(dir / "mine.json").value_or(mon::Layout{}), layout);
    std::ofstream{dir / "big.json"} << std::string(100'000, ' ');
    EXPECT_FALSE(mon::load_layout(dir / "big.json"));
    EXPECT_FALSE(mon::load_layout(dir / "absent.json"));

    // Saving again replaces a layout and nothing else.
    EXPECT_TRUE(mon::save_layout(layout, dir / "mine.json"));
    EXPECT_FALSE(mon::save_layout(layout, dir / "big.json"));
    EXPECT_EQ(std::filesystem::file_size(dir / "big.json"), 100'000u);
}

TEST(MonitorCatalogTest, FilterTextBecomesPredicates) {
    const auto parsed = mon::parse_filter("  chrome rss_bytes>1000 42 ");
    ASSERT_TRUE(parsed) << parsed.error().message;
    EXPECT_EQ(*parsed, (std::vector<Predicate>{
                           {.field = "name", .op = Compare::Contains, .operand = "chrome"},
                           {.field = "rss_bytes", .op = Compare::Greater, .operand = "1000"},
                           {.field = "pid", .op = Compare::Equal, .operand = "42"}}));
    const auto text = mon::filter_text(*parsed);
    EXPECT_EQ(text, "name~chrome rss_bytes>1000 pid=42");
    EXPECT_EQ(mon::parse_filter(text).value_or(std::vector<Predicate>{}), *parsed);
    EXPECT_TRUE(mon::parse_filter("")->empty());
    EXPECT_FALSE(mon::parse_filter("nonsense>5"));
}

TEST(MonitorSessionTest, HoldStepPinAndSelectionFollowInstancesAndNotRows) {
    mon::MonitorSession session{replay(5), by_memory()};
    ASSERT_TRUE(wait_for([&] { session.poll(); return session.history().size() == 5; }));
    ASSERT_TRUE(session.table());
    EXPECT_EQ(session.table()->rows.front().pid, 3u);

    session.move_selection(0);
    ASSERT_TRUE(session.selected());
    EXPECT_EQ(session.selected()->pid, 3u);
    ASSERT_TRUE(session.set_sort("pid", false));
    EXPECT_EQ(session.selected_row(), 2u);  // Same process, another row.

    session.step(-3);
    EXPECT_TRUE(session.held());
    EXPECT_EQ(session.shown()->sequence, 2u);
    session.pin();
    EXPECT_EQ(session.pinned()->sequence, 2u);
    session.hold(false);
    EXPECT_EQ(session.shown()->sequence, 5u);
    const auto growth = session.growth("rss_bytes", 10);
    ASSERT_TRUE(growth);
    ASSERT_EQ(growth->size(), 3u);
    EXPECT_EQ(growth->front().instance.pid, 3u);
    EXPECT_EQ(growth->front().change, 9);
    const auto churn = session.churn(10);
    ASSERT_TRUE(churn);
    EXPECT_TRUE(churn->empty());
    session.unpin();
    EXPECT_FALSE(session.churn(10));
    EXPECT_FALSE(session.growth("rss_bytes", 10));

    ASSERT_TRUE(session.set_filter("p2"));
    EXPECT_EQ(session.table()->rows.size(), 1u);
    EXPECT_FALSE(session.set_filter("bogus>1"));
    EXPECT_EQ(session.table()->rows.size(), 1u);  // A bad filter changes nothing.

    // A recording has no details. The answer says so instead of asking this machine.
    session.request_detail(peelf::DetailKind::Threads);
    ASSERT_TRUE(wait_for([&] { session.poll(); return session.detail().has_value(); }));
    ASSERT_FALSE(*session.detail());
    EXPECT_NE(mon::missing_text(mon::make_detail_table(*session.detail())).find("does not contain"),
              std::string::npos);
    EXPECT_TRUE(session.status().finished);
}

TEST(MonitorSessionTest, IntervalAndRetentionChangeWhileItRuns) {
    mon::MonitorSession session{replay(5), by_memory()};
    ASSERT_TRUE(wait_for([&] { session.poll(); return session.history().size() == 5; }));
    session.set_retention({.max_frames = 2});
    ASSERT_EQ(session.history().size(), 2u);
    EXPECT_EQ(session.history().at(0)->sequence, 4u);
    session.set_interval(500ms);
    EXPECT_EQ(session.history().size(), 0u);  // Two intervals never form one series.
    ASSERT_TRUE(wait_for([&] { session.poll(); return session.shown() != nullptr; }));
}

namespace {

/// A recording of processes whose private facts can be read.
class DescribedSource final : public IFrameSource {
public:
    peelf::Result<peelf::Subscription> subscribe(peelf::SampleRequest request,
                                                 std::size_t capacity) override {
        return replay_.subscribe(std::move(request), capacity);
    }
    peelf::Result<peelf::ProcessDetail> detail(peelf::DetailRequest request,
                                               std::stop_token) override {
        ++details;
        if (request.target.instance.pid == 2) {
            return peelf::make_error("process.denied");
        }
        peelf::ProcessInfo info;
        info.user = "ada";
        info.command_line = "p --quiet";
        info.access = peelf::ProcessAccessStatus::Accessible;
        return peelf::ProcessDetail{.target = request.target,
                                    .kind = request.kind,
                                    .status = peelf::SubsystemStatus::available("test"),
                                    .data = std::move(info)};
    }
    peelf::SourceStatus status() const override { return replay_.status(); }

    std::atomic<int> details{};

private:
    ReplaySource replay_{recording(3), "lab", ReplaySource::Pace::Immediate};
};

} // namespace

TEST(MonitorInventoryTest, ListsAtOnceAndDescribesEachProcessOnce) {
    const auto source = std::make_shared<DescribedSource>();
    mon::ProcessInventory inventory{source};
    ASSERT_TRUE(wait_for([&] {
        inventory.poll();
        return inventory.rows().size() == 3 && !inventory.rows()[2].user.empty();
    }));
    const auto& row = inventory.rows().front();
    EXPECT_EQ(row.name, "p1");
    EXPECT_EQ(row.user, "ada");
    EXPECT_EQ(row.command_line, "p --quiet");
    EXPECT_TRUE(mon::can_inspect(row));
    EXPECT_TRUE(inventory.rows()[1].user.empty());
    EXPECT_EQ(source->details, 3);

    const auto key = inventory.key(row);
    ASSERT_TRUE(key);
    EXPECT_EQ(inventory.find(*key), &row);
    auto other = *key;
    ++other.instance.creation.value;
    EXPECT_EQ(inventory.find(other), nullptr);  // The same PID, but another process.

    inventory.refresh();
    ASSERT_TRUE(wait_for([&] { inventory.poll(); return source->details == 6; }));
}

TEST(MonitorRecorderTest, StoppingOrDestroyingFinishesTheFile) {
    const peelf_test::ScopedTempDir dir{"peelf_recorder"};
    // Shown once and then paused, so the recorder has to be stopped.
    const auto source = std::make_shared<ReplaySource>(recording(5), "lab");
    const auto target = dir / "a.peelfrec";
    {
        mon::BackgroundRecorder recorder{source, {.path = target}};
        ASSERT_TRUE(wait_for([&] { return source->status().subscribers == 1; }));
        ASSERT_TRUE(source->seek(0));
        EXPECT_FALSE(recorder.finished());
        std::this_thread::sleep_for(100ms);
        recorder.stop();
        std::optional<std::string> message;
        ASSERT_TRUE(wait_for([&] { return (message = recorder.finished()).has_value(); }));
        EXPECT_NE(message->find("Recorded 1 samples"), std::string::npos) << *message;
        EXPECT_FALSE(recorder.finished());
    }
    const auto saved = ProcessRecording::load(target);
    ASSERT_TRUE(saved) << saved.error().message;
    EXPECT_EQ(saved->end().status, RecordingStatus::Complete);
    { const mon::BackgroundRecorder abandoned{source, {.path = dir / "b.peelfrec"}}; }
}

TEST(TerminalKeysTest, DecodesSequencesInAnyPieces) {
    using enum tui::Key;
    const std::string bytes = "a\x1b[A\x1b[6~\r\x7f\t\xc3\xa4\x1bOB\x03";
    const std::vector<tui::KeyPress> expected{{Text, "a"}, {Up, {}},  {PageDown, {}},
                                              {Enter, {}}, {Backspace, {}}, {Tab, {}},
                                              {Text, "\xc3\xa4"}, {Down, {}}, {Interrupt, {}}};
    tui::KeyDecoder whole;
    EXPECT_EQ(whole.feed(bytes), expected);
    tui::KeyDecoder pieces;
    std::vector<tui::KeyPress> seen;
    for (const char byte : bytes) {
        std::ranges::copy(pieces.feed({&byte, 1}), std::back_inserter(seen));
    }
    EXPECT_EQ(seen, expected);
    EXPECT_TRUE(pieces.feed("\x1b").empty());
    EXPECT_EQ(pieces.flush(), (std::vector<tui::KeyPress>{{Escape, {}}}));
    EXPECT_TRUE(pieces.flush().empty());
    EXPECT_TRUE(whole.feed("\x1b[99;5Z").empty());  // Unknown sequences leave nothing behind.
}

TEST(TerminalDashboardTest, FitsEverySizeAndKeepsTheSelectionInView) {
    tui::Dashboard dashboard{replay(4, 200), [] {
                                 auto layout = by_memory();
                                 layout.widgets.clear();
                                 for (const auto& widget : mon::widget_catalog()) {
                                     layout.widgets.emplace_back(widget.id);
                                 }
                                 return layout;
                             }(), 1s};
    ASSERT_TRUE(wait_for([&] { dashboard.poll(); return dashboard.session().history().size() == 4; }));
    const auto press = [&](std::string_view keys) {
        tui::KeyDecoder decoder;
        for (const auto& key : decoder.feed(keys)) {
            EXPECT_TRUE(dashboard.handle(key));
        }
    };
    const auto all_text = [&](tui::Size size) {
        const auto screen = dashboard.render(size);
        EXPECT_EQ(screen.lines.size(), size.rows);
        std::string all;
        for (const auto& line : screen.lines) {
            EXPECT_LE(display_width(line), size.columns);
            all += line + '\n';
        }
        return all;
    };
    auto text = all_text({24, 80});
    EXPECT_NE(text.find("sample 4"), std::string::npos);
    EXPECT_NE(text.find("sorted by rss_bytes"), std::string::npos);
    EXPECT_NE(text.find("p200"), std::string::npos);

    press("\x1b[F");  // End: the last of 200 rows is selected and visible.
    const auto screen = dashboard.render({24, 80});
    ASSERT_TRUE(screen.highlighted);
    EXPECT_NE(screen.lines[*screen.highlighted].find("p1 "), std::string::npos);

    press("\r");
    text = all_text({24, 80});
    EXPECT_NE(text.find("descriptor of PID 1"), std::string::npos) << text;
    ASSERT_TRUE(dashboard.render({24, 80}).highlighted);

    press("/p19\r");
    text = all_text({24, 80});
    EXPECT_NE(text.find("filter name~p19"), std::string::npos);
    EXPECT_EQ(text.find("p200"), std::string::npos);
    press("/bogus>1\r");
    EXPECT_NE(all_text({24, 80}).find("bogus"), std::string::npos);

    press(" ");
    EXPECT_NE(all_text({24, 80}).find("HELD"), std::string::npos);
    press("p:columns pid,threads\r");
    EXPECT_NE(all_text({24, 80}).find("(not_requested)"), std::string::npos) << all_text({24, 80});
    press(":history 2\r");
    EXPECT_EQ(dashboard.session().history().size(), 2u);
    press(":history no\r");
    EXPECT_NE(all_text({24, 80}).find("history needs"), std::string::npos);
    press(":interval soon\r");
    EXPECT_NE(all_text({24, 80}).find("A time looks like"), std::string::npos);
    for (const auto& widget : mon::widget_catalog()) {
        static_cast<void>(widget);
        press("\t");
        static_cast<void>(all_text({24, 80}));
    }
    press("\t\t:sort bogus\r:frobnicate 1\r");
    for (const auto size : {tui::Size{8, 20}, tui::Size{10, 40}, tui::Size{60, 250}}) {
        static_cast<void>(all_text(size));
    }
    static_cast<void>(dashboard.render({1, 1}));
    static_cast<void>(dashboard.render({0, 0}));
    EXPECT_FALSE(dashboard.handle({tui::Key::Text, "q"}));
    EXPECT_FALSE(dashboard.handle({tui::Key::Interrupt, {}}));
}
