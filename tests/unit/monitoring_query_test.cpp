#include "unit/monitoring_test_frames.hpp"

#include <peelf/monitoring/query.hpp>

#include <array>
#include <format>
#include <fstream>
#include <limits>
#include <map>
#include <optional>
#include <random>
#include <set>
#include <sstream>
#include <vector>

namespace {

using peelf::metric_mask;
using peelf::SampleFrame;

using namespace monitoring_test;
using namespace peelf::monitoring;
using peelf::CaptureAvailability;
using peelf::MetricGroup;
constexpr auto kMax = std::numeric_limits<std::uint64_t>::max();

QueryResult run(const SampleFrame& frame, const Query& query) {
    auto result = run_query(frame, query);
    EXPECT_TRUE(result) << (result ? "" : result.error().message);
    return result ? std::move(*result) : QueryResult{};
}

std::string error_of(const Query& query) {
    const auto valid = validate(query);
    return valid ? "" : valid.error().message;
}

std::vector<std::string> names(const QueryResult& result) {
    std::vector<std::string> out;
    for (const auto& row : result.rows) {
        out.push_back(std::get<std::string>(row.cells.at(0).value.value()));
    }
    return out;
}

std::vector<std::string> strings(const peelf::JsonValue& array) {
    std::vector<std::string> out;
    for (const auto& item : elements(array)) {
        out.push_back(as_text(item));
    }
    return out;
}

/// The value of the only cell as JSON prints it, with its reason when it has none.
std::string shown(const SampleFrame& frame, std::string_view field,
                  FieldScope scope = FieldScope::Process) {
    const auto result = run(frame, {.scope = scope, .fields = {std::string{field}}});
    const auto json = peelf::parse_json(format_result(frame, result, OutputFormat::Ndjson));
    EXPECT_TRUE(json);
    if (!json || elements(member(*json, "rows")).empty()) {
        return "<no row>";
    }
    const auto& row = elements(member(*json, "rows")).front();
    const auto& value = member(member(row, "values"), field);
    return value.is_null() ? as_text(member(member(row, "reasons"), field)) : as_text(value);
}

SampleFrame rate_frame(std::uint64_t amount, std::uint64_t elapsed) {
    auto data = counters();
    data.rows = {process(1, 1, "a")};
    auto frame = sample(std::move(data));
    frame.rates[0].io_read = Rate::complete({amount, elapsed});
    return frame;
}

TEST(MonitoringQueryTest, CatalogNamesAreUniqueAndMetricIdsExist) {
    std::ifstream in{std::filesystem::path{PEELF_TEST_FIXTURES_DIR} /
                     "../../docs/architecture/process-sampling/fields.tsv"};
    std::set<std::string> metrics;
    for (std::string line; std::getline(in, line);) {
        metrics.insert(line.substr(0, line.find('\t')));
    }
    ASSERT_GT(metrics.size(), 20u);
    std::set<std::pair<FieldScope, std::string_view>> seen;
    for (const auto& field : field_catalog()) {
        EXPECT_TRUE(seen.emplace(field.scope, field.name).second) << field.name;
        EXPECT_TRUE(field.metric_id.empty() || metrics.contains(std::string{field.metric_id}))
            << field.metric_id;
        EXPECT_FALSE(field.title.empty());
        EXPECT_EQ(find_field(field.name, field.scope), &field);
        EXPECT_FALSE(field.additive && field.type == ValueType::Text);
    }
    EXPECT_EQ(find_field("uptime_ns", FieldScope::Process), nullptr);
}

TEST(MonitoringQueryTest, ReferenceRecordingMatchesEveryExpectedRankFilterAndGroup) {
    const auto expected = load_document("system-monitor/expected.json");
    const auto frames = reference_frames();
    ASSERT_EQ(frames.size(), 3u);
    const auto& first = frames.front();
    EXPECT_EQ(names(run(first, {.fields = {"name"}, .sort = {{"rss_bytes", true}}})),
              strings(member(expected, "rank")));
    EXPECT_EQ(names(run(first, {.fields = {"name"}, .sort = {{"rss_bytes", false}}})),
              strings(member(expected, "ascending")));
    const auto filtered = run(first, {.fields = {"name"},
                                      .where = {{.field = "owner", .operand = "art"}},
                                      .sort = {{"rss_bytes", true}},
                                      .limit = 1});
    EXPECT_EQ(names(filtered), strings(member(expected, "filtered")));
    EXPECT_EQ(filtered.matched, 2u);
    EXPECT_TRUE(filtered.partial);

    const auto groups = run(first, {.fields = {"owner", "rss_bytes"}, .group_by = "owner"});
    const auto* wanted = member(expected, "groups").as_object();
    ASSERT_NE(wanted, nullptr);
    ASSERT_EQ(groups.rows.size(), wanted->size());
    for (const auto& row : groups.rows) {
        const auto& triple = elements(
            member(member(expected, "groups"), std::get<std::string>(*row.cells[0].value)));
        ASSERT_EQ(triple.size(), 3u);
        const auto& sum = row.cells[1];
        EXPECT_EQ(sum.value ? std::optional{std::get<std::uint64_t>(*sum.value)} : std::nullopt,
                  triple[0].as_u64());
        EXPECT_EQ(row.known[1], triple[1].as_u64());
        EXPECT_EQ(row.members, triple[2].as_u64());
        EXPECT_EQ(sum.availability == CaptureAvailability::Complete, row.known[1] == row.members);
        EXPECT_FALSE(row.instance);
    }
    // ops holds a measured zero and a denied value, guest only an unsupported one.
    EXPECT_EQ(groups.rows[2].cells[1].availability, CaptureAvailability::Partial);
    EXPECT_EQ(groups.rows[2].cells[1].reason, Reason::Denied);
    EXPECT_EQ(groups.rows[1].cells[1].reason, Reason::Unsupported);
}

Reason reason_named(std::string_view name) {
    for (auto value = std::to_underlying(Reason::None);
         value <= std::to_underlying(Reason::Overflow); ++value) {
        if (peelf::to_string(static_cast<Reason>(value)) == name) {
            return static_cast<Reason>(value);
        }
    }
    ADD_FAILURE() << "unknown reason " << name;
    return Reason::SourceFailed;
}

/// Applies the sampling rules of the contract to one case and returns the published frames.
std::vector<SampleFrame> replay_case(const peelf::JsonValue& test) {
    const bool windows = as_text(member(test, "target_os")) == "windows";
    struct Baseline {
        peelf::CounterFrame frame;
        peelf::ProcessCounters row;
    };
    std::map<std::uint64_t, Baseline> baselines;
    std::vector<SampleFrame> frames;
    std::uint64_t generation = 1;
    for (const auto& event : elements(member(test, "events"))) {
        const auto op = as_text(member(event, "op"));
        generation += op == "change_plan" ? 1 : 0;
        const auto* cancelled = std::get_if<bool>(&member(event, "cancelled").data);
        if (op != "sample" || member(event, "generation").as_u64() != generation ||
            (cancelled && *cancelled)) {
            continue;
        }
        const auto scope_name =
            member(event, "scope").is_null() ? "default" : as_text(member(event, "scope"));
        const auto& scope = member(member(test, "scopes"), scope_name);
        peelf::CounterFrame data;
        if (member(scope, "host").is_null()) {
            data.scope = peelf::CaptureScope{as_text(member(scope, "capture"))};
        } else {
            data.scope = peelf::HostScope{as_text(member(scope, "host")),
                                          as_text(member(scope, "boot")), std::nullopt};
        }
        data.cpu_units_per_second = member(test, "cpu_units_per_second").as_u64().value_or(0);
        const auto cpus = member(event, "logical_cpus").as_u64();
        data.logical_cpus =
            cpus ? peelf::Reading<std::uint32_t>::complete(static_cast<std::uint32_t>(*cpus))
                 : peelf::Reading<std::uint32_t>::missing(Reason::SourceFailed);
        data.collection = {member(event, "begin_ns").as_u64().value_or(0),
                           member(event, "end_ns").as_u64().value_or(0)};

        const auto& subject = member(event, "subject");
        const auto after = member(event, "identity_after").is_null()
                               ? ""
                               : as_text(member(event, "identity_after"));
        peelf::ProcessCounters row;
        row.pid = static_cast<peelf::ProcessId>(member(subject, "pid").as_u64().value_or(0));
        if (!member(subject, "creation").is_null()) {
            row.creation = {std::stoull(as_text(member(subject, "creation"))),
                            windows ? peelf::CreationUnit::Windows100nsSince1601
                                    : peelf::CreationUnit::LinuxTicksSinceBoot};
        }
        row.read = data.collection;
        row.lifecycle = after == "exited" ? peelf::Lifecycle::Exited : peelf::Lifecycle::Running;
        const auto read = [&](std::string_view metric) {
            const auto& value = member(member(event, "reads"), metric);
            if (after == "changed") {
                return Counter::missing(Reason::InstanceChanged);
            }
            if (value.is_null()) {
                return Counter::missing(Reason::NotRequested);
            }
            const auto outcome = as_text(member(value, "outcome"));
            return outcome == "ok" ? Counter::complete(std::stoull(as_text(member(value, "raw"))))
                                   : Counter::missing(reason_named(outcome));
        };
        row.cpu_user = read("cpu.user_time");
        row.cpu_kernel = read("cpu.kernel_time");
        row.resident_bytes = read("mem.resident");
        row.io_read_bytes = read("io.read_bytes");
        row.thread_count = read("threads.count");
        row.object_count = read("objects.fd_count");
        data.rows = {row};
        auto& baseline = baselines[row.pid];
        const auto interval =
            std::chrono::nanoseconds{member(test, "interval_ns").as_i64().value_or(0)};
        const auto rates = peelf::derive_rates(baseline.frame, baseline.row, data, row, interval);
        if (after == "changed") {
            baselines.erase(row.pid);
        } else if (rates.cpu.reason() != Reason::NonpositiveInterval) {
            baseline = {data, row};
        }
        auto& frame = frames.emplace_back(sample(std::move(data)));
        frame.rates[0] = rates;
    }
    return frames;
}

TEST(MonitoringQueryTest, EverySamplingCaseShowsItsExpectedValuesAndReasons) {
    const std::map<std::string, std::string, std::less<>> fields{
        {"cpu.one_core_percent", "cpu_percent"}, {"cpu.host_percent", "host_cpu_percent"},
        {"mem.resident", "rss_bytes"},           {"io.read_bytes", "read_bytes"},
        {"io.read_rate", "read_rate"},           {"threads.count", "threads"},
        {"objects.fd_count", "objects"}};
    const auto document = load_document("process-sampling/cases.json");
    std::size_t compared = 0;
    std::size_t covered_cases = 0;
    for (const auto& test : elements(member(document, "cases"))) {
        const auto frames = replay_case(test);
        const auto& records = elements(member(member(test, "expect"), "records"));
        ASSERT_EQ(frames.size(), records.size()) << as_text(member(test, "name"));
        const auto before = compared;
        for (std::size_t i = 0; i < records.size(); ++i) {
            for (const auto& [metric, wanted] : *member(records[i], "metrics").as_object()) {
                const auto field = fields.find(metric);
                if (field == fields.end()) {
                    continue;
                }
                const auto& value = member(wanted, "value");
                EXPECT_EQ(shown(frames[i], field->second),
                          as_text(value.is_null() ? member(wanted, "reason") : value))
                    << as_text(member(test, "name")) << " record " << i << " " << metric;
                ++compared;
            }
            EXPECT_EQ(shown(frames[i], "state"), as_text(member(records[i], "lifecycle")));
        }
        covered_cases += compared != before ? 1 : 0;
    }
    EXPECT_GE(covered_cases, 20u);
    EXPECT_GE(compared, 50u);
}

TEST(MonitoringQueryTest, RatesRoundOnceHalfToEvenFromTheExactRatio) {
    // Bytes over 2,000 s. The third decimal is an exact tie, which no double can represent.
    constexpr auto kLong = 2000 * kSecond;
    EXPECT_EQ(shown(rate_frame(1, kLong), "read_rate"), "0.000");
    EXPECT_EQ(shown(rate_frame(3, kLong), "read_rate"), "0.002");
    EXPECT_EQ(shown(rate_frame(5, kLong), "read_rate"), "0.002");
    EXPECT_EQ(shown(rate_frame(7, kLong), "read_rate"), "0.004");
    EXPECT_EQ(shown(rate_frame(2001, kLong), "read_rate"), "1.000");
    EXPECT_EQ(shown(rate_frame(2003, kLong), "read_rate"), "1.002");
    // One nanosecond to either side of the tie decides it.
    EXPECT_EQ(shown(rate_frame(1, kLong - 1), "read_rate"), "0.001");
    EXPECT_EQ(shown(rate_frame(5, kLong - 1), "read_rate"), "0.003");
    EXPECT_EQ(shown(rate_frame(3, kLong + 1), "read_rate"), "0.001");
    EXPECT_EQ(shown(rate_frame(0, 1), "read_rate"), "0.000");
    EXPECT_EQ(shown(rate_frame(1, 0), "read_rate"), "nonpositive_interval");

    // Every tie up to 5 bytes/s against integer arithmetic.
    for (std::uint64_t amount = 1; amount < 10'000; amount += 2) {
        const auto below = amount / 2;
        const auto wanted = below + below % 2;
        ASSERT_EQ(shown(rate_frame(amount, kLong), "read_rate"),
                  std::format("{}.{:03}", wanted / 1000, wanted % 1000));
    }
}

TEST(MonitoringQueryTest, SortsNearlyEqualRatiosAndFullWidthIntegersExactly) {
    auto data = counters();
    data.rows = {process(1, 1, "low", Counter::complete(kMax - 1)),
                 process(2, 1, "high", Counter::complete(kMax)),
                 process(3, 1, "middle", Counter::complete(kMax - 1))};
    auto frame = sample(std::move(data));
    // Both ratios are the same double, and only a 128-bit product tells them apart.
    frame.rates[0].io_read = Rate::complete({kMax - 2, kMax - 1});
    frame.rates[1].io_read = Rate::complete({kMax - 1, kMax});
    frame.rates[2].io_read = Rate::complete({kMax / 2, kMax});
    EXPECT_EQ(names(run(frame, {.fields = {"name"}, .sort = {{"read_rate", true}}})),
              (std::vector<std::string>{"high", "low", "middle"}));
    EXPECT_EQ(names(run(frame, {.fields = {"name"}, .sort = {{"rss_bytes", true}}})),
              (std::vector<std::string>{"high", "low", "middle"}));
    EXPECT_EQ(names(run(frame, {.fields = {"name"},
                                .where = {{"rss_bytes", Compare::Equal, std::to_string(kMax)}}})),
              std::vector<std::string>{"high"});
    const auto json = peelf::parse_json(
        format_result(frame, run(frame, {.fields = {"rss_bytes"}}), OutputFormat::Json));
    ASSERT_TRUE(json);
    EXPECT_EQ(as_text(member(member(elements(member(*json, "rows"))[1], "values"), "rss_bytes")),
              "18446744073709551615");
}

TEST(MonitoringQueryTest, FiltersCompareExactlyAndUnknownNeedsAnExplicitTest) {
    auto data = counters();
    data.rows = {process(1, 1, "Zero", Counter::complete(0)),
                 process(2, 1, "denied", Counter::missing(Reason::Denied)),
                 process(3, 1, "large", Counter::complete(1536)),
                 process(4, 1, "capped", Counter::lower_bound(10))};
    auto frame = sample(std::move(data));
    frame.rates[0].cpu = Rate::complete({10, kSecond});
    frame.rates[2].cpu = Rate::complete({1, 3 * kSecond});
    const auto match = [&](std::string_view filter) {
        const auto predicate = parse_predicate(filter);
        EXPECT_TRUE(predicate) << (predicate ? "" : predicate.error().message);
        return predicate ? names(run(frame, {.fields = {"name"}, .where = {*predicate}}))
                         : std::vector<std::string>{};
    };
    using Names = std::vector<std::string>;
    EXPECT_EQ(match("rss_bytes=0"), Names{"Zero"});
    EXPECT_EQ(match("rss_bytes!=0"), (Names{"large", "capped"}));
    EXPECT_EQ(match("rss_bytes<1"), Names{"Zero"});
    EXPECT_EQ(match("rss_bytes?"), (Names{"Zero", "large", "capped"}));
    EXPECT_EQ(match("rss_bytes!?"), Names{"denied"});
    EXPECT_EQ(match("rss_bytes = 1.5KiB"), Names{"large"});
    EXPECT_EQ(match("cpu_percent=10"), Names{"Zero"});
    EXPECT_EQ(match("cpu_percent>=10.000000000000000001"), Names{});
    EXPECT_EQ(match("cpu_percent>0.333333333333333333"), (Names{"Zero", "large"}));
    EXPECT_EQ(match("cpu_percent<0.333333333333333334"), Names{"large"});
    EXPECT_EQ(match("name~ZER"), Names{"Zero"});
    EXPECT_EQ(match("name=zero"), Names{});
    EXPECT_EQ(match("state=exited"), Names{});
    EXPECT_EQ(match("quality=partial"), Names{"capped"});
    EXPECT_EQ(match("quality=unavailable"), Names{"denied"});
}

TEST(MonitoringQueryTest, ParsingNamesTheProblemAndSuggestsCloseFields) {
    const auto predicate_error = [](std::string_view input) {
        const auto parsed = parse_predicate(input);
        return parsed ? std::string{"<accepted>"} : parsed.error().message;
    };
    const auto expect_part = [&](std::string_view input, std::string_view part) {
        EXPECT_NE(predicate_error(input).find(part), std::string::npos)
            << input << " -> " << predicate_error(input);
    };
    expect_part("rss_byte>1", "Unknown field \"rss_byte\". Did you mean rss_bytes?");
    expect_part("zzzzzzzzzz>1", "Use one of pid, ppid");
    expect_part(">1", "must start with a field name");
    expect_part("rss_bytes", "rss_bytes needs an operator");
    expect_part("rss_bytes>", "rss_bytes needs a value");
    expect_part("rss_bytes>1KB", "KiB, MiB, GiB or TiB");
    expect_part("rss_bytes>-1", "never negative");
    expect_part("rss_bytes>1.5", "whole number");
    expect_part("rss_bytes>99999999999999999999", "too many digits");
    expect_part("rss_bytes>99999999999999TiB", "too large");
    expect_part("threads>1KiB", "only digits");
    expect_part("threads>many", "a number is expected");
    expect_part("threads~1", "threads is a number");
    expect_part("state=sleeping", "running, exited");
    expect_part("\x1b[2J>1", "\\x1b[2J");
    EXPECT_EQ(predicate_error("\x1b[2J>1").find('\x1b'), std::string::npos);
    const auto known = parse_predicate("rss_bytes!?");
    ASSERT_TRUE(known);
    EXPECT_EQ(known->known, false);
    const auto spaced = parse_predicate(" name >= a=b ");
    ASSERT_TRUE(spaced);
    EXPECT_EQ(spaced->op, Compare::GreaterEqual);
    EXPECT_EQ(spaced->operand, "a=b");

    const auto sort = parse_sort("rss_bytes:desc");
    ASSERT_TRUE(sort);
    EXPECT_TRUE(sort->descending);
    ASSERT_TRUE(parse_sort("name"));
    EXPECT_FALSE(parse_sort("name")->descending);
    EXPECT_NE(parse_sort("name:up").error().message.find("asc or desc"), std::string::npos);
    EXPECT_NE(parse_sort("nam:asc").error().message.find("Did you mean name"), std::string::npos);
    EXPECT_TRUE(parse_output_format("ndjson"));
    EXPECT_FALSE(parse_output_format("xml"));
}

TEST(MonitoringQueryTest, ValidationRejectsBadCombinationsBeforeCollection) {
    EXPECT_EQ(error_of({}), "");
    EXPECT_NE(error_of({.limit = 0}).find("between 1 and 10000"), std::string::npos);
    EXPECT_NE(error_of({.limit = 10'001}).find("between 1 and 10000"), std::string::npos);
    EXPECT_NE(error_of({.fields = {"uptime_ns"}}).find("field of the host table"),
              std::string::npos);
    EXPECT_NE(error_of({.fields = {"pid", "pid"}}).find("listed twice"), std::string::npos);
    EXPECT_NE(error_of({.group_by = "rss_bytes"}).find("cannot be grouped by rss_bytes"),
              std::string::npos);
    EXPECT_NE(
        error_of({.group_by = "owner", .sort = {{"pid", false}}}).find("cannot be sorted by pid"),
        std::string::npos);
    EXPECT_NE(error_of({.group_by = "owner", .tree = true}).find("tree"), std::string::npos);
    EXPECT_NE(error_of({.scope = FieldScope::Host, .tree = true}).find("tree"), std::string::npos);
    EXPECT_NE(error_of({.where = {{"threads", Compare::Contains, "1"}}}).find("number"),
              std::string::npos);

    const auto groups = required_groups({.fields = {"pid", "read_rate"},
                                         .where = {{.field = "owner", .known = true}},
                                         .sort = {{"rss_bytes", true}}});
    EXPECT_EQ(groups,
              metric_mask(MetricGroup::Identity, MetricGroup::Io, MetricGroup::Owner, MetricGroup::Memory));
    EXPECT_EQ(required_groups({.scope = FieldScope::Device}),
              metric_mask(MetricGroup::Identity, MetricGroup::Host));
}

TEST(MonitoringQueryTest, TenThousandRowsMatchASimpleReferenceForEveryShuffle) {
    std::mt19937_64 random{20240501};
    auto data = counters();
    data.labels = {"0", "1000", "art", "ops"};
    struct Plain {
        std::string name;
        std::optional<std::uint64_t> resident{};
        std::optional<peelf::Ratio> rate{};
        std::optional<std::size_t> owner{};
        peelf::ProcessId pid;
    };
    std::vector<Plain> plain;
    for (peelf::ProcessId pid = 1; pid <= 10'000; ++pid) {
        Plain row{.name = std::format("p{}", pid), .pid = pid};
        if (random() % 5 != 0) {
            row.resident = random() % 500; // Many ties.
        }
        if (random() % 4 != 0) {
            row.rate = peelf::Ratio{random() % 1000, 1 + random() % 1000};
        }
        if (random() % 6 != 0) {
            row.owner = static_cast<std::size_t>(random() % 4);
        }
        plain.push_back(row);
    }
    const auto build = [&](const std::vector<Plain>& rows) {
        auto shuffled = data;
        for (const auto& row : rows) {
            auto& out = shuffled.rows.emplace_back(process(row.pid, 5, row.name,
                                                           row.resident
                                                               ? Counter::complete(*row.resident)
                                                               : Counter::missing(Reason::Denied)));
            out.owner = row.owner ? peelf::Reading<std::uint32_t>::complete(
                                        static_cast<std::uint32_t>(*row.owner))
                                  : peelf::Reading<std::uint32_t>::missing(Reason::Exited);
        }
        auto frame = sample(std::move(shuffled));
        for (std::size_t i = 0; i < rows.size(); ++i) {
            frame.rates[i].io_read =
                rows[i].rate ? Rate::complete(*rows[i].rate) : Rate::missing(Reason::FirstSample);
        }
        return frame;
    };
    const auto reference = [&](bool by_rate, bool descending) {
        auto sorted = plain;
        std::ranges::sort(sorted, [&](const Plain& a, const Plain& b) {
            const bool known_a = by_rate ? a.rate.has_value() : a.resident.has_value();
            const bool known_b = by_rate ? b.rate.has_value() : b.resident.has_value();
            if (known_a != known_b) {
                return known_a;
            }
            if (known_a) {
                // Below 1,000 the cross products are exact in 64 bits.
                const auto left = by_rate ? a.rate->amount * b.rate->elapsed_ns : *a.resident;
                const auto right = by_rate ? b.rate->amount * a.rate->elapsed_ns : *b.resident;
                if (left != right) {
                    return descending ? left > right : left < right;
                }
            }
            return a.pid < b.pid;
        });
        std::vector<std::string> order;
        std::ranges::transform(sorted, std::back_inserter(order), &Plain::name);
        return order;
    };
    std::map<std::size_t, std::array<std::uint64_t, 3>> sums; // 4 is the unknown owner.
    for (const auto& row : plain) {
        auto& [sum, known, members] = sums[row.owner.value_or(4)];
        sum += row.resident.value_or(0);
        known += row.resident ? 1 : 0;
        ++members;
    }

    auto rows = plain;
    for (int shuffle = 0; shuffle < 3; ++shuffle) {
        const auto frame = build(rows);
        for (const bool by_rate : {false, true}) {
            for (const bool descending : {false, true}) {
                const auto result =
                    run(frame, {.fields = {"name"},
                                .sort = {{by_rate ? "read_rate" : "rss_bytes", descending}}});
                ASSERT_EQ(names(result), reference(by_rate, descending)) << by_rate << descending;
            }
        }
        const auto groups = run(frame, {.fields = {"rss_bytes"}, .group_by = "owner"});
        ASSERT_EQ(groups.rows.size(), 5u);
        ASSERT_EQ(groups.columns.front()->name, "owner");
        for (std::size_t i = 0; i < 5; ++i) {
            const auto& row = groups.rows[i];
            EXPECT_EQ(row.cells[0].value.has_value(), i != 4);
            EXPECT_EQ(std::get<std::uint64_t>(row.cells[1].value.value()), sums[i][0]);
            EXPECT_EQ(row.known[1], sums[i][1]);
            EXPECT_EQ(row.members, sums[i][2]);
        }
        EXPECT_EQ(groups.rows[4].cells[0].reason, Reason::Exited);
        std::ranges::shuffle(rows, random);
    }
}

TEST(MonitoringQueryTest, TiesFallBackToPidCreationAndNameInBothDirections) {
    auto data = counters();
    data.rows = {process(5, 9, "b"), process(5, 2, "z"), process(3, 9, "y"), process(5, 9, "a")};
    data.rows.push_back(process(5, 0, "unproven"));
    data.rows.back().creation.reset();
    const auto frame = sample(std::move(data));
    const std::vector<std::string> wanted{"y", "unproven", "z", "a", "b"};
    EXPECT_EQ(names(run(frame, {.fields = {"name"}})), wanted);
    EXPECT_EQ(names(run(frame, {.fields = {"name"}, .sort = {{"rss_bytes", true}}})), wanted);
    EXPECT_EQ(names(run(frame, {.fields = {"name"}, .sort = {{"rss_bytes", false}}})), wanted);
    const auto result = run(frame, {.fields = {"name"}});
    EXPECT_EQ(result.rows[0].instance, (peelf::InstanceInScope{3, ticks(9)}));
    EXPECT_FALSE(result.rows[1].instance);
    EXPECT_EQ(result.rows[1].pid, 5u);
}

TEST(MonitoringQueryTest, GroupSumsReportOverflowUnknownAndNonAdditiveFields) {
    auto data = counters();
    data.rows = {process(1, 1, "big", Counter::complete(kMax)),
                 process(2, 1, "big", Counter::complete(1)),
                 process(3, 1, "edge", Counter::complete(kMax)),
                 process(4, 1, "edge", Counter::complete(0)),
                 process(5, 1, "none", Counter::missing(Reason::Denied)),
                 process(6, 1, "none", Counter::missing(Reason::Denied)),
                 process(7, 1, "none", Counter::missing(Reason::Exited)),
                 process(8, 1, "bound", Counter::lower_bound(7))};
    auto frame = sample(std::move(data));
    // 0.5 + 0.25 percent of one core, and a rate that needs more than 64 bits per second.
    frame.rates[2].cpu = Rate::complete({1, 2 * kSecond});
    frame.rates[3].cpu = Rate::complete({1, 4 * kSecond});
    frame.rates[0].io_read = Rate::complete({kMax, 1});
    const auto result =
        run(frame, {.fields = {"name", "rss_bytes", "pid", "cpu_percent", "read_rate"},
                    .group_by = "name",
                    .sort = {{"rss_bytes", true}}});
    ASSERT_EQ(result.rows.size(), 4u);
    const auto& edge = result.rows[0];
    EXPECT_EQ(std::get<std::uint64_t>(*edge.cells[1].value), kMax);
    EXPECT_EQ(edge.cells[1].availability, CaptureAvailability::Complete);
    EXPECT_EQ(std::get<double>(*edge.cells[3].value), 0.75);
    EXPECT_FALSE(edge.cells[2].value);
    EXPECT_EQ(edge.cells[2].reason, Reason::Unsupported);
    const auto& bound = result.rows[1];
    EXPECT_EQ(std::get<std::uint64_t>(*bound.cells[1].value), 7u);
    EXPECT_EQ(bound.cells[1].availability, CaptureAvailability::Partial);
    EXPECT_EQ(bound.cells[1].reason, Reason::SourceCapped);
    const auto& big = result.rows[2];
    EXPECT_FALSE(big.cells[1].value);
    EXPECT_EQ(big.cells[1].reason, Reason::Overflow);
    EXPECT_EQ(big.known[1], 2u);
    EXPECT_EQ(big.cells[4].reason, Reason::Overflow);
    const auto& none = result.rows[3];
    EXPECT_FALSE(none.cells[1].value);
    EXPECT_EQ(none.cells[1].reason, Reason::Denied);
    EXPECT_EQ(none.known[1], 0u);
    EXPECT_EQ(none.members, 3u);
}

TEST(MonitoringQueryTest, GroupRatesWithDifferentDivisorsAddExactlyAndRoundOnce) {
    auto data = counters();
    data.rows = {process(1, 1, "a"), process(2, 1, "a"), process(3, 1, "b"), process(4, 1, "b"),
                 process(5, 1, "b")};
    auto frame = sample(std::move(data));
    // 1/6000 + 1/3000 is exactly 0.0005. Rounded terms would give 0.000 and doubles 0.001.
    frame.rates[0].io_read = Rate::complete({1, 6000 * kSecond});
    frame.rates[1].io_read = Rate::complete({1, 3000 * kSecond});
    for (const std::size_t i : {2u, 3u, 4u}) {
        frame.rates[i].io_read = Rate::complete({1, 3 * kSecond});
    }
    const auto csv = format_result(frame, run(frame, {.fields = {"read_rate"}, .group_by = "name"}),
                                   OutputFormat::Csv, false);
    const auto prefix = std::format("{},{},", frame.sequence, frame.counters.collection.end_ns);
    EXPECT_EQ(csv, prefix + "2,a,complete,2,0.000,complete,2\r\n" + prefix +
                       "3,b,complete,3,1.000,complete,3\r\n");
}

TEST(MonitoringQueryTest, AGroupOfOneShowsTheSameRateAsItsMember) {
    std::mt19937_64 random{11};
    auto data = counters();
    data.cpu_units_per_second = 10'000'000;
    for (peelf::ProcessId pid = 1; pid <= 5'000; ++pid) {
        data.rows.push_back(process(pid, 1, std::format("{:05}", pid)));
    }
    auto frame = sample(std::move(data));
    for (auto& row : frame.rates) {
        // Every width of divisor, with a result that still has three decimals in a double.
        const auto elapsed = (random() >> (random() % 50)) | 1u;
        const auto scale = std::max<std::uint64_t>(elapsed / kSecond, 1);
        const auto amount = random() % 1'000'000 * std::min(scale, kMax / 1'000'000);
        row.io_read = Rate::complete({amount, elapsed});
        row.cpu = row.io_read;
    }
    const Query rows{.fields = {"name", "read_rate", "host_cpu_percent"}};
    auto grouped = rows;
    grouped.group_by = "name";
    const auto single = run(frame, rows);
    const auto groups = run(frame, grouped);
    ASSERT_EQ(single.rows.size(), groups.rows.size());
    for (std::size_t i = 0; i < single.rows.size(); ++i) {
        for (const std::size_t cell : {1u, 2u}) {
            const auto expected = std::get<double>(single.rows[i].cells[cell].value.value());
            if (expected < 1e12) {
                ASSERT_EQ(std::format("{:.3f}",
                                      std::get<double>(groups.rows[i].cells[cell].value.value())),
                          std::format("{:.3f}", expected))
                    << i;
            }
        }
    }
}

TEST(MonitoringQueryTest, AllUnknownColumnsKeepEveryRowAndItsReason) {
    auto data = counters();
    for (peelf::ProcessId pid = 1; pid <= 3; ++pid) {
        data.rows.push_back(process(pid, 1, "p", Counter::missing(Reason::Unsupported)));
    }
    const auto frame = sample(std::move(data));
    for (const bool descending : {false, true}) {
        const auto result =
            run(frame, {.fields = {"rss_bytes"}, .sort = {{"rss_bytes", descending}}});
        ASSERT_EQ(result.rows.size(), 3u);
        EXPECT_EQ(result.rows[0].pid, 1u);
        EXPECT_FALSE(result.rows[0].cells[0].value);
        EXPECT_EQ(result.rows[0].cells[0].reason, Reason::Unsupported);
    }
}

TEST(MonitoringQueryTest, WhatNobodyCouldReadIsNeitherAMeasuredValueNorComplete) {
    auto data = counters();
    data.rows.push_back(process(1, 1, "init", Counter::complete(0)));
    peelf::ProcessCounters hidden;
    hidden.pid = 2;
    hidden.entry_reason = Reason::Denied;
    data.rows.push_back(hidden);
    const auto frame = sample(std::move(data));
    const auto all = run(frame, {.fields = {"ppid", "name", "state", "quality"}});
    ASSERT_EQ(all.rows.size(), 2u);
    EXPECT_TRUE(all.rows[0].cells[0].value);  // PID 1 really has parent 0.
    for (std::size_t i = 0; i < 3; ++i) {
        EXPECT_FALSE(all.rows[1].cells[i].value) << i;
        EXPECT_EQ(all.rows[1].cells[i].reason, Reason::Denied) << i;
    }
    EXPECT_TRUE(all.incomplete);
    EXPECT_TRUE(all.partial);

    // The limit of the request leaves nothing out that the source could have given.
    const auto limited = run(frame, {.fields = {"name"}, .limit = 1});
    EXPECT_FALSE(limited.incomplete);
    EXPECT_TRUE(limited.partial);
}

std::vector<std::pair<peelf::ProcessId, std::uint32_t>> tree(const SampleFrame& frame,
                                                             Query query = {}) {
    query.tree = true;
    std::vector<std::pair<peelf::ProcessId, std::uint32_t>> out;
    for (const auto& row : run(frame, query).rows) {
        out.emplace_back(row.pid, row.depth);
    }
    return out;
}

TEST(MonitoringQueryTest, TreeHandlesCyclesMissingParentsAndReusedParentPids) {
    using Tree = std::vector<std::pair<peelf::ProcessId, std::uint32_t>>;
    auto data = counters();
    const auto add = [&](peelf::ProcessId pid, peelf::ProcessId parent, std::uint64_t creation,
                         std::uint64_t resident = 0) {
        data.rows.push_back(
            process(pid, creation, std::to_string(pid), Counter::complete(resident)));
        data.rows.back().parent_pid = parent;
    };
    add(0, 0, 1); // Its own parent.
    add(1, 0, 1);
    add(2, 1, 5, 1);
    add(3, 1, 5, 9);
    add(4, 3, 5);   // Same tick as its parent.
    add(10, 99, 5); // Parent not visible.
    add(20, 21, 5); // A cycle, with a branch that leads into it.
    add(21, 22, 5);
    add(22, 20, 5);
    add(19, 21, 6);
    add(30, 1, 50); // PID 30 was reused after its former holder started 31.
    add(31, 30, 40);
    EXPECT_EQ(tree(sample(data)), (Tree{{0, 0},
                                        {1, 1},
                                        {2, 2},
                                        {3, 2},
                                        {4, 3},
                                        {30, 2},
                                        {10, 0},
                                        {20, 0},
                                        {22, 1},
                                        {21, 2},
                                        {19, 3},
                                        {31, 0}}));
    // Siblings follow the sort, families stay together.
    EXPECT_EQ(tree(sample(data),
                   {.where = {{"pid", Compare::Less, "10"}}, .sort = {{"rss_bytes", true}}}),
              (Tree{{0, 0}, {1, 1}, {3, 2}, {4, 3}, {2, 2}}));
    // Of two rows with one PID the older one is the parent.
    add(30, 1, 7);
    const auto both = tree(sample(data));
    const auto child = std::ranges::find(both, std::pair{peelf::ProcessId{31}, 3u});
    ASSERT_NE(child, both.end());
    EXPECT_EQ(both.size(), data.rows.size());

    // A chain as deep as the row limit.
    data.rows.clear();
    for (peelf::ProcessId pid = 1; pid <= 10'000; ++pid) {
        add(pid, pid - 1, pid);
    }
    const auto chain = tree(sample(data));
    ASSERT_EQ(chain.size(), 10'000u);
    EXPECT_EQ(chain.back(), (std::pair<peelf::ProcessId, std::uint32_t>{10'000, 9'999}));
}

SampleFrame host_frame() {
    auto data = counters(3 * kSecond);
    data.rows = {process(1, 1, "a"), process(2, 1, "b"), process(3, 1, "c")};
    data.rows[0].thread_count = Counter::complete(4);
    data.rows[1].thread_count = Counter::missing(Reason::Denied);
    data.rows[2].thread_count = Counter::complete(90);
    data.rows[2].lifecycle = peelf::Lifecycle::Exited;
    auto& host = data.host.emplace();
    host.read = data.collection;
    host.memory_total_bytes = Counter::complete(3000);
    host.memory_available_bytes = Counter::complete(1000);
    host.swap_total_bytes = Counter::complete(0);
    host.swap_used_bytes = Counter::missing(Reason::Unsupported);
    host.uptime_ns = Counter::complete(93'784 * kSecond);
    host.devices_reason = Reason::None;
    host.devices = {{.name = "sdb", .read_bytes = Counter::complete(5)}, {.name = "sda"}};
    host.interfaces_reason = Reason::Denied;
    auto frame = sample(std::move(data));
    frame.host_rates.cpu = peelf::Reading<peelf::Share>::complete({1, 3});
    frame.host_rates.devices.resize(2);
    frame.host_rates.devices[0].read = Rate::complete({3, 2 * kSecond});
    return frame;
}

TEST(MonitoringQueryTest, HostDeviceAndInterfaceTables) {
    const auto frame = host_frame();
    EXPECT_EQ(shown(frame, "host_cpu_percent", FieldScope::Host), "33.333");
    EXPECT_EQ(shown(frame, "memory_used_percent", FieldScope::Host), "66.667");
    EXPECT_EQ(shown(frame, "swap_total_bytes", FieldScope::Host), "0");
    EXPECT_EQ(shown(frame, "swap_used_bytes", FieldScope::Host), "unsupported");
    EXPECT_EQ(shown(frame, "processes", FieldScope::Host), "2");
    const auto host = run(frame, {.scope = FieldScope::Host, .fields = {"threads", "uptime_ns"}});
    ASSERT_EQ(host.rows.size(), 1u);
    EXPECT_EQ(std::get<std::uint64_t>(*host.rows[0].cells[0].value), 4u);
    EXPECT_EQ(host.rows[0].cells[0].availability, CaptureAvailability::Partial);
    EXPECT_EQ(display_cell(*host.columns[1], host.rows[0].cells[1]), "1d 02:03:04");

    EXPECT_EQ(names(run(frame, {.scope = FieldScope::Device, .fields = {"name", "read_rate"}})),
              (std::vector<std::string>{"sda", "sdb"}));
    const auto links = run(frame, {.scope = FieldScope::Interface});
    EXPECT_TRUE(links.rows.empty());
    EXPECT_TRUE(links.partial);
    EXPECT_NE(format_result(frame, links, OutputFormat::Text).find("(denied)"), std::string::npos);
    EXPECT_NE(format_result(frame, links, OutputFormat::Json).find("\"denied\""),
              std::string::npos);

    // Without the Host group nothing about memory is known, and nothing reads as zero.
    const auto bare = sample(counters());
    EXPECT_EQ(shown(bare, "memory_total_bytes", FieldScope::Host), "not_requested");
    EXPECT_EQ(shown(bare, "memory_used_percent", FieldScope::Host), "not_requested");
    EXPECT_EQ(shown(bare, "logical_cpus", FieldScope::Host), "8");
}

TEST(MonitoringQueryTest, DisplayCellIsReadableAndKeepsReasons) {
    const auto show = [](std::string_view name, std::optional<Value> value,
                         Reason reason = Reason::None,
                         CaptureAvailability state = CaptureAvailability::Complete) {
        return display_cell(*find_field(name, FieldScope::Process),
                            {std::move(value), state, reason});
    };
    EXPECT_EQ(show("rss_bytes", std::uint64_t{12'897'485}), "12.3 MiB");
    EXPECT_EQ(show("rss_bytes", std::uint64_t{1023}), "1023 B");
    EXPECT_EQ(show("rss_bytes", std::uint64_t{1048575}), "1.0 MiB");
    EXPECT_EQ(show("rss_bytes", kMax), "16.0 EiB");
    EXPECT_EQ(show("cpu_percent", 74.85), "74.8");
    EXPECT_EQ(show("read_rate", 1258291.2), "1.2 MiB/s");
    EXPECT_EQ(show("cpu_time_ns", std::uint64_t{750'000'000}), "0.750 s");
    EXPECT_EQ(show("cpu_time_ns", 3'661 * kSecond), "01:01:01");
    EXPECT_EQ(show("rss_bytes", std::nullopt, Reason::Denied, CaptureAvailability::Unavailable),
              "(denied)");
    EXPECT_EQ(
        show("rss_bytes", std::uint64_t{0}, Reason::SourceCapped, CaptureAvailability::Partial),
        "0 B (partial)");
}

/// A strict RFC 4180 reader.
std::vector<std::vector<std::string>> read_csv(std::string_view text) {
    std::vector<std::vector<std::string>> lines{{""}};
    bool quoted = false;
    for (std::size_t i = 0; i < text.size(); ++i) {
        auto& cell = lines.back().back();
        if (quoted) {
            if (text[i] != '"') {
                cell += text[i];
            } else if (i + 1 < text.size() && text[i + 1] == '"') {
                cell += '"';
                ++i;
            } else {
                quoted = false;
            }
        } else if (text[i] == '"') {
            quoted = true;
        } else if (text[i] == ',') {
            lines.back().emplace_back();
        } else if (text.substr(i, 2) == "\r\n") {
            lines.push_back({""});
            ++i;
        } else {
            cell += text[i];
        }
    }
    EXPECT_FALSE(quoted);
    lines.pop_back(); // The last line also ends with a line break.
    return lines;
}

TEST(MonitoringQueryTest, HostileNamesCannotLeaveTheirCell) {
    const std::vector<std::string> hostile{"\x1b]0;owned\x07",
                                           "a\nb,c\r\n\"d\"",
                                           "=cmd|'/c calc'!A1",
                                           "+1",
                                           "-1",
                                           "@SUM(A1)",
                                           "\t=1",
                                           "\xc2\x9b"
                                           "2J",
                                           "\xe2\x80\xae"
                                           "gpj",
                                           "\xff\xfe",
                                           "back\\slash",
                                           "(denied)",
                                           std::string("a\0b", 3),
                                           "caf\xc3\xa9",
                                           "\xe6\x97\xa5\xe6\x9c\xac",
                                           "\xed\xa0\x80",
                                           "\xc2",
                                           ""};
    auto data = counters();
    for (std::size_t i = 0; i < hostile.size(); ++i) {
        data.rows.push_back(
            process(static_cast<peelf::ProcessId>(i + 1), 1, hostile[i], Counter::complete(i)));
    }
    const auto frame = sample(std::move(data));
    const auto result = run(frame, {.fields = {"name", "rss_bytes"}});
    for (const auto format :
         {OutputFormat::Text, OutputFormat::Csv, OutputFormat::Json, OutputFormat::Ndjson}) {
        const auto out = format_result(frame, result, format);
        for (const char ch : out) {
            const auto byte = static_cast<unsigned char>(ch);
            ASSERT_TRUE((byte >= 0x20 && byte != 0x7f) || byte == '\n' ||
                        (format == OutputFormat::Csv && byte == '\r'));
        }
        EXPECT_EQ(out.find("\xc2\x9b"), std::string::npos);
        EXPECT_EQ(out.find("\xe2\x80\xae"), std::string::npos);
        EXPECT_EQ(out.find('\xff'), std::string::npos);
    }

    const auto text_lines =
        std::ranges::count(format_result(frame, result, OutputFormat::Text), '\n');
    EXPECT_EQ(static_cast<std::size_t>(text_lines), hostile.size() + 1);

    const auto csv = read_csv(format_result(frame, result, OutputFormat::Csv));
    ASSERT_EQ(csv.size(), hostile.size() + 1);
    EXPECT_EQ(csv[0],
              (std::vector<std::string>{"sequence", "time_ns", "name", "name_quality", "rss_bytes",
                                        "rss_bytes_quality"}));
    for (std::size_t i = 1; i < csv.size(); ++i) {
        ASSERT_EQ(csv[i].size(), 6u);
        EXPECT_EQ(csv[i][0], std::to_string(frame.sequence));
        EXPECT_TRUE(csv[i][2].empty() || !std::string_view{"=+-@\t\r"}.contains(csv[i][2].front()))
            << csv[i][2];
        EXPECT_EQ(csv[i][4], std::to_string(i - 1));
        EXPECT_EQ(csv[i][5], "complete");
    }
    EXPECT_EQ(csv[2][2], "a\\x0ab,c\\x0d\\x0a\"d\"");
    EXPECT_EQ(csv[3][2], "'=cmd|'/c calc'!A1");

    const auto json = peelf::parse_json(format_result(frame, result, OutputFormat::Json));
    ASSERT_TRUE(json);
    const auto& rows = elements(member(*json, "rows"));
    ASSERT_EQ(rows.size(), hostile.size());
    for (std::size_t i = 0; i < rows.size(); ++i) {
        const auto parsed = as_text(member(member(rows[i], "values"), "name"));
        if (hostile[i] == "\xff\xfe") {
            EXPECT_EQ(parsed, "\xef\xbf\xbd\xef\xbf\xbd");
        } else if (hostile[i] != "\xed\xa0\x80" && hostile[i] != "\xc2") {
            EXPECT_EQ(parsed, hostile[i]);
        }
    }
}

TEST(MonitoringQueryTest, JsonEnvelopeCarriesScopeCoverageUnitsAndReasons) {
    auto data = counters(2 * kSecond);
    data.labels = {"1000"};
    data.rows = {process(1, 7, "a", Counter::missing(Reason::Denied)),
                 process(2, 8, "b", Counter::lower_bound(5))};
    data.rows[0].owner = peelf::Reading<std::uint32_t>::complete(0);
    data.rows[1].owner = peelf::Reading<std::uint32_t>::complete(9); // Outside the owner table.
    data.rows_capped = true;
    auto frame = sample(std::move(data), 12);
    frame.missed_before = 3;
    frame.captured_unix_ms = 1'700'000'000'123;
    const auto result = run(frame, {.fields = {"rss_bytes", "owner"}, .limit = 2});
    EXPECT_TRUE(result.partial);
    const auto line = format_result(frame, result, OutputFormat::Ndjson);
    EXPECT_EQ(std::ranges::count(line, '\n'), 1);
    EXPECT_TRUE(line.ends_with('\n'));
    const auto json = peelf::parse_json(line);
    ASSERT_TRUE(json);
    EXPECT_EQ(member(*json, "schema_version").as_u64(), 1u);
    EXPECT_EQ(as_text(member(member(*json, "source_scope"), "host_id")), "host:lab");
    EXPECT_EQ(as_text(member(member(*json, "source_scope"), "pid_namespace")), "4026531836");
    EXPECT_EQ(as_text(member(*json, "sequence")), "12");
    EXPECT_EQ(as_text(member(*json, "generation")), "1");
    EXPECT_EQ(as_text(member(*json, "monotonic_begin_ns")), "1999999000");
    EXPECT_EQ(as_text(member(*json, "monotonic_end_ns")), "2000000000");
    EXPECT_EQ(as_text(member(*json, "captured_unix_ms")), "1700000000123");
    EXPECT_EQ(as_text(member(*json, "missed_intervals")), "3");
    EXPECT_EQ(as_text(member(*json, "quality")), "partial");
    EXPECT_EQ(elements(member(member(*json, "coverage"), "requested")).size(), 9u);
    EXPECT_EQ(strings(member(*json, "diagnostics")),
              (std::vector<std::string>{"rows_capped"}));
    const auto& column = elements(member(*json, "columns"))[0];
    EXPECT_EQ(as_text(member(column, "metric_id")), "mem.resident");
    EXPECT_EQ(as_text(member(column, "unit")), "bytes");
    const auto& rows = elements(member(*json, "rows"));
    ASSERT_EQ(rows.size(), 2u);
    EXPECT_EQ(as_text(member(member(rows[0], "instance"), "creation")), "7");
    EXPECT_TRUE(member(member(rows[0], "values"), "rss_bytes").is_null());
    EXPECT_EQ(as_text(member(member(rows[0], "reasons"), "rss_bytes")), "denied");
    EXPECT_EQ(as_text(member(member(rows[1], "values"), "rss_bytes")), "5");
    EXPECT_EQ(as_text(member(member(rows[1], "quality"), "rss_bytes")), "partial");
    EXPECT_EQ(as_text(member(member(rows[1], "reasons"), "owner")), "source_failed");

    const auto grouped = peelf::parse_json(format_result(
        frame, run(frame, {.fields = {"rss_bytes"}, .group_by = "owner"}), OutputFormat::Json));
    ASSERT_TRUE(grouped);
    const auto& group = elements(member(*grouped, "rows"))[0];
    EXPECT_EQ(as_text(member(group, "members")), "1");
    EXPECT_EQ(as_text(member(member(group, "known"), "rss_bytes")), "0");
}

TEST(MonitoringQueryTest, TextTableAlignsNumbersAndWideCharacters) {
    auto data = counters();
    data.rows = {process(7, 1, "caf\xc3\xa9", Counter::complete(5)),
                 process(1234, 1, "\xe6\x97\xa5\xe6\x9c\xac", Counter::missing(Reason::Denied)),
                 process(1235, 1, "x", Counter::complete(2048))};
    const auto frame = sample(std::move(data));
    const Query query{.fields = {"name", "pid", "rss_bytes"}};
    EXPECT_EQ(format_result(frame, run(frame, query), OutputFormat::Text),
              "Name   PID  Resident\n"
              "caf\xc3\xa9     7       5 B\n"
              "\xe6\x97\xa5\xe6\x9c\xac  1234  (denied)\n"
              "x     1235   2.0 KiB\n");
    EXPECT_FALSE(
        format_result(frame, run(frame, query), OutputFormat::Text, false).starts_with("Name"));
    const auto grouped = format_result(
        frame, run(frame, {.fields = {"rss_bytes"}, .group_by = "state"}), OutputFormat::Text);
    EXPECT_NE(grouped.find("2.0 KiB (2 of 3)"), std::string::npos) << grouped;
}

TEST(MonitoringQueryTest, HostTotalsCoresAndVolumesKeepTheirReasons) {
    auto data = counters();
    data.labels = {"nginx.service", ""};
    data.rows = {process(1, 1, "a", Counter::complete(10)), process(2, 1, "b", Counter::complete(5)),
                 process(3, 1, "c", Counter::complete(1))};
    using Label = peelf::Reading<std::uint32_t>;
    data.rows[0].service = Label::complete(0);
    data.rows[1].service = Label::complete(0);
    data.rows[2].service = Label::complete(1);
    peelf::HostCounters host;
    host.cores = {{.id = 0}, {.id = 2}};
    host.cores_reason = host.devices_reason = host.filesystems_reason = Reason::None;
    host.interfaces_reason = Reason::Unsupported;
    host.load_1m = Counter::complete(1255);
    host.devices = {{.name = "sda"}, {.name = "sda1", .partition = true}, {.name = "dm-0"}, {.name = "sdb"}};
    host.filesystems = {{.name = "/", .total_bytes = Counter::complete(8), .available_bytes = Counter::complete(6)},
                        {.name = "/net", .total_bytes = Counter::missing(Reason::NotRequested)}};
    data.host = std::move(host);
    auto frame = sample(std::move(data));
    frame.host_rates.cores = {peelf::Reading<peelf::Share>::complete({1, 8}),
                              peelf::Reading<peelf::Share>::missing(Reason::FirstSample)};
    frame.host_rates.devices = std::vector<peelf::DeviceRates>(4, {.read = Rate::complete({3, 2 * kSecond})});
    frame.host_rates.pressure.io_full = peelf::Reading<peelf::Share>::complete({1, 4});

    EXPECT_EQ(shown(frame, "load_1m", FieldScope::Host), "1.255");
    EXPECT_EQ(shown(frame, "io_stall_percent", FieldScope::Host), "25.000");
    // The partition and the mapped volume repeat the traffic of their disk.
    EXPECT_EQ(shown(frame, "disk_read_rate", FieldScope::Host), "3.000");
    EXPECT_EQ(shown(frame, "net_receive_rate", FieldScope::Host), "unsupported");
    const auto cores = run(frame, {.scope = FieldScope::Core});
    ASSERT_EQ(cores.rows.size(), 2u);
    EXPECT_EQ(std::get<double>(*cores.rows[0].cells[1].value), 12.5);
    EXPECT_EQ(cores.rows[1].cells[1].reason, Reason::FirstSample);
    const auto volumes = run(frame, {.scope = FieldScope::Filesystem, .fields = {"used_percent", "used_bytes"}});
    EXPECT_EQ(std::get<double>(*volumes.rows[0].cells[0].value), 25.0);
    EXPECT_EQ(std::get<std::uint64_t>(*volumes.rows[0].cells[1].value), 2u);
    EXPECT_EQ(volumes.rows[1].cells[0].reason, Reason::NotRequested);
    const auto services = run(frame, {.fields = {"service", "rss_bytes"}, .group_by = "service",
                                      .sort = {{"rss_bytes", true}}});
    ASSERT_EQ(services.rows.size(), 2u);
    EXPECT_EQ(std::get<std::string>(*services.rows[0].cells[0].value), "nginx.service");
    EXPECT_EQ(std::get<std::uint64_t>(*services.rows[0].cells[1].value), 15u);
    EXPECT_EQ(std::get<std::string>(*services.rows[1].cells[0].value), "(none)");
}

} // namespace
