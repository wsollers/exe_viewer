// SPDX-License-Identifier: BSD-2-Clause
#include <peelf/execution/scheduler/batch_executor.hpp>
#include <peelf/execution/scheduler/publication.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <barrier>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <future>
#include <latch>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <source_location>
#include <stdexcept>
#include <stop_token>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

namespace {
namespace ex = peelf::execution;
namespace op = peelf::operations;
using namespace std::chrono_literals;
using op::DecodeMode;
using op::ErrorCode;
using op::OutcomeStatus;

// Waits for another thread. A test that waits forever has threads it cannot clean up, so it aborts.
void eventually(const std::function<bool()>& reached,
                std::source_location where = std::source_location::current()) {
    const auto give_up = std::chrono::steady_clock::now() + 60s;
    while (!reached()) {
        if (std::chrono::steady_clock::now() > give_up) {
            std::fprintf(stderr, "Timed out waiting at line %u\n", unsigned{where.line()});
            std::abort();
        }
        std::this_thread::sleep_for(100us);
    }
}

void wait_for_stop(const std::stop_token& stop) {
    std::latch stopped{1};
    const std::stop_callback on_stop(stop, [&] { stopped.count_down(); });
    stopped.wait();
}

// Time moves only when a test moves it.
class ManualClock final : public ex::DeadlineClock {
  public:
    [[nodiscard]] time_point now() const noexcept override {
        return time_point{std::chrono::milliseconds{elapsed_.load()}};
    }
    void wait(std::unique_lock<std::mutex>& lock, std::condition_variable& changed,
              std::optional<time_point> deadline) override {
        ++waits_;
        if (!deadline) {
            changed.wait(lock);
        } else if (now() < *deadline) {
            changed.wait_for(lock, 1ms); // polls, because advance() notifies nobody
        }
    }
    void advance(std::chrono::milliseconds step) { elapsed_ += step.count(); }
    [[nodiscard]] int waits() const { return waits_; }

  private:
    std::atomic<std::int64_t> elapsed_{1'000};
    std::atomic<int> waits_{};
};

// Encodes every field. The structured bindings stop compiling when a contract type gains one.
class Encoder {
  public:
    template <class T> void put(const T& value) {
        if constexpr (std::is_enum_v<T>) {
            put(static_cast<std::int64_t>(value));
        } else if constexpr (std::is_integral_v<T>) {
            auto bits = static_cast<std::uint64_t>(value);
            for (int byte = 0; byte < 8; ++byte, bits >>= 8U) {
                bytes_.push_back(static_cast<char>(bits & 0xFFU));
            }
        } else {
            encode(value);
        }
    }
    [[nodiscard]] std::string take() { return std::move(bytes_); }

  private:
    template <class... T> void all(const T&... values) { (put(values), ...); }
    template <class T> void encode(const std::optional<T>& value) {
        put(value.has_value());
        if (value) {
            put(*value);
        }
    }
    template <class T> void encode(const std::vector<T>& values) {
        put(values.size());
        for (const auto& value : values) {
            put(value);
        }
    }
    void encode(const std::string& text) {
        put(text.size());
        bytes_ += text;
    }
    void encode(const op::SnapshotId& value) {
        const auto& [image, slice, revision, symbols, annotations] = value;
        all(image, slice, revision, symbols, annotations);
    }
    void encode(const op::ProviderIdentity& value) {
        const auto& [id, version, options] = value;
        all(id, version, options);
    }
    void encode(const peelf::Evidence& value) {
        const auto& [tag, source, detail, address, offset] = value;
        all(tag, source, detail, address, offset);
    }
    void encode(const op::Diagnostic& value) {
        const auto& [code, severity, message, evidence] = value;
        all(code, severity, message, evidence);
    }
    void encode(const viewer::FunctionExtent& value) {
        const auto& [offset, address, size, source, truncated] = value;
        all(offset, address, size, source, truncated);
    }
    void encode(const op::FunctionRef& value) {
        const auto& [extent, mode, name, aliases] = value;
        all(extent, mode, name, aliases);
    }
    void encode(const op::OperationError& value) {
        const auto& [code, message, stage, retryable, candidates, evidence, provider, current] =
            value;
        all(code, message, stage, retryable, candidates, evidence, provider, current);
    }
    void encode(const viewer::CodeRange& value) {
        const auto& [address, size] = value;
        all(address, size);
    }
    void encode(const viewer::DecompiledLine& value) {
        const auto& [address, text, ranges] = value;
        all(address, text, ranges);
    }
    void encode(const viewer::DataMember& value) {
        const auto& [name, type, offset, size, width, bit] = value;
        all(name, type, offset, size, width, bit);
    }
    void encode(const viewer::DataEnumEnumerator& value) {
        const auto& [name, number] = value;
        all(name, number);
    }
    void encode(const viewer::DataTypeRecord& value) {
        const auto& [name, size, is_union, members, is_enum, is_signed, custom, underlying,
                     constants, aliases] = value;
        all(name, size, is_union, members, is_enum, is_signed, custom, underlying, constants,
            aliases);
    }
    void encode(const viewer::DecompiledUnit& value) {
        const auto& [status, provider, diagnostic, lines, types, cache_source] = value;
        all(status, provider, diagnostic, lines, types, cache_source);
    }
    void encode(const op::BatchItem& value) {
        const auto& [ordinal, status, function, unit, error, diagnostics, same_as] = value;
        all(ordinal, status, function, unit, error, diagnostics, same_as);
    }
    void encode(const op::DecompileBatch& value) {
        const auto& [provider, items, unique] = value;
        all(provider, items, unique);
    }
    void encode(const ex::BatchResult& value) {
        const auto& [request, snapshot, status, batch, error, diagnostics] = value;
        all(request, snapshot, status, batch, error, diagnostics);
    }

    std::string bytes_{};
};

std::string bytes_of(const ex::BatchResult& result) {
    Encoder encoder;
    encoder.put(result);
    return encoder.take();
}

const op::SnapshotId test_snapshot{"image", 0, 3, "symbols", "annotations"};

constexpr std::uint64_t unmapped_below = 0x100;

op::FunctionSelector at(std::uint64_t address, std::optional<DecodeMode> mode = std::nullopt) {
    return op::AddressSelector{.value = address, .decode_mode = mode};
}

op::FunctionSelector named(std::uint64_t address) {
    return op::NameSelector{.name = std::to_string(address)};
}

op::FunctionRef function_at(std::uint64_t address, DecodeMode mode = DecodeMode::Default) {
    return {.extent = {.file_offset = address / 2, .virtual_address = address, .size = 16},
            .decode_mode = mode,
            .name = "f" + std::to_string(address),
            .aliases = {"alias" + std::to_string(address)}};
}

ex::ResolveResult resolved(op::FunctionRef function) {
    ex::ResolveResult result;
    result.snapshot = test_snapshot;
    result.status = OutcomeStatus::Complete;
    result.value = std::move(function);
    return result;
}

ex::ResolveResult resolve(const op::FunctionSelector& selector) {
    if (const auto* name = std::get_if<op::NameSelector>(&selector)) {
        auto result = resolved(function_at(std::stoull(name->name)));
        result.diagnostics.push_back({.code = "resolve.name", .message = "matched " + name->name});
        return result;
    }
    const auto& address = std::get<op::AddressSelector>(selector);
    if (address.value < unmapped_below) {
        ex::ResolveResult result;
        result.snapshot = test_snapshot;
        result.error = op::OperationError{.code = ErrorCode::AddressUnmapped,
                                          .message = "Nothing is mapped there.",
                                          .stage = "resolve"};
        return result;
    }
    return resolved(function_at(address.value, address.decode_mode.value_or(DecodeMode::Default)));
}

ex::DecompileResult provider_error(ErrorCode code, std::string message) {
    ex::DecompileResult result;
    result.snapshot = test_snapshot;
    result.error = op::OperationError{
        .code = code, .message = std::move(message), .stage = "decompile", .provider = "fake"};
    return result;
}

ex::DecompileResult decompiled(const op::FunctionRef& function, std::string text = "return;") {
    const auto address = function.entry_va();
    ex::DecompileResult result;
    result.snapshot = test_snapshot;
    result.status = OutcomeStatus::Complete;
    auto& value = result.value.emplace();
    value.function = function;
    value.provider = {"fake", "1", "options"};
    value.unit = {
        .status = viewer::DecompileStatus::Ready,
        .provider = "fake",
        .lines = {{.address = address, .text = std::move(text), .ranges = {{address, 4}}}},
        .types = {{.name = "type" + function.name,
                   .size = 8,
                   .members = {{.name = "next", .type = "void*", .offset = 0, .size = 8}}}},
    };
    result.diagnostics.push_back(
        {.code = "fake.note", .severity = op::Severity::Info, .message = "seen " + function.name});
    return result;
}

using Body = std::function<ex::DecompileResult(const ex::DecompileRequest&, const op::FunctionRef&,
                                               std::stop_token)>;

// A job against a fake provider, with a record of what ran.
struct Job {
    explicit Job(std::vector<op::FunctionSelector> selectors, Body run = {})
        : body(std::move(run)) {
        request.request_id = "r1";
        request.input = std::move(selectors);
        backend.snapshot = test_snapshot;
        backend.provider = {"fake", "1", "options"};
        backend.resolve = resolve;
        backend.decompile = [this](const auto& task, const auto& function, std::stop_token stop) {
            {
                const std::scoped_lock lock(mutex);
                started_order.push_back(function.entry_va());
            }
            ++started;
            return body ? body(task, function, std::move(stop)) : decompiled(function);
        };
    }

    ex::BatchResult run(ex::BatchExecutor& executor) {
        return executor.run(request, backend, control);
    }
    std::future<ex::BatchResult> launch(ex::BatchExecutor& executor) {
        return std::async(std::launch::async, [this, &executor] { return run(executor); });
    }

    ex::BatchRequest request{};
    ex::BatchBackend backend{};
    ex::BatchControl control{};
    Body body{};
    std::atomic<int> started{};
    std::mutex mutex{};
    std::vector<std::uint64_t> started_order{};
};

// Sees when a pooled job has recorded enough outcomes and then found nothing more to start.
class IdleWatch {
  public:
    IdleWatch(Job& job, const ManualClock& clock) : clock_(clock) {
        job.control.on_progress = [this](const op::JobProgress& progress) {
            waits_before_ = clock_.waits();
            completed_ = progress.completed;
        };
    }
    void wait_until_idle_after(std::uint64_t completed) const {
        eventually([&] { return completed_ >= completed && clock_.waits() > waits_before_; });
    }

  private:
    const ManualClock& clock_;
    std::atomic<int> waits_before_{};
    std::atomic<std::uint64_t> completed_{};
};

void expect_valid(const ex::BatchResult& result, std::size_t requested) {
    EXPECT_TRUE(result.valid_outcome());
    ASSERT_TRUE(result.value);
    EXPECT_TRUE(result.value->has_ordered_outcomes(requested));
    for (const auto& item : result.value->items) {
        SCOPED_TRACE(item.ordinal);
        const bool usable =
            item.status == OutcomeStatus::Complete || item.status == OutcomeStatus::Partial;
        EXPECT_EQ(item.unit.has_value(), usable);
        if (item.status != OutcomeStatus::Partial) { // which may have both
            EXPECT_NE(item.error.has_value(), usable);
        }
    }
}

std::vector<OutcomeStatus> statuses(const ex::BatchResult& result) {
    std::vector<OutcomeStatus> all;
    for (const auto& item : result.value.value().items) {
        all.push_back(item.status);
    }
    return all;
}

const op::BatchItem& item(const ex::BatchResult& result, std::size_t ordinal) {
    return result.value.value().items.at(ordinal);
}

ErrorCode error_code(const ex::BatchResult& result, std::size_t ordinal) {
    return item(result, ordinal).error.value().code;
}

constexpr auto complete = OutcomeStatus::Complete;
constexpr auto partial = OutcomeStatus::Partial;
constexpr auto failed = OutcomeStatus::Failed;
constexpr auto cancelled = OutcomeStatus::Cancelled;
using Statuses = std::vector<OutcomeStatus>;

// Rules that hold for the reference and for the pool.
enum class Kind { Serial, Pool };

class BatchExecution : public testing::TestWithParam<Kind> {
  protected:
    [[nodiscard]] std::unique_ptr<ex::BatchExecutor> executor(ex::ResourceBudget budget = {
                                                                  .slots = 4}) const {
        if (GetParam() == Kind::Serial) {
            return std::make_unique<ex::SerialExecutor>(budget, clock);
        }
        return std::make_unique<ex::ThreadPoolExecutor>(budget, clock);
    }
    std::shared_ptr<ManualClock> clock = std::make_shared<ManualClock>();
};

INSTANTIATE_TEST_SUITE_P(Executors, BatchExecution, testing::Values(Kind::Serial, Kind::Pool),
                         [](const auto& test) {
                             return test.param == Kind::Serial ? "Serial" : "Pool";
                         });

TEST_P(BatchExecution, PublishesTheContractExampleInRequestOrder) {
    constexpr std::uint64_t leaf = 0x39FA61390;
    constexpr std::uint64_t first = 0x39FA613B0;
    constexpr std::uint64_t second = 0x39FA613CE;
    Job job({at(leaf), at(first), at(second), at(leaf)}, [](auto&, const auto& function, auto) {
        return function.entry_va() == second
                   ? provider_error(ErrorCode::ProviderFailed, "no output")
                   : decompiled(function);
    });
    const auto result = job.run(*executor());

    expect_valid(result, 4);
    EXPECT_EQ(result.request_id, "r1");
    EXPECT_EQ(result.snapshot, test_snapshot);
    EXPECT_EQ(result.status, partial);
    EXPECT_FALSE(result.error);
    EXPECT_EQ(statuses(result), (Statuses{complete, complete, failed, complete}));
    EXPECT_EQ(result.value->unique_work_items, 3U);
    EXPECT_EQ(item(result, 3).same_as_ordinal, 0U);
    EXPECT_FALSE(item(result, 0).same_as_ordinal);
    EXPECT_EQ(error_code(result, 2), ErrorCode::ProviderFailed);
    EXPECT_EQ(item(result, 2).function->entry_va(), second);
    EXPECT_EQ(job.started, 3);
}

TEST_P(BatchExecution, SharesWorkOnlyBetweenEqualRequests) {
    Job job({at(1000), named(1000), at(1000, DecodeMode::Thumb), at(1000)});
    const auto result = job.run(*executor());
    expect_valid(result, 4);
    EXPECT_EQ(job.started, 2);
    EXPECT_EQ(result.value->unique_work_items, 2U);
    EXPECT_EQ(item(result, 1).same_as_ordinal, 0U);
    EXPECT_FALSE(item(result, 2).same_as_ordinal);
    EXPECT_EQ(item(result, 3).same_as_ordinal, 0U);

    // Each ordinal keeps its own resolution diagnostics ahead of the shared ones.
    ASSERT_EQ(item(result, 1).diagnostics.size(), 2U);
    EXPECT_EQ(item(result, 1).diagnostics[0].code, "resolve.name");
    EXPECT_EQ(item(result, 1).diagnostics[1].code, "fake.note");
    EXPECT_EQ(item(result, 3).diagnostics.size(), 1U);

    Job forced({at(1000), at(1000)});
    forced.request.options.force_reanalyze = true;
    const auto again = forced.run(*executor());
    EXPECT_EQ(forced.started, 2);
    EXPECT_FALSE(item(again, 1).same_as_ordinal);
}

TEST_P(BatchExecution, ContainsEachFailureToItsOwnOrdinals) {
    Job job({at(1), at(2000), at(3000), at(4000), at(5000), at(6000), at(7000), at(2000)},
            [](auto&, const auto& function, auto) {
                switch (function.entry_va()) {
                case 2000:
                    return provider_error(ErrorCode::ProviderFailed, "no output");
                case 3000:
                    throw std::runtime_error("crashed");
                case 4000:
                    return decompiled(function_at(9999)); // the wrong function
                case 5000: {
                    auto result = decompiled(function);
                    result.snapshot.edit_revision += 1;
                    return result;
                }
                case 6000: {
                    auto result = decompiled(function);
                    result.status = partial;
                    result.error = op::OperationError{.code = ErrorCode::LimitExceeded};
                    return result;
                }
                default:
                    return decompiled(function);
                }
            });
    const auto result = job.run(*executor());
    expect_valid(result, 8);
    EXPECT_EQ(result.status, partial);
    EXPECT_EQ(statuses(result),
              (Statuses{failed, failed, failed, failed, failed, partial, complete, failed}));
    EXPECT_EQ(error_code(result, 0), ErrorCode::AddressUnmapped);
    EXPECT_EQ(error_code(result, 1), ErrorCode::ProviderFailed);
    EXPECT_EQ(error_code(result, 2), ErrorCode::Internal);
    EXPECT_NE(item(result, 2).error->message.find("crashed"), std::string::npos);
    EXPECT_EQ(error_code(result, 3), ErrorCode::Internal);
    EXPECT_EQ(error_code(result, 4), ErrorCode::Internal);
    EXPECT_EQ(item(result, 7).same_as_ordinal, 1U);
}

TEST_P(BatchExecution, ContainsFailuresBeforeWorkStarts) {
    Job job({at(1000), at(2000), at(3000)});
    job.backend.resolve = [](const op::FunctionSelector& selector) {
        if (std::get<op::AddressSelector>(selector).value == 1000) {
            throw std::runtime_error("bad index");
        }
        return resolve(selector);
    };
    job.backend.cost = [](const op::FunctionRef& function) {
        if (function.entry_va() == 2000) {
            throw std::runtime_error("no estimate");
        }
        return ex::TaskCost{};
    };
    const auto result = job.run(*executor());
    expect_valid(result, 3);
    EXPECT_EQ(statuses(result), (Statuses{failed, failed, complete}));
    EXPECT_EQ(error_code(result, 0), ErrorCode::Internal);
    EXPECT_EQ(error_code(result, 1), ErrorCode::Internal);
    EXPECT_EQ(job.started, 1);
}

TEST_P(BatchExecution, RejectsWorkThatCanNeverFitTheBudget) {
    Job job({at(1000), at(2000), at(3000), at(4000), at(5000)});
    job.backend.cost = [](const op::FunctionRef& function) -> ex::TaskCost {
        switch (function.entry_va()) {
        case 1000:
            return {.slots = 3, .result_bytes = 500};
        case 2000:
            return {.memory_bytes = 600, .result_bytes = 500};
        case 3000:
            return {.result_bytes = 801};
        case 4000:
            return {.memory_bytes = std::numeric_limits<std::uint64_t>::max(), .result_bytes = 500};
        default:
            return {.slots = 2, .memory_bytes = 500, .result_bytes = 500};
        }
    };
    const auto result =
        job.run(*executor({.slots = 2, .memory_bytes = 1000, .result_buffer_bytes = 800}));
    expect_valid(result, 5);
    EXPECT_EQ(statuses(result), (Statuses{failed, failed, failed, failed, complete}));
    for (std::size_t ordinal = 0; ordinal < 4; ++ordinal) {
        EXPECT_EQ(error_code(result, ordinal), ErrorCode::LimitExceeded);
    }
    EXPECT_EQ(job.started_order, std::vector<std::uint64_t>{5000});
}

TEST_P(BatchExecution, AppliesTheRequestsOwnLimits) {
    const auto body = [](const auto&, const auto& function, auto) {
        return decompiled(function, std::string(function.entry_va() == 1000 ? 5000 : 500, 'x'));
    };
    Job job({at(1000), at(2000), at(3000), at(4000), at(2000)}, body);
    job.request.limits.result_bytes = 2000;
    const auto by_size = job.run(*executor());
    expect_valid(by_size, 5);
    // The first is too large alone. The last does not fit beside the three that came before it.
    EXPECT_EQ(statuses(by_size), (Statuses{failed, complete, complete, failed, failed}));
    EXPECT_EQ(error_code(by_size, 0), ErrorCode::LimitExceeded);
    EXPECT_EQ(error_code(by_size, 3), ErrorCode::LimitExceeded);
    EXPECT_EQ(error_code(by_size, 4), ErrorCode::LimitExceeded);

    Job many({at(1000), at(2000), at(1000), at(3000)});
    many.request.limits.unique_functions = 2;
    const auto by_count = many.run(*executor());
    EXPECT_EQ(statuses(by_count), (Statuses{complete, complete, complete, failed}));
    EXPECT_EQ(error_code(by_count, 3), ErrorCode::LimitExceeded);
    EXPECT_EQ(many.started, 2);
}

TEST_P(BatchExecution, RejectsMalformedCalls) {
    const auto code_of = [&](const Job& job) {
        const auto result = executor()->run(job.request, job.backend, job.control);
        EXPECT_TRUE(result.valid_outcome());
        EXPECT_FALSE(result.value);
        return result.error.value().code;
    };
    Job timeout({at(1000)});
    timeout.request.limits.per_item_timeout = 0ms;
    EXPECT_EQ(code_of(timeout), ErrorCode::RequestInvalid);
    Job tokens({at(1000)});
    tokens.control.cancel_items.resize(2);
    EXPECT_EQ(code_of(tokens), ErrorCode::RequestInvalid);
    Job backend({at(1000)});
    backend.backend.decompile = {};
    EXPECT_EQ(code_of(backend), ErrorCode::Internal);
}

TEST_P(BatchExecution, AnEmptyBatchIsComplete) {
    Job job({});
    const auto result = job.run(*executor());
    expect_valid(result, 0);
    EXPECT_EQ(result.status, complete);
}

TEST_P(BatchExecution, GivesTheProviderOneResolvedFunctionAndNarrowedLimits) {
    Job job({named(1000)});
    job.request.options.settings["mode"] = "fast";
    job.request.limits.instructions = 7;
    job.request.limits.per_item_timeout = 50ms;
    job.request.limits.deadline = clock->now() + 1h;
    job.backend.cost = [](const auto&) { return ex::TaskCost{.result_bytes = 4000}; };
    job.body = [&](const ex::DecompileRequest& task, const auto& function, auto) {
        EXPECT_EQ(task.request_id, "r1");
        EXPECT_EQ(std::get<op::AddressSelector>(task.input).value, 1000U);
        EXPECT_EQ(std::get<op::AddressSelector>(task.input).decode_mode, DecodeMode::Default);
        EXPECT_EQ(task.options.settings.at("mode"), "fast");
        EXPECT_EQ(task.limits.instructions, 7U);
        EXPECT_EQ(task.limits.result_bytes, 4000U);
        EXPECT_EQ(task.limits.deadline, clock->now() + 50ms);
        return decompiled(function);
    };
    EXPECT_EQ(job.run(*executor()).status, complete);
}

TEST_P(BatchExecution, TheJobDeadlineKeepsWhatFinishedInTime) {
    Job job({at(1000), at(2000), at(3000), at(1000)});
    job.request.limits.deadline = clock->now() + 100ms;
    job.body = [&](const auto&, const auto& function, std::stop_token stop) {
        if (function.entry_va() == 2000) {
            clock->advance(100ms);
            wait_for_stop(stop);
        }
        return decompiled(function); // too late for 2000
    };
    const auto result = job.run(*executor({.slots = 1}));
    expect_valid(result, 4);
    EXPECT_EQ(result.status, cancelled);
    EXPECT_EQ(result.error.value().code, ErrorCode::JobDeadlineExceeded);
    EXPECT_EQ(statuses(result), (Statuses{complete, cancelled, cancelled, complete}));
    EXPECT_EQ(error_code(result, 1), ErrorCode::JobDeadlineExceeded);
    EXPECT_EQ(error_code(result, 2), ErrorCode::JobDeadlineExceeded);
    EXPECT_EQ(job.started_order, (std::vector<std::uint64_t>{1000, 2000}));
}

TEST_P(BatchExecution, AResultReturnedAtTheJobDeadlineIsTooLate) {
    Job job({at(1000), at(2000), at(3000)});
    job.request.limits.deadline = clock->now() + 100ms;
    job.body = [&](const auto&, const auto& function, auto) {
        // The pool can start the third task before it sees the late return. By then it waits
        // for this task without a deadline, so its number of waits no longer grows.
        if (function.entry_va() == 3000) {
            return decompiled(function);
        }
        // Once the executor is asleep, only the time of the return can show that it was late.
        const auto waits = clock->waits();
        eventually([&] { return clock->waits() > waits; });
        clock->advance(function.entry_va() == 1000 ? 99ms : 1ms);
        return decompiled(function);
    };
    const auto result = job.run(*executor({.slots = 1}));
    EXPECT_EQ(result.error.value().code, ErrorCode::JobDeadlineExceeded);
    EXPECT_EQ(statuses(result), (Statuses{complete, cancelled, cancelled}));
}

TEST_P(BatchExecution, NothingRunsAfterTheJobDeadline) {
    Job job({at(1000), at(2000)});
    job.request.limits.deadline = clock->now();
    job.backend.resolve = [](const auto& selector) {
        ADD_FAILURE() << "resolved after the deadline";
        return resolve(selector);
    };
    const auto result = job.run(*executor());
    expect_valid(result, 2);
    EXPECT_EQ(statuses(result), (Statuses{cancelled, cancelled}));
    EXPECT_EQ(error_code(result, 0), ErrorCode::JobDeadlineExceeded);
    EXPECT_EQ(job.started, 0);
}

TEST_P(BatchExecution, AnItemThatTimesOutDoesNotStopTheOthers) {
    Job job({at(1000), at(2000), at(3000), at(2000)});
    job.request.limits.per_item_timeout = 100ms;
    job.body = [&](const auto&, const auto& function, std::stop_token stop) {
        if (function.entry_va() == 2000) {
            clock->advance(100ms);
            wait_for_stop(stop);
        }
        return decompiled(function);
    };
    const auto result = job.run(*executor({.slots = 1}));
    expect_valid(result, 4);
    EXPECT_EQ(result.status, partial);
    EXPECT_EQ(statuses(result), (Statuses{complete, failed, complete, failed}));
    EXPECT_EQ(error_code(result, 1), ErrorCode::ProviderTimeout);
    EXPECT_EQ(item(result, 1).error->provider, "fake");
}

TEST_P(BatchExecution, ItemTimeStartsWhenTheTaskStarts) {
    Job job({at(1000), at(2000), at(3000)});
    job.request.limits.per_item_timeout = 100ms;
    job.body = [&](const auto&, const auto& function, auto) {
        clock->advance(function.entry_va() == 3000 ? 100ms : 99ms);
        return decompiled(function); // returns without waiting for a stop request
    };
    const auto result = job.run(*executor({.slots = 1}));
    EXPECT_EQ(statuses(result), (Statuses{complete, complete, failed}));
    EXPECT_EQ(error_code(result, 2), ErrorCode::ProviderTimeout);
}

TEST_P(BatchExecution, CancellationKeepsWhatFinishedAndDropsLateResults) {
    std::stop_source cancel;
    Job job({at(1000), at(2000), at(3000)});
    job.control.cancel = cancel.get_token();
    job.body = [&](const auto&, const auto& function, std::stop_token stop) {
        if (function.entry_va() == 2000) {
            cancel.request_stop();
            wait_for_stop(stop);
        }
        return decompiled(function);
    };
    const auto result = job.run(*executor({.slots = 1}));
    expect_valid(result, 3);
    EXPECT_EQ(result.status, cancelled);
    EXPECT_EQ(result.error.value().code, ErrorCode::JobCancelled);
    EXPECT_EQ(statuses(result), (Statuses{complete, cancelled, cancelled}));
    EXPECT_EQ(error_code(result, 1), ErrorCode::JobCancelled);
    EXPECT_EQ(job.started, 2);
}

TEST_P(BatchExecution, ACancelledJobNeverStarts) {
    std::stop_source cancel;
    cancel.request_stop();
    Job job({at(1000), at(1)});
    job.control.cancel = cancel.get_token();
    const auto result = job.run(*executor());
    expect_valid(result, 2);
    EXPECT_EQ(result.status, cancelled);
    EXPECT_EQ(statuses(result), (Statuses{cancelled, cancelled}));
    EXPECT_FALSE(item(result, 1).function);
    EXPECT_EQ(job.started, 0);
}

TEST_P(BatchExecution, CancellingOneDuplicateKeepsTheSharedWork) {
    std::array<std::stop_source, 4> cancel;
    Job job({at(1000), at(2000), at(1000), at(1000)});
    for (const auto& source : cancel) {
        job.control.cancel_items.push_back(source.get_token());
    }
    job.body = [&](const auto&, const auto& function, std::stop_token stop) {
        if (function.entry_va() == 1000) {
            cancel[0].request_stop();
            EXPECT_FALSE(stop.stop_requested());
        } else {
            cancel[1].request_stop(); // the only ordinal that wants this one
            wait_for_stop(stop);
        }
        return decompiled(function);
    };
    const auto result = job.run(*executor());
    expect_valid(result, 4);
    EXPECT_EQ(result.status, partial);
    EXPECT_FALSE(result.error);
    EXPECT_EQ(statuses(result), (Statuses{cancelled, cancelled, complete, complete}));
    EXPECT_EQ(error_code(result, 0), ErrorCode::JobCancelled);
    EXPECT_FALSE(item(result, 2).same_as_ordinal);
    EXPECT_EQ(item(result, 3).same_as_ordinal, 2U);
}

TEST_P(BatchExecution, ReportsProgressAndIgnoresABrokenCallback) {
    Job job({at(1), at(1000), at(2000), at(1000)});
    std::vector<std::uint64_t> seen;
    job.control.on_progress = [&](const op::JobProgress& progress) {
        EXPECT_EQ(progress.total, 4U);
        seen.push_back(progress.completed);
        throw std::runtime_error("broken");
    };
    EXPECT_EQ(job.run(*executor()).status, partial);
    ASSERT_FALSE(seen.empty());
    EXPECT_EQ(std::ranges::adjacent_find(seen, std::greater_equal{}), seen.end());
    EXPECT_EQ(seen.back(), 4U);
}

TEST_P(BatchExecution, StopsRealWorkOnTheSteadyClock) {
    clock = nullptr;
    const auto steady = ex::DeadlineClock::steady();
    const ex::ResourceBudget budget{.slots = 2};
    Job job({at(1000), at(2000)}, [](const auto&, const auto& function, std::stop_token stop) {
        wait_for_stop(stop);
        return decompiled(function);
    });
    job.request.limits.per_item_timeout = 2ms;
    job.request.limits.deadline = ex::DeadlineClock::time_point::max();
    ex::BatchResult result;
    if (GetParam() == Kind::Serial) {
        result = ex::SerialExecutor(budget, steady).run(job.request, job.backend);
    } else {
        result = ex::ThreadPoolExecutor(budget, steady).run(job.request, job.backend);
    }
    EXPECT_EQ(statuses(result), (Statuses{failed, failed}));
    EXPECT_EQ(error_code(result, 1), ErrorCode::ProviderTimeout);
}

// Byte equality with the reference.

TEST(BatchBytes, EveryCompletionOrderEqualsTheSerialRun) {
    const std::vector<op::FunctionSelector> selectors{at(1000), named(2000), at(1000),   at(3000),
                                                      at(4000), at(3000),    named(1000)};
    const auto outcome = [](const op::FunctionRef& function) {
        auto result = function.entry_va() == 3000
                          ? provider_error(ErrorCode::ProviderFailed, "no output")
                          : decompiled(function);
        if (function.entry_va() == 4000) {
            result.status = partial;
        }
        return result;
    };
    Job reference(selectors, [&](auto&, const auto& function, auto) { return outcome(function); });
    ex::SerialExecutor serial;
    const auto expected = bytes_of(reference.run(serial));

    ex::ThreadPoolExecutor pool({.slots = 4});
    std::array<std::uint64_t, 4> order{1000, 2000, 3000, 4000};
    int orders = 0;
    do {
        // Each recorded completion lets the next task return.
        std::map<std::uint64_t, std::latch> gates;
        for (const auto address : order) {
            gates.try_emplace(address, 1);
        }
        std::mutex mutex;
        std::vector<std::uint64_t> returned;
        Job job(selectors, [&](const auto&, const auto& function, auto) {
            gates.at(function.entry_va()).wait();
            const std::scoped_lock lock(mutex);
            returned.push_back(function.entry_va());
            return outcome(function);
        });
        std::size_t next = 0;
        job.control.on_progress = [&](const auto&) {
            if (++next < order.size()) {
                gates.at(order.at(next)).count_down();
            }
        };
        gates.at(order.front()).count_down();
        const auto result = job.run(pool);
        EXPECT_TRUE(std::ranges::equal(returned, order));
        EXPECT_EQ(bytes_of(result), expected);
        ++orders;
    } while (std::ranges::next_permutation(order).found);
    EXPECT_EQ(orders, 24);
}

struct MixedBatch {
    std::vector<op::FunctionSelector> selectors{};
    Body body{};
};

// Repeats, misses, failures, partial results and oversized results, in a fixed pseudo-random mix.
MixedBatch mixed_batch(std::uint32_t seed, std::size_t count) {
    auto next = [seed]() mutable {
        seed = seed * 1'664'525U + 1'013'904'223U;
        return seed >> 16U;
    };
    MixedBatch batch;
    for (std::size_t index = 0; index < count; ++index) {
        const std::uint64_t address = next() % 60 * 16;
        const bool by_name = next() % 4 == 0 && address >= unmapped_below;
        batch.selectors.push_back(
            by_name ? named(address)
                    : at(address, next() % 5 == 0 ? DecodeMode::Thumb : DecodeMode::Default));
    }
    batch.body = [](const auto&, const op::FunctionRef& function, auto) {
        const auto kind = function.entry_va() / 16;
        for (std::uint64_t spin = kind * 7 % 11; spin > 0; --spin) {
            std::this_thread::yield();
        }
        if (kind % 7 == 3) {
            return provider_error(ErrorCode::ProviderFailed, "no output for " + function.name);
        }
        if (kind % 11 == 5) {
            throw std::runtime_error("crashed on " + function.name);
        }
        auto result = decompiled(function, std::string(kind % 13 == 6 ? 2000 : kind * 5, 'x'));
        if (kind % 5 == 2) {
            result.status = partial;
        }
        return result;
    };
    return batch;
}

TEST(BatchBytes, AnyWorkerCountAndBudgetEqualsTheSerialRun) {
    for (std::uint32_t seed = 1; seed <= 4; ++seed) {
        const auto batch = mixed_batch(seed, 200);
        const auto prepare = [&](Job& job) {
            job.backend.cost = [](const op::FunctionRef& function) -> ex::TaskCost {
                const auto slots = static_cast<std::uint32_t>(function.entry_va() / 16 % 3);
                return {.slots = slots == 2 ? std::nullopt : std::optional{slots},
                        .memory_bytes = 500,
                        .result_bytes = 1500};
            };
            if (seed % 2 == 0) {
                job.request.limits.result_bytes = 20'000; // reached part of the way through
                job.request.limits.unique_functions = 40;
            }
        };
        // Room for barely more than two tasks, so every kind of waiting takes place.
        ex::ResourceBudget budget{.memory_bytes = 4500, .result_buffer_bytes = 3500};
        Job reference(batch.selectors, batch.body);
        prepare(reference);
        ex::SerialExecutor serial(budget);
        const auto expected = reference.run(serial);
        expect_valid(expected, 200);
        for (const auto status : {complete, partial, failed}) {
            EXPECT_TRUE(std::ranges::contains(statuses(expected), status));
        }

        for (const std::uint32_t slots : {1U, 2U, 3U, 8U, 16U}) {
            for (const bool tight : {true, false}) {
                SCOPED_TRACE(testing::Message()
                             << "seed " << seed << ", slots " << slots << ", tight " << tight);
                budget.slots = slots;
                ex::ThreadPoolExecutor pool(tight ? budget : ex::ResourceBudget{.slots = slots});
                Job job(batch.selectors, batch.body);
                prepare(job);
                EXPECT_EQ(bytes_of(job.run(pool)), bytes_of(expected));
                EXPECT_EQ(job.started, reference.started);
                EXPECT_EQ(pool.usage().memory_bytes, 0U);
                EXPECT_EQ(pool.usage().admitted_tasks, 0U);
                EXPECT_LE(pool.usage().peak_running_slots, slots);
                EXPECT_LE(pool.usage().peak_admitted_tasks, slots * 2);
                if (tight) {
                    EXPECT_LE(pool.usage().peak_memory_bytes, budget.memory_bytes);
                }
            }
        }
    }
}

// Pool behaviour.

std::vector<op::FunctionSelector> distinct(std::uint64_t count) {
    std::vector<op::FunctionSelector> selectors;
    for (std::uint64_t index = 1; index <= count; ++index) {
        selectors.push_back(at(index * 1000));
    }
    return selectors;
}

TEST(ThreadPool, RunsOneTaskPerSlotAtTheSameTime) {
    ex::ThreadPoolExecutor pool({.slots = 4});
    std::barrier together{4}; // passes only if four tasks run at once
    Job job(distinct(8), [&](const auto&, const auto& function, auto) {
        together.arrive_and_wait();
        return decompiled(function);
    });
    EXPECT_EQ(job.run(pool).status, complete);
    EXPECT_EQ(pool.usage().peak_running_slots, 4U);
}

TEST(ThreadPool, AdmitsTwoTasksPerSlotAndWaits) {
    const auto clock = std::make_shared<ManualClock>();
    ex::ThreadPoolExecutor pool({.slots = 2}, clock);
    std::latch gate{1};
    Job job(distinct(12), [&](const auto&, const auto& function, auto) {
        gate.wait();
        return decompiled(function);
    });
    const IdleWatch idle(job, *clock);
    auto result = job.launch(pool);
    idle.wait_until_idle_after(0);
    eventually([&] { return job.started == 2; });
    EXPECT_EQ(pool.usage().running_slots, 2U);
    EXPECT_EQ(pool.usage().admitted_tasks, 4U);
    gate.count_down();
    EXPECT_EQ(result.get().status, complete);
    EXPECT_EQ(pool.usage().peak_admitted_tasks, 4U);
}

TEST(ThreadPool, AFullResultBufferHoldsBackNewWork) {
    const auto clock = std::make_shared<ManualClock>();
    ex::ThreadPoolExecutor pool({.slots = 8, .result_buffer_bytes = 4000}, clock);
    std::latch gate{1};
    Job job(distinct(10), [&](const auto&, const auto& function, auto) {
        if (function.entry_va() == 1000) {
            gate.wait();
        }
        return decompiled(function, std::string(600, 'x'));
    });
    job.backend.cost = [](const auto&) { return ex::TaskCost{.result_bytes = 1000}; };
    const IdleWatch idle(job, *clock);
    auto result = job.launch(pool);

    // Three finished results fill the buffer. The fourth share stays free for ordinal 0.
    idle.wait_until_idle_after(3);
    eventually([&] { return job.started == 4; });
    EXPECT_EQ(pool.usage().admitted_tasks, 1U);
    gate.count_down();
    expect_valid(result.get(), 10);
    EXPECT_EQ(job.started, 10);
}

TEST(ThreadPool, HoldsBackWorkThatDoesNotFitInMemory) {
    const auto clock = std::make_shared<ManualClock>();
    ex::ThreadPoolExecutor pool({.slots = 8, .memory_bytes = 3999}, clock);
    std::latch gate{1};
    Job job(distinct(5), [&](const auto&, const auto& function, auto) {
        gate.wait();
        return decompiled(function);
    });
    job.backend.cost = [](const auto&) {
        return ex::TaskCost{.memory_bytes = 1000, .result_bytes = 1000};
    };
    const IdleWatch idle(job, *clock);
    auto result = job.launch(pool);
    idle.wait_until_idle_after(0);
    EXPECT_EQ(pool.usage().admitted_tasks, 1U);
    EXPECT_EQ(pool.usage().memory_bytes, 2000U);
    gate.count_down();
    EXPECT_EQ(result.get().status, complete);
    EXPECT_EQ(pool.usage().peak_memory_bytes, 2000U);
}

TEST(ThreadPool, AWideTaskIsNotOvertaken) {
    ex::ThreadPoolExecutor pool({.slots = 2});
    std::atomic<int> running{};
    Job job(distinct(6), [&](const auto&, const auto& function, auto) {
        const int others = running++;
        if (function.entry_va() % 2000 == 0) {
            EXPECT_EQ(others, 0);
        }
        std::this_thread::yield();
        --running;
        return decompiled(function);
    });
    job.backend.cost = [](const op::FunctionRef& function) {
        // Every second task has an unknown cost and so needs the whole pool.
        return ex::TaskCost{.slots =
                                function.entry_va() % 2000 == 0 ? std::nullopt : std::optional{1U}};
    };
    EXPECT_EQ(job.run(pool).status, complete);
    EXPECT_EQ(job.started_order, (std::vector<std::uint64_t>{1000, 2000, 3000, 4000, 5000, 6000}));
    EXPECT_EQ(pool.usage().peak_running_slots, 2U);
}

TEST(ThreadPool, JobsTakeTurnsForTheSharedBudget) {
    const auto clock = std::make_shared<ManualClock>();
    ex::ThreadPoolExecutor pool({.slots = 1}, clock);
    std::mutex mutex;
    std::vector<char> order;
    std::latch gate{1};
    const auto log = [&](char name, bool blocks) {
        return [&, name, blocks](const auto&, const auto& function, auto) {
            {
                const std::scoped_lock lock(mutex);
                order.push_back(name);
            }
            if (blocks && function.entry_va() == 1000) {
                gate.wait();
            }
            return decompiled(function);
        };
    };
    Job first(distinct(6), log('a', true));
    Job second(distinct(6), log('b', false));
    const IdleWatch first_idle(first, *clock);
    auto first_result = first.launch(pool);
    first_idle.wait_until_idle_after(0); // it now fills the pool and waits for more room
    const auto waits = clock->waits();
    auto second_result = second.launch(pool);
    eventually([&] { return clock->waits() > waits; });
    gate.count_down();
    EXPECT_EQ(first_result.get().status, complete);
    EXPECT_EQ(second_result.get().status, complete);

    // The first job admitted two tasks before the second one arrived. After that they alternate.
    EXPECT_EQ(std::string(order.begin(), order.end()), "aaababababbb");
}

TEST(ThreadPool, ConcurrentJobsKeepTheirOwnResults) {
    ex::ThreadPoolExecutor pool({.slots = 3, .memory_bytes = 6000, .result_buffer_bytes = 3000});
    const auto cost = [](const auto&) { return ex::TaskCost{.result_bytes = 1500}; };
    std::vector<std::unique_ptr<Job>> jobs;
    std::vector<std::string> expected;
    std::vector<std::future<ex::BatchResult>> results;
    for (std::uint32_t seed = 1; seed <= 6; ++seed) {
        const auto batch = mixed_batch(seed, 80);
        Job reference(batch.selectors, batch.body);
        reference.backend.cost = cost;
        ex::SerialExecutor serial({.memory_bytes = 6000, .result_buffer_bytes = 3000});
        expected.push_back(bytes_of(reference.run(serial)));
        jobs.push_back(std::make_unique<Job>(batch.selectors, batch.body));
        jobs.back()->backend.cost = cost;
    }
    for (const auto& job : jobs) {
        results.push_back(job->launch(pool));
    }
    for (std::size_t index = 0; index < results.size(); ++index) {
        EXPECT_EQ(bytes_of(results[index].get()), expected[index]);
    }
    EXPECT_LE(pool.usage().peak_memory_bytes, 6000U);
    EXPECT_LE(pool.usage().peak_admitted_tasks, 6U);
}

TEST(ThreadPool, CancellationTakesBackQueuedTasks) {
    const auto clock = std::make_shared<ManualClock>();
    ex::ThreadPoolExecutor pool({.slots = 1}, clock);
    std::latch gate{1};
    std::stop_source cancel;
    Job job(distinct(4), [&](const auto&, const auto& function, auto) {
        gate.wait();
        return decompiled(function);
    });
    job.control.cancel_items.resize(4);
    job.control.cancel_items[1] = cancel.get_token();
    const IdleWatch idle(job, *clock);
    auto result = job.launch(pool);
    idle.wait_until_idle_after(0);
    eventually([&] { return job.started == 1; });
    cancel.request_stop();
    idle.wait_until_idle_after(1);
    EXPECT_EQ(pool.usage().admitted_tasks, 2U); // the next task took the place it gave up
    gate.count_down();
    EXPECT_EQ(statuses(result.get()), (Statuses{complete, cancelled, complete, complete}));
    EXPECT_EQ(job.started_order, (std::vector<std::uint64_t>{1000, 3000, 4000}));
}

// The coordinator is busy while both tasks return, so it learns of everything at once.
TEST(ThreadPool, AResultCountsOnlyIfItsTaskReturnedBeforeTheStop) {
    ex::ThreadPoolExecutor pool({.slots = 2});
    std::latch gate{1};
    std::stop_source before_return;
    std::stop_source after_return;
    Job job(distinct(3), [&](const auto&, const auto& function, auto) {
        if (function.entry_va() != 1000) {
            gate.wait();
        }
        if (function.entry_va() == 2000) {
            before_return.request_stop();
        }
        return decompiled(function);
    });
    job.control.cancel_items = {{}, before_return.get_token(), after_return.get_token()};
    job.control.on_progress = [&](const op::JobProgress& progress) {
        if (progress.completed == 1) {
            gate.count_down();
            eventually([&] { return pool.usage().admitted_tasks == 0; });
            after_return.request_stop();
        }
    };
    EXPECT_EQ(statuses(job.run(pool)), (Statuses{complete, cancelled, complete}));
}

TEST(ThreadPool, ShutdownCancelsCurrentAndLaterJobs) {
    const auto clock = std::make_shared<ManualClock>();
    ex::ThreadPoolExecutor pool({.slots = 1}, clock);
    Job job(distinct(5), [](const auto&, const auto& function, std::stop_token stop) {
        if (function.entry_va() == 2000) {
            wait_for_stop(stop);
        }
        return decompiled(function);
    });
    const IdleWatch idle(job, *clock);
    auto result = job.launch(pool);
    idle.wait_until_idle_after(1);
    eventually([&] { return job.started == 2; });
    pool.shutdown();
    EXPECT_EQ(result.wait_for(60s), std::future_status::ready);
    const auto batch = result.get();
    expect_valid(batch, 5);
    EXPECT_EQ(batch.status, cancelled);
    EXPECT_EQ(batch.error.value().code, ErrorCode::JobCancelled);
    EXPECT_EQ(statuses(batch), (Statuses{complete, cancelled, cancelled, cancelled, cancelled}));
    EXPECT_EQ(job.started, 2);

    pool.shutdown(); // does nothing the second time
    Job late(distinct(2));
    const auto refused = late.run(pool);
    expect_valid(refused, 2);
    EXPECT_EQ(refused.status, cancelled);
    EXPECT_EQ(late.started, 0);
}

TEST(ThreadPool, DestructionWaitsForCurrentJobs) {
    Job job(distinct(3), [](const auto&, const auto& function, std::stop_token stop) {
        wait_for_stop(stop);
        return decompiled(function);
    });
    std::future<ex::BatchResult> result;
    {
        ex::ThreadPoolExecutor pool({.slots = 2});
        result = job.launch(pool);
        eventually([&] { return job.started == 2; });
    }
    EXPECT_EQ(statuses(result.get()), (Statuses{cancelled, cancelled, cancelled}));
}

TEST(ThreadPool, RefusesARunFromInsideItself) {
    ex::ThreadPoolExecutor pool({.slots = 1});
    Job inner(distinct(1));
    std::vector<ErrorCode> codes;
    const auto nested = [&] { codes.push_back(inner.run(pool).error.value().code); };
    Job job(distinct(1), [&](const auto&, const auto& function, auto) {
        nested();
        return decompiled(function);
    });
    job.control.on_progress = [&](const auto&) { nested(); };
    EXPECT_EQ(job.run(pool).status, complete);
    EXPECT_EQ(codes, (std::vector{ErrorCode::Internal, ErrorCode::Internal}));
    EXPECT_EQ(inner.run(pool).status, complete); // allowed again afterwards
}

// Publication.

TEST(BatchPublication, DropsAResultFromAnEarlierSession) {
    ex::SerialExecutor serial;
    Job job({at(1000)});
    const auto result = job.run(serial);

    const auto current = ex::check_current(result, 7, 7, test_snapshot);
    EXPECT_EQ(bytes_of(current), bytes_of(result));

    auto edited = test_snapshot;
    ++edited.edit_revision;
    // The second case moved away and back to the same content.
    for (const auto& [generation, snapshot] :
         {std::pair{std::uint64_t{7}, edited}, std::pair{std::uint64_t{9}, test_snapshot}}) {
        const auto stale = ex::check_current(result, 7, generation, snapshot);
        EXPECT_TRUE(stale.valid_outcome());
        EXPECT_EQ(stale.status, OutcomeStatus::Stale);
        EXPECT_FALSE(stale.value);
        EXPECT_EQ(stale.request_id, "r1");
        EXPECT_EQ(stale.snapshot, test_snapshot);
        EXPECT_EQ(stale.error.value().current_snapshot, snapshot);
    }
}

TEST(BatchPublication, AResultThatFinishesAfterTheSessionMovedIsStale) {
    ex::ThreadPoolExecutor pool({.slots = 1});
    std::atomic<std::uint64_t> generation{1};
    const auto submitted = generation.load();
    Job job({at(1000)}, [&](const auto&, const auto& function, auto) {
        ++generation; // the user opens another file while this runs
        return decompiled(function);
    });
    auto result = job.run(pool);
    EXPECT_EQ(result.status, complete);
    auto other = test_snapshot;
    other.image_sha256 = "other";
    const auto published = ex::check_current(std::move(result), submitted, generation, other);
    EXPECT_EQ(published.status, OutcomeStatus::Stale);
    EXPECT_FALSE(published.value);
}

} // namespace
