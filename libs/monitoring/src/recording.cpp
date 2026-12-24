#include <peelf/monitoring/recording.hpp>
#include <peelf/storage/bytes.hpp>
#include <peelf/storage/output.hpp>

#include <algorithm>
#include <charconv>

namespace peelf {
namespace {
constexpr std::size_t max_frames = 4096, max_rows = 100000, max_string = 1024;
constexpr std::uint64_t max_bytes = 64u << 20u;
constexpr auto fields = std::array{
    &ProcessCounters::cpu_user, &ProcessCounters::cpu_kernel, &ProcessCounters::resident_bytes,
    &ProcessCounters::private_commit_bytes, &ProcessCounters::io_read_bytes,
    &ProcessCounters::io_write_bytes, &ProcessCounters::io_read_ops, &ProcessCounters::io_write_ops,
    &ProcessCounters::thread_count, &ProcessCounters::object_count};

struct Encode {
    std::string data{"PEELF-SAMPLES/1\n"};
    void number(std::uint64_t value) {
        data += std::to_string(value);
        data += ' ';
    }
    void text(std::string_view value) {
        number(value.size());
        data += value;
        data += '\n';
    }
    template<class T> void reading(Reading<T> field) {
        number(std::to_underlying(field.availability()));
        number(std::to_underlying(field.reason()));
        if (field.value()) { number(*field.value()); }
    }
};

struct Malformed {};
struct Decode {
    std::string_view data;
    std::uint64_t number(std::uint64_t maximum = UINT64_MAX) {
        std::uint64_t value{};
        const auto* end = data.data() + data.size();
        const auto [p, ec] = std::from_chars(data.data(), end, value);
        if (ec != std::errc{} || p == end || *p != ' ' || value > maximum) { throw Malformed{}; }
        data.remove_prefix(static_cast<std::size_t>(p - data.data()) + 1);
        return value;
    }
    std::string text() {
        const auto size = static_cast<std::size_t>(number(max_string));
        if (size >= data.size() || data[size] != '\n') { throw Malformed{}; }
        std::string value(data.substr(0, size));
        data.remove_prefix(size + 1);
        return value;
    }
    template<class T> Reading<T> reading() {
        const auto state = static_cast<CaptureAvailability>(number(4));
        const auto why = static_cast<ReadingReason>(number(std::to_underlying(ReadingReason::Overflow)));
        using R = Reading<T>;
        if (state == CaptureAvailability::Unavailable && why != ReadingReason::None &&
            why != ReadingReason::Redacted) {
            return R::missing(why == ReadingReason::NotRequested ? ReadingReason::NotCaptured : why);
        }
        if (state == CaptureAvailability::Redacted && why == ReadingReason::Redacted) {
            return R::missing(why);
        }
        const auto value = static_cast<T>(number(std::numeric_limits<T>::max()));
        if (state == CaptureAvailability::Complete && why == ReadingReason::None) {
            return R::complete(value);
        }
        if (state == CaptureAvailability::Partial && why == ReadingReason::SourceCapped) {
            return R::lower_bound(value);
        }
        if (state == CaptureAvailability::Stale && why == ReadingReason::PreviouslyObserved) {
            return R::complete(value).as_stale();
        }
        throw Malformed{};
    }
    ReadInterval interval() {
        ReadInterval result{number(), number()};
        if (result.end_ns < result.begin_ns) { throw Malformed{}; }
        return result;
    }
};
} // namespace

Result<void> ProcessRecording::append(const Delivery& delivery) {
    if (!delivery.frame) { return make_error("process.no_frame"); }
    const auto& f = *delivery.frame;
    const auto& c = f.counters;
    if (samples_.size() >= max_frames || c.rows.size() > 10000 || c.rows.size() > max_rows - rows_ ||
        interval_.count() <= 0 || interval_ > std::chrono::hours(24) ||
        !has_identity_scope(c.scope) || !c.cpu_units_per_second || !f.sequence ||
        (!samples_.empty() && f.sequence <= samples_.back().sequence)) {
        return make_error("process.invalid_recording");
    }
    if (c.collection.end_ns < c.collection.begin_ns) { return make_error("process.invalid_interval"); }
    if (const auto* host = std::get_if<HostScope>(&c.scope)) {
        if (host->host_id.size() > max_string || host->boot_id.size() > max_string) {
            return make_error("process.invalid_scope");
        }
    } else if (std::get<CaptureScope>(c.scope).capture_id.size() > max_string) {
        return make_error("process.invalid_scope");
    }
    ProcessId previous{};
    for (const auto& row : c.rows) {
        if (row.pid <= previous || row.name.size() > max_string || row.read.begin_ns > row.read.end_ns) {
            return make_error("process.invalid_row");
        }
        previous = row.pid;
    }
    samples_.push_back({f.sequence, f.generation, std::max(f.missed_before, delivery.coalesced),
                        f.captured_unix_ms, f.requested_groups, c});
    for (auto& row : samples_.back().counters.rows) {
        for (auto field : fields) {
            if ((row.*field).reason() == ReadingReason::NotRequested) {
                row.*field = Reading<std::uint64_t>::missing(ReadingReason::NotCaptured);
            }
        }
    }
    rows_ += c.rows.size();
    return {};
}

Result<void> ProcessRecording::save(const std::filesystem::path& path) const {
    if (samples_.empty()) { return make_error("process.empty_recording"); }
    Encode e;
    e.number(static_cast<std::uint64_t>(interval_.count()));
    e.number(samples_.size());
    for (const auto& f : samples_) {
        const auto& c = f.counters;
        e.number(f.sequence); e.number(f.generation); e.number(f.missed_before);
        e.number(f.captured_unix_ms); e.number(f.requested_groups);
        if (const auto* host = std::get_if<HostScope>(&c.scope)) {
            e.number(0); e.text(host->host_id); e.text(host->boot_id);
            e.number(host->pid_namespace.has_value());
            if (host->pid_namespace) { e.number(*host->pid_namespace); }
        } else {
            e.number(1); e.text(std::get<CaptureScope>(c.scope).capture_id);
        }
        e.number(c.cpu_units_per_second); e.reading(c.logical_cpus);
        e.number(c.collection.begin_ns); e.number(c.collection.end_ns);
        e.number(c.rows_capped); e.number(c.rows.size());
        for (const auto& row : c.rows) {
            e.number(row.pid); e.number(row.parent_pid); e.text(row.name);
            e.number(row.creation.has_value());
            if (row.creation) {
                e.number(row.creation->value); e.number(std::to_underlying(row.creation->unit));
            }
            e.number(std::to_underlying(row.lifecycle));
            e.number(row.read.begin_ns); e.number(row.read.end_ns);
            for (auto field : fields) { e.reading(row.*field); }
            if (e.data.size() > max_bytes) { return make_error("process.recording_limit"); }
        }
    }
    return storage::save_file(path, e.data, {storage::Publish::create_new,
        storage::Durability::visible, storage::Parents::must_exist});
}

Result<ProcessRecording> ProcessRecording::load(const std::filesystem::path& path) {
    auto bytes = storage::load_file(path, storage::ReadPolicy{max_bytes});
    if (!bytes) { return std::unexpected(bytes.error()); }
    try {
        Decode d{bytes->text()};
        constexpr std::string_view header = "PEELF-SAMPLES/1\n";
        if (!d.data.starts_with(header)) { throw Malformed{}; }
        d.data.remove_prefix(header.size());
        ProcessRecording result(std::chrono::nanoseconds{d.number(86'400'000'000'000ULL)});
        const auto count = d.number(max_frames);
        if (!count) { throw Malformed{}; }
        for (std::uint64_t i{}; i < count; ++i) {
            auto f = std::make_shared<SampleFrame>();
            f->sequence = d.number(); f->generation = d.number(); f->missed_before = d.number();
            f->captured_unix_ms = d.number();
            f->requested_groups = static_cast<std::uint32_t>(d.number(UINT32_MAX));
            auto& c = f->counters;
            if (d.number(1)) {
                c.scope = CaptureScope{d.text()};
            } else {
                HostScope host{d.text(), d.text(), {}};
                if (d.number(1)) { host.pid_namespace = d.number(); }
                c.scope = std::move(host);
            }
            c.cpu_units_per_second = d.number(); c.logical_cpus = d.reading<std::uint32_t>();
            c.collection = d.interval(); c.rows_capped = d.number(1) != 0;
            const auto n = d.number(10000);
            for (std::uint64_t j{}; j < n; ++j) {
                auto& row = c.rows.emplace_back();
                row.pid = static_cast<ProcessId>(d.number(UINT32_MAX));
                row.parent_pid = static_cast<ProcessId>(d.number(UINT32_MAX));
                row.name = d.text();
                if (d.number(1)) {
                    row.creation = CreationStamp{d.number(), static_cast<CreationUnit>(d.number(1))};
                }
                row.lifecycle = static_cast<Lifecycle>(d.number(1));
                row.read = d.interval();
                for (auto field : fields) { row.*field = d.reading<std::uint64_t>(); }
            }
            if (!result.append({f, 0})) { throw Malformed{}; }
        }
        if (!d.data.empty()) { throw Malformed{}; }
        return result;
    } catch (Malformed&) {
        return make_error("process.invalid_recording");
    }
}

bool ProcessReplay::seek(std::size_t index) noexcept {
    if (index >= recording_.size()) { return false; }
    cursor_ = index;
    history_.reset();
    return true;
}

std::optional<Delivery> ProcessReplay::next() {
    if (cursor_ >= recording_.size()) { return {}; }
    const auto& item = recording_.at(cursor_);
    if (!cursor_ || item.missed_before || item.sequence - recording_.at(cursor_ - 1).sequence != 1) {
        history_.reset();
    }
    auto frame = std::make_shared<SampleFrame>(SampleFrame{
        item.sequence, item.generation, item.missed_before, item.captured_unix_ms,
        item.requested_groups, item.counters, {}});
    history_.apply(*frame, recording_.interval());
    ++cursor_;
    return Delivery{std::move(frame), 0};
}
} // namespace peelf
