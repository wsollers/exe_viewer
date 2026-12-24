#include <peelf/monitoring/recording.hpp>
#include <peelf/storage/bytes.hpp>

#include <algorithm>
#include <charconv>
#include <format>

namespace peelf {
namespace {
constexpr std::string_view kFormat = "PEELF-SAMPLES/";
constexpr std::string_view kHeader = "PEELF-SAMPLES/2\n";
constexpr std::size_t kMaxRows = 20'000, kMaxList = 4096, kMaxText = 4096;
constexpr std::size_t kMaxRecord = 16u << 20u;
constexpr std::size_t kEndRoom = 8192; ///< Kept free below a size limit for the final record.
constexpr std::uint64_t kLongestInterval = 86'400'000'000'000;
constexpr auto kLastReason = std::to_underlying(ReadingReason::Overflow);

struct Malformed {};

/// Values are decimal numbers followed by a space, and texts with their length in front.
/// A reading is its value, with `+` for a lower bound and `*` for a stale one, or `-` and the
/// number of the reason.
struct Encode {
    std::string data{};

    template<class T> void number(const T& value, std::uint64_t = 0) {
        std::uint64_t raw{};
        if constexpr (std::is_enum_v<T>) { raw = std::to_underlying(value); }
        else { raw = value; }
        std::array<char, 24> digits{};
        const auto end = std::to_chars(digits.data(), digits.data() + digits.size(), raw).ptr;
        data.append(digits.data(), end);
        data += ' ';
    }
    void text(const std::string& value) {
        number(value.size());
        data += value;
        data += '\n';
    }
    template<class T> void reading(const Reading<T>& field) {
        if (!field.value()) {
            data += '-';
            number(field.reason());
            return;
        }
        if (field.availability() == CaptureAvailability::Partial) { data += '+'; }
        if (field.availability() == CaptureAvailability::Stale) { data += '*'; }
        number(*field.value());
    }
    void label(const Reading<std::uint32_t>& field, const std::vector<std::string>&) {
        reading(field);
    }
    template<class T, class Item>
    void list(const std::vector<T>& items, std::size_t, const Item& item) {
        number(items.size());
        for (const auto& value : items) { item(value); }
    }
    template<class T, class Item> void maybe(const std::optional<T>& value, const Item& item) {
        number(value.has_value());
        if (value) { item(*value); }
    }
};

struct Decode {
    std::string_view data;

    template<class T>
    void number(T& out, std::uint64_t maximum = std::numeric_limits<std::uint64_t>::max()) {
        std::uint64_t value{};
        const auto* end = data.data() + data.size();
        const auto [p, ec] = std::from_chars(data.data(), end, value);
        if constexpr (std::is_same_v<T, bool>) { maximum = 1; }
        else if constexpr (std::is_integral_v<T>) {
            maximum = std::min<std::uint64_t>(maximum, std::numeric_limits<T>::max());
        }
        if (ec != std::errc{} || p == end || *p != ' ' || value > maximum) { throw Malformed{}; }
        data.remove_prefix(static_cast<std::size_t>(p - data.data()) + 1);
        out = static_cast<T>(value);
    }
    void text(std::string& out) {
        std::size_t size{};
        number(size, kMaxText);
        if (size >= data.size() || data[size] != '\n') { throw Malformed{}; }
        out.assign(data.substr(0, size));
        data.remove_prefix(size + 1);
    }
    template<class T> void reading(Reading<T>& out) {
        if (data.empty()) { throw Malformed{}; }
        const char mark = data.front();
        if (mark == '-' || mark == '+' || mark == '*') { data.remove_prefix(1); }
        if (mark == '-') {
            ReadingReason why{};
            number(why, kLastReason);
            if (why == ReadingReason::None) { throw Malformed{}; }
            out = Reading<T>::missing(why == ReadingReason::NotRequested
                                          ? ReadingReason::NotCaptured : why);
            return;
        }
        T value{};
        number(value);
        out = mark == '+' ? Reading<T>::lower_bound(value) : Reading<T>::complete(value);
        if (mark == '*') { out = out.as_stale(); }
    }
    void label(Reading<std::uint32_t>& out, const std::vector<std::string>& labels) {
        reading(out);
        if (out.value() && *out.value() >= labels.size()) { throw Malformed{}; }
    }
    template<class T, class Item>
    void list(std::vector<T>& items, std::size_t maximum, const Item& item) {
        std::size_t count{};
        number(count, maximum);
        // Every item takes at least one byte, so a false count cannot reserve much.
        items.reserve(std::min(count, data.size()));
        for (std::size_t i{}; i < count; ++i) { item(items.emplace_back()); }
    }
    template<class T, class Item> void maybe(std::optional<T>& value, const Item& item) {
        bool present{};
        number(present);
        if (present) { item(value.emplace()); }
    }
};

// One description of each structure for both directions. `Io` is Encode with constant data or
// Decode with new data.
template<class Io, class Interval> void visit(Io& io, Interval& interval, std::uint64_t base) {
    if constexpr (std::is_same_v<Io, Encode>) {
        io.number(interval.begin_ns - base);
        io.number(interval.end_ns - interval.begin_ns);
    } else {
        std::uint64_t length{};
        io.number(interval.begin_ns);
        io.number(length);
        interval.begin_ns += base;
        interval.end_ns = interval.begin_ns + length;
        if (interval.end_ns < interval.begin_ns) { throw Malformed{}; }
    }
}

template<class Io, class Scope> void visit_scope(Io& io, Scope& scope) {
    bool capture = std::holds_alternative<CaptureScope>(scope);
    io.number(capture);
    if constexpr (std::is_same_v<Io, Decode>) {
        if (capture) { scope = CaptureScope{}; } else { scope = HostScope{}; }
    }
    if (capture) {
        io.text(std::get<CaptureScope>(scope).capture_id);
        return;
    }
    auto& host = std::get<HostScope>(scope);
    io.text(host.host_id);
    io.text(host.boot_id);
    io.maybe(host.pid_namespace, [&](auto& value) { io.number(value); });
}

template<class Io, class Host> void visit_host(Io& io, Host& host, std::uint64_t base) {
    const auto reason = [&](auto& why) {
        io.number(why, kLastReason);
        if constexpr (std::is_same_v<Io, Decode>) {
            if (why == ReadingReason::NotRequested) { why = ReadingReason::NotCaptured; }
        }
    };
    const auto readings = [&](auto&... fields) { (io.reading(fields), ...); };
    visit(io, host.read, base);
    readings(host.cpu.busy, host.cpu.total, host.load_1m, host.load_5m, host.load_15m,
             host.memory_total_bytes, host.memory_available_bytes, host.swap_total_bytes,
             host.swap_used_bytes, host.commit_limit_bytes, host.commit_used_bytes, host.uptime_ns,
             host.pressure.cpu_some, host.pressure.memory_some, host.pressure.memory_full,
             host.pressure.io_some, host.pressure.io_full);
    reason(host.cores_reason);
    io.list(host.cores, kMaxList, [&](auto& core) {
        io.number(core.id);
        readings(core.time.busy, core.time.total);
    });
    reason(host.devices_reason);
    io.list(host.devices, kMaxList, [&](auto& device) {
        io.text(device.name);
        io.number(device.partition);
        readings(device.read_bytes, device.write_bytes, device.read_ops, device.write_ops);
    });
    reason(host.interfaces_reason);
    io.list(host.interfaces, kMaxList, [&](auto& link) {
        io.text(link.name);
        io.number(link.loopback);
        readings(link.receive_bytes, link.transmit_bytes, link.receive_errors, link.transmit_errors);
    });
    reason(host.filesystems_reason);
    io.list(host.filesystems, kMaxList, [&](auto& volume) {
        io.text(volume.name);
        io.text(volume.type);
        readings(volume.total_bytes, volume.available_bytes);
    });
}

template<class Io, class Sample> void visit_sample(Io& io, Sample& sample) {
    io.number(sample.sequence);
    io.number(sample.generation);
    io.number(sample.missed_before);
    io.number(sample.lost_before);
    io.number(sample.captured_unix_ms);
    io.number(sample.requested_groups);
    auto& c = sample.counters;
    visit_scope(io, c.scope);
    io.number(c.cpu_units_per_second);
    io.reading(c.logical_cpus);
    visit(io, c.collection, 0);
    io.number(c.rows_capped);
    io.list(c.labels, 4 * kMaxRows, [&](auto& text) { io.text(text); });
    io.list(c.rows, kMaxRows, [&](auto& row) {
        io.number(row.pid);
        io.number(row.parent_pid);
        io.text(row.name);
        io.maybe(row.creation, [&](auto& stamp) {
            io.number(stamp.value);
            io.number(stamp.unit, 1);
        });
        io.number(row.lifecycle, 1);
        io.number(row.entry_reason, kLastReason);
        visit(io, row.read, c.collection.begin_ns);
        for (auto field : {&ProcessCounters::cpu_user, &ProcessCounters::cpu_kernel,
                           &ProcessCounters::resident_bytes, &ProcessCounters::private_commit_bytes,
                           &ProcessCounters::io_read_bytes, &ProcessCounters::io_write_bytes,
                           &ProcessCounters::io_read_ops, &ProcessCounters::io_write_ops,
                           &ProcessCounters::thread_count, &ProcessCounters::object_count}) {
            io.reading(row.*field);
        }
        for (auto field : {&ProcessCounters::owner, &ProcessCounters::cgroup,
                           &ProcessCounters::service, &ProcessCounters::job}) {
            io.label(row.*field, c.labels);
        }
    });
    io.maybe(c.host, [&](auto& host) { visit_host(io, host, c.collection.begin_ns); });
}

/// Replaces every value that names an account. Texts that no row uses any more become empty.
void redact(CounterFrame& frame) {
    std::vector<bool> used(frame.labels.size());
    for (auto& row : frame.rows) {
        for (auto field : {&ProcessCounters::owner, &ProcessCounters::cgroup,
                           &ProcessCounters::service}) {
            if ((row.*field).value()) {
                row.*field = Reading<std::uint32_t>::missing(ReadingReason::Redacted);
            }
        }
        if (row.job.value() && *row.job.value() < used.size()) { used[*row.job.value()] = true; }
    }
    for (std::size_t i{}; i < used.size(); ++i) {
        if (!used[i]) { frame.labels[i].clear(); }
    }
}

Result<void> check(const RecordedSample& sample, std::uint64_t last_sequence) {
    const auto& c = sample.counters;
    if (!has_identity_scope(c.scope)) { return make_error("process.invalid_scope"); }
    if (c.collection.end_ns < c.collection.begin_ns) { return make_error("process.invalid_interval"); }
    if (!c.cpu_units_per_second || sample.sequence <= last_sequence || c.rows.size() > kMaxRows) {
        return make_error("process.invalid_recording");
    }
    ProcessId previous{};
    for (const auto& row : c.rows) {
        if (row.pid <= previous || row.name.size() > kMaxText || row.read.begin_ns > row.read.end_ns) {
            return make_error("process.invalid_row");
        }
        previous = row.pid;
    }
    return {};
}

std::string framed(char kind, const std::string& payload) {
    return std::format("{} {} {}\n", kind, payload.size(), payload);
}

struct Record {
    char kind{};
    std::string_view payload{};
    std::size_t size{}; ///< With its frame.
};
/// The record at the start of `data`, or nothing while it is incomplete.
std::optional<Record> first_record(std::string_view data) {
    constexpr std::size_t kLongestPrefix = 12;
    if (!data.empty() && data[0] != 'S' && data[0] != 'E') { throw Malformed{}; }
    if (data.size() > 1 && data[1] != ' ') { throw Malformed{}; }
    const auto space = data.find(' ', 2);
    if (space == data.npos) {
        if (data.size() > kLongestPrefix) { throw Malformed{}; }
        return {};
    }
    std::size_t size{};
    Decode{data.substr(2, space - 1)}.number(size, kMaxRecord);
    const auto total = space + 1 + size + 1;
    if (data.size() < total) { return {}; }
    if (data[total - 1] != '\n') { throw Malformed{}; }
    return Record{data[0], data.substr(space + 1, size), total};
}

RecordedSample decode_sample(std::string_view payload) {
    Decode io{payload};
    RecordedSample sample;
    visit_sample(io, sample);
    if (!io.data.empty()) { throw Malformed{}; }
    return sample;
}
} // namespace

Result<std::string> SampleEncoder::header() const {
    if (interval_.count() <= 0 || static_cast<std::uint64_t>(interval_.count()) > kLongestInterval) {
        return make_error("process.invalid_interval");
    }
    return std::format("{}{} \n", kHeader, interval_.count());
}

Result<std::string> SampleEncoder::frame(const Delivery& delivery) {
    if (!delivery.frame) { return make_error("process.no_frame"); }
    const auto& f = *delivery.frame;
    RecordedSample sample{f.sequence, f.generation, f.missed_before, delivery.coalesced,
                          f.captured_unix_ms, f.requested_groups, f.counters};
    if (auto valid = check(sample, last_sequence_); !valid) { return std::unexpected(valid.error()); }
    if (!options_.include_owners) { redact(sample.counters); }
    Encode io;
    io.data.reserve(4096 + sample.counters.rows.size() * 128);
    const auto& constant = sample;
    visit_sample(io, constant);
    if (io.data.size() > kMaxRecord) { return make_error("process.recording_limit"); }
    last_sequence_ = f.sequence;
    ++frames_;
    return framed('S', io.data);
}

std::string SampleEncoder::finish(const RecordingEnd& end) const {
    Encode io;
    io.number(end.status != RecordingStatus::Complete);
    io.number(frames_);
    io.text(end.note.substr(0, kMaxText));
    return framed('E', io.data);
}

Result<std::optional<RecordedSample>> SampleDecoder::next() {
    if (end_ && at_boundary()) { return std::nullopt; }
    try {
        if (end_) { throw Malformed{}; }
        if (offset_ > (1u << 20u) || at_boundary()) {
            buffer_.erase(0, offset_);
            offset_ = 0;
        }
        const auto data = std::string_view{buffer_}.substr(offset_);
        if (interval_.count() == 0) {
            const auto known = data.substr(0, kHeader.size());
            if (known != kHeader.substr(0, known.size())) {
                if (data.starts_with(kFormat)) { return make_error("process.recording_version"); }
                throw Malformed{};
            }
            const auto end = data.find('\n', kHeader.size());
            if (data.size() < kHeader.size() || end == data.npos) {
                if (data.size() > kHeader.size() + 32) { throw Malformed{}; }
                return std::nullopt;
            }
            Decode io{data.substr(kHeader.size(), end - kHeader.size())};
            std::int64_t interval{};
            io.number(interval, kLongestInterval);
            if (interval == 0 || !io.data.empty()) { throw Malformed{}; }
            interval_ = std::chrono::nanoseconds{interval};
            offset_ += end + 1;
            return next();
        }
        const auto record = first_record(data);
        if (!record) { return std::nullopt; }
        if (record->kind == 'E') {
            Decode io{record->payload};
            RecordingEnd end;
            std::uint64_t frames{};
            io.number(end.status, 1);
            io.number(frames);
            io.text(end.note);
            if (frames != frames_ || !io.data.empty()) { throw Malformed{}; }
            offset_ += record->size;
            end_ = std::move(end);
            return next();
        }
        auto sample = decode_sample(record->payload);
        if (!check(sample, last_sequence_)) { throw Malformed{}; }
        last_sequence_ = sample.sequence;
        ++frames_;
        offset_ += record->size;
        return sample;
    } catch (const Malformed&) {
        return make_error("process.invalid_recording");
    }
}

Result<void> ProcessRecording::append(const Delivery& delivery) {
    if (auto header = encoder_.header(); !header) { return std::unexpected(header.error()); }
    auto trial = encoder_; // A frame that does not fit leaves the recording as it was.
    auto record = trial.frame(delivery);
    if (!record) { return std::unexpected(record.error()); }
    if (data_.size() + record->size() + kEndRoom > options_.max_bytes) {
        return make_error("process.recording_limit");
    }
    const auto payload = first_record(*record)->payload;
    samples_.push_back({data_.size() + static_cast<std::size_t>(payload.data() - record->data()),
                        payload.size()});
    data_ += *record;
    encoder_ = trial;
    return {};
}

RecordedSample ProcessRecording::at(std::size_t index) const {
    const auto span = samples_.at(index);
    return decode_sample(std::string_view{data_}.substr(span.offset, span.size));
}

Result<void> ProcessRecording::save(const std::filesystem::path& path,
                                    storage::Publish publish) const {
    if (samples_.empty()) { return make_error("process.empty_recording"); }
    auto header = encoder_.header();
    if (!header) { return std::unexpected(header.error()); }
    return storage::save_file(path, *header + data_ + encoder_.finish(end_),
                              {publish, storage::Durability::visible, storage::Parents::must_exist});
}

Result<ProcessRecording> ProcessRecording::load(const std::filesystem::path& path) {
    constexpr std::uint64_t limit = RecordingOptions{}.max_bytes;
    auto bytes = storage::load_file(path, storage::ReadPolicy{limit});
    if (!bytes) { return std::unexpected(bytes.error()); }
    // Decoding every frame once finds damage now. Replay decodes each again when it is due.
    SampleDecoder decoder;
    std::optional<ProcessRecording> result;
    const std::string_view text = bytes->text();
    constexpr std::size_t chunk = 1u << 20u;
    for (std::size_t offset{}; offset < text.size() && !decoder.end(); offset += chunk) {
        decoder.feed(text.substr(offset, chunk));
        for (;;) {
            auto sample = decoder.next();
            if (!sample) { return std::unexpected(sample.error()); }
            if (!*sample) { break; }
            if (!result) {
                result.emplace(decoder.interval(),
                               RecordingOptions{.include_owners = true, .max_bytes = 2 * limit});
            }
            auto frame = std::make_shared<SampleFrame>();
            frame->sequence = (*sample)->sequence;
            frame->generation = (*sample)->generation;
            frame->missed_before = (*sample)->missed_before;
            frame->captured_unix_ms = (*sample)->captured_unix_ms;
            frame->requested_groups = (*sample)->requested_groups;
            frame->counters = std::move((*sample)->counters);
            if (auto kept = result->append({std::move(frame), (*sample)->lost_before}); !kept) {
                return std::unexpected(kept.error());
            }
        }
    }
    if (!result) { return make_error("process.invalid_recording"); }
    result->finish(decoder.end().value_or(RecordingEnd{RecordingStatus::Truncated, {}}));
    return std::move(*result);
}

Result<RecordingWriter> RecordingWriter::create(const std::filesystem::path& destination,
                                                RecordingOptions options, storage::Publish publish) {
    auto file = storage::NativeSource::local(destination).and_then([&](const auto& target) {
        return storage::NativeOutputStore{}.stage(
            target, {publish, storage::Durability::visible, storage::Parents::must_exist});
    });
    if (!file) { return std::unexpected(storage::to_error(file.error())); }
    return RecordingWriter{std::move(*file), options};
}

Result<void> RecordingWriter::write(std::string_view text) {
    auto written = file_.write(
        std::span{reinterpret_cast<const std::uint8_t*>(text.data()), text.size()}, {});
    if (!written) {
        // An unknown part of a record is in the file now, so it is given up.
        state_ = State::Closed;
        return std::unexpected(storage::to_error(written.error()));
    }
    bytes_ += text.size();
    return {};
}

Result<bool> RecordingWriter::append(const Delivery& delivery) {
    if (state_ == State::Full) { return false; }
    if (state_ == State::Closed) { return make_error("process.recording_closed"); }
    if (!delivery.frame) { return make_error("process.no_frame"); }
    const bool first = !encoder_;
    auto trial = encoder_.value_or(SampleEncoder{delivery.frame->interval, options_});
    auto record = trial.frame(delivery);
    if (!record) { return std::unexpected(record.error()); }
    if (first) {
        auto header = trial.header();
        if (!header) { return std::unexpected(header.error()); }
        record->insert(0, *header);
    }
    if (bytes_ + record->size() + kEndRoom > options_.max_bytes) {
        state_ = State::Full;
        return false;
    }
    if (auto written = write(*record); !written) { return std::unexpected(written.error()); }
    encoder_ = trial;
    return true;
}

Result<void> RecordingWriter::commit(RecordingEnd end) {
    if (state_ == State::Closed) { return make_error("process.recording_closed"); }
    if (!frames()) { return make_error("process.empty_recording"); }
    if (state_ == State::Full) { end.status = RecordingStatus::Partial; }
    if (auto written = write(encoder_->finish(end)); !written) { return written; }
    state_ = State::Closed;
    const auto receipt = std::move(file_).prepare({}).and_then([](auto prepared) {
        return std::move(prepared).commit({});
    });
    if (!receipt) { return std::unexpected(storage::to_error(receipt.error())); }
    return {};
}

std::shared_ptr<const SampleFrame> SampleBuilder::build(RecordedSample sample,
                                                        std::chrono::nanoseconds interval) {
    const bool continues = last_sequence_ && !sample.lost_before && sample.sequence > last_sequence_ &&
                           sample.sequence - last_sequence_ - 1 <= sample.missed_before;
    if (!continues) { history_.reset(); }
    last_sequence_ = sample.sequence;
    auto frame = std::make_shared<SampleFrame>();
    frame->sequence = sample.sequence;
    frame->generation = sample.generation;
    frame->missed_before = std::max(sample.missed_before, sample.lost_before);
    frame->captured_unix_ms = sample.captured_unix_ms;
    frame->requested_groups = sample.requested_groups;
    frame->counters = std::move(sample.counters);
    history_.apply(*frame, interval);
    return frame;
}

bool ProcessReplay::seek(std::size_t index) noexcept {
    if (index >= recording_.size()) { return false; }
    cursor_ = index;
    builder_.reset();
    return true;
}

std::optional<Delivery> ProcessReplay::next() {
    if (cursor_ >= recording_.size()) { return {}; }
    return Delivery{builder_.build(recording_.at(cursor_++), recording_.interval()), 0};
}
} // namespace peelf
