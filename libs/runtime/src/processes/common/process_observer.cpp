#include "native_observer.hpp"

#include <peelf/runtime/processes/common/resource_match.hpp>

#include <array>
#include <map>
#include <utility>

namespace peelf {
std::string_view to_string(ReadingReason reason) noexcept {
    static constexpr std::array<std::string_view, 18> names{
        "none", "first_sample", "instance_changed", "identity_unproven", "counter_decreased",
        "nonpositive_interval", "missing_interval", "capacity_changed", "denied", "exited",
        "unsupported", "not_requested", "not_captured", "source_capped", "source_failed",
        "previously_observed", "redacted", "overflow"};
    const auto index = std::to_underlying(reason);
    return index < names.size() ? names[index] : "unknown";
}

std::string_view to_string(DetailKind kind) noexcept {
    switch (kind) {
    case DetailKind::Threads: return "threads";
    case DetailKind::MemoryTotals: return "memory";
    case DetailKind::Regions: return "regions";
    case DetailKind::Objects: return "objects";
    case DetailKind::Endpoints: return "endpoints";
    case DetailKind::Modules: return "modules";
    case DetailKind::CommandLine: return "command_line";
    case DetailKind::Descriptor: return "descriptor";
    }
    return {};
}

namespace sampling {
#if !defined(__linux__) && !defined(_WIN32)
Result<std::unique_ptr<IProcessSession>> open_detail(const DetailRequest&, std::stop_token) {
    return make_error("process.unsupported");
}
HostCounters collect_host() { return {}; }
Result<void> collect_uses(ResourceUses&, const ResourceQuery&, const CounterFrame&,
                          const ProcessTable&, std::stop_token) {
    return make_error("process.unsupported");
}
#endif
ResourceUse use_of(const CounterFrame& frame, const ProcessCounters& process) {
    const auto label = [&](const Label& index) {
        const auto value = index.value();
        return value && *value < frame.labels.size() ? frame.labels[*value] : std::string{};
    };
    return {.pid = process.pid, .creation = process.creation, .process = process.name,
            .owner = label(process.owner), .service = label(process.service)};
}

namespace {
std::size_t extra(const ThreadInfo& t) {
    return t.name.size() + t.wait_channel.size() + t.status.detail.size() + t.status.source.size();
}
std::size_t extra(const ModuleInfo& m) {
    return m.name.size() + m.path.native().size() * sizeof(std::filesystem::path::value_type);
}
std::size_t extra(const ProcessHandleEntry& e) {
    return e.target.size() + e.access_or_flags.size() + e.type_name.size();
}
std::size_t extra(const ProcessSocketEntry& e) {
    return e.local_endpoint.size() + e.remote_endpoint.size() + e.state.size();
}
std::size_t extra(const MemoryRegion& m) {
    return m.pathname.size() + m.module_name.size() + m.usage.vm_flags.size();
}

/// Few accounts own all the processes, so each one is looked up once.
void name_owners(std::vector<ResourceUse>& rows, const std::stop_token& stop) {
    std::map<std::string, std::string> names;
    for (auto& row : rows) {
        if (row.owner.empty() || stop.stop_requested()) { continue; }
        const auto [it, added] = names.try_emplace(row.owner);
        if (added) { it->second = account_name(row.owner); }
        row.owner = it->second;
    }
}

class NativeObserver final : public IProcessObserver {
public:
    Result<CounterFrame> collect(const SampleRequest& request, std::stop_token stop) override {
#if defined(__linux__) || defined(_WIN32)
        if (stop.stop_requested()) { return make_error("process.cancelled"); }
        if (!request.max_rows || request.max_rows > 10000 || request.targets.size() > 10000) {
            return make_error("process.invalid_limit");
        }
        CounterFrame frame{};
        frame.scope = local_observation_scope();
        frame.collection.begin_ns = now_ns();
        auto normalized = request;
        std::ranges::sort(normalized.targets);
        if (std::ranges::adjacent_find(normalized.targets, {}, [](const auto& key) {
                return key.instance.pid;
            }) != normalized.targets.end()) {
            return make_error("process.duplicate_pid");
        }
        for (const auto& key : normalized.targets) {
            if (key.scope != frame.scope || !key.instance.pid) { return make_error("process.instance_changed"); }
        }
        auto result = collect_native(frame, normalized, stop);
        if (!result) { return std::unexpected(result.error()); }
        if (stop.stop_requested()) { return make_error("process.cancelled"); }
        std::ranges::sort(frame.rows, {}, &ProcessCounters::pid);
        if (!normalized.targets.empty()) {
            for (auto& row : frame.rows) {
                const auto it = std::ranges::lower_bound(normalized.targets, row.pid, {},
                    [](const auto& key) { return key.instance.pid; });
                if (it == normalized.targets.end() || it->instance.pid != row.pid ||
                    (row.creation && row.creation != it->instance.creation)) {
                    const auto pid = row.pid;
                    row = ProcessCounters{.pid = pid};
                    missing(row, request, Reason::InstanceChanged);
                    row.entry_reason = Reason::InstanceChanged;
                }
            }
            // A provider that lists processes leaves out a target that has ended.
            std::vector<ProcessCounters> ended;
            for (const auto& key : normalized.targets) {
                if (frame.rows.size() + ended.size() >= request.max_rows) {
                    frame.rows_capped |= frame.rows.size() + ended.size() < normalized.targets.size();
                    break;
                }
                if (std::ranges::binary_search(frame.rows, key.instance.pid, {}, &ProcessCounters::pid)) {
                    continue;
                }
                auto& row = ended.emplace_back(ProcessCounters{.pid = key.instance.pid});
                missing(row, request, Reason::Exited);
                row.entry_reason = Reason::Exited;
            }
            frame.rows.insert(frame.rows.end(), std::make_move_iterator(ended.begin()),
                              std::make_move_iterator(ended.end()));
            std::ranges::sort(frame.rows, {}, &ProcessCounters::pid);
        }
        if (request.wants(MetricGroup::Host)) { frame.host = collect_host(); }
        frame.collection.end_ns = now_ns();
        return frame;
#else
        (void)request;
        (void)stop;
        return make_error("process.unsupported");
#endif
    }

    Result<ProcessDetail> detail(const DetailRequest& request, std::stop_token stop) override {
        const auto cancelled = [&] { return stop.stop_requested() || Clock::now() >= request.deadline; };
        if (cancelled()) { return make_error("process.cancelled"); }
        if (!request.max_bytes || !request.max_rows || request.max_bytes > (8u << 20u) ||
            request.max_rows > (request.kind == DetailKind::Regions ? 65536u : 4096u) ||
            request.deadline > Clock::now() + kLongestDetail) {
            return make_error("process.invalid_limit");
        }
        ProcessDetail out{.target = request.target, .kind = request.kind};
        out.read.begin_ns = now_ns();
        const auto pid = request.target.instance.pid;
        if (!pid || request.target.scope != local_observation_scope() ||
            query_process_creation_identity(pid) != request.target.instance.creation.value) {
            return make_error("process.instance_changed");
        }
        auto opened = request.kind == DetailKind::Descriptor
                          ? create_native_process_backend()->open_process(pid)
                          : open_detail(request, stop);
        if (!opened) { return std::unexpected(opened.error()); }
        auto& session = **opened;
        if (session.process_key() != request.target || !session.is_alive()) {
            return make_error("process.instance_changed");
        }
        if (cancelled()) { return make_error("process.cancelled"); }
        const auto rows = [&]<class T>(std::vector<T>& values, SubsystemStatus state) {
            out.status = std::move(state);
            if (out.status.ok()) { out.total = values.size(); }
            std::vector<T> result;
            auto left = request.max_bytes;
            for (auto& item : values) {
                const auto size = sizeof(T) + extra(item);
                if (size > left || result.size() == request.max_rows || cancelled()) {
                    out.status = SubsystemStatus::partial("process", "source_capped");
                    break;
                }
                left -= size;
                result.push_back(std::move(item));
            }
            out.covered = result.size();
            out.data = std::move(result);
        };
        switch (request.kind) {
        case DetailKind::Threads: {
            auto value = session.threads();
            if (!value) { return std::unexpected(value.error()); }
            rows(*value, session.threads_status());
            break;
        }
        case DetailKind::Regions: {
            auto value = session.memory_regions();
            if (!value) { return std::unexpected(value.error()); }
            rows(*value, session.memory_regions_status());
            break;
        }
        case DetailKind::MemoryTotals: {
            if (request.max_bytes < sizeof(ProcessMemorySummary)) { return make_error("process.source_capped"); }
            auto value = session.memory_summary({});
            if (!value.value) { return make_error(value.status.detail); }
            out.data = *value.value;
            out.status = value.status;
            out.total = out.covered = 1;
            break;
        }
        case DetailKind::Modules: {
            auto value = session.modules();
            if (!value) { return std::unexpected(value.error()); }
            rows(*value, session.modules_status());
            break;
        }
        case DetailKind::Objects:
        case DetailKind::Endpoints: {
            auto info = inspect_process_internals(session, request.kind == DetailKind::Objects
                ? InternalsSelection::Objects : InternalsSelection::Endpoints);
            if (request.kind == DetailKind::Objects) {
                if (!info.handles.value) { return make_error(info.handles.status.detail); }
                rows(*info.handles.value, info.handles.status);
            } else {
                if (!info.sockets.value) { return make_error(info.sockets.status.detail); }
                rows(*info.sockets.value, info.sockets.status);
            }
            break;
        }
        case DetailKind::Descriptor: {
            const auto& info = session.info();
            const auto size = [](const auto& path) {
                return path.native().size() * sizeof(std::filesystem::path::value_type);
            };
            if (sizeof(ProcessInfo) + info.command_line.size() + size(info.executable_path) +
                    size(info.working_directory) > request.max_bytes) {
                return make_error("process.source_capped");
            }
            out.data = info;
            out.status = SubsystemStatus::available("process");
            out.total = out.covered = 1;
            break;
        }
        case DetailKind::CommandLine: {
            const auto& text = session.info().command_line;
            if (text.empty()) { return make_error("process.unavailable"); }
            if (text.size() > request.max_bytes) { return make_error("process.source_capped"); }
            out.data = text;
            out.status = SubsystemStatus::available("process");
            out.total = out.covered = 1;
            break;
        }
        }
        if (cancelled()) { return make_error("process.cancelled"); }
        if (!session.is_alive() || session.process_key() != request.target ||
            query_process_creation_identity(pid) != request.target.instance.creation.value) {
            return make_error("process.instance_changed");
        }
        out.read.end_ns = now_ns();
        return out;
    }

    Result<ResourceUses> find_uses(const ResourceQuery& query, std::stop_token stop) override {
        if (auto valid = validate(query); !valid) { return std::unexpected(valid.error()); }
        ResourceUses out{.scope = local_observation_scope()};
        out.read.begin_ns = now_ns();
        // The long interval lets the table name the account and service of every process.
        const auto frame = collect({.groups = metric_mask(MetricGroup::Identity, MetricGroup::Owner,
                                                          MetricGroup::Placement),
                                    .interval = query.time_limit}, stop);
        if (!frame) { return std::unexpected(frame.error()); }
        out.source_failed = frame->rows_capped;
        ProcessTable processes;
        for (const auto& row : frame->rows) { processes.emplace(row.pid, &row); }
        if (query.pid && !processes.contains(*query.pid)) {
            return make_error("There is no process with PID " + std::to_string(*query.pid));
        }
        if (auto done = collect_uses(out, query, *frame, processes, stop); !done) {
            return std::unexpected(done.error());
        }
        if (stop.stop_requested()) { return make_error("process.cancelled"); }
        name_owners(out.rows, stop);
        sort_uses(out.rows);
        out.read.end_ns = now_ns();
        return out;
    }
};
} // namespace
} // namespace sampling

std::unique_ptr<IProcessObserver> create_native_process_observer() {
    return std::make_unique<sampling::NativeObserver>();
}

Result<CounterFrame> sample_native_process(const ProcessInstanceKey& key) {
    auto frame = create_native_process_observer()->collect(SampleRequest{.targets = {key}}, {});
    if (!frame) { return frame; }
    if (frame->rows.size() != 1 || frame->rows[0].creation != key.instance.creation) {
        return make_error("process.instance_changed");
    }
    return frame;
}
} // namespace peelf
