# Process sampling contract

[Fields](fields.tsv) · [Cases](cases.json) · [Checker](validate.py) · [Handoff](handoff.md) · [Runtime audit](../../PROCESS_RUNTIME.md) · [System Monitor](../../SYSTEM_MONITOR.md)

This is the read-only contract for observing processes on Windows and Linux. The CLI, TUI, GUI, Lua and recorded playback all receive the same records. A reader can always tell a measured zero from a value that is missing, old, or from another process that received the same PID.

**Historical baseline** `3b22896fad26388b338c9b7d41610468ba1bcc16`. The probe ran at `b5c61ff`, and no runtime code changed in between. Baseline labels follow. **tested** means run on Linux for this work, **source** means read in the code at the baseline, **proposed** means not implemented, **unverified** means known from native API documentation but not checked here. The documentation sites were not reachable and no Windows host was available. The original study ran only on Linux. The implementation record includes both hosts.

## 1. What the code does today

See the [implementation and validation record](handoff.md#implementation) for the current S1–S6 behavior. The actual interfaces are [process observations](../../../libs/runtime/include/peelf/runtime/contracts/process_observer.hpp), [subscriptions](../../../libs/monitoring/include/peelf/monitoring/process_sampler.hpp) and [recording](../../../libs/monitoring/include/peelf/monitoring/recording.hpp). The API sketches below preserve the design discussion.

### Historical findings after S1

[Identity, readings and counters](../../../libs/runtime/include/peelf/runtime/contracts/process_sample.hpp) and the [common rate calculation](../../../libs/runtime/src/processes/common/process_sample.cpp) implement S1. Inventory, thread rows and the live monitor use the same counter rules. The [C++ tests](../../../tests/unit/process_sample_test.cpp) exercise rates and continuity. The [native self test](../../../tests/integration/process_internals_test.cpp) checks stamps and counters on the viewer's own process. Python replay scenarios still describe future sampling and delivery behavior.

The table and links below track current sources. The field catalog marks a metric current when the read or calculation exists. That status does not guarantee refresh through a long-lived session, interface parity or a tested native collector.

`ProcessInfo` mixes facts that never change, such as the image path, with counters that change constantly. A session stores it once, when it opens.

| Data | Linux | Windows | Freshness |
|---|---|---|---|
| Identity | Start ticks with CPU from one stat record. [`query_process_creation_identity`](../../../libs/runtime/src/contracts/provenance.cpp#L219) rechecks the opening identity. | Creation time and CPU from the same process handle | Stored in `ProcessInfo` and `ThreadInfo` with the counters. |
| CPU, memory, thread and object counts | [`inspect_linux_process`](../../../libs/runtime/src/processes/linux/process_linux.cpp#L358) | [`populate_win32_process_metrics`](../../../libs/runtime/src/processes/win32/process_win32.cpp#L231) | Fresh in `list_processes`. Frozen at attach in a session. |
| Thread rows, times and state | [`threads`](../../../libs/runtime/src/processes/linux/process_linux.cpp#L1682) | [`threads`](../../../libs/runtime/src/processes/win32/process_win32.cpp#L1034) | Fresh on each call. Windows reports unknown scheduler state unless suspended by this tool. |
| Region and detailed memory | [`memory_summary`](../../../libs/runtime/src/processes/linux/process_linux.cpp#L1349) | [`memory_summary`](../../../libs/runtime/src/processes/win32/process_win32.cpp#L811) | Fresh and expensive |
| Descriptors, handles, sockets | [`inspect_process_internals`](../../../libs/runtime/src/processes/linux/process_internals_linux.cpp#L48) | [`inspect_process_internals`](../../../libs/runtime/src/processes/win32/process_internals_win32.cpp#L233) | Fresh and expensive |
| Elapsed time, process I/O, scheduling policy | Not collected | Not collected | See the proposed rows in [fields.tsv](fields.tsv) |

`list_processes` also reads command lines, working directories and, on Windows, target memory for every process. That is more cost and more private data than a refresh needs.

### Findings rechecked

All six findings were present at the historical baseline. S1 addresses RT-04 and RT-05. The other four remain open.

| ID | Baseline observations and S1 changes | Evidence |
|---|---|---|
| RT-01 Frozen summary | Present. **Tested** on Linux, **source** on Windows | [`info`](../../../libs/runtime/src/processes/linux/process_linux.cpp#L1251) and [`info`](../../../libs/runtime/src/processes/win32/process_win32.cpp#L532) return the opening record. [`process_info`](../../../libs/runtime/src/snapshots/process_snapshot.cpp#L1267) copies it before the capture interval starts. |
| RT-02 Resident undercount | Present. **Source** | [`stride`](../../../libs/runtime/src/processes/win32/process_win32.cpp#L753) is 1 for 6,144 pages, so the last 2,048 are never visited |
| RT-03 Memory labels | Present. **Source** | [`private_dirty_bytes`](../../../libs/runtime/src/processes/win32/process_win32.cpp#L792) receives non-shareable pages, and [`PrivateUsage`](../../../libs/runtime/src/processes/win32/process_win32.cpp#L833) as a fallback |
| RT-04 Waiting shown as running | At baseline every thread this tool did not suspend appeared to be running. S1 reports [`ThreadRunState::Unknown`](../../../libs/runtime/src/processes/win32/process_win32.cpp#L1047). Native state collection is deferred. |
| RT-05 Rates across instances | At baseline, PID and TID maps keyed only by number produced false zeroes. S1 uses scoped keys in the [`process_cpu_baselines_`](../../../frontends/gui/src/workspace/ui_app_process.cpp#L123) and [`CpuBaselines`](../../../libs/runtime/src/processes/common/process_sample.cpp#L204) calculations. |
| RT-06 Socket list looks complete | Present. **Source**. The missing socket was **tested** | [`correlate_linux_process_sockets`](../../../libs/runtime/src/processes/linux/process_internals_linux.cpp#L205) result is graded only by which network tables could be read |

The Linux link for RT-01 in `PROCESS_RUNTIME.md` points at line 1247. The function is now at line 1298.

### Findings from the baseline review and S1 status

| ID | Severity | Finding |
|---|---|---|
| PS-01 | High | **Partial.** A baseline probe with a deliberately wrong identity showed a Linux snapshot could describe a different process. Real reuse was not forced. S1 checks the opening creation in [`is_alive`](../../../libs/runtime/src/processes/linux/process_linux.cpp#L1269) and rejects a mismatched [`target_id`](../../../libs/runtime/src/snapshots/process_snapshot.cpp#L1290). The [`target_instance_id_`](../../../libs/application/src/sessions/binary_model_live.cpp#L1482) remains the session identity. Pinning multi-file reads remains S2 work. |
| PS-02 | High | **Addressed.** Equal PID and creation values compared equal across hosts and boots at baseline. [`same_instance`](../../../libs/runtime/include/peelf/runtime/contracts/provenance.hpp#L124) now checks the scoped identity. |
| PS-03 | High | **Addressed.** The baseline monitor borrowed a local TID in a fake session. [`creation_query`](../../../libs/runtime/include/peelf/runtime/timeline/execution_timeline.hpp#L453) defaults to empty, [`DebugSessionTimelineSource`](../../../libs/application/src/sessions/binary_model_live.cpp#L384) consumes session evidence, and the monitor uses [`thread_info.creation`](../../../libs/runtime/src/timeline/timeline_viewport.cpp#L311). |
| PS-04 | Medium | **Addressed.** The baseline picker left a first sample empty, thread list displayed zero and monitor treated decreases as zero. The [`thread_cpu_baselines_.update`](../../../libs/application/src/sessions/binary_model_live.cpp#L1107) and monitor [`cpu_baselines_.update`](../../../libs/runtime/src/timeline/timeline_viewport.cpp#L425) use the picker's shared calculation. |
| PS-05 | Medium | **A failed Windows socket table is reported as available.** Each [`NO_ERROR`](../../../libs/runtime/src/processes/win32/process_internals_win32.cpp#L414) check skips a failed table without recording it. **Source.** |
| PS-06 | Medium | **Addressed for thread counters.** Windows [`threads`](../../../libs/runtime/src/processes/win32/process_win32.cpp#L1034) opened each TID without rechecking the owner at baseline. S1 calls [`thread_handle_belongs_to_pid`](../../../libs/runtime/src/processes/win32/process_win32.cpp#L1057) before reading the handle. |
| PS-07 | Low | **A measured zero is dropped.** [`rss_pages > 0u`](../../../libs/runtime/src/processes/linux/process_linux.cpp#L502) leaves the value empty for a process with no resident pages. **Source.** |
| PS-08 | Medium | **The default snapshot is not passive.** Register capture is on by default. It briefly stops each thread, through [`capture_transient_regsets`](../../../libs/runtime/src/processes/linux/process_linux.cpp#L2074) or [`SuspendThread`](../../../libs/runtime/src/processes/win32/process_win32.cpp#L1169), even when the caller did not ask to pause. Environment capture is also on by default. Sampling must not reuse this path. **Source.** |

### Historical probe results

One small program inspected only itself, three times, linked against the Debug libraries of the shared baseline build. Ubuntu 24.04, kernel 6.18.44, Clang 18, 100 ticks per second. These are the only kernel measurements in this work. Everything in `cases.json` is synthetic.

| Step | Result, same in 3 of 3 runs unless a range is given |
|---|---|
| Open a session, then start one thread, open 12 files, touch 16 MiB and use CPU | Original session still reports 1 thread, 3 descriptors and 0 ns of CPU. A new session reports 2 threads, 15 descriptors and 360 to 370 ms. `getrusage` gave 373 to 381 ms. |
| Snapshot the old session with optional collection off | Summary says 1 thread and the same snapshot lists 2, marked `Complete` |
| Give the snapshot a creation value 1,000 ticks too small | Accepted, marked `Complete`. The diff of two such snapshots reports a matching identity. |
| Compare equal PID and tick from two hosts | `same_instance` returns true |
| Thread rate for a first sample, a decreased counter and equal times | 0.0 in all three |
| Fake session with no creation data in the live thread monitor | Lane receives the identity of the local thread from `/proc` |
| Open 4,300 descriptors, then one socket | The socket is absent. The status was `Partial` only because this host has no IPv6 tables. |
| Time to read own `stat`, `statm`, `io` and count 3 descriptors | Medians of 2.0, 1.5, 1.4 and 2.0 µs over 2,000 reads each |

## 2. Identity

**Implemented in S1.** A process instance is a scope, a PID and a creation value. All three must match. A thread instance adds a TID and the creation value of the thread.

```cpp
enum class CreationUnit : std::uint8_t { LinuxTicksSinceBoot, Windows100nsSince1601 };

struct CreationStamp {
    std::uint64_t value{0};
    CreationUnit unit{};
    bool operator==(const CreationStamp&) const = default;
};

struct HostScope {                               // observed by a local or remote collector
    std::string host_id;                         // "host:<label>"
    std::string boot_id;
    std::optional<std::uint64_t> pid_namespace;  // Linux: namespace the PIDs were read through
    bool operator==(const HostScope&) const = default;
};
struct CaptureScope {                            // recording or dump with no host identity
    std::string capture_id;                      // "capture:<label>"
    bool operator==(const CaptureScope&) const = default;
};
using IdentityScope = std::variant<HostScope, CaptureScope>;

struct InstanceInScope {                         // compact form used in every row
    ProcessId pid{0};
    CreationStamp creation{};
    bool operator==(const InstanceInScope&) const = default;
};
struct ProcessInstanceKey {
    IdentityScope scope;
    InstanceInScope instance;
    bool operator==(const ProcessInstanceKey&) const = default;
};
struct ThreadInstanceKey {
    ProcessInstanceKey process;
    ThreadId tid{0};
    CreationStamp creation{};
    bool operator==(const ThreadInstanceKey&) const = default;
};
```

- With no readable creation value there is no key. Instant values may be shown. Rates, history joins and detail requests are refused with `identity_unproven`.
- A recording keeps the original `HostScope` when it was captured with one, so two recordings of one boot can be compared. Otherwise the capture ID is the scope.
- An equal key never grants permission to read. A recorded key equal to a live one is still a recording.
- The key does not change when a Linux process calls exec. The image does. An exec keeps CPU baselines and invalidates the module and image references. Unit 2 owns their identity.
- A parent PID is a number, not a key. Lineage needs the parent's own key from the same frame.

**What this replaces.** `TargetInstanceId` stays the identity of a session target. Its `pid`, `creation_identity` and `session_nonce` are replaced by `std::optional<ProcessInstanceKey> process`. A GDB remote session without creation data receives a unique `CaptureScope` per connection. The prior nonce came from an object address vulnerable to reuse. [`native_scope`](../../../libs/runtime/src/contracts/provenance.cpp#L58) uses `/proc/sys/kernel/random/boot_id` and the inode of `/proc/self/ns/pid` on Linux. Windows and Linux without that evidence use an observer-run `CaptureScope`. Such scopes cannot establish cross-run equality. The image and dump fields are untouched. The cross-host contract agrees with this split.

### Keeping one sample on one process

| | Linux | Windows |
|---|---|---|
| Pin | Open `/proc/<pid>` as a directory once and read every file relative to it. Unverified here: after the process exits those reads fail even if the PID is reused. | Hold one process handle for the sample. The kernel does not reuse the PID while a handle is open. |
| Identity | `stat` holds start time, CPU, threads and state in one read | `GetProcessTimes` returns creation and CPU times in one call |
| Threads | Start time and CPU from the same `task/<tid>/stat` read | Open the thread, check its owner, then take creation and CPU from one `GetThreadTimes` call |
| Joins that cannot be pinned | Read identity before and after | Read identity before and after, for example around the endpoint tables |

If the identity differs afterwards, every joined value becomes `instance_changed`. If the process exited, values already read through the pin stay valid, later ones are `exited`, and the key gets a terminal record.

## 3. Values

**S1.** Counter frames use `Reading`. Making every measured field a reading remains a proposal. It holds a value exactly when the value is usable, so a caller cannot turn a denied read into zero by accident.

```cpp
enum class ReadingReason : std::uint8_t {
    None, FirstSample, InstanceChanged, IdentityUnproven, CounterDecreased,
    NonpositiveInterval, MissingInterval, CapacityChanged, Denied, Exited, Unsupported,
    NotRequested, NotCaptured, SourceCapped, SourceFailed, PreviouslyObserved, Redacted,
};

template <class T>
class Reading {
public:
    constexpr Reading() noexcept = default;      // Unavailable, NotRequested
    [[nodiscard]] static constexpr Reading complete(T v) noexcept {
        return {v, CaptureAvailability::Complete, ReadingReason::None};
    }
    [[nodiscard]] static constexpr Reading lower_bound(T v) noexcept {
        return {v, CaptureAvailability::Partial, ReadingReason::SourceCapped};
    }
    [[nodiscard]] static constexpr Reading missing(ReadingReason why) noexcept {
        return {std::nullopt,
                why == ReadingReason::Redacted ? CaptureAvailability::Redacted
                                               : CaptureAvailability::Unavailable,
                why};
    }
    [[nodiscard]] constexpr Reading as_stale() const noexcept {
        return value_ ? Reading{value_, CaptureAvailability::Stale,
                                ReadingReason::PreviouslyObserved}
                      : *this;
    }
    [[nodiscard]] constexpr const std::optional<T>& value() const noexcept { return value_; }
    [[nodiscard]] constexpr CaptureAvailability availability() const noexcept { return state_; }
    [[nodiscard]] constexpr ReadingReason reason() const noexcept { return reason_; }

private:
    constexpr Reading(std::optional<T> v, CaptureAvailability a, ReadingReason r) noexcept
        : value_(v), state_(a), reason_(r) {}
    std::optional<T> value_{};
    CaptureAvailability state_{CaptureAvailability::Unavailable};
    ReadingReason reason_{ReadingReason::NotRequested};
};
```

- `CaptureAvailability` is reused as it is. `ReadingReason` adds the machine-readable cause that `Observed<T>::note` only has as text.
- `Observed<T>` remains the envelope for collections such as threads, regions and sockets. It carries a stamp, strings and an evidence list per value, which is too heavy for every counter of every row. A snapshot holds `Observed<ProcessCounters>`.
- The source, unit and rights of a metric come from its row in `fields.tsv`, found by metric ID. They are not repeated in each value. A reader of a serialized record gets the source ID next to the value.
- Unsigned 64-bit is the type for every counter. Compare before subtracting. Changes shown to a user, such as memory growth, are signed 64-bit and reported as unavailable if they do not fit.
- JSON writes 64-bit counters as decimal strings, as the proposed worker protocol does.
- Counters keep their native unit: ticks or 100 ns. Convert after subtraction, never before. The frame carries units per second.

### Two similar names, two different metrics

| Looks alike | Why it is not |
|---|---|
| RSS and working set | Windows can trim a page from the working set while it stays in RAM |
| Private dirty, private commit and private working set | Dirty is a page state, commit is a promise of storage, and the Windows `Shared` flag means shareable |
| Descriptor count and handle count | Handles include threads, events, keys and other kernel objects |
| Linux `rchar` and Windows `ReadTransferCount` | Linux counts read calls and includes waited-for children. Windows counts all device, file and pipe requests of the process alone. Neither is disk traffic. |
| `status` context switches or `schedstat` for a process | They describe the first thread only |

The interface shows the host's own term and never adds these across hosts. The last column of `fields.tsv` states each difference.

## 4. Requests, frames and subscriptions

**Design examples.** See the implementation record for the shipped signatures. Records are immutable values. Collectors know nothing about consumers. The blocks in sections 2, 3, 4 and 6 belong to one header, shown here by topic.

```cpp
enum class MetricGroup : std::uint32_t {
    Identity = 1, Cpu = 2, Memory = 4, Threads = 8, Io = 16, Objects = 32, Owner = 64,
};
struct SampleRequest {
    std::vector<ProcessInstanceKey> targets;     // empty: every visible process
    std::uint32_t groups{0};                     // MetricGroup bits
    std::chrono::nanoseconds interval{std::chrono::seconds{1}};
    std::size_t max_rows{10'000};
};

struct ReadInterval { std::uint64_t begin_ns{0}; std::uint64_t end_ns{0}; };
enum class Lifecycle : std::uint8_t { Running, Exited };

struct ProcessCounters {
    ProcessId pid{0};
    std::optional<CreationStamp> creation;
    Lifecycle lifecycle{Lifecycle::Running};
    ReadInterval read{};                         // around the identity and CPU read
    Reading<std::uint64_t> cpu_user, cpu_kernel; // native units
    Reading<std::uint64_t> resident_bytes, private_commit_bytes;
    Reading<std::uint64_t> io_read_bytes, io_write_bytes, io_read_ops, io_write_ops;
    Reading<std::uint64_t> thread_count, object_count;
};
struct CounterFrame {                            // what a provider returns
    IdentityScope scope;
    std::uint64_t cpu_units_per_second{0};
    Reading<std::uint32_t> logical_cpus;
    ReadInterval collection{};
    std::vector<ProcessCounters> rows;           // sorted by PID, then creation
    bool rows_capped{false};
};

struct Ratio { std::uint64_t amount{0}; std::uint64_t elapsed_ns{0}; };  // exact, unrounded
struct ProcessRates {
    std::uint64_t baseline_sequence{0};
    Reading<Ratio> cpu;                          // native CPU units over elapsed time
    Reading<Ratio> io_read, io_write;
    ReadingReason host_share{ReadingReason::None};   // CapacityChanged when CPUs changed
};
struct SampleFrame {
    std::uint32_t schema_version{1};
    std::uint64_t sequence{0};                   // counts attempts, so gaps are visible
    std::uint64_t generation{0};
    std::uint64_t missed_before{0};
    std::uint64_t captured_unix_ms{0};           // for people, never for arithmetic
    CounterFrame counters;
    std::vector<ProcessRates> rates;             // same order as counters.rows
};

class IProcessObserver {                         // one per host, native implementation
public:
    IProcessObserver() = default;
    IProcessObserver(const IProcessObserver&) = delete;
    IProcessObserver& operator=(const IProcessObserver&) = delete;
    virtual ~IProcessObserver() = default;
    [[nodiscard]] virtual Result<CounterFrame> collect(const SampleRequest& merged,
                                                       std::stop_token stop) = 0;
    [[nodiscard]] virtual Result<ProcessDetail> detail(const DetailRequest& request,
                                                       std::stop_token stop) = 0;
};

struct Delivery {
    std::shared_ptr<const SampleFrame> frame;
    std::uint64_t coalesced{0};                  // frames this subscriber did not receive
};
class Subscription {                             // move-only, destruction unsubscribes
public:
    Subscription(Subscription&&) noexcept;
    Subscription& operator=(Subscription&&) noexcept;
    ~Subscription();
    [[nodiscard]] std::optional<Delivery> try_next();
    [[nodiscard]] Result<Delivery> wait_next(std::stop_token stop);
private:
    friend class ProcessSampler;
    struct Impl;
    explicit Subscription(std::unique_ptr<Impl> impl) noexcept;
    std::unique_ptr<Impl> impl_;
};
class ProcessSampler {                           // the only publisher
public:
    ProcessSampler(std::unique_ptr<IProcessObserver> observer, SamplerLimits limits);
    ~ProcessSampler();                           // stop, join, then release the observer
    ProcessSampler(const ProcessSampler&) = delete;
    ProcessSampler& operator=(const ProcessSampler&) = delete;
    [[nodiscard]] Result<Subscription> subscribe(SampleRequest request, std::size_t capacity = 1);
    [[nodiscard]] Result<ProcessDetail> detail(DetailRequest request, std::stop_token stop);
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

[[nodiscard]] ProcessRates derive_rates(const CounterFrame& baseline_frame,
                                        const ProcessCounters& baseline,
                                        const CounterFrame& current_frame,
                                        const ProcessCounters& current,
                                        std::chrono::nanoseconds interval) noexcept;
```

**Sharing.** Subscribers with the same interval share one collection and receive a pointer to the same frame. The collection reads the union of their fields. A different interval gets its own baseline inside the publisher, so its rates cover its own interval, while collections due at the same moment are still done once.

**Slow consumers.** Each subscriber has a small mailbox, one frame for a display. When it is full, the oldest frame is dropped and `coalesced` grows. The collector never waits. A rate in the delivered frame still covers its stated baseline. To average over everything that was skipped, call `derive_rates` on two frames you hold.

**Generation.** A change of the merged request increases the generation. A result that started under an older one is dropped and counted.

**Cancellation.** Checked between native reads and between processes. A cancelled collection publishes nothing. A single native read cannot be interrupted, which is why details run on another thread.

**Ownership.** One sampler thread owns the native handles. Frames own all their data, so no view, handle or session pointer crosses to a consumer.

**Control stays apart.** None of these types can suspend, resume, attach, write or raise privileges. A denied read is reported, never retried with more rights. Stopping a thread to read registers remains an explicit operation of the debugger or snapshot owner.

**Privacy.** The fast path reads no command line, path, user name, endpoint or environment. Those need a detail request that names them. Export replaces them with `redacted` unless the caller opts in. Environment contents are not part of sampling at all.

**Churn.** A process that ends between the listing and its read is left out if it was never seen, and gets one `exited` record if it was. A process that lives and dies between two collections is missed. A frame therefore says what was visible, never that nothing else ran. Above the row limit the frame is marked as capped.

**Overload.** When a collection runs past its budget the next start is skipped, not queued. Optional fields are dropped first, in the order owner, object count, I/O. They become `not_requested` and the frame says what was asked for. Identity and CPU are kept.

## 5. Rates

S1 keeps exact ratios for frame results. CPU samples keep native units until subtraction. Invalid unit conversions and overflowing sums are unavailable. The picker and thread list use one second as the expected interval for manual refresh. The live monitor uses its configured interval. A confirmed terminal sample can still report counters collected before exit. It cannot seed later rates.

For one process and one counter:

1. Both samples must have the same key.
2. Elapsed time is the difference of the two read end times on the same monotonic clock. It must be positive.
3. It must be at most 2.5 requested intervals. Beyond that the rate is `missing_interval`. The raw counters are still published.
4. No input may have decreased. A decrease under one key is `counter_decreased`. The sampler never guesses a wrap or a reset.
5. The sample becomes the next baseline, unless its time did not advance, the identity was not confirmed or the process exited.

| Metric | Formula | Notes |
|---|---|---|
| `cpu.one_core_percent` | `100 × Δ(user + kernel) / Δtime` | A process with four busy threads shows about 400. It is not clamped. |
| `cpu.host_percent` | the above `/ online logical CPUs` | The count must be equal in both samples. Otherwise `capacity_changed`. |
| `io.read_rate` | `Δbytes / Δtime` | Logical transfers |

**First sample.** No rate. Never 0 and never an average since the process started.

**Rounding.** Frames hold exact integer ratios. Text and JSON round once, at output, to three decimals, half to even. Sorting and alerts use the exact ratio. `derive_rates` needs no floating point.

**Precision.** Each printed value has a step. On Linux each of four readings is cut to a tick, so the difference can be off by just under 2 ticks. On Windows the counters use 100 ns units but advance at clock interrupts, commonly every 15.625 ms (unverified). Do not present the third decimal of a one-second CPU rate as accuracy.

**Age.** Age is the time on the source clock since the read ended. A value older than 2.5 intervals is shown as `stale` with its age. A remote or recorded frame uses the clock it was taken on. Clock values from two hosts are never subtracted.

**Suspend.** Linux `steady_clock` stops during host suspend and Windows keeps counting (unverified). Rule 3 covers both. CPU counters do not advance during suspend.

### Worked example, Linux

100 ticks per second, 8 logical CPUs. Case `worked-linux`.

| | First | Second | Change |
|---|---:|---:|---:|
| Read end | 1.000 s | 2.002 s | 1.002 s |
| User ticks | 1,250 | 1,310 | 60 |
| Kernel ticks | 400 | 415 | 15 |

75 ticks are 0.750 s. `100 × 0.750 / 1.002 = 74.850` percent of one CPU, and `74.850… / 8 = 9.356` percent of the host. Two ticks of error would be about 2 percentage points.

### Worked example, Windows

100 ns units, 16 logical CPUs. Case `worked-windows-multi-core`.

| | First | Second | Change |
|---|---:|---:|---:|
| Read end | 1.000 s | 2.015 s | 1.015 s |
| User units | 140,625,000 | 162,500,000 | 21,875,000 |
| Kernel units | 31,250,000 | 33,593,750 | 2,343,750 |

24,218,750 units are 2.421875 s. `100 × 2.421875 / 1.015 = 238.608` percent of one CPU, and `14.913` percent of the host.

## 6. Fast path and detail path

**Fast path.** Linux reads `stat`, `statm`, `io` and a descriptor count. Windows opens one limited-rights handle and calls `GetProcessTimes`, `GetProcessMemoryInfo`, `GetProcessIoCounters` and `GetProcessHandleCount`, with one Tool Help list per collection for thread counts. Since Linux 6.2 the size reported for `/proc/<pid>/fd` is the descriptor count (tested on 6.18.44). Use it when it is nonzero and count entries otherwise.

**Detail path.** One request names one instance and one kind of data. It reopens the target, compares the key and fails with `instance_changed` rather than reading a successor.

```cpp
enum class DetailKind : std::uint8_t {
    Threads, MemoryTotals, Regions, Objects, Endpoints, Modules, CommandLine,
};
struct DetailRequest {
    ProcessInstanceKey target;
    DetailKind kind{};
    std::chrono::steady_clock::time_point deadline;
    std::size_t max_rows{4'096};
    std::size_t max_bytes{8u << 20u};
};
struct ProcessDetail {
    ProcessInstanceKey target;
    DetailKind kind{};
    ReadInterval read{};
    std::uint64_t covered{0};                    // rows or pages visited
    std::optional<std::uint64_t> total;          // unknown when the source cannot say
    std::variant<Observed<std::vector<ThreadInfo>>, Observed<ProcessMemorySummary>,
                 Observed<std::vector<MemoryRegion>>, Observed<std::vector<ProcessHandleEntry>>,
                 Observed<std::vector<ProcessSocketEntry>>, Observed<std::vector<ModuleInfo>>,
                 Observed<std::string>>
        data;
};
struct SamplerLimits {
    std::size_t max_rows{10'000};
    std::size_t max_subscribers{64};
    std::size_t max_mailbox{64};
    std::size_t max_concurrent_details{2};
    std::chrono::nanoseconds min_interval{std::chrono::milliseconds{250}};
};
```

A list that was cut is `partial` with its coverage. A list joined from a cut list is partial too, which is the RT-06 fix. A partial sum never replaces a process total. Region residency visits every page in batches of 4,096, with cancellation between batches, or reports coverage.

### Proposed budgets

These are design limits to confirm by measurement, not results. They fit inside the 1 percent CPU and 32 MiB target in [REMOTE_AGENT.md](../../REMOTE_AGENT.md).

| Limit | Fast path | Detail path |
|---|---|---|
| Default and shortest interval | 1 s and 250 ms | On request only |
| CPU per collection of 250 processes | 8 ms | 100 ms per request |
| Time limit | 50 ms, then skip optional fields | 250 ms by default, 2 s at most |
| Rows | 10,000 processes | 4,096 threads, objects or endpoints. 65,536 regions. |
| Memory | 4 MiB per frame, 4 frames alive in the sampler | 8 MiB per result |
| Concurrency | 1 collection | 2 in total, 1 per target |

The four Linux reads took about 7 µs for the small probe process, so 250 such processes would need about 2 ms. On this compiler a row of counters and rates is 408 bytes, so 10,000 rows take 3.9 MiB before the shared header. Other processes, debug builds, permission failures and Windows will differ.

## 7. Recording and replay

- A recording stores counter frames, not rates. Replay runs the same `derive_rates`, so a corrected rule applies to old data and every interface agrees.
- The replay source is built from recorded frames alone. It takes no `IProcessObserver`, so it has nothing local to call. The checker proves the same with a stub that fails on any call.
- A counter that was not recorded is `not_captured`. The viewer's own process with the same PID is never consulted.
- Units per second, CPU count and clock come from the recording, never from the viewer.
- Seeking backwards or across a gap clears the baselines. The next frame has no rate.
- A module row carries what was recorded, including the load base and any build identity, and names its capture. It has an opaque `artifact:` reference only when a copy of the file was saved with the recording. Otherwise cross-host resolution finds the file later. A page that was not captured stays `not_captured`. This unit never supplies bytes.

| Walkthrough | Recording | Shown by the viewer |
|---|---|---|
| Windows recording on Linux | `capture:win-ledger`, PID 4312, `ledger.dll` at `0x180000000` | 26.562 percent, reference `artifact:ledger-dll-captured`, page `0x3000` unavailable. The live local PID 4312 is never queried. |
| ELF recording on Windows | `capture:linux-meter`, PID 977, `libmeter.so.2` at `0x7f3a10000000` | 31.000 percent, reference `artifact:libmeter-captured`, page `0x5000` unavailable |

## 8. Checker

`validate.py` computes each case from its inputs, audits the result against the inputs with separate rules, and compares it with the declared values. `--self-test` runs 16 deliberately faulty engines and changes every declared value in turn. It proves the design rules agree with each other. It says nothing about a kernel, about C++ code or about thread safety.
