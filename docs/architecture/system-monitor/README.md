# System Monitor contracts · WU-51A

Proposed for [System Monitor](../../SYSTEM_MONITOR.md) at `a785a6e`. Only the [catalog](widgets.json) and offline example run today. The [picker](../../../frontends/gui/src/workspace/ui_app_process.cpp) is a future consumer. The [current runtime contract](../../../libs/runtime/include/peelf/runtime/contracts/process.hpp) exposes native inventory and sessions. The [sampling owner](../../PROCESS_RUNTIME.md) controls process identity, field meanings, source clocks, rates, provenance, freshness and rights. Widget field names below are logical projections pending that mapping.

## One source, one publication owner

Proposed C++23 signatures use the repository [Result](../../../libs/foundation/include/peelf/foundation/error.hpp). Cross-thread payloads own their strings, arrays and diagnostics. Only a synchronous call may borrow a view.

```cpp
using FrameRef = std::shared_ptr<const Frame>;
// Source adapter, invoked on a bounded executor
[[nodiscard]] Result<ObservationBatch> read(SampleRequest request, std::stop_token stop);
// Coordinator on the session strand
[[nodiscard]] Result<Subscription> subscribe(SubscriptionSpec spec);
[[nodiscard]] Result<FrameRef> latest(SubscriptionId id);
[[nodiscard]] Result<QueryResult> query(FrameRef frame, const Query& request);
[[nodiscard]] Result<RangeResult> range(HistorySlice slice, const RangeQuery& request);
```

1. The application owner injects a local, remote or recorded source and a monotonic clock. Adapt the sampler's existing subscription where available. Share one upstream request per source identity including boot, scope, rights and redaction fingerprint, generation, metric family and cadence. Each family has a fixed field set. Projection, sorting and layout are downstream. Never widen access to combine requests. Unsubscribe upstream on last release.
2. `Subscription` is a move-only interest token. Its nonthrowing destructor releases interest through a weak owner and a preallocated signal. No blocking join or user callback in destruction. Explicit close can report failure. The owner cancels reads, drains tasks and joins before destroying adapters. Reject late generation, mismatched identity and revoked deliveries at publication. A stopped subscriber cannot invalidate a sibling's result.
3. Use the [shared execution budget](../../MODULAR_ARCHITECTURE.md#5-multicore-execution-contract) for independent provider reads. One owner seals each frame at the deadline and publishes a single immutable pointer. Each observation keeps its original interval, units, scope and quality. Late readings cannot patch older frames. Map provider exceptions to typed errors at task entry boundaries, roll back reservations on failed submission and preserve the last good frame as stale on failure. Reserve `noexcept` for proven nonthrowing paths.
4. A widget receives a frame or immutable history slice. The owner captures one cursor (source, scope, generation, sequence) per render for table, inspector and plots. Space holds the display, while collection continues. An explicit comparison pin has a separate labeled cursor. A reused PID cannot inherit a pin. On eviction show `expired` and offer the oldest retained sequence. On disconnect freeze stale history and record a gap. New sessions require a new baseline.

## Starting limits for measurement

| Resource | Initial policy |
|---|---|
| Overview | 1 s ticks, 750 ms collection deadline, one in flight per key. Count missed ticks. Inventory every 30 s. Detail only on expansion with a 2 s deadline and at most two per session. |
| Memory | Charge shared payload once and every queue entry to the execution owner before dispatch. Cap resident monitor data at 64 MiB per session including pins and pending writes. Admit at most 8 MiB per frame and 10,000 rows. Emit partial coverage and omitted count or unknown on truncation. |
| Delivery | One latest slot per subscriber. Report gaps relative to its last delivered sequence. Max 32 subscribers per session. Slow rendering never blocks a read. Drop optional detail first, then mark losses. |
| History | Up to 300 frames or 32 MiB within that budget. Evict oldest first. Retain at most 60 one-minute summaries charged to the same limit. Reject pins that defeat the cap. |
| Recording | Four queued frames maximum within the session budget. Stop with a partial terminal status at 256 MiB, on writer error or on queue exhaustion. Commit only complete recordings through the file service. |

These are admission ceilings. Lower shared or remote budgets win. Validate lengths by subtraction before slicing, use checked addition for totals and reject overflow. A failed reservation returns a resource error. Never wait for capacity on the publication thread. Expose effective cadence, queue drops, own CPU, retained bytes and collection latency. Profile one versus 32 subscribers and concurrent analysis before tuning.

## Queries and interfaces

Route the following proposed subcommands in the [launcher](../../../apps/viewer/src/launcher.cpp) before window initialization or binary selection. Use one typed operation catalog in the application. Default machine routes run without a display.

```text
peelf_viewer ps --fields pid,name,owner,rss_bytes --sort rss_bytes:desc --limit 20 --format json
peelf_viewer top --interval 1s --count 60 --group user --format ndjson
peelf_viewer monitor --tui --layout overview
peelf_viewer monitor --record import.peelfrec --duration 90s --interval 1s
peelf_viewer monitor --replay import.peelfrec --from 35s --to 48s --format json
```

| Operation | Library / proposed Lua binding | GUI and TUI |
|---|---|---|
| ps | `inventory` / `monitor.inventory(options)` once. A rate needs a valid baseline and interval. | Snapshot table, fields and export |
| top | `subscribe` / `monitor.subscribe(options)` returns a closeable stream. Count emitted frames, stop on count, cancellation or EOF. | Live ranking, tree and groups |
| monitor | `query`, `range`, `details`, `pin`, `record`, `replay`, `export` with corresponding `monitor.*` calls. | Hold, brush, compare, inspect and save layouts |

Validate fields, type, units and scope before scheduling. Apply predicates to rows, group, aggregate, sort, limit then project. Unknown values satisfy only explicit quality tests. Numeric comparison uses raw units, strings use UTF-8 byte order, unknowns sort last in either direction. Break ties by ascending stable instance key or group key. Enforce a positive limit up to 10,000. Group by one exclusive membership at sample time. Use a separate unknown bucket. Expose known and eligible counts with every partial sum. All unavailable means null. Summed RSS may count shared pages more than once. Do not sum overlapping device scopes. For ranges use half-open target times, clip intervals, weight valid gauges by covered duration and retain min, max, integral, duration, count and gaps. Invalidate differences across resets, gaps and identity changes.

JSON v1 includes source, scope, generation, sequence, monotonic start/end ns, optional UTC correlation, quality, coverage, missing intervals, ordered rows with instance IDs, metric units and reasons, and diagnostics. Encode 64-bit integers as decimal strings on public JSON boundaries. NDJSON emits one complete envelope per line and a final status. JSON uses one bounded response. Text and CSV expose quality columns. Diagnostics go to stderr. Proposed exits are 0 complete, 2 invalid query, 3 partial, 4 source or output failure and 130 cancelled. A denied field is null with a reason. Denied scope fails before collection.

The [catalog](widgets.json) defines versioned requests, grouping dimensions, capability checks, units, rendering hints, fallback and drill-down. Unsupported data gives an explanation in the table. No inferred device attribution. CPU uses a host denominator, growth compares identical instances, object kinds stay platform-specific. Save layout order, size, columns and query IDs separately. At 80×24 retain scope, cadence, a ranked table and one details pane. Use `/` to filter, arrows to select and Enter to inspect. Loading a layout never executes code.

## Replay and acceptance

Record redacted observations with schema, bounds, identity, units, target clock mapping, sequence and explicit losses. Reject unsupported major versions and malformed lengths before allocation. Share no paths, arguments or owner identifiers by default. Seeking uses the preceding valid baseline if present. Replay has no native or remote fallback and no controls. It supports the same queries and exports as live data.

```sh
python -B docs/architecture/system-monitor/validate.py
python -B docs/architecture/system-monitor/validate.py --self-test
```

[Recording](recording.json) is a compact synthetic projection with small JSON integers, milliseconds, fixed process family and one RSS field. [Expected results](expected.json) use a two-frame ring, group triples [sum, known, eligible] and a slow inbox [latest, missed since zero]. The missed count includes the upstream gap. The fixture exercises three publications shared by two subscribers. PID 7 changes identity. The last pin must be empty. The checker uses no native provider. It tests query semantics and a mailbox model. Byte accounting, actual concurrency, range weighting and native accuracy need integration tests.

## Implementation assignments in dependency order

Proposed paths follow the [module plan](../REPOSITORY_STRUCTURE.md). Each row has a single editor. Run the replay checks above now and add the indicated tests when the module exists.

| Editor and future file boundary | Prerequisite and acceptance | Consumer reviewer |
|---|---|---|
| Host provider owner, `libs/monitoring/src/providers/{linux,win32}/` | Sampling fields agreed. Check procfs and Windows counters against independent observations, denied scope and device removal. | Sampling |
| Coordinator owner, `libs/monitoring/{include,src/coordinator}/` | Approved interfaces and executor. Prove one read per key, late cancellation and bounded shutdown. | Runtime |
| Query owner, `libs/monitoring/src/history/` and `src/query/` within that module | Immutable frame. Compare 10,000 rows, overflow, time gaps and pin expiry against a reference. | Application |
| Catalog owner, `libs/application/src/operations/monitor/` | Query schema. Reject unknown widgets and identical names with incompatible units. | Frontends |
| Replay owner, `libs/monitoring/src/recording/` | File-service transaction and redaction policy. Replay on the other OS with live access disabled. Preserve prior file on failure. | Storage |
| One adapter editor per `frontends/{cli,tui,gui,lua}/` monitor subtree | Catalog frozen. Compare ordered output for the same cursor, cancellation and restricted fields. Integration owner alone changes launcher and build definitions. | Verification |
