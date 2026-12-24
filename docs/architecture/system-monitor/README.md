# System Monitor contracts · WU-51A

Implemented for the machine and process views of [System Monitor](../../SYSTEM_MONITOR.md). The [sampling contract](../process-sampling/sampling.md) controls process identity, field meanings, clocks, rates, freshness and rights. The [catalog](widgets.json), [recording](recording.json) and [expected results](expected.json) stay as the reference fixture, and the C++ query tests run against them.

## One source, one publication owner

| Part | Code |
|---|---|
| Source and subscription | [`IFrameSource`](../../../libs/monitoring/include/peelf/monitoring/process_sampler.hpp). A live sampler, a [recording and a remote stream](../../../libs/monitoring/include/peelf/monitoring/sources.hpp) implement it. |
| Rows, filters, groups and formats | [query.hpp](../../../libs/monitoring/include/peelf/monitoring/query.hpp) |
| Ranges, gaps, pins and growth | [history.hpp](../../../libs/monitoring/include/peelf/monitoring/history.hpp) |
| Who uses a file, port or object | [resource_use.hpp](../../../libs/runtime/include/peelf/runtime/contracts/resource_use.hpp), one native search per system, and [resource_search.hpp](../../../libs/application/include/peelf/application/operations/monitor/resource_search.hpp) for all interfaces |
| What starts by itself | [autostart.hpp](../../../libs/runtime/include/peelf/runtime/contracts/autostart.hpp), read from files and the registry in `libs/runtime/src/autostart/`, and [autostart_list.hpp](../../../libs/application/include/peelf/application/operations/monitor/autostart_list.hpp) for all interfaces |
| Recording files | [recording.hpp](../../../libs/monitoring/include/peelf/monitoring/recording.hpp) |
| Widgets, layouts, details and the runner that all interfaces call | [operations/monitor](../../../libs/application/include/peelf/application/operations/monitor/catalog.hpp) |

1. One source serves all subscribers. Subscribers with the same interval receive the same immutable frame. Projection, sorting and layout happen after publication.
2. `Subscription` is a move-only interest token. Its destructor releases interest and never blocks. Late results of an older request are dropped. A subscriber that stops does not disturb another.
3. A frame is published once and never changed. A failed collection keeps the last good frame and is counted. Five failures in a row end the source.
4. A view draws one frame for the table, inspector and plots. Space holds the display while collection continues. A pin names an instance, so a reused PID cannot inherit it. A pin whose frame was evicted is `expired`.

## Limits

| Resource | Limit |
|---|---|
| Collection | 1 s by default, 250 ms at least. One in flight. Skipped starts are counted. |
| Details | On request, 2 s at most, two at a time, one per target. A call that hangs returns at its deadline and keeps its place until it ends. |
| Search | On request, one at a time, 10 s and 10,000 rows. At the limit it returns what it found. On Windows a handle whose name does not arrive within 500 ms is skipped and counted, and its thread is left behind. |
| Autostart list | On request, 2 minutes and 10,000 rows. Up to four threads check signatures. Files on other machines are never opened. |
| Frame | 10,000 rows. More rows mark the frame as cut. |
| Delivery | One slot for a display, at most 64. A full mailbox drops the oldest frame and reports the number. 64 subscribers for each source. |
| History | 300 frames or 32 MiB, oldest first. Shared counters are charged once. |
| Recording | Four queued frames. Ends as partial at 256 MiB, on a write error or when the queue is full. The previous file is replaced only by a finished recording. |
| Layout file | 64 KiB. Loading one never runs code. |

One budget across the monitor and analysis jobs needs the shared execution runtime of WU-51B.

## Queries and interfaces

The [launcher](../../../apps/viewer/src/launcher.cpp) routes these commands before it looks for a window or a file. They run without a display.

```text
peelf_viewer ps --fields pid,name,owner,rss_bytes --sort rss_bytes:desc --limit 20 --format json
peelf_viewer top --interval 1s --count 60 --group owner --format ndjson
peelf_viewer monitor --tui --layout overview
peelf_viewer monitor --record import.peelfrec --duration 90s --interval 1s
peelf_viewer monitor --replay import.peelfrec --from 35s --to 48s --format json
ssh HOST peelf_viewer monitor --stream | peelf_viewer monitor --connect -
```

| Operation | Lua | GUI and TUI |
|---|---|---|
| ps | `monitor.inventory(options)` once. It takes two samples when a rate is requested. | Snapshot table and export |
| top | `monitor.subscribe(options)` returns a stream with `next` and `close` | Live ranking, tree and groups |
| who | `monitor.who(target, options)` | Search field in the panel, `f` in the terminal |
| autostart | `monitor.autostart(options)` | Autostart panel, `a` in the terminal |
| monitor | `monitor.query`, `range`, `details`, `pin`, `growth`, `changes`, `export` | Hold, step in time, compare, inspect, record and save layouts |

A script reads the source its host gives it. It cannot choose a file or a machine, start a recording or write a file.

**Remote machines.** There is no listener. The remote side writes a recording to standard output, and the viewer reads it from standard input. Transport, sign-in and trust stay with ssh. A stream has no details, no fallback to local counters and no controls. The [remote agent](../../REMOTE_AGENT.md) remains separate work.

Validate fields, type, units and scope before scheduling. Apply predicates to rows, group, aggregate, sort, limit then project. Unknown values satisfy only explicit quality tests. Numeric comparison uses raw units, strings use UTF-8 byte order, unknowns sort last in either direction. Break ties by ascending stable instance key or group key. Enforce a positive limit up to 10,000. Group by one exclusive membership at sample time. Use a separate unknown bucket. Expose known and eligible counts with every partial sum. All unavailable means null. Summed RSS may count shared pages more than once. Do not sum overlapping device scopes. For ranges use half-open target times, clip intervals, weight valid gauges by covered duration and retain min, max, integral, duration, count and gaps. Invalidate differences across resets, gaps and identity changes.

JSON v1 includes source, scope, generation, sequence, monotonic start/end ns, optional UTC correlation, quality, coverage, missing intervals, ordered rows with instance IDs, metric units and reasons, and diagnostics. Encode 64-bit integers as decimal strings on public JSON boundaries. NDJSON emits one complete envelope per line and a final status. JSON uses one bounded response. Text and CSV expose quality columns. Diagnostics go to stderr. Exit codes are 0 complete, 2 invalid query, 3 partial, 4 source or output failure and 130 cancelled. A denied field is null with a reason. Denied scope fails before collection.

The [catalog](widgets.json) defines versioned requests, grouping dimensions, capability checks, units, rendering hints, fallback and drill-down. Unsupported data gives an explanation in the table. No inferred device attribution. CPU uses a host denominator, growth compares identical instances, object kinds stay platform-specific. Save layout order, size, columns and query IDs separately. At 80×24 retain scope, cadence, a ranked table and one details pane. Use `/` to filter, arrows to select and Enter to inspect. Loading a layout never executes code.

## Replay and acceptance

Record redacted observations with schema, bounds, identity, units, target clock mapping, sequence and explicit losses. Reject unsupported major versions and malformed lengths before allocation. Share no paths, arguments or owner identifiers by default. Seeking uses the preceding valid baseline if present. Replay has no native or remote fallback and no controls. It supports the same queries and exports as live data.

```sh
python -B docs/architecture/system-monitor/validate.py
python -B docs/architecture/system-monitor/validate.py --self-test
```

[Recording](recording.json) is a compact synthetic projection with small JSON integers, milliseconds, fixed process family and one RSS field. [Expected results](expected.json) use a two-frame ring, group triples [sum, known, eligible] and a slow inbox [latest, missed since zero]. The missed count includes the upstream gap. The fixture exercises three publications shared by two subscribers. PID 7 changes identity. The last pin must be empty. The checker uses no native provider. It tests query semantics and a mailbox model. Byte accounting, actual concurrency, range weighting and native accuracy need integration tests.

## Editors and tests

Each row has a single editor. Paths follow the [module plan](../REPOSITORY_STRUCTURE.md).

| Files | Tests | Consumer reviewer | Final step |
|---|---|---|---|
| Host readers, `libs/runtime/src/processes/{common/linux_host,linux/host_linux,win32/host_win32}.cpp` | `linux_host_test`, `process_sample_test` | Sampling | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| Sampler and publisher, `libs/monitoring/src/{process_sampler.cpp,publisher.hpp}` | `process_sampler_test` | Runtime | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| Query and history, `libs/monitoring/src/{query,history}/` | `monitoring_query_test`, `monitoring_history_test` | Application | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| Recording, replay and stream, `libs/monitoring/src/{recording.cpp,sources/}` | `monitoring_recording_test` | Storage | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| Catalog, session and runner, `libs/application/src/operations/monitor/` | `monitor_operations_test` | Frontends | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| Adapters, `frontends/{cli,tui,gui,lua}/` | `monitor_interfaces_test` reads one recording through each of them | Verification | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |

## Not built

GPU, power and thermal sensors, alerts, disk latency and queue length, scheduler delay, event tracing, and undo for layout edits. Windows has no load average and no pressure counters, so those cells read `unsupported`. The remote agent's transport and the shared execution scheduler are separate work packages. The backlog is in [ToDo.md](../../../ToDo.md).
