# System Monitor

**Built-in utility** · [Product vision](../PRODUCT_VISION.md) · [Architecture](MODULAR_ARCHITECTURE.md) · [Native process audit](PROCESS_RUNTIME.md) · [Backlog](../ToDo.md)

Open Explorer on a busy workstation without selecting an executable. See what the whole machine is doing, find the workload that changed, then follow one process into its threads, open resources, loaded images and code. The monitor should be useful every day even to someone who never opens a disassembler.

**Where the repo stands.** Implemented on Linux and Windows: host, core, device, filesystem and interface totals beside the shared process samples, history, queries, grouping by account, service, control group and job, saved layouts, recordings, replay, remote streams, the `ps`, `top` and `monitor` commands, the terminal dashboard, the System Monitor panel and the Lua table. The attach dialogs read the same frames. The [contract](architecture/system-monitor/README.md) lists the limits and what is not built. The [user guide](USER_GUIDE.md#107-system-monitor) explains daily use. The tables below also describe later goals, such as GPU sensors, alerts and event tracing.

## One monitor with several ways in

| Inspiration | Workflow to adopt | Explorer behavior |
|---|---|---|
| [ps](https://man7.org/linux/man-pages/man1/ps.1.html) | One-shot inventory with selectable columns | Select fields, predicates, sort order and limits. Provide a stable text table, CSV and versioned JSON. Require a sampling interval to calculate interval rates. |
| [top](https://man7.org/linux/man-pages/man1/top.1.html) | Continuously ranked processes or threads | Change cadence, sort and scope while watching. Hold the screen, inspect an earlier sample and return to the newest frame. Offer finite batch output. |
| [htop](https://htop.dev/) | Keyboard-first exploration | Expand a process tree, tag several instances, follow a moving row and save column sets. Preserve selection across refresh, sort, resize and exit. |
| [btop](https://github.com/aristocratos/btop) | A readable terminal overview | Combine recent CPU, memory, device and interface history with a dense process table. Offer a compact single-column mode and plain ASCII. |
| [prstat](https://docs.oracle.com/cd/E88353_01/html/E72487/prstat-8.html) | Summaries by owner and resource boundary, down to individual threads | Rank users, services, jobs and cgroups above the member list. Show CPU usage, runnable delay and waiting time separately where measured. Preserve platform terminology and missing metrics. |
| [Task Manager](https://learn.microsoft.com/en-us/troubleshoot/windows-server/support-tools/support-tools-task-manager) | Move from accessible summaries to detailed inspection | Provide Processes, Performance, Users, Services and Details views. Add read-only startup inventory and application history when sources exist. Keep host monitoring independent of debugger privileges. |

## The default screen

**Host selector.** Choose this machine, an explicitly connected [Windows or Linux agent](REMOTE_AGENT.md), or a recording. Show the host and access scope on every pinned view. On disconnect, mark the last frame stale, preserve the time cursor and show the gap. Never switch silently to local counters. Selecting a remote row requests authorized inspection. Attaching a debugger is a separate action.

**Top strip.** Name the host or recording, scope, uptime, logical CPUs, process and thread counts, last successful sample, cadence and missing sources. Distinguish live, held, recording and replay. A held display never pauses a target. Make the monitor's own CPU, memory and skipped intervals visible.

**Performance widgets.** Start with CPU, memory, disk and network. Each has a current value, unit, common time axis, visible scale and a high-water mark. Select a spike to hold all widgets and the table at the same time. Brush an interval to rank by change, mean or peak. Keep gaps blank and indicate when a value is estimated or stale. A click on device traffic opens measured device details. Offer process attribution only when a source supports it.

**Working table.** Default to name, PID, owner, CPU share of host, resident size, read and write rates, thread count and recent trend. Offer flat, family tree, thread, grouped and pinned views. Show started, exited and restricted rows with text and icons. Keep the row under the pointer stable during an action. Pin by instance, retain an exited row in history and never transfer its selection to a reused PID. Use numeric sorting, explicit unknowns last and stable identity tie breaks.

**Inspector.** Open a side pane for a process without attaching a debugger. Show its path and image identity, lifetime, parent evidence, arguments subject to privacy settings, owner, CPU breakdown, memory, busiest threads, files, endpoints, services and modules. Load costly sections when expanded. Open the matching executable or a recorded stack frame in the existing viewer. Without a reliable build match, retain the captured module and offset. Without stack evidence, stop at the process or thread.

**Example investigation.** During a photo import, CPU rises at 00:35 and disk activity peaks at 00:48. Select the CPU peak, group the table by application and expand Photo Catalog. Pin the decoder worker and move to the disk peak. Compare its CPU time and logical writes with those of the database writer. Use recorded file events to verify which process wrote the catalog. If a matching sampled stack exists, follow its hot frame into disassembly or pseudocode. Export just the selected interval with sensitive paths removed.

## Widget catalog and collection coverage

| Widget | Essential observations | Deeper view and source limits | Final step |
|---|---|---|---|
| CPU and scheduler | Busy time per CPU, user and kernel time, idle, runnable work, context switches and interrupts | Core heatmap, topology, frequency, affinity, quotas and throttling. Keep Linux load averages distinct from utilization. Explain the denominator for every percentage. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| Memory and pressure | Available and total RAM, cache, swap or pagefile, faults and memory pressure where supported | Commit and limit, working sets, PSS, private bytes, reclaim, pools and growth by process. A sum of RSS can count shared pages repeatedly. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| Storage | Device throughput, operations, active time, latency, queue and available filesystem space | Split reads and writes, mount or volume, physical versus logical devices and top process I/O. Avoid counting both a partition and its parent disk. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| Network | Per-interface receive and transmit rates, errors, drops and link state | Adapter history, loopback, virtual interfaces and socket inventory. Endpoint ownership alone supplies no byte counts. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| Workloads | Process tree, threads, user/session, start time, CPU, memory, handles or FDs and I/O | Service hosts, process groups, jobs, containers and cgroups with limits, history and membership at the selected time. Distinguish inclusive from exclusive group totals. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| Resource growth | Largest changes in private memory, mappings, thread and object counts | Pin a baseline, compare two instants and inspect added or closed resources. Label a growth trend as evidence for investigation. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| GPU, power and thermals | Optional engine utilization, memory, clock, temperature, energy and battery | Identify adapter and provider. Display attribution only where measured. Suppress unsupported panels by default while retaining a capability explanation. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| System inventory | OS and kernel build, CPU topology, RAM, devices, filesystems, adapters, uptime, virtualization and boot context | Compare saved inventories and highlight changes. Keep machine identifiers and user details out of shared reports by default. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| Activity and alerts | Observed starts, exits, sustained thresholds, exceptions and missing intervals | Pin a window around an event. Use configurable hold time, hysteresis and cooldown. Distinguish sampled changes from recorded events. Polling can miss short-lived work. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |

**Linux provider.** Start with [kernel procfs](https://docs.kernel.org/filesystems/proc.html) including `stat`, `meminfo`, `vmstat`, `loadavg`, `uptime`, `diskstats`, `net/dev` and per-process files. Add sysfs device metadata, [pressure stalls](https://docs.kernel.org/accounting/psi.html) and cgroup statistics when available. Record the visible PID, mount, network and resource scope. A container may see host counters next to a smaller CPU or memory limit.

**Windows provider.** Combine the [existing process collector](../libs/runtime/src/processes/win32/process_win32.cpp#L233) with system times, memory and performance information, [PDH counters](https://learn.microsoft.com/en-us/windows/win32/perfctrs/using-the-pdh-functions-to-consume-counter-data), IP Helper interface statistics and Service Control Manager inventory. Validate processor groups, localized counters, duplicate process names, service sharing and job limits. Treat event tracing as a separate optional source. Expose unsupported categories without substituting unrelated counters.

## Widget and sampling contracts

| Responsible module | Public responsibility | Boundary | Final step |
|---|---|---|---|
| Platform providers | Discover sources and return typed host, device, workload and process observations with collection intervals, identity, units, rights, cost and coverage | Keep OS resources local. Test each adapter against independent readings and saved fixtures. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| Sampling coordinator | Merge subscriptions into one collection per source, scope and interval. Cache slow inventory separately. Publish immutable frames and invalidate outdated subscriptions | Start with a proposed one-second overview, slower inventory and on-demand details. Expose measured cadence. Use bounded queues and cancellation. Degrade optional work before losing overview updates. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| History and query engine | Maintain a bounded ring, aggregate older windows, index instance lifetimes and evaluate the same filters, joins, rankings, rates and alerts everywhere | Store minima, maxima, weighted sums, elapsed time, sample count and gaps. Invalidate deltas after resets, reuse or missing samples. Make ordering and partial totals deterministic. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| Widget catalog | Declare a stable ID, version, supported scopes, query, dimensions, units, presentation options, fallback table, required capabilities and drill-down operation | A widget reads a frame or range. It never opens OS handles or starts a polling loop. A script can request the underlying rows without rendering. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| Interface and recording owners | Store layouts, selection, columns and pinned comparisons. Export bounded, versioned recordings with privacy controls and replay the same query offline | Persist query definitions independently of pixels. Do not auto-run scripts from shared layouts. Keep process control in its existing explicitly authorized workflow. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |

**Layout editing.** Add, remove, resize, reorder, duplicate or pin widgets. Save named layouts for Overview, CPU contention, Memory growth, Storage, Network and Compact terminal. Each widget inherits the selected time and scope unless visibly pinned to a comparison. Offer keyboard move and resize, undo, reset and portable layout export. Use labels alongside color. At 80×24, prioritize a summary line, ranked table and one expandable detail view.

**Performance.** Separate acquisition from render cadence. Parallelize independent providers with bounded threads. Send immutable, batched history to supervised workers for expensive indexing, long-range comparisons and symbolization. Use the shared [multicore budget](MODULAR_ARCHITECTURE.md#5-multicore-execution-contract). Avoid a pool per widget. Benchmark one versus many subscribers, idle and busy hosts, simultaneous disassembly, and a slow recorder. Measure the monitor's own CPU, memory, refresh latency, missed intervals and recording growth.

## Scriptable operations

These commands are available. See `peelf_viewer monitor --help` for every option.

```text
peelf_viewer ps --fields pid,name,owner,rss_bytes --sort rss_bytes:desc --limit 20 --format json
peelf_viewer top --interval 1s --count 60 --group owner --format ndjson
peelf_viewer monitor --tui --layout overview
peelf_viewer monitor --record import.peelfrec --duration 90s --interval 1s
peelf_viewer monitor --replay import.peelfrec --from 35s --to 48s --format json
peelf_viewer who :8080 --format json
peelf_viewer autostart --third-party --format json
```

- **Shared requests** cover inventory, subscribe, query range, group, rank, select instance, show details, pin, record, replay and export. Expose them through the library, GUI, TUI, CLI and Lua. A saved widget query must run without a display.
- **Automation** uses a schema version, monotonic interval, wall-clock correlation, scope, instance IDs, raw counters, derived units, quality and per-source errors. Stream one complete record per line, send diagnostics to stderr and define partial-result, cancellation and failure behavior. Keep sensitive fields opt-in.
- **Keyboard** offers `/` for filtering, arrow keys for selection, Enter for details, Space to hold or resume the display, and visible commands for tree, grouping, pinning, columns and recording. Preserve the time cursor when switching layouts.

## Delivery and acceptance

1. **WU-51A first.** Agree field meanings and scope, dependencies, schema, ownership, budget, layout examples, privacy and reference recordings. Use the existing process contract. Define failure and replay semantics before parallel feature work.
   - [Re-scan changed code](CODE_GUIDELINES.md#final-review) before committing.
2. **WU-51B–C demonstration.** Deliver one headless host sample plus a process table, then a two-sample CPU delta, a selected process and an offline replay. Prove that multiple consumers share the same read. Check both OS families and all interfaces against one fixture. Keep the architecture and C++ quality gates ahead of broad feature expansion.
   - [Re-scan changed code](CODE_GUIDELINES.md#final-review) before committing.
3. **Monitor release.** Deliver one-shot and streaming commands, the terminal utility, four core widgets, process and group views, the inspector, saved layouts and bounded history. Verify responsive navigation on a synthetic 10,000-row inventory, an 80×24 terminal, an offline machine and a restricted account. Test counter rollover, device removal, PID reuse, denied fields, discontinuous clocks, missed samples and cancellation.
   - [Re-scan changed code](CODE_GUIDELINES.md#final-review) before committing.
4. **Advanced diagnostics.** Add optional providers, custom widgets, alerts, startup inventory, event and profile correlation, and links to matching code. Validate a known CPU burst, sparse memory, disk and loopback workload, and a short-lived child. Compare with independent OS observations within declared tolerances. Confirm that a recording opened on the other OS makes no live queries.
   - [Re-scan changed code](CODE_GUIDELINES.md#final-review) before committing.
