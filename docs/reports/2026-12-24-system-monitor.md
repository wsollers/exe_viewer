# System Monitor: final report

> **Snapshot of 2026-12-24 at `0eeb148`.** It is not updated. For current behavior see [System Monitor](../SYSTEM_MONITOR.md), and for open work the SM items in [ToDo.md](../../ToDo.md).

The System Monitor is complete on top of the published process sampling (`e6a5333`). It is on main as commit 0eeb148, combined with the six commits that arrived meanwhile.

## What it does

Every interface reads the same frames through the same queries, so values, units and reasons for missing readings agree.

| Interface | What is there |
|---|---|
| GUI, **View > System Monitor** | 13 widgets in 7 layouts, live graphs, process tree, grouping, filter, hold and step back in time, pinned comparison, recording. Buttons open a process in the inspector, memory map, threads, modules, its program file or the debugger. |
| Terminal, `peelf_viewer monitor` | The same widgets and layouts by keyboard, with per-core bars, filter, tree, details, recording and commands for interval and history length. |
| Commands, `ps`, `top`, `monitor` | Text, CSV, JSON and NDJSON, conditions, grouping, ranges, details, recording, replay and streams. |
| Lua, `monitor` table | Inventory, subscription, query, range, growth, changes, pin, details and export. |

Machine totals cover processor, cores, load, memory, swap, commit, pressure, disks, file systems, network and uptime. Processes can be grouped by account, service, control group and job.

A remote machine can be watched over ssh with `monitor --stream` and `monitor --connect -`. This is a pipe, not the remote agent.

## How it builds on your sampling

Your native observers, process identity, rate rules, sampler and subscriptions, `--processes`, Process Samples window and snapshots are the foundation and remain in use. Where a capability was missing, the shared contract was extended in place. The full table is in the [process sampling handoff](../architecture/process-sampling/handoff.md).

| Shared part | Extension |
|---|---|
| Observers | Machine totals, and the account, service, control group and job of a process. Protected Windows processes now show their thread count. |
| Sampler | One failed read no longer ends monitoring, five in a row do. A hanging detail request returns at its deadline. |
| Recording | `PEELF-SAMPLES/2` is written as it arrives, up to 256 MiB, ends with a status and hides accounts by default. Files in the earlier `/1` format are refused. |
| Attach dialogs | They read the shared frames and attach to the exact process instance, never to a reused PID. |

Two entry points overlap on purpose, because yours were kept: `--processes --format tui` next to `monitor`, and Process Samples next to System Monitor.

## Validation

The same final code passed the complete test suite on both systems, built with warnings as errors.

| Check | Linux (Clang 18) | Windows (MSVC) |
|---|---|---|
| Complete test suite, Debug, GUI on | 876 tests, 0 failed, 21 skipped | 850 tests, 0 failed, 18 skipped |
| Address and undefined behaviour sanitizers | 159 monitor, recording, Lua and patch tests pass | not run |
| Thread sanitizer | 86 monitor and sampler tests, no reports | not run |
| clang-tidy | 45 changed source files, clean | not run |
| Commands and terminal dashboard by hand | work | work |
| GUI | dashboard used with live graphs, tree and filter, and a process opened in the memory map | starts and closes normally, panel not clicked through |

Most skipped tests need a Ghidra installation or files that are not on that machine. The sanitizer and clang-tidy runs came before the merge with the six newer commits, and the sanitizers also before a small change that shortens long account IDs in the terminal. They left out the allocation mismatch check, like the repository’s CI, and the container overflow check, which gave a false alarm inside the uninstrumented test library’s own code.

The new tests cover failed reads, hanging details, denied counters, damaged system tables, slow readers, replay with identical results in every interface, and cut recordings. A long load study was not done.

## Limitations

- Windows has no load average or pressure counters, so those cells read `unsupported`. Thread states on Windows read `Unknown`, as your sampling contract decided.
- On Windows an ordinary `ps` usually exits with 3 (partial), because protected system processes deny their counters.
- Processes that start and end between two samples are not seen.
- Not built: alerts, GPU and temperature sensors, disk latency, event tracing, startup inventory, and selecting an interval inside a graph. They are open items SM-03b and SM-05 in `ToDo.md`, and SM-04 (load and capacity study) is still open.
- The remote agent and the shared execution scheduler (T7) were left out, as asked.
- Two design checkers, `wu-51a-integration` and `operations`, fail because their sources name code that `e6a5333` no longer contains. This change does not touch them. The merge did fix three type conversions in the new call diagram that stopped the GUI from building with Clang.

## What this unlocks

The search across open files, handles and connections can start from the same frames and detail requests. The remote agent can send the recording format as its monitor stream.
