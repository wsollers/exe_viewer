# Process sampling handoff

[Contract](sampling.md) · [Fields](fields.tsv) · [Cases](cases.json) · [Checker](validate.py)

## Implementation

The following record covers the working tree based on `2d887bb`. The original review, proposed work packages and old Linux validation remain below as design history. See the [usage guide](../../USER_GUIDE.md#sampling-processes-and-replaying-recordings) for commands.

| Package | Implementation and boundaries |
|---|---|
| S1 | [Counter contracts](../../../libs/runtime/include/peelf/runtime/contracts/process_sample.hpp) separate the scoped creation stamp, read interval, lifecycle, raw readings and rates. [Rate derivation](../../../libs/runtime/src/processes/common/process_sample.cpp) rejects an unconfirmed identity, reuse, decreased counters, nonpositive intervals and long gaps. |
| S2 | [Linux observer](../../../libs/runtime/src/processes/linux/observer_linux.cpp) pins the proc directory and reads stat, statm, logical I/O and descriptor count relative to it. A measured zero stays present. [Endpoint attribution](../../../libs/runtime/src/processes/linux/process_internals_linux.cpp) propagates descriptor caps and table failures, with absent IPv6 tables optional. |
| S3 | [Windows observer](../../../libs/runtime/src/processes/win32/process_win32.cpp) combines a Tool Help snapshot with limited-query handles. Thread state remains unknown unless the session knows it stopped the thread. Private commit, private resident and shareable resident bytes have separate fields. Working set queries visit all committed pages in batches of up to 4,096 and mark failed batches incomplete. Endpoint results carry table coverage. |
| S4 | [Snapshots](../../../libs/runtime/src/snapshots/process_snapshot.cpp) collect fresh counters inside the capture interval with scoped identity checks. A counter that contradicts a complete thread inventory becomes unavailable. The session retains the descriptor only. Pausing, stack and register reads and environment capture are explicit. The timeline continues to use verified thread stamps and snapshot gaps. Dumps and remote sessions cannot fall back to the local observer. |
| S5 | [Subscriptions](../../../libs/monitoring/src/process_sampler.cpp) use one publisher, independent interval histories, merged requests and bounded queues. Slow readers receive a coalesced count. Generation changes discard late results. Failed collectors wake waiters. [Detail requests](../../../libs/runtime/src/processes/common/process_observer.cpp) name a single instance and a data kind. They run separately, with two concurrent requests by default and one per instance. The caller waits for the detail result. |
| S6 | [Process Samples](../../../frontends/gui/src/workspace/process_samples.cpp), [CLI and terminal](../../../frontends/cli/src/process_cli.cpp) and [Lua](../../../frontends/lua/src/scripting.cpp) consume the same [table projection](../../../libs/monitoring/src/sample_table.cpp). The attachment dialogs share the model's live publisher. Background inventories omit command line, path, account and environment data. The GUI no longer fetches these for every process. The dedicated recording window has no attachment actions. |

[Recording and playback](../../../libs/monitoring/src/recording.cpp) stores raw counters, scope, timestamps, logical CPUs, units and gaps in `PEELF-SAMPLES/2` (extended below). Files use length-prefixed strings and decimal integers with bounded reads and create-only publication through storage. Replay recalculates rates without a live backend. A field omitted during capture is `not_captured` on playback. Seek and sequence gaps break continuity. This format is a counter recording. It contains no OS handles, memory pages, module files, detailed socket tables or debugger events.

### Validation

Full CTest runs after rebuilding the changed sources on both hosts completed with these results.

| Debug build | Passed | Skipped | Failed |
|---|---:|---:|---:|
| Windows MSVC 19.44, GUI enabled | 736 | 18 | 0 |
| Ubuntu 24.04 on WSL2, Clang 18 and libc++, GUI disabled | 757 | 22 | 0 |

The Windows self-inspection regression also passed ten consecutive standalone runs. Both full runs completed live self-attachment.

[Native and deterministic tests](../../../tests/unit/process_sampler_test.cpp) cover identity mismatch, measured zeros, slow consumers, generation changes, cancellation, exception containment, late pages in a Windows allocation, recording round trips, seek and gaps, full-width rounding, and CLI, terminal and Lua output. [Snapshot tests](../../../tests/integration/process_snapshot_test.cpp) check default passivity and inconsistent thread counts.

During a cross-host smoke test with two samples 250 ms apart, both viewers replayed the other host's recording. The Linux frame had 68 rows and the Windows frame had 843. All measured fields agreed. The Windows collection took about 61 ms, exceeding the 50 ms optional-read budget. The only differing fields were 1,470 optional readings and derived rates marked `not_requested` live and `not_captured` on replay. The Linux collection took about 1.9 ms. These individual Debug observations do not guarantee throughput. In a second comparison the final Windows and Linux viewers produced identical parsed JSON for each recording, including missing reasons. Both temporary recordings and their JSON projections were removed after the comparison.

The Linux native tests opened 4,100 descriptors to force a capped socket join and verified that a retained proc directory stopped serving a child after exit. The Windows residency test touched only the last 8 MiB of a 24 MiB commit. The detail test uses a two-second deadline for its row cap because the 250 ms default expired once on a busy Windows run. It tests deadline rejection independently with an already-expired request. The runtime default remains 250 ms.

A Windows self-attachment run stalled with a sampler thread suspended. The inspector now declines peer register capture inside its own process, where suspending a thread holding a lock can deadlock the caller. It captures its calling thread with `RtlCaptureContext`. A regression test checks both paths. Local debugger proxies forward requests to the attached native session. Remote debugging cannot sample the viewer host on behalf of a remote target.

The eight architecture validators and module boundary check passed. The process sampling validator covered 26 scenarios and 110 field rows. Its self-test rejected 16 faulty engines and 1,006 altered expectations. Windows clang-tidy checks covered six translation units for the sampler, recording, table projection, observer, CLI and GUI.

Eight focused Linux tests passed with AddressSanitizer and UndefinedBehaviorSanitizer. The instrumented sampling code and native observer linked against the regular shared runtime. The first run reported an allocation mismatch also reproduced by a standalone libc++ exception test. The passing run used the [repository CI settings](../../../.github/workflows/ci.yml) with `alloc_dealloc_mismatch=0`. This excludes that check from the result.

### Limits and follow-up

- Execution limits apply to publication, mailbox capacity, output rows, data size and observer requests. A native call in progress may finish after cancellation or a deadline. Some detail providers build a bounded inventory before applying the caller's smaller output limit. The proposed CPU and aggregate allocator budgets still need a sustained load study.
- The [field catalog](fields.tsv) distinguishes current counters from proposed extensions such as scheduler delay, context switches, peak memory and physical storage I/O. Remote stream transport, event tracing and the full System Monitor are separate work.
- The terminal view advances on Enter. The GUI was built on Windows without a manual interaction test. Real PID recycling and abrupt changes in host CPU capacity were simulated. Full sanitizer builds and an installed-package matrix remain open.

## Extensions for System Monitor

The [System Monitor](../system-monitor/README.md) uses these observers, keys, rates, subscriptions and recordings. The following changes to the shared contracts were needed because the capability was missing. Nothing was duplicated beside them.

| Contract | Extension | Reason |
|---|---|---|
| [`MetricGroup`](../../../libs/runtime/include/peelf/runtime/contracts/process_observer.hpp) | `Owner`, `Placement` and `Host` groups, and `metric_mask` | Accounts, services, control groups, jobs and machine totals are read only when a subscriber asks. |
| [`ProcessCounters`](../../../libs/runtime/include/peelf/runtime/contracts/process_sample.hpp) | `owner`, `cgroup`, `service`, `job` as indexes into the frame's `labels`, and `entry_reason` | Grouping needs a membership at sample time. An unreadable process stays in the list with its reason. |
| `CounterFrame::host` with `HostCounters`, `HostRates` and `derive_host_rates` | Processor, cores, load, memory, swap, commit, pressure, devices, filesystems, interfaces and uptime | One frame holds machine and process counters with the same clock, gap and identity rules. |
| `DetailKind::Descriptor`, `kLongestDetail` | Paths, arguments and account of one process on request | The attach dialogs and the inspector no longer need a second inventory. |
| [`IFrameSource`, `SourceStatus`](../../../libs/monitoring/include/peelf/monitoring/process_sampler.hpp) | Interface over `subscribe`, `detail` and `status` | A live sampler, a recording and a stream answer the same calls. |
| `IProcessObserver::find_uses`, `IFrameSource::find_uses` with [`ResourceQuery`](../../../libs/runtime/include/peelf/runtime/contracts/resource_use.hpp) | A search over the files, handles and sockets of all processes | One detail request per process would read the system tables hundreds of times. A recording or stream answers `process.not_captured`. |
| Sampler | A failed read is retried, and five in a row end the source. Popping a full mailbox wakes a waiting replay. A hanging detail returns at its deadline. | Long monitoring must survive one bad read, and replay must not lose its last frames. |
| [`PEELF-SAMPLES/2`](../../../libs/monitoring/include/peelf/monitoring/recording.hpp) | Framed records with a final status, host counters and labels, `RecordingWriter`, `SampleDecoder`, and redacted accounts by default | Recordings of any length are written as they arrive, a cut file is recognised, and the same bytes work as a stream. |

`PEELF-SAMPLES/1` files are refused with a message. The format was one day old, so there is no converter.

## Design history

The findings RT-01 to RT-06 and PS-01 to PS-08 below belong to the original review.

## 1. Decisions needed

| ID | Question | Recommendation |
|---|---|---|
| D1 | Where do the contract types live? | `libs/runtime/include/peelf/runtime/contracts/`, with the sampler in the planned `libs/monitoring/`. A small remote agent would then link the whole runtime. If that agent is close, create a separate low-level target now instead of moving the types later. **Settled in integration:** the runtime contracts folder. |
| D2 | May `TargetInstanceId` change shape? | Yes. Replace its PID, creation and nonce fields with `ProcessInstanceKey` in one change. The image fields stay. **Settled in integration:** the cross-host contract now says the same. |
| D3 | Is a thread state from `NtQuerySystemInformation` acceptable on Windows? | Not in the first version. Show unknown. Add it later as a separate provider with its own capability check and validation. |
| D4 | What does an operation report when some fields are denied? | `Partial` in the open `OutcomeStatus` proposal when a requested field is denied, capped or failed. `Complete` when fields are only unsupported or waiting for a second sample. |
| D5 | The word stale has two meanings | In the operation proposal `Stale` discards the value because the session moved on. Here `CaptureAvailability::Stale` keeps an old value and its age. Keep both and never map one to the other. |
| D6 | Budgets, the 2.5 interval limit and three decimals | Accept as starting points. Confirm budgets in S2 and S3. |
| D7 | Should the default snapshot stop threads and read the environment? | **Accepted by William on 2026-12-24.** No. Make both explicit choices (PS-08). |

## 2. Work packages

Each task changes every caller and deletes what it replaces in the same change. No task keeps an old path beside a new one. CMake edits go through the integration owner. `<build>` is a fresh build with tests on. **Verify** names new test suites the task adds. **Must fail** lists wrong behavior that a test has to catch.

### S1 · Identity and one rate calculation (start here)

| | |
|---|---|
| Purpose | Make cross-process and false-zero rates impossible before any new collector exists |
| Prerequisite | D1, D2 |
| Files | New `process_sample.hpp` in the runtime contracts and `process_sample.cpp` beside the common process code. Edit `provenance.hpp`, `provenance.cpp`, `process.hpp`, `process_internals.hpp`, `process_internals_common.cpp`, `process_snapshot.cpp`, `timeline_viewport.*`, `execution_timeline.*`, `binary_model*.cpp`, `ui_app_process.*`. The change of `TargetInstanceId` also reaches `executable_settings.cpp`, `memory_heatmap.cpp`, `binary_diff.cpp`, the report writer `libs/reports/src/inspection.cpp` and the timeline and capability panels. |
| Do | Add the identity types, `Reading` and `derive_rates`. Give `ThreadInfo` and `ProcessInfo` a creation stamp read together with their counters. Use `derive_rates` in the picker, the thread list and the live monitor. |
| Delete | `ThreadCpuTracker`, the picker's PID map, the rate arithmetic in `LiveThreadMonitor`, the default local identity lookups in both timeline classes, and the pointer nonce, including the copies in `executable_settings.cpp` and `memory_heatmap.cpp` |
| Keep | The `pid` and `creation_identity` fields of the JSON audit report. They are written from the new key, so existing readers see no change. |
| Reviewer | Snapshot and timeline owner |
| Verify | `ctest --test-dir <build> --output-on-failure -R "ProcessSampleTest\|ProcessInternalsTest\|ProcessSnapshotTest\|ExecutionTimelineTest\|LiveThreadMonitorTest"` with every rate case from `cases.json` as a C++ test |
| Must fail | A younger process with the same PID and a larger counter. A GDB remote fake whose numbers equal a live local thread. |
| Final step | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) before committing. |

The existing test `ParsesTaskStatTimesAndComputesThreadCpuDeltas` expects 0.0 for a first sample. Change that expectation. It is the defect.

### S2 · Linux collector

| | |
|---|---|
| Prerequisite | S1 |
| Files | `libs/runtime/src/processes/linux/`, a new Linux test file |
| Do | Implement `IProcessObserver` with the pinned directory. Move the counter reads out of `inspect_linux_process`, which keeps only fixed facts. Make the session read through the same collector. Compare identity on every detail request (PS-01). Publish a measured zero (PS-07). Grade sockets by the descriptor list as well as the tables, and treat a missing IPv6 table as not applicable (RT-06). |
| Reviewer | System Monitor owner |
| Verify | `ctest --test-dir <build> --output-on-failure -R "LinuxProcessObserverTest\|ProcessInternalsTest"` |
| Must fail | A socket behind the 4,096 descriptor cap reported as complete. An owned child that exits while its directory is pinned and still yields values. |
| Final step | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) before committing. |

### S3 · Windows collector

| | |
|---|---|
| Prerequisite | S1, and D3 for thread state |
| Files | `libs/runtime/src/processes/win32/`, a new Windows test file |
| Do | Implement `IProcessObserver`. Split commit, shareable and private resident memory (RT-03). Visit every page in batches (RT-02). Report unknown state (RT-04). Check the owner of each thread handle (PS-06). Report failed endpoint tables (PS-05). |
| Also changes | Memory fields in `process.hpp`, the memory panel labels and the saved snapshot version. Agree these with the snapshot owner first. |
| Reviewer | Linux collector owner for meaning, memory panel owner for labels |
| Verify | `ctest --test-dir <build> -C Release --output-on-failure -R "Win32ProcessObserverTest\|ProcessSnapshotTest"` and the native plan below |
| Must fail | 24 MiB committed with only the last 8 MiB touched and a total below 8 MiB. A blocked worker shown as running. |
| Final step | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) before committing. |

### S4 · Snapshot, timeline and recording

| | |
|---|---|
| Prerequisite | S1. Native proof needs S2 and S3, development can use a fake. |
| Files | `libs/runtime/src/snapshots/`, `libs/runtime/src/timeline/`, their headers and tests, `binary_model_live.cpp`, and the callers of `info()` |
| Do | Replace the dynamic part of `ProcessInfo` with `Observed<ProcessCounters>` read inside the capture interval. Check identity at the start and end of each capture (RT-01, PS-01). Apply D7. Store counter frames in recordings. |
| Delete | The counters in `ProcessInfo`. What remains is a fixed descriptor. |
| Reviewer | Common sampling owner |
| Verify | `ctest --test-dir <build> --output-on-failure -R "ProcessSnapshotTest\|ExecutionTimelineTest\|LiveSelfProcess"` |
| Must fail | A summary that says 1 thread beside a list of 2. A session whose identity changed and still produced a complete snapshot. |
| Final step | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) before committing. |

### S5 · Sampler and subscriptions

| | |
|---|---|
| Prerequisite | S1. Uses a fake observer until S2 and S3 land. |
| Files | New `libs/monitoring/`, new tests |
| Do | One publisher, bounded mailboxes, merged requests, generations, skipped starts, detail thread and replay source |
| Reviewer | Execution owner |
| Verify | `ctest --test-dir <build> --output-on-failure -R "ProcessSamplerTest"`, also in the sanitizer builds |
| Must fail | Two subscribers causing two collections. A blocked consumer delaying the collector. A late result published after a change of request. |
| Final step | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) before committing. |

### S6 · Interface adapters

| | |
|---|---|
| Prerequisite | S5 and one shared operation definition |
| Files | The process parts of `frontends/cli/`, `frontends/gui/`, `frontends/lua/` and the planned TUI |
| Do | Read the same frames. Delete `list_processes` and move the picker and debugger panel to the sampler. |
| Reviewer | Quality owner |
| Verify | One recording through each interface, compared field by field, with the GUI disabled for the other three |
| Must fail | An interface that prints 0 for a denied field, or opens a process itself |
| Final step | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) before committing. |

**Order.** S1 first. Then S2, S3 and S5 in parallel, S4 as soon as its shared headers are agreed, and S6 last. S1, S3 and S4 all touch `process.hpp`, so those edits go in sequence.

## 3. How the interfaces share records

| Interface | Receives | Decides |
|---|---|---|
| CLI | One frame, or two when a rate was requested. Rows as text, CSV or JSON. | Columns, order, exit code |
| TUI and GUI | A subscription with a one-frame mailbox, polled from the interface thread | Layout, and a marker for each reason |
| Lua | An immutable table copied from a frame. No handle, no callback on the sampler thread. | Script logic |
| Recorder | A subscription with a larger mailbox. It writes gaps as gaps. | File handling through Unit 1 |
| Playback | Frames from a recording through the same calls | Cursor position |

None of them owns a collector or a timer that reads the operating system. Each shows the reason text for a missing value and never a zero or an empty cell without explanation.

## 4. Provided to other units

- `ProcessInstanceKey` and `ThreadInstanceKey`, for naming whose module or memory something is.
- Module rows from a detail request: path as recorded and its platform, load base, mapped size, any build identity read from target memory, and an opaque artifact reference. A reference does not mean a file was found.
- `ReadingReason`, in particular `not_captured` and `instance_changed`.
- The rule that a recorded key never leads to a local query.

## 5. Needs from other units

| Unit | Need |
|---|---|
| 1, file services | `ArtifactId`, the type behind an `artifact:` reference. M1 adds it. |
| 1, file services | Bounded reads for recordings and a transactional writer for them. Until then recordings stay in memory in tests. |
| 2, cross-host | Which module facts a collector must record so that a match can be made later |
| Operations | Codes for a process that is not found, denied, changed or unsupported, in the existing dotted style |
| Execution | Time and memory accounting for the sampler thread and the detail thread. Native handles stay with the sampler and are never sent to a worker. |

## 6. Native verification plan

No Windows host was available, so the Windows column is a plan. Run all of it as an ordinary user on processes the test starts itself.

```powershell
cmake --preset msvc-debug -DPEELF_BUILD_GUI=OFF
cmake --build --preset msvc-release --target peelf_tests
ctest --test-dir out/build/msvc-debug -C Release --output-on-failure -R "ProcessInternalsTest|ProcessSnapshotTest|ExecutionTimelineTest"
```

| Step | Action | Expected |
|---|---|---|
| W-1 | Record boot identity, change the wall clock, then reboot | Same value, then a different one |
| W-2 | Child waits on an event, then runs one thread for 2 s | Unknown state, never running. CPU between direct `GetProcessTimes` calls made before and after. |
| W-3 | Child commits 24 MiB and touches only the last 8 MiB | Working set equals a bracketing `GetProcessMemoryInfo`. Region total covers the 8 MiB. |
| W-4 | Child opens 50 events and closes them | Handle count rises and falls by 50, allowing for the observer |
| W-5 | Child moves 64 MiB through a file, then a pipe | Transfer counters rise both times. Nothing is labeled disk. |
| W-6 | Sample a protected or other-user process without elevation | Denied fields have the reason `denied` and no value |
| W-7 | Fake endpoint provider fails one of four table calls | Endpoints are partial |
| W-8 | Hold the handle of an exited child while starting many processes | The PID is not reused until the handle closes |
| W-9 | 250 idle children, 1 s interval, 10 minutes, Release build | CPU, latency, memory and skipped collections against the budgets |
| L-1 | Pin the directory of an owned child, let it exit | Later reads fail. Repeat with forced PID reuse in a private PID namespace. |
| L-2 | Repeat W-2 to W-5 with `getrusage`, `/proc` and descriptors | Same rules with Linux terms |
| L-3 | Run in a container with a CPU quota and its own PID namespace | Host share uses online CPUs and says so. Keys differ from the host's. |

## 7. Validation record

Platform: Ubuntu 24.04.5, kernel 6.18.44, x86-64, 4 CPUs. Source `3b22896fad26388b338c9b7d41610468ba1bcc16`. Build: Clang 18.1.3, Debug, libc++, GUI off, in a fresh directory shared by the three WU-51A units and configured by the coordinator. This unit did not make its own build.

```sh
cmake --preset clang18-debug -B /tmp/build-wu51a -DPEELF_BUILD_GUI=OFF -DFETCHCONTENT_SOURCE_DIR_LUA54_SRC=<Lua 5.4.7 sources>
```

| Command | Result |
|---|---|
| `python -B docs/architecture/process-sampling/validate.py` | Passed. 26 cases, 110 field rows. |
| `python -B docs/architecture/process-sampling/validate.py --at-baseline` | Passed. Cited lines contain the cited symbols at the baseline. |
| `python -B docs/architecture/process-sampling/validate.py --self-test` | Passed. 16 of 16 faulty engines and all 1,006 changed expected values rejected. |
| `python -B tests/contracts/module_boundaries.py` | Exit 0, no findings |
| `ctest --test-dir /tmp/build-wu51a --output-on-failure -j 2 -R "ProcessInternalsTest\|ProcessSnapshotTest\|ExecutionTimelineTest"` | 18 selected, 18 passed, 0 skipped, 0 failed |
| `git diff --check` | Clean |
| Self-inspection probe, 3 runs | Results in the [contract](sampling.md#probe-results) |
| C++ declarations in the contract, compiled with Clang 18 and extra warnings | Compiled. This checks declarations only. |

**Not verified.** Anything on Windows. Real PID or TID reuse. The pinned-directory behavior after exit. Native API details quoted from memory because the documentation sites were blocked. Budgets under load.
