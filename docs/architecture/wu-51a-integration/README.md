# WU-51A integration record

[File services](../file-services/contract.md) · [Cross-host resolution](../cross-host/resolution.md) · [Process sampling](../process-sampling/sampling.md) · [Offline operations](../operations/contracts.md) · [Combined check](validate.py)

Three agents wrote the first three packages in parallel. This page records what the combined review changed, which task goes first, and what is still open. The original review covered proposals. The implementation status below is separate from that historical evidence. The WU-51A checkpoint stays open for the remaining contracts and named role reviews.

**Baseline.** `3b22896fad26388b338c9b7d41610468ba1bcc16` for all three. The agents started at `b5c61ff`. The only production change between the two is the ELF debug file check, task T1 of the operations package.

## Wave 1 implementation

| Task | Implemented behavior | Remaining boundary |
|---|---|---|
| [R1](../cross-host/handoff.md) | ELF core memory reads stop at the first missing byte. A short read returns its captured prefix. Missing headers cannot verify a local file against itself. | R2 to R4 add target identities and explicit module copies without filling capture gaps. |
| [S1](../process-sampling/sampling.md) | Scoped creation evidence identifies process and thread observations. The picker, thread list and timeline share the same counter arithmetic. Snapshots reject inconsistent keys. Remote connections carry separate capture identities. | Without a verified boot ID, comparisons stay inside one observer run. The [sampling implementation](../process-sampling/handoff.md#implementation) adds pinned Linux counters, Windows observation, fresh snapshots, subscriptions and recording playback. |
| [T2](../operations/handoff.md) | Analysis owns the request, result, limits, error and diagnostic types. Tests construct the offline operations and round-trip the example projections. | Storage supplies the final `SourceRef` type. Execution, production serialization and dispatch follow in later waves. |

Rebuild both the launcher and tests after changing any public identity type. The focused check is included in the full CTest suite.

```sh
cmake --build <build> --target peelf_tests --parallel 8
ctest --test-dir <build> --output-on-failure -R "CrashDumpTest|ProcessSampleTest|ProcessInternalsTest|ProcessSnapshotTest|ExecutionTimelineTest|LiveThreadMonitorTest|MemoryHeatmapStaticTest|MatchingLocalIds|OperationContract|Architecture"
```

## File services implementation

[M1 to M4](../file-services/handoff.md#implementation-status) supply `ArtifactId`, `RecordedPath`, checked native paths, owned input, staged publication and private workspaces. The file-services owner implemented the recommended link policy. `image.open` takes `SourceRef`. [R4](../cross-host/handoff.md#implementation) adds approved directory listing and catalog registration.

## Most serious findings at the design baseline

| Finding | Evidence | Fixed by |
|---|---|---|
| **An ELF core dump shows bytes that were never captured.** They come from a file on the viewer's machine, or are zeros. A wrong file was even reported as verified. | Seen in a probe on Linux, repeated by the coordinator at the baseline | R1 |
| **A failed graph export replaces the user's previous report** with partial output. An unrelated `<output>.dot` is deleted even on success. | Seen with a stub for Graphviz | M3 |
| **A folder given as input aborts the viewer**, and a named pipe blocks it. | Seen on Linux | M1 |
| **A Linux snapshot can describe another process** that received the same PID, under the original identity. | Seen with a wrong identity supplied on purpose, repeated at the baseline. Real PID reuse was not forced. | S1, S2, S4 |
| **Dependency lookup leaves the target folder.** An absolute RUNPATH reaches the viewer's own libraries even with system folders disabled. | Seen on Linux | R4, R6 |

## What the review changed

| Conflict | Resolution |
|---|---|
| Two packages defined a type for an exact recorded path. | One type, `RecordedPath` in foundation. `NativePathRecord` and `TargetPath` are gone. |
| One artifact ID meant captured memory in one package and a file copy in another. | They are separate sources with separate IDs. Memory can have holes. A file copy is complete. |
| Cross-host kept `TargetInstanceId` unchanged, and process sampling changed it. | Process sampling replaces the process fields. The image fields stay. |
| The operations contract opens an image by host path, and cross-host uses IDs. | `image.open` takes a `SourceRef`, which holds either. Later steps use IDs only. |
| The operations contract names `AtomicFileWriter`, which M2 deletes. | `IOutputStore` takes its place when M2 lands. The operations owner updates that contract in the same change. |
| Cross-host described the ELF debug file check as missing. | Updated after T1 landed. R9 is now smaller. |
| S1 missed six source files that use the old identity, including the JSON report writer. | Added to its file list. The JSON fields stay as they are. |
| Task R4 needs a folder listing that no package specifies. | It is the first step of R4: storage lists a folder under an approved root, and cross-host reviews the interface. |
| Process sampling asked where its shared types live, which blocked S1. | In the runtime contracts folder, as it recommended. The remote agent design may move them later if it needs a smaller library. |
| "Stale" means a discarded result in operations and an old but visible value in sampling. | Both stay. Neither is ever converted into the other. |

## Who owns shared types

| Type | Home | Added by |
|---|---|---|
| `ArtifactId` | `libs/foundation` | M1 |
| `RecordedPath` | `libs/foundation` | R4, or M4 if it lands first |
| `TargetDescriptor`, `OsKind`, `AbiKind` | `libs/foundation` | R2 |
| `SourceRef`, `ByteLease`, `IByteReader`, `IOutputStore` | `libs/storage` | M1, M2 |
| `ImageIdentity`, three-way verdict | `libs/images` | R2 |
| `ProcessInstanceKey`, `Reading`, counters and rates | `libs/runtime` contracts | S1 |
| Operation requests and results | `libs/analysis` | T2 |

## Order of work

M tasks are in the [file services handoff](../file-services/handoff.md), R tasks in the [cross-host handoff](../cross-host/handoff.md), S tasks in the [process sampling handoff](../process-sampling/handoff.md) and T tasks in the [operations handoff](../operations/handoff.md). Tasks in one wave can run in parallel. A wave starts when the tasks it depends on have merged.

| Wave | Tasks | Why here | Final step |
|---|---|---|---|
| 1 | R1, S1, T2 | No shared file. R1 needs nothing else. | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| 2 | M1, S2, S3, S5, T7 | M1 follows S1 because both edit `binary_model.cpp` and `binary_diff.cpp`. | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| 3 | M2, R2 | R2 follows S1 in `provenance.hpp` and M1 in `security_audit.cpp`. | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| 4 | M3, S4, T3, T9 | S4 follows R2 in the snapshot files. T3 holds a `ByteLease`. T9 exports through `IOutputStore`. | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| 5 | R3, R4, T4 | R3 follows S4 in `process.hpp`. R4 follows M1 and M3. T4 follows M3 in `batch.cpp`. | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| 6 | R5, R6, R7, R8, T5, T6 | Separate files for each format. T6 follows M3 in the decompiler files. | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| 7 | R9, S6, T10 and later | R9 follows R8 in `debug_symbols.cpp`. S6 needs the operation catalog. | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |

One editor at a time for these files, in this order:

| File | Order |
|---|---|
| `provenance.hpp`, `provenance.cpp` | S1, R2 |
| `process.hpp` | S1, S3, S4, R3 |
| `binary_model.cpp` | S1, M1, then R2 and M2 one after the other |
| `binary_diff.cpp` | S1, M1, R2 |
| `security_audit.cpp` | M1, R2, M3, R4 |
| `batch.cpp` | M1, M2, M3, T4, T10 |
| `binary_dissection.cpp` | M1, T4, T6 |
| `dependency_tree.cpp` | M1, R4, then R5 to R7 in separate files |
| `headless_cli.cpp` | M2, T11 |
| CMake files, `module_boundaries.py`, CI, `ToDo.md` | Integration owner only |

**Wave 1 starts with R1.** Its change can make a core dump show gaps in code where it showed bytes before. The [cross-host handoff](../cross-host/handoff.md#implementation-tasks) explains that effect.

## Decisions

**William accepted all five recommendations on 2026-12-24.** Each one changes what users see and still arrives through its own reviewed task.

| # | Question | Decision | Applies to |
|---|---|---|---|
| 1 | When a core dump comes from this machine, may the viewer fill gaps from local files automatically? | No. Offer it as an explicit action, and mark those bytes as file content. | R3 |
| 2 | Should a save through a symbolic link update the linked file? Today it replaces the link. | Yes, with a release note. | M2 |
| 3 | Should Windows read PDB files with the built-in reader by default, and use DIA only on request? | Yes. Both hosts then show the same symbols. Some names shown on Windows today will change. | R8 |
| 4 | May corrected library search order change existing reports and their exit codes? | Yes, with a release note. | R5, R6 |
| 5 | Should a default process snapshot stop pausing threads and reading environment variables? | Yes. Make both explicit choices. | S4 |

Technical choices with a recommendation are for the module owners: F2 to F4, F6 and F7 in file services, D5 and D6 in cross-host, D3, D4 and D6 in process sampling.

## Validation

Ubuntu 24.04, x86-64, Clang 18.1.3 Debug, libc++, GUI off. **Nothing ran on Windows.** Each handoff lists what a Windows run must cover.

| Check at the baseline | Result |
|---|---|
| `python -B docs/architecture/wu-51a-integration/validate.py` | Pass. Runs the four package validators and compares the shared example. |
| Same, `--self-test` | Pass. Also runs each package's self-test and rejects eight broken combinations. |
| Each package validator on a copy with one wrong expected value | All three fail, as required |
| `python -B docs/architecture/<package>/validate.py --at-baseline` | Pass for all three |
| `python -B tests/contracts/module_boundaries.py`, `git diff --check` | Pass |
| File services tests | 29 passed |
| Cross-host tests | 98 passed, 2 skipped. The two need Windows build output. |
| Process sampling tests | 18 passed |
| Debug file identity tests from T1 | 4 passed |
| C++ in the file services and process sampling contracts | Compiles, syntax only |

The C++ in the cross-host contract is a sketch and was not compiled. The validators show that the proposed rules agree with each other. They do not show that any C++ code follows them.
