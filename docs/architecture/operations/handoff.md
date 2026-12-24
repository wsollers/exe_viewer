# WU-51A handoff: offline analysis operations

[Inventory](inventory.json) · [Contracts](contracts.md) · [Examples](examples.json) · [Validator](validate.py)

This package covers one workflow: open a local image, load symbols or continue without them, disassemble a function, decompile a batch, export the results. It changes no production code. William accepted the five [decisions](#decisions) below on 2026-12-24. The contracts themselves are still proposals, and the role reviews have not happened.

**The wider WU-51A checkpoint stays open.** Shared services, host and target separation, runtime observation, remote sessions and every operation outside this workflow still need their own artifacts.

## Baseline

| Item | Value |
|---|---|
| Revision | `3433f23cc8150dd88095479ad441ddec57d318a6`, equal to `origin/main` when work started |
| Working tree | Clean before the first file was added |
| Host | Ubuntu 24.04 container, x86-64, 4 CPUs |
| Build | New directory, preset `clang18-debug`, Clang 18.1.3 with libc++, CMake 3.28.3 |
| Difference from the preset | `PEELF_BUILD_GUI=OFF`. Lua 5.4.7 came from its GitHub source because lua.org was blocked. |

## Route coverage

22 operations: 16 workflow steps, 4 supporting and 2 presentation-only.

| Interface | Available | Partial | Missing | Presentation only | Unverified |
|---|---|---|---|---|---|
| CLI | 9 | 7 | 4 | 2 | 0 |
| GUI | 12 | 6 | 2 | 2 | 0 |
| Lua | 2 | 3 | 15 | 2 | 0 |
| TUI | 0 | 0 | 22 | 0 | 0 |

GUI routes come from reading the source. The GUI was not built or run.

## Gaps in priority order

1. **Wrong ELF debug symbols are accepted silently.** Build ID, debug-link CRC and architecture are never compared. A 32-bit debug file loaded for a 64-bit image exits 0, reports function `first` at `0x401175` instead of `0x40112A`, and prints pseudo-C for unrelated bytes. Automatic discovery does the same (OBS-06, OBS-07). **Fixed after the baseline by T1.** The inventory, contracts and examples still describe the baseline.
2. **There is no function identity that all interfaces share.** The CLI has two resolver copies and the GUI has a third rule. A duplicate exact name silently picks one function (OBS-03). An address inside a function means a new function in the CLI and the containing function in the GUI (OBS-04). Errors are text only.
3. **Batch decompilation exists only as a serial CLI loop.** It loses the position of failed items, repeats duplicates and has no cancellation, deadline, budget or provider choice (OBS-02). The GUI controller holds one job at a time. Lua and the TUI have no route.
4. **Lua cannot perform the workflow.** It has no function list, symbol loading, decompile or export binding.
5. **The GUI cannot export disassembly or pseudo-C.** Copy Line is the only output.
6. **Sessions are not safe to share between threads.** Lazy caches and symbol spans change during reads.
7. **Offline results can depend on the host.** Discovery probes `/usr/lib/debug` and recorded PDB paths without reporting failures.
8. **No function-only disassembly result exists.** Callers extract it from the dissection bundle or CFG. Neither includes instruction bytes.
9. **A failed File > Open in the GUI discards the current session.** Recent Binaries keeps it.
10. **The TUI does not exist.** It is planned, so this gap is expected.

## Traced example

Request: decompile `leaf`, a missing name, `second` and `leaf` again from a PE file, then print JSON. This is example `mixed-success-pe-batch`.

```text
peelf_viewer --headless --decompile --function leaf --function no_such_function \
  --function second --function leaf --format json \
  bin-matrix/pe-windows-x86_64-64-le-callgraph.dll
```

| Step | Code today | What happens |
|---|---|---|
| Start | [launcher.cpp](../../../apps/viewer/src/launcher.cpp) | Offers the arguments to the headless CLI before loading the GUI |
| Parse | [headless_cli.cpp](../../../frontends/cli/src/headless_cli.cpp) | Collects targets in order |
| Open | [binary_dissection.cpp](../../../libs/analysis/src/dissection/binary_dissection.cpp), `open` | Reads the file, parses the PE, builds symbols and functions |
| Symbols | [dwarf.cpp](../../../libs/symbols/src/dwarf/dwarf.cpp), `find_separate_debug_file` | Embedded or sidecar DWARF supplies types and source lines |
| Resolve | `resolve_symbol` | Finds `0x39FA61390`, nothing, `0x39FA613CE`, `0x39FA61390` |
| Decode | `discover_function_extent`, then the CFG builder | 32 and 30 byte functions. `leaf` is decoded twice. |
| Decompile | `decompile_function` with `StructuredPseudoCDecompiler` | Copies all symbols and types for each item |
| Collect | The loop in `headless_cli.cpp` | Three items in `functions`, one in `errors` |
| Output | `format_decompile_report_json` | Exit 0. The failed item's position is not recorded. |

Observed on the baseline build. The proposed result keeps four items at ordinals 0 to 3, computes `leaf` once and reports `Partial`.

## Validation

Commands run from the repository root.

| Command | Result |
|---|---|
| `python -B docs/architecture/operations/validate.py` | Pass. 22 operations and 8 examples. |
| `python -B docs/architecture/operations/validate.py --self-test` | Pass. 14 invalid samples rejected, 1 valid sample accepted. |
| `python -B tests/contracts/module_boundaries.py` | Pass, no output |
| `git diff --check` | Pass, no output |
| `git status --short` | Only `docs/architecture/operations/` |
| `ctest --test-dir <build> --output-on-failure -R "HeadlessDissectionCli\|HeadlessGraphCli\|ScriptingTest\|Decompiler\|LinearDisassembly"` | 94 selected: 92 passed, 2 skipped, 0 failed |
| The 28 tests cited in the inventory | 28 passed |
| Every `today` command in `examples.json` | 5 of 5 matched the recorded exit code, functions and errors |

Skipped by the listed command:

- `Decompiler.PdbStructuresAndRealSymbolAwareFunction` needs a PDB built with the fixture. This build has none, so the test skipped itself. It also needs Ghidra.
- `Decompiler.ViewerPdbSymbolCollisionsDoNotAbortDecompilation` needs a viewer debug build path that this configuration does not define. It also needs Ghidra.

The pattern `Decompiler` does not match the `DecompileController` tests. Those ran separately because the cancellation and stale-result claims depend on them. They are included in the 28.

## Remaining uncertainties

- GUI behavior was not observed. Confirm the 12 available routes on a machine with a display.
- Nothing was run on Windows. DIA, PDB automatic loading and Windows path behavior are unverified here.
- Ghidra, RetDec and Binary Ninja were not installed. Their behavior comes from source and tests with fake tools.
- CLI and GUI pseudo-C were not compared. The source shows different extents, graph options and debug overrides, so equality should not be assumed.
- The duplicate-name and wrong-sidecar observations used scratch files that are not in the repository. T1 and T4 must add fixtures.
- No timing, memory or scaling measurement was made.
- Concurrent use of one session was ruled out by reading the source, not by a thread sanitizer run.

## Implementation tasks

**T1 is done.** It landed on main after the baseline. Its tests are `DebugFileIdentityTest.*` and `HeadlessDissectionCli.MismatchedDebugFileStopsEveryModeWithoutOutput`.

Owners are the roles in the [migration plan](../../MODULAR_ARCHITECTURE.md#ownership-and-integration). No person has been assigned. Paths marked new do not exist yet. Every task also runs the module boundary check and its module's tests.

| Task | Owner | Reviewer | File scope | Needs | Acceptance test | Final step |
|---|---|---|---|---|---|---|
| **T1** Verify debug file identity | Images and symbols | Disassembly and indexing | `libs/symbols/{include,src}` under `discovery/` and `dwarf/`. The second debug file loader in `security_audit.cpp`. Identity tests. | D1 | Wrong architecture, CRC and build ID are each rejected for explicit and discovered ELF files. A matching file still loads. PDB and dSYM report the same mismatch status. | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| **T2** Publish operation value types and error codes | Architecture and integration | Execution runtime, Lua maintainer | New `libs/analysis/include/peelf/analysis/operations/` | D2 | A test builds every request and result without a session, GUI or Lua. Round trips through the example JSON. | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| **T3** Build frozen snapshots | Images and symbols | Execution runtime | `libs/symbols/**/index/`. New `libs/analysis/src/operations/snapshot.cpp`. | T1, T2 | Eight threads look up symbols in one new snapshot under the thread sanitizer. Results equal the serial run. | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| **T4** Replace all function resolvers | Disassembly and indexing | CLI maintainer | Resolver code in `binary_dissection.cpp`, `batch.cpp`, `decompiler_symbols.cpp`. New resolver file. | T3 | Duplicate exact names return candidates. Entry and containing rules match the contract. Only one resolver remains. | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| **T5** Return function and range disassembly | Disassembly and indexing | Decompilation and types | New files under `libs/analysis/*/operations/` | T4 | Instructions with bytes for PE, ELF and Thumb fixtures. Limits report `Partial`. | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| **T6** Decompile one frozen item | Decompilation and types | Execution runtime | New decompile operation file. `decompile_function` in `binary_dissection.cpp`. | T4 | Structured output equals today's CLI for the example functions. Status and line addresses are kept. Unsupported and unavailable stay distinct. | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| **T7** Add the serial executor, thread pool and batch collector | Execution runtime | Decompilation and types | New `libs/execution/**/scheduler/` | T2 | Fake tasks cover duplicates, failure, reversed completion, full buffers, deadline, cancellation and stale results. Bytes equal the serial run. | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| **T8** Add supervised worker processes | Execution runtime | Foundation, storage and host services | New `apps/worker/` and worker protocol files | T7, protocol review | Crash, truncated message, wrong version and wrong hash each end once with an error. No process remains. | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| **T9** Serialize and export results | Projects and reports | CLI maintainer | New operation serializers under `libs/reports/` | T2 | Existing schemas stay byte-identical. Failed or cancelled export keeps the old file. Overwrite is explicit. | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| **T10** Add the operation catalog and dispatch | Architecture and integration | CLI and Lua maintainers | New dispatch files under `libs/application/**/operations/` | T5, T6, T7, T9 | The whole workflow runs from a test with no frontend. IDs and versions match the inventory. | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| **T11** Bind the CLI | CLI maintainer | Architecture and integration | `frontends/cli/` | T10 | Existing flags, schemas and exit codes are unchanged. New options reach every contract field. | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| **T12** Bind Lua | Lua maintainer | Execution runtime | `frontends/lua/` | T10, D2 | A script completes the workflow with no GUI state. Stopping the script cancels its jobs. | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| **T13** Bind the GUI | GUI maintainer | Execution runtime | `frontends/gui/`. Remove `DecompileController` when its last caller moves. | T10 | Selection resolves before dispatch. Reload discards late results. Batch and export are reachable. | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| **T14** Create the TUI route | TUI maintainer | CLI maintainer | New `frontends/tui/` | T10 | The workflow runs by keyboard in a build without GUI dependencies. | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| **T15** Prove parity and measure scaling | Quality and performance | Architecture and integration | New parity tests and benchmark | T8, T11 to T14 | All four interfaces return the same normalized records. The benchmark plan in the contracts is recorded. | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |

### What can run in parallel

| Wave | Tasks | Boundary | Final step |
|---|---|---|---|
| 1 | T1, T2 | Symbol loading and new headers. No shared file. | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| 2 | T3, T7, T9 | Snapshot, fake-task scheduling and formatting meet only at T2's types. T3 also waits for T1. | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| 3 | T4 | Alone in the resolver files | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| 4 | T5, T6 | Separate new files. T6 alone edits `binary_dissection.cpp`. | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| 5 | T10 | Integration | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| 6 | T8, T11, T12, T13, T14 | One frontend directory each, and the worker | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| 7 | T15 | After every binding | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |

T8 can start as soon as T7 lands if a separate engineer is available.

### Files with one editor at a time

| File | Editor |
|---|---|
| Root and module `CMakeLists.txt`, `cmake/Modules.cmake`, `tests/CMakeLists.txt`, CI | Integration owner. Other tasks send the source and test names they need. |
| `tests/contracts/module_boundaries.py`, `SOURCE_MAP.tsv`, `ToDo.md` | Integration owner |
| `binary_dissection.hpp` and `binary_dissection.cpp` | T4, then T6 |
| `batch.hpp` and `batch.cpp` | T4, then T10 |
| `decompiler.hpp` | T6 |
| `debug_symbols.hpp` and `debug_symbols.cpp` | T1 |
| `headless_cli.cpp` | T11 |
| `scripting.cpp` | T12 |
| Operation headers from T2, `inventory.json`, `contracts.md`, `examples.json` | Architecture owner after review |

## Decisions

William accepted all five recommendations on 2026-12-24. They settle the direction. Each behavior change still arrives through its own reviewed task.

| ID | Question | Decision | Applied by |
|---|---|---|---|
| D1 | Should an ELF debug file that does not match stop the command? | Yes for a file named by the caller. Automatic discovery skips it. A file without an identifier still loads, and operation results mark it `unproven`. | T1, then T2 for the mark |
| D2 | Where do operation types live, and how does Lua reach dispatch? | Types live in `peelf_analysis`. The composition root gives the Lua host a dispatch interface, so Lua never links the application layer. | T2, T10, T12 |
| D3 | May scripted runs search host-wide debug directories by default? | No. Search beside the image and require an option for more. | T10, T11 |
| D4 | Does a partial batch get its own exit code? | Not for existing flags, which keep their exit codes. | T11 |
| D5 | Should an exact name with several matches fail? | Yes, with the candidates listed. Announce it as a behavior change. | T4 |

## Review questions

None of these reviews has happened. The decisions above are settled and do not need to be reopened.

**Architecture owner**

- Are the 22 proposed IDs the right size? In particular, should `symbols.verify` stay visible or be only a result field of the two load operations?
- Is `function.inspect` accepted as the ID for `--dissect`?
- Are the version and schema rules in contracts section 10 enough to protect existing output?

**Execution owner**

- Is a shared immutable snapshot plus session generation enough to prove lifetime and reject stale work?
- Does the reserved buffer share for the lowest unfinished ordinal prevent deadlock under the memory budget?
- Can every provider be cancelled and cleaned up before the job reports its end?

**CLI or Lua maintainer**

- Can every request field be supplied by flags or a Lua table without GUI state?
- Is one selector grammar practical for names, VAs, RVAs and file offsets?
- Which existing scripts do D1, D3 and D5 affect, and what should the release notes tell their owners?

## T2 implementation and next tasks

[Common value types](../../../libs/analysis/include/peelf/analysis/operations/contract.hpp) and [offline operation types](../../../libs/analysis/include/peelf/analysis/operations/offline.hpp) cover the 20 non-presentation entries. The two presentation commands stay with the interfaces. The operation types own their inputs and results. Image opening now takes the `SourceRef` supplied by storage. A snapshot reference is opaque until T3.

[Construction tests](../../../tests/unit/operation_contract_test.cpp) exercise the values, status invariants and stable error codes. The [test adapter](../../../tests/contracts/operation_examples.cpp) and [JSON fixture check](../../../tests/contracts/operation_examples.py) round-trip the projected request and result fields in the eight examples. T9 owns complete production serialization. Run the OperationContract and Architecture.OperationExamples tests with Python available at configure time.

Follow the [combined integration order](../wu-51a-integration/README.md#order-of-work). T7 can start after T2. T3 and T9 also need the storage work listed there.
