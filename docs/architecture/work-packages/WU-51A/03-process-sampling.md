# Unit 3 · Windows and Linux process sampling

**Agent assignment.** Define the read-only process observation contract for a future System Monitor, CLI, TUI, GUI, Lua and recorded playback. Demonstrate how consumers distinguish real zeroes, unavailable values, stale data and measurements from a different process that reused the same PID.

## Scope

Use a separate worktree based on current `origin/main`. The reference layout is merge `3433f23`. Record the actual SHA and status and read applicable repository instructions. Read `ToDo.md` WU-51A/C, `docs/PROCESS_RUNTIME.md`, `docs/SYSTEM_MONITOR.md` and `docs/MODULAR_ARCHITECTURE.md` §§2 and 5. Recheck historical findings against current source.

Write new files only in **`docs/architecture/process-sampling/`**. Use a private build directory. Leave production code, existing tests, CMake, CI, shared documents and other agents' work untouched. No new collectors, UI, remote transport or process control. Use synthetic data and existing repository-owned test fixtures. Do not collect unrelated process details, environment contents or credentials. The snapshot and monitor owners review this proposal. Do not push or mark the checkpoint complete.

## Investigation

1. Trace `ProcessInfo`, `ThreadInfo`, `IProcessBackend` and `IProcessSession` in `libs/runtime/include/peelf/runtime/contracts/process.hpp`. Compare Linux and Win32 implementations under `libs/runtime/src/processes/` with the snapshot and timeline consumers under `libs/runtime/src/`.
2. Trace the source and freshness of identity, CPU time, elapsed time, thread state, scheduling, resident and private memory, I/O, handles or file descriptors and socket attribution. Separate attachment-time metadata from refreshed samples. Distinguish inexpensive summary sampling from explicit detail requests. Recheck the reported stale totals and wait-state gaps.
3. Define stable process and thread instance keys, boot or capture scope, monotonic intervals, identity checks around multi-source reads, baseline invalidation and generation changes. Recorded and remote observations never consult a local PID. Unit 2 owns artifact identity and resolution.
4. Explain passive refresh under denial, exit, rapid churn and slow consumers. Keep control operations separate. Include bounded sampling, redaction, cancellation, immutable ownership and a single publisher. State how different subscribers share samples without changing target execution state.

## Deliver these files

- **`fields.tsv`** — one row per metric and host with stable metric ID, source path and symbol, native source, required rights, scope, unit, precision, refresh interval, cost class, fallback, availability reason and verification method. Explain where two similarly named native metrics are not equivalent. Keep unsupported fields explicit.
- **`sampling.md`** — propose C++23 request, observation, sample and subscription contracts. Include signedness, counter widths, CPU denominators, time units, first-sample policy, handling of counter decreases, sample age, capture gaps, coalescing and replay behavior. Give one worked two-sample calculation on each OS. Define a fast path and a bounded on-demand detail path with explicit proposed budgets.
- **`cases.json` and `validate.py`** — implement a deterministic Python standard-library replay checker with a synthetic monotonic clock. Cover first sample, measured zero, multi-core CPU, denied reads, partial memory data, counter reset, equal timestamps, exit during sampling, PID reuse, late generation, missing interval, slow subscriber and replay without local access. Include expected numeric results, units, source, validity and reason.
- **`handoff.md`** — identify independently assignable work for common sampling, Linux, Win32 and snapshot consumers. Give each a file boundary, reviewer, prerequisites, verification command and failure case. Explain how CLI, TUI, GUI and Lua consume identical records without owning collectors.

## Acceptance

Locate fixtures relative to the validator. Verify rates against explicit expected values and a declared rounding policy. Make the checker reject cross-instance deltas, denied values converted to zero and stale samples presented as current. `--self-test` must demonstrate these failures. Verify replay with a local-access stub that fails if called. Separate fixture evidence from any actual kernel measurements.

```sh
python -B docs/architecture/process-sampling/validate.py
python -B docs/architecture/process-sampling/validate.py --self-test
python -B tests/contracts/module_boundaries.py
git diff --check
git status --short
```

Configure a fresh repository-supported build with tests enabled. Build `peelf_tests` and run `ctest --test-dir <build> --output-on-failure -R "ProcessInternalsTest|ProcessSnapshotTest|ExecutionTimelineTest"`. Confirm the selection contains tests. Record exact commands, platform, passes, skips and failures. If one host is unavailable, give a reproducible native verification plan for it. Finish with artifact paths, the highest-impact discrepancy and the first implementation task ready for review.

- [ ] Before committing, [re-scan changed code](../../../CODE_GUIDELINES.md#final-review) and record the results.
