# WU-51A review and handoff

**Scope.** Three architectural proposals and executable examples on `main` at `a785a6e2ca725af39410fc6052df3756067043c5`. The checkout was one commit ahead of its local tracking ref. Existing untracked attachments, execution and work-package files were left alone. No changes to product targets, C++, shared tests, CI, CMake, the source map or [TODO](../../../ToDo.md). WU-51A remains open for integration review. Design budgets are proposals.

| Unit | Delivered | Demonstrated | Remaining gate |
|---|---|---|---|
| [System Monitor](../system-monitor/README.md) | Subscriptions, query semantics, 13 widgets, recording, ownership and interface routes | One synthetic source read per tick for two consumers, ranking, coverage, zero, gaps, eviction and PID reuse. Six negative checks. | Sampling field agreement, real accounting, native readings and five-interface replay |
| [Remote sessions](../remote-sessions/README.md) | Session lifecycle, [envelopes](../remote-sessions/PROTOCOL.md), permissions, packaging and four-pair acceptance matrix | 25 synthetic policy traces and 25 altered outcomes rejected | Transport and trust review, native cleanup evidence, release budgets and real cross-host tests |
| [Verification](README.md) | Hashed [fixtures](corpus.json), benchmark, comparator, scaling and parity protocol | Seven CLI cases on two hosts, five repeat samples each after an initial run. Clock tolerance and 11 negative checks. | Release corpus, isolated stages, scheduled execution, cancellation, resource instrumentation and interface parity |

## Measurement

[Windows data](windows.json) and [Linux data](linux.json) include all first and repeated timings, source and binary identity, compiler and configuration labels, OS, CPU visibility, cache conditions, provider names and normalized digests. Both hosts reported 24 logical CPUs. Both used the built-in Structured Pseudo-C provider for both decompilation queries. All first and repeated structured results agreed within each host after normalization.

| End-to-end workload | Windows median ms | Linux WSL median ms | Strict normalized cross-host equality |
|---|---:|---:|---|
| Launcher version probe | 15.747 | 3.051 | Same version string |
| ELF inspection with symbols | 55.454 | 160.721 | Different |
| PE entry graph | 21.256 | 6.804 | Equal |
| ELF main CFG | 28.576 | 6.843 | Equal |
| ELF bounded dissection | 27.117 | 7.838 | Equal |
| ELF references | 23.311 | 7.039 | Equal |
| ELF two-function decompilation | 24.269 | 6.986 | Equal |
| ELF versus PE comparison | 60.394 | 162.702 | Different |

The batch medians correspond to about 41.2 and 143.1 two-function invocations per second respectively, computed as 1,000 divided by median milliseconds. They include startup and JSON export. Different Debug builds, linkage, host capabilities and filesystem placement preclude conclusions about relative platform performance. No cache flush, sustained throughput test or speedup measurement was performed.

**Cross-host differences.** In both affected reports the normalized fields outside `capabilities` and `dependencies` matched. A separate comparison of the full reports with matching digests found changes in provider availability, usability and reasons, library resolution paths, reasons, status, missing libraries and resolved counts. Windows resolved zero dependencies and WSL resolved two. The comparison result itself matched. Require an explicit dependency root and matched provider configuration before asserting portability. Keep these differences visible to the [cross-host owner](../../SHARED_SERVICES.md#windows-and-linux-cross-host-analysis).

**Slow PE inspection.** A separate Windows probe exceeded 15 s during other work and a repeat with the suites idle exceeded a 30 s timeout. Reproduce with `peelf_viewer --headless tests/fixtures/known-win-x64.exe --summary --format json` under an external deadline. [Option handling](../../../frontends/cli/src/inspection_cli.cpp#L186) accepts the flag without selecting a reduced workload. No cause for the delay has been established. The repeated PE case times only the entry graph. The inspection owner should measure dependency resolution, parsing and reporting separately with controlled roots before using this fixture for a latency gate.

## Build and test evidence

Incremental Ninja builds in existing configured trees completed with `PEELF_WARNINGS_AS_ERRORS=ON` on both hosts. Ninja refreshed resources with no C++ recompilation needed. The full CTest runs were new. The Linux directory name predates this run. No clean rebuild, sanitizer suite, external provider certification or independent CI run is claimed.

| Host and configuration | Passed | Skipped | Failed | CTest wall time |
|---|---:|---:|---:|---:|
| Windows MSVC 19.44 x64 Debug, GUI on, static domains | 683 | 18 | 0 | 114.10 s |
| Ubuntu 24.04 WSL2 Clang 18 libc++ Debug, GUI off, shared domains | 704 | 22 | 0 | 95.83 s |

Skipped cases include environment-dependent external decompiler tests. They do not count as passes. Logs are local ignored files `out/cutover/win/tests9.log` and `out/cutover/linux-tests9.log`. The repo boundary check passed on both hosts. The separate local execution design checker passed its 21 scenarios on Windows. All three new validators and negative tests passed on Windows and WSL.

From the repository root in the configured MSVC shell and Ubuntu respectively, the build and test commands were as follows. Benchmark commands are reproduced without output redirection.

```sh
cmake --build out/cutover/win --parallel 12 -- -k 30
ctest --test-dir out/cutover/win --output-on-failure -j 6 --output-junit win9.xml
python -B docs/architecture/verification/benchmark.py --viewer out/cutover/win/apps/viewer/peelf_viewer.exe --build "MSVC 19.44 Ninja Debug x64 GUI enabled static domains"

b=/tmp/peelf-2a97d29-cutover
cmake --build "$b" --parallel 10 -- -k 24
ctest --test-dir "$b" -j 6 --output-on-failure --output-junit linux9.xml
python3 -B docs/architecture/verification/benchmark.py --viewer "$b/apps/viewer/peelf_viewer" --build "Clang 18 libc++ Ninja Debug WSL Ubuntu 24.04 headless shared domains"
```

Run the following offline checks with Python 3.11+ from the repository root. The execution checker belongs to another assignment and requires its files in the checkout.

```sh
python -B docs/architecture/system-monitor/validate.py --self-test
python -B docs/architecture/remote-sessions/validate.py --self-test
python -B docs/architecture/verification/validate.py --self-test
python -B tests/contracts/module_boundaries.py
python -B docs/architecture/execution/validate.py
git diff --check
git status --short
```

## Integration decisions in priority order

1. **Stabilize inputs.** The [parallel assignments](../../MODULAR_ARCHITECTURE.md#ownership-and-integration) own file transactions, artifact matching and observation meaning. Their briefs were available for review. Their final contracts were unavailable here. Agree on lifetime, identity, quality, redaction and deadlines before approving adapters. Keep process reads under the sampling owner and monitor projections under the query owner.
   - [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) before committing.
2. **Freeze the common operations.** The application and integration owners decide public IDs, schema, exits, launcher routes and CMake dependencies. Use the [runtime design](../../MODULAR_ARCHITECTURE.md#5-multicore-execution-contract) for shared budgets, generation checks, last-interest cancellation and ordered publication. Keep remote authority outside the worker channel.
   - [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) before committing.
3. **Prove one vertical slice.** Run a fake host through two subscribers, a recorded gap and replay into all five interfaces. Then use a fake remote session with denied inspection and disconnect. Require matching ordered observations, no native replay access and no leaked interests before adding providers.
   - [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) before committing.
4. **Measure before expansion.** Investigate the Windows timeout. Add real serial, threaded, process and mixed scheduler modes at the specified CPU tiers. Measure peak memory, cancellation, worker failure, cache state and export independently. Neither scheduler scaling nor multi-interface equivalence is demonstrated by the stock CLI. Enable native agent features only after the per-platform safety and packaging gates pass.
   - [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) before committing.
