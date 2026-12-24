# Verification plan · WU-51A

[Measured results and handoff](REPORT.md) · [Corpus](corpus.json) · [Driver](benchmark.py) · [Comparator](compare.py) · [Offline checks](validate.py)

## Reproduce the current baseline

Use Python 3.11+ with only the standard library, Git and a freshly built launcher. Run from the checkout root. Pass the actual build path and configuration. Redirect stdout to a new file outside this directory to preserve these reference runs.

```sh
cmake --build <build> --target peelf_viewer peelf_tests --parallel 8
ctest --test-dir <build> --output-on-failure -j 6
python -B docs/architecture/verification/benchmark.py --viewer <launcher> --build "<compiler, config, GUI and linkage>" --repeat 5
python -B docs/architecture/verification/validate.py --self-test
python -B docs/architecture/verification/compare.py <first-report.json> <next-report.json>
```

The benchmark reads only the reviewed argument lists and hashes in the manifest. Use trusted code and fixtures. Each workload starts one launcher for the first sample and a fresh process per repeat. It measures wall time through exit and pipe capture, including JSON export. Python comparison happens afterwards. A 60 s subprocess timeout, nonzero status, missing required evidence, unexpected comparison identity, batch reordering or normalized drift fails the run. The version probe has a 10 s timeout. It estimates launcher cost and does not isolate initialization of a specific provider. OS caches are uncontrolled. Avoid overlapping builds and tests. A Git revision labels the checkout. Independently verify the supplied executable and shared libraries were rebuilt from that tree.

[Inspection](../../../frontends/cli/src/inspection_cli.cpp) includes image reading, symbols, capabilities and dependency resolution even with `--summary`. [Headless CLI](../../../frontends/cli/src/headless_cli.cpp) and [batch operations](../../../libs/application/src/operations/batch.cpp) expose other workloads. Nothing in this driver selects a thread count or launches a simulated scheduler. The JSON exports are measured end to end. No isolated parser, symbol-index, serializer or renderer timing is implied.

| Fixture or generator | Format, symbol evidence and role |
|---|---|
| [hello.elf](../../../tests/fixtures/hello.elf) | x86-64 little-endian ELF PIE, unstripped. Inspect, list symbols, resolve main, produce CFG, bounded disassembly and xrefs, then decompile main and _start in request order. |
| [known-win-x64.exe](../../../tests/fixtures/known-win-x64.exe) | x64 PE32+, export and CodeView reference. Entry graph with no supplied PDB. |
| [known-win-x86.exe](../../../tests/fixtures/known-win-x86.exe) | x86 PE32, CodeView reference. Comparison peer with no supplied PDB. Cross-format smoke test only. |
| [Fixture inventory](../../../tests/fixtures/README.md) | Future lanes include ARM, big-endian MIPS and RISC-V with minimal symbols. Test unsupported analysis explicitly. |
| [Golden Mach-O builder](../../../tests/integration/golden_summary_and_debug_test.cpp) | Future thin x86-64, ARM64 and universal containers. Select a slice explicitly. Verify symbol availability after generation. |
| [Debug fixture](../../../tests/fixtures/callgraph_debug_fixture.cpp) | Future matched PDB/DWARF, stripped, stale sidecar and duplicate function names. Record exact compiler, language, optimization, build identity and sidecar digest per variant. |

## Equivalence rules

Compare raw structured reports with `compare.py`. The comparator parses a fresh object, rejects duplicate keys and invalid numbers, orders object keys and replaces only validated capture clock values under `provenance` and `executable_settings.declared_in_file.stamp`. Missing timestamps, addresses, array order, diagnostics, provider, coverage, evidence and target identity remain significant. Exit zero means equal, nonzero means drift or invalid input. [Offline checks](validate.py) exercise mutations and stored hash consistency. They cannot regenerate the reports from digests.

Compare the same image, target, roots, provider build, configuration, requested ordinal sequence and generation. For inspection and comparison also hash capabilities, dependencies and all remaining fields separately. Report full drift even when attributable to the host. Require identical remaining fields for this pair. Review the two host sections field by field before accepting new baselines. Require full equality with identical environments. Never remove a new field to make a run pass.

For WU-51C freeze a library reference operation sequence from the [operation inventory assignment](../WU-51A-AGENT-BRIEF.md). The library returns the owned record. CLI exports it, Lua returns it through the binding, GUI and TUI emit it before rendering. Supply explicit options including source, symbols, roots, provider and output, with no implicit selected tab. Compare intermediate records and final JSON, ordinal, error class, cancellation and effects. Check a headless installation without window dependencies. UI keyboard navigation, truncation and presentation need separate interaction tests. Unsupported operations yield explicit unavailable records.

## Scaling experiment after runtime integration

Follow the [execution contract](../../MODULAR_ARCHITECTURE.md#5-multicore-execution-contract). Use fixed, hashed batches with equal work and ordinal order. Include repeated selectors, invalid selectors, identity changes and one expensive tail. Keep external providers in separate lanes. Time open, symbol and reference indexing, disassembly by function, CFG and whole graph, decompilation, like-for-like comparison and export separately and end to end.

| Mode | Admission rule |
|---|---|
| Serial reference | One local slot and zero workers. Establish records before measuring. |
| Threaded | N local slots, no managed processes. |
| Multiprocess | N single-slot supervised workers for eligible frozen reads. Include startup and IPC, then measure warm reuse separately. |
| Mixed | Split N slots between local work and managed workers. At eight slots try four local plus two two-slot workers. Skip impossible splits. |

Sweep unique feasible N in 1, 2, 4, 8 and the effective CPU limit after affinity, quota and operator limits. For each tier record actual admission, memory ceiling, queues, worker count, provider threads and reason for any downgrade. Reserve immutable input once, every output and outstanding record separately, plus provider scratch, child overhead and pinned history. Include external children and avoid nested oversubscription. Keep the serial result as the reference at every tier.

1. Record host CPU model, RAM, OS, compiler, revision, build flags, linked dependencies, provider versions, storage location, clocks and cache procedure. Use release builds on a quiet runner. Rotate tier order, repeat three independent runs and collect at least 30 steady samples per cell. Separate empty application cache, primed cache and verified cold OS cache. Mark uncontrolled states.
2. Measure first usable result, end-to-end median and nearest-rank p95, completed functions/s, bytes/s, CPU time, scheduler wait, IPC bytes, startup, retries and cache hits. Record aggregate process-tree peak private bytes and working set with collection method and sampling period. Avoid summing per-process peaks from different times. Report speedup versus one slot and efficiency per admitted slot.
3. Inject cancellation before dispatch, mid-task and before publication. Time acknowledgment and quiescence separately. Cancel one subscriber then the last. Simulate a failed launch, worker exit mid-result, late generation and stalled consumer. Verify capacity reclamation, no partial publication, exact ordinal delivery and no replay of effects. Confirm old output survives export failures.
4. Fail on semantic drift, unbounded queues, unsupported silent fallback or leaked resources. Proposed investigation trigger for comparable release cells is a median or peak increase over 10% or p95 increase over 15% reproduced in two of three runs. Defer performance gating until variance is known. Investigate slowdowns before enabling a higher default. The [product targets](../../CAPABILITY_AUDIT.md) include 25 MiB first summary within 1 s warm and 3 s cold, 100,000-function navigation at p95 within 100 ms and cancellation acknowledgment within 100 ms with local quiescence within 2 s. These tiny Debug runs cannot establish any of those targets.

## Assignments after contract review

| Editor and exclusive proposed area | Dependency and acceptance | Reviewer | Final step |
|---|---|---|---|
| Corpus owner, `tests/fixtures/verification/` | File service and symbol matching approved. Generate license-cleared variants with digests and explicit missing data. | Image and symbol providers | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| Benchmark owner, `tests/performance/` | Runtime counters and frozen operation catalog. Run scaling cells and publish resource traces with reasons for skips. | Execution owner | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| Interface verification owner, `tests/integration/parity/` | Typed results and frontend adapters. Compare all five outputs including negative cases and headless installation. | Frontend owners | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| Integration owner, shared build and CI | Stable release runner and reviewed variance. Separate correctness gates from performance trends. Preserve raw artifacts and require review for changed baselines. | Maintainer | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
