# WU-51A agent assignment — Offline analysis operations

## Mission

Work in the `exe_viewer` repository. Produce a source-backed inventory and proposed contracts for one workflow that must eventually work through the CLI, GUI, Lua and TUI.

**Open a local image → load symbols or continue without them → disassemble a function → decompile a batch → export results.**

The deliverable should let separate engineers implement operation dispatch, scheduling and frontend bindings without independently deciding how to identify a function, own input data, order results or report a partial failure.

## Starting point

1. Start from current `origin/main` in an isolated worktree. The reference merge is `3433f23cc8150dd88095479ad441ddec57d318a6`. Record the actual SHA and working tree status. Preserve other contributors' work. Read applicable repository instructions.
2. Read `ToDo.md` WU-51A through WU-51C, `docs/MODULAR_ARCHITECTURE.md` sections 2–5, `docs/architecture/REPOSITORY_STRUCTURE.md` and the cross-host requirements in `docs/SHARED_SERVICES.md`.
3. Trace working code and tests. Treat roadmap language as intent. Label each claim about existing behavior as observed in a test run, established from source or unverified.

## Ownership

You own new files under `docs/architecture/operations/` only. Keep the assignment self-contained there. Leave production code, current tests, shared CMake files, CI, the historical source map and the TODO untouched. Do not add shims, placeholder providers, a second runtime registry or a scheduler. The integration owner will review the proposed contracts before implementation.

The architecture owner reviews operation IDs and compatibility. The execution owner reviews lifetime, cancellation and deterministic publication. A CLI or Lua maintainer reviews whether every input can be supplied without GUI state. Record review questions and their intended owners, without claiming approvals.

## Work

### 1. Trace the workflow

Start with the following files and follow real calls in both directions.

| Area | Starting points |
|---|---|
| Launcher and CLI | `apps/viewer/src/launcher.cpp`, `frontends/cli/src/{headless_cli,inspection_cli}.cpp` |
| GUI | `frontends/gui/src/workspace/{command_palette,context_actions,ui_app_menus_docking,ui_decompile}.cpp` and the relevant panels |
| Lua | Registration and binding functions in `frontends/lua/src/scripting.cpp` |
| Application | `libs/application/src/operations/{batch,disassembly_session}.cpp`, `libs/application/src/sessions/` |
| Providers and jobs | `libs/images/`, `libs/symbols/`, `libs/analysis/src/{disassembly,dissection,decompile}/`, `libs/execution/src/jobs/decompile_controller.cpp`, `libs/reports/` |
| Evidence | `tests/system/headless_dissection_test.cpp`, `tests/contracts/decompiler_contract_test.cpp`, `tests/integration/linear_disassembly_test.cpp`, `tests/unit/{scripting,call_graph,decompiler}_test.cpp` |

Include slice selection, symbol identity and mismatch handling, address conversion, function selection, provider choice, cancellation, result retrieval and export. Account for aliases and menu shortcuts. Separate presentation-only actions. An operation that exists only in a library is a gap in each frontend that cannot invoke it. Do not infer batch decompilation support from single-function commands or graph batching.

### 2. Deliver five artifacts

| File | Required content |
|---|---|
| `inventory.json` | One record per distinct operation. Give it a proposed stable ID, version, owner, actual provider, side effects, prerequisites, relevant source paths and symbols, test references and a route for each of CLI, GUI, Lua and TUI. For every route use `available`, `partial`, `missing`, `presentation-only` or `unverified`. Cite the actual flag, binding or action when present. Explain partial and missing routes. |
| `contracts.md` | Define typed requests and results using existing C++23 types where appropriate. Specify revision and snapshot ownership, address spaces, bounds, target versus host, provider selection, capabilities, evidence, ordering, errors, compatibility, cancellation and cleanup. Separate today's implementation from proposals. Identify the sole publisher of session, cache and file changes. |
| `examples.json` | Provide fixture-backed request and expected-outcome examples for a symbolized function, a stripped image, a mismatched symbol file, an unsupported provider, a mixed-success batch, cancellation and a result arriving after reload. Mark examples that cannot run today as proposed. Include at least one PE and one ELF input. |
| `validate.py` | A Python standard-library checker that fails on duplicate IDs, unknown statuses, missing interface entries, broken repository paths, unrecognized operation references in examples and available routes without evidence. Resolve paths relative to the repository root. Add a self-test mode with deliberately invalid in-memory examples. |
| `handoff.md` | Summarize the gaps in priority order. Include one traced end-to-end example, exact validation commands and results, remaining uncertainties, and a sequence of independently assignable implementation tasks. Give each task its owner, reviewer, file scope, prerequisites and acceptance test. Identify shared files that need a single editor. |

### 3. Make concurrency decisions explicit

For each stage, identify which inputs can be frozen and shared, which work must remain ordered and which tasks can run on threads or in separate processes. Define one total CPU and memory budget, bounded admission and result buffering, deadline and cancellation behavior, and the rule for rejecting stale results. Never pass process-local pointers, mutable session state or borrowed spans across a worker boundary.

Work through a concrete batch with duplicate function requests, one provider failure and out-of-order completion. Show deterministic output by request ordinal and explain which work can safely be deduplicated or retried. Include a serial reference and a benchmark plan for 1, 2, 4, 8 and the available CPU limit where feasible. Distinguish planned measurements from actual timings.

## Acceptance

Run from the repository root.

```text
python -B docs/architecture/operations/validate.py
python -B docs/architecture/operations/validate.py --self-test
python -B tests/contracts/module_boundaries.py
git diff --check
git status --short
```

Use a fresh repository-supported build for any behavioral claims. With an appropriate build directory, run `ctest --test-dir <build> --output-on-failure -R "HeadlessDissectionCli|HeadlessGraphCli|ScriptingTest|Decompiler|LinearDisassembly"`. Record the configuration, counts, skips and failures. If a toolchain or provider is unavailable, record the limitation and complete the source-based work. Do not present a prior build's results as current.

Finish with links to the five artifacts, per-interface coverage counts, the three highest-priority gaps and the first implementation task that can start after review. State which questions still require a decision. Leave the wider WU-51A checkpoint open.

- [ ] Before committing, [re-scan changed code](../CODE_GUIDELINES.md#final-review) and record the results.
