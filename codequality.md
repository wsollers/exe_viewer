# PE / ELF Explorer code quality

**Overall assessment — 7/10 at `2a97d29` (23 December 2026).**

The project has a sound architecture, broad test coverage and a strong foundation in modern C++23. I recommend continuing development on the existing architecture. The main obstacle to production readiness is that callers sometimes lose guarantees established by individual components. The Windows build failures and reproduced data-loss cases warrant holding the release at this revision.

This assessment applies to the audited revision, before subsequent fixes. The scores reflect engineering judgment informed by the C++ Core Guidelines, *Effective C++* and *Effective Modern C++*. They are qualitative estimates. The overall score gives extra weight to correctness and reliability.

## Quality by area

| Area | Rating | Assessment |
|---|---:|---|
| Architecture and modularity | 8/10 | Core parsing, models, analysis providers and presentation have distinct responsibilities. |
| Modern C++23 usage | 8.5/10 | Purposeful use of `std::expected`, ranges, spans, smart pointers and `std::jthread`. |
| Ownership and RAII | 7.5/10 | Scoped resource management has improved. Some native resources and process pauses still have ambiguous ownership during failure. |
| Arithmetic and bounds safety | 7/10 | Checked arithmetic is widely available. Some debug-data calculations and aggregate parser work limits remain inconsistent. |
| Exception safety | 6.5/10 | Some transactions can leave partial changes, and exceptions can still escape worker threads. |
| Concurrency | 6/10 | Background analysis uses appropriate primitives, but shared live-session state and dump buffers need stronger synchronization. |
| Portability | 6.5/10 | Broad format and platform support is weakened by Windows path conversions and differences between debug-symbol providers. |
| Testing | 8/10 | Strong functional and regression coverage. Concurrent operations, failed I/O and allocation failures need more coverage. |
| Maintainability | 6.5/10 | Large implementation files and repeated logic make it harder to keep behavior consistent across the GUI and CLI. |
| Documentation | 7/10 | Extensive guides and architecture notes. Some claims about release status, validation and user-facing behavior exceed what the audit verified. |

## What works well

`IBinaryImage` and `IProcessSession` give multiple formats and operating systems common interfaces. Analysis providers can evolve independently of the GUI. That separation also makes it practical to test much of the application without a rendering environment.

Changes since the original audit improved live-diff bounds checks, temporary-file patch saves, deferred UI actions, subprocess deadlines and native resource cleanup. The shared atomic writer now preserves an existing security report if replacement fails. These fixes provide patterns that other subsystems can reuse.

## Where guarantees break down

The highest-value improvements are at the points where one subsystem hands control or data to another.

| Boundary | Evidence at the audited revision | Required behavior |
|---|---|---|
| Export and filesystem | SVG export succeeded while deleting a pre-existing `.svg.dot` file. | Create and clean up only owned temporary files. Publish the final output atomically. |
| UI and model | Opening a readable one-byte file failed and cleared the active model and its staged edit. | Validate the replacement before releasing the current session. |
| Project writer and reader | A project with 100,000 symbols round-tripped. The writer encoded 100,001 symbols, but the reader rejected the result at under 3 MB. | Share validation limits and preserve the previous project if the new state cannot be saved reliably. |
| Workers and sessions | Source review found concurrent access to suspension tracking and a shared ELF dump scratch buffer. | Define who may mutate session state and isolate or synchronize concurrent reads. |
| Windows paths and debug providers | Dependency mapping passes locale-encoded paths to a UTF-8 API. DIA and native PDB loading expose different variable information. | Preserve native paths at OS boundaries and test equivalent behavior across providers. |

## Validation and release readiness

The subsequent [Linux and Windows process audit](docs/PROCESS_RUNTIME.md) adds focused self-process checks. Fresh readings agreed with native counters in the cases tested. Reusing the session left the summary stale. Windows also reported a waiting thread as running and missed an 8 MiB resident range. Require repeated-sample and sparse-region tests alongside the existing release gates.

The [repository requirements](ToDo.md) make the full test suite and warnings-as-errors mandatory. The audited revision failed both gates on Windows.

| Fresh check | Result |
|---|---|
| MSVC 2022 Debug, GUI enabled, warnings-as-errors enabled | Build failed on shadowed declarations in `security_audit.cpp`. |
| Separate diagnostic build with warnings-as-errors disabled | Built successfully. Also exposed `getenv` warnings in `headless_cli.cpp`. |
| Full diagnostic CTest run | 627 passed, 18 skipped and 2 failed out of 647 registered tests. Both failures involved headless dissection. |
| Targeted clang-tidy 19.1.5 | Six translation units completed with no first-party diagnostics displayed under the configured filters. |
| Release identity | The commit tagged `v1.1.0` produced a launcher reporting `1.0.0`. |

The audit did not include a fresh Linux or macOS build, Windows Release build, full Clang gate, interactive GPU validation, sanitizer campaign or sustained fuzzing. The concurrency findings came from source review. The file-loss and project-limit cases were reproduced with isolated probes.

## Progress and priorities

| Revision or scenario | Estimated quality |
|---|---:|
| Original audit at `48b5dcf` | 5.5–6/10 |
| Follow-up at `c3aaf39` | 7/10 |
| Audited revision `2a97d29` | 7/10 |
| Potential after verified remediation | 8–8.5/10 |

The project added substantial functionality while resolving earlier defects. New integration problems kept the overall rating level. The final row is a projection that depends on verification.

1. Restore the default build, resolve the two dissection failures and reconcile the release version.
   - [Re-scan changed code](docs/CODE_GUIDELINES.md#final-review) before committing.
2. Protect user work during open, save, recovery and export. Add regression tests that verify existing data survives failure.
   - [Re-scan changed code](docs/CODE_GUIDELINES.md#final-review) before committing.
3. Define synchronization and pause ownership for shared sessions. Cover concurrent reads, failed resume and worker exceptions.
   - [Re-scan changed code](docs/CODE_GUIDELINES.md#final-review) before committing.
4. Consolidate path handling, debug metadata conversion and parser budgets. Verify the fixes across supported toolchains before reassessing quality.
   - [Re-scan changed code](docs/CODE_GUIDELINES.md#final-review) before committing.

The detailed audit and validation logs are local artifacts under `out/review-validation/2a97d29-audit/`. The main report is `CPP23-AUDIT.md`. These generated files may be absent from a fresh checkout.
