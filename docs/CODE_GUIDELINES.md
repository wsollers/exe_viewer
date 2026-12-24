# Expected code guidelines

Every task, feature, fix, refactor and work package ends with a fresh review of
the changed code **before each commit**. The author runs it even when a consumer
reviewer or a later milestone audit is scheduled. Repeat it for integration
changes, including conflict resolutions.

## Final review

1. **Identify the exact change.** Run `git status --short`, inspect `git diff` and
   read new files. Stage only the intended paths. Run `git diff --cached --check`
   and read `git diff --cached`, including deletions, tests and build wiring.
   Follow changed contracts into callers, implementations and failure paths.
   At package completion, also inspect the cumulative diff from its starting
   revision so earlier commits and interactions between tasks are covered.
2. **Review by hand.** Apply the [C++23 checklist](#c23-checklist) below to each
   changed source, header and test. Check the actual behavior against the item's
   acceptance criteria. For each finding, note the location, consequence and fix.
3. **Verify the result.** Run the [applicable checks](#verification) on the same
   content. If unstaged changes could affect results, use a clean checkout of
   the proposed tree. Inspect failures, skipped tests and missing coverage.
4. **Fix and repeat.** Correct defects and add regression tests. Restage, reread
   the final diff and rerun affected checks after the last edit. A previous
   scan, a clean linter run or a future WU-52 audit cannot close this step.
   Leave the item open while required checks or findings remain unresolved.
5. **Record evidence** in the handoff, review notes or commit message. Identify
   the task and files, platform and tools, commands and results, findings and
   fixes, and any skips or remaining risks. Check off the review only after
   verifying the final changes.

## C++23 checklist

Use the C++23 language and library as supported by the project's toolchains.
Apply the C++ Core Guidelines and the relevant advice from Scott Meyers'
*Effective C++* and *Effective Modern C++* in that context. Prefer the simplest
correct implementation that preserves the public contract.

- **Interfaces and types.** Check initialization, invariants, explicit conversions,
  const correctness and meaningful return values. Prefer standard algorithms and
  value types. Follow the repository's naming and module ownership conventions.
- **Ownership and lifetime.** Use RAII for memory, handles, locks and temporary
  files. Prefer the rule of zero. Check copy and move semantics, moved-from
  objects, destructor safety and justified `noexcept`. Trace the owner of every
  borrowed span, view, iterator and asynchronous capture through its last use.
- **Bounds and portability.** Check offset and size arithmetic before access or
  allocation. Review narrowing, signedness, alignment, byte order, input limits,
  native paths and differences between Windows and Linux.
- **Errors and state.** Propagate typed failures using the project's `Result<T>`
  convention. Contain exceptions at API and worker boundaries. Verify cleanup,
  rollback and preservation of existing data on partial failure or cancellation.
- **Concurrency and cost.** Check shared state, lock order, callbacks, shutdown,
  cancellation and stale results. Bound queues, allocations and total work.
  Measure performance-sensitive changes against equivalent output.
- **Maintainability and tests.** Remove obsolete paths and duplication. Check
  compatibility and cover success, boundary, malformed input and failure cases
  appropriate to the change.

## Verification

For C++ changes, check touched code against [clang-format](../.clang-format)
and [clang-tidy](../.clang-tidy). Include translation units consuming changed
headers. Build with warnings as errors, run focused regressions and pass the
full CTest suite required by [the development plan](../ToDo.md). Run relevant
sanitizer, fuzz, platform and integration checks. Keep the existing
[CI gates](../.github/workflows/ci.yml) and package-specific tests in force.

For example, from the repository root on Linux with the Clang 18 toolchain,
run the following after checking formatting with
`clang-format-18 --dry-run --Werror` on the changed C++ files.

```sh
cmake --preset clang18-debug -DPEELF_WARNINGS_AS_ERRORS=ON -DPEELF_BUILD_TESTS=ON
cmake --build --preset clang18-debug --parallel
run-clang-tidy-18 -p out/build/clang18-debug -quiet libs frontends apps/viewer tests
ctest --test-dir out/build/clang18-debug --output-on-failure --no-tests=error
```

For scripts, fixtures, build files and documentation, review the changed logic,
paths, examples, links and claims. Run the relevant validators and exercise
failure cases. If no C++ code or build inputs changed, record that the C++ checks
do not apply and report the checks actually run.

## Adding work

Copy this last step into each new item, including independently assigned
subtasks. Adjust the relative path from the document containing the item.
For a table, use the same link in a final step column. When reopening completed
work, start with an unchecked review step.

```md
- [ ] Before committing, [re-scan changed code](docs/CODE_GUIDELINES.md#final-review) and record the results.
```
