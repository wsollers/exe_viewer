# Unit 1 · Shared file services and ownership

**Agent assignment.** Complete this design and verification package for `exe_viewer`. The goal is one safe way for a parser, project, patch or report to read bytes and save output on either host. Make it possible to replace native storage with an in-memory test provider without changing the consumer.

## Scope

Use a separate worktree based on current `origin/main`. The reference layout is merge `3433f23`. Record the actual SHA and status and read applicable repository instructions. Review `ToDo.md` WU-51A/B, `docs/SHARED_SERVICES.md`, `docs/MODULAR_ARCHITECTURE.md` §2 and `docs/architecture/REPOSITORY_STRUCTURE.md`. Confirm claims against current source.

Write new files only in **`docs/architecture/file-services/`**. Use a private build directory. Leave production code, existing tests, CMake, CI, shared documents and other agents' work untouched. No forwarding headers, compatibility targets, parallel production implementations or placeholder providers. Return a proposed contract for review by the projects and editing owner. Do not push or mark the checkpoint complete.

## Investigation

1. Trace `libs/storage/include/peelf/storage/paths.hpp`, `libs/storage/include/peelf/storage/mapping/file_mapping.hpp`, the POSIX and Win32 mapping sources and `libs/storage/src/transactions/atomic_file_writer.cpp`. Check how ownership, mapping mode, cleanup and errors actually work.
2. Follow at least one dependency read, symbol-file read, project load/save, patch export and structured report save through their callers. Include `libs/projects/src/project_io.cpp`, `libs/application/src/operations/batch.cpp`, `libs/editing/src/patches/patching.cpp` and `frontends/cli/src/inspection_cli.cpp`. Search all first-party sources for remaining local path conversions, direct streams, temporary names and replacement logic. Identify justified exceptions.
3. Separate host-native paths and display text from foreign target names. Unit 2 owns target lookup. Your boundary accepts an authorized native source or opaque artifact ID. Define how to represent a path that cannot be losslessly displayed or decoded. Establish how Unicode, relative paths and symlinks interact with the caller's authority.

## Deliver these files

- **`inventory.tsv`** — one row per distinct helper or direct I/O pattern. Include source path, symbol, callers, current owner, read/write effects, platform assumptions, lifetime risk, proposed owner, migration action and test evidence. Distinguish verified defects from design improvements.
- **`contract.md`** — propose narrow C++23 interfaces for reading, mapping, temporary workspace creation and staged output. State which values own bytes, what invalidates a view, how asynchronous users retain a lease, when copying is required, and who commits. Cover cancellation, exception guarantees, checked ranges, overwrite and exclusive creation, cleanup failures and the distinction between atomic replacement and durability. Show one project consumer and one parser consumer using the same service with different policies.
- **`cases.json` and `validate.py`** — use a deterministic in-memory model and Python standard library. Include operation inputs, injected failure points and expected state after each transaction. Test a UTF-8 path, a sliced input string, an empty file, an out-of-range read, a lease surviving owner replacement, a short write, failed flush, failed replacement, a competing destination created before commit, cancellation and success. Verify destination contents, temporary object ownership and cleanup. Do not modify real user files.
- **`handoff.md`** — list the first three direct migrations in dependency order with file scope, consumer reviewer, rollback behavior and tests. Identify the exact input Unit 2 can consume, the remaining unresolved platform decisions and any measured evidence gaps.

## Acceptance

The validator must locate fixtures relative to itself. Normal mode computes outcomes and compares them with declared expectations. `--self-test` must also prove rejection of at least a lost original destination and a view used after its last lease expires. Fail on missing evidence paths. Model results establish design consistency only.

```sh
python -B docs/architecture/file-services/validate.py
python -B docs/architecture/file-services/validate.py --self-test
python -B tests/contracts/module_boundaries.py
git diff --check
git status --short
```

Configure a fresh repository-supported build with tests enabled. Build `peelf_tests` and run `ctest --test-dir <build> --output-on-failure -R "FileMapping|StoragePaths|AnalysisProject|PatchBundleTest|SecurityHeadlessCliTest"`. Verify the selection contains tests. Report exact commands, platform, passes, skips, failures and unavailable environments. Label each claim as tested, source-derived, proposed or unverified. Finish with artifact paths and the first implementation task ready for review.

- [ ] Before committing, [re-scan changed code](../../../CODE_GUIDELINES.md#final-review) and record the results.
