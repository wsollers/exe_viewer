# WU-51A handoff: file services

[Contract](contract.md) · [Inventory](inventory.tsv) · [Scenarios](cases.json) · [Validator](validate.py)

## Implementation status

M1 through M4 are implemented. The original observations and work packages follow this section. The inventory links to current code and tests. Its findings describe the design baseline.

| Area | Implementation |
|---|---|
| M1 | [Owned reads](../../../libs/storage/src/bytes.cpp), [source authority](../../../libs/storage/include/peelf/storage/source.hpp), [regressions](../../../tests/unit/storage_test.cpp). Projects, patches, analysis, dependencies, symbols, dumps and sessions use bounded reads. The editor and jobs share immutable input. |
| M2 | [Staged publication](../../../libs/storage/src/output.cpp). Tests inject partial writes, failed flushes, failed publication and failed cleanup. A script prepares its project before publishing the binary. Self-overwrite records the new hash and clears applied patches. |
| M3 | [Workspace ownership](../../../libs/storage/src/workspace.cpp). Graphviz, decompiler tools, signature verification and patch spills use private directories. The graph renderer returns an owned result. Its caller publishes or streams it. |
| M4 | [Paths and labels](../../../libs/storage/src/paths.cpp). Windows takes wide arguments. Projects store portable relative paths. A non-exact primary path in inspection JSON gets a separate record with host flavor and hex bytes. |

**Defaults and limits.** Replacement preserves existing destination links and updates their targets. A dangling link fails. Exclusive creation never follows a taken leaf. Images default to 2 GiB and text to 64 MiB. Consumers can specify tighter limits. Projects, recovery and patched binaries request durable publication. Reports request visibility. Linux flushes the parent for durable requests. Windows requests write-through and reports visible durability with an unsupported folder sync. The `Result<void>` overload reports publication success. Use the receipt overload for durability and cleanup details.

**Integration boundaries.** [The cross-host catalog](../cross-host/handoff.md#implementation) lists approved directories and opens artifact IDs without path fallback. Captured memory stays with runtime sessions. Linux restricted reads fail closed if the kernel cannot enforce containment. Restricted sources cannot be write destinations. The local convenience entry point resolves a relative path at call time. Use an explicit base for deferred work. Two independent renames cannot make a two-file export atomic. Project version checks, worker transport and recording formats remain separate work.

~~~sh
ctest --test-dir <build> --output-on-failure -R "Storage|AnalysisProject|PagedBinaryImage|PatchBundle|HeadlessGraph|CallGraph|Decompiler|Scripting|Operation"
python -B docs/architecture/file-services/validate.py --at-baseline --self-test
python -B docs/architecture/wu-51a-integration/validate.py --self-test
python -B tests/contracts/module_boundaries.py
~~~

## Migration validation

These checks used the working tree based on `e453e406`. Both Debug builds treated compiler warnings as errors.

| Host | Passed | Skipped | Failed | [Workload outputs](../verification/corpus.json) matching the saved normalized hashes |
|---|---:|---:|---:|---:|
| Windows, MSVC 19.44, GUI enabled | 715 | 18 | 0 | 7 of 7 |
| Ubuntu 24.04 on WSL2, Clang 18 with libc++, GUI disabled | 736 | 22 | 0 | 7 of 7 |

The skips include platform-specific fixtures and optional tool integrations. All eight architecture validators and their negative checks passed, as did the module boundary check. Targeted Windows clang-tidy covered the four storage implementation files, batch operations and patch editing. This run did not include sanitizers.

The Windows CLI opened a Unicode filename containing a supplementary character and saved a Unicode report. On Linux, the CLI preserved the bytes of a non-UTF-8 filename in JSON, refused a directory and a FIFO, and left the previous report intact with no staging residue under a four-byte `RLIMIT_FSIZE`.

**Large-file cost.** A local Linux Debug probe compared the previous `FileMapping` from `e453e406` with `load_file` on a sparse 128 MiB ELF fixture. Each of three pairs ran the mapping first, then the owned read, in separate processes. Median open time was 0.02 ms for mapping and 95.64 ms for the owned read. Including a read of one byte per 4 KiB page, the medians were 1.21 ms and 96.33 ms. Peak RSS was about 131 MiB for each after touching every page. The owned read uses private memory up front and keeps the bytes stable after file replacement or truncation. Prefer bounded range reads for consumers that need only part of an image. This synthetic probe measures the storage calls, excluding parsing and hashing. Cache state and read order affect the timings.

## Original design record

**Baseline.** `3b22896fad26388b338c9b7d41610468ba1bcc16`. The work started at `b5c61ff`. The coordinator moved line references and reran the tests after the debug file identity check landed. The observations below were made at `b5c61ff`. The reference layout `3433f23` is an ancestor.

**Labels.** *Tested* was run on Linux at the baseline. *Source-derived* was read, not run. *Proposed* is new design. *Unverified* is a likely statement that nobody checked.

## Findings in priority order

| # | Finding | Status | Fixed by |
|---|---|---|---|
| 1 | **A failed graph export destroys the user's previous file.** [`render_graph_with_graphviz`](../../../libs/reports/src/graphs/call_graph_dot.cpp#L296) lets Graphviz write straight to the destination. `sidecar_dot` also overwrites and deletes an unrelated `<output>.dot`, even when the export succeeds. | tested, OBS-01 | M3 |
| 2 | **A folder given as input aborts the viewer** with exit code 134, and a named pipe blocks it forever. Six library functions let `std::bad_alloc` escape. | tested, OBS-02 | M1 |
| 3 | **A core dump read returned host bytes or zeros** for a page that was never captured. | tested at baseline, OBS-10 | R1 now limits reads to captured bytes. See [the regression tests](../../../tests/integration/crash_dump_test.cpp). |
| 4 | **Saving a script result over its own input makes the project unusable.** The project keeps the old hash and no patches. | tested, OBS-13 | Application owner |
| 5 | **Editing mixes two versions of a file** if another program replaces it after opening. The save reports success. | tested, OBS-12 | M1 |
| 6 | **A failed save empties the recent files list.** | tested, OBS-04 | M2 |
| 7 | **Saving through a link** leaves the linked file unchanged and replaces the link. | tested, OBS-03 | M2 |
| 8 | **Windows paths pass through the active code page** at several points, including [`project.source`](../../../libs/application/src/operations/batch.cpp#L169) and [`argv`](../../../apps/viewer/src/launcher.cpp#L18). | unverified, needs Windows | M4 |

## First three migrations

Each task changes every caller and deletes what it replaces in the same change. No old name stays as a wrapper. M2 and M3 can start only after the error, path source and test provider types from M1 are merged. Inventory rows give the exact lines.

### M1 · Owned, bounded reads

Implemented. The original acceptance criteria follow.

| | |
|---|---|
| Adds | `ArtifactId` in `libs/foundation`. `StorageError`, `ByteLease`, `NativeSource`, `IByteReader` and the native readers in `libs/storage`. An in-memory reader for tests in `tests/`. |
| Changes | `libs/images/src/dependencies/dependency_tree.cpp`, `libs/projects/src/project_io.cpp` and `project.cpp`, `libs/editing/src/patches/patch_bundle.cpp` and `patching.cpp`, `libs/execution/src/jobs/async_binary_diff.cpp`. In `libs/analysis/src`: `binary_dissection.cpp`, `security_audit.cpp`, `signatures.cpp`, `binary_diff.cpp`, `ghidra_decompiler.cpp`. In `libs/application/src`: `batch.cpp`, `binary_model.cpp`. Their headers and callers in `frontends/` and `apps/viewer`, which creates the native reader. |
| Rows | RD-01 to RD-08, RD-10, RD-11, RD-28, RD-29, ED-01, ST-04 to ST-08 |
| Deletes | `libs/storage/{include/peelf/storage,src}/mapping/`, the unused mapping include in the GUI's `application.cpp`, and `tests/unit/file_mapping_test.cpp` after moving its path, move and missing-file checks to the new reader |
| Consumer reviewers | Projects and editing owner. Images owner for the dependency tree. |
| Rollback | Reads change no files or formats, so reverting the commit is enough. At run time a failed open leaves the current session and its lease as they were. |
| Tests | Write these first and see them fail: folder and pipe as input for each function in OBS-02, and a source replaced between open and save (OBS-12). Then empty file, limit, range, cancelled read, lease used by a job after the session reopened, and denied against missing file. Existing: `DependencyTreeTest`, `AnalysisProject`, `PatchBundleTest`, `PagedBinaryImage`, `SecurityHeadlessCliTest`. |
| Check before merge | Peak memory and open time for a large image, against the baseline |
| Final step | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) before committing. |

### M2 · Staged output

| | |
|---|---|
| Adds | `IOutputStore`, `StagedOutput`, `PreparedOutput` and `save_file` in `libs/storage`, with failure injection in the test store |
| Changes | `write_analysis_file`, `patch_bundle.cpp`, `PagedBinaryImage::save_as`, `recent_binaries.hpp`, `batch.cpp`, `inspection_cli.cpp`, `headless_cli.cpp` and their callers |
| Rows | WR-01, WR-02, WR-06 to WR-10, ED-02, ST-09 to ST-14 |
| Deletes | `AtomicFileWriter`, `write_bytes_atomically`, `write_text_atomically`. `ExclusiveTempFile` moves out of the same header in M3. |
| Consumer reviewers | Projects and editing owner. CLI owner. |
| Rollback | The old destination stays until the commit step. A failure at any earlier step removes the temporary file. File formats do not change, so reverting the commit is enough. |
| Tests | Every output case in `cases.json` as a C++ test against the in-memory store. Against real files: symbolic link, long file name, full disk (`RLIMIT_FSIZE`), competing file with `create_new`. Existing: `AnalysisProject.AtomicFileSaveAndReadRoundTrip`, `PagedBinaryImage.RefusesToOverwriteExistingOutputByDefault`, `RecentBinaries.PersistsUtf8PathsAndSeedsOnlyEmptyHistory`. |
| Needs first | Decision F2. F1 is accepted. |
| Final step | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) before committing. |

### M3 · Private workspace

| | |
|---|---|
| Adds | `TempWorkspace`, `ScratchFile`, `IWorkspaceFactory` and `ICleanupLog` in `libs/storage`. Leave out `ScratchFile::seal`. |
| Changes | `call_graph_dot.cpp`, `batch.cpp`, `ui_app_graph.cpp`, `decompiler.cpp`, `structured_decompiler.cpp`, `ghidra_decompiler.cpp`, `patching.cpp`, and the Windows signature check in `security_audit.cpp` |
| Rows | WR-03 to WR-05, RD-09, WS-01 to WS-06, ED-03, ED-04, ST-15 |
| Deletes | Five private workspace guards, `ExclusiveTempFile`, `PatchSpillWorkspace`, three duplicate rules for the temporary folder |
| Consumer reviewers | Reports owner, decompilation owner, projects and editing owner |
| Rollback | A failed or stopped tool leaves the destination untouched. Reverting the commit brings back finding 1, so revert only for a worse fault. |
| Tests | Write first and see them fail: a stub tool that writes partial output and fails, and an existing `<output>.dot`. Then stop during the tool, output over the limit, removal failure reported. Existing: `HeadlessGraphCli.RendersWithRunnerCleansSidecarAndFailsClearlyWhenDotMissing`. |
| Needs first | M1 and M2 |
| Final step | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) before committing. |

M4, the checked text boundary, follows when a Windows host can run it. It covers all TX rows assigned to M4 and ST-01 to ST-03. The remaining bounded readers move to `IByteReader` one owner at a time after M1. [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) before committing M4.

## Needs from other units

| Unit | Need |
|---|---|
| 2, cross-host | The rule that turns a recorded name into an `ArtifactId`. Storage never sees the name. |
| 2, cross-host | The decision when bytes from a matching file may supplement a hole, and the evidence attached to them |
| 2, cross-host | Task R1, which stops core dump reads from inventing bytes. A reader over captures depends on it. |
| 3, process sampling | Limits for reading and writing a recording, so that the caller can state a `ReadPolicy` |
| Operations | Agreement that `AtomicFileWriter` in its export section becomes `IOutputStore` after M2 |
| Execution | The transport for large inputs to a worker. It decides whether `ScratchFile::seal` is worth building. |

## Provided to other units

**Exact input Unit 2 can use now**, before any of this is built:

- `ArtifactId`: an opaque string `artifact:<label>`, compared for equality only. It is stable within one catalog. The session owns the catalog that maps an ID to an approved source.
- `IByteReader::open(ArtifactId, ReadPolicy, stop)`, then `read(ByteRange, stop)`. The answer is a list of segments, each with owned bytes or a hole. An unknown ID fails and never falls back to a host path.
- `SourceRevision`: size at open, SHA-256 once all bytes were read. This is the content hash and length that Unit 2 asked for.
- `ApprovedRoot` with `NativeSource::within`: opens nothing outside the folder, also through links.
- `record_path`, which stores the exact host name as a `RecordedPath`. Unit 2 uses the same foundation type for target names.

Unit 2 also asks for a view built from a folder, an archive or a manifest. Storage should list a folder under an `ApprovedRoot` with recorded names, link text and file kind. That listing is **not specified here**. It should be designed with its first caller, Unit 2 task R4. Archive formats, manifests and case collisions are Unit 2 rules.

**Unit 3** gets the same `ArtifactId` for its `artifact:` references, bounded reads for recordings, and staged output for writing them. A recording that is still growing needs an append format, which is not part of this package.

## Original decisions

| # | Decision | Recommendation |
|---|---|---|
| F1 | Should a save through a symbolic link update the linked file? Today it replaces the link. | **Accepted by William on 2026-12-24.** Yes. Add a release note. |
| F2 | Which saves ask for `durable`? | Projects, recovery journals and patched binaries. Reports ask for `visible`. |
| F3 | What is the size limit for the main binary? None exists today. | 2 GiB by default, with an explicit option to raise it. Set the final value after measuring memory. |
| F4 | Should replacing a project check that the file is still the version that was opened? | Yes, as a separate change after M2 |
| F5 | Where does `ArtifactId` live? Units 1, 2 and 3 all use it. | **Settled in integration:** `libs/foundation`, added by M1 and edited by the integration owner |
| F6 | How does a JSON report show a file name that is not UTF-8? | The label, plus an exact record in a separate field |
| F7 | When a script writes the binary over its own input, what should the project record? | The hash of the new file. The application owner decides. |
| F8 | May a job stop after `commit` was called but before the rename? | **Settled in integration:** `commit` checks once on entry. The operations contract says that cancellation has no effect after commit starts, which this satisfies. |

## Platform questions at the design baseline

All are unverified. Each needs a native Windows run unless noted.

- Which share mode to use while reading. Today `Win32FileMappingBackend::open_and_map` stops other programs from writing the file. An owned copy makes that short.
- Whether replacing a file that another program has open fails cleanly and keeps the old file
- Whether the existing write-through rename is enough for `durable`
- Following links and junctions under an approved root, UNC paths, and names longer than 260 characters
- Whether the workspace folder gets owner-only access
- On Linux, `openat2` needs kernel 5.6 and may be blocked in containers. The provider needs a safe answer when it is missing.
- Replace and exclusive creation on network and FAT file systems, on both hosts

## Observations

Host: Ubuntu 24.04 container, Linux 6.18, x86-64, Clang 18.1.3, libc++. A small program linked the built libraries. Commands used the built `peelf_viewer`. Both are scratch and not in the repository, so M1 to M3 must add equivalent tests. Real Graphviz was not used. A stub took its place.

| ID | Setup | Observed |
|---|---|---|
| OBS-01 | `PEELF_DOT_EXECUTABLE=<stub> peelf_viewer --headless --graph entry --graph-format svg --output o.svg hello.elf`, stub writes part of the file and exits 1. Also with a working stub. `o.svg` and `o.svg.dot` exist before. | Failing stub: exit 1, `o.svg` holds the partial output. Both runs: `o.svg.dot` is gone. |
| OBS-02 | A folder passed to `load_ips_patch_file`, `load_signature_rules_file`, `compare_binary_files`, `BinaryModel::load_file`, `run_headless_script` and `BinaryDissectionSession::open`. `peelf_viewer --headless --format json <folder>`. The same command with a named pipe under `timeout 3`. | `std::bad_alloc` from all six. Exit 134. Exit 124 (still blocked). `read_project_file` returns a normal error. |
| OBS-03 | Atomic write and CLI `--output` through a symbolic link | The link became a regular file. The linked file kept the old content. |
| OBS-04 | `RecentBinaries::save` with a file size limit of 0 | Returned false. The file went from 24 bytes to 0. |
| OBS-05 | `FileMapping` on an empty file, a missing file, and a file truncated after mapping | "file size is zero", "open failed", and a bus error signal. `PagedBinaryImage` opens the empty file. |
| OBS-06 | `AtomicFileWriter`: write fails after 4 bytes, then `commit(true)` | Commit succeeded. The destination holds 4 bytes. No current caller does this. |
| OBS-07 | `path_from_utf8` on `a`, NUL, `b`. `path_to_utf8` on a name with byte `E9`. | The path opens `a`. The byte comes back unchanged. |
| OBS-08 | JSON report for a file named `caf\xE9.elf` | Exit 0. The output is not valid UTF-8. |
| OBS-09 | `strace` of a report save | Exclusive create, file sync, rename. No sync of the folder. |
| OBS-10 | Synthetic ELF core for `libmeter.so.2` with only its first page captured, read at `+0x5000`, with and without a host file at the recorded path | With: 16 host bytes. Without: 16 zero bytes. Both reported as success. |
| OBS-11 | A file name of 240 bytes | Direct creation works. The atomic writer fails, because it adds a suffix. |
| OBS-12 | `PagedBinaryImage` opened, source replaced, then saved | Success. Page 0 is old plus the patch. The page at 8192 is new. |
| OBS-13 | `run_headless_script` with the output binary equal to the input, and a project | The project has 0 patches and the old SHA-256. Opening it again fails. |

## Validation at the design baseline

The three WU-51A units shared one build. It was configured fresh at `b5c61ff` and brought to the baseline for the final test run. It is in `/tmp/build-wu51a`, configured with `cmake --preset clang18-debug -B /tmp/build-wu51a -DPEELF_BUILD_GUI=OFF -DFETCHCONTENT_SOURCE_DIR_LUA54_SRC=<Lua 5.4.7 sources>`. The Lua sources were supplied locally because the Lua site is blocked there.

| Command | Result |
|---|---|
| `python -B docs/architecture/file-services/validate.py` | Pass. 34 cases, 89 inventory rows. |
| `python -B docs/architecture/file-services/validate.py --self-test` | Pass. 397 deliberate breaks rejected. |
| `python -B docs/architecture/file-services/validate.py --at-baseline` | Pass at the baseline. Exact cited lines, and an inventory row for every source file with direct file I/O. |
| `python -B tests/contracts/module_boundaries.py` | Pass, no output |
| `git diff --check` | Pass, no output |
| `git status --short` | Only `docs/architecture/file-services/` |
| `ctest --test-dir /tmp/build-wu51a --output-on-failure -j 2 -R "FileMapping\|StoragePaths\|AnalysisProject\|PatchBundleTest\|SecurityHeadlessCliTest"` | 29 selected: 29 passed, 0 skipped, 0 failed |

`--at-baseline` is meant for commit `3b22896` only. Later commits change the cited code, so normal mode checks only that paths and tests exist.

## Not verified at the design baseline

- Nothing ran on Windows. No Windows statement here is more than a source reading.
- The GUI was not built. Its rows are source-derived.
- Power loss was not tested. OBS-09 shows a missing sync, not lost data.
- Memory and speed of owned copies against mapping were not measured. M1 must do that.
- The coverage check searches for known I/O patterns. A new pattern would pass unnoticed.
- The model is evidence about the design only. See [its limits](contract.md#11-what-the-model-does-and-does-not-show).
