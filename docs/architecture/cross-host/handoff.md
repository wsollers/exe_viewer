# WU-51A handoff: cross-host resolution

[Contract](resolution.md) · [Matrix](matrix.tsv) · [Scenarios](cases.json) · [Validator](validate.py)

## Implementation

The R1 to R9 migration separates observed memory, verified file copies and predicted dependencies. See [user-facing changes and examples](../../USER_GUIDE.md#resolving-files-from-another-machine) and [native regression tests](../../../tests/unit/dependency_tree_test.cpp).

| Work | Result |
|---|---|
| R1–R3 | [Target descriptor](../../../libs/foundation/include/peelf/foundation/target_descriptor.hpp), [image evidence](../../../libs/images/src/common/image_identity.cpp), [minidump records](../../../libs/runtime/src/dumps/crash_dump_minidump.cpp). Module paths from dumps or remote sessions never select a local file automatically. A missing identifier cannot verify a build. |
| R4 | [Target paths](../../../libs/foundation/src/target_view.cpp) walk an in-memory manifest or a [request-scoped catalog](../../../libs/storage/src/catalog.cpp). [The adapter](../../../libs/analysis/src/dependencies/catalog_analysis.cpp) supplies files through approved roots. [Observed lookup](../../../libs/images/src/dependencies/resolution.cpp) compares the mapped name and same-name alternatives. Different verified hashes give an ambiguous answer. |
| R5–R7 | [The graph builder](../../../libs/images/src/dependencies/dependency_tree.cpp) links to images alone. It takes target policy, copied observations, a view and an artifact probe. It searches PE application directories first, models API sets, checks ELF requester RPATH before ancestors and resolves Mach-O tokens without host paths. [Mapped and rebased parsing](../../../libs/images/src/common/binary_image.cpp) accepts explicit slice selection. |
| R8–R9 | [PDB](../../../libs/symbols/src/discovery/debug_symbols.cpp) and [DWARF](../../../libs/symbols/src/dwarf/dwarf.cpp) searches use the target view. Discovered files require positive identity. The portable reader is the default. Explicit DIA requests never switch silently to another provider. |

**Boundaries.** The target descriptor retains scalar layout fields alongside their basis. A catalog is local to one analysis and caches each directory on first lookup. Artifact IDs identify target entries in that view. Use the reported hash for byte identity. The command maps a single Windows drive, C. Embedders can supply drive aliases, UNC mappings, API sets and case-sensitive manifests. Supplied module folders are searched by basename without recursively scanning a machine. An observed copy can supply a rebased file image. The memory API continues to return captured data only. [Capture ranges](../../../libs/analysis/src/dependencies/capture_ranges.cpp) let API clients explicitly request separate verified file evidence for holes in read-only regions. They keep observed gaps and partial status intact. [Source lookup](../../../libs/symbols/src/discovery/source_lookup.cpp) applies the longest matching prefix and compares supplied checksums independently of loader and symbol rules. Neither API adds a CLI rendering mode. Recording transport, archive ingestion and a remote agent belong to other work. No claim is made to emulate all loader behavior. See the exclusions in [lookup order](resolution.md#4-lookup-order).

## Validation on 2026-12-24

Local Debug builds from the working tree based on `7b13b69` passed the following CTest runs.

| Host | Passed | Skipped | Failed |
|---|---:|---:|---:|
| Windows, MSVC 19.44, GUI enabled | 727 | 18 | 0 |
| Ubuntu 24.04 under WSL, Clang 18 with libc++, GUI disabled | 748 | 22 | 0 |

Skips include platform-specific fixtures and optional backends such as Ghidra. The Windows GUI was built without a manual interaction test. No sanitizer run was performed.

The [parity test](../../../tests/contracts/cross_host_parity.py) compared target facts, dependency predictions and traces, symbols and selected debug summaries on both hosts. All six fixtures matched. The MSVC pair yielded 428 identical symbols and 932 line entries per host. Debug summaries compare file basenames because the same folder has different host prefixes. This check does not compare complete reports or individual line table records.

To reproduce, run the first command on Windows and the second on Linux from the repository root. Share the same executable, PDB and comparison file across hosts. Substitute local build paths as needed. Omitting `--pdb-image` on both commands runs only the five repository fixtures.

~~~sh
python tests/contracts/cross_host_parity.py out/cutover/win/apps/viewer/peelf_viewer.exe --pdb-image out/cutover/win/tests/peelf_callgraph_fixture.exe --write out/parity.json
python3 tests/contracts/cross_host_parity.py build/apps/viewer/peelf_viewer --pdb-image out/cutover/win/tests/peelf_callgraph_fixture.exe --compare out/parity.json
~~~

A separate Linux experiment built two copies of a leaf library. The viewer and `ld.so` both chose the requesting library's RPATH over its parent's. An absolute symbolic link restarted at the supplied sysroot and host libc stayed unresolved. Eight architecture validators and the module boundary check passed. The cross-host validator covers 38 cases on two simulated hosts and 320 self-checks. Targeted Windows clang-tidy runs passed on 12 translation units covering target views, storage, resolution, capture ranges, identity, provenance and symbols.

## Design history

The following findings, task descriptions and probes describe the original review and the first R1 migration.

**Baseline.** `3b22896fad26388b338c9b7d41610468ba1bcc16`. The work started at `b5c61ff`. While it ran, task T1 of the [operations handoff](../operations/handoff.md) landed and added the ELF debug file check. The coordinator updated finding 5, R9 and the affected matrix rows, moved line references and reran the tests. The probes below ran at `b5c61ff`. T1 does not touch the code they exercise.

## Findings in priority order

| # | Finding | Status | Owner |
|---|---|---|---|
| 1 | **ELF core reads could return host file bytes or invented zeros.** [`read_memory`](../../../libs/runtime/src/dumps/crash_dump_elf_core.cpp#L573) now stops at the first unavailable byte. | fixed in R1 | Runtime |
| 2 | **A host file could verify itself.** [`verify_live_module_backing_identity`](../../../libs/runtime/src/contracts/provenance.cpp#L505) now reports an absent ELF header as uncomparable. R2 still needs to distinguish unproven candidates in callers. | self-verification fixed in R1 | Runtime |
| 3 | **No option keeps dependency lookup inside the target.** An absolute RUNPATH reached the host with a sysroot set and system folders off. The headless report has no sysroot option, so its dependency list and [`--fail-on`](../../../frontends/cli/src/headless_cli.cpp#L42) result can depend on the machine. | tested, exit code from source | Images |
| 4 | **Minidump module identity is discarded.** Without the CodeView record and timestamp, no Windows module in a dump can be verified from the dump's module list. | source | Runtime |
| 5 | **An ELF debug file with nothing to compare is accepted without saying so.** T1 now rejects a proven mismatch and continues the search. It has no `unproven` answer, and the search still includes the viewer's own `/usr/lib/debug`. | source | Symbols |
| 6 | **The RPATH order is wrong.** The requesting library's own RPATH must come first. | tested against `ld.so` | Images |
| 7 | **PDB search differs by host.** A recorded `C:\` path is tried only on Windows. DIA replaces the portable symbol list when installed. | source | Symbols |
| 8 | **Case and links follow the host file system.** One of two case variants is picked silently, and links leave the sysroot. | tested on Linux | Images |
| 9 | **The slice is lost** when a universal Mach-O file is reopened for a loaded module. | source | Images |

## Implementation tasks

Every task updates all callers and deletes what it replaces in the same change. Paths without a link do not exist yet.

| Task | Format | Change | Deletes | Needs | Acceptance test | Final step |
|---|---|---|---|---|---|---|
| **R1** | ELF core | Return captured bytes only, in `libs/runtime/src/dumps/`. A segment tail beyond its file bytes is unavailable. | `try_read_from_nt_file`, its scratch buffer, the zero fill | Nothing | A core whose recorded path holds a decoy returns an error for the uncaptured page, with and without the decoy. A segment with `0x1000` file bytes and `0x28000` memory bytes ends at `0x1000`. The header-less core gives "not comparable", not "verified". | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| **R2** | All images | Move the identity type to `peelf_images` as `ImageIdentity`. Add the three-way verdict. Move `OsKind` and `AbiKind` to foundation and introduce `TargetDescriptor`. | `BackingImageIdentity`, `BackingIdentityMatchResult`, `TargetProfile` | Review of [section 2](resolution.md#2-proposed-types) | The existing capability and provenance tests pass on the new types. "Could not compare" is never accepted as a match. | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| **R3** | Minidump | Read timestamp, checksum and CodeView record into the module's recorded identity | The two host-path attempts for dump sessions in `load_live_module_image` | R2, decision D1 | A synthetic dump with a `PDB 7.0` record yields GUID and age. A dump whose module path exists on the host opens no file. | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| **R4** | Shared seam | Give the dependency builder a `TargetView` and `IArtifactProbe`. Convert the report, the GUI panel and all tests together. Keep each format's search order. | `DependencyResolveOptions`, every `std::filesystem` and `getenv` call in the resolver, the `IProcessSession*` parameter, the link to `peelf_runtime` and `peelf_storage` | R2, M1, and the folder listing designed as its first step | A recording probe sees only artifacts from the view for all three formats. The module links without runtime. | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| **R5** | PE | Apply the PE order and case rules | Importer-first search | R4 | The `pe-*`, API set and missing DLL cases as C++ tests | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| **R6** | ELF | Apply the ELF order, loader profiles and link rules | Ancestor-first RPATH, file-name retry | R4 | The `elf-*` cases as C++ tests, and the two-library RPATH program compared with `ld.so` on Linux | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| **R7** | Mach-O | Resolve rpaths in the view and keep the slice when reopening | Host probe before the shared cache rule | R4 | A universal image keeps its slice through rebase and mapping. `/usr/lib` names give a shared cache answer with no probe. | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| **R8** | PDB | Search through the view. Use the portable reader by default and DIA on request. | The host `is_absolute` probe | R2, artifact IDs | The PDB cases on both CI hosts give equal file choice and equal portable symbols | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| **R9** | DWARF sidecar | Return the three-way verdict from the check T1 added. Search through the view. | The `/usr/lib/debug` literals, and `find_debug_file_mismatch` once `compare_image_identity` covers it | R2, R4 | The ELF debug cases as C++ tests, including the MinGW pair in `bin-matrix/` | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |

**R1 implementation.** [ELF core regression tests](../../../tests/integration/crash_dump_test.cpp) cover a local decoy and a missing file, a truncated mapping, a zero-length capture, a mapping without a load segment and contiguous captured pages containing real zeros. Continue with the [integration order](../wu-51a-integration/README.md#order-of-work).

**Effect of R1 to check in review.** Default Linux cores omit unmodified code pages. After R1 a direct memory read of code can report a hole where it showed host bytes before. Module images still come from the recorded path until R3 and R4, with an identity check that is no longer circular. A file that cannot be compared is still accepted there until R2. The effect on disassembly of a local core was not measured.

## Evidence that must cross the worker boundary

The worker receives answers, not questions. File choice finishes in the session before a job is queued, because a worker has no view and no permission to search.

| Item | Reason |
|---|---|
| `TargetDescriptor` with the basis of each fact | The worker must not fill an unknown OS from its own machine |
| Artifact ID, content hash, length and slice index | Proves which bytes were read |
| Capture ID, load base, recorded identity | Ties an address to a loaded module |
| Verdict, identity evidence and the ordered candidate trace | Lets a report explain the choice later |
| Ranges with their origin, `observed` separate from `file_backed` | Prevents file bytes from becoming memory evidence |
| View digest and policy flags | Makes a cached answer invalid when the supplied files change |
| Provider ID and version | Explains differences between readers |

Never send a target path as something to open, a host path as identity, or a process ID as permission.

## Platform-specific and optional

| Capability | Host | Without it |
|---|---|---|
| DIA reader | Windows build with the SDK | Portable PDB reader |
| Live process inspection | Same OS as the target, or a remote session | Dump or recording only |
| View of the local system | Any, on request | Supplied files only |
| Case-sensitive folder import | Linux, or Windows with a manifest or archive | Case collisions cannot be collected from a plain folder |
| Debug files from a server | None by default. Only when the user asks, see [WU-60](../../ROADMAP_DESIGN.md#wu-60--symbol-server-downloads). | Listed folders |

## Needs from other units

**File services (unit 1)**

- An opaque, stable `ArtifactId`, with content hash and length after opening
- Opening by ID with an owned, bounded read lease. Never by target path.
- Building a view from a folder, archive or manifest: original name bytes, link text, no host link followed out of the approved root, and a clear error for case collisions the host cannot represent
- Range reads that report holes, so `file_backed` never pads with zeros

**Process sampling (unit 3)**

- An opaque capture ID, load base, mapped size and the module path exactly as recorded, with its flavor
- Any build identity the collector read from target memory, marked as captured
- Module references kept opaque. They do not imply that a file was found.

## Provided to other units

- `TargetDescriptor`, `ImageIdentity` and the verdict rules
- `Resolution` with an ordered candidate trace that can be stored in a recording or report
- The rule that a recorded path or process ID never opens anything on the viewer

## Decisions needed

| # | Decision | Recommendation |
|---|---|---|
| D1 | When a user opens a core made on this same machine, may the viewer use local files automatically? | **Accepted by William on 2026-12-24.** No. Offer one explicit action that adds the local system as a view, with identity checks. |
| D2 | Should Windows keep DIA as the default PDB reader? | **Accepted by William on 2026-12-24.** No. Use the portable reader by default and DIA on request. This changes symbol and library names shown on Windows today. |
| D3 | Does a mismatched debug file found by search stop the command? | **Already decided** by William in operations decision D1: only a file named by the caller stops it. Search skips it. |
| D4 | The operations proposal opens an image by host path. This one uses artifact IDs. | **Settled in integration:** `image.open` accepts the file services `SourceRef`, which holds either. Everything after it uses IDs. |
| D5 | The worker protocol sends target facts without their basis. | Add the basis before version 1 is frozen. |
| D6 | Should a link above the target root be refused or clamped? | Refuse. A collected folder is often only part of a system. |
| D7 | Corrected search order changes the dependency list and possibly the exit code of existing headless reports. | **Accepted by William on 2026-12-24.** Accept, with a release note. |
| D8 | `TargetDescriptor` replaces `TargetProfile`, which the capability matrix exposes. | **Settled in integration:** the move happens in R2, after S1 because both edit `provenance.hpp`. |

## Validation

Historical baseline host: Ubuntu 24.04 container, x86-64. The three units shared one build, configured fresh at `b5c61ff` and brought to the baseline for the final test run: preset `clang18-debug`, Clang 18 with libc++, GUI off, Lua sources supplied locally. No Windows host was available.

| Command | Result |
|---|---|
| `python -B docs/architecture/cross-host/validate.py` | Pass. 38 cases on 2 simulated hosts. |
| Same, `--at-baseline` | Pass. Cited lines contain the cited symbols at the baseline. |
| `python -B docs/architecture/cross-host/validate.py --self-test` | Pass. 320 checks. |
| `python -B tests/contracts/module_boundaries.py` | Pass, no output |
| `git diff --check` | Pass, no output |
| `git status --short` | Only `docs/architecture/cross-host/` |
| `ctest --test-dir /tmp/build-wu51a --output-on-failure -j 2 -R "DependencyTreeTest\|PdbParserTest\|DwarfMatrixTest\|CrashDumpTest\|DebugSymbols\|BinaryImage"` | 100 selected: 98 passed, 2 skipped, 0 failed |
| Same build, `-R "MachO\|DebugSymbolDisassemblyIntegration\|TargetProfile\|CapabilityMatrix\|Provenance"` | 40 selected: 39 passed, 1 skipped, 0 failed |

Skipped: `DebugSymbols.ConfiguredDiaBackendLoadsBuildPdb` and `DebugSymbols.ReadsStaticLibraryProvenanceFromFixturePdb`. They need Windows build output. The portable PDB and DWARF readers ran. DIA did not.

### Probes

These baseline probes used scratch programs linked against the built libraries. R1 adds synthetic C++ regressions for the core read cases. R4 still needs resolver tests.

| Probe | Setup | Observed |
|---|---|---|
| P1 | ELF needs `/lib/x86_64-linux-gnu/libc.so.6`, empty sysroot, defaults | Resolved to the host file by "direct ELF path" |
| P2 | RUNPATH `/lib/x86_64-linux-gnu`, empty sysroot, system folders off | Resolved to the host libc. The headless report did the same with its defaults. |
| P3 | PE needs `ledger.dll`, empty sysroot, `SystemRoot` set to a decoy folder | Resolved to the decoy. Unresolved after unsetting the variable. |
| P4 | `LEDGER.dll` and `Ledger.dll` beside the application, import `ledger.dll` | `LEDGER.dll` selected, the other not mentioned |
| P5 | Link inside the sysroot to a file outside it | Resolved |
| P6 | Needs `sub/librel.so`, decoy below the viewer's working directory, system folders off | Resolved to the decoy |
| L1 | Executable RPATH `A`, library RPATH `B`, both hold `libleaf.so` | `ld.so` loaded `B`. The resolver reported `A`. |
| C1 | Real core, default filter. Library replaced by a decoy with another build ID. | Uncaptured `base+0x5000` returned the decoy's bytes. The identity check reported a mismatch. |
| C2 | Same core, library file removed | Error, no bytes. This is the wanted answer. |
| C3 | Real core written without ELF header pages (filter `0x23`), decoy present | Decoy bytes returned and identity "verified" against the decoy |
| C4 | Default core with the libc name altered so that no host file matches | `base+0x1000` returned eight zero bytes. The real bytes are not zero. |

## Not verified

- The baseline review ran on Linux. Windows path, case, UNC and DIA statements come from source.
- Both hosts in the validator are simulated. It proves the rules agree with each other, not that C++ follows them. The model has no Mach-O rules, no unreadable files and no search limits.
- Loader rules other than RPATH order come from general knowledge of the Windows and glibc loaders. Check them against real systems in R5 and R6.
- The minidump host-file route, the main module's `PATH` search and the slice loss were read, not run.
- The GUI was not built or run.
