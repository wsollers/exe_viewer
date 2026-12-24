# Shared services and pluggable providers

**WU-51A proposal** · Baseline `2a97d29` · [Modular architecture](MODULAR_ARCHITECTURE.md) · [Backlog](../ToDo.md)

Centralize each policy once. Give each interchangeable implementation a small contract. Keep ordinary value conversions and checked arithmetic as pure functions. Use adapters where the host, input, provider availability or side effects change the implementation. A caller opening an image should need only a source, options and a result.

## Choose each provider independently

A Windows host can inspect an ELF file with DWARF. A Linux host can inspect a PE file with the portable PDB reader. A process capture can come from yesterday's recording on another machine. Choosing the host must leave all these combinations possible.

| Question | Selection evidence | Examples of provider IDs |
|---|---|---|
| Where do the bytes come from? | Explicit source and requested access | `file.win32`, `file.posix`, `bytes.memory`, `bytes.capture` |
| What is being observed? | Explicit local, dump, recording or remote session with its own identity | `process.linux`, `process.win32`, `session.dump`, `session.replay`, `session.agent`, `session.gdb` |
| What do the bytes represent? | Bounded content probe, container, selected slice and file or mapped layout | `image.pe`, `image.elf`, `image.macho` |
| Which debug information matches? | Embedded records or validated sidecar identity, architecture, requested features and installed readers | `symbols.pdb.native`, `symbols.pdb.dia`, `symbols.dwarf` |
| How should code be interpreted? | Target ISA, address width, byte order, ABI and evidence for language or compiler | Decoder, unwinder, demangler and decompiler providers |

These are proposed IDs. A dSYM is a source of matching debug data. DIA and the portable reader are two ways to read a PDB. A filesystem backend should never decide which of those readers to run.

## Windows and Linux cross-host analysis

**Requirement.** Both installations must analyze both target families offline through the same operations. A Windows analyst can open a Linux service, its libraries, separate debug data and core dump. A Linux analyst can open a Windows EXE, its DLLs, matching PDBs and minidump. Neither investigation should require installing the other OS, executing the target, attaching a debugger or contacting a symbol server. The following matrix defines acceptance targets.

| Investigation | Windows target on Linux | Linux target on Windows |
|---|---|---|
| Open and identify | PE32 and PE32+, EXE and DLL, imports, exports, resources, relocations, TLS and exception data | ELF32 and ELF64, PIE and shared objects, interpreter, dynamic entries, relocations, TLS and unwind data |
| Resolve dependencies | Use target drive mappings, DLL names, architecture, API-set data and recorded module identities | Use a target filesystem root, case-sensitive names, interpreter, SONAME, RPATH, RUNPATH, target environment and captured links |
| Understand code | Decode for the target ISA. Model Windows calling conventions, unwind rules and compiler evidence. Read matching PDB through the portable reader or DWARF when present | Decode for the target ISA and byte order. Model the target ABI, position-independent code and compiler evidence. Read embedded or split DWARF |
| Work without symbols | Preserve module offsets, exports, unwind evidence and inferred functions with confidence | Preserve module offsets, dynamic symbols, unwind evidence and inferred functions with confidence |
| Inspect a failure | Reconstruct available minidump streams, exception, contexts, module bases, stacks and captured memory | Reconstruct available ELF core notes, signal, contexts, mappings, auxiliary vector, stacks and captured memory |
| Review a recording | Display Windows working set, handles, jobs, threads and events with their Windows meanings | Display Linux RSS, PSS, file descriptors, cgroups, threads and events with their Linux meanings |

### Keep the target separate from the host

1. **Identify the target per image and session.** Carry OS and evidence, format, ISA, pointer width, endianness, ABI, layout, module identity, load base and capture revision through parsing, disassembly, decompilation, symbolization, stack walking, workers and exports. Allow unknown OS or ABI. ELF alone does not establish Linux. Keep inferred compiler and language evidence distinguishable from declared facts.
2. **Resolve foreign names inside a target view.** Use an explicit directory, drive map or captured file manifest. Keep source remapping independent of library and symbol lookup. A manifest must distinguish names that differ only in case even on a case-insensitive host. Preserve original names and target symlinks. Report unmapped, ambiguous, missing and mismatched files. Validate mappings against approved roots. Explain each candidate and distinguish predicted dependencies from observed loads.
3. **Make offline mode reproducible.** Do not implicitly consult host libraries, process IDs, registry, environment, working directory or network. An explicit local file is an input, subject to target identity checks. Give a missing dump page an unavailable status. If matching disk bytes supplement a capture, preserve their separate origin. Ship a portable baseline and list optional provider differences by operation.
4. **Keep live access explicit.** The [lightweight remote agent](REMOTE_AGENT.md) runs native collectors and an optional debugger on the observed OS. A Windows or Linux viewer negotiates monitoring, inspection and control separately. Keep the existing GDB provider available for compatible stubs. Reopening a dump or recording never reconnects or issues process-control commands.

**Current gap from source review.** [Dependency options](../libs/images/include/peelf/images/dependencies/dependency_tree.hpp#L179) already include a sysroot and search roots. With default system directories enabled, the [PE resolver](../libs/images/src/dependencies/dependency_tree.cpp#L841) also considers host `SystemRoot`, and [direct ELF paths](../libs/images/src/dependencies/dependency_tree.cpp#L966) can include the original path after the target-root candidate. A sysroot alone therefore cannot guarantee isolation. Introduce a target-only resolution policy and test a missing target dependency with a same-named host decoy. Require zero attempts to open that decoy.

### Evidence and release checks

At `2a97d29`, a read-only C++ probe using [open_binary_image](../libs/images/src/common/binary_image.cpp#L486) produced identical summaries on Windows x64 and Ubuntu 24.04 under WSL2 for **17 repository fixtures** comprising 2 PE and 15 ELF files. Compared format, architecture, width, byte order, base, entry and counts of sections, segments, symbols, imports and exports. These are summary comparisons. They do not establish equivalence of every record.

Both hosts also passed focused checks using [PDB fixture builders](../tests/unit/pdb_parser_test.cpp#L572) and [dump fixtures](../tests/integration/crash_dump_test.cpp#L663). Checks covered PDB identity, 36 symbols and the first name and RVA, AMD64 minidump PID, fault thread and module, x86 minidump instruction pointer, ELF64 core PID and fault thread, and big-endian PowerPC ELF32 core PID and byte order. Windows additionally passed 17 selected tests across golden summaries, symbol/disassembly integration, PDB parsing and crash dumps.

Windows used the review's MSVC Debug core and test build with warnings-as-errors disabled. Linux used Clang 18 and libc++ with a fresh source subset. Local probe sources and logs are under `out/review-validation/2a97d29-audit/cross-host/`. Full Linux integration, matching decompiler output, recording replay, dependency isolation and live cross-OS sessions remain unverified.

**Release test.** Run both target families on both native CI hosts using the same fixture revisions and installed headless launcher. Compare normalized records against independent expectations and each other. Cover matching, missing and wrong symbols, stripped builds, foreign paths, missing libraries, architecture mismatch and partial dumps. Compare instruction addresses, function boundaries, stack frames and source mappings where supported. For pseudocode compare recovered operations and source ranges with the same provider version. Preserve explicit gaps. Repeat representative workflows through GUI, TUI and Lua. Include Windows-on-Linux PE coverage alongside the existing [Linux package check](../.github/workflows/release.yml#L69) and retain the [Windows package ELF check](../.github/workflows/release.yml#L216).

## Where code belongs

Use the [repository structure](architecture/REPOSITORY_STRUCTURE.md) and the [source map](architecture/SOURCE_MAP.tsv) for current placement. C++23 library families own their headers and implementations. Link the relevant targets directly. The contract column describes the intended service boundaries, including work still to do.

| Owner and source area | Reuse from this revision | Public boundary |
|---|---|---|
| Foundation · `foundation/` | [Target layout](../libs/foundation/include/peelf/foundation/target_layout.hpp), [Result](../libs/foundation/include/peelf/foundation/error.hpp), [checked byte reader](../libs/foundation/include/peelf/foundation/endian_reader.hpp), [provenance](../libs/runtime/include/peelf/runtime/contracts/provenance.hpp) | Small value types, units, checked ranges, path and text conversion, stable errors, IDs and capture stamps. Keep format-specific extraction with images. |
| Storage · `storage/{mapping,transactions}/` | [FileMapping](../libs/storage/include/peelf/storage/mapping/file_mapping.hpp), [POSIX](../libs/storage/src/mapping/file_mapping_posix.cpp), [Win32](../libs/storage/src/mapping/file_mapping_win32.cpp), [AtomicFileWriter](../libs/storage/include/peelf/storage/transactions/atomic_file_writer.hpp) | Separate read source, mapping lease, metadata and directory queries, temporary workspace and staged writer. Allow memory fixtures and injected I/O failures. |
| Host services · `platform/` | [Subprocess options](../libs/platform/include/peelf/platform/subprocess.hpp#L23), [runner](../libs/platform/src/subprocess.cpp) | Clock, environment lookup, user directories, resource limits, tool discovery and cancellable child lifecycle. Keep each capability separately injectable. OS handles and platform headers stay private. |
| Runtime · `runtime/{contracts,processes,dumps,gdb,debugger}/` | [IProcessBackend](../libs/runtime/include/peelf/runtime/contracts/process.hpp#L517), [IProcessSession](../libs/runtime/include/peelf/runtime/contracts/process.hpp#L374), [dump](../libs/runtime/include/peelf/runtime/dumps/crash_dump.hpp#L73), [remote](../libs/runtime/include/peelf/runtime/gdb/gdb_remote.hpp#L551), [debug backend](../libs/runtime/include/peelf/runtime/debugger/debugger.hpp#L255) | Separate inventory, passive observation, memory reading and authorized target control. Publish owned [process samples](PROCESS_RUNTIME.md). Share subscriptions with [System Monitor](SYSTEM_MONITOR.md). |
| Formats · `images/{common,pe,elf,macho}/` | [IBinaryImage](../libs/images/include/peelf/images/common/binary_image.hpp#L665), [current dispatch](../libs/images/src/common/binary_image.cpp#L486), [mapping](../libs/images/src/mapping/image_mapping.cpp) | Add probe, container inspection and open factories around existing parsers. Normalize address translation once. Keep optional native metadata and layout capabilities visible. |
| Symbols · `symbols/{discovery,pdb,dwarf,index,demangle}/` | [Symbol loader](../libs/symbols/src/discovery/debug_symbols.cpp#L861), [PDB](../libs/symbols/src/pdb/pdb.cpp), [DWARF](../libs/symbols/src/dwarf/dwarf.cpp) | Separate discovery, identity validation, parsing and merging. Return names, types, lines, scopes, variables and per-feature coverage with provenance. Keep COM and SDK lifetime inside DIA. |
| Integration · application bootstrap and target wiring | [Launcher](../apps/viewer/src/launcher.cpp), [viewer](../apps/viewer/CMakeLists.txt), [tests](../tests/CMakeLists.txt) | Build one catalog of available factories, construct scoped services, link one copy of shared implementations into each consuming target and expose capabilities to every interface. |

Domain contracts depend on foundation values. Concrete adapters depend on their contracts. The application composes them and passes narrowly typed dependencies to consumers. An image reader receives bytes, a symbol reader receives approved debug data and image identity, and a report generator receives an output sink. Keep dependency lookup out of analyzers, panels and scripts.

## Path and file rules

1. **Distinguish four representations.** Keep a host path as `std::filesystem::path` through the OS call. Accept validated UTF-8 at user-facing boundaries. Preserve foreign or recorded paths with their original platform and raw representation. Render an escaped display label for undecodable names. Never reopen a display label. Reject embedded NUL in an OS path.
2. **Separate path syntax from resolution.** Parse drive, UNC and POSIX roots using the path's declared flavor. Resolve relative names against an explicit base. Preserve the original spelling and a separate file identity. A recorded Windows path on Linux requires an explicit mapping to local storage. Keep loader search order, symbol roots and project-relative policy in their respective domains.
3. **Own the bytes.** Make offset and length checks common. A range read reports bytes obtained, holes and errors. A view retains its mapping owner and revision across async work. Treat a mapped file as potentially mutable. For stable replay, pin verified immutable input or copy a bounded snapshot. A worker receives a validated read-only input descriptor, never a borrowed pointer.
4. **Publish once.** A staged writer owns an exclusive sibling temporary file. Specify overwrite or no-replace, flush requirements, commit and cleanup. Preserve the previous destination on pre-commit failure or cancellation. Report durability separately from successful replacement. The report, patch, project and recording paths should use this same implementation.
5. **Keep the fast path simple.** Adapt once per open, transaction or bounded read. Use typed values and spans inside decoder and parser loops. No filesystem lookup, provider search or virtual call per parsed byte.

**Path conversion.** [Storage](../libs/storage/include/peelf/storage/paths.hpp) owns UTF-8 conversion for native paths. Application, panel and session callers share those functions. [Dependency resolution](../libs/images/src/dependencies/dependency_tree.cpp) now encodes native paths for the [Windows mapping API](../libs/storage/src/mapping/file_mapping_win32.cpp). The [dependency tree tests](../tests/unit/dependency_tree_test.cpp) verify non-ASCII executable and sibling dependency paths. Project serialization and diagnostics still need a full text boundary audit.

## Registration and selection

- **Register explicitly at startup.** Use built-in factories and optional build targets first. Validate unique provider IDs, contract versions, supported layouts, capabilities, affinity, cancellation, effects and budgets. Freeze the catalog before launching workers. Give tests a local catalog. Avoid global constructors, mutable singletons and implicit directory scanning.
- **Resolve once per request.** Honor an explicit compatible provider. Otherwise filter by source, target, capability and policy, then probe under shared limits. Use a documented preference order for equivalent providers. Return candidates on genuine ambiguity. A file extension is a hint. Preserve malformed-input errors for a recognized format.
- **Validate before fallback.** A missing optional DIA installation can select the portable PDB reader in automatic mode. A mismatched explicit PDB fails validation. A stripped binary still opens with partial symbol coverage. Keep matching evidence such as CodeView GUID and age, ELF build ID or debug-link checksum, and Mach-O slice UUID. Preserve feature differences between readers and report the selection reason.
- **Own lifetime and concurrency.** Create one reader per job unless documented as safely shared. Keep thread-affine resources on their owning executor. The session owner serializes observation and control. Stop requests, drain jobs, release sessions and mappings, then destroy factories. Cache by content revision, slice, layout, provider ID and version, options and symbol identity. Reject stale results.
- **Expose the choice.** Return the selected provider, version, coverage, rejected alternatives and reason in diagnostics. CLI, TUI, GUI and Lua use the same capability query and override rules. Providers cannot grant permission for an operation.
- **Allow later extensions.** For separately installed implementations, prefer the [supervised worker protocol](MODULAR_ARCHITECTURE.md#5-multicore-execution-contract) with explicit configuration, version negotiation and bounded messages. Avoid coupling third-party binaries to C++ class layouts, allocator ownership or exceptions across a DLL boundary. Hot loading remains an optional later decision.

## Integration and acceptance

| Stage | Work and evidence |
|---|---|
| WU-51A · Design | Record each duplicate helper, owner, callers, replacement contract, platform dependencies and compatibility test. Review each contract with one consumer. Assign one editor to public headers and shared build wiring. Agree on fixture results before parallel changes. |
| WU-51B · Foundation | Extract path conversion, read leases, staged output and fake clock/storage. Migrate the owning declarations and every caller directly. Test Unicode, non-UTF-8 POSIX names, UNC paths, links, short reads, cancellation, failed replacement and competing writers. |
| WU-51C · Parallel work | After contracts are frozen, separate teams implement OS providers, format factories and symbol loaders in private directories. A fourth team verifies fake providers, receipt of errors and headless operation. Shared changes go through integration. |
| WU-51C · Compatibility | On both hosts, open PE with portable PDB, ELF with DWARF, thin and universal Mach-O with matching or wrong dSYM. On Windows compare DIA with the portable reader. Verify explicit override, absent provider, mismatched sidecar, malformed input, stripped image and cancellation. Test native process sampling and foreign replay independently. |
| WU-51D and WU-52 · Enforcement | Verify all callers use the owning implementations and compare serial, threaded and worker output through all four interfaces. CI builds without GUI or optional SDKs, checks forbidden platform includes and dependency cycles, and runs a contract suite per adapter. Reject obsolete include paths, forwarding headers and temporary target aliases. |

**Proof of pluggability.** Register a fixture byte source and a test-only image reader in a test catalog. Open and inspect the fixture through the normal application operation. Swap the symbol reader, simulate a storage error and rerun with a second concurrent catalog. No edits to dispatch switches, panels, scripts or other providers should be needed. Removing the fixture provider must yield a precise unsupported result.
