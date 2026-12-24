# Feature and capability audit

**PE / ELF Explorer · revision `2a97d29` · 23 December 2026**

[Product vision](../PRODUCT_VISION.md) · [User guide](USER_GUIDE.md) · [Architecture](ARCHITECTURE.md) · [Backlog](../ToDo.md) · [Quality assessment](../codequality.md)

## 1. Product verdict

The strongest reason to use Explorer today is the breadth of material that can be inspected in one application. Its biggest opportunity is to answer a question across multiple kinds of evidence. A static call graph can tell a developer where a settings reader could be called. A recording can show that the settings file actually opened 600 times. Matching the recording to a build, frame and loop is the step that turns a collection of viewers into a diagnostic tool.

**Start with the [architecture, ownership and operation contracts](MODULAR_ARCHITECTURE.md).** Define module responsibilities and integration plans first. Then extract existing functionality, implement threaded and multiprocess execution and verify CLI, TUI, GUI and Lua parity. Audit those boundaries against C++23 best practices. The first feature expansion should improve identification of builds, functions, types and observations, particularly with stripped programs.

### How to read the assessment

I reviewed the roadmap and work units against the documented [41-panel directory](USER_GUIDE.md#24-panel-directory), selected implementation paths, interfaces, tests and the existing diagnostic run. This is a product assessment of one revision. It does not certify every menu action or assess repairs on other branches. Where a workflow was not evident in the inspected paths, it is proposed here without claiming no implementation exists anywhere.

| Disposition | Meaning |
|---|---|
| **Repair** | A known correctness, trust or release problem affects this workflow. Verify the fix before broadening it. |
| **Deepen** | A working foundation exists. A specific part of a professional workflow is still missing or shallow. |
| **Connect** | The necessary data already exists in multiple places. The product needs a reliable transition between them. |
| **Add** | A new user workflow, data source or analysis capability is proposed. |

**First** means a repair to carry through the reorganization or the first feature milestone after it. **Next** completes the two-build investigation. **Later** requires a larger engine, an optional provider or additional platform validation. These feature priorities are proposals.

### What the evidence supports

The fresh Windows Debug diagnostic run at this revision registered 647 tests. It passed 627, skipped 18 and failed 2 with warnings-as-errors disabled. The normal build failed. The selected rows below are exact suite names in the local JUnit file `out/review-validation/2a97d29-audit/ctest.xml`. They are examples of coverage, not a quality score.

| Evidence | Observed result | What remains unproven |
|---|---|---|
| BinaryImage, MachOImageTest, MachOCoreAndDsymTest | 35, 8 and 5 passed | Correct loading on every OS, slice and loader configuration |
| AllSevenCpuFamilies/LinearDisassemblyMultiArchTest, ReferenceIndex | 12 and 14 passed | Precise code/data separation or function discovery in optimized, stripped programs |
| CallGraph, BinaryDiffTest | 46 passed and 2 skipped, 5 passed respectively | Match quality across compiler changes, inlining and code folding |
| RttiRecoveryTest, ClrMetadataTest | 5 and 4 passed | Aggregate memory limits and correctness on mixed-language applications |
| StructuredDecompiler, DecompilerOverrides | 3 and 5 passed | Semantic equivalence, variable lifetimes or provider parity |
| HeadlessDissectionCli | 5 passed, 2 failed | Consistent argument and local reconstruction on Windows |
| RealBackend/GhidraIntegration | All 13 skipped | Actual external-provider behavior on this machine |
| ProcessSnapshotTest, LiveThreadMonitorTest, GdbRemoteDebugTest | 6, 2 and 8 passed | Safe concurrent sampling, pause ownership, remote loss and failed cleanup |
| AnalysisProject, ScriptingTest, WorkspaceLayoutTest | 9, 22 and 5 passed | Large project round-trip, exceptional rollback and first-time usability |

The project codec still failed a separate 100,001-symbol round-trip. A failed open cleared a staged edit. An SVG export removed a pre-existing sidecar. The [quality assessment](../codequality.md) records the baseline. Recheck these exact cases on the repair revision before making a release decision.

## 2. Audit of the existing product

The following four tables cover all 41 documented panels, plus major workflows outside the panel list. Each row identifies a current foundation, a gap and a way to tell whether an improvement works.

### File, workspace and orientation

| Surface and disposition | Existing foundation | Expansion and acceptance test | Final step |
|---|---|---|---|
| **File Info · Deepen · First** | File identity and session summary | Add a one-screen report with likely build family, runtime, executable role, debug coverage, dependencies and unresolved questions. A mixed C++/CLR fixture must show both identities and their sources. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Structure, Details · Connect · First** | Filterable tree and format-specific properties | Link every parsed field to its exact byte span, interpretation and parent. Selecting an import shows raw field, decoded value and destination. Virtual-only fields explain why bytes are unavailable. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Sections, PE Headers · Deepen · Next** | Section ranges, permissions, entropy and PE headers | Align file, virtual and loaded layouts. Explain alignment, zero fill, overlaps, overlays and discarded sections. A selected boundary should round-trip across all valid address spaces. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Imports, Exports, PE Imports, PE Exports · Connect · First** | Named and ordinal entries, forwarders and delay-load details | One relationship view should trace declaration through forwarding and resolution to the observed module. A delayed import with no observed load remains pending. Keep PE-specific detail as drill-down. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Dependencies · Deepen · First** | PE and ELF library trees, missing dependencies, search roots and live mappings | Add a loader decision log with ordered candidates, rejection reasons, architecture and identity. Compare a simulated search with captured modules. Explain two same-named libraries in different folders. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Executable Settings, Target Capabilities · Connect · First** | Declared settings, observed environment and per-target operation states | Show declared, inferred and observed values side by side. Every unavailable action gives a reason and a remedy, including permission denied, missing provider, partial dump and unsupported architecture. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Log · Deepen · First** | Timestamped diagnostics | Add a per-job activity history, cancel/retry state, source/provider version and scrubbed support export. A failed optional tool leaves the built-in workflow usable. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Workspace and navigation · Repair · First** | Five layouts, docking, palette, history and address expressions | Preserve the existing model on failed open. Escape dismisses an overlay. Back restores the original thread, module, selected range and zoom. Add full keyboard routes, scalable text and non-color status cues. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |

### Static analysis and program understanding

| Surface and disposition | Existing foundation | Expansion and acceptance test | Final step |
|---|---|---|---|
| **Hex View · Deepen · Next** | Addressed bytes, mapped/unmapped state and staged edits | Add synchronized file/RAM/dump columns, typed numeric decoding, endianness switching and structure overlays. Missing bytes stay unknown through copy and export. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Entropy & Digram · Connect · Later** | Interactive byte distributions and region overlays | Compare two ranges at equal resolution, show sample counts and link a selected tile to section, change and strings. A compressed asset should remain a distribution observation without an invented cause. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Functions, Functions & Names · Connect · First** | Multiple function origins, symbol search and demangling | Share one function identity with aliases, evidence, address fragments and origin filters. A thunk and target remain distinct. Adding symbols should not duplicate or discard a user's identity. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **References & Notes, Strings · Deepen · First** | Resumable index, code and data references, strings, annotations and bookmarks | Persist a query and its scope, show scanned coverage and let a user move from text to reference, caller and function summary. A cancelled scan must distinguish zero matches from unscanned regions. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Disassembly · Deepen · First** | Multi-architecture linear listing, branch arcs, Thumb selection and byte synchronization | Add per-range code/data and mode corrections, operand meaning, register reads/writes, stack changes and inline source. Data embedded in a code section must stay data after reanalysis. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Flow Graph · Connect · Next** | CFG, calls, layout engines, large GPU graph and overlays | Add named regions, collapsible library clusters, unresolved-edge reasons and evidence overlays. Pin layout while switching to a second build. Never color a possible edge as observed without an event. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Decompiler · Repair · First** | Structured pseudo-C, annotated assembly, optional external engines, cache, renaming and type overrides | Bring provider output to parity on debug variables, preserve cache preferences and differentiate cosmetic edits from reanalysis. Selecting an expression must identify its contributing instructions and unsupported operations. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Data Structures, Structure View · Deepen · Next** | Debug types, C declarations, structure interpretation, pointer following and bindings | Show padding, alignment, bitfields, nested arrays and alternatives for uncertain layouts. Compare the same type on two ABIs and show which members explain a size change. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Classes & VTables · Repair · First** | MSVC and Itanium class hierarchies, subobjects, virtual slots and synthesized types | Bound total work and preserve inferred origin. Add base-to-derived dispatch comparison and links to overrides. On a no-RTTI sample keep groups unnamed unless supported by independent evidence. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **.NET / CLR · Repair · First, then deepen** | CLI metadata tables, type and method signatures, CIL, exception clauses and P/Invoke | First bound generated type text. Then add token navigation, managed call graphs, portable symbols and optional C# display. A method should resolve from metadata to IL to source and to any declared native boundary. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Signatures & Crypto · Deepen · Next** | Rich-header clues, constants, signatures and YARA-lite rules | Explain the exact input range, rule version and limitations. Separate compiler clues, library recognition and content matches. Give ambiguous findings multiple possible explanations. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |

### Live programs, debugging and crash analysis

| Surface and disposition | Existing foundation | Expansion and acceptance test | Final step |
|---|---|---|---|
| **System Monitor · Add · Next** | [Process picker](../frontends/gui/src/workspace/ui_app_process.cpp#L397), session inspection and timelines | Build a [standalone monitoring workspace and terminal utility](SYSTEM_MONITOR.md) with host widgets, sortable task views, workload summaries, scriptable snapshots and replay. Verify that multiple widgets share one native sample. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Process picker · Deepen · Next** | Process hierarchy, filtering, ownership and resource metrics | Reuse the monitor inventory and selection. Keep history, observed short-lived processes, service and container grouping and time-aware search for a file, library or endpoint. PID reuse starts a new record. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Memory Map, Memory Heatmap · Deepen · Next** | Regions, modules, protection, working-set views and page maps | Add a growth ledger with private, shared, reserved, committed and resident values where supported. Show object lifetime and split/merged mappings. A controlled allocation must not appear as a leak solely because pages became resident. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Process Internals · Connect · Next** | Handles, file descriptors, sockets, security state and namespaces | Link a resource to its process, creation/close evidence and captured call stack when available. Group repeated acquisitions by resource and stack. Reused descriptors must not be merged. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Threads & Stack, Thread Locals · Repair · First** | Threads, sampled metrics, contexts, unwind results, stack and TLS | Declare the unwind method and completeness per frame. Display last-known values and gaps. Add inline frames and per-thread watch history. A short TLS read cannot appear complete. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Memory Search · Deepen · Next** | Endian-aware values, text, byte patterns and bounded regex | Save repeatable queries against a defined snapshot and compare added, removed and unchanged results. Unreadable pages must remain distinct from negative results. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **PEB / TEB & Flags, Handlers · Deepen · Next** | Runtime structures, loader records, flags, signals and handlers | Show OS/build assumptions, supported layouts and walk termination. Correlate declared callbacks with registrations and captured events without assuming they ran. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Execution Timeline · Repair · First, then connect** | Debug events, sampled thread states, snapshot deltas and uncertainty markers | Serialize session access, then add profile and event imports, interval selection, CPU and wait views, flame graphs and exact source labels. Filters must preserve source counts and dropped-event markers. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Debugger · Repair · First, then deepen** | Opt-in native and GDB remote sessions, stepping, stops, breakpoints, register changes and events | Preserve ownership through failure, disconnect and nested pauses. Add source and inline stepping, scope-aware locals, watches and saved-stop review for the user's programs. Verify attach/detach leaves earlier pauses intact. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Crash dump workflow · Repair · First** | Minidump, ELF core and Mach-O core sessions, fault selection and shared inspection panels | Fix shared scratch buffers and origin labels. Add a guided fault report, module matching, missing-memory map and cross-crash grouping. A disk-supplied page must remain distinguishable from captured bytes. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |

### Comparison, extensibility and delivery

| Surface and disposition | Existing foundation | Expansion and acceptance test | Final step |
|---|---|---|---|
| **Binary Diff · Deepen · Next** | Structural comparison, name and normalized matching, instruction similarity and disk/RAM comparison | Present competing matches, moved blocks, changed interfaces and reviewed annotation transfer. Ambiguous tiny functions must require review. Show why a loader-adjusted byte differs. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Patch Set, Shellcode · Repair · First** | Static edits, assembly and byte conversion, previews, undo and portable bundles | Prioritize non-destructive editing of the user's files. Verify source identity, show the complete change manifest, preserve originals and fail an export if any interval cannot be read. Reopen the exported copy to validate it. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Scripting · Repair · First, then deepen** | Lua queries, quotas, explicit commits and rollback | Make annotation and file changes one transaction. Add a read-only query notebook, example catalog and versioned API help. Shared scripts remain inert until explicitly reviewed and run. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Projects and recovery · Repair · First** | Project v2, fingerprints, layouts, overrides, history and autosave | Validate reader/writer limits before saving, merge symbols by identity and restore atomically. A failed recovery leaves the current edits and recovery prompt intact. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **CLI and reports · Repair · First** | Text, JSON, CSV, SARIF, graphs, cross-references, decompilation and dissection | Use one debug-identity validator, stable schemas, transactional outputs, explicit partial results and per-item batch errors. Run tests against the installed launcher as well as linked entry points. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Security posture · Connect · Next** | Format-specific checks, source evidence and policy exits | Explain each rule's scope and unknown state. Compare two builds with justifications for exclusions. Decide and test whether CLR and RTTI SARIF warnings participate in the warning gate. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Distribution and onboarding · Repair · First** | Installer layouts, portable archives, CLI-only build and provider discovery | Align tag and binary versions. Include a self-check, local tour, file association options, offline help and a dependency/notice inventory. Test on clean hosts with no optional tools present. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |

## 3. From bytes to a credible explanation

The highest-value analysis investment is getting from a selected instruction to an understandable function with a visible chain of evidence. Start on Windows x64 and Linux x86-64, with AArch64 as the first independent architecture check. Keep existing decoders and give every analysis stage its own support grade.

### Identity and symbol quality

Build on [TargetProfile and the capability matrix](../libs/runtime/include/peelf/runtime/contracts/capability_matrix.hpp), [capture provenance](../libs/runtime/include/peelf/runtime/contracts/provenance.hpp) and the [function index](../libs/analysis/include/peelf/analysis/functions/function_index.hpp). Use a build identifier, slice, module-relative range and image revision for a static location. A live observation additionally needs process creation identity, module load instance and capture time. A process ID or virtual address alone cannot identify a function across restarts.

| Input condition | Expected experience | Product test | Final step |
|---|---|---|---|
| Matching PDB, DWARF or dSYM | Resolve names, source spans, inline contexts, types and variable locations. Explain which information the file actually contains. | The same function and locals agree in GUI, CLI and dump mode. A mismatched identity never silently contributes names. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| Public or partial symbols | Use known boundaries as anchors, mark missing type and line information. | The user can filter functions with names but no source or types. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| Stripped image | Combine executable mappings, entry points, exports, unwind records, relocation evidence, call targets, runtime tables and known-library matches. Keep generated names stable. | Analyze a hidden-symbol peer, compare with held-back ground truth and count spurious functions, missing functions and unresolved ranges separately. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| Optimized or link-time optimized build | Allow multiple ranges, inlined frames, shared tails, thunks, folded bodies and variables that move or no longer exist. | Two source functions sharing an address retain separate identities. An optimized-out local is explicitly unavailable. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| Live module, dump or stale sidecar | Verify the loaded image before applying local source or symbols. Show captured, disk-backed and unavailable byte ranges. | A second load at the same address cannot inherit the first module's annotations without a verified match. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |

Report coverage as separate fractions with visible denominators. For example, 120 of 200 discovered functions have names, 80 have line mappings, 35 have parameter information, and 72% of selected executable bytes have been analyzed. These illustrative values measure different properties. The number of functions in a stripped program is generally unknown.

### Compiler, language and runtime recognition

A binary can contain code from more than one language, compiler and library. Record evidence per module, compilation unit and function when possible. Separate **producer**, **linker**, **ABI**, **runtime**, **library** and **language**. Show the raw evidence, counterevidence, provider version and scope. Use *declared*, *corroborated*, *tentative*, *conflicting* or *unknown*. A library import alone is a clue. Do not infer an exact compiler version from a prologue.

| Family and suggested order | Current foothold | Proposed capability and proof | Final step |
|---|---|---|---|
| **C and C++ · First** | PE Rich metadata, debug information, demangling, unwind data and RTTI | Combine producer metadata and object records where present. Distinguish compiler family from MSVC-compatible ABI. Recognize constructors, destructor variants, thunks, templates, virtual bases and exception cleanup. Compare MSVC, clang-cl, Clang and GCC versions of the same class hierarchy. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **.NET · First, then Next** | Managed tables, CIL bodies, metadata tokens and native declarations | Build assembly and namespace navigation, generic relationships, async state-machine views and portable PDB mapping. Distinguish IL, mixed mode, ReadyToRun and native-only portions. Offer a separately installed managed decompiler. Use [ILSpy](https://github.com/icsharpcode/ILSpy) as a comparison on owned fixtures. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Go · Next** | General PE/ELF/Mach-O and symbol support | Read [Go build information](https://pkg.go.dev/debug/buildinfo), module versions and supported runtime function/line tables. Group packages and distinguish application code from the runtime. Test multiple Go releases with debug information removed. Do not promise goroutine recovery from a native stack alone. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Rust · Next** | Rust legacy and v0 demangling | Add crate/module grouping, generics, trait implementations, drop glue and async-state clues. Keep inferred trait dispatch distinct from explicit type metadata. Test release and debug builds against [Rust symbol-mangling conventions](https://doc.rust-lang.org/rustc/symbol-mangling/index.html). | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Objective-C and Swift · Later** | Mach-O slices, symbols and dSYM support | Browse Objective-C selectors, classes, protocols and categories. Interpret supported [Swift ABI metadata](https://github.com/swiftlang/swift/tree/main/docs/ABI), demangle names and show witness-table relationships. Label dynamic dispatch candidates. Use offline Apple fixtures without assuming a native macOS host. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Delphi, Free Pascal and Fortran · Later** | Generic metadata and string/structure views | Add versioned providers only as fixtures justify them. Start with unit names, module metadata, string representations and known runtime types. Verify against compiler-emitted maps. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **JIT and embedded runtimes · Later** | Region snapshots, module deltas and the CLR browser | Import runtime-supplied code maps with timestamps. Treat a recompiled method at a reused address as a new version. Add WebAssembly as a separate module format with typed imports, exports and source maps after the native workflow is dependable. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |

### Platform details that change the answer

| Target | Important distinctions to model | Concrete acceptance case | Final step |
|---|---|---|---|
| Windows PE and COFF | [PE directories and relocations](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format), API-set contracts, side-by-side dependencies, forwarded exports, WOW64 views, unwind data, [x64 calling convention](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention?view=msvc-170), exception handling and hybrid architectures | Separate x86 and x64 DLLs sharing a name. Recover register, stack and floating-point arguments in a known sample. Flag unsupported hybrid code ranges. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| Linux ELF | Program headers with missing sections, PIE load bias, symbol versions, loader namespaces, runtime binding, libc variants, split debug data, [x86-64 System V ABI](https://gitlab.com/x86-psABIs/x86-64-ABI) and container-relative file identity | Resolve a versioned import against a supplied root and compare it to the actual module. Report disagreement rather than silently using the host library. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| Darwin Mach-O | Slice-specific UUIDs, load commands, install names, rpaths, chained fixups, compact unwind and Objective-C/Swift runtime records | Match the correct sidecar in a multi-image bundle. Show unresolved loader context when an offline file lacks its original search environment. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| ARM and AArch64 | [Arm procedure-call and debug standards](https://github.com/ARM-software/abi-aa), ARM/Thumb transitions, floating-point conventions, aggregate returns and platform-specific register rules | Correct the mode on one range without changing its neighbor. AArch64 register zero must never display as x86 rax. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| RISC-V, MIPS, PowerPC and embedded | Compressed instructions where applicable, endian variants, register aliases, delay-slot behavior on applicable variants, ABI-specific function descriptors and user-defined mappings | Validate decoding, graph edges, unwinding and decompilation separately. A passing decoder cannot automatically promote the other operations. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |

For C++ layout work, test both MSVC and the [Itanium C++ ABI](https://itanium-cxx-abi.github.io/cxx-abi/abi.html). For debug work, include [DWARF location and range lists](https://dwarfstd.org/dwarf5std.html) and compare eligible line/inline mappings with [llvm-symbolizer](https://www.llvm.org/docs/CommandGuide/llvm-symbolizer.html). Treat provider disagreement as a case for review.

### Disassembler and decompiler engineering plan

The [existing structured engine](../libs/analysis/src/decompile/structured_decompiler.cpp#L1198) uses recently written registers and import clues when assembling call arguments. Its current AArch64 list in that path stops at x3. The [DWARF location decoder](../libs/symbols/src/dwarf/dwarf.cpp#L825) chooses x86 register names from address width. The [PDB register-relative path](../libs/symbols/src/pdb/pdb.cpp#L1915) may classify stack-pointer-relative arguments as locals. These are good first targets for a shared model of calling conventions.

| Stage | Build or improve | Definition of done | Final step |
|---|---|---|---|
| **1. Decode and classify** | Preserve bytes, width, mode, operands, implicit register effects and source ranges. Model code, data, alignment and undecided regions. | Selected byte ranges agree across Hex, listing and graph. User corrections survive save and reanalysis. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **2. Recover functions** | Retain multiple discovery reasons and candidate boundaries. Support fragments, tails, callbacks, jump tables, thunks and explicit unknown targets. Recognize libraries using a locally generated catalog from permitted reference builds. | Measure start accuracy, range overlap and false matches independently. Conflicting library candidates remain reviewable. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **3. Represent semantics** | Introduce a small typed intermediate representation for register and memory effects, flags, partial registers, calls and control flow. Provide an inspectable low-level view. Reuse existing lifting work incrementally. | Every supported operation maps back to bytes. Unknown operations preserve possible effects and cannot silently disappear during simplification. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **4. Recover values and types** | Use single static assignment (SSA) for value dependencies, merge points and use/definition navigation. Model stack changes, calling conventions, aggregate arguments, pointer aliases and debug variable lifetimes. | A six-argument, floating-point and structure-return fixture agrees with its reference per ABI. At a merge, both possible definitions remain visible. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **5. Structure control flow** | Recover loops, switches, early exits, exceptional exits and shared cleanup. Preserve labels where a structured rendering would change meaning. | Compare small defined-behavior programs against known outputs and reviewed control-flow facts. Never reward shorter text at the cost of a lost branch. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **6. Make results editable** | Track statement-to-instruction ranges, type and name overrides, original provider output and affected dependencies. Offer side-by-side built-in and external views. | Correct a prototype once, preview impacted callers, undo it and recover the prior output. A display-only change stays labeled as such. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **7. Explain uncertainty** | Give every signature, call target and guessed variable a reason. Surface unavailable code and optional provider limitations. | A second reader can identify the evidence for a name or type and distinguish a possible call from an observed call without asking the original analyst. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |

Implement one difficult example across all seven stages before attempting every instruction family. A useful fixture is an optimized C++ image decoder with an indirect interface call, inlined helper, loop and error cleanup. Keep the existing built-in fallback operational during the transition.

## 4. From a running program to an explanation

[Process snapshots](../libs/runtime/include/peelf/runtime/snapshots/process_snapshot.hpp) already distinguish object reuse, module changes and split mappings. The [timeline](../libs/runtime/include/peelf/runtime/timeline/execution_timeline.hpp) already models dropped events and gaps. The [capability matrix](../libs/runtime/src/contracts/capability_matrix.cpp#L1107) explicitly keeps the syscall/ETW source unavailable until a provider is enabled. This is a useful foundation for recorded activity. A timeline event type by itself does not establish that an event was collected.

### Proposed diagnostic workspaces

| Question | First useful implementation | Deeper capability and acceptance check | Final step |
|---|---|---|---|
| **Who has this file open?** | Cross-process search of accessible handle/FD and mapped-file inventories, with owner, identity, path and capture age | Show opens and closes from a recording, plus a stack when captured. Demonstrate a file renamed while open and a reused descriptor. List inaccessible processes as unknown. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Why is startup slow?** | Import process, module, file and thread activity. Align it with application phase markers. Group by operation, path, result, count and elapsed duration. | Compare two runs. Identify repeated work using measured counts. Overlapping operations cannot be summed into a false wall-clock total. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Where did CPU time go?** | Import weighted stacks, show top functions, callers, callees, inclusive and self cost, plus a flame graph | Brush a phase and show sample counts in source, pseudocode and assembly. Preserve unsymbolized frames in the denominator. Separate on-CPU work from waiting. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Why is a thread blocked?** | Group thread states, durations and last known stacks. Show lock or wait-owner evidence only when available. | Show a time-scoped dependency graph with incomplete edges. A delayed thread must not be called deadlocked without evidence of a persistent cycle. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Why does memory keep growing?** | Compare private bytes, committed mappings, resident pages and allocation counts independently | Import allocation events or a heap profile, group by lifetime and stack, compare retained bytes after the same workload. Distinguish cache growth, a mapped file and an unreleased allocation. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Why are there so many connections?** | Group TCP, UDP and local sockets by owning process, endpoint, state and time | Tie connections to workload phases and captured stack evidence where present. Redact hosts and paths by default. Do not claim byte counts from an endpoint inventory. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Which library actually ran?** | Compare the file's dependency prediction with the captured load map and build identity | Show requested name, observed path, module lifetime and relevant stack frames. Differentiate a declared dependency, a loaded module and code actually seen on a stack. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Why did these builds behave differently?** | Align comparable phases and normalize by completed work, such as files per image | Link a profile difference to reviewed function matches and changed source or pseudocode. Retain compiler and workload differences as possible explanations. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |

### Windows and Linux collection strategy

The [native process audit and sampling contract](PROCESS_RUNTIME.md) records checks on both systems, including stale session totals and Windows thread and memory reporting errors. Require native counter comparisons before relying on the process explorer or exporting live history.

Start with offline imports from the user's own programs. This enables repeatable tests and cross-host review without requiring capture privileges on the reader's machine.

| Layer | Windows | Linux | Shared rule | Final step |
|---|---|---|---|---|
| Inventory | Existing process, module, token, handle, working-set and thread data | Existing [procfs](https://docs.kernel.org/filesystems/proc.html), mappings, descriptors, namespaces and cgroups | Capture identity, timestamps, permission failures and collection costs. Explain OS-specific metrics instead of treating them as interchangeable. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| CPU and scheduling | First accept an exported stack/event table from a documented recording profile. Later add a native [ETW](https://learn.microsoft.com/en-us/windows/win32/etw/about-event-tracing) adapter where supported. | First import a documented [perf script](https://man7.org/linux/man-pages/man1/perf-script.1.html) subset or folded stacks. Later support richer perf records. | Preserve sample units, weights, frame ordering, lost records and clock domain. A folded stack without timestamps cannot support an interval filter. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| File and OS activity | Support a tested [Process Monitor](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon) CSV profile before broader capture formats. Preserve missing stack information. | Accept a versioned subset of timestamped [strace](https://strace.io/) text. Flag unfinished, resumed and unrecognized lines. | Keep original event identifiers and source-specific fields. Do not invent a stack for an event based on a nearby sample. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| Debug history | Use existing opt-in Win32 debugger stops | Use existing native debugger or an explicitly selected remote session | Store immutable stop summaries and state differences. Browsing historical stops does not alter the running program. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| Replay and managed runtimes | Evaluate dedicated replay or managed diagnostic providers separately | Evaluate a compatible [rr](https://rr-project.org/) session and runtime adapters separately | Enable only verified combinations. Unsupported recording versions remain readable as metadata where possible. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |

**Minimum import contract.** Each recording declares its source, version, clock, time units, target identity, available fields, sampling period if relevant, capture start/end and loss indicators. Each event carries source sequence, timestamp or interval, process, optional thread, event kind, result, optional resource and optional stack reference. Unknown units or unsynchronized clocks block cross-stream ordering until explicitly reconciled.

**Performance design.** Store chunks on disk with time and entity indexes. Keep a bounded display cache. Draw aggregates at overview scale and individual records on zoom. Never discard raw events simply because a filter hides them. Provide pause ingestion, cancel, storage quota, progress and a partial-results summary. Make diagnostic overhead visible.

### Crash and debugger experience

The first crash screen should have a concise explanation above the raw evidence. For example, “The captured thread attempted to read an address that has no captured page. The nearest application frame is in the image plug-in. Two frames could not be unwound.” The tool should say whether a page was known unmapped or simply absent from the dump. Avoid assigning a root cause from a single frame.

1. **Triage.** Show fault, thread, last trustworthy frame, exception/signal, module identity, surrounding instructions, available registers and an evidence completeness list.
2. **Recover context.** Offer verified module and debug-file matching, local source remapping, inline call chains and the unwind method for each frame. Keep the original capture unchanged.
3. **Compare incidents.** Group by exception family, matching module identities and normalized application frames. Allow a reviewer to split weak matches. Provide reproducible fingerprints with versioned rules.
4. **Debug the user's reproduction.** Start in a clearly distinct control mode. Offer source, assembly and pseudocode navigation, scoped variables, typed watches, expression explanations, stop reasons and a comparison against the prior stop. Show any operation that may interrupt execution before it happens.
5. **Return control safely.** Distinguish requested actions from confirmed state. Preserve pre-existing pauses, show pending cleanup, retain session state on failure and stop background readers before teardown. Test cancellation and disconnect at each transition.

## 5. Features that make the toolkit worth sharing

| Proposal | What the user gets | Smallest deliverable and failure case | Final step |
|---|---|---|---|
| **Share investigation · First** | A portable, read-only explanation that can be opened without Explorer | Export one function, one note and a small reviewed excerpt with a manifest and static HTML. On a clean offline machine all evidence is either included or explicitly marked local-only. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Guided examples · First** | A practical tour with optional hints, expandable jargon and source reveal | Ship a small owned fixture pair and expected findings. A novice can identify the right library and explain one piece of code without external tools. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Version comparison · Next** | A reviewable map of moved, renamed, split, merged and changed code | Start with one-to-one matches and a transfer preview for notes. Never transfer to ambiguous targets automatically. Preserve rejected suggestions across reloads. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Saved questions · Next** | Reusable filters such as “threads that waited during startup” or “functions referring to this message” | Save scope, operands, time window, sorting and required evidence. Reopen against a new capture and report missing fields or incomparable time units. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Source integration · Next** | Open the correct local file and line, compare source with emitted code and browse compiler-generated regions | Support user-approved path remapping and a source checksum when available. A mismatching checkout must carry a warning. No silent source download. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Regression reports · Next** | A CLI comparison suitable for CI or sharing with a maintainer | Report public API changes, dependency drift, file size, startup counts and profile deltas with tool versions and input identities. Expose incomplete results separately from threshold failures. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Extensions · Later** | Optional language, symbol, event and rendering adapters without rebuilding the viewer | Version provider contracts and capabilities. Prefer a separate process for external providers, with resource limits, explicit consent and cancellation. A missing provider must not prevent reading saved results. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **Optional assisted explanation · Later** | A plain-language summary of selected evidence, with links to every material claim | Generate a local deterministic summary first. Any model integration receives only a previewed selection with explicit approval. Keep suggestions separate from verified facts and never let file contents issue commands. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |

### The package a friend receives

Treat a project as the owner's editable working state and an investigation as a reviewed excerpt. Use an allowlist for the excerpt. By default include a title, question, tool and schema versions, sanitized module identities, normalized locations, provider labels, chosen evidence, user conclusions, caveats and a list of omissions. Store ordinary text as text, escape markup, disable active content and avoid network dependencies.

**Privacy test.** Seed a fixture with a fake username, account path, environment value, source path and sensitive-looking string in a symbol and note. Export the default package and inspect all content, including filenames, embedded data, diagnostics and HTML attributes. No seeded secret should appear unless the user deliberately selected it after review. Offer a final preview and a file-size estimate.

**Recipient test.** Open the package on a second host without the original binary. Then provide the right build at a different path, followed by a wrong build with the same name. Only the matching build should activate precise links automatically. A different build opens a separate comparison with explicit review.

### Visual and interaction quality

- Give File, Live, Dump, Recording and Debug modes persistent text labels. Place active build, selected module, thread, time, capture age and analysis progress in a common header. Show only relevant fields.
- Offer a compact reading layout and a denser expert layout. Keep keyboard focus predictable, support high contrast and color-independent legends, provide a table equivalent for every visual overview and retain selections through refresh.
- Use the large graph for orientation. Default to the selected function and its neighbors. Group library code, pin important nodes and show why an edge exists. Keep labels and layout stable as more results arrive.
- Provide searchable command names, shortcut conflict detection and a contextual “What can I do here?” list that explains disabled actions. Give every long operation a progress indicator and a cancel path.
- Include a rendering self-check. CPU fallback inside a visualization does not by itself make a Vulkan GUI work on a host without Vulkan. Provide the offline report and headless CLI as reliable alternatives, then evaluate a complete software renderer if demand justifies it.

## 6. Delivery plan and acceptance criteria

### Architecture and release work

The [ToDo list](../ToDo.md) prioritizes modularization, then best-practice verification and independent development. The [source ownership guide](architecture/REPOSITORY_STRUCTURE.md) records the direct cutover. The [architecture plan](MODULAR_ARCHITECTURE.md) defines the remaining contract and integration work. If the existing tag has already shipped, apply the gate to a new release candidate and preserve the previous release history.

| Candidate | Engineering work | Required demonstration | Out of scope for this step | Final step |
|---|---|---|---|---|
| **WU-51A · Architecture and responsibilities** | Inventory operations, map sources to targets and owners, define thread and process boundaries, write contracts and assign independent work packages. | Review the dependency graph, merge order, fixtures, failure cases and measurement plan with each consuming role before implementation. | Moving production code or dispatching overlapping implementation work | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **WU-51B–D · Modular operations and multicore execution** | Check the new target boundaries and implement bounded execution using threads and worker processes. Add terminal and scripting routes and migrate each domain. | Compare disassembly and batch decompilation through the library, installed CLI, TUI, GUI and Lua. Repeat non-graphical routes without a display or GUI build. Close remaining inventory gaps. | Unrelated feature expansion or a wholesale rewrite | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **WU-52 · Quality, scaling and parallel development** | Audit contracts, lifetimes, resource limits and failure handling. Enforce per-module dependency checks and benchmark against the single-worker baseline. | Two contributors build and test independently against stable contracts, then integrate and pass compatibility, scaling and failure tests. | New analysis features before the relevant boundaries are ready | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **WU-53 · Release verification** | Validate standard builds, supported host packages, upgrade/recovery paths, docs, licensing inventory, capability presentation and first-run experience. Record exact source revision and artifact versions. | Clean-machine test on both supported host families, default warnings-as-errors, required CTest suites, documented optional skips, selected lint/sanitizer gates, no unresolved high-impact loss or target-control defects. | New features during release verification | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |

### Follow-on development tracks

The tracks below are ordered by prerequisite within each row. They can be split into issues without assigning additional WU numbers.

| Track | First increment | Second increment | Evidence needed to expand | Final step |
|---|---|---|---|---|
| **A. Static understanding** | Reviewed function boundaries, symbol confidence and per-range corrections | Typed intermediate representation and calling-convention-aware value flow | Scored stripped/optimized pairs and explicit unsupported-operation reports | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **B. Diagnostics** | Bounded offline event and weighted stack imports with gap markers | Time-linked process explorer, resource ownership and comparison | Reconciled event totals and correct module identity across unload/reload | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **C. Versions** | Two-build matching with reviewed annotation transfer | Split/merge candidates, interface comparison and profile overlays | A labeled corpus with renames, library rebuilds, inlining and intentional behavioral changes | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **D. Runtime intelligence** | C++ class and .NET method drill-down | Go, Rust, Objective-C and Swift providers by fixture availability | A versioned compatibility table that separately reports extraction, navigation, types and source mappings | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **E. Debug and postmortem** | Verified session cleanup and crash report | Source-level stops, historical comparisons, optional recorder integration | No orphaned pauses or stale context under cancellation, disconnect and partial reads | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| **F. Sharing and adoption** | Offline walkthrough, scrubbed report and support bundle | Saved questions, annotation exchange and reproducible CI reports | A recipient can reproduce or challenge a finding without a shared filesystem | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |

After the foundation work, start A with the file identity and symbol coverage report and F with the portable function finding. B and C share the build-identity work and together enable the Photo Catalog demonstration. Expand E only after session ownership is reliable. Use D to drive new fixtures and reuse the type and symbol services from A.

### Proposed performance and usability targets

Use the [multicore execution contract](MODULAR_ARCHITECTURE.md#5-multicore-execution-contract) for disassembly, decompilation and other analysis. Report throughput and foreground latency together. Compare serial, threaded and multiprocess runs on identical inputs and hardware with the same provider settings.

These are starting budgets to calibrate on a published reference machine. They are not measured results. Use a release build, identify CPU, RAM, GPU and storage, record cold and warm caches separately, and report median and 95th percentile over repeated runs. Measure input-to-first-use separately from full analysis.

| Scenario | Proposed target | Measurement rule |
|---|---|---|
| Open a 25 MiB local PE or ELF | First useful summary within 1 second warm and 3 seconds cold | No network or external decompiler. Show indexing progress while the user reads. |
| Navigate a warm index of 100,000 functions | Selection to visible content within 100 ms at p95 | Include synchronized references and history restoration. Report deferred expensive work separately. |
| Cancel a background task | Visible acknowledgement within 100 ms and local worker quiescence within 2 seconds | Include symbol indexing, graph layout and report generation. Track external process cleanup separately. |
| Browse a recording of one million events | First useful interval within 3 seconds from an existing index, filter within 500 ms warm | Record peak memory, index size and dropped-event totals. Test a constrained machine as well. |
| Reopen a project with 100,001 symbols | Exact round-trip or an explicit preflight rejection before touching the old file | Repeat three cycles. Compare stable identities, annotations and counts. |
| Complete the sample tour | At least four of five first-time users finish in ten minutes without coaching | Ask them to explain a fact, an inference and missing evidence. Track mistakes as well as time. |

### How to measure analysis quality

Extend the [existing cross-architecture matrix](../bin-matrix/README.md) and [small test fixtures](../tests/fixtures/README.md). For each owned example keep source, build commands, tool versions, expected facts and the artifact identity. Strip a copy of a known build where possible. Keep the original debug information out of the analyzer's search paths during blind testing. Verify that it was not opened.

1. **Stratify the corpus.** Start with two host families, debug and optimized builds, with/without sidecars, a wrong sidecar, an unrelated library with the same filename and a stripped peer. Add inlining, link-time optimization, difficult exceptions, virtual dispatch, partial dumps and a second CPU family. Report results for each cohort.
2. **Score the correct object.** Measure function-start precision and recall, range overlap, direct-edge precision, resolved indirect-edge coverage, library-match false positives, line agreement, parameter/local classification, type size and frame location. Publish denominators and the unknown count. Do not treat all absent debug names as errors.
3. **Assess semantics independently of style.** Use reviewed expected facts about return values, memory effects and control flow on small programs with defined behavior. Compare provider outputs, record disagreement and evaluate readability separately. Avoid scoring by textual similarity to original source.
4. **Test failure first.** Repeat with missing pages, broken sidecars, interrupted exports, storage exhaustion, Unicode paths, permission denial, target exit, concurrent refresh, cancelled workers and stale recordings. Preserve the original project and tell the user what was lost or omitted.
5. **Publish a support matrix.** Record format, ISA, bitness, endianness, ABI, host, backend, operation, provider and tested version. Use verified, partial, experimental, unavailable and untested labels. Keep target support separate from whether a provider happens to be installed.

### Engineering starting points

| Existing implementation | Use it for | Test anchors |
|---|---|---|
| [Image interface](../libs/images/include/peelf/images/common/binary_image.hpp), [target identity](../libs/runtime/include/peelf/runtime/contracts/provenance.hpp), [executable settings](../libs/runtime/include/peelf/runtime/internals/executable_settings.hpp) | Build identity, byte mappings and evidence | [Binary images](../tests/unit/binary_image_test.cpp), [capabilities](../tests/unit/capability_provenance_test.cpp) |
| [Debug adapters](../libs/symbols/src/discovery/debug_symbols.cpp#L960), [ordinary CLI hydration](../libs/analysis/src/audit/security_audit.cpp#L2416), [symbol index](../libs/symbols/src/index/symbol_index.cpp) | Consistent matching and provenance across providers | [PDB](../tests/unit/pdb_parser_test.cpp), [dissection](../tests/system/headless_dissection_test.cpp) |
| [Reference index](../libs/analysis/include/peelf/analysis/references/reference_index.hpp), [dissection record](../libs/analysis/include/peelf/analysis/dissection/binary_dissection.hpp), [provider interface](../libs/analysis/include/peelf/analysis/decompile/decompiler.hpp) | Function overview, analysis completeness and cross-view navigation | [References](../tests/unit/reference_index_test.cpp), [overrides](../tests/unit/decompiler_overrides_test.cpp) |
| [Runtime data](../libs/runtime/include/peelf/runtime/processes/common/process_internals.hpp), [snapshots](../libs/runtime/include/peelf/runtime/snapshots/process_snapshot.hpp), [timeline](../libs/runtime/include/peelf/runtime/timeline/execution_timeline.hpp) | Scoped observations, object reuse and recorded activity | [Snapshot diff](../tests/integration/process_snapshot_test.cpp), [timeline](../tests/unit/execution_timeline_test.cpp), [live sampling](../tests/unit/timeline_viewport_test.cpp) |
| [Session controls](../libs/runtime/include/peelf/runtime/debugger/debugger.hpp), [dump interface](../libs/runtime/include/peelf/runtime/dumps/crash_dump.hpp) | Explicit control lifecycle and offline context | [Debugger](../tests/system/debugger_test.cpp), [remote sessions](../tests/integration/gdb_remote_debug_test.cpp), [dumps](../tests/integration/crash_dump_test.cpp) |
| [Comparison model](../libs/analysis/include/peelf/analysis/comparison/binary_diff.hpp), [project model](../libs/projects/include/peelf/projects/project.hpp), [workspaces](../frontends/gui/include/peelf/gui/workspace/workspace_layout.hpp) | Reviewed version matches and a separate shareable excerpt | [Diff](../tests/unit/binary_diff_test.cpp), [projects](../tests/integration/analysis_project_test.cpp), [workspaces](../tests/integration/workspace_context_actions_test.cpp) |

**Decision rule.** Prioritize a proposal when it helps a user answer one of the five home-screen questions, preserves the original evidence and has a repeatable test. Defer a new panel, platform or provider when the existing workflow cannot yet explain its own results.
