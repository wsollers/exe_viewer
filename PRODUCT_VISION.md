# PE / ELF Explorer · Product vision

**Open a program, understand how it works, see what it did, and share the evidence.**

Product proposal for the repository at `2a97d29` · 23 December 2026 · [Detailed capability audit](docs/CAPABILITY_AUDIT.md) · [Engineering baseline](codequality.md) · [Existing backlog](ToDo.md)

## The experience to build

A friend sends you a Windows program they built. It starts slowly on one machine. You have the executable and a recording, but no source or symbols. The viewer shows that most of the recorded startup interval was spent waiting. You select one long file operation. Its captured stack takes you to a module and offset, then to a function that reads settings. The function has no name. A nearby string and two callers explain why the tool suggests that purpose. You label it **Read settings**.

Your friend opens the same investigation on Linux. They can see the timeline, the evidence for your label and which parts are guesses. They add the matching PDB. The real function name and source line appear beside your label. Comparing yesterday's build shows that the same operation moved inside a loop. One observation now connects a symptom, a code change and a testable explanation.

That is the product I would build. The example describes the goal. Today the viewer has many of the required parts, but it cannot yet complete this workflow end to end.

**The decisive feature is continuity.** A selected object should stay recognizable across bytes, assembly, types, pseudocode, stacks, time, builds and machines. A user should never have to copy a raw address into four tools and manually account for relocation to follow one question.

## Six questions the home screen should answer

| Start here | First useful result | Next action |
|---|---|---|
| **What is my machine doing?** | Open [System Monitor](docs/SYSTEM_MONITOR.md) without a file. See CPU, memory, disk and network history above a ranked process table | Select a spike, find the workload, expand its threads and follow captured evidence to the matching code |
| **What is this file?** | Format, architecture, likely language and toolchain, libraries, signing evidence, debug coverage and uncertainty | Open the entry path, a library or the relevant runtime browser |
| **What does this function do?** | Inputs, outputs, callers, callees, strings, types and a readable first approximation | Inspect a statement's instructions, correct a type or ask why a name was suggested |
| **Why is my program slow or stuck?** | Thread states, sampled work, waits, resource growth and capture gaps over a selected interval | Move from an event or stack to the owning module and code |
| **Why did it crash?** | Faulting thread, exception or signal, failing instruction, register values, missing evidence and nearest application frame | Load matching symbols, inspect the source context or compare another crash |
| **What changed?** | A grouped comparison of dependencies, public interfaces, functions, data and observed behavior | Review a match, transfer an annotation or export a regression report |

Keep the existing five workspace presets and add a System Monitor workspace with its own launch route. A person should be able to use the monitor all day, save a compact layout, then open an executable without losing the selected process or point in time. Offer the same data as a one-shot query, a streaming report and a keyboard-driven terminal dashboard.

## What to borrow from the best tools

The goal is to combine proven workflows in an original interface. These references describe capabilities to learn from. No bundled installation of a commercial tool should be required for the core experience.

| Reference | Workflow worth adopting | How Explorer could go further |
|---|---|---|
| [IDA and Hex-Rays interactive decompilation](https://docs.hex-rays.com/8.5/user-guide/decompiler/interactive) and [FLIRT](https://docs.hex-rays.com/8.4/user-guide/signatures/flirt/ida-f.l.i.r.t.-technology-in-depth) | Move between assembly and pseudocode, refine types and recognize library code | Explain each proposed identity, retain competing names and show the downstream effect of a correction |
| [Ghidra Version Tracking](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/VersionTracking/src/main/help/help/topics/VersionTrackingPlugin/Version_Tracking_Intro.html) and [Binary Ninja's intermediate languages](https://docs.binary.ninja/dev/bnil-overview.html) | Review matches across builds and inspect multiple levels of a program's representation | Carry accepted annotations across versions and let a reader inspect how a source-like statement was derived |
| [x64dbg trace view](https://help.x64dbg.com/en/latest/gui/views/Trace.html) | Browse a recorded history of stepped instructions and machine state | Put stop history beside the current function and clearly mark which intervals were never recorded |
| [Process Explorer](https://learn.microsoft.com/en-us/sysinternals/downloads/process-explorer) and [System Informer](https://systeminformer.io/) | Search for a handle or loaded library, inspect a process tree and correlate activity with resource use | Keep a time-aware record of who owned a resource and link a captured stack to the relevant code |
| [Process Monitor](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon), [VMMap](https://learn.microsoft.com/en-us/sysinternals/downloads/vmmap) and [TCPView](https://learn.microsoft.com/en-us/sysinternals/downloads/tcpview) | Filter event history without losing it, break down memory use and inspect endpoint ownership | Brush one time interval across file operations, memory, threads and connections, with counts and units that stay consistent |
| [Windows Performance Analyzer](https://learn.microsoft.com/en-us/windows-hardware/test/wpt/windows-performance-analyzer), [Linux perf](https://man7.org/linux/man-pages/man1/perf-report.1.html), [strace](https://strace.io/) and [flame graphs](https://www.brendangregg.com/flamegraphs.html) | Relate samples, call stacks and operating-system activity | Open saved performance data offline on either host, preserving the distinction between CPU samples and elapsed time |
| [rr](https://rr-project.org/) | Navigate recorded execution with a debugger | Begin with saved-stop navigation. Offer actual replay only through a compatible recorder that can reproduce execution |
| [ILSpy](https://github.com/icsharpcode/ILSpy) and [ImHex](https://docs.werwolv.net/imhex) | Explore managed metadata and source-like code, or interpret bytes as structured records | Follow a managed/native boundary or a typed field directly into the relevant code and observed values |

## One workspace, four ways to examine a function

### 1. Read it

Start with a compact function overview, accessible from a stack frame, string, class method, import, graph or search result. Show the current build, module, address range, proposed signature, evidence for the boundary, known behavior and open questions. Keep raw names and original bytes one action away.

The main area holds synchronized assembly and pseudocode. Selecting an expression highlights all contributing instructions, including disjoint ranges. The right side explains the selected object. A lower strip can show references, a comparable build, a recorded stop or a captured stack. Pin a view to compare two locations without losing your place. Back restores selection, zoom, filters, time and thread.

### 2. Correct it

Let a user split or join functions, identify data embedded in code, correct a calling convention, rename a field and apply a type. Preview which callers, signatures and outputs will change. Keep imported facts, inferred facts and user decisions separate. Permit undo, including after a reanalysis. If a provider cannot consume a correction, label the change as display-only.

### 3. Observe it

Open a read-only process, dump or saved recording beside the static image. A time cursor chooses the matching module load, thread, stack and memory snapshot. Mark samples, debugger stops and inferred call paths distinctly. A missed sample, unavailable page or unloaded module should remain visibly unknown.

A single selection should answer three different questions.

- **Where could this run?** Show static callers and possible paths.
- **Where did we see it run?** Show the captured samples, stacks or stops and their source.
- **What else was happening then?** Show overlapping work, waits, resource changes and uncertainty in the clocks.

### 4. Explain it to a friend

Select a finding, attach a short note and choose **Share investigation**. The default package includes an annotated view, evidence references, build identifiers, relevant settings, limitations and a readable offline summary. The recipient can understand it without a matching machine, a debugger or the original program.

When they supply a matching binary locally, links become interactive. For a different build, show candidate matches and ask the recipient to review them. Never silently transfer an offset. Keep raw executables, dumps, memory, environment values, account names, full paths, scripts and private symbols out of the default export. Preview exactly which text, paths, addresses and source fragments will leave the machine.

## The first version worth sharing

**Ship one complete investigation before expanding the menu.** Use a small original sample application, **Photo Catalog**, that reads a settings file, loads an image plug-in and builds a thumbnail index. Provide two builds, optional debug files, a stripped copy, a modest recorded startup run and a small crash fixture. Nobody needs to run the example to follow the tour.

1. **Identify the program.** Show the file layout, runtime clues and the image plug-in. Explain which evidence supports the compiler family and which questions remain open.
2. **Follow a string.** Search for `catalog.settings`, open a reference and show the corresponding function in assembly and pseudocode. The stripped copy has a stable generated label.
3. **Add symbols.** Attach a matching sidecar. Preserve the user's label and reveal the compiler-emitted name, variables and source ranges. Reject a deliberately mismatched sidecar with an explanation.
4. **Find the regression.** Restrict the recording to startup. Compare file-open counts for the two builds. In the slow sample the settings file opens once per image. Show the observed count and the static loop as separate pieces of evidence.
5. **Explain the crash.** Open a second scenario with an unavailable plug-in. Navigate to the first application frame. Mark a missing page explicitly. Keep the crash finding separate from the performance diagnosis.
6. **Send the conclusion.** Export a redacted summary. Reopen it on another host with no tools or original binary installed. Verify every included link and every omission.

A second person should complete the tour in ten minutes using only the packaged help. That is a proposed usability target. Record where they get stuck, which labels they misunderstand and whether they can explain the evidence in their own words.

## What to do next

**Work across machines.** Run a [lightweight agent](docs/REMOTE_AGENT.md) on a Windows or Linux target and use either desktop to monitor it. Follow a resource spike to a running process, inspect its modules and threads, then request separate permission to debug it. Leave the heavy analysis on the viewer. Save a recording for offline review after disconnecting.

**Analyze either platform from either desktop.** Open a Windows application, its DLLs, PDBs and minidump on Linux. Open a Linux service, its shared libraries, DWARF and core dump on Windows. Follow the same evidence from a recorded slowdown to a stack frame, disassembly and pseudocode, even when some symbols are missing. The [cross-host requirements](docs/SHARED_SERVICES.md#windows-and-linux-cross-host-analysis) apply to every interface and keep offline analysis independent of a live target.

**One engine, four interfaces.** Every supported operation should be callable through the CLI, a keyboard-driven TUI, the GUI and Lua. A user can script a task, inspect the result in a terminal and open the same evidence visually. Graphical views must expose their underlying data and selection operations without requiring a display. This is the architecture goal, and the TUI is planned.

**Use the available cores while keeping the current selection responsive.** Disassemble independent functions, build indexes and decompile batches using a shared budget for CPU threads and worker processes. A user should be able to inspect one function immediately while a large background job continues. Results must agree with single-worker analysis.

The [repository structure](docs/architecture/REPOSITORY_STRUCTURE.md) records the source cutover. Use the [active backlog](ToDo.md) and [architecture plan](docs/MODULAR_ARCHITECTURE.md) to track the remaining work. Continue verifying repairs against the revision that contains them throughout migration.

| Order | Proposed scope | Deliverable and exit decision | Final step |
|---|---|---|---|
| **WU-51A** | Define the architecture and responsibilities first | Map source ownership and dependencies. Specify operation and worker contracts, integration order, fixtures and independent assignments before moving code. | [Re-scan changed code](docs/CODE_GUIDELINES.md#final-review) |
| **WU-51B–D** | Build the shared multicore runtime and migrate workflows | Demonstrate file opening, symbol validation, disassembly, batch decompilation and export through all four interfaces. Extend the same execution model to the other analysis workloads. | [Re-scan changed code](docs/CODE_GUIDELINES.md#final-review) |
| **WU-52** | Verify best practices, scaling and independent development | Enforce boundaries and measure speed, memory, responsiveness and reproducibility across worker counts. Test independent integration and the repairs described in [codequality.md](codequality.md). | [Re-scan changed code](docs/CODE_GUIDELINES.md#final-review) |
| **WU-53** | Verify the actual release candidate | Fresh Windows and Linux packages, version consistency, upgrade and clean-install tests, optional-provider absence, evidence redaction, and documentation matching the shipped behavior. Record skipped configurations. | [Re-scan changed code](docs/CODE_GUIDELINES.md#final-review) |
| **Next** | File identity, symbol coverage and portable findings | Build a shared overview for PE and ELF, explain compiler clues and missing symbols, then export a reviewed function finding for a friend to reopen offline. | [Re-scan changed code](docs/CODE_GUIDELINES.md#final-review) |
| **Follow-up** | Complete the two-build Photo Catalog investigation | Import a bounded recording, join sampled stacks to the correct build, compare functions and resource counts, then review and share the result. | [Re-scan changed code](docs/CODE_GUIDELINES.md#final-review) |
| **Then** | Improve analysis depth | Extend ABI-aware decompilation, optimized and stripped code, runtime-specific browsers and diagnostic profiling. Expand each feature when the fixture matrix supports its claims. | [Re-scan changed code](docs/CODE_GUIDELINES.md#final-review) |

No calendar dates or staffing assumptions are attached. The detailed [capability audit and acceptance tests](docs/CAPABILITY_AUDIT.md) explain the engineering work behind these milestones.

## Product boundaries

- **Useful immediately.** A portable Windows or Linux installation should open a file, show assembly, run the built-in analysis and read a report offline. Optional providers add capability and clearly report availability.
- **Explicit control.** Opening an executable never runs it. Distinguish passive inspection, sampling that might pause a target, and active debugging. Preserve the repository's opt-in control boundary.
- **Honest interpretation.** Prefer an unknown value with a reason to a plausible invented type, source line or function name. Decompilation reconstructs behavior and cannot promise original source.
- **Personal by default.** Keep projects local and portable. Make collaboration possible through reviewed files before considering a hosted service.
- **Fewer decisions for beginners, more evidence for experts.** Give the same answer at two depths. A short explanation should always lead to the raw evidence and a way to challenge it.
