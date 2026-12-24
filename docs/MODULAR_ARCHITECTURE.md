# Modular architecture and scriptable operations

**Implementation plan for WU-51 and WU-52** · [Repository structure](architecture/REPOSITORY_STRUCTURE.md) · [Backlog](../ToDo.md) · [Product vision](../PRODUCT_VISION.md)

The user can start in a shell, a terminal interface, a Lua script or the graphical viewer and perform the same supported work. Every product operation has a typed, testable contract and a noninteractive route. The contract governs the result, its evidence, the permitted effects and the failure behavior. Each interface decides how to present it.

This is the target design. The current launcher routes headless requests before loading the GUI. Monitoring already runs through one operation module for the CLI, TUI, GUI and Lua. The other operations, the unified catalog and the multicore scheduler still need implementation.

**First deliverable — architecture, organization and responsibility contracts.** Use the [source map](architecture/SOURCE_MAP.tsv) and §4 to verify responsibilities. Move each source directly to its owner and then update declarations, includes, consumers, build wiring and installation. Intermediate states may fail to compile. Remove obsolete paths without shims, forwarding headers, compatibility targets or duplicate source lists. Require both multithreaded and multiprocess execution for scalable analysis. Every operation declares what may run concurrently, what must stay ordered and how to verify the result.

## 1. Reorganize around responsibilities

Use one C++23 coordinator per application session, independently testable CMake targets, a bounded CPU thread pool and a supervised pool of worker processes. Use ordinary public headers and private implementation files first. Moving files is useful when it removes a dependency, clarifies ownership or makes a module independently buildable.

```text
CLI            TUI            GUI            Lua bindings
  └─────────────┴──────────────┴──────────────┘
                 Application operations
       Session owners and shared job scheduler
        ├─ CPU threads for independent tasks
        ├─ Worker processes and tool adapters
        └─ Ordered execution for shared state
             ┌──────────┼──────────────┐
      File analysis   Observations   Projects and reports
             └──────────┼──────────────┘
          Shared values and provider contracts
```

The launcher constructs the selected adapters and injects them through provider interfaces. Dependencies run downward. A domain library never calls a panel or parses command-line flags. No domain or application target requires a window, terminal, Lua state, GPU or display server. Keep the dynamic GUI boundary and verify GUI-disabled operation after the cutover.

Follow the [shared services and provider boundaries](SHARED_SERVICES.md). Centralize path conversion, file access, staged writes and host services. Select the host adapter, target session, image format and symbol reader independently. Keep common calculations in ordinary functions and register interchangeable implementations at startup.

| Ownership | Current source | Public responsibility |
|---|---|---|
| Shared values | [Target layout](../libs/foundation/include/peelf/foundation/target_layout.hpp), [Errors](../libs/foundation/include/peelf/foundation/error.hpp), [provenance](../libs/runtime/include/peelf/runtime/contracts/provenance.hpp), [capabilities](../libs/runtime/include/peelf/runtime/contracts/capability_matrix.hpp) | Typed addresses, target and revision IDs, evidence, availability, errors and operation descriptors |
| Storage and host services | [Owned input](../libs/storage/include/peelf/storage/bytes.hpp), [output transactions](../libs/storage/include/peelf/storage/output.hpp), [subprocesses](../libs/platform/include/peelf/platform/subprocess.hpp) | Own native paths, file and mapping lifetimes, output transactions, temporary workspaces, tool execution and OS resource wrappers |
| Images and symbols | [Images](../libs/images/include/peelf/images/common/binary_image.hpp), [debug loaders](../libs/symbols/src/discovery/debug_symbols.cpp) | Open immutable image revisions, translate addresses and validate symbol identity consistently across providers |
| Code analysis | [Function index](../libs/analysis/include/peelf/analysis/functions/function_index.hpp), [dissection](../libs/analysis/include/peelf/analysis/dissection/binary_dissection.hpp), [decompilers](../libs/analysis/include/peelf/analysis/decompile/decompiler.hpp) | Decode, index, inspect functions, build graphs and produce address-linked code with provider evidence |
| Runtime and recording | [Processes](../libs/runtime/include/peelf/runtime/contracts/process.hpp), [debug sessions](../libs/runtime/include/peelf/runtime/debugger/debugger.hpp), [snapshots](../libs/runtime/include/peelf/runtime/snapshots/process_snapshot.hpp) | Own session state and OS handles, serialize operations that require it, and publish immutable captured data |
| Remote access | [Lightweight agent and client](REMOTE_AGENT.md), native runtime and shared operation contracts | Run a headless agent on Windows or Linux. Let either viewer monitor, inspect and explicitly debug authorized running processes. Keep policy, OS handles and debugger cleanup on the target and expensive analysis on the viewer. |
| System monitoring | [System Monitor contracts](SYSTEM_MONITOR.md#widget-and-sampling-contracts), native providers and shared history | Collect host, device and workload data once per scope and interval. Serve the process picker, dashboards, terminal, scripts and recording through one query engine. Keep monitoring independent of opening a file or attaching a debugger. |
| Projects and delivery | [Project files](../libs/projects/include/peelf/projects/project.hpp), [patches](../libs/editing/include/peelf/editing/patches/patching.hpp), [comparison](../libs/analysis/include/peelf/analysis/comparison/binary_diff.hpp) | Validate revisions, transact edits, compare artifacts and persist verified outputs without depending on GUI layout |
| Application operations | Extract orchestration from [BinaryModel](../libs/application/include/peelf/application/sessions/binary_model.hpp), [headless dispatch](../frontends/cli/src/headless_cli.cpp) and UI callbacks | Resolve requests, check policy, manage jobs, coordinate domain modules and return owned results |
| Interfaces and integrations | [Launcher](../apps/viewer/src/launcher.cpp), current GUI, [Lua host](../frontends/lua/include/peelf/lua/scripting.hpp), TUI for monitoring | Map input to requests and results to text, structured data or interaction. Keep platform and provider SDK details private to adapters. |

These rows define ownership boundaries. Split a target further only when the dependency graph and tests justify it. Avoid a universal mutable model shared by all modules.

## 2. Define the contract before moving a feature

Each operation owns a versioned descriptor, typed request and result, examples, fixtures and failure tests. Use C++ values internally. Encode JSON at external boundaries. Use one discoverable catalog for CLI help, TUI actions, GUI commands and Lua documentation. Avoid four registries that drift independently.

| Contract element | Required decision |
|---|---|
| Identity | Stable operation ID, schema version, supported targets, provider requirements, compatibility and deprecation policy |
| Input | Explicit target, build or capture revision, address space, selector, options, limits and defaults. Resolve a UI selection before dispatch. |
| Output | Owned result or immutable snapshot handle, provenance, completeness, diagnostics, ordering and pagination. Distinguish empty, partial, unavailable and stale. |
| Errors | Stable machine code and human explanation. Use the existing expected-based result convention. Define retryability and preserve documented CLI exit codes. |
| Lifetime | Name the owner, valid revision, permitted concurrency and teardown order. Never publish a borrowed span into a worker queue or across session replacement. |
| Jobs | Progress, deadline, cancellation, terminal status and cleanup. Late results cannot overwrite a newer revision. Synchronous callers can wait without a UI event loop. |
| Parallelism | Declare task boundaries, dependencies, thread safety, process compatibility, affinity, resource estimates, ordering, replay safety and a single-worker reference path. |
| Publication | Identify the only writer for each cache, index, project or session. Define stable merge keys, conflict resolution, invalidation and the point at which a result becomes visible. |
| Effects | Declare read, output, project edit, target interruption or active control. Enforce authorization centrally, including Lua. Never silently escalate permissions or wait for a GUI dialog in batch mode. |
| Persistence | Validate and stage before commit. A failed action preserves the old model, previous file and recovery state. Repeating a query is safe. Never automatically retry a state-changing command. |

**Example contract, proposed `function.inspect` v1.** Supply an image revision, module, unambiguous symbol or typed address, debug-file policy and requested detail level. Return identity, ranges, alternative names, origin, signature, variables, references, statement ranges, omissions and provider. Ambiguous selectors return candidates without silently choosing one. A missing optional sidecar permits an explicitly partial result. A mismatched explicit sidecar reports a validation error.

Implement `--dissect` directly through the operation while preserving its documented schema and options. A TUI selection, GUI action and Lua call should dispatch the same operation. Given the same fixture, revision, provider, permissions and options, compare normalized results field by field. Do not normalize away addresses, data origin, type differences or missing records.

## 3. Make the product usable without a GUI

| Workflow | CLI and automation | TUI and GUI |
|---|---|---|
| Navigate and analyze | Stable selectors, range queries, structured output, batch inputs and explicit pagination | Search and select objects, inspect details and move backward without losing context |
| Graphs, maps and timelines | Export nodes, edges, intervals, tile summaries, underlying records and selected ranges | Navigable trees, tables and ranges in the terminal. Interactive graphical views use the same data and selection operations. |
| Long-running sessions | One-shot commands for isolated work. A documented session mode accepts a stream of versioned requests with request IDs, progress and cancellation. | Attach views to jobs, change filters or close a view without implicitly changing target state. |
| Remote machines | Use an explicit authenticated connection and target instance. Query permitted operations, subscribe, inspect, record and close. Run scripts on the viewer. | Show the host, connection state, observation age, current access and control owner. Keep debugger requests separate from ordinary monitoring. |
| Edits and control | Explicit inputs, preview, capability check, revision check, commit or rollback and inspectable failure | Show the identical preview and effect before confirmation. Passive inspection stays available independently of active control. |

For one-shot commands, reserve stdout for requested results and stderr for diagnostics. Support quiet, noninteractive operation with deterministic output and documented exit behavior. In a structured session, frame events and final results explicitly. A missing required argument in batch mode returns a useful error immediately. Lua calls typed operations through bindings without launching the CLI or scraping text.

Only presentation details such as docking and font selection are specific to a frontend. If a chart supports selecting an interval or retrieving underlying data, those actions are scriptable. Missing target or provider support returns the same capability reason everywhere.

## 4. WU-51 migration sequence

### WU-51A design checkpoint

Prepare the following artifacts against the revision that includes the ongoing repairs. The [source homes](architecture/REPOSITORY_STRUCTURE.md#source-homes) define file placement. These tables describe responsibility and future capability requirements. The checkpoint remains open until the inventory and assignments are complete.

- [ ] **Map shared services.** Inventory duplicate helpers and native calls. Approve [contracts, owners and provider selection](SHARED_SERVICES.md#registration-and-selection), the direct replacement for each caller and the provider substitution test.
  - [ ] [Re-scan changed code](CODE_GUIDELINES.md#final-review) before committing.
- [ ] **Separate host and target.** Approve the [two-way Windows and Linux analysis matrix](SHARED_SERVICES.md#windows-and-linux-cross-host-analysis). Assign the target description, filesystem mappings, offline dependency isolation and cross-host fixtures to named owners. Require workers to preserve target identity and ABI.
  - [ ] [Re-scan changed code](CODE_GUIDELINES.md#final-review) before committing.
- [ ] **Approve runtime observation.** Follow the [process sampling contract and native validation plan](PROCESS_RUNTIME.md). The session owner controls target identity and capture order. Linux and Windows providers return bounded observations. Analysis workers receive immutable records. Prove repeated sampling in WU-51C.
  - [ ] [Re-scan changed code](CODE_GUIDELINES.md#final-review) before committing.
- [ ] **Approve remote sessions.** Define the [agent boundary](REMOTE_AGENT.md), protocol versions, identity and local access rules, control lease, failed-detach recovery, performance budgets and four viewer/agent test pairings. Keep this protocol separate from local analysis-worker jobs.
  - [ ] [Re-scan changed code](CODE_GUIDELINES.md#final-review) before committing.
- [ ] **Map operations.** List every existing action, current entry points, affected files, side effects, providers, tests and availability in each interface. Mark missing routes and genuine presentation-only actions. Record the baseline revision and known failures.
  - [ ] [Re-scan changed code](CODE_GUIDELINES.md#final-review) before committing.
- [x] **Map dependencies.** The [source map](architecture/SOURCE_MAP.tsv) and [module guide](architecture/REPOSITORY_STRUCTURE.md) record the direct cutover. [CMake](../cmake/Modules.cmake) checks link order and the [boundary test](../tests/contracts/module_boundaries.py) checks translation unit ownership and includes. Run these checks alongside domain tests for each new module. [Review on change](CODE_GUIDELINES.md#final-review)
- [ ] **Define contracts.** Specify request, result, evidence, error, lifetime, concurrency and compatibility rules from §2. Include the worker protocol in §5, fixture inputs, expected outputs and at least one failure case per boundary.
  - [ ] [Re-scan changed code](CODE_GUIDELINES.md#final-review) before committing.
- [ ] **Assign responsibility.** Give each work package one accountable maintainer or agent role, a reviewer from a consuming module, explicit file scope, upstream prerequisites, integration order, test commands and the [final review step](CODE_GUIDELINES.md#adding-work). Resolve overlapping write scopes before dispatch.
  - [ ] [Re-scan changed code](CODE_GUIDELINES.md#final-review) before committing.
- [ ] **Agree on verification.** Define the single-worker reference results, representative performance corpus and resource budgets. Specify how CLI, TUI, GUI and Lua will demonstrate parity. Review the design against the product workflows and record unresolved decisions.
  - [ ] [Re-scan changed code](CODE_GUIDELINES.md#final-review) before committing.

### Ownership and integration

| Accountable role | Owns and may change | Required handoff | Final step |
|---|---|---|---|
| Architecture and integration | Public contract versions, operation catalog, target graph, top-level build files and migration order | Publish the common interfaces, compatibility policy and example consumer. Coordinate changes that affect several teams. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| Foundation, storage and host services | Path and text boundaries, byte owners, native I/O adapters, staged writes and host resources | Publish narrow contracts, fake storage and clock fixtures, and failure tests before provider teams begin parallel implementation. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| Execution runtime | Scheduling, CPU and memory accounting, worker protocol, cancellation, process supervision and job telemetry | Supply a deterministic executor, fake worker and failure tests for all domain owners. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| Images and symbols | Immutable image revisions, symbol matching, address translation and frozen lookup tables | Give analysis owners a read-only snapshot and identity fixtures. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| Disassembly and indexing | Decode contexts, function discovery, control-flow graphs, cross-references and deterministic merging | Publish immutable function and graph records for decompilation and navigation. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| Decompilation and types | Built-in lifting, type analysis, external provider capabilities, workspace ownership and output ranges | Publish per-function results with provider identity, completeness and source mapping. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| Runtime inspection | Live and dump sessions, capture ordering, target control and session teardown | Supply owned captures and explicitly ordered operations. Retain OS handles and control authority here. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| Remote agent and client | Agent packaging, authenticated transport, policy enforcement, session lifecycle and remote operation adapters | Coordinate with runtime owners on debugger cleanup and monitor owners on sampling. Publish a simulated endpoint, compatibility fixtures and cross-platform integration tests. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| System monitoring | Host and device provider interfaces, subscription scheduling, instance history, grouped queries and widget definitions | Integrate native samples with the runtime inspection owner. Provide a replay fixture for all interfaces. Keep layout and rendering with interface owners. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| Projects and reports | Transactions, durable storage, version migration, report formats and output publication | Verify that interruption or worker failure cannot replace an existing artifact with incomplete output. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| Interface owners | Separate CLI, TUI, GUI and Lua bindings and their own presentation tests | Consume published operations and demonstrate equivalent results without duplicating analysis. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| Quality and performance | Shared fixtures, benchmark methodology, cross-interface tests and release evidence | Independently report parity, scaling, memory, failure recovery and unsupported configurations. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |

One contributor can fill several roles. Each shared file has one editor for a given change. A provider proposes a contract change with examples, a consumer reviews it, and integration publishes the accepted version before dependent implementations proceed. Independent agents work against those versions and fixture providers. Keep shared build wiring out of their individual change sets.

### WU-51B onward · Implementation after the checkpoint

1. **WU-51B · Establish the common runtime.** Capture characterization tests. Verify that [viewer CMake](../apps/viewer/CMakeLists.txt) and [test CMake](../tests/CMakeLists.txt) link their owning targets. Implement the single-worker reference executor, thread pool and supervised worker processes behind the same job contract. Verify failure and cancellation with small synthetic tasks.
   - [Re-scan changed code](CODE_GUIDELINES.md#final-review) before committing.
2. **WU-51C · Prove a complete workflow.** Open file → validate symbols → decode functions → decompile a selected batch → export. Exercise a Windows PDB and a stripped ELF with matching and mismatched symbols. Compare single-worker, threaded and multiprocess results. Test the library, installed CLI, Lua, keyboard-driven TUI and GUI. Build and test the three non-graphical routes with the GUI disabled.
   - [Re-scan changed code](CODE_GUIDELINES.md#final-review) before committing.
3. **WU-51D · Migrate by domain.** Move navigation and queries, indexing and graphs, projects and reports, then observations and execution control. Preserve existing commands and saved formats. Remove duplicates in the same change as their replacement. Close every operation inventory gap with a documented route and parity tests. A generic command runner can provide early coverage.
   - [Re-scan changed code](CODE_GUIDELINES.md#final-review) before committing.

## 5. Multicore execution contract

### Current constraints

The [reference scanner](../libs/analysis/include/peelf/analysis/references/reference_index.hpp#L239), [binary differ](../libs/execution/include/peelf/execution/jobs/async_binary_diff.hpp#L115) and [decompile controller](../libs/execution/include/peelf/execution/jobs/decompile_controller.hpp#L105) have individual workers. The current [graph](../frontends/cli/src/headless_cli.cpp#L2323) and [function](../frontends/cli/src/headless_cli.cpp#L2945) batch loops process requests sequentially. Running those loops concurrently on the same mutable session would expose [lazy indexes and a CFG cache](../libs/analysis/include/peelf/analysis/dissection/binary_dissection.hpp#L307), [mutable symbol spans](../libs/symbols/include/peelf/symbols/index/symbol_index.hpp#L87) and [provider workspace locking](../libs/analysis/src/decompile/ghidra_decompiler.cpp#L643). Establish ownership and freeze or isolate these structures before fan-out.

### Work placement

| Workload | Parallel unit and placement | Required ordering or reconciliation |
|---|---|---|
| Disassembly | CPU threads decode independent functions or verified entry ranges. Give each worker its own decoder, architecture and mode settings, instruction buffers and scratch space. Processes can handle independent images or large isolated batches. | Never split variable-length code at arbitrary byte offsets. Preserve mode transitions, delay slots and overlapping candidate paths. Keep dependent streams sequential until boundaries are known. Merge by image revision, slice, mode and address. |
| Function discovery, CFG and cross-references | Start from known entries. Workers return local blocks, edges, references and new candidates. Schedule newly discovered work in bounded rounds. | A single index owner deduplicates candidates and resolves conflicts in stable order. Report unfinished regions when a work limit is reached. Publish immutable index generations. |
| Built-in decompilation | Batch independent functions across threads or worker processes using frozen graphs, types and source metadata. Give a selected function priority over background batches. | For interdependent summaries, group mutually recursive functions, process independent groups together and reconcile each group in bounded passes. Report unresolved types. Preserve request order in batch output. |
| External decompilers | Supervise provider processes. Reuse a warm worker only where supported. Separate independent images and workspaces. Budget each provider's internal CPU and memory use. | Respect provider concurrency limits and exclusive workspace access. Keep one writer per mutable project. When a provider cannot safely parallelize one image, parallelize other images or independent analysis instead. |
| Strings, search and statistics | Divide independent ranges or tiles across threads. Carry decoder state or overlap bounded patterns at boundaries. | Attribute each match to one range. Count adjacent byte pairs at boundaries exactly once. Use a sequential path for patterns without a safe partition strategy. |
| Symbols, comparisons and reports | Parse independent modules in parallel. Compute per-function fingerprints and candidate scores locally. Parallelize read-only report preparation. | Resolve competing matches centrally. Use stable ordering and one transactional writer per destination. |
| Live, dump and debugger work | A session owner serializes target access that requires affinity. Analyze immutable captures concurrently. Give concurrent dump readers independent buffers. | Never distribute live control handles, pause ownership or mutable session pointers to compute workers. Order edits, target actions and cleanup explicitly. |

### Scheduling and resource limits

- Use one total compute budget across local threads and child processes. Estimate available CPUs from host restrictions, affinity and quotas where available. Fall back to one when unknown. Reserve interactive capacity on larger machines and let batch mode use the available budget. Bound queued work, in-flight result bytes, mappings and provider memory separately.
- Proposed controls are `--jobs auto|N`, `--workers N` for managed analysis processes and `--memory-budget-mib N`. Expose equivalent settings through every interface. A worker with four compute threads consumes four slots. An eight-slot example can run four local threads plus two two-thread workers. Do not create a full-size pool in every child.
- `--jobs 1 --workers 0` selects the serial reference path for built-in analysis. Required external tools still run as supervised children and consume budget. Advertise effective limits and any provider whose internal parallelism cannot be enforced. Validate conflicting settings before starting work.
- Schedule ready tasks by dependency, cost and priority. Favor selected functions, give background work a fair share, combine tiny tasks and split skewed batches. Avoid blocking a pool thread on work queued behind it. Deduplicate identical in-flight requests and cancel shared work only after its last subscriber leaves.
- A single short function may finish fastest locally. Compare worker startup, transport and cache costs before dispatch. CPU utilization alone is not a success criterion.

### Worker process and publication rules

1. Negotiate protocol version and provider capabilities. Send bounded, length-checked messages containing job ID, attempt, operation version, immutable input identity, revision, task range, options, limits and deadline. Use read-only mappings for large snapshots. Validate the exact input revision. Never send C++ object layouts or process-local pointers.
2. Return progress and sequenced result chunks followed by one terminal outcome. Validate sizes, job ownership, sequence and revision before accepting data. Keep diagnostics separate from protocol messages. Bound pending results when consumers are slow.
3. The coordinator alone publishes shared indexes, caches and files. Include image and edit revision, architecture/mode, debug and type revision, provider version and relevant options in cache identity. Discard late results after reload, edits or cancellation. Stable reductions and original request ordinals keep output reproducible.
4. Propagate cancellation and deadlines to queued tasks, active threads and children. Stop admission, drain or discard pending output, join local work and reap failed children. Reuse the [bounded subprocess lifecycle](../libs/platform/include/peelf/platform/subprocess.hpp) where applicable. Treat a crashed worker as a failed attempt. Retry only explicitly replay-safe read-only tasks within a bounded policy. Never replay a commit or external control action automatically.
5. Test worker crash, incompatible protocol, truncated response, memory pressure, stale generation, provider timeout and cancellation during shutdown. Each job ends once with a usable error or a validated result. No orphaned process, leaked workspace, incomplete file replacement or abandoned session pause is acceptable.

## 6. WU-52 quality and parallel development

Apply safeguards during extraction, then audit the resulting boundaries against C++23, the C++ Core Guidelines and Effective Modern C++. Cover move-only resources, accurate exception guarantees, checked arithmetic, aggregate work limits, Unicode paths, cancellation, synchronization, rollback and failure injection. Enforce dependency direction in the build. Run the repository's standard warnings-as-errors builds, tests, static analysis and applicable sanitizer suites.

**Measure scaling against the serial reference.** Run identical disassembly, reference indexing, built-in decompilation, external-provider and comparison workloads at 1, 2, 4, 8 and the available CPU limit where feasible. Include one large image, many small images, a mixed-size function batch and an interactive request during background work. Compare local threads, processes and mixed execution. Separate cold and warm caches, record machine and provider details, and repeat trials.

| Acceptance question | Required evidence |
|---|---|
| Same answer? | Compare normalized outputs, order, completeness, source ranges, diagnostics and cache identities. Exclude only documented volatile metadata. Test shuffled completion and duplicate requests. |
| Useful speedup? | Report median elapsed time, speedup against one worker, functions and bytes per second, CPU time, peak memory across processes, startup and transfer costs. Require a repeatable throughput gain on representative parallel workloads before choosing a faster default. Explain scaling limits. |
| Still responsive? | Measure p95 time to first useful result, selected-function latency and cancellation latency under load. Compare with the [product budgets](CAPABILITY_AUDIT.md#proposed-performance-and-usability-targets). |
| Bounded and recoverable? | Exercise constrained and single-core environments, race detection on supported builds, forced failures, simultaneous clients and shutdown. Record queue maxima, abandoned jobs and remaining child processes. |

**Ready for parallel work** means two contributors can build and test their assigned modules independently against the published contracts, then integrate without editing each other's private files. The release gate additionally checks feature parity, backward compatibility, cancellation, failure recovery and clean installations on Windows and Linux.

- [ ] Before committing, [re-scan changed code](CODE_GUIDELINES.md#final-review) and record the results.
