# Repository structure and module ownership

[Architecture](../ARCHITECTURE.md) · [Work plan](../../ToDo.md) · [Source map](SOURCE_MAP.tsv) · [Provider contracts](../SHARED_SERVICES.md) · [Execution plan](../MODULAR_ARCHITECTURE.md)

**Direct cutover from `2a97d29`.** Each implementation has one source home and one production target. Move files to the owning family first. Then update declarations, includes, callers, CMake definitions, tests, installation and CI together. A broken intermediate build is acceptable. The completed change must meet the project’s build and test gates. See [cutover validation](CUTOVER_VALIDATION.md) for the tested configurations and remaining limits.

Do not leave forwarding headers, compatibility targets, duplicate source lists, old include roots or parallel implementations to preserve temporary buildability. Keep documented commands, saved formats and externally observable behavior through the owning implementation. The source map covers all 386 files tracked under `apps/`, `libs/` and `tests/` at the baseline. Repeated rows show splits or merges. Translation units name their build target, other rows name their owning directory. Keep this as a historical record of the cutover. The [module test](../../tests/contracts/module_boundaries.py) checks current files independently.

## Source homes

```text
apps/viewer/           launcher, branding and provider resources
apps/ghidra_engine/    helper program with the bundled Ghidra decompiler
frontends/
  cli/                 headless command binding, help and exit codes
  gui/                 workspace, panels, rendering and graphical resources
  lua/                 scripting engine and bindings
  tui/                 terminal dashboard
libs/
  foundation/          target layout, errors, availability, byte readers, hashes
  platform/            runtime paths and subprocess management
  storage/             mapping and transactional writes
  images/              common image model, PE, ELF, Mach-O, mapping, dependencies
  symbols/             PDB, DWARF, discovery, demangling and indexing
  runtime/             contracts, processes, debugger, dumps, GDB, stacks,
                       internals, memory, snapshots and timeline
  monitoring/          shared sampler, history, queries, recordings, replay and streams
  analysis/            decoding, disassembly, functions, references, strings,
                       graphs, types, languages, decompilation, comparison,
                       dissection, audit, signatures and byte visualization
  editing/             patches, assembly and previews
  execution/           analysis job controllers and script transactions
  application/         sessions, batch and monitor operations, navigation
  projects/            saved project and recent-file state
  reports/             graph rendering, inspection and script reports
tests/
  unit/ contracts/ integration/ system/ fixtures/ fuzz/
```

A family’s public include root is `include/`. Use `<peelf/<family>/<area>/<header>.hpp>` or omit the area for a top-level header. Implementations belong in `src/` under the matching area. A shared directory name does not grant access to another target’s private implementation. Keep third-party software under `third_party/`, build policies in `cmake/`, fixture tooling under `bin-matrix/`, `scripts/` and `docker/`, and build artifacts under `out/`.

## Ownership decisions

| Source before cutover | Responsible owner now | Review boundary |
|---|---|---|
| Core error, reader, mapping, file transaction and subprocess helpers, viewer runtime paths | Foundation, storage and platform | Use typed results and scoped resources. Keep text conversion separate from target-specific path interpretation. |
| Core format loaders and viewer PE model definitions | Images | Own file versus mapped layouts, slice selection, byte order and address translation. Keep dependency resolution isolated from format parsing. |
| Core PDB, DWARF and demangling plus viewer symbol and type records | Symbols | Separate discovery and identity matching from reader implementation. Select the target format independently of the host. |
| Native process code, debugger, dump, GDB, snapshots and timeline | Runtime | Own process resources and serialized session control. Keep native Linux and Win32 sources separate. Export immutable observations to consumers. |
| Viewer disassembly, indexes, graph construction, structure interpretation, decompilers and core analytical engines | Analysis | Publish reusable data and per-provider evidence. Keep graph drawing in GUI rendering and DOT export in reports. |
| Core patching, assembler and viewer preview tools | Editing | Own staged changes and validation. Keep native file replacement in storage and commit decisions with the session owner. |
| Viewer `BinaryModel`, navigation, project persistence and background controllers | Application, projects and execution | Separate session lifetime, selection, saved state and job lifetime. Do not persist native handles or issue UI callbacks from analysis code. |
| Launcher, headless dispatch, Lua host, panels and Vulkan sources | Viewer and frontend owners | Keep launcher startup separate from the dynamically loaded GUI. Portable workspace logic must be testable without a window or GPU. |
| Former flat test sources | Quality and domain owners | Link production targets. Exercise public contracts, integrations and installed products without recompiling private production sources inside test or fuzz targets. |

## Dependency direction

The following build layers run from providers to consumers. Each target may use only earlier layers. The rows group responsibilities and do not imply every target uses every lower one. See the [library build](../../libs/CMakeLists.txt) and family CMake files for direct dependencies. This graph describes build ownership, independent of which dynamic module is loaded at runtime.

| Layer | Production targets | Reason for the boundary |
|---|---|---|
| 0 | `peelf_foundation` | Target layout, checked readers and errors usable without image or process libraries |
| 1 | `peelf_storage`, `peelf_platform`, `peelf_images`, `peelf_step_decoder` | OS and file services, image parsers and isolated instruction decoding for step-over |
| 2 | `peelf_runtime`, `peelf_symbols`, `peelf_project_io` | Sessions and snapshots, symbol providers and project storage independent of higher-level project state |
| 3 | `peelf_dependencies`, `peelf_editing`, `peelf_monitoring` | Publish process frames and replay recordings. Resolve dependency graphs using image and runtime facts. Own assembly and patch staging. |
| 4 | `peelf_monitor`, `peelf_tui` | Monitor operations shared by every interface, and the terminal dashboard on top of them |
| 5 | `peelf_heatmap`, `peelf_script_transactions` | Memory overlays and script transaction state consume editing and session contracts |
| 6 | `peelf_analysis` | Indexing, graph construction, comparison, disassembly, decompilation and audit |
| 7 | `peelf_execution`, `peelf_reports`, `peelf_projects`, `peelf_preview`, `peelf_lua` | Dispatch jobs, export graphs, persist project data, preview edits and bind Lua |
| 8 | `peelf_application`, `peelf_batch` | Session operations and non-interactive graph and script operations |
| 9 | `peelf_workspace`, `peelf_cli` | Portable workspace models and command parsing |
| 10 | `peelf_viewer`, `peelf_gui` | Launcher and optional graphical module. The launcher links the CLI and loads the GUI dynamically. |

The session-facing parts of disassembly, patching, projects and structure reading live under `libs/application/src/operations/`. [Batch operations](../../libs/application/include/peelf/application/operations/batch.hpp) accept typed options and share the project codec with sessions. Callers supply a [script executor](../../libs/execution/include/peelf/execution/scripts/script_transaction.hpp) to both paths. Lua stays in the frontend. Scripts preserve supported project extensions on save and use the same rejection rules as interactive loads for unknown extensions.

[Inspection](../../frontends/cli/src/inspection_cli.cpp) uses the analysis API and [serializers](../../libs/reports/include/peelf/reports/inspection.hpp) independently. [Call graph construction](../../libs/analysis/include/peelf/analysis/graphs/call_graph.hpp), [Graphviz export](../../libs/reports/include/peelf/reports/graphs/graphviz.hpp) and [interactive layout edits](../../frontends/gui/include/peelf/gui/rendering/layout_edit.hpp) have separate owners. Monitoring has one [operation module](../../libs/application/include/peelf/application/operations/monitor/run.hpp) for the CLI, TUI, GUI and Lua. A common catalog for the other operations is still planned. Step-over currently uses Capstone. A future monitoring-only agent must avoid pulling the full runtime dependency chain into a minimal deployment.

- Use C++23 library targets and scoped headers. Names normally follow `peelf_<family>`. Separate targets such as `peelf_workspace`, `peelf_dependencies` and `peelf_step_decoder` isolate dependencies that do not belong to an entire family. Link optional SDKs only where consumed.
- Keep the dependency graph acyclic. If a reader needs session data, pass a bounded read interface or immutable snapshot. If multiple domains share target layout, identifiers or status, move the common value below its consumers. Do not introduce a reverse dependency or a global service locator.
- Keep provider selection at composition boundaries. Avoid a shared domain header that pulls in Lua, Vulkan, a graphics context or the whole application model. Review header-level coupling separately from linker success. In particular, check model-dependent disassembly, patch previews, project state, graph camera types and platform-specific debug readers.
- Keep on-disk image analysis independent of local process access. Supply captured module facts to the dependency resolver. Foreign captures never fall back to a local PID. Follow the [cross-host acceptance matrix](../SHARED_SERVICES.md#windows-and-linux-cross-host-analysis).

## File and symbol build

Use this configuration for an offline build without Capstone, AsmTK, Lua, GoogleTest or a graphics SDK. The Windows build can still discover a local DIA SDK. The image readers remain independent of the live dependency resolver.

```sh
cmake -S . -B out/files -DPEELF_BUILD_ANALYSIS=OFF -DPEELF_BUILD_VIEWER=OFF -DPEELF_BUILD_TESTS=OFF -DPEELF_BUILD_GUI=OFF
cmake --build out/files --parallel
```

Use a C++23 toolchain matching the project presets. For a complete headless viewer leave analysis enabled and turn off only `PEELF_BUILD_GUI`. [CMake](../../cmake/Modules.cmake) checks the dependency order during configuration. With tests and Python enabled, run `ctest --test-dir <build> -R Architecture.ModuleBoundaries` to check source ownership and include boundaries across host configurations.

## Planned extensions

Reserve these responsibilities in the design. Add targets with their first implementation. The cutover alone does not deliver the following features.

| Planned location | Responsibility and dependency limit | Final step |
|---|---|---|
| `libs/execution/` and `apps/worker/` | Shared scheduler, bounded thread pool and supervised local workers for independently schedulable analysis. Pass immutable jobs, publish deterministic results and leave session authority with the owner. | [Re-scan changed code](../CODE_GUIDELINES.md#final-review) |
| `libs/remote_contracts/`, `libs/remote_client/` and `apps/agent/` | [Remote agent](../REMOTE_AGENT.md) with independent permissions for monitoring, inspection and debugging. Keep remote transport and authorization separate from local workers. Limit the target build to necessary native providers and transport. Keep heavy analysis on the viewer. | [Re-scan changed code](../CODE_GUIDELINES.md#final-review) |

## Integration rules

1. Assign a single editor to each family and a consuming reviewer for its public contract. The integration owner controls target names, shared build options, dependency discovery, installation and CI. Resolve shared headers before dispatching independent changes.
2. Verify the final source map, then update all consumers directly. Check package resource destinations, generated shader references, test fixture paths, compiler and lint input lists and installed-headless startup. Remove stale include roots and obsolete target references.
3. Configure fresh build directories. Run Windows MSVC and Linux Clang builds, including GUI-disabled mode, with warnings as errors. Run unit, contract, integration and system tests plus applicable static analysis, sanitizers and fuzz smoke checks. Report failures and skips separately from historical results.
4. Compare existing CLI output, project round trips and symbol resolution on PE, ELF and Mach-O fixtures. Exercise the installed CLI without a display and check the GUI loads its resources. Apply worker, monitor and agent acceptance tests as those features arrive. Record platform-specific gaps explicitly.
5. Before committing, [re-scan changed code](../CODE_GUIDELINES.md#final-review) and record the results.
