# Changes

## Unreleased

### Added

- `peelf-index` exports an offline SQLite index of PE/PDB and ELF/DWARF builds. Query it with JSON Lines to trace callers and callees, follow thunks and inspect direct calls, indirect targets and possible tail calls.
- `peelf-index export` now shares `--threads` across image extraction, transfer scans and shard writes while preserving logical results. Add `--timings phases` to `export` or `merge` for per-phase microseconds as JSON Lines on stderr.
- In `--mode functions`, opt into [metadata-only PE providers](docs/index/README.md#metadata-only-pe-providers) with `"extraction":"metadata"` per image. Keep symbols, imports, forwarders and virtual tables without scanning the DLL's function bodies. The index remains queryable but incomplete (exit 3). Re-export with `"full"` to scan those bodies.
- Distinguish application, Windows, Microsoft runtime and third-party contributions on functions, calls and variable declarations. Call results separate dispatch, import requests, physical image locations and candidate bodies. Re-export for manifest ownership rules, section mappings and `lookup-variable` PDB data records.
- On x64, inspect compatible virtual implementations, receiver and argument values, pointer origins, escape evidence and possible callback invocations. Call-site answers distinguish exact destinations, sets closed under stated assumptions and open results.
- Call queries and graph walks now flag runtime choices and show the evidence for each target. On x64, a known address can survive a branch or conditional move even if the other arm is unknown. `flow_status` describes what you can follow, separately from strict proof.
- On Windows x64, `receiver_table_missing` warns when an independently identified virtual table is missing from a site's applicable set. A false flag does not certify completeness.
- On Windows x64, graph walks cross exception handling: `exception_transfer` rows link a function to its catch, cleanup, filter and `__finally` code, separately from calls. Unwind data that cannot be read is listed as a gap. `lookup-function` and call results show handlers and code with unknown entries. Linux landing pads are not read.
- On x64, call targets now follow pointer values through readable switch tables, loops and, on Windows, exception handlers. Each path can add a candidate; unknown paths stay visible.
- On x64, callbacks are now traced through functions that pass a parameter on unchanged, over any number of calls, tail jumps and incremental-link thunks. The call then lists the functions its callers supplied. Registering a callback is still not shown as calling it.
- On x64, a function pointer is now followed from where its address is taken to the call that uses it: through struct fields, globals, returned pointers and callbacks passed between an EXE and the DLLs in the manifest. The results are possible targets, and the call stays open. If nothing better is known, `field_writer` lists functions stored in the same field of the same class. An index grows by about 15%.
- `--mode functions` now records entry points and where function addresses are taken, so `roots` and `address-uses-of` work without a full audit. `evidence_scope` shows how much was read. Older functions indexes need a new export.
- Call queries now show imported functions that a virtual call or stored pointer can reach, even when the build omits their DLL. Each entry in `external_targets` has the module, name or ordinal, table slot and `provider_status`. Add the DLL and PDB to the manifest to continue into its body; the table slot and the body each keep their own module. Re-export for this evidence.
- PE imports and `GetProcAddress` lookups now follow up to 32 export forwarders across supplied modules, by name or ordinal. A missing or unsupported step stays visible, and an ambiguous one is never treated as verified.
- `import-providers` lists candidate DLLs for a PE import. Declare [Windows loader contexts](docs/index/README.md#windows-dll-provider-predictions) to predict a provider per target without running the program or searching the host. `call-targets` shows the predictions separately from runtime choices. A conflicting context can reopen an exact import proof; a prediction never establishes one. Re-export older indexes to a fresh directory.
- On Windows x64, a virtual call on the caller's own `this` no longer lists overrides from sibling classes. `receiver_limits` names the declaring and calling class and counts the excluded tables. The call stays open, and a class is excluded only if its RTTI layout contradicts the caller. Re-export for this evidence.
- Check dependency requests, possible providers and gaps in caller coverage before drawing conclusions about other callers.
- Relate source definitions to inline copies, folded bodies and split ranges. Supply hashed COFF objects, MSVC link maps and build records to clarify ownership and check removal claims.
- Inspect image protection declarations, Guard table membership and PDB frame and cookie records alongside variable locations.
- Compare indexed builds and query independently collected body counters without treating a static call as an observed execution.

See the [whole-image index quick start](docs/USER_GUIDE.md#144-whole-image-index) and [index reference](docs/index/README.md).

### Fixed

- Calls after a `switch` fallthrough, `catch`, `__except` or reassigning loop could be reported as `exact` or `closed` with only one of their possible targets. They now list each known target and stay open unless every path is known. A switch whose index is only partly checked, such as `cl` for `rcx`, also stays open. Re-export to a fresh directory to correct older indexes.
- Windows x64 virtual calls can now recover a target saved in a private stack slot across argument calls, and match receiver reloads from globals and fields. An intervening call that can overwrite a function pointer through its enclosing struct invalidates that evidence. A mutable receiver reload needs independent member-call evidence. These are candidates, not exact bindings. The saved target also survives a branch in the arguments, as in `p->f(a ? b : c)`.
- On x64, a function pointer saved on the stack is no longer reported as the `exact` target after a write that can replace it, such as an indexed store or a 16-byte vector store. Re-export to correct older indexes.
- Functions exports recognize more MSVC PDB virtual tables, including local classes, anonymous namespaces and lambda-based implementations. They also link tables for simple types in nested anonymous namespaces to their RTTI so the override appears in call queries. Re-export to a fresh directory for the new evidence and warnings.
- An x64 argument reloaded after a branch keeps its `stack_load` evidence. `argument_registers` and `stack_argument_paths` distinguish selected pointer values, their selectors and unknown arms from the load itself.
- A virtual call with both local and imported implementations no longer looks as if it has a single target. `runtime_choice` counts the imported function too. An imported pure-call trap in an abstract class's table sets `pure_virtual_slot` and is not counted. Two supplied copies of one DLL are not counted as a choice either: the import stays `ambiguous` and lists both bodies.
- An unresolved virtual call reports `receiver_table_not_recorded` when its class is known but no supplied image has a table for it or a recorded subclass. `receiver_table_not_identified` keeps its other cases. A pointer read from the function's own stack frame reports `local_writes_incomplete`.
- Windows x64 virtual calls now list overrides in classes that reach the declaring class through a virtual base of one of its derived classes, or that inherit their only virtual-base table.
- The Lua monitor library now builds with Visual Studio 2026 (MSVC 14.52). The fix does not change the Lua API.
- Index queries report thunk hops in traversal order. Pointer-flow summaries no longer infer an escape through an unverified pointer return.
