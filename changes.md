# Changes

## Unreleased

### Added

- `peelf-index` exports an offline SQLite index of PE/PDB and ELF/DWARF builds. Query it with JSON Lines to trace callers and callees, follow thunks and inspect direct calls, indirect targets and possible tail calls.
- On x64, inspect compatible virtual implementations, receiver and argument values, pointer origins, escape evidence and possible callback invocations. Call-site answers distinguish exact destinations, sets closed under stated assumptions and open results.
- Call queries and graph walks now flag runtime choices and show the evidence for each target. On x64, a known address can survive a branch or conditional move even if the other arm is unknown. `flow_status` describes what you can follow, separately from strict proof.
- Check dependency requests, possible providers and gaps in caller coverage before drawing conclusions about other callers.
- Relate source definitions to inline copies, folded bodies and split ranges. Supply hashed COFF objects, MSVC link maps and build records to clarify ownership and check removal claims.
- Inspect image protection declarations, Guard table membership and PDB frame and cookie records alongside variable locations.
- Compare indexed builds and query independently collected body counters without treating a static call as an observed execution.

See the [whole-image index quick start](docs/USER_GUIDE.md#144-whole-image-index) and [index reference](docs/index/README.md).

### Fixed

- The Lua monitor library now builds with Visual Studio 2026 (MSVC 14.52). The fix does not change the Lua API.
- Index queries report thunk hops in traversal order. Pointer-flow summaries no longer infer an escape through an unverified pointer return.
