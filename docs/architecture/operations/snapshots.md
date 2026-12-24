# T3 · Frozen offline analysis snapshots

[Work package](handoff.md#implementation-tasks) · [Identity contract](contracts.md#2-snapshots-and-revisions) · [Public API](../../../libs/analysis/include/peelf/analysis/operations/snapshot.hpp) · [Construction](../../../libs/analysis/src/operations/snapshot.cpp)

## Using a snapshot

`peelf::operations::Snapshot` is the shared, read-only handle declared in T2. Keep a copy for the entire lifetime of any borrowed span, symbol pointer or image reference. Pass the handle by value to a thread. A worker process must receive a verified input and full `SnapshotId` through its own protocol.

`AnalysisSnapshot::open(reader, source)` reads the approved source once through storage. It includes embedded debug data and does no sidecar search. `from_bytes` accepts a retained `ByteLease` for an editor's effective image, edit revision and owned names, custom types and overrides. No editor callbacks or references cross the boundary.

`BinaryDissectionSession::open` uses `open_local` and returns the same backing snapshot from `session.snapshot()`. It preserves existing local discovery when no explicit files are supplied. Each session keeps its own mutable cross-reference, string, thunk and graph caches. Do not share the session itself between workers.

```cpp
auto opened = peelf::operations::AnalysisSnapshot::open(reader, source);
if (!opened) return std::unexpected(opened.error());
auto original = *opened;
auto enriched = original->with_symbols(ordered_files, stop);
if (!enriched) return std::unexpected(enriched.error());
auto next = *enriched;
// Compare the owner generation and the entire original ID before publishing next.
```

## Lifetime and revision rules

- A snapshot retains the entire image lease. Its image hash covers the container, and its slice index identifies the parser's actual selection. `select_slice` reuses the lease and clears slice-specific sidecars and annotations.
- `with_symbols` applies the whole explicit group in order. Failure leaves the original valid. `discover_symbols` requires a local image location and follows the existing best-effort discovery policy. A missing candidate leaves the same content identity. Discovery is never triggered by a catalog label.
- A new symbol revision shares the image and lease, copies the accepted records, then rebuilds RTTI, synthetic names and function extents. This lets a supplied symbol supersede an earlier inferred entry. The loader fingerprints the inputs consumed by the portable PDB and DWARF parsers. Ordered digests, provider IDs and versions contribute to the symbol identity. Relocating identical files does not change it.
- Names and overrides use address order. Type definitions, fields, aliases and variables retain input order. Counted strings and fixed-width little-endian integers keep the annotation digest independent of ABI and locale.
- Before publication, line records are sorted and deduplicated, and the address lookup index is built after the last synthetic symbol. Standalone, mutable `SymbolIndex` builders still require exclusive ownership until `prepare_for_readers()` completes. Never mutate a published index.
- Stop requests are checked around reads and construction stages. An in-progress parser or index build may finish before cancellation returns. No partial snapshot escapes. Retaining multiple revisions retains their indexes and debug data. The scheduler must budget those allocations separately from the shared image.

## Integration boundary

This supplies immutable inputs to subsequent operations. T4 owns function resolution, T5 and T6 own the structured disassembly and decompilation operations, and T10 owns dispatch and publication checks. The annotation payload is available to these consumers. The existing local dissection entry point has no editor overlay. A session generation remains external to content identity, so reopening identical bytes still requires an owner check.

## Verification

Run `ctest --test-dir <build> --output-on-failure -R "AnalysisSnapshotTest|MachOImageTest.Universal|SymbolIndex|DebugFileIdentity|HeadlessDissection|OperationContract"`. The [snapshot tests](../../../tests/unit/symbol_index_test.cpp) compare eight simultaneous first readers with a separately built serial reference. They cover file replacement, session closure, failed and incremental debug loads, identity changes and cancellation. The [Mach-O test](../../../tests/unit/macho_image_test.cpp) selects two architectures from one retained universal container.

The isolated T3 worktree based on `e6a5333` passed 33 focused tests per host. Both full Debug configurations had GUI builds disabled and warnings treated as errors.

| Host | Passed | Skipped | Failed |
|---|---:|---:|---:|
| Windows, MSVC 19.44 | 738 | 19 | 0 |
| Ubuntu 24.04 under WSL2, Clang 18 and libc++ | 761 | 22 | 0 |

A separate Linux build with `-fsanitize=thread -fno-omit-frame-pointer` ran `AnalysisSnapshotTest.*` with `TSAN_OPTIONS=halt_on_error=1`. All four tests passed. This run covers the snapshot tests only. The eight architecture validators and module boundary check also passed.

[Re-scan changed code](../../CODE_GUIDELINES.md#final-review) before committing any follow-up.
