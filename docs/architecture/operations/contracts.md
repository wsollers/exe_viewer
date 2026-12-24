# Offline analysis operation contracts

[Inventory](inventory.json) · [Examples](examples.json) · [Handoff](handoff.md) · [Migration plan](../../MODULAR_ARCHITECTURE.md#4-wu-51-migration-sequence)

These contracts cover one workflow: open a local image, load symbols or continue without them, disassemble a function, decompile a batch, export the results. They apply equally to the CLI, GUI, Lua and the planned TUI.

**Status.** Everything under a "Proposed" heading is a design for review. No code implements it. Everything under "Today" describes baseline `3433f23cc8150dd88095479ad441ddec57d318a6`. "Observed" means seen in a run recorded in the [inventory](inventory.json) as `OBS-nn`. Other statements about today come from reading the source.

## 1. Rules every operation follows

1. A caller supplies every input in the request. An operation never reads a GUI selection, a current view or a settings file.
2. An operation runs against one immutable analysis snapshot and names it in the result.
3. Results own their data. No result holds a span, pointer or reference into a session.
4. Batch results are ordered by request ordinal, never by completion time.
5. Every requested item gets exactly one outcome. An item is never dropped or moved elsewhere because it failed.
6. Errors carry a stable code. Message text is for people and may change.
7. An explicit choice of file, provider or address is honored or refused. It is never replaced silently.

## 2. Snapshots and revisions

### Today

- `BinaryDissectionSession` owns one image, its symbols and several caches. It has no revision number. `decompile_function` is const. `dissect_function`, `harvest_xrefs` and `trace_to_sinks` fill caches while they run.
- `SymbolIndex` sorts its spans on first lookup through mutable members, so two threads must not make the first lookup together even through a const reference.
- The GUI keeps `content_generation`, `edit_revision` and `annotation_revision` in `BinaryModel`. `DecompileValidationStamp` combines the target, file generation, edit revision and a snapshot revision. The snapshot revision mixes several counters into one integer, so two different states can in principle share a value.
- `BinaryModel::load_file` reads the file into memory and then opens the path again through `PagedBinaryImage::open`. A file replaced between the two reads gives the session two different inputs.

### Proposed

```cpp
struct SnapshotId {
    std::string image_sha256;          // whole input file, including every slice
    std::uint32_t slice_index = 0;
    std::uint64_t edit_revision = 0;   // staged byte changes
    std::string symbols_sha256;        // accepted symbol sources in load order, and options
    std::string annotations_sha256;    // names, types and overrides that affect output
    bool operator==(const SnapshotId&) const = default;
};
```

- `AnalysisSnapshot` is a `std::shared_ptr<const ...>` holding the image bytes, parsed image, sorted symbol index, function index, line table and types. All lazy indexes are built before it is published.
- Compare every field of `SnapshotId`. Do not compress it into one integer.
- `image.open` reads the file once. The hash, parser and editable image all use those bytes.
- `symbols.load` and `symbols.discover` return a new snapshot. The input snapshot stays valid and unchanged.
- A session also has a local generation counter that grows on each open, slice change or close. It detects replacement by an identical file. It is meaningless outside the session and is not part of `SnapshotId`.
- A job holds its snapshot by shared ownership. Closing a session does not invalidate memory a job is reading.

`TargetInstanceId`, `CaptureStamp`, `Observed<T>`, `Evidence` and `ProvenanceTag` in [provenance.hpp](../../../libs/runtime/include/peelf/runtime/contracts/provenance.hpp) remain the evidence types. `SnapshotId` adds the symbol and annotation state they do not carry.

## 3. Requests and results

### Proposed common shape

```cpp
template <class Input, class Options>
struct OperationRequest {
    std::string request_id;                  // unique within the caller's session
    std::shared_ptr<const AnalysisSnapshot> snapshot;   // absent only for image.open
    Input input;
    Options options;
    OperationLimits limits;                  // deadline, result bytes, instruction or item count
};

enum class OutcomeStatus { Complete, Partial, Failed, Cancelled, Stale };

template <class T>
struct OperationResult {
    std::string operation;
    std::uint32_t version = 1;
    std::string request_id;
    SnapshotId snapshot;
    OutcomeStatus status;
    std::optional<T> value;                  // may be present with Partial or Cancelled
    std::optional<OperationError> error;     // required with Failed and Stale
    std::vector<Diagnostic> diagnostics;     // code, severity, message, evidence
};
```

C++ callers use these values directly. JSON is an encoding for files, scripts and workers. It replaces the in-memory snapshot with its `SnapshotId` and never exposes C++ layout. The [examples](examples.json) show that encoding, with `result:rN` standing for the snapshot returned by an earlier request.

| Status | Meaning |
|---|---|
| Complete | The whole request was satisfied. An empty list is a complete answer. |
| Partial | Some items or bytes are missing. The result names each omission and its reason. |
| Failed | No usable value. |
| Cancelled | The caller, a deadline or shutdown stopped the job. Finished items may be included. |
| Stale | The session moved to another snapshot before publication. The value is discarded. |

### Proposed operations

| Operation | Input | Value | Effects |
|---|---|---|---|
| `image.open` | Host path, `BinaryOpenOptions` for the slice | Snapshot, `BinaryContainerInfo`, format, architecture | Reads one file |
| `symbols.load` | Ordered host paths | New snapshot, identity verdict per file, counts added | Reads the named files |
| `symbols.discover` | Search policy: none, beside the image, or listed directories | As above, with every path tried | Reads permitted locations only |
| `function.list` | Filter, offset, limit | `FunctionEntry` values in address order, total count | None |
| `function.resolve` | `FunctionSelector` | `FunctionRef`, or candidates | None |
| `function.disassemble` | Selector, instruction limit | `FunctionExtent`, instructions with address, bytes and text | None |
| `range.disassemble` | Address, end or count, decode mode | Instructions, stop reason | None |
| `function.decompile` | Selector, provider, provider options | `DecompiledUnit` with line addresses, `FunctionRef`, provider ID and version | Provider may use a private workspace |
| `function.decompile_batch` | Ordered selectors, shared options | One item per ordinal | As above |
| `result.export` | A result, host path, format, overwrite choice | Path, byte count, SHA-256 | Writes one file |

`function.decompile` is a batch of one. It shares the batch implementation so the two cannot drift apart.

## 4. Target data and host resources

- A host path is a `std::filesystem::path` from the caller to the operating system call. Convert UTF-8 at the frontend boundary.
- A path recorded inside a target, such as a PDB path or a DWARF source path, is evidence about another machine. Keep its original text and platform. Never open it unless the caller's search policy permits that.
- Target architecture, byte order, address width and ABI come from the image. Host properties decide only which providers can run.

**Today.** `find_local_codeview_pdb` probes the path recorded in a PE. The DWARF search also probes `/usr/lib/debug` on the host. The same request can therefore give different results on two machines. This conflicts with the reproducible offline requirement in [shared services](../../SHARED_SERVICES.md).

**Proposed.** The default for scripted and batch use is to search beside the image only. Host-wide directories need an explicit option. This is accepted as decision D3 in the [handoff](handoff.md#decisions).

## 5. Symbol identity

### Today

| Debug data | Check | On mismatch |
|---|---|---|
| PDB | GUID and age against the CodeView record, when the image has one | Rejected. The status is the generic `BackendError` and only the message says mismatch. |
| Mach-O dSYM | UUID, when both files have one | Rejected in the same way |
| ELF DWARF | None. Build ID, debug-link CRC and architecture are not compared. | Accepted |

The inspection report (`--headless <binary> --debug-file`) has a second loader in `security_audit.cpp` with the same ELF gap.

Observed in OBS-06: a 32-bit x86 debug file loaded for an x86-64 image exits 0 without a warning. Function `first` is reported at `0x401175` instead of `0x40112A`, and its pseudo-C is decoded from unrelated bytes. OBS-07 shows automatic discovery doing the same.

### Proposed

Each file gets one verdict.

| Verdict | Rule | Explicit file | Discovered file |
|---|---|---|---|
| `verified` | A strong identifier matches: PDB GUID and age, Mach-O UUID, ELF build ID or debug-link CRC | Load | Load |
| `mismatched` | A strong identifier differs, or format, architecture, width or byte order differs | Fail with `symbols.identity_mismatch` | Skip, record a diagnostic, try the next candidate |
| `unproven` | No common identifier exists and basic properties agree | Load, mark `unproven` in the result | Load, mark `unproven` in the result |

A build ID decides over a CRC when both exist. Compare the CRC against the bytes of the file actually loaded. The debug-link CRC describes the separate debug file only, so an unstripped copy of the program is judged by the layout of its executable sections instead. An image without a debug link or build ID yields `unproven`, not `mismatched`. `BackingImageIdentity` already carries these identifiers and is the starting point. A failed `symbols.load` leaves the input snapshot usable, so continuing without symbols needs no recovery step.

## 6. Addresses and function identity

### Today

- The CLI has two copies of the name resolver, in `binary_dissection.cpp` and `batch.cpp`. The GUI uses `containing_function`.
- An exact name shared by several functions resolves silently to one of them (OBS-03). A partial name reports candidates, as text.
- The CLI treats an address inside a function as the start of a new function (OBS-04). The GUI selects the containing function.
- One function can carry different names in the same result. In `known-win-x64.exe` the symbol field says `Entry Point` and the pseudo-C says `known_export`.

### Proposed

```cpp
enum class AddressSpace { VirtualAddress, RelativeVirtualAddress, FileOffset };
enum class AddressMatch { Entry, Containing };

struct NameSelector    { std::string name; bool allow_partial = false; };
struct AddressSelector { AddressSpace space; std::uint64_t value; AddressMatch match = AddressMatch::Entry; };
using FunctionSelector = std::variant<NameSelector, AddressSelector>;

struct FunctionRef {
    std::uint64_t entry_va = 0;
    DecodeMode decode_mode = DecodeMode::Default;   // Default or Thumb
    FunctionExtent extent;                          // existing type, includes source and truncation
    std::string name;                               // one display name
    std::vector<std::string> aliases;
};
```

- Identity is `(SnapshotId, entry_va, decode_mode)`. Names are labels.
- An exact name with two or more distinct entries fails with `selector.ambiguous` and returns all candidates up to the limit, in address order. Two names at one entry are aliases, not an ambiguity.
- A partial match is available only when `allow_partial` is set. One match resolves. Several fail as ambiguous.
- `Entry` with an address inside a known function fails with `selector.not_an_entry` and names the containing function. `Containing` resolves to it. An address in executable bytes outside every known function resolves to a synthetic function whose extent source says so.
- Choose the display name by a fixed order: user name, debug symbol, image symbol, export, synthetic name. Ties use byte order. `Entry Point` becomes an alias.
- File offsets are relative to the whole input file. The slice comes from the snapshot. An offset outside the selected slice fails with `address.unmapped`.
- For ARM, a set low bit in a selector chooses Thumb and is removed from `entry_va`. An explicit decode mode that disagrees fails with `request.invalid`.

A frontend resolves its selection to a `FunctionRef` before dispatch. That is the only place a current view may affect a request.

## 7. Bounds and limits

| Limit | Today | Proposed default |
|---|---|---|
| Function extent | 65536 bytes in the CLI, 16384 bytes by default in the shared function | One value in the request, 65536. Report truncation. |
| Instructions | 256 by default and 4096 at most in `--dissect` and Lua | Caller limit. Return `Partial` when reached. |
| Batch size | 4096 targets in `--symbols-file` | 4096 unique functions |
| Pseudo-C | 32768 bytes inside `--dissect`, no limit in `--decompile` | Caller limit per item. Report truncation. |
| Provider time | 180 s setting in the GUI, none in the CLI | Per item and whole-job deadlines |

Validate addresses and sizes with checked arithmetic before reading. A limit reached is never reported as success with shorter data.

## 8. Providers and capabilities

**Today.** The CLI always uses `StructuredPseudoCDecompiler`. The GUI offers five providers. `execute_decompile_job` replaces an unconfigured Ghidra with the structured provider and says so in a diagnostic.

**Proposed.** `decompiler.list` returns every provider with one state for the image: `usable`, `unavailable` (not installed or configured) or `unsupported` (cannot handle this target). It uses the existing `TargetCapabilityMatrix`. The request names a provider or omits it.

- A named provider that cannot run fails with `provider.unavailable` or `provider.unsupported`.
- An omitted provider means `structured`, which every build with Capstone contains. Results then do not depend on what a host has installed.
- The GUI may keep its preferred provider, but it sends the choice explicitly and shows any fallback before dispatch.
- The result records provider ID, version and a fingerprint of the options used.

`peelf_analysis` implements providers. The caller's composition root supplies them. The operation layer adds no second registry.

## 9. Errors

**Today.** `peelf::Error` holds a message and source location. `DecompileStatus` separates seven outcomes, but `BinaryDissectionSession::decompile_function` reduces them to text. Callers can only match strings.

**Proposed.** `OperationError` holds a code, message, stage, retryable flag, optional candidates and `Evidence`. `peelf::Result<T>` stays the C++ convention for code below the operation layer.

| Code | Retryable | Existing source |
|---|---|---|
| `request.invalid` | No | Argument parsing |
| `input.unreadable`, `input.unsupported_format` | No | `image.open` failures |
| `symbols.not_found`, `symbols.unsupported_format`, `symbols.identity_mismatch` | No | `DebugSymbolLoadStatus`, with mismatch split from `BackendError` |
| `selector.not_found`, `selector.ambiguous`, `selector.not_an_entry` | No | `resolve_symbol` text |
| `address.unmapped` | No | Address conversion |
| `provider.unavailable`, `provider.unsupported`, `provider.no_function` | No | `DecompileStatus` |
| `provider.failed` | Once, in a fresh worker, if the worker crashed | `DecompileStatus::Failed` |
| `provider.timeout` | Caller's choice with a longer deadline | `DecompileStatus::Timeout` |
| `limit.exceeded` | With a larger limit | New |
| `job.cancelled`, `job.deadline_exceeded` | Yes | `DecompileStatus::Cancelled` and new |
| `snapshot.stale` | With the new snapshot | `poll_completed` rejection |
| `export.exists`, `export.failed` | Caller's choice | `IOutputStore` |
| `internal` | No | Contained exceptions |

**CLI exit codes.** `--decompile` exits 0 on mixed success and 1 when every item fails. Keep that behavior for existing flags. Scripts that need to detect a partial result read `status` in the new document. Decision D4 keeps the existing exit codes.

## 10. Compatibility

- Operation IDs and versions are independent of CLI flags, menu labels and Lua names.
- Adding an optional field keeps the version. Removing a field, changing a meaning or changing a default needs a new version.
- `peelf_decompile/1` and `peelf_dissection/1` stay as they are. The formatter builds them from operation results. Ordinals and status codes belong to a new schema selected explicitly.
- Moving a caller deletes its old path in the same change. No forwarding wrapper or second resolver remains.
- Three accepted behavior changes need release notes when they reach existing flags: rejecting mismatched ELF debug files (D1), searching only beside the image by default (D3) and refusing duplicate exact names (D5).

## 11. Who may publish

| State | Today | Proposed sole publisher |
|---|---|---|
| Open image and current snapshot | GUI thread through `BinaryModel`. The CLI session object. | Session owner, one per session |
| Symbol and function indexes | Mutated on load and on first lookup | The operation that builds a snapshot, before publication. Never changed afterward. |
| Decompile cache | GUI thread after `poll_completed` | Session owner, after checking the snapshot and generation |
| Provider workspace | The provider, under a file lock | One provider process per workspace |
| Batch result order | The CLI loop | The batch collector, one per job |
| Output file | The caller through `storage::save_file` | `result.export`, one writer per destination |

Workers return values. They never write a session, a shared cache or an output file.

`result.export` stages the full content and then commits through `IOutputStore`. Failure or cancellation before commit leaves the old file as it was. Cancellation after commit starts has no effect and the job reports the committed file. Today the CLI always overwrites (OBS-12) and existing flags keep doing so. The operation takes an explicit overwrite choice.

## 12. Concurrency

### Stages

| Stage | Frozen and shared input | Must stay ordered | Threads | Processes |
|---|---|---|---|---|
| Open | File bytes after one read | Read, hash, parse, publish | One task per image. Slices can be parsed separately. | Independent images |
| Load symbols | Image snapshot | Merge in the caller's file order, then sort and freeze | Parse separate files at once | Useful for untrusted or very large files |
| Resolve functions | Symbol and function indexes, already sorted | Output by ordinal | Safe after freezing. Usually too short to split. | No |
| Disassemble | Image bytes, function extent, mode at entry | Instructions inside one function, because lengths and modes carry forward | One function per task, each with its own Capstone handle | Large independent batches |
| Build CFG | As above, plus symbols | Merge of newly found targets, by address | One function per task | With disassembly |
| Decompile, built in | Snapshot, one CFG, types | None between functions today. The provider makes no summary across functions. | One function per task | Useful for crash isolation |
| Decompile, external | Image file, serialized symbols | Exclusive use of a workspace | Threads only supervise | Always. One process per workspace. |
| Collect | Completed items | Ordinal order | One collector | No |
| Export | Finished result | Single write and commit | One writer | No |

### Never crosses a worker boundary

- Process-local pointers, `std::span`, `std::string_view` or references into a session
- `BinaryDissectionSession`, `BinaryModel`, `IBinaryImage*`, Capstone handles, Lua states or GUI objects
- Host file handles, unless the worker protocol transfers a read-only mapping explicitly

A thread task holds a `shared_ptr` to the immutable snapshot and copies the selector. A process task receives the `SnapshotId`, a read-only mapping or path plus hash, and the encoded request. It checks the hash before use. `DecompileJobSpec` already owns all its data and is the model to follow.

### One budget

- One scheduler owns a CPU budget and a memory budget for the whole process and its children. The defaults are the CPUs this process may use and a stated share of the memory it may use. Unknown limits mean one CPU slot.
- A worker with four threads takes four slots. An external provider whose threads cannot be limited takes its declared maximum. If that is unknown it runs alone.
- A task reserves memory for its input copies, scratch space and largest permitted result. Today an external decompile request copies all image bytes, and every request copies all symbols and types. Those copies must be counted until the snapshot replaces them.
- Admission is bounded. At most `2 × slots` unique tasks are ready or running. The rest stay as selectors in the batch record.
- Completed results wait in a buffer with a byte limit. When it is full, admission stops. The item with the lowest unfinished ordinal keeps a reserved share, so later results cannot block it.
- A task larger than the whole budget fails with `limit.exceeded`. It does not wait forever.

### Deadlines and cancellation

1. A job has one absolute deadline. Each item gets the smaller of its own limit and the time left.
2. Cancellation stops admission first. Queued items become `Cancelled` at once.
3. Running tasks see their `std::stop_token`. The structured provider checks it for each block and external providers stop their child process. Disassembly and symbol parsing need the same checks.
4. The job waits for its threads and children, removes private workspaces and then reports. Every ordinal has an outcome.
5. The job ends once. A completion that races with cancellation keeps whichever terminal state the collector recorded first.

### Stale results

Before publishing to a session, its owner compares the session generation and the full `SnapshotId`. A difference gives `snapshot.stale`. The value is dropped, not cached and not shown. A one-shot CLI command has no session to replace, so its result stays valid for the snapshot it names.

`DecompileController::poll_completed` already applies this rule to one job. The controller cannot run a batch, because it has one pending and one completed slot and a newer request cancels an older one. Keep it until the GUI moves to the shared scheduler, then delete it.

## 13. Worked batch

Image: `pe-windows-x86_64-64-le-callgraph.dll`. Two CPU slots. The provider is a test double that fails for `second`. This is a design walkthrough. The same case is in the examples as `provider-failure-out-of-order`.

| Ordinal | Request | Resolves to | Work item |
|---|---|---|---|
| 0 | `leaf` | `0x39FA61390` | A |
| 1 | `first` | `0x39FA613B0` | B |
| 2 | `second` | `0x39FA613CE` | C |
| 3 | `0x39FA61390` | `0x39FA61390` | A |

1. Resolve all four selectors against the frozen snapshot. Resolution errors are final here and use no worker.
2. Group by function identity, provider ID and version, options and limits. Ordinals 0 and 3 share item A although one used a name and the other an address.
3. A and B start. B finishes first. C starts, fails, and A finishes last.
4. The collector stores B at 1, C's error at 2, and A at 0 and 3.
5. Output:

| Ordinal | Status | Function | Note |
|---|---|---|---|
| 0 | Complete | `leaf` | |
| 1 | Complete | `first` | |
| 2 | Failed | `second` | `provider.failed` |
| 3 | Complete | `leaf` | Same content as ordinal 0 |

The batch status is `Partial`. Any completion order gives the same bytes, because timing data is kept out of the result and reported separately.

**Safe to deduplicate.** Requests with equal snapshot, entry, decode mode, provider ID and version, options and limits. Each ordinal still gets its own item. Cancelling one subscriber does not stop work another still needs.

**Not safe to deduplicate.** Equal names that resolve to different entries, equal addresses from different slices or snapshots, and requests with different limits. A forced reanalysis is always separate.

**Safe to retry.** One retry after a worker crash, for a read-only task, in a new process and private workspace, within the original deadline. Report the attempt count as a diagnostic.

**Not retried automatically.** Selector errors, unsupported providers, ordinary provider failures, timeouts, cancellation and exports.

## 14. Serial reference and benchmark plan

**Reference.** One CPU slot and no analysis worker processes, using the same resolver, provider and collector. The structured provider runs inside the process. An external provider still needs its own child process. Parallel output must equal the reference byte for byte for the structured provider. An external provider that is not deterministic is compared on identity, order and status only.

**No timing in this document is a measurement.** No benchmark was run for this work.

| Item | Plan |
|---|---|
| Slots | 1, 2, 4, 8 and the CPU limit available to the process. Skip a value above that limit and say so. |
| Modes | Threads, worker processes, and both |
| Inputs | One small PE and ELF from the repository. One PE and one ELF with at least 10,000 functions, identified by hash. |
| Batches | 1, 16, 256 and 4096 functions. One batch with a single very large function. One with half duplicates. |
| Build | Release, structured provider, fixed options, idle machine with CPU, memory, OS and compiler recorded |
| Measures | Total time, time to first item, median and 95th percentile item time, peak memory of the whole process tree, bytes copied |
| Repeats | One warm-up, then at least 10 runs. Report cold file cache separately. |
| Correctness | Compare each run's hash with the serial reference. A mismatch invalidates the timing. |
| Decision | Use the fastest setting within the memory budget. Record the batch size below which threads or processes do not help. |

[Re-scan changed code](../../CODE_GUIDELINES.md#final-review) before committing any follow-up.
