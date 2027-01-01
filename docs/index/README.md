# PEELF whole-image index

**Living design, schema 3 draft.** The question is about one source construct, one identified build
and one declared scope. A name, the first address near a line, or a sample of the call graph
cannot answer it. The index preserves competing records and distinguishes what the producer
processed from what the build actually recorded. It does not execute the image, discover
adjacent modules, fetch symbols, or decide general reachability.

## Capability and verification ledger

This is an integration draft, not a release certificate. **Verified** means exercised with
the stated inputs. **Unverified** means code exists but that acceptance case has not passed.
**Planned** means not yet integrated. **Unsupported** means callers must supply other evidence.

| Capability | Windows | Linux | Boundary |
|---|---|---|---|
| [Schema](schema.sql), SQL view creation | Verified with native SQLite | Unverified | Schema 3 writes; schemas 1 (audit) and 2 retain their own record sets |
| PE with explicit MSF 7 PDB | Verified on optimized x64 pair and same-name substitution | Unverified | Built-in CodeView; GUID and age, not the filename |
| ELF with explicit DWARF | Verified on split x64 example | Unverified | Separate build ID or applicable debuglink CRC; no symbol search |
| Embedded ELF DWARF | Matched and decoded on two local x86-64 builds with DWARF 4/5 | Unverified | Use the original image without `--debug`. Missing origins, signatures and source digests remain gaps |
| Manifest inventory, SHA-256, remaps, disposition evidence | Omission, wrong digest, scoped removal and conflict checked | Unverified | Normalized evidence supplied by the build; no automatic parsing of arbitrary compiler logs |
| [COFF and map evidence](#scoped-removal) | Checked MSVC x64 external and local folds, inline ownership, pre-link removals, substituted objects and conflicting maps | Unverified | No `/GL` IR or arbitrary map formats. Source-only absence needs an exhaustive pinned disposition |
| [ABI arguments and pointer flow](#destination-and-argument-evidence) | Checked x64 register, stack, aggregate uncertainty, return, forwarding, callback and store witnesses | Unverified | Not a complete argument list, memory history or lifetime proof |
| [Control flow and exceptions](#control-flow-and-exceptions) | Checked MSVC x64 Debug and optimized switch fallthrough, C++ and SEH handlers, reassigning loops, catch-body calls and repeated parallel exports | Switches and loops only; landing pads are not read | A permitted transfer is not an observed throw. Unsupported handlers and unreadable jumps keep their function open |
| [Imported targets](#imported-targets-and-providers) | Checked MSVC x64 Debug and optimized EXE/DLL sets: named, ordinal, delay and forwarded imports, imported virtual slots, and pinned, unpinned, wrong and missing providers | Import targets and providers not recorded | A listed DLL is a possible provider, not the module the loader chose |
| [Windows DLL provider predictions](#windows-dll-provider-predictions) | [MSVC x64 fixture](../../tests/integration/index_loader.py) covers competing DLLs, search order, incomplete contexts, forwarders, delay loads and proof conflicts | No ELF loader model | Conditional on a declared target, never an observed load |
| [Pointer paths](#pointer-paths) | Checked MSVC x64 Debug and optimized callbacks through arguments, results, fields, globals and DLL boundaries, with controls for replaced, late, unrelated and uncalled values | Unverified | Candidates only. Not a list of all writers, nor which one was last |
| [Narrowing by the calling class](#narrowing-by-the-calling-class) | Checked MSVC x64 Debug and optimized sibling, multiple and virtual bases, folded callers, constructors, adjusted receivers, `/GR-` classes and two images | Call sites already carry the DWARF receiver type | Only a complete RTTI layout excludes a table. The call stays open |
| [Runtime choices](#runtime-choices) | Checked MSVC x64 conditional branches, moves, partial and duplicate targets, table cells, receiver slots and two-way walks | Unverified | Static paths only. Neither a live choice nor an exhaustive path predicate |
| [Code owners and call locations](#code-ownership-and-physical-calls) | MSVC x64 mixed contributions, EXE/DLL imports, callbacks, lexical variables and ambiguous bodies | Unverified | Declarations, static evidence and request hints, not authenticated ownership or observed execution |
| [Frame and cookie evidence](#lazy-pdb-detail-opt-in) | Checked x64 frame layout and variable locations against PDB witnesses | Unverified | Site checks, per-variable protection and runtime enforcement unknown |
| Whole-image calls, jumps and optimized tails | Verified on 11 x64 instruction witnesses | Unverified | Capstone 5.0.6; [architecture matrix](transfers.md) |
| [Function graph](#symbol-first-function-graph) | Checked x64 PE boundaries, arguments, cycles, aliases, two-way traversal, CFG and CET; x64 ELF file intervals, SysV register witnesses and GNU properties | Unverified | Recorded extents and selected target evidence only; no general value recovery |
| [On-demand types and dispatch](#type-detail-and-virtual-dispatch-opt-in) | Checked MSVC x64 layouts and two spilled virtual calls against DIA, map, listing and image | Unverified | Exact PE/PDB only; not a runtime receiver observation |
| [Unresolved sites](#unresolved-sites-opt-in) | Verified ordered site keys, pagination and both models on MSVC x64 witnesses | Unverified | No candidate-only sites, no graph mutation |
| SQLite publication, sharding, JSONL query | [Large fixed-plan comparison](../reports/2026-12-28-index-integration.md#thread-and-shard-comparison): all tables and views plus sampled JSONL agreed at 1 and 8 threads | Unverified | Shard-count and independent K/N controls on small fixtures only for this producer |
| Independent observations and two-build comparison | Verified fixture counters (including scoped loss, zero and shared body) and companion substitution | Unverified | [Body counters and digest comparisons](observations.md); no source-level execution inference from a body probe |
| Conditional indirect-target proofs | MSVC x64 address selection, read-only table, pinned lookup and nonempty receiver partitions checked | Unverified | No arbitrary memory, signature-only or empty receiver proof |
| [Caller inventory](#caller-inventory) | Checked PE normal/delay and ELF `DT_NEEDED` requests; positive and open x64 PE static-entry controls | Unverified | No runtime, external caller or general indirect-call closure |
| Automatic DWO/DWP discovery, DIA fallback | Unsupported | Unsupported | Missing evidence stays unknown |
| Native packages and large-input certification | Local staging only; large exports published with explicit gaps | Unverified | Release, cross-host parity and scale completeness remain separate gates |

The default mode is `audit`. Schema 3 adds operand, receiver, object contribution and
inline context evidence. Check the manifest version and SQLite `user_version` together;
use explicit column lists rather than assuming the old `SELECT *` shapes. Existing
schema 1 publications without a mode are read as audit indexes, not upgraded in place.
The first checkpoint's databases lack the later call-fact tables. Re-export to add
missing features. Do not mix shard receipts across schemas, builds or modes.
Check `manifest.json` `families` and `sqlite_schema` before requesting the expanded views.
Shards, disposition records, observations and comparisons have separate acceptance
checks. The [native package workflow](../../.github/workflows/index-packages.yml)
compares the same redistributable pairs on each host; it does not publish a release.
The [Release CI jobs](../../.github/workflows/ci.yml) separately generate native
call-fact witnesses and check the matching companion on that runner. The package
includes their source and checker, not the private compiler outputs. Native witnesses
are not a cross-host comparison.

### Compiler evidence and remaining gates

The Windows x64 work starts with evidence, **not** certified per-site target sets.
The optimized compiler witness has distinct primary and secondary receiver tables,
a virtual-base table reached through a vbptr, and multiple logical callers at a
single instruction. An alternative found via a recorded slot is still conditional.
An unmatched class, unproven table end, absent linkage, or incomplete scan cannot
prove an empty set, a removal or the absence of other callers.

Current work records Windows x64 pointer writes and tables, cross-image bindings,
callbacks, lookups, destination status, function states and a caller census.
Open gates include general write and receiver completeness, positive absence
evidence, unified lean output, resource limits and ELF/DWARF parity.
The [large-image diagnostics](../reports/2026-12-28-index-diagnostics.md)
separate the frozen comparison, projections and finished publications.
The [published PE correction](../reports/2026-12-28-index-diagnostics.md#published-pe-correction)
checks the shared layout representation against the original site cohorts.
The [integrated comparison](../reports/2026-12-28-index-integration.md)
keeps those populations fixed, including sites that lost candidates. It also
separates the five compiler scores from the independent transfer examples.
Compatible bodies are not runtime receivers or closed sets. Neither the
compiler matrix nor these measurements constitute an acceptance pass.

Parameter names/types in `debug_signature` are **formal** parameters. They do
not establish what was passed at a particular call. A passed value in turn is
not proof of retention: distinguish return, write through an output, and storage
beyond the function lifetime, or report missing evidence. Static image features,
frame metadata, site instrumentation and variable-specific evidence have separate
scopes. Neither a build flag nor a frame cookie proves protection of a particular
variable. Runtime enforcement is not observable in these files.

| Call-fact family | Windows x64 evidence | Boundary |
|---|---|---|
| `call`, `thunk` | Verified direct call at +6,148 bytes, optimized tail, normal and delay imports and jump stub | Direct destination and final target are distinct. Not an exhaustive linker-stub recognizer |
| `indirect_call`, `site_type` | Verified pointer slot, two override candidates at byte offset 8, typed but unresolved register call | No runtime target or object-type proof. Unrecorded signatures remain unknown |
| `address_taken`, `root`, `guard_table`, `guard_target` | Verified four recorded data pointers including table-only use, entry, export and the compiler fixture's Guard function IDs | Guard eligibility is not a root or a call. Runtime initialization, exception records and address provenance can be incomplete |
| `class_base`, `vtable`, `vtable_slot`, `pdb_receiver_layout` | MSVC RTTI, PDB-only x64 subobjects, folded tables, multi-hop stubs and cycle controls; synthetic x64 ELF qualified receiver cases | Alternatives are not runtime dispatch. Unknown array bounds and virtual-base offsets remain explicit |
| `function_type`, `compiler_relation`, `debug_thunk` | Built-in CodeView reader; five exact-site signatures checked against independent DIA readings | Not general TPI layout export. DWARF same-unit type and call-site decoding implemented; no independent ELF site-type oracle |
| `unscanned`, `family_status` | Executable intervals, plus scope-wide losses | Empty ranges alone do not certify transfer coverage |
| Five call queries | Verified against the [compiler and DIA oracle](../../tests/fixtures/call_facts/README.md) at 1/1 and 8/4 | Linux host and cross-host parity unverified for all these rows |

## Data flow and evidence

1. The caller lists images, the variant, source revision, optional digests and explicit
   companions. Standalone mode creates only `image-1`. A missing expected module remains a
   scoped inventory row. No filesystem listing establishes delivery.
2. Freeze input hashes and producer options. Read native image metadata and compare recorded
   and supplied companion identities **before** consuming symbols. A rejected companion
   cannot contribute definitions, names, lines or inline associations. A valid image still
   supplies independent evidence such as unwind extents and executable bytes.
3. Native PDB and DWARF visitors emit records into unit-owned SQLite writers. Definitions
   describe logical code, `instance` relates a definition to a range, and `body` records
   physical code. One body can have many definitions; identical ranges do not explain why.
   Preserve the source spelling and its remap, compilation context and content digest
   separately. All stored addresses are **16 lowercase hexadecimal digits**, in bytes
   relative to the image base. Ranges are half-open. Null endpoints are unknown.
4. In audit mode the scanner decodes file-backed executable sections, not an entry-root traversal. It
   retains instruction site, transfer kind, mnemonic, target when known and resolution.
   A direct jump to a different known entry is a *tail candidate*, not proof that a
   compiler optimized a call. Local branches, conditional transfers, dispatch and
   unresolved indirect targets must remain distinguishable. Never infer runtime execution
   from this graph. The decoder families are x86, Arm, MIPS, PowerPC and RISC-V; availability
   of a decoder does not establish transfer coverage for that family. See the
   [transfer evidence matrix](transfers.md). Executable ELF load bytes outside
   decoded sections are expressly accounted for as unread.
5. Merge the complete shard set, associate ranges, check references, finish the database
   and publish a manifest last. Query clients open the result read-only. The
   [schema](schema.sql) is the public SQL contract; `source_instance` exposes line and
   instance evidence, and `transfer_body` allows multiple physical owners per site.

| Decision | Sufficient evidence | Otherwise |
|---|---|---|
| Symbols match | Compatible identity and required manifest digests | Explicit mismatch, or unknown if identifying evidence is absent |
| Compiled or excluded | Recorded inventory for this variant and source digest | Unknown; lines are not an inventory |
| Emitted | Verified associated instance | Unknown unless exhaustive authoritative non-emission is documented; no record is not exclusion |
| Observed | Named, build-matched, measurable run at sufficient granularity | Unknown for loss, uninstrumented code, shared-body ambiguity or coarse probes |

An observed physical body is not proof that every alias ran. Only a completed measurement
of a measurable instance can support `not_observed_in_run`. Comparison must separate loss
of debug information from loss of code. A gap carries a family, scope, code, evidence
and needed artifact. Unknown expected counts are SQL NULL, not zero. Raw record counts
are distinct from normalized row totals.

## Building and using the first checkpoint

Set `PEELF_BUILD_INDEX=ON` and `PEELF_BUILD_ANALYSIS=ON`; target `peelf_index` builds
`peelf-index`. A static headless build can turn viewer, GUI, shared modules, tests and
the Ghidra engine off. `--version` returns the schema, version, Git commit, built-in
backend and SQLite/Capstone versions as JSON.

```powershell
cmake -S . -B out\headless -G "Visual Studio 18 2026" -A x64 -DPEELF_BUILD_INDEX=ON -DPEELF_BUILD_ANALYSIS=ON -DPEELF_BUILD_SHARED=OFF -DPEELF_BUILD_VIEWER=OFF -DPEELF_BUILD_GUI=OFF -DPEELF_BUILD_TESTS=OFF -DPEELF_BUILD_GHIDRA_ENGINE=OFF -DPEELF_ENABLE_ASMTK=OFF -DPEELF_ENABLE_GRAPHVIZ=OFF
cmake --build out\headless --config Release --target peelf_index
out\headless\apps\index\Release\peelf-index.exe --version
```

On Linux use `cmake --preset clang18-headless-release -DPEELF_BUILD_INDEX=ON
-DPEELF_BUILD_ANALYSIS=ON -DPEELF_BUILD_VIEWER=OFF -DPEELF_BUILD_TESTS=OFF
-DPEELF_BUILD_SHARED=OFF -DPEELF_BUILD_GHIDRA_ENGINE=OFF`, then build target
`peelf_index` in the preset build directory. This recipe needs native validation.

```text
peelf-index export --image sample.exe --debug sample.pdb --output pe-out
peelf-index export --image sample.elf --output elf-out
peelf-index export --manifest build.json --output build-out --threads 8 --shards 4 --output-map destinations.json
peelf-index query --output build-out
```

Pass one JSON object per stdin line. [Example batch](examples/queries.jsonl) and
[example input inventory](examples/build.json) use illustrative, not collected, data.
Use `scope:"build"` or an image ID. Prefer a source digest and exact compilation context.
`lookup-source`, `lookup-definition` and `explain-presence` must preserve ambiguity;
`verify-build` and `explain-coverage` expose separate identity and extraction results.
Each request ends with a terminal summary even with zero rows. Continue a limited result
with its `continuation` on the same query and immutable index. Do not interpret a partial
page as complete.

### Deferring final validation

`export` and `merge` normally run the full SQLite integrity and foreign-key
checks before publishing (`--validation full`). When time to first query
matters more than having that assurance up front, explicitly defer **both**
checks on the final export or merge. Do not pass `--validation` to an
individual `--shard K/N` job.

```powershell
peelf-index export --mode functions --manifest build.json --output review --validation deferred
if ($LASTEXITCODE -notin 0,3) { throw 'Export failed' }
Get-Content requests.jsonl | peelf-index query --output review
# Later, on the same offline database. Save the result outside the index.
peelf-index validate --output review | Out-File -Encoding ascii review-validation.json
if ($LASTEXITCODE -ne 0) { throw 'Do not rely on the provisional results' }
```

`manifest.json` records `validation:"passed"` or `validation:"deferred"` at
publication. Older manifests may lack this field. `finished` still means the
index was published, and `complete` and export exits 0/3 still describe
coverage, **not** validation. Shard checks, receipts, commit and durability,
counts, limits, logical digest and database SHA-256 are unchanged. A provisional
index may contain inconsistent records or references. Consumers print a warning
on stderr with the database hash; request and response JSON Lines are unchanged.
Older clients may not warn, so inspect the manifest when using them.

`validate` needs only `manifest.json` and `index.sqlite`, not the original
images or shards. Keep both files unchanged, with no concurrent writer or
journal, WAL or SHM sidecar. The file must be writable: SQLite 3.50.4 omits
SQL `CHECK` constraints when loading a read-only schema. The command opens
the existing file without creating it, enables `query_only`, rejects a
read-only fallback, and runs `PRAGMA integrity_check` and then
`PRAGMA foreign_key_check` in one read transaction. It verifies the published
database SHA-256 before and after. This can take substantial time and memory.

Require exit 0 and a single JSON result with `validation:"passed"`,
`integrity_check:"ok"`, `foreign_key_check:"ok"` and `sha256` equal to the
manifest's database hash. Exit 1 or no result is **not** a pass. Discard
conclusions drawn from an index that fails. The postmortem does not rewrite
the database, upgrade the original manifest, suppress later warnings or
establish coverage. Keep the result with the review for that exact hash.

### Measuring mapped reads on 64-bit Windows

SQLite uses buffered I/O by default. On builds advertising `validation-io`
in `--capabilities`, compare the two modes on the same offline index:

```powershell
peelf-index validate --output review --validation-io buffered
if ($LASTEXITCODE) { throw 'Buffered validation failed' }
peelf-index validate --output review --validation-io mapped
if ($LASTEXITCODE) { throw 'Mapped validation failed' }
```

`--validation-io mapped` is experimental. It also works on `export` (including
individual shards) and `merge`. Only committed SQLite reads use it: shard
integrity and counts, shard inventory and ownership checks, final validation,
coverage, counts and logical digest. `--validation deferred` still skips just
the two final checks; the logical digest stays inside the capped interval.
Writes, shard copying, in-memory observations and ordinary queries do not
use this option. All file hashes, including the publication hash and both
hashes bracketing offline validation, are **outside** the cap and measured
SQLite interval. They can warm the system cache.

Each mapped interval sets and verifies a **process-wide** hard working-set
maximum of 1 GiB or preserves a stricter hard maximum. It restores the prior
limits before continuing. This is not a bound on virtual memory, commit,
system cache or total machine pressure. Keep normal resource guards in place.
An incompatible minimum, failed policy change or restoration, a file above
the 1 TiB mapping ceiling, no observed mapped fetches, or an unexpected
interior fetch fallback fails the command. Do not treat a failed experiment
as a pass. Retry without the option, using fresh output for `export` or `merge`.

Both explicit modes write a JSON line on stderr for each successful interval
(`finish_shard`, `verify_shard`, `merged` or `validate`). `--timings phases`
keeps its original phase stream instead. Without `--validation-io` there are
no I/O summaries. Check the command exit and normal result separately: a
measurement is not a validation receipt.

* `elapsed_us` measures the read work, excluding mapping configuration and
  policy changes. `file_bytes` is the main file size; `hard_max_bytes` is the
  active hard maximum (zero if none). `restored` confirms policy restoration.
* `mapped_fetches` counts non-null SQLite `xFetch` results, not unique pages.
  `fetches_above_2gib` counts those starting at or above byte 2,147,483,648;
  `highest_end` is the exclusive end of the highest mapped fetch. The
  `mmap_size` setting alone does not prove a page was mapped.
* `tail_misses` counts null fetches in the Windows VFS's page-rounding and
  256-byte end guard. `header_read_bytes`, `tail_read_bytes` and
  `other_read_bytes` count successful main-file `xRead` requests on the
  first SQLite page, at that tail and elsewhere. These are not disk or
  cache-miss counters: the VFS can copy bytes from its mapping.

For **diagnosis only**, configure with `-DPEELF_BUILD_READ_PROBE=ON` and
build `peelf_read_probe`. Run `peelf-read-probe buffered FILE` and
`peelf-read-probe mapped FILE` separately on a quiescent rollback-journal
database without sidecars. This optional executable pins the file read-only
and checks SQLite's handle. It uses the same read intervals without a
manifest or preliminary hash. Stderr reports `read_only_probe`; stdout
reports integrity and foreign-key times in microseconds and process peak
working set in bytes. **It cannot replace `validate`**: no identity proof
against the publication, and `check_constraints:false` because SQLite omits
`CHECK` expressions on a read-only connection. For a bounded synthetic
comparison above 2 GiB, run `python -B tests\integration\index_read_probe.py
PATH\peelf-read-probe.exe --large` with at least 4 GiB free in the temp
directory. This scale check is not part of CTest.

#### Windows read-only measurement example

On 2027-01-01, a Windows x64 host ran the read-only diagnostic once per mode
on the same offline 17,079,390,208-byte file, buffered first. SQLite 3.50.4;
frozen diagnostic SHA-256
`02bcb3ea4a003a7b7b2029510e3d4ca4787674da0e66bd45f6f0e13b8ebe6b1f`.
These are observations from that executable, not a production export or
full `CHECK` validation.

| Measurement | Buffered, mostly cold | Mapped, warm |
|---|---:|---:|
| Host file-cache working set, GiB (start / peak / 60 s after) | 0.61 / 14.79 / 0.81 | 0.82 / 0.88 / 0.70 |
| Host available memory, GiB (start / minimum / 60 s after) | 33.28 / 22.75 / 36.48 | 36.59 / 35.13 / 36.83 |
| Drive reads, GiB | 15.93 | 0.06 |
| Diagnostic `elapsed_us` | 699,359,219 | 265,174,666 |

With a 1 GiB hard maximum, the mapped process reported a peak working set
of 1 GiB plus 24 KiB and restored the previous policy. Of 723,951,767 non-null
`xFetch` results, 560,859,562 started at or above 2 GiB. The highest
exclusive end was 17,079,386,112 bytes. Three fetches missed at the tail.
This proves access beyond 2 GiB, **not** unique or full page coverage.

The same run recorded 25,518,655,483 `other_read_bytes`. In the
[pinned SQLite amalgamation](../../third_party/sqlite.cmake), `accessPayload`
can bypass the pager via `sqlite3OsRead` for overflow data
(`SQLITE_DIRECT_OVERFLOW_READ`). `winRead` copies the part already mapped
with `memcpy` and requests only any remainder from Windows. Thus `xRead`
traffic can coexist with direct mapped fetches; the counters cannot tell
how many bytes followed each path or how many required physical I/O.
The [synthetic overflow case](../../tests/integration/index_read_probe.py)
also produced both kinds of activity with a 32 KiB foreign key.

The first pass warmed the file for the second. **Both elapsed time and
memory pressure are confounded by cache state and order.** There was no
cold mapped pass. Do not infer a speedup or a memory bound from this pair.

## Symbol-first function graph

Use `--mode functions` for an offline graph instead of a whole-image instruction
audit. Use a new output directory and the same mode for every shard and `merge`.
The manifest identifies `mode:"functions"` and `function_graph_version:1`.
For the [redistributable Windows example](../../tests/fixtures/call_facts/README.md),
generate the matching image and PDB locally, then run in PowerShell:

```powershell
python tests\fixtures\call_facts\build.py --out C:\scratch\call-facts
peelf-index export --mode functions --image C:\scratch\call-facts\pe\calls.exe --debug C:\scratch\call-facts\work-pe\calls.pdb --output graph-out --threads 8 --shards 4
@'
{"request":"fn","scope":"image-1","question":"lookup-function","name":"far_call","gap_detail":"grouped"}
{"request":"out","scope":"image-1","question":"walk-functions","name":"main","direction":"callees","depth":2,"limit":100,"gap_detail":"grouped"}
{"request":"in","scope":"image-1","question":"walk-functions","name":"direct_target","direction":"callers","depth":2,"limit":100,"gap_detail":"grouped"}
'@ | peelf-index query --output graph-out
```

An incomplete export (exit 3) can still be queried if `finished:true`. With a split
ELF, substitute `--image sample.elf --debug sample.debug`; omit `--debug` for
embedded DWARF. Rejected or missing symbols do not contaminate independent image
evidence. An empty answer is **unknown**, not a proof of no callers or unreachable code.

`lookup-function` returns every matching definition, not just the first spelling.
Both queries accept exactly one `name` or `body_id`. Use an ID from `ranges` to
follow one physical body. `instances` retains inlines and parentage, `entry_aliases`
and `other_instances` preserve competing names and owners. Each `ranges` item
reports the image, section, start, exclusive end, byte size, file interval and
extent evidence. All address and size strings are fixed-width hex. For example,
these fields from one x64 `far_call` build agree with the map, DIA and section
headers (addresses may vary by toolchain):

```json
{"image_id":"image-1","section":".text","start":"00000000000010d0","end":"00000000000028e1","size":"0000000000001811","file_start":"00000000000004d0","file_end":"0000000000001ce1"}
```

That is **6,161 bytes**. Endpoints are exclusive in both coordinate systems.
Keep each disjoint range separate. An extentless symbol has a null instance end;
no next symbol is used as a boundary. Missing or ambiguous backing gives null
offsets. In ELF function mode only `SHF_ALLOC` sections participate in this
mapping. A nonallocated debug section at address zero is not a second mapping
of a PIE; overlapping allocated sections still prevent attribution. For a
fully backed range, `file_start + (rva - start)` addresses its
bytes, and the inverse subtracts `file_start` and adds `start`. Edge `site` and
`file_offset` locate the instruction, not its target.

The same lookup reports `graph` adjacency counts, `signatures`, separate
`compiler_callers` and `compiler_callees`, and `protections`. The example records
`uint32_t __cdecl far_call(uint32_t x)`. `parameters` holds ordered explicit types;
`parameter_names` aligns names when available. Null means unavailable, not `[]`
with a recorded count of zero. `parameter_name_basis` identifies CodeView
`S_LOCAL`, a complete typed x64 frame-home match, or DWARF formal parameters.
`member`, `object_name`, `variadic`, `return_type` and `convention` describe the
record, not argument values. The implicit object is not an extra explicit parameter.
Compiler relations without an exact PC are not turned into instruction edges.

`walk-functions` follows `main` to `far_call` to `direct_target` or traverses
the same chain backwards. It expands each body once in breadth-first order,
retains recursion and repeated sites, and reports `depth_limit_reached` separately
from result pagination. On x64 PE it also crosses
[exception transfers](#control-flow-and-exceptions), as rows of their own. The
walk also crosses into other supplied images, and its `gaps` follow it. Beside
every gap of the scoped image they list the losses that can hide a call: for
`callers` in any image, for `callees` in the images whose calls the pages so far
looked up. `symbol-detail`, which lists incoming calls, uses the rule for
`callers`. A stored `pointer_path_limit` is listed for indexes from earlier
versions too. Use positive `depth` and an optional positive `limit`;
resume an incomplete page with its `continuation` and the same request. Inspect
`confidence` per edge: `definite` is a static binding, `candidate` includes tails,
ambiguous ownership and pointer or virtual alternatives, and `unknown` preserves
unresolved sites. A candidate path is not proof of execution. The type of an
incoming function pointer alone cannot identify its value.

On PE, `cfg_declared` is the optional-header flag and `cfg_instrumented` is the
load-config flag. `guard_table_present` and `guard_membership` distinguish recorded
entry membership from declaration; `not_listed` requires a complete present table.
`cet_compat` is x86 extended DLL compatibility metadata. ELF x86 `shstk` and `ibt`
are advertised GNU properties for shadow stacks and forward-edge branch tracking,
respectively. Missing or conflicting declarations stay unknown; inapplicable fields
are marked separately. Neither flags nor table membership prove that a particular
site was checked, that enforcement is active or that a function is protected from ROP.

By default the producer scans the union of recorded function ranges, including available PE
unwind extents and sized ELF functions. It probes selected jump stubs, static pointer
slots and, for typed virtual calls, symbol-backed tables (MSVC vftable publics,
module data symbols or sized ELF groups). Stripped tables and unresolved dynamic targets can be missed.
`function_bytes` measures only the requested union; code outside it is not covered.
`unscanned` describes losses within that scope. No full line-span, general address-use,
root or linker-disposition audit is produced. Use `audit` for source-line queries,
address-use or class inventory, comparisons and observations. `verify-build`,
`explain-coverage`, `lookup-definition`, `dependencies`, `caller-inventory`,
`no-other-callers`, `callers-of`, `callees-of` and exact-PC
`candidates-for-site`, `call-targets`, `pointer-writes`, `virtual-paths` and
`callback-invocations` remain available within the function scope.

### Metadata-only PE providers

Use `--mode functions` with a mixed manifest when you need to follow calls
**into** a DLL but not through its implementation. `images[].extraction`
defaults to `"full"`. Only PE images in functions mode accept `"metadata"`;
an audit or an ELF provider with that setting is rejected. For example,
save this as `providers.json` alongside the files. Add actual `sha256` and
`debug_sha256` pins to each entry when checking bindings.

```json
{"id":"providers","variant":"O2","revision":"one","images":[
  {"id":"app","path":"app.exe","debug":"app.pdb"},
  {"id":"shared","path":"shared.dll","debug":"shared.pdb","extraction":"metadata"},
  {"id":"backend","path":"backend.dll","debug":"backend.pdb","extraction":"metadata"}
]}
```

```powershell
peelf-index export --mode functions --manifest providers.json --output out\providers
'{"request":"entries","scope":"build","question":"roots","kind":"entry"}' | peelf-index query --output out\providers
```

The EXE gets the normal function scan. For both DLLs the indexer still checks
image and companion identity and reads available symbols, function ranges,
unwind records, roots, normal and delay imports, exports, forwarders,
dependencies, RTTI and virtual tables. It skips the DLLs' function bodies,
so calls inside them, instruction-derived address uses and data slots found
by scanning their code are missing. For example, the client can follow
`shared.dll!forwarded` to `backend.dll!work`, but identifying `choose` in
`shared.dll` does not reveal the function pointer it returns.

On x86 and x64, each export, virtual-table slot and debug thunk can point
to a jump stub outside recorded ranges. The indexer tries one instruction at
each such address and follows direct jumps, without a fixed address or hop
limit. For example, a virtual slot can reach a recorded body through several
stubs even when the DLL has thousands of unrelated exports. Use
`address-uses-of` on that body to see the slot, its `raw_target` and the
resolved `target`.

Each image has its own worklist. The lowest pending RVA is tried next,
once per image even for aliases, shared paths and rejected addresses.
Cycles stop without supplying a body. The number of distinct addresses,
not the number of references, determines the space needed for probes.
The parser limits, executable mapping and decoder checks, `--max-records`
and the separate 32-forwarder limit for imports still apply.

`--capabilities` reports `provider-metadata` version 2 with
`max_stub_probes:null`. For `stub_probes` in `family_status` or the manifest's
`coverage`, `read` counts distinct unowned RVAs tried, `emitted` counts jumps
stored and `coalesced` counts addresses rejected as stubs. `skipped` counts
attempts lost to a decoder error or record stop, not undiscovered addresses.
`budget_stop` can occur before any attempt. Complete probe coverage does
not mean every target resolved or that any function body was scanned.

An older index can still report `provider_probe_limit`, including in an
importing client's query summary. This describes a loss at the provider,
not necessarily at that call. Re-export to a fresh directory to recover
probes omitted by the old limit.

A mixed export publishes a queryable but incomplete index **(exit 3)**.
`manifest.json` reports `finished:true`, `complete:false` and marks the
affected `inputs` with `extraction:"metadata"`. The `gap` table records
`provider_metadata_only`: recorded function bytes count as skipped, not
decoded, and transfer, call, address and caller coverage is incomplete.
Check [each result's scope](#entry-points-and-address-uses)
before interpreting an empty list. To scan the DLLs too, remove `extraction`
or set it to `"full"` and export again to a fresh directory. This restores
the normal functions scope, not a whole-image audit or a guarantee of completeness.

### Code ownership and physical calls

An image is a location, not necessarily a single code owner. For example, this
`--manifest` declares a default for the EXE, an exception for a linked library
and a separate provider. Add the actual `sha256` and `debug_sha256` pins for each
input when checking bindings. Ownership rules are not pins.

```json
{"id":"sample","variant":"x64","revision":"one","images":[
  {"id":"client","path":"client.exe","debug":"client.pdb","code_owner":"application",
   "code_owners":[{"selector":"library","pattern":"vendor.lib","owner":"third_party"},
                  {"selector":"source_prefix","pattern":"C:\\deps\\vendor","owner":"third_party"}]},
  {"id":"provider","path":"provider.dll","debug":"provider.pdb","code_owner":"third_party"}
]}
```

`category` is `application` (first party), `windows_os`, `microsoft_runtime`,
`third_party` or `unknown`. Inspect `certainty`, `basis` and optional `witness`:

- `declared` means a manifest assertion. A `unit` pattern matches the exact
  compilation context (such as `pdb:8`); `object` and `library` match a complete
  path or a basename. `source_prefix` matches the original declaration path at
  a directory boundary or exactly, before `remap`. PE paths compare with ASCII
  case folding and equivalent slashes. No filesystem search or glob expansion.
- `inferred` includes recognized CRT/STL/VCRuntime source trees or an object
  contribution from a recognized runtime archive in a matching PDB. This can
  identify startup and compiler helpers **inside** an application. A compiler
  brand, symbol spelling, type, DLL basename or matching GUID/age alone is not
  authorship. ELF uses explicit declarations, not Windows naming heuristics.
- Contribution evidence takes precedence over an image default. Incompatible
  contributions or folded owners give `unknown` with `conflicting` certainty;
  inspect the individual definitions. Missing evidence stays `unknown`.
  An inline declaration uses its own source, not the host object's library;
  without an inline source it stays unknown. Exact public entry aliases can
  inherit a physical body's consensus, not the nearest symbol.
- `hint` on `requested_import.code_provenance` recognizes selected Windows and
  runtime DLL names or API-set contracts (including CRT contracts). It never
  labels the actual callee. `binding` is `unbound`, `candidate` or `bound`;
  only an existing exact `import_binding` proof supports the last, under its
  loader assumptions. An API-set name is not a resolved host DLL.

For a functions export, send JSON Lines such as:

```jsonl
{"request":"fn","scope":"client","question":"lookup-function","name":"main"}
{"request":"out","scope":"client","question":"walk-functions","name":"main","direction":"callees","depth":1,"limit":10}
{"request":"data","scope":"client","question":"lookup-variable","name":"sink"}
{"request":"arg","scope":"provider","question":"symbol-detail","name":"invoke","local":"f"}
```

Use the matching provider `--image` and `--debug` for the last request. Both
modes support `lookup-definition`, `lookup-variable` and `call-targets` by
`site`. `code_provenance` describes the definition or variable declaration;
`body_code_provenance` describes the physical body. For lazy parameters and
locals, `procedure_code_provenance` describes the containing procedure. Neither
field replaces `provenance`, assigns a value origin or establishes escape.
`lookup-variable` takes exactly one of `name` or `rva` (hex16), with ordinary
scope and paging. It returns recorded CodeView `S_GDATA32` and `S_LDATA32`
declarations, not an exhaustive variable list. Multiple records can describe
one address; an unmapped declaration can have a null RVA. There is no DWARF
variable reader here.

Read a call in source-to-destination order, including reverse walks and pages:

1. `source_location` identifies the instruction. `caller_code_provenance` uses
   the recorded lexical contexts when available. `raw_dispatch` is the transfer
   kind; `tail_candidate` does not assert that a jump is a call. `dispatch_kind`
   distinguishes `direct`, `indirect`, `pointer`, `virtual`, `dynamic_lookup`,
   `import`, `delay_import`, `mixed` and `unknown` independently of proof.
2. Keep `raw_target_location`, `thunk_location`, `guard_location` and
   `slot_location` separate. The import request names the requested `module`,
   `name` or `ordinal` and `iat_location`. With no identified body,
   `destination_location` is null and `image_relation` is `unknown`.
3. Inspect **each** `destinations[]` witness by `body_id`, `evidence_id` and
   `evidence_kind`. It keeps the final `destination_location`, any raw export
   or table slot and its target, dispatch and owner. Locations include
   `image_id`, `module`, `image_kind`, `rva`, `file_offset` and `section`.
   They can name different images. If a table slot in an EXE jumps through an
   import, `slot_location` and `slot_target_location` are in the EXE and
   `destination_location` is in the DLL.
   Addresses are hex16 byte offsets; compare RVAs only within the same image.
   Section and file mapping require unambiguous section evidence and file
   offsets require backed bytes. PE characteristics distinguish `pe_exe` and
   `pe_dll`. ELF uses `elf_executable`, `elf_pie` (DF_1_PIE),
   `elf_shared_object` (SONAME without interpreter) or `elf_dynamic` for
   unclassified ET_DYN. Unsupported kinds are `unknown`.

The top-level fields summarize the whole site. `destination_location` is null
when alternatives disagree, and also when one of them is an import without a
body or a virtual slot that [has no known destination](#virtual-alternatives-without-a-body).
`image_relation` is then `unknown` and the summary
`callee_code_provenance` does not name the owner of the one known body. Without
such an alternative, `image_relation` is `same_image`, `cross_image`, `mixed` or
`unknown`. Each entry in `destinations[]`, graph edge and path keeps its own
location, relation and owner. The summary does not count unknown arms: read
`proof_status` for those. The summary is not a choice between candidates. These annotations
do not prune arguments, callbacks or unknown arms, change traversal, or close
any proof. Registration is not invocation; no result observes entry into the OS.

For example, the x64 fixtures give these JSONL projections (other fields
omitted; RVAs vary by build). The first three show `inspect_message`, its
`header` parameter from `symbol-detail` and a file-static variable from
`lookup-variable` in `index_symbol_detail.py`. The last three are `call-targets`
results from the linked images in `index_type_detail.py`:

```jsonl
{"question":"lookup-function","code_provenance":{"category":"application","certainty":"declared","basis":"manifest_image","witness":"image-1"}}
{"question":"symbol-detail","variables":[{"name":"header","role":"parameter","code_provenance":{"category":"application","certainty":"declared","basis":"manifest_image"}}]}
{"question":"lookup-variable","name":"observed","role":"static","rva":"0000000000003050","code_provenance":{"category":"application","certainty":"declared","basis":"manifest_image"}}
{"site":"0000000000001030","status":"exact","raw_dispatch":"indirect_call","dispatch_kind":"import","image_relation":"cross_image","source_location":{"module":"client.exe","image_kind":"pe_exe"},"destination_location":{"module":"provider.dll","image_kind":"pe_dll","rva":"0000000000001000"},"callee_code_provenance":{"category":"third_party","basis":"manifest_object"}}
{"site":"0000000000001041","status":"open","requested_import":{"module":"KERNEL32.dll","name":"GetModuleHandleA","binding":"unbound","code_provenance":{"category":"windows_os","certainty":"hint"}},"destination_location":null}
{"site":"0000000000001011","status":"open","dispatch_kind":"pointer","source_location":{"module":"provider.dll"},"destination_location":{"module":"client.exe","rva":"0000000000001000"},"callee_code_provenance":{"category":"application"}}
```

`--capabilities` advertises `code-provenance`, `call-endpoints` and
`lookup-variable`. Re-export to a fresh directory for the additive schema 3
families `code_provenance`, `call_endpoints` and `data_variable`. The stored
`code_owner`, `code_compiland`, `image_layout`, `image_section` and
`data_variable` tables support read-only projection; older publications keep
their existing questions with reduced evidence. Missing data tables give a
re-export error for `lookup-variable`, not an empty inventory.

### Lazy PDB detail (opt-in)

`peelf-index --capabilities` advertises `symbol-detail` version 1. This read-only
question works on existing schema 2 **functions** graphs. No local-variable
rows are added on export. Supply both original files on the **command line**,
not in the JSON. Ordinary graph questions never open them. On the first detail
request for an image the reader maps the files as data, hashes both in full,
checks the indexed identities and PE RSDS / PDB GUID and age, and retains that
verified pair for the batch. Use immutable files. No symbol search, download,
target execution or runtime DIA dependency is involved.

For a [small compiler example](../../tests/fixtures/symbol_detail/README.md),
generate the witness in an x64 Native Tools prompt. Then use PowerShell:

```powershell
python tests\fixtures\symbol_detail\build.py --out C:\scratch\detail
$image = 'C:\scratch\detail\pe\detail.exe'
$pdb = 'C:\scratch\detail\work-pe\detail.pdb'
peelf-index export --mode functions --image $image --debug $pdb --output detail-graph
Get-Content docs\index\examples\symbol-detail.jsonl | peelf-index query --output detail-graph --image $image --debug $pdb
```

The [batch](examples/symbol-detail.jsonl) starts with:

```json
{"request":"formal","scope":"image-1","question":"symbol-detail","name":"inspect_message","local":"header","gap_detail":"grouped"}
```

Use one image ID and exactly one of `name`, `body_id`, `definition_id` or
`instance_id`. A spelling can select several procedures, aliases and inlines;
`body_id` selects physical procedures. `limit` and `continuation` page matching
instances. `local` is an optional exact variable name; optional `rva` is a
16-digit lower-case hex instruction RVA. It filters known lexical extents
and reports location availability **at that PC**, not a memory address.
Shadowed variables remain separate; do not pick one by name. Join each
variable's `scope` to `scopes[].record` and follow `parent` for lexical and
inline context. Record offsets are in the module stream identified by
`procedure` (`pdb:stream:offset`). `type_id` is local to the verified PDB.

For example, one x64 build records `MessageHeader* header` at RSP+64 in
`inspect_message`, with a complete typed x64 argument-home match but **no
recorded live range**. `stamp` has distinct outer and inner records. In
`read_kind`, `tag` has two register intervals separated by a recorded gap.
Intervals and gaps are half-open. Legacy homes without a verified parameter
match have unknown role; `S_LOCAL` flags distinguish parameters, locals and
explicit optimization. A missing `unused_code` returns unknown, not evidence
that it was optimized out. The result describes declarations and storage,
not runtime values. `detail_gaps` records missing, competing or unsupported
evidence within the procedure. `matched` means a declaration matched, not
that all its type, location or provenance evidence exists.

`protection.image` reports image declarations. `protection.frame` and
`protection.cookie` retain physical-procedure `S_FRAMEPROC` and `S_FRAMECOOKIE`
records, not separate checks for each inline copy. `locations[].frame_association`
can link the recorded base and displacement to a frame and a same-base cookie.
`layout_only` is a legacy home without live-range evidence. Even a `recorded`
association says nothing about intervening instructions, `site_checks`,
`protection_coverage` of the variable, or `runtime_enforcement`.

`structural_calls` previews 64 one-hop physical body edges per direction.
When more exist, submit `incoming_next` or `outgoing_next` as a JSONL request
to continue with `walk-functions`; this limit never drops variable matches.
Follow body IDs with `walk-functions` for longer paths. `main` → `inspect_message` →
`read_kind` does **not** establish that the same pointer was passed. The
location of `header` is not the location, allocation or origin of its pointee.
`provenance` reports unknown and the evidence needed for assignments, uses,
per-call argument mapping and pointee history. No name, type, register reuse,
lifetime overlap or graph path supplies that evidence.

The built-in reader seeks to the indexed procedure via the MSF/DBI directory,
not the global symbol walk. Limits per procedure: 8 MiB of symbol records,
65,536 records, 256 scope levels and 262,144 location gaps. Referenced TPI
leaves use the producer's type-offset buckets (at most 64 KiB to seek within
a bucket, 32 MiB aggregate lookup budget); unsupported types retain the raw ID.
Missing inputs or identity mismatches produce a request error. Missing extents,
unresolved inline scopes, unsupported locations, separated code and resource
limits can leave detail unknown. No DWARF variable query is advertised.

### Value flow (opt-in, Windows x64 input)

`value-flow` version 1 follows **copies of one value**, not pointee contents.
It uses the same exact-pair checks and existing schema 2 functions index as
`symbol-detail`. Supply an image scope, one function selector and a required
`local` (parameter or local name). A graph walk still describes connectivity
only. Neither export, `symbol-detail` nor the stored graph acquires inferred
edges. In an x64 Native Tools prompt with Python 3.10+ and a free `X:` drive:

```powershell
python tests\fixtures\value_flow\build.py --out C:\scratch\flow
$image = 'C:\scratch\flow\pe\flow.exe'
$pdb = 'C:\scratch\flow\work-pe\flow.pdb'
peelf-index export --mode functions --image $image --debug $pdb --output flow-graph
Get-Content docs\index\examples\value-flow.jsonl | peelf-index query --output flow-graph --image $image --debug $pdb
```

The [example batch](examples/value-flow.jsonl) starts at `flow_first`'s
`local`. In the verified compiler build, the graph leaves `flow_receive`'s
indirect call at RVA `108b` unresolved. In the `flow_first` context, an
RIP-relative address, store, reload, two direct calls (`103a`, `1066`)
and the reload at `108b` lead to `flow_alpha` at `1000`. `target_status:
fixed_in_context` means this address is fixed **if** the recorded entries and
straight-line copies execute under the Windows x64 ABI with unmodified code
and frame storage. It does not establish execution. `address_rva` is the
materialized address, not the destination of any subsequent thunk. Use
`target_body_id` with `lookup-function` or `walk-functions`, or a hop's
`site` with `candidates-for-site`.

Starting at `flow_receive.saved` retains distinct caller paths: `flow_second`
and the last assignment in `flow_replace` reach `flow_beta`; `flow_unknown`
has a runtime input and **no** known destination. Starting at
`flow_forward.value` follows 17, 34, 51 and 68 separately. The one-based
argument positions are 2, 2 and 1; this traces the integer, **not** the
indirect target. Each hop identifies its body, signature, site and copy
steps. Frame displacements are relative to RSP on entry. Integers are raw
unsigned bits. `flow_gaps` explains missing evidence; `query_complete` is
about pagination, not exhaustive data flow. There is no global uniqueness claim.

The selected procedure needs a unique procedure-scope `S_REGREL32` RSP
home and matching `S_FRAMEPROC`. Only 32/64-bit integer-class scalar copies
in nonmember, nonvariadic signatures with up to four parameters are modeled.
The reader follows immediate values, RIP-relative addresses and full-width
register/stack moves. It stops at the **first call** per entry, taking
incoming contexts only from matching direct sites. Branches, unsupported
operations, partial writes, unknown aliases, missing or competing homes,
signatures or entries, thunks and unrelated intervening calls can prevent
continuation. Unsupported cases stay unknown. Limits: 128 instructions per
prefix, `depth` 1..8 calls including the selected site (default 4), 16
incoming contexts per entry, 64 traversal/lookup steps per instance and
16 destination names. `limit` and `continuation` page up to 16 matching
instances at a time; they do not resume a truncated path.

### Type detail and virtual dispatch (opt-in)

`type-detail` version 1 reads the explicitly supplied, matching PE and PDB
against an existing schema 2 **functions** index. Both file digests, image
identity and PDB GUID/age must agree. No export change, target execution,
source checkout, DIA installation or additional database is needed to query.
The [original witness](../../tests/fixtures/type_detail/README.md) uses DIA
only as an independent test oracle. From a Windows x64 developer shell:

```powershell
python tests\fixtures\type_detail\build.py --out C:\scratch\types
$image = 'C:\scratch\types\pe\types.exe'
$pdb = 'C:\scratch\types\work-pe\types.pdb'
peelf-index export --mode functions --image $image --debug $pdb --output type-graph
$batch = Get-Content docs\index\examples\type-detail.jsonl
$rows = $batch | peelf-index query --output type-graph --image $image --debug $pdb | ForEach-Object { $_ | ConvertFrom-Json }
$object = $rows | Where-Object { $_.request -eq 'variable' -and $_.type -eq 'result' }
@{request='follow'; question='type-detail'; scope=$object.image_id; type_id=$object.variables[0].type_id; gap_detail='grouped'} | ConvertTo-Json -Compress | peelf-index query --output type-graph --image $image --debug $pdb
```

The [batch](examples/type-detail.jsonl) starts at `inspect_node.object`, a
`Combined*`. Follow **each** matching variable's `type_id` (`tpi:<decimal>`,
local to this PDB), or supply exactly one case-sensitive qualified `name`.
`path` retains the wrappers; `declarations` separates forward references
from `definitions`. Each result carries the PDB SHA-256. `limit` pages
definitions within one result envelope; replay the request with its summary
`continuation`. `query_complete` concerns pages, not whether all evidence
exists. Inspect `search_complete`, `sources_complete`, `type_gaps` and
individual `needed` fields. A missing class or incomplete `Opaque` is
unknown, not a zero-byte object.

`Combined` is 64 bytes in this build. The definition points to line 31 of
`types.cpp`; IPI file/line records stay with their own declaration or
definition. `path_matches` lists indexed source identities and checksums,
not proof the current source tree matches. Follow field and base IDs as
needed, including `Node.next` back to `Node`. The two `Packet` specializations
are recorded types; their argument text is spelling only. `VirtualChild`
has a virtual `Anchor` base: vbptr offset 0 and vbtable index 1 do **not**
give a fixed object offset. `methods` keeps overloads, signatures, adjustments
and introducing slot offsets. Raw field offsets in `record` are relative to
the containing CodeView payload, not the object.

`image_layout.tables` joins decorated type identities to RTTI, the public
symbol address map, address points and linked slots. `Combined` has tables
at object offsets 0 and 16. The first inherits `Primary::inherited` and
overrides `transform`; the second points to `Combined::adjust`. Compare
`bases_at_offset`, `shapes`, `method_record` and the implementation class.
The byte offset **within the table** is not the object offset. Keep the raw
pointer word, raw target RVA, optional thunk and final destination separate.
Neither the last observed slot nor a shape alone proves a full table extent.

For `site`, use the indirect call's 16-digit lowercase hex RVA from the
current graph. The sample RVAs are build-specific. Both calls have the same
declared `Primary*` and load slot byte offset 8:

| Site in the verified build | Conditional static destination |
|---|---|
| `00000000000012e9` | `fixed_in_context`: `Combined::transform` at `1220` |
| `000000000000141a` | `alternatives`: that body or `Alternative::transform` at `1200`; the selecting argument or branch outcome is missing |

Use `dispatch.alternatives[].evidence.destination.body_id` with
`lookup-function` or `walk-functions`. `candidates-for-site` still returns
the original graph evidence. The optional x64 model requires an exact
procedure and member-site signature, matching fixed stack frame, one local
object or both arms of a masked argument choice, direct construction, final
vfptr stores, matching class and base evidence, slot load, spill, receiver
reload and call. It assumes the recorded entry executes under the MS x64
ABI, constructors return normally and code, tables and frame are not
externally modified. It stops on competing owners, missing evidence or
unsupported code. It does not prove execution, infer a receiver from a
signature, or follow arbitrary heap pointers. For a copied function pointer
rather than a virtual method, use `value-flow`.

The batch shares the matched mappings and MSF reader. Exact IDs seek type
buckets first. Name/forward and source searches can stream TPI/IPI without
materializing all types. Each lookup bounds each stream walk to 24 Mi
records or 1 GiB and selected-record work to 64 MiB. Limits include 8 MiB
of decoded detail, 16 wrapper steps, 64 field lists per layout, 64 declarations
and 64 definitions. A page allows 4,096 source/layout lookups and rows,
64 tables and up to 16 public records (64 KiB) per point. Dispatch allows
128 instructions per procedure, at most two constructed objects and 64 KiB
of stack or offsets. Paging does not bypass a search or evidence limit.

### Unresolved sites (opt-in)

`unresolved-sites` version 1 streams one result per `(image_id, site)` with
`resolution` equal to `unresolved` or `unresolved_thunk`, in RVA order.
Use an existing schema 2 **functions** index and the exact x64 PE/PDB pair.
The [example](examples/unresolved-sites.jsonl) works with either compiler
witness above; replace `image-1` with the recorded image ID as needed.

```powershell
Get-Content docs\index\examples\unresolved-sites.jsonl | peelf-index query --output type-graph --image $image --debug $pdb
```

Omit `limit` for a single pass. Otherwise replay the request with the
summary's `continuation` until `query_complete` is true. The batch validates
and maps the pair once. It does not use existing candidate lists as an
oracle. Count sites, not paths, and report `candidates` separately.

`paths` and `flow_gaps` describe the value-flow model at depth 4, starting
from a named PDB home on the actual indirect operand's reload chain. An
address fixed for one incoming path is not a unique target for the site.
`dispatch` applies the local receiver model above, searching for its
declared type only after the instructions qualify. Check `dispatch.status`,
the alternatives and `needed` before following a body. Both models report
their own limits; their failure counts overlap. Direct calls, thunks and
tail transfers outside these models still have rows. The top-level `status`
stays `unknown` even with conditional evidence: neither the sealed graph
nor runtime behavior has been changed or verified.

## Call evidence and read-only queries

`transfer` is decoder evidence, including non-call branches. `call` has one row per
recognized call or tail candidate. `raw_target`, `first_thunk`, `thunk.next_target`,
`target` and `import_id` distinguish an instruction operand, intermediate jumps and
final binding. The JSONL `thunks` array follows `first_thunk` and `next_target`
within the same image, stopping before a repeated or missing hop. A cycle,
conflicting records or unavailable target can leave the final binding unknown.
`transfer_body` enumerates owners, `call_target` includes all candidate bodies,
and `instance` plus `name` enumerate recorded aliases. A null singular body ID can
mean ambiguous ownership. `entry_alias` links extentless public spellings to **every**
matching entry in the same image, not to an arbitrary source owner. These linkage
names are valid selectors; `entry_aliases` reports the caller or target role without
creating extra measured instances. `call_line` and `call_inline` preserve overlapping source
spans and competing innermost frames. They do not force a single attribution.

`debug_signature` retains original call and return PCs. `site_type` joins only an exact
instruction PC, or, when absent, the exact continuation of a normal call. Explicit
parameters exclude `this`; null counts and lists are not empty parameter lists.
`compiler_relation` preserves callers and callees separately, never as synthetic sites.
An enclosing inline record with disjoint extents identifies `owner_definition_id`,
not a particular `instance_id`. `pdb.inline` counts physical CodeView records;
`pdb.inline_extent` counts their separate half-open ranges. A child must fit in a
single enclosing range. Holes are not attributed to either neighbor.
`call_candidate` holds pointer-slot or virtual-slot evidence, not a unique resolved
edge. `address_use` records raw operands and slots. Only exact entry matches promote
to `address_taken`. A `vtable` address is the address point; `vtable_slot` retains the
raw target and the target after known jumps. `guard_table.present` is nullable; a
missing or unreadable table is not a recorded count of zero.

`call_operand` retains the actual receiver and table loads separately from a
stack spill, a static pointer slot or a Guard dispatch slot. `virtual_target`
links each alternative to its `debug_signature`, operand site (possibly inside
a compiler thunk), table, receiver offset, slot and final body. If a direct call
enters a virtual thunk, follow `first_thunk` and `thunk.next_target`, not a
synthetic final address. Where the incoming first parameter is preserved, its
pointer type is recorded separately from the class of a member function.
`receiver_store` records supported local constructor alternatives. `virtual_base`
records a specific complete-object displacement and the signed `vbtable` entry
used to establish it. Do not reuse that offset for a different complete object.

### Saved virtual targets

On Windows x64, `receiver_paths` includes the `vfptr_load`, `slot_load` and
`spill` instruction RVAs. A private store need not invalidate a matching global
or field read. A saved slot can survive an intervening argument call when a
fixed allocation and a bounded outgoing area put it outside shadow space and
stack arguments. The bound uses a complete Win64 signature or the first named
RSP local in a matched fixed PDB frame. A probed allocation requires a matching
frame size. A branch such as `p->f(a ? b : c)` must preserve the same saved
word on every path.

Taking the address of a containing struct can expose a pointer field. With
an unknown index, the stack displacement in `&buffer[i]` alone cannot rule
out overlap with a saved word. Forming the address is not a write, but a
helper can use it to change the word. A reload from a global, field or
exposed stack home can also identify a location without identifying the
same object. To recover a candidate despite such uncertainty, the indirect
call must use the saved word directly in a matching frame, with a unique,
complete PDB member-call signature that records a receiver, not a function
pointer. This does not prove the saved value survived or narrow the receiver
set. An overlapping write, an indexed store that could reach the word, or
exposing the whole frame to a callee discards this evidence.

On Win64, adding or subtracting a constant from a tracked frame address
exposes the word it reaches, including in loops. For a target saved at
`rsp + 40`, moving a pointer from `rsp + 64` back by 24 bytes and passing it
to a helper exposes the target itself; moving it back by 8 does not. Look
for `kind:"frame_address"` in `abi_inputs`, not a load of the word. Tracking
does not cover `cmov`, `xchg` or a join of different frame addresses.

For example, in the [spill fixture](../../tests/integration/index_spills.py)
`Runner::several` calls `task->one(help(help(help(i))))` in a loop that also
passes `&b[i]` to `fill`. With the DLL omitted, `call-targets` lists
`Local::one` in `targets` and the imports for `Task::one` and `Plan::one`
in `external_targets`. The saved target supports candidates, not an incoming
`receiver_entry` binding or an exact edge. `proof_status` stays `open`.

### Adjusted receivers

Schema 3 stores equivalent layout searches once. `virtual_set` keys a search by
**calling image, decorated identity, slot byte offset, receiver adjustment
and enclosing class**. `virtual_option`
retains the table's image (`table_image_id`), concrete class, subobject
displacement, table, slot, and the image, address and body of the target
(`target_image_id`, `target`, `body_id`). The two images differ when the slot
jumps through an import that another module supplies. `class_rva` and
`address_point` belong to the table's image. `virtual_import` keeps the slot,
its `stub` and the import, also without a provider. `virtual_unresolved` holds
the slots and classes that gave neither. `virtual_source` binds the site, operand and signature evidence
to a set. A set may be empty; it is not a proof. Its `set_id` is local to this
publication. Never use the raw options as a site's answers: constructor stores
can restrict them, and different signatures can reach the same slot.

On MSVC x64, a virtual method can receive a pointer to a secondary base.
The same slot in the primary table may name an unrelated method. Keep three
byte offsets separate:

| Field | Measured from |
|---|---|
| `site_types[].receiver_adjustment`, `argument_signatures[].receiver_adjustment` | The start of the class named by the CodeView member signature. Zero means unadjusted; null means no adjustment was recorded. |
| `receiver_paths[].receiver_offset` | The start of the particular complete object whose table was found. |
| `receiver_paths[].byte_offset` | The address point of that table, not the object or the stack. |

In `index_receiver_places.py`, `D` inherits from `A` and `B`. The `B`
subobject starts 16 bytes into `D`. `D::b0` calls `b1` at byte offset 8
in that subobject's table. The fixture lists `D::b1`, `D2::b1`, `D3::b1`
and `Y1::b1`, not `D::a1` at byte offset 8 in the primary table.

The index locates the subobject separately in each complete class. Distinct
copies of a nonvirtual base can contribute at different offsets. A virtual
base can move, so its position needs the complete object's layout. Without
RTTI (`/GR-`), PDB records can establish only fixed nonvirtual positions.
Duplicate class descriptions, repeated placements at the same offset,
cycles, out-of-bounds bases or conflicting layouts can leave a class
unresolved with `subobject_not_identified`. Other classes can still contribute.

A CodeView site type with no recorded adjustment selects no table. Neither
does one that contradicts a known offset within the caller's object, even
if the record says zero. The signature can still appear in `site_types`.
The decoder does not follow a receiver adjustment made by `add rcx, imm`;
virtual-base calls can also lack a recovered slot under `/Od`. An adjusted
lookup never falls back to the primary table, uses
[caller narrowing](#narrowing-by-the-calling-class) or establishes a
`receiver_tables` proof.

`debug_signature.receiver_adjustment` appears in `function_type` and
`site_type`. It is null for DWARF; ELF lookup is unchanged. The manifest
schema version and SQLite `user_version` remain 3, but the new columns and
`virtual_set` key change logical digests. Earlier schema 3 publications
still answer call queries but omit the new field. Re-export with fresh
shards into a new directory; querying an old index does not correct its targets.

### Narrowing by the calling class

An MSVC site type names the class that **declares** the method. For
`step()` inside `Left::run`, that is `Base`, which also admits the siblings of
`Left`. On Windows x64, a second fact can bound the call: the receiver is still
the pointer that `Left::run` received. `virtual_set.enclosing` then holds the
calling class, and `excluded_tables` counts the tables left out. `call-targets`
and the other call queries show the same facts for the site:

```json
{"receiver_limits": [{"type_evidence_id": "image-1:e:42", "declared_class": ".?AUBase@@",
  "enclosing_class": ".?AULeft@@", "table_count": 8, "excluded_tables": 12}]}
```

`table_count` counts distinct tables kept, not distinct implementations. In
the [receiver fixture](../../tests/integration/index_receiver_limits.py),
`Left::run` can still reach the inherited `Base::step` and the override in
`Behind`, where `Left` is the second base. It does not list `Right::step`.

The caller can be a member function or a free function whose first parameter
is a pointer to the class. All of these must hold:

- The search has zero adjustment and `receiver_entry` shows that the receiver
  is unchanged since the entry.
- The caller has one function type, and its class has one RTTI descriptor and a
  complete base list. The declared class is at offset 0 in it.
- Every folded owner of the caller has typed the call. The site then keeps
  the union of the owners' sets. An owner known only by its linkage name
  prevents narrowing. One with neither debug information nor a name cannot
  be seen, here or in the site type.
- No constructor evidence already selects the tables.

A table is excluded only if its own complete RTTI layout contradicts the
calling class: that class is not in it, or is there only at other offsets.
Nothing is excluded because of a missing construction, a Guard
CF entry, a matching signature or an unknown offset. Tables without RTTI stay.
So do tables of the calling class's own bases, since an object has those while
its base constructors and destructors run.

This rests on one assumption: `this` points to an object of the calling class,
as C++ requires. **The site stays open**, because an unsupplied image can hold
another derived class. Receivers that were reloaded, reassigned or adjusted to
another base are not narrowed, nor are calls through a virtual base. ELF
sites already use the type from DWARF and need no second bound.

`pdb_class`, `pdb_base` and `pdb_vftable` retain type shapes, nonvirtual base
offsets and table symbols. `pdb_receiver_layout` can establish an
alternative when a public names the owner and the subobject offset fits but
RTTI is absent (`class_rva` is NULL). This does not close the receiver set.
Multiple displacements can share one folded table, slot and physical body.
`virtual_option` includes `receiver_offset` in its key, while `call_candidate`
counts that physical slot/body only once. In functions mode, recorded slots
and debug thunk destinations can also seed indexed jump-stub probes.

`virtual_target` and `call_candidate` are now views. SQLite does not expose
primary keys on views. Their logical keys are, respectively,
`(image_id,site,type_evidence_id,operand_site,table_evidence_id,slot_evidence_id,body_id,receiver_offset)`
and `(image_id,site,body_id,evidence_id)`. Single unrestricted witnesses with
no competing destination share a physical candidate list. Other sites retain
individual `candidate_record` rows after filtering and deduplication. `shared`
in `virtual_source` describes storage, not multiple logical callers. The
manifest reports both the stored tables and the two logical relation counts;
do not add them together. Compare logical digests only within the same schema
and producer. A change in physical layout requires fresh shards. Filter by
`image_id,site` or `body_id` before expanding large alternative lists.

Join `call_context` to `context_source` and `context_virtual_target` on image,
site and context. The latter links alternatives only to the instance named by
the receiver signature, never to all owners of a folded site. An ambiguous
overlap is not the caller's own source line. `inlined_at.inline_copy_id` groups
the disjoint extents of one copy. Its definition position is **not** the
invocation: `inline_invocation` uses immediate-parent lines covering the extent
start. Missing and competing positions get instance-scoped gaps. Missing source
columns stay NULL (`no_columns_in_symbols`); never use row order as a column.

### Runtime choices

`call-targets`, `candidates-for-site`, `callers-of`, `callees-of` and both
directions of `walk-functions` report the same **physical site** decision.
It is independent of the existing `status`, `resolution`, `confidence`,
source attribution and per-context proof. No profiling is involved.

| `flow_status` | What to follow |
|---|---|
| `exact` | The strict answer proves a destination. This does not prove the transfer executed or that a tail candidate is a call. |
| `inferred` | Follow the listed physical bodies as candidates. This includes sets closed under assumptions and open sets with even one known arm. |
| `external` | The only known destinations are imported functions without a bound body. Inspect `library`, `import_name`, `ordinal` and `import_id`, or `external_targets` for a virtual or pointer call. |
| `unresolved` | No bound body or identified import. Keep the operand and `proof_reason`; do not infer absence. |

`external_boundary` marks an identified import even if a provider was found. It
also covers imports reached through a virtual slot or pointer; see
[Imported targets and providers](#imported-targets-and-providers).
`proof_status` and `proof_reason` mirror `call_answer`; keep `proof_kind` and
`assumptions` with them. `runtime_choice:true` means static evidence supports
selection, **not** just that the proof is open. `choices[].choice_basis` explains why:

- `address_selection`: distinct final bodies from local address definitions, or a known destination and an unbound arm. `pointer_arm.source_id` joins `pointer_fact.evidence_id`. `selector_site`, `operation` and `taken` identify a conditional branch or move; `taken=1` means branch taken or move performed. `definition` is the defining instruction, not the selector. A missing value is not address zero.
- `indexed_table`: a bounded index with distinct destination cells or a known cell and missing bindings. Count distinct `data_slot` values, not the relocation and data scan of the same word. `bound_site`, `base`, `last`, `stride` and `cell_count` describe the lookup.
- `caller_input`: different recorded sites or selected addresses at one site supplying different destinations to the same incoming parameter. Follow `argument_image_id`, `argument_site` and `argument_id` back to `argument_registers` at the supplying call. Compare RVAs within each image, not across clients. Competing writes to shared storage alone cannot establish a last writer or a runtime split.
- `receiver_slot`: different tables and destinations for **one** signature and operand. `receiver_paths` preserves `type_evidence_id`, `type_instance_id`, load sites, displacement, table, slot, provider, target and available selector/constructor stores. Different folded owners alone, or multiple offsets reaching one body, are not choices.

The dispatch check conservatively treats same-named modules across the build
as alternative providers. It does not decide whether the files can coexist
or whether different importers select the same copy. If two tables, cells
or callers lead to the same import, the two copies alone leave
`runtime_choice:false` and `provider_status:"ambiguous"`. A local
body next to that import, two different imports, or modules with different names
can still be a choice. An imported function stored in an object by a caller has
no link back to that caller, so `caller_input` does not count it.

`choices[].unknown_arms` counts recorded unbound selection witnesses or missing
table cells, not all possible executions. It is null without a denominator.
`pointer_paths` retains `source_id`, origin, write and argument witnesses,
raw and final targets and `body_id`. `path_gap` distinguishes an `unknown_arm`
from an address whose `target_not_identified` leaves it without a body.
The graph emits one edge per physical destination, including one for each
imported function without a body. Each edge keeps the
site-level choice, its own paths and unbound selection witnesses, even when
siblings are on other pages. No fake body or edge represents an unknown arm.
Use `call-targets` at the same image and site for all paths and `contexts`.
`runtime_choice:false` is not proof of a single possible flow.

For example, the MSVC `/Od` `mixed` fixture in
[`index_type_detail.py`](../../tests/integration/index_type_detail.py) selects a
local function or a caller-supplied pointer. Previously it had no target. In
one build, `je` at `0x1072` reaches the unknown arm if taken; fallthrough
supplies `left_arm` at `0x1000`. The call at `0x108c` now reports `inferred`,
`runtime_choice:true` and one unknown arm. Strict proof stays `open` with
`selection_paths_incomplete`. RVAs vary by build; start with `callees-of`:

```jsonl
{"request":"find","question":"callees-of","scope":"image-1","name":"mixed","gap_detail":"grouped"}
{"request":"arms","question":"call-targets","scope":"image-1","site":"000000000000108c","gap_detail":"grouped"}
{"request":"follow","question":"walk-functions","scope":"image-1","name":"mixed","direction":"callees","depth":2,"limit":1,"gap_detail":"grouped"}
```

The last request needs a functions index. The schema 3 reader can project
existing pointer and virtual evidence without modifying an older publication
with `virtual_source`. Selector fields are null where not recorded. Re-export
to a fresh directory for `pointer_arm` and previously discarded arms. Do not
merge old and new shards. The analysis retains one witness per address
definition and a marker for unknown input, not every nested branch predicate.
Incompatible frames, clobbers and decode gaps can still lose paths. No change
to caller completeness, execution observations or the separate
`unresolved-sites` diagnostic.

### Control flow and exceptions

A value reaches an x64 call along every path, not only along the instructions
printed above it. The indexer joins values at branch targets, at the cases of a
switch whose table it can read, at loop headers and, in x64 PE images, where an
exception handler resumes. Each distinct address becomes one alternative.
A path whose source is unknown becomes an unknown arm.

Two additive tables record what it could not follow and what the exception
runtime can do:

| Table | Meaning |
|---|---|
| `open_flow` | Intervals `start` to `end` with an incoming path that is not known. `unresolved_switch`: an indirect jump in the function has targets that no readable table describes. It can enter any part of the function, also code on the other side of bytes that do not decode, so all of it is listed. `exception_handler`: the function has handler data in an unsupported format. |
| `exception_flow` | One row per function, `handler`, `kind` and `metadata` record. `start` and `end` bound the protected code; `range_count` says how many protected ranges lie between them. The `exception_transfer` view adds `source_body_id` and `target_body_id`. |

Inside an `open_flow` interval a register value is a possibility, never a proof.
The site stays `open` with `incoming_paths_incomplete`, or with the reason of its
candidates. A direct call, or an import or pointer slot encoded in the instruction
itself, keeps its proof. An import carried in a register still shows
`flow_status:"external"` if no provider was found; read `proof_reason` with it.

`exception_flow.kind` says how the runtime enters `handler`:

| `kind` | Handler |
|---|---|
| `catch` | A catch block, compiled as a separate funclet on the frame of the function. `type_descriptor` is null for `catch (...)`. |
| `unwind`, `finally`, `filter` | A cleanup, `__finally` or filter funclet on the same frame. |
| `destructor` | An ordinary function that the unwinder calls. |
| `except` | A label inside the function itself. `target_body_id` is null. |

`provider` names the metadata format: `fh3` or `fh4` for C++ frame handlers, or
`c_scope` for the C scope table. These rows are **not** calls. They never appear
in `call`, `callers-of` or `callees-of`, and do not add to caller inventories.
`walk-functions` crosses them in both directions as
`entity:"exception_transfer"` and spends one level of `depth`. A call made in a
catch block therefore leads back to the function that contains the `try`.
`lookup-function` lists `exception_handlers`, `exception_parents` and
`open_flow`. A call result inside a funclet has `exception_parents`, and one
inside an open interval has `open_flow`. A transfer says that the metadata
permits it, not that an exception is ever thrown there.

```jsonl
{"request":"down","scope":"image-1","question":"walk-functions","name":"guarded","direction":"callees","depth":2}
{"request":"up","scope":"image-1","question":"walk-functions","name":"recover","direction":"callers","depth":2}
```

These names come from
[`index_control_flow.py`](../../tests/integration/index_control_flow.py), which
also holds the switch, exception and loop cases. For instance, `after_catch`
sets a pointer to `f1`, calls something that can throw, and sets it to `f0` in
a `catch`. Unoptimized code calls through one instruction. That site now lists
both functions and stays open; before, it reported `f0` or `f1` as exact.

The coverage family `exception_flow` counts runtime functions with a language
handler. Its gaps are `unsupported_unwind_data`, `invalid_chained_unwind`,
`truncated_handler_data`, `unsupported_handler_data`, `ambiguous_handler_owner`
and `handler_data_limit`. The first two mean that the unwind data itself cannot
be read, so it is not known whether the function has a handler. They are listed
even if no function has a known handler. `expected` is then null and the family
is not complete.

Limits:

- A switch table is read only if the bound covers every part of the index that can vary. A check of `cl` does not bound `rcx`, unless the rest of `rcx` is known to be the extension of `cl`. The compared flags must still be the ones the branch reads, and every path to the jump must use the same table base. Otherwise the jump is an `unresolved_switch`. That includes a bound that also needs an earlier sign check, or an index extended separately on several paths.
- A write to the stack through an index register can change any word of the frame. What a word held stays listed as a possible target, never as an exact one.
- A join keeps at most 16 alternatives, then adds an unknown arm. A function keeps at most 4,096 joins with state, 256 stack words at each and 64 protected ranges. Past a limit the value becomes unknown, not exact.
- Values that a handler can observe are joined at the point where it resumes. Which protected instruction threw is not modeled.
- FH3 data can be shared by many functions. The number of transfers read from it is limited by the size of the file. Past that limit the function gets the gap `handler_data_limit` and an `exception_handler` interval.
- ELF landing pads (LSDA) are not read. ELF functions named `*.cold` are treated as parts of a function with unknown input.
- On ELF, operand flow in an open interval keeps its earlier behavior, but its proofs are withheld in the same way.
- Indexes exported before this feature have neither table. Queries on them omit the new fields. Re-export to correct old `exact` answers.

### Pointer paths

`pointer_target` connects an indirect call to the place where a function's
address was taken. `pointer_flow` holds the single steps, and `parameter_summary`
what a function does with a pointer it receives. Every path is a candidate:
finding one caller or writer never shows that there is no other.

**Forwarding.** A function can pass a parameter on in the register it arrived
in, without an instruction that mentions it. `abi_input` shows this as
`kind:"incoming"` with `source_position` equal to `location_index`. The indexer
adds such a step to `pointer_fact` only where it matters: a function further
down calls the parameter or stores it, or the caller uses the pointer that the
callee returns. It follows as many steps as needed, through `jmp` tail
transfers and incremental-link thunks. The `evidence.method` of these rows is
`abi_input`. An object pointer that is only passed along gets no row, so a
missing row is not a claim about the argument.

In [`index_pointer_paths.py`](../../tests/integration/index_pointer_paths.py)
`first` passes `f0` through `hop3`, `hop2` and `hop1` to `invoked`, which calls
it. `call-targets` for the call in `invoked` lists `f0` and `f1`, sets
`runtime_choice` and stays open. In `replaced` the parameter is overwritten
before it is passed on, so only the new value is listed. A value truncated to
32 bits is not followed. A function that receives a pointer without calling it
is a registration at most, and never appears in `callback-invocations`.

Forwarding covers register arguments only, not those passed on the stack, and
full 64-bit copies only. The site must belong to exactly one function range.

**Through objects, globals and results.** From each unresolved pointer call the
indexer searches backwards for values that can reach it. It follows arguments,
returned pointers, fields of objects that a caller or callee owns, words in image
memory and pointers in constant data, over several calls and in combination. A
candidate gets a `pointer_paths` row on the call. Its `kind` says where the call
read the pointer:

| `kind` | The call reads its target from |
|---|---|
| `parameter` | An argument. |
| `return_value` | The result of another call. |
| `field` | An object whose address is an argument. |
| `result_field` | An object whose address another call returned. |
| `pointee` | An object reached through a further pointer. |
| `frame` | An object in the function's own stack frame. |
| `global`, `table` | Image memory. |
| `callback` | Any of these, where the value came from another image in the manifest. |
| `field_writer` | A field of an object that the search could not identify. The function was stored in the same field of the same class **somewhere**, not necessarily in this object. |

`origin_id` is where the address was taken. `write_id` is the store that the
call reads, `argument_id` the call that passed the value and `object_id` the call
that passed the object it was stored in. `setter_id` is the call that
gave the object to the function that stored it.

The search remembers which call it entered a function through, so a value
passed at one call does not come back out at another. Two local objects of one
type stay apart. A store after the call, or one that a later store in the same
straight-line code replaces, is not a candidate. A callee that receives the
object can replace a field, so both values are listed.

`field_writer` is the weakest evidence and is used only if the search finds
nothing. It needs matching decorated class names from the PDB for `this` or the
first parameter, in one image. It never counts as a callback invocation or as a
runtime choice. Fields at the same offset of another class do not match.

Two possible values alone do not establish `runtime_choice`. Two callers that
each pass their own object can give `caller_input`. Two stores to one global
do not: they show what the word can hold, not that a call uses both.

For a fixed word in image memory, the search considers table bases no farther
back than the widest recorded table span (`last - base`) in that image. A write
matches only if the word falls on its stride and is no later than `last`.
In the optimized [pointer fixture](../../tests/integration/index_pointer_paths.py),
`put_wide` can write `f2` to any of slots 0 through 3 and `put_narrow` can
write `f3` to slot 0 or 1.
`fire_both` reads slot 1 and lists both candidates; `fire_last` reads slot 3
and lists only `f2`. `fire_outside` reads slot 4 and gets neither. These fixed
reads have `kind:"global"` on any paths found and stay open.

In the same file, `check_stored` has a case for each rule. `any_box` is called
from `box0` and `box1` with different objects and lists `f0` and `f1` as a
choice. `one_box` lists only `f2`, although an object holding `f3` is
passed elsewhere. `remember` stores `f5` in an object that nothing calls through,
so `f5` is in `address-uses-of` but not in `callback-invocations`.

These sites stay `open` with one of these reasons, whether or not they have a
candidate: `parameter_inputs_incomplete`, `field_writes_incomplete`,
`global_writes_incomplete`, `table_writes_incomplete`, `return_value_not_proven`
or `local_writes_incomplete`. The last one is for a pointer in the function's own
frame.

Limits:

- For one call, the search visits at most 16,384 places, remembers eight nested calls and follows four further loads. If it stops early, the gap `pointer_path_limit` in the family `pointer_paths` names the call: targets may be missing. `call-targets` and `pointer-writes` list it for that site only; `callback-invocations`, incoming queries and `caller-inventory` list it as well, because any function could be the missing target. Older nested calls are forgotten rather than guessed, which can add candidates but not remove them.
- Objects on the heap are known only by the call that returned them. Containers, lists and pointers computed from an index are not followed.
- A store through a pointer that a getter returned is found only with `field_writer` evidence. A store through two pointers, as in `p->q->cb = f`, is not found.
- For an object reached through a parameter, every earlier store counts. Which one was last is not decided.
- A pair of pointers stored with one 128-bit move is not read, nor is a value or object passed on the stack. A store that follows the call inside a loop is not listed.
- Reading a local array through an index makes the whole frame visible to unknown writes. The index does not know where the array ends, so saved pointers beside it are lost.
- Data that an image imports from another (`__declspec(dllimport)` variables) is not read across the two. Calls and values cross images only on PE.

### Destination and argument evidence

`call_answer` has one row per physical `(image_id,site)`. `exact` identifies
one body by operand, resolved jump chain or uniquely bound pinned import.
`closed` is conditional on the JSON string array in `assumptions`. The supported
cases are a fully bound local address selection with no unknown arm outside
[open control flow](#control-flow-and-exceptions), a bounded read-only pointer
table, a constant lookup against a unique pinned provider and conditional
MSVC receiver tables as described below. `open` always
has a `reason`; its candidates are **not**
an exhaustive list. `call_destination` retains each evidence path. Count distinct
`body_id` values, not rows; join `instance` and `entry_alias` for the names.
No current case certifies a closed empty set. `proof_kind` identifies the
derivation, not whether the call executes. An unrecognized proof yields `open`
with `unsupported_target_proof`, never a default `exact`. A tail candidate
remains a candidate.

For a logical caller use `context_answer` and `context_destination`, keyed by
`(image_id,site,context_id)`. An unpartitioned pointer set at a shared site
stays open for each context. A source association gap (`source_reason`) does
not by itself change the physical target set. Join `context_source` separately
for every line, column availability and object contribution.

`receiver_tables` is conditional on the listed build containing every provider,
type and ABI rules being respected, normal entry with no unrecorded control
flow, and unmodified MSVC x64 vftables with relocatable revision-1 RTTI.
`receiver_inventory` checks pinned image/PDB pairs and reconciles independently
counted DIR64 references to self-identifying locators with decoded table headers.
It also checks the declared class subtree sizes. `receiver_layout` walks from
each complete class to its base subobjects, using the specific complete object's
vbtable for virtual bases. `receiver_proof` links the incoming first pointer
parameter and call or member-thunk type to the number of matching tables.
Every matching subobject must have a table, a corroborated relocation at the
requested slot and one final body. This does not certify the *end* of the
table, construction of a class, or execution. A missing table never certifies
an empty set. At a folded instruction, a proven context can be closed while
the physical union stays open because another context lacks evidence.

For MSVC virtual calls, keep three questions separate:

1. **Which tables are present?** `??_7` and `??_S` PDB data publics and
   `S_LDATA32`/`S_GDATA32` module vftable records identify address points,
   including anonymous, lambda-related and function-local types. A display
   name alone cannot bind a class. `vtable.locator` and `class_descriptor` link them to image RTTI.
   For a simple type nested in two anonymous namespaces, the reader recognizes
   MSVC's repeated scope (`.?AUNested@?A0x1234abcd@1@`) and keeps the full
   decorated name. It does not infer an owner from an arbitrary numeric suffix.
   `class_base` is an RTTI hierarchy, not an exhaustive copy of PDB type records.
   A prefix of relocated slot words does not prove the size of the table.
2. **Which implementations fit this call?** A matching receiver value, vfptr
   and slot loads establish `call_operand.slot_offset`. `site_type` supplies
   the declared class identity, not the concrete object. `virtual_target`
   requires a compatible subobject, table, slot and final body. Count distinct
   bodies, not paths. Never substitute a stack displacement for a slot offset.
3. **Which object reached it?** `receiver_store` can narrow the tables in
   supported construction paths. Neither one compatible body nor a closed
   static set identifies the live object or proves that the call ran.

An unresolved site with `reason:"receiver_table_not_recorded"` has a known class
but no identified table for the relevant receiver. Check whether the image
defining the class is missing or the base could not be placed. This is separate
from the warning below. With
`reason:"receiver_slot_not_resolved"` there is a table, but none of its possible
slots leads to a known destination. Read
[`unresolved_receivers`](#virtual-alternatives-without-a-body).

On a fresh export, site and graph edge rows include `receiver_table_missing`.
True means the selected x64 PE table inventory omitted a relocated, self-identifying
RTTI table for the applicable hierarchy, provider and subobject, without a
`receiver_store` restriction. `unlisted_vtable` records omission witnesses;
`virtual_set.missing_table` marks the affected layout searches. Neither supplies
slots or bodies. False is **not** completeness: missing relocations, `/GR-`,
unmapped or untyped receivers and missing final bodies can all go unflagged.
Older indexes omit the warning. Re-export into a new directory for these fields,
expanded table discovery, saved targets and argument paths; do not reuse old shards.

For `call-targets`, read these fields separately:

| JSONL array | Relation and interpretation |
|---|---|
| `abi_inputs` | `abi_input`: observed reaching values, ordered by `bank,location_index` at each image/site. `gpr`, `xmm` and `stack` have zero-based indexes. Stack offsets are bytes from the stack pointer **at the transfer**. These are not argument counts. |
| `argument_signatures` | `argument_signature` prefers site evidence, otherwise a direct unthunked standalone callee. Competing signatures survive. `argument_gap:"missing_signature"` differs from a recorded `parameter_count:0` (zero explicit formals). |
| `actual_arguments` | `actual_argument` joins `abi_formal` by `(signature_id,ordinal)` to available inputs. `formal_position` is zero-based and can be NULL for object, possible result, variadic or unknown roles. An unknown aggregate ABI prevents guessing later positions. Missing reaching values carry reasons. |
| `argument_escapes` | `argument_escape`: all recorded effects and witnesses, including forwarding and unknowns, not just one display label. |
| `argument_registers` | `call_argument`: a `selection` can have several rows at one `position`. `selector_site`, `operation` and `taken` describe the branch or move. Match `evidence_id` to a downstream `argument_id`. |
| `stack_argument_paths` | `stack_argument`: selected pointers copied to a stack location. Match `location_index` to `abi_inputs` with `bank:"stack"`, not to register positions. A conditional move can supply arms without a `stack_load`. A location can also be a local. |

For example, in the [spill fixture](../../tests/integration/index_spills.py)
`partial` calls `apply` with either `left` or a supplied pointer. The direct
call stays exact. Its `stack_load` row names the unconditional reload, not one
chosen value. The separate arms identify the defining instructions and addresses
where known; a null selection value marks an unknown arm. `stacked` passes the
selection in the fifth Win64 slot (stack index 0). Find the call with `callees-of`,
then use its `site` in `call-targets` for the signature and ABI details.

```jsonl
{"request":"saved","scope":"image-1","question":"callees-of","name":"by_call","gap_detail":"grouped"}
{"request":"argument","scope":"image-1","question":"callees-of","name":"partial","gap_detail":"grouped"}
{"request":"stack","scope":"image-1","question":"callees-of","name":"stacked","gap_detail":"grouped"}
```

Static members need not have an object argument. For CodeView, `implicit_receiver`
identifies an unadjusted receiver. A nonzero
[`receiver_adjustment`](#adjusted-receivers) also records an object argument,
but leaves `implicit_receiver` false. A qualified DWARF
identity or compatible pointer parameter can support an ELF alternative when
the decoder independently preserves the receiver. A naked display name cannot.

**Argument numbering differs between interfaces.** Except for `role='stack_argument'`
(zero-based stack bank index), schema 3 `pointer_fact`
and its `call_argument`, `pointer_source`, `pointer_write`, `parameter_flow`
and `callback_argument` projections use **zero-based integer register positions**:

| Input and assumed ABI | 0 | 1 | 2 | 3 | 4 | 5 |
|---|---|---|---|---|---|---|
| PE Windows x64 | RCX | RDX | R8 | R9 | - | - |
| ELF64 x86-64 SysV (`ET_EXEC`/`ET_DYN`, System V or GNU/Linux OS ABI) | RDI | RSI | RDX | RCX | R8 | R9 |

`source_position` is the incoming register
position, not the destination position. For a field, `position` identifies the
base parameter. `pointer-writes.argument_position` uses the same zero-based
convention. The separate on-demand `value-flow` query uses **one-based**
positions. Do not join these numbers directly or assume they index explicit
source parameters: hidden object or result pointers can occupy ABI positions,
and SysV floating-point arguments use a separate register sequence. These
integer register projections do not include the other ABI banks.
An absent argument row does not mean no argument was supplied.

The SysV model does not seed formal inputs at the process entry. Calls discard
volatile registers and tracked stack words, including the red zone. Recovered
register addresses, address choices and pointer cells remain **open** candidates
on ELF. `receiver_type_link_unavailable` means a receiver-shaped load pair
was found but no supported DWARF-to-table identity was established. It is an
analysis gap, not evidence that the object must be selected at runtime.

`entry_basis=containing_range` recovers the single physical procedure around a
fact after register provenance was lost. It does not reconstruct incoming
values. `unknown_owner` and `ambiguous_owner` keep `entry` null. `base` for a
frame is the stack tracking origin, not the procedure address. On x64 a
loop header can start a new origin after the frame allocation. Compare
displacements only at the same origin or with an independently established
stack adjustment. `parameter_flow`
distinguishes passing, returning a register value, writing through a parameter
and storing in image memory. `pointer_flow` links immediate copies and
`parameter_summary` records positive effects with a local `via_id` and terminal
`witness_id`. `call_argument.escape_status` is a display label. A store is
evidence at that instruction, not a lifetime guarantee. A possible return
from an untyped or conflicting signature can inform candidates but not prove
escape. `address` and `return_value` distinguish a direct origin from a result.

`pointer_target.source_id` identifies the load. `origin_id` names the supporting
evidence, including a data cell, a write or a passed argument. `write_id`,
`argument_id`, `object_id` and `setter_id` join the relevant `pointer_fact`
records. `pointer_extent` identifies the file-backed read-only interval and
expected cell count for an indexed source. Each cell needs one final body, an
agreeing data word and a unique DIR64 relocation. Repeated evidence for a single
cell does not fill holes. Mutable tables and incomplete bounds stay open.
`import_binding` and `dynamic_binding` link to `linked_export` by
`export_id`; the latter retains the module and symbol lookup sites.
`callback_argument` connects the passing site to the callee, ABI position,
callback body and, for a linked parameter call, its `source_id`. A registration
is not itself a call to the callback. `callback-invocations` selects by
invocation `site` or by `registration_site`, never both. The scope applies to
the selected end; the other end can be in another image. The ordered rows of
`callback_invocation` are candidate links, not proof of a last writer or an
observed invocation. `write_image_id` names the image of `write_site`, which
can differ from the image of the call. `basis` is `prior_store` only if the
write is earlier in the same function of the same image. `virtual-paths` pages the ordered layout witnesses at a
site. Both queries include build-wide gaps because providers can be missing.

`function_state` is scoped to a recorded definition and its physical bodies.
Sized image symbols retain their own `body` rows and evidence. An ELF symbol
and a DWARF procedure covering the same bytes are not two compiler definitions:
only distinct standalone compiler definitions establish `folded`.
`is_shared` and `is_split` are independent flags for recorded physical owners
(NULL for image symbols and other rows without an applicable owner).
Zero does not prove inventory completeness.
`inlined_only` describes a definition in the checked procedure inventory, not
all equal spellings. If an inline copy survives but the standalone inventory
or identity comparison is inconclusive, the copy remains available and the
state is `no_body_found` with `unverified_standalone_absence`.
`not_in_binary` needs the affirmative `removal_proof`
below. Missing identities, `no_body_found`, and missing inventory never prove
removal. Imports and debug thunks without definitions are keyed by evidence.
`function_root` preserves raw and resolved entries; its `basis` distinguishes
image records, thread registrations, named entry procedures, compiler filter
funclets and initializer pointers. The latter two are static evidence, not
proof of registration or execution. Follow their outgoing calls to the user
filter or constructor.

### Imported targets and providers

A virtual slot, stored pointer or passed address can lead to an import stub
instead of a body. The result keeps that import as a possible target, whether
or not its module is in the manifest. On each site and graph edge:

| Field | Meaning |
|---|---|
| `external_targets` | One row per witness: `library`, `import_name` or `ordinal`, `delay_load`, `iat_slot`, `stub`, the table or pointer evidence, and `provider_status`. `body_id` and `target` are set only if a provider supplies the body. The same function can appear once per table. |
| `external_target_count` | Distinct imported functions **without** a body. Bound ones are already in `targets`. Do not add the row count of `external_targets`. |
| `external_boundary` | At least one known path leaves the image through an import. |
| `external_import_id` | On an edge, the import it stands for. `target_body_id` is null; no body or RVA is invented. |
| `pure_virtual_slot` | An abstract class's table holds the pure-call trap: an imported `_purecall`, the ELF symbol `__cxa_pure_virtual`, or a public `_purecall` without a recorded body. It is not a target, a runtime choice or an unresolved slot. A statically linked trap with a body is still an ordinary body. |

`unresolved-sites` rows also count `external_targets`. A site with only
unbound imports keeps `resolution:"unresolved"` and `status:"open"`, with
`flow_status:"external"`. Its unresolved count does not shrink.

The `import_provider` view says how far each import could be followed:

| `provider_status` | Meaning |
|---|---|
| `bound` | One body, and the hashes of both the named module and the body's module match the manifest. |
| `candidate` | One body, but a hash is not pinned or a step is unverified. |
| `ambiguous` | Several listed modules have the name, or several bodies fit. |
| `not_supplied` | The manifest lists no such module. |
| `unverified` | A listed module is missing, mismatched or for another machine. |
| `forwarder_not_resolved` | The export forwards to a module or symbol that could not be followed. |
| `export_body_not_identified` | The export exists but has no recorded body, or is data. |
| `export_not_found` | The module has no such name or ordinal. |
| `library_not_recorded` | The import names no module. This includes ELF. |

These statuses are independent of [Windows DLL provider predictions](#windows-dll-provider-predictions).
`export_forward` stores each forwarder and `export_binding` the result of following it, over at most 32
forwarders in listed modules. A longer chain, a cycle or a missing module reaches
no body: `forwarder_not_resolved`. If two listed modules share a name, both are
followed and neither is verified. Their bodies are possible targets, but not a
[runtime choice](#runtime-choices).

Values cross too, in both directions. In
[`index_providers.py`](../../tests/integration/index_providers.py) the EXE passes
`cb_run` to an imported `run`, which hands it to an internal function that calls
it. With both files in the manifest, that call inside the DLL lists `cb_run` with
`kind:"callback"`. A function returned by an export is linked the same way, and so
is one that an export stores in a global of the DLL. These answers stay open even
with pinned digests. An unpinned DLL carries values as well, also through a
forwarded export; a DLL with the wrong digest carries none.

These are leads. An imported alternative keeps a virtual set open even if every
other table is known.

Not covered: ELF, where an import names no library; `GetProcAddress` results that
are stored before they are called; and functions looked up by ordinal at run time.

### Windows DLL provider predictions

`import-providers` asks which file would supply a **PE import slot** on a
declared Windows target. It does not run the program, load a DLL, search the
host's directories or `PATH`, or read its loader state. The model uses the
supplied images and target facts, not the order of `images` in the manifest.
It does not predict arbitrary `LoadLibrary` or `GetProcAddress` calls.

For example, suppose `app` imports `work` from `plug.dll`. The build supplies
two copies, `a` and `b`, both exporting `work`. Pin the EXE and both DLLs with
their actual `sha256` values in `images`; supply matching PDBs for body detail.
Add this top-level member to the [build manifest](#build-inventory) before
exporting in either mode:

```json
{
  "loader_contexts": [{
    "id": "application", "application": "app", "app_type": "unpackaged",
    "windows_build": 19045, "safe_search": true, "dll_directory": null,
    "dll_redirection": {"complete": true},
    "sxs": {"complete": true},
    "loaded_modules": {"complete": true},
    "known_dlls": {"complete": true},
    "application_directory": {"path": "C:\\app", "files": {"plug.dll": "a"}, "complete": true},
    "system_directory": {"path": "C:\\Windows\\System32", "files": {"plug.dll": "b"}, "complete": true}
  }]
}
```

Send these JSON Lines to `peelf-index query --output DIR`. For the last
request substitute the actual `site` from `callees-of` in `app`.

```jsonl
{"request":"which","scope":"app","question":"import-providers","library":"plug.dll","name":"work","context":"application"}
{"request":"number","scope":"build","question":"import-providers","library":"plug.dll","ordinal":7}
{"request":"call","scope":"app","question":"call-targets","site":"0000000000001030"}
```

With ordinary search flags, the first request predicts `provider_image_id:"a"`
at `stage:"application_directory"`. The system copy is still in `candidates`.
Omit `sxs` and the answer is `open` with `reason:"sxs_not_declared"`: an
earlier stage could change the result. Omit `system_directory` instead and
the earlier hit still stands.

**Declaring the search.** Each context needs a unique `id`, an `application`
image ID and `app_type` (`unpackaged`, `packaged_desktop` or `uwp`). A listing's
`path` is a label, never a directory to open. `files` maps ASCII module base
names (case-insensitive; `.dll` added if no extension) to image IDs. A null
value means the target has the file but the build does not supply it.
`{"complete":true}` declares an empty listing. A name missing from a listing
without `complete:true` is **unknown**, not absent. The search stops at
such a gap or an undeclared stage, but only if it reaches it. It also stops
at the first matching file, even if unsupplied, unpinned, incompatible or
missing the requested export.

1. Check `dll_redirection`, `api_sets` for `api-`/`ext-` contracts, `sxs`
   (omit for UWP), `loaded_modules` and `known_dlls`. Only `api_sets` and
   `sxs` accept per-importer overrides such as
   `"requesters":{"app":{"plug.dll":"a"}}`. A redirection that conflicts
   with a known DLL stays open.
2. Search `package_graph` (an ordered array of listings) for packaged apps
   and for unpackaged apps from Windows build 22000. If the build number
   could change the outcome, omitting it leaves the answer open. Packaged
   apps then search `application_directory` and `system_directory` only.
3. The ordinary unpackaged search starts with `application_directory`.
   With `dll_directory:null`, `safe_search:true` puts `current_directory`
   after `system_directory`, `system16_directory` and `windows_directory`;
   `false` puts it before those three. `dll_directory:""` removes the
   current directory; a listing replaces it immediately after the application
   directory. `path` is the final ordered array of listings. Use `[]` for
   a known-empty array. Do not supply unpackaged-only settings for packaged apps.

The importing PE's `DependentLoadFlags` can restrict ordinary unpackaged
imports to the application directory (`0x200`), system directory (`0x800`)
or both. Unreadable or unsupported flags stop the directory search. A delay
import needs `delay_load` with `standard_helper:true` and
`search_changes:false`; declare its own `loaded_modules` listing for the
later search. Startup loads matter too. If competing requests can load
different copies first, the result can be `open` with `load_order_dependent`.

**Reading the evidence.** Scope by importing image or `build`. Filter by
`library` (case-insensitive), `name` (exact), `ordinal` (nonnegative integer),
`import_id` or `context`. Each result describes one import and context:

- `candidates` can include supplied name matches (`module_name`) and declared
  locations (`declared_location`). The same file can appear under both.
  Do not infer the search order or selected path from this list. Read
  `hops` for the selected module and up to 32
  forwarders, each with its own requester and search. `provider_image_id`
  names the first file; `target_image_id` owns the final export. A predicted
  export need not have a unique `body_id`.
- `status:"predicted"` has `confidence:"inferred"` and
  `basis:"declared_loader_context"`. It requires verified, hash-pinned PE
  images of the same machine, an established path to the importer and
  complete relevant import and export inventories. Read `assumptions`: the context
  matches the target, no other same-name module loads first, default load
  policy applies, images and exports are unchanged and the module loads.
  Compared with `phase:"startup"`, `phase:"delay"` also assumes an unhooked
  helper and unchanged search state. `import-providers` always reports
  `runtime_proof:false` and `exhaustive:false`.
- `status:"open"` gives a `reason`. The first `provider_image_id` can still
  be known if a forwarder fails or the result is `export_not_recorded`.
  The index omits data exports, so this reason does not prove the export
  is absent. An importer not established in the process has a null `phase`.
  Without any contexts, each PE slot has one open row with null `context_id`,
  `loader_context_not_declared`, name candidates and no hops.

With contexts, `call-targets` adds `loader_predictions` for the site's own
import and imports reached through `external_targets`. For candidates and
hops, pass a prediction's `import_id` and `context_id` to `import-providers`
as `import_id` and `context`. Predictions never remove candidate bodies,
redirect `walk-functions` to a differently named host DLL or upgrade a call
proof. Even with `a` predicted, the two copies alone leave
`runtime_choice:false`; an `external_targets` entry for that import still
has `provider_status:"ambiguous"`. A [program choice](#runtime-choices)
between a local body and the import is independent of the DLL search.
A contradiction in any declared context, even at a forwarder, can withdraw
an otherwise exact `import_binding` proof (`proof_status:"open"`,
`proof_reason:"loader_context_conflict"`). An undeclared stage alone cannot.

`--capabilities` describes the tool, not an existing index. Check `sqlite_schema`
for `loader_answer` and `loader_candidate`; `loader_hop` preserves the chain.
Older publications without `loader_answer` reject `import-providers` and omit
`loader_predictions` from `call-targets`. New exports without contexts also
omit that field. Re-export to a fresh directory to add or change contexts.

### Virtual alternatives without a body

A virtual call can reach a class whose function the index does not know. The call
still lists the bodies it knows, and says what is missing. Every table that the
receiver type admits, after any [narrowing](#narrowing-by-the-calling-class), is
one of four things: a body in `targets`, an import in `external_targets`, a
`pure_virtual_slot`, or a row in `unresolved_receivers`.

| Field | Meaning |
|---|---|
| `unresolved_slot_count` | Distinct slots of recorded tables without a known destination. |
| `unrecorded_class_count` | Distinct class names on unresolved rows without table evidence, including receivers whose position could not be established. |
| `unresolved_receivers` | One row per slot or class, in `call-targets` and other site results. Graph edges and paths carry only the two counts. |

`reason` says what is missing. Each row has the class name and, where known,
the subobject, the table, the slot, the address it holds and the public
names of that address (`target_names`).

| `reason` | What is known |
|---|---|
| `target_body_not_identified` | The slot holds an address, but no recorded function starts there. A function without debug and unwind data is an example. |
| `ambiguous_import` | Several import records claim the slot of the stub. There is one row per record, and none is chosen. |
| `thunk_conflict`, `thunk_target_not_identified` | The slot leads to a thunk whose destination is contradictory or unknown. |
| `slot_not_recorded`, `slot_target_not_recorded` | The table has no record at this offset, or the slot has no address. |
| `table_not_decoded` | The class has a table at `address_point`, but its slots could not be read. `receiver_table_missing` warns about the same table. |
| `class_table_not_recorded` | No listed image has a recorded table at the expected position in the class (PE only). |
| `subobject_not_identified` | The class is known, but the [adjusted receiver](#adjusted-receivers) could not be placed. `receiver_offset` is null, not zero. This is not evidence that the class has no table. |

**A class without a table is not a proven target.** It can be abstract, so that
no object of it exists. If it takes its constructor, destructor or table from a
module you did not supply, `library` and `import_name` name that module. This is
a lead: supply the module to continue. It does not prove that the module has a
table or a function for this call, and an abstract class can have such an import
too. Only imports of the calling image count, and those of other images with the
same format and machine if both are `matched`. A class with the same name in any
other image says nothing about this call.

These rows never add a target, set `runtime_choice` or close an answer. They
withhold the top-level `destination_location`, unless all of them are
`class_table_not_recorded` without such an import. Only in that case can a
`receiver_tables` answer still be `closed`: its assumption `build_complete`
says that no table is missing.

A call through `Base*` where only the slot of `Quiet` is unresolved:

```json
{"targets":[{"spelling":"Base::f"}],"runtime_choice":false,"destination_location":null,"unresolved_slot_count":1,"unrecorded_class_count":0,"unresolved_receivers":[{"reason":"target_body_not_identified","class_name":".?AUQuiet@@","target_names":["?f@Quiet@@UEAAHH@Z"]}]}
```

An adjusting thunk that ends in a jump through an import slot is followed to the
import, if its debug record and the decoded jump agree.

ELF classes without a table are not covered. An unknown virtual-base displacement
can still hide alternatives. Indexes predating unresolved receivers omit all three fields.
[`index_missing_targets.py`](../../tests/integration/index_missing_targets.py)
shows unknown bodies, ambiguous imports and missing classes.

### Entry points and address uses

`roots` lists code that something other than a call can enter: the image entry,
exports, TLS callbacks, initializers and exception handlers. `address-uses-of`
lists where the address of a function is taken: an x86 or x64 `lea` or `mov`, an
indexed or directly read data slot, a relocated pointer, an export or an unwind
handler. Neither is a call. They are leads for finding one.

Both work in `audit` and `functions` mode. Read `evidence_scope` on each result;
it follows `image_id` even when `scope` is `build`:

| `evidence_scope` | What was read |
|---|---|
| `audited_image` | Every file-backed executable byte and the image tables. |
| `recorded_functions` | Code in recorded function ranges, image tables, relocated pointers to a recorded entry or jump stub, and data slots or indexed tables which that code reads. |
| `provider_metadata` | [PE provider metadata](#metadata-only-pe-providers), including roots and relocations to recorded entries, without a function-body scan. |

A functions index does not search data for values that look like pointers, nor
padding for code. It also leaves out addresses of data and of labels inside a
function. A pointer in data with neither a relocation nor a reader is therefore
missing. An indexed table of more than 65,536 cells reports
`table_cell_limit` instead of its values. So does one that would bring the cells
of all tables above 65,536 plus one for every 8 bytes of the file, which only
overlapping tables can do. Address operands on other
architectures report `unsupported_address_operands`. **Zero rows do not show that
nothing takes the address.** `no-other-callers` still answers
`function_scope_only`.

Compiler and linker choices change these rows. An incremental link can record a
jump stub instead of the function; `address-uses-of` follows it to the body.

A functions index made before this evidence existed rejects both queries and
asks for a new export. `slots-of-class`, `lookup-source`, `explain-presence` and
selection by source line or digest still need an audit.

### Caller inventory

`dependency` preserves each PE normal or delay import descriptor and ELF
`DT_NEEDED` entry, including duplicate requests and libraries with no recorded
thunks. `dependencies` returns `dependency_provider` rows: every matching manifest
basename (case-sensitive for ELF), or an explicit missing provider. `file_offset`
identifies the descriptor or dynamic record in file order. Even a unique, compatible,
digest-pinned basename is only a candidate. `dependencies` does not apply the
[PE loader model](#windows-dll-provider-predictions), discover files or assign
an ELF symbol to the first library. Check the
`dependencies` coverage denominator and gaps before interpreting an empty list.

`caller-inventory` reports physical counts and the first blocking reason per
image. `open_sites` counts open destination answers, not just sites with no
candidates. `other_paths` includes conditional branches, dispatches and
unclassified transfers. `address_records` counts raw `address_use` rows.
`caller_address` additionally exposes roots, Guard entries, vtable slots,
thunk targets and recorded pointer values without requiring an exact body
start. These rows may corroborate one another; they are not distinct calls.
Functions mode reports `function_scope_only` and null roots rather than
treating selected slots or the recorded function union as a full inventory.

`caller_reference` counts a physical call site only once per destination body,
including possible indirect calls in other images. A null `owner_id` means there
is no unique caller body. `caller_census` includes bodies with zero references.
`no_other_callers=0` means **not proved**, not that another caller exists.
Inspect `reason`, `blocking_image_id`, `caller_gap` across the build and the
open `call_answer` rows. Address uses, registrations and compiler relations
are not counted as calls.

`no_other_callers=1` is limited to **static physical body entries in the
pinned build** (`proof_scope=pinned_static_body_entries`). Every image must
be a SHA-256-pinned x64 PE audit with positive executable-byte coverage and
disjoint bodies tiling every decoded interval. Each body must end in a return
or direct tail. The gate requires loader, named initializer, handler, TLS,
relocation, data-slot and instruction-address inventories and a known Guard
table state. It rejects dependencies, imports, thunks, indirect or open calls,
unclassified paths, missing owners and any recorded address or root into the
selected body, **including its interior**. It assumes fixed images, linear
instruction boundaries, ordinary returns and no external entry. This does not
require source names or prove arbitrary pointer provenance, execution, absence
of external callers, or unreachability. An empty selector still yields unknown.

Example batched JSONL (illustrative names and addresses):

```jsonl
{"request":"in","scope":"image-1","question":"callers-of","name":"direct_target"}
{"request":"out","scope":"image-1","question":"callees-of","rva":"0000000000001000"}
{"request":"site","scope":"image-1","question":"candidates-for-site","site":"0000000000001097"}
{"request":"targets","scope":"image-1","question":"call-targets","site":"0000000000001097"}
{"request":"paths","scope":"image-1","question":"virtual-paths","site":"0000000000001097","limit":100}
{"request":"invoked","scope":"image-1","question":"callback-invocations","site":"0000000000001097"}
{"request":"registered","scope":"image-1","question":"callback-invocations","registration_site":"0000000000001050"}
{"request":"writes","scope":"image-1","question":"pointer-writes","site":"0000000000001097"}
{"request":"starts","scope":"build","question":"roots","kind":"thread_start"}
{"request":"state","scope":"image-1","question":"function-state","name":"direct_target"}
{"request":"census","scope":"image-1","question":"no-other-callers","name":"direct_target"}
{"request":"blockers","scope":"build","question":"caller-inventory","gap_detail":"grouped"}
{"request":"providers","scope":"build","question":"dependencies","limit":100}
{"request":"source","scope":"image-1","question":"candidates-for-site","path":"calls.cpp","line":52}
{"request":"uses","scope":"image-1","question":"address-uses-of","name":"table_only"}
{"request":"slots","scope":"image-1","question":"slots-of-class","class_name":"First"}
```

Body queries also accept `body_id`; use `class_rva` for a specific descriptor or
`digest` and `line` for an exact source identity. `gap_detail:"grouped"` requests
counts and an example gap ID by image, scope, family, code and required evidence.
The full diagnostics stay in `gap`. A result with `resolution:"candidates"` means
that records matched, not that control necessarily flowed to those targets.

For example, check the finished manifest and database hash first. Direct SQL
readers must inspect `validation` themselves and treat `deferred` results as
[provisional](#deferring-final-validation). Open `index.sqlite` with SQLite
`mode=ro` and bind the image and site as text:

```sql
SELECT c.site,c.kind,c.resolution,t.kind AS basis,t.body_id,n.spelling,t.evidence_id
FROM call c LEFT JOIN call_target t USING(image_id,site)
LEFT JOIN instance i ON i.body_id=t.body_id AND i.kind<>'inline'
LEFT JOIN name n ON n.definition_id=i.definition_id
WHERE c.image_id=:image AND c.site=:site;
```

Reproduce the Windows checks in an x64 Native Tools prompt by first generating the
[call fixture](../../tests/fixtures/call_facts/README.md), then running
`python -B tests\integration\index_call_facts.py out\headless\apps\index\Release\peelf-index.exe ROOT`.
Keep the matching debug file in the generation root. The test verifies its digest;
the indexer receives neither the oracle nor a compiler listing.

## Build inventory

Build inputs and the output map use UTF-8 JSON. Relative paths resolve against the
containing JSON file. `images[]` entries take `id`, `path`, optional `debug`, `sha256`,
`debug_sha256`, `identity`, [`extraction`](#metadata-only-pe-providers),
`objects`, `link_map`, `units`, `decisions` and
[ownership declarations](#code-ownership-and-physical-calls) (`code_owner`, `code_owners`). A unit supplies the reader's
`id` (for example `pdb:8`), `path`, digest including algorithm prefix, `compilation`
(`compiled` or `excluded`), and optional `object` and `library`. `remap` at build level
maps original prefixes to replacements; the longest match wins and both paths survive.
The optional top-level [`loader_contexts`](#windows-dll-provider-predictions)
array describes target processes separately from the files to index.

Audit units can also supply `definitions` on a lowercase `sha256:` source.
Each entry needs `definition`, `compiler_id` unique in the unit, a positive
`line` and optionally a positive `column`. A declaration identifies a
construct, not an emission or removal. A source-only absence requires a
matching pinned `all_instances_in_image` disposition as described below.

For an audit export, an optional `objects` array lists `{ "path": "unit.obj",
"sha256": "<lowercase SHA-256>" }` records. No directory is searched. An
AMD64 COFF object can disambiguate folded CodeView line contributions when
the procedure and line header have matching section and section-relative
relocations to one symbol. The PDB must corroborate the unit, name, public
linkage at that entry, procedure extent, source path and checksum, line, column
and relative PC. For a local COFF procedure the linkage witness instead requires
a unique matching static map entry and object owner (`object_line.map_line`).
`object_input` records the hash check. `object_line` records disambiguated
lines; `object_entry` corroborates already-exact entry lines. Their union
`object_attribution` links each match to its instance, symbol index and
record offsets. `context_source.object_id` names only the object needed
to disambiguate a line, not a redundant entry witness. A verified file alone
does not certify every contribution. Unsupported objects (including compiler IR)
and mismatches are not evidence of removal. A declared object that disagrees
with its DBI module yields `object_unit_conflict` and cannot resolve a fold
or supply a removal anchor.

An optional `link_map` takes one `{ "path": "image.map", "sha256": "<lowercase SHA-256>" }`
per image. The MSVC x64 reader checks the pinned PE and PDB, image name,
timestamp, base, executable section offsets, entry and the set of public
function names and RVAs in both directions. `link_map.status='matched'`
means those checks passed. `map_function` stores positive records including
static functions. Inconsistent maps retain a gap and no function records.
MSVC maps have no end count for statics: the absence of a name is **not**
a removal certificate. No adjacent map or object is discovered implicitly.

Decisions supply `unit`, `definition`, `decision`, `reason`, `artifact`, its `sha256`
and a stable `locator` within it, optionally `source`, `digest` and `compiler_id`.
The artifact is hashed, not interpreted. The caller is responsible for the normalized
record. A single `linker_discarded` record is not proof that every instance was removed.
For example, a discarded standalone copy and retained inline instances can coexist.
The query includes disposition records with the same unit, compiler identity and
digest-bearing source record. It never joins on spelling alone.

### Scoped removal

There are two independent proof paths. For an ordinary external global function
in an AMD64 COFF input, `object_procedure` records the symbol, procedure and
line offsets (hex16 byte offsets in the object), code length, spelling, source
path, SHA-256 and line. The anchor is a different procedure surviving in the
same unit and source, corroborated by its PDB line, body extent and public
linkage. The manifest must identify the objects **actually linked**; a file
hash does not attest that a linker used that object. Member ABI variants,
missing source identities and ambiguous associations do not establish absence.

`checked_pdb_procedures` reconciles the DBI module and global streams, IPI,
procedures, publics, fragments, inline copies and extents with the indexed
records. GUID/age alone is insufficient. DBI-stripped and FASTLINK companions
are `stripped` and `minimal`, respectively. `object_removal` also checks the
image, companion and object pins, source-line census and absence of competing
names, lines, instances or map records. If a pre-link record fails these
checks, `function_state` returns `no_body_found` / `unverified_object_removal`.
If the construct has no input identity there is no definition to classify.
The read-only CLI verifies the published database digest; direct SQL consumers
must verify it against the trusted publication before opening the file.
View consistency checks do not authenticate a replacement manifest.

The second path is an explicit, exhaustive build disposition.
Only supply `extent:"all_instances_in_image"` when an authoritative build record
explicitly covers **all** copies of the construct in that image, including inlines
and folded bodies. This is an additional attestation, not something inferred from
a map, missing symbols or reader completeness. It requires `decision` equal to
`linker_discarded` or `not_emitted`, `compiler_id`, `source` and a lowercase
`sha256:` source digest. Pin the image SHA-256 separately and include the exact
compiled source in `units`. The image and companion must match.

`removal_proof` rejects conflicting spellings or compiler identities, incomplete
inventory or decision evidence and budget stops. Request `explain-presence` with
`context`, `compiler_id` **and** `digest` to use it. For example:

```json
{"request":"removal","scope":"build","question":"explain-presence","context":"unit-A","compiler_id":"external:example","digest":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}
```

`absent_in_scope` requires that same identity to be certified in **every** expected
image in scope. A missing image, a name-only query or a missing artifact cannot
establish absence. A verified instance is positive evidence even if a linker also
discarded another copy.

## Determinism, failure and scale gates

`--threads` bounds concurrency independently of `--shards`. A JSON output map names each
zero-based shard ID and its unique database destination. `--shard K/N` selects one owner
from the same plan. `merge` must validate the complete set against the same inputs.
Destination paths must not overlap each other or a staging directory. The receipt
pins the schema, producer, shard count, limits, manifest and content hashes.
Merge always checks each unique owner, private unit relationships and image
inventory. Only the final foreign-key and integrity checks can be deferred.
Placement and scheduling are operational, not logical identity. Compare **canonical rows,
query results and logical digests**, not database file bytes. Private staged files, a
shard receipt or a database without a finished `manifest.json` are not a published index.
Use a fresh destination for each attempt on a filesystem supporting hard links.

`--threads N` (default 1) shares one budget across image extraction, transfer
scans and SQLite writers. At most eight writer lanes take up to a third of
the budget, never more than the active shard count. Up to 16 extraction
workers handle windows of at most four image/companion pairs totaling at
most 512 MiB of input; a larger pair runs alone. This is not a memory cap.
The largest **full** image/companion pair in each window gets the spare
transfer workers, even if a metadata-only pair is larger. Parallel transfer
scans support x64 and, in functions mode, x86. Audit splits use decoded
entries that no body spans. Bounded buffers drain in input order, preserving evidence order and
logical results. A positive `--max-records` serializes extraction to spend
one shared allowance in manifest order. Final merge is sequential.
Independent `K/N` processes re-read inputs and persist only their assigned rows.

Use `--timings phases` on `export` or `merge` for one JSON line per completed
phase on **stderr**, for example `{"phase":"extract","elapsed_us":1250}`.
Times are per phase in microseconds, not cumulative or part of the index.
Metadata providers discover jump stubs during their own extraction; there
is no separate pass over the build to rank imported exports.
A full export reports `plan`, `extract`, `finish_shards`, `merge`, `associate`,
`resolve_calls`, `validate`, `digest`, `publish`, in order. `--shard K/N`
stops after `finish_shards`; a separate `merge` skips `extract` and `finish_shards`.
With `--validation deferred`, the `validate` phase still measures final commit
and inventory work. Its presence is not a check result; see
[deferring final validation](#deferring-final-validation).

An import or forwarder names an export either by name or by ordinal. SQLite
chooses an index for each arm of such an `OR` from the terms in that arm only,
so `import_body`, the forwarder walk and the related views repeat the module and
the key in both arms. With the module outside the `OR`, every import would read
all exports of its module, and a single DLL with many exports could dominate
`resolve_calls`. Keep this form when you add a join on a name or an ordinal. An
index published before this change keeps its old views; export it again to get
the new ones. This form returns the same rows as before, and the schema is still
version 3. The logical digest covers the producer's commit, so do not expect two
revisions of the indexer to give the same digest.

`manifest.json` records the producer, inputs, per-shard hashes, logical digest,
SQLite SHA-256, normalized `counts` and a per-image `coverage` array. Its raw counts
use the reader's family names (`pdb.tpi`, `pdb.line`, `dwarf.ranges`, etc.); see
`coverage.basis` for each denominator and `family_status` for rollups. The
`decoded_range` and `unscanned` relations distinguish processed bytes from holes.
`caller_evidence_complete` remains false even for a scoped static-entry proof:
general completeness also requires all providers, roots and address provenance,
not just an empty `unscanned` relation and complete `call` and `indirect_call` families.
This index cannot prove exhaustive address provenance. A consumer must not turn
empty results into proof of no callers. `query` checks publication and the database
hash once per process, so send batches over one stdin stream for large products.

Exit 0 means finished and complete for requested data, 3 means incomplete (including
shard-only work), 1 means fatal and 2 remains reserved. Always check the manifest.
Unknown is a valid answer, not a process error. `--max-records 0` means no logical
record budget. A positive limit must identify the unprocessed scope as a budget stop,
not malformed data. File validation, integer checks and parser safety limits still apply.

The index maps immutable input files as data and walks the physical MSF directory,
record windows and per-module C13 contributions. It does not materialize the viewer's
symbol index. The viewer's materialization and type-expansion caps are unchanged.
MSF limits include a 64 MiB directory, 262,144 streams, 32 MiB per auxiliary table,
64 KiB keys/paths and 1,024 nested scopes. Type counts are not type-layout expansion.
Complex inline annotation programs, OMAP and C11 can yield gaps. Compressed DWARF
sections expanding past 128 MiB are unsupported; uncompressed sections use mapped
spans. Keep inputs unchanged while indexing. Writers use bounded batches, range
association uses address sweeps, and SQLite can spill sorts to disk. Budget disk
space for all shards, the merged database, temporary indexes and journals.

Before scale testing, require small [compiler-oracle fixtures](../../tests/fixtures/build_index/README.md), wrong and missing
companions, an omitted module, malformed input, a budget stop, ambiguous pagination,
failed publication and deterministic 1/1 versus 8/4 results. Then measure elapsed time,
peak memory, emitted counts, losses and independent reader counts on approved private
inputs. Million- and near-three-million-type cases, millions of lines and inline sites,
cross-host equivalence and packaged smoke tests each need their own evidence. None is
implied by passing a smaller case.

Windows Release has counted synthetic streams of 1,000,001, 2,999,999 and 4,000,001
type records. An eight-thread, four-shard run on a small verified fixture padded to
a 1 GiB image and 2 GiB companion retained the compiler witnesses at 3.23 GB peak
working set in 52.66 seconds. Padding checks addressability, not throughput at that
many real records. The export reported gaps (exit 3), not complete attribution.

On Windows the expanded reader also published a large optimized index with an
independent raw-record census. The census agreed, but undecodable intervals,
unmatched call-site records, missing signatures and incomplete build evidence
remained. This was an intermediate build, not the release or a pass of the
combined scale-and-completeness gate. Neither an empty caller query nor matching
raw counts can close these gaps.
