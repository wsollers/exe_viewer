# PEELF whole-image index

**Living design, schema 2.** The question is about one source construct, one identified build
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
| [Schema](schema.sql), SQL view creation | Verified with native SQLite | Unverified | Schema 2 writes; legacy schema 1 audit reads only |
| PE with explicit MSF 7 PDB | Verified on optimized x64 pair and same-name substitution | Unverified | Built-in CodeView; GUID and age, not the filename |
| ELF with explicit DWARF | Verified on split x64 example | Unverified | Separate build ID or applicable debuglink CRC; no symbol search |
| Embedded ELF DWARF | Unverified | Unverified | Use the original image without `--debug` |
| Manifest inventory, SHA-256, remaps, disposition evidence | Omission, wrong digest, scoped removal and conflict checked | Unverified | Normalized evidence supplied by the build; no automatic parsing of arbitrary compiler logs |
| Whole-image calls, jumps and optimized tails | Verified on 11 x64 instruction witnesses | Unverified | Capstone 5.0.6; [architecture matrix](transfers.md) |
| [Function graph](#symbol-first-function-graph) | Checked x64 PE boundaries, arguments, cycles, aliases, two-way traversal, CFG and CET; split x64 ELF ranges and GNU properties | Unverified | Recorded extents and selected target evidence only; no general value recovery |
| [On-demand types and dispatch](#type-detail-and-virtual-dispatch-opt-in) | Checked MSVC x64 layouts and two spilled virtual calls against DIA, map, listing and image | Unverified | Exact PE/PDB only; not a runtime receiver observation |
| [Unresolved sites](#unresolved-sites-opt-in) | Verified ordered site keys, pagination and both models on MSVC x64 witnesses | Unverified | No candidate-only sites, no graph mutation |
| SQLite publication, sharding, JSONL query | Verified on small inputs; large first-checkpoint 1/1 and 8/4 records and queries agreed | Unverified | Independent K/N jobs verified on small fixtures only |
| Independent observations and two-build comparison | Verified fixture counters (including scoped loss, zero and shared body) and companion substitution | Unverified | [Body counters and digest comparisons](observations.md); no source-level execution inference from a body probe |
| Automatic DWO/DWP discovery, DIA fallback, indirect-target proofs | Unsupported | Unsupported | Missing evidence stays unknown |
| Native packages and large-input certification | Local staging only; large exports published with explicit gaps | Unverified | Release, cross-host parity and scale completeness remain separate gates |

The default mode is `audit`. Schema 2 adds mode metadata, file offsets, parameter names
and image declarations. Check the manifest version and SQLite `user_version` together;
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

| Call-fact family | Windows x64 evidence | Boundary |
|---|---|---|
| `call`, `thunk` | Verified direct call at +6,148 bytes, optimized tail, normal and delay imports and jump stub | Direct destination and final target are distinct. Not an exhaustive linker-stub recognizer |
| `indirect_call`, `site_type` | Verified pointer slot, two override candidates at byte offset 8, typed but unresolved register call | No runtime target or object-type proof. Unrecorded signatures remain unknown |
| `address_taken`, `root`, `guard_table`, `guard_target` | Verified four recorded data pointers including table-only use, entry, export and the compiler fixture's Guard function IDs | Guard eligibility is not a root or a call. Runtime initialization, exception records and address provenance can be incomplete |
| `class_base`, `vtable`, `vtable_slot` | Verified two MSVC overrides from RTTI | Raw descriptors and ABI offsets, not unique class names. Unknown array bounds and virtual-base offsets remain explicit |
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
offsets. For a fully backed range, `file_start + (rva - start)` addresses its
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
from result pagination. Use positive `depth` and an optional positive `limit`;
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

The producer scans the union of recorded function ranges, including available PE
unwind extents and sized ELF functions. It probes selected jump stubs, static pointer
slots and, for typed virtual calls, symbol-backed tables (MSVC vftable publics or
sized ELF groups). Stripped tables and unresolved dynamic targets can be missed.
`function_bytes` measures only the requested union; code outside it is not covered.
`unscanned` describes losses within that scope. No full line-span, general address-use,
root or linker-disposition audit is produced. Use `audit` for source-line queries,
address-use or class inventory, comparisons and observations. `verify-build`,
`explain-coverage`, `lookup-definition`, `callers-of`, `callees-of` and exact-PC
`candidates-for-site` remain available within the function scope.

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
final binding. A cycle, conflicting records or unavailable target can leave the latter
unknown. `transfer_body` enumerates owners, `call_target` includes all candidate bodies,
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

Example batched JSONL (illustrative names and addresses):

```jsonl
{"request":"in","scope":"image-1","question":"callers-of","name":"direct_target"}
{"request":"out","scope":"image-1","question":"callees-of","rva":"0000000000001000"}
{"request":"site","scope":"image-1","question":"candidates-for-site","site":"0000000000001097"}
{"request":"source","scope":"image-1","question":"candidates-for-site","path":"calls.cpp","line":52}
{"request":"uses","scope":"image-1","question":"address-uses-of","name":"table_only"}
{"request":"slots","scope":"image-1","question":"slots-of-class","class_name":"First"}
```

Body queries also accept `body_id`; use `class_rva` for a specific descriptor or
`digest` and `line` for an exact source identity. `gap_detail:"grouped"` requests
counts and an example gap ID by image, scope, family, code and required evidence.
The full diagnostics stay in `gap`. A result with `resolution:"candidates"` means
that records matched, not that control necessarily flowed to those targets.

For example, after checking the finished manifest and database hash, open
`index.sqlite` with SQLite `mode=ro` and bind the image and site as text:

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
`debug_sha256`, `identity`, `units` and `decisions`. A unit supplies the reader's
`id` (for example `pdb:8`), `path`, digest including algorithm prefix, `compilation`
(`compiled` or `excluded`), and optional `object` and `library`. `remap` at build level
maps original prefixes to replacements; the longest match wins and both paths survive.
Decisions supply `unit`, `definition`, `decision`, `reason`, `artifact`, its `sha256`
and a stable `locator` within it, optionally `source`, `digest` and `compiler_id`.
The artifact is hashed, not interpreted. The caller is responsible for the normalized
record. A single `linker_discarded` record is not proof that every instance was removed.
For example, a discarded standalone copy and retained inline instances can coexist.
The query includes disposition records with the same unit, compiler identity and
digest-bearing source record. It never joins on spelling alone.

### Scoped removal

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
Merge checks each unique owner, private unit relationships and image inventory
before cross-shard reference and integrity checks. Placement and scheduling are
operational, not logical identity. Compare **canonical rows,
query results and logical digests**, not database file bytes. Private staged files, a
shard receipt or a database without a finished `manifest.json` are not a published index.
Use a fresh destination for each attempt on a filesystem supporting hard links.
The producer and up to `min(threads - 1, shards)` SQLite writers overlap. Parsing
and final merge are sequential. Independent `K/N` processes currently re-read inputs
and persist only their assigned rows. A thread budget is not a speedup guarantee.

`manifest.json` records the producer, inputs, per-shard hashes, logical digest,
SQLite SHA-256, normalized `counts` and a per-image `coverage` array. Its raw counts
use the reader's family names (`pdb.tpi`, `pdb.line`, `dwarf.ranges`, etc.); see
`coverage.basis` for each denominator and `family_status` for rollups. The
`decoded_range` and `unscanned` relations distinguish processed bytes from holes.
`caller_evidence_complete` remains false: complete caller evidence requires an empty
`unscanned` relation and complete `call`, `indirect_call` and `address_taken` families.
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
