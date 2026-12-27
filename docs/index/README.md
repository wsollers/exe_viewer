# PEELF whole-image index

**Living design, schema 1.** The question is about one source construct, one identified build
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
| [Schema](schema.sql), SQL view creation | Verified with native SQLite | Unverified | Schema 1; reject incompatible `user_version` |
| PE with explicit MSF 7 PDB | Verified on optimized x64 pair and same-name substitution | Unverified | Built-in CodeView; GUID and age, not the filename |
| ELF with explicit DWARF | Verified on split x64 example | Unverified | Separate build ID or applicable debuglink CRC; no symbol search |
| Embedded ELF DWARF | Unverified | Unverified | Use the original image without `--debug` |
| Manifest inventory, SHA-256, remaps, disposition evidence | Omission, wrong digest and disposition checked | Unverified | No automatic parsing of arbitrary compiler logs |
| Whole-image calls, jumps and optimized tails | Verified on 11 x64 instruction witnesses | Unverified | Capstone 5.0.6; [architecture matrix](transfers.md) |
| SQLite publication, sharding, JSONL query | Verified on small inputs | Unverified | Includes 1/1, 8/4 and independent K/N jobs |
| Independent observations and two-build comparison | Small body-counter tests only | Unverified | [Body counters and digest comparisons](observations.md) |
| Automatic DWO/DWP discovery, DIA fallback, indirect-target proofs | Unsupported | Unsupported | Missing evidence stays unknown |
| Native packages and large-input certification | Unverified | Unverified | Independent release and scale gates |

Delivery order: the first checkpoint is the windowed reader and published manifest.
Next are per-site call facts, then shard and linker-evidence completion, then independent
observations and comparisons. Existing early implementations do not waive those gates.

| Call-fact family | First checkpoint | Next evidence required |
|---|---|---|
| Direct calls and optimized tails | `transfer`, `transfer_body`; all known owners, no inferred target for a register | Stub chains, imports and delay imports |
| Indirect calls | x86/x64 register, displacement and static slot when decoded | Call-site types, pointer and virtual candidates with individual evidence |
| `unscanned` | Missing executable intervals, plus scope-wide losses | No caller inference unless this is empty and all required families are complete |
| Address uses, roots, Guard CF, class bases, vtables and slots | Planned | Relocations, image metadata, RTTI, code operands and flags |
| Function types and compiler call evidence | Planned | CodeView/DWARF records, thunks, distinct callers and callees evidence |
| `callers-of`, `callees-of`, `candidates-for-site`, `address-uses-of`, `slots-of-class` | Planned | Stable SQL and batched JSONL; never a reachability verdict |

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
4. The scanner decodes file-backed executable sections, not an entry-root traversal. It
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

Build inputs and the output map use UTF-8 JSON. Relative paths resolve against the
containing JSON file. `images[]` entries take `id`, `path`, optional `debug`, `sha256`,
`debug_sha256`, `identity`, `units` and `decisions`. A unit supplies the reader's
`id` (for example `pdb:8`), `path`, digest including algorithm prefix, `compilation`
(`compiled` or `excluded`), and optional `object` and `library`. `remap` at build level
maps original prefixes to replacements; the longest match wins and both paths survive.
Decisions supply `unit`, `definition`, `decision`, `reason`, `artifact`, its `sha256`
and a stable `locator` within it, optionally `source` and `digest`. The artifact is
hashed, not interpreted. The caller is responsible for the normalized record. A
single `linker_discarded` record is not proof that every instance was removed.

## Determinism, failure and scale gates

`--threads` bounds concurrency independently of `--shards`. A JSON output map names each
zero-based shard ID and its unique database destination. `--shard K/N` selects one owner
from the same plan. `merge` must validate the complete set against the same inputs.
Placement and scheduling are operational, not logical identity. Compare **canonical rows,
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
`caller_evidence_complete` is false at this checkpoint. A consumer must not turn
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
