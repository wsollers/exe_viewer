# Function-index diagnostics, 2026-12-28

These are static measurements, not acceptance results. The inputs were one
local Windows x64 debug image with a matching PDB and two local Linux x86-64
builds with embedded DWARF 4/5. They were read as files on Windows, not
executed. The ELF builds are not verified shipped binaries. No source,
external providers, runtime object data or test observations were supplied.

## Frozen comparison

The native Windows Release exporter was built from the schema 3 working
tree based on `47766654e0360b5bd9dcddb73c12784b86987908`. The base commit
alone does not identify the executable. Its SHA-256 was
`805506a7333cdd7d941faa491cee14be75f207d6c577853f645ee6246fdd7769`.
All runs used functions mode, 8 threads, 4 shards, no record cap, separate
local destinations and an external resource guard. Input, SQLite and shard
digests were checked, as were the PE CodeView GUID and both PDB ages. All
three publications finished **with gaps**. Times include native publication
and verification on a shared machine. MB are decimal, peak working set is
for the exporter, and SQLite size excludes shards.

| Input | Seconds | Peak MB | SQLite MB | Recorded bodies | Decoded / requested bytes | Gap rows |
|---|---:|---:|---:|---:|---:|---:|
| PE debug | 843.69 | 1,104.4 | 5,864.4 | 556,536 | 91,495,335 / 91,500,223 | 125,505 |
| ELF optimized | 39.52 | 141.1 | 382.3 | 5,633 | 1,613,426 / 1,613,426 | 156,555 |
| ELF debug | 40.42 | 155.3 | 418.5 | 18,701 | 2,895,029 / 2,895,029 | 142,233 |

The byte denominator is the union of recorded extents, **not** all executable
bytes. The PE had 2,409 undecodable spans totaling 4,888 bytes. Gap rows
also include symbol and inventory losses; they do not count missing calls.

| Physical sites | Total | Exact static body | Open with candidates | Open, missing provider | Other open without candidates |
|---|---:|---:|---:|---:|---:|
| PE debug | 1,986,286 | 1,348,451 | 15,449 | 535,858 | 86,528 |
| ELF optimized | 28,367 | 14,847 | 4,061 | 5,203 | 4,256 |
| ELF debug | 63,569 | 45,056 | 5,314 | 9,777 | 3,422 |

There were no conditionally closed sets. Direct operands and resolved
thunks identify static bodies, not executed edges. Imported slots do not
identify the provider body. The ELF candidate rows in this comparison
were relocation witnesses. Candidate counts use **sites**, not paths.

The PE had 444,055 function signatures with formal parameter types and
1,426,762 register facts at 1,011,317 call sites. It had 529,515 sites with
pointer source evidence and 92,044 write facts. These categories overlap.
Neither register occupancy nor passing a pointer proves retention. The ELF
builds had 52,908 and 51,779 function signatures with parameter types, but
the frozen exporter had no SysV operand tracker. Zero argument rows there
is a missing analysis capability.

## PE virtual and pointer calls

The earlier schema 2 functions index was matched by input hashes, image and
site keys, mnemonic, addressing form and next PC. No keys were lost or
substituted. The populations below are disjoint and keep their original
membership even when an answer changes.

| Evidence in the frozen run | Previously unresolved | Previously candidate-only |
|---|---:|---:|
| Original sites | 44,688 | 57,282 |
| Member-site signature | 39,545 | 57,256 |
| Declared identity matches an image RTTI descriptor | 19,596 | 57,243 |
| Same receiver, vfptr and slot loads, independent of signature | 4,397 | 11,546 |
| Both load and declared-identity witnesses | 3,469 | 11,533 |
| Compatible virtual body found | 3,382 | 11,525 |
| Exactly one compatible virtual body | 2,435 | 6,809 |
| More than one compatible virtual body | 947 | 4,716 |
| Other pointer candidates | 532 | 10 |
| No candidate body | 40,774 | 45,747 |

Of the first cohort, **3,914** gained an open candidate set: 3,382 virtual,
528 from data cells and 4 from parameters. The remaining 40,774 comprised
36,496 unidentified operands, 3,187 incomplete global writes, 1,015 missing
receiver tables, 57 incomplete field writes, 12 unproved return values,
5 incomplete parameter inputs and 2 unresolved thunks. These are evidence
gaps, not proof that all of those calls depend on runtime data.

Of the second cohort, 11,535 still had candidates, but 4,264 of those had
no body in common with the old set. The earlier resolver could use the
transfer displacement as a virtual slot, including a stack home. Of 4,288
stack-based sites retaining candidates, 4,261 had a different evidenced
slot offset. Of the 45,747 losing candidates, 23,893 used a stack base
and 21,854 another memory base. Dropping a guess does not establish that
the former candidate was impossible.

An independent PDB public-stream count found 10,535 distinct `??_7`
addresses. All matched table starts and recorded slot prefixes; 10,534
had validated locators. There were 10,405 image RTTI descriptors, 9,870
base links and 452,691 slot records, of which 399,973 reached recorded
bodies. These are not a complete PDB class hierarchy or proved table
extents. A matching declared type and slot still require a compatible
subobject, thunk resolution and a recorded body. No constructor-store
or receiver-completeness proof survived. The single-image input did not
provide an authoritative pinned inventory of all providers. No physical
site in either cohort became exact or closed, and no runtime object was
observed.

## Separate correction measurements

The frozen run above was not replaced. A second Windows Release exporter
(`08d1064cb17bc85bf9cbf252e540d830f1f293a121a9c28bc8eff94743a8049e`)
used the same inputs, mode, thread and shard settings and no record cap.
It excludes nonallocated ELF metadata from file mapping, tracks SysV integer
registers, and recognizes two reads of one unchanged stack word as copies
without assuming its contents. A stack displacement is not a virtual slot.

### ELF file intervals and arguments

Both ELF publications finished with gaps. The frozen run lost every file
interval because nonallocated metadata at address zero overlapped loaded
code in the section map. All **24,334** body intervals and **93,237**
transfer intervals now agree with the independently checked allocated
executable section and executable `PT_LOAD` mappings.

| ELF input | Seconds | Peak MB | SQLite MB | Gap rows | Sites | Exact | Open with candidates | Open, missing provider | Other open |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Optimized | 46.96 | 139.5 | 394.2 | 150,915 | 28,374 | 14,847 | 4,230 | 5,355 | 3,942 |
| Debug | 41.84 | 158.5 | 431.6 | 123,532 | 63,569 | 45,056 | 5,565 | 9,923 | 3,025 |

All prior exact targets and candidate body sets survived. The optimized
build added seven indirect tail candidates, not seven confirmed calls.
The two builds gained 169 and 251 candidate-bearing sites respectively.
All had just one candidate body, **not** a complete set. Recovered import
slots identify another 152 and 146 sites needing providers.

| ELF input | Register facts | Sites with register facts | Pointer source sites | Write facts | Receiver-shaped sites without type links |
|---|---:|---:|---:|---:|---:|
| Optimized | 20,854 | 12,241 | 6,279 | 826 | 2,812 |
| Debug | 30,526 | 21,284 | 7,588 | 979 | 2,238 |

These columns overlap. No register fact establishes escape. None of the
receiver-shaped sites had a linked member signature. The missing DWARF
type-to-table link is an analysis gap, not a runtime-only classification.

### PE receiver expansion

The first correction and a fresh merge of its verified shards both stopped
at the unchanged 12 GiB system physical/commit headroom guard. Both left
14.39 GB of staged database data per attempt. Neither had a finished
manifest. No results were read from those staging databases. The stop
measured shared-host headroom, not the exporter's private memory.

An independent check walked from complete objects down to their base
subobjects, using the frozen signature, table, thunk and body records. It
reproduced every frozen virtual site key. With the corrected sealed shard
operands, it projected **8,525** and **47,576** sites with compatible
virtual bodies in the original unresolved and candidate-only cohorts.
The projection repeated 14,817,063 table/body paths, versus 405,050 when
counting a declared identity and slot only once within each cohort. These
are not publication results. They motivated sharing the layout search,
not dropping alternatives or imposing a fanout cap.

The factored resolver stores each calling-image, declared-identity and slot
combination once. It retains site, context, provider, table, subobject and
body evidence and applies constructor restrictions per site. Caller counts
weight distinct bodies by the number of eligible sites, not the number of
table paths. A replay of the resolver SQL on the frozen inputs reproduced
all 2,157,567 virtual rows, 2,158,583 candidates and 275,566 caller totals,
using 167,281 stored layout options. Five paired native compiler fixtures
also retained the same physical and logical answers. These checks compare
representations, not the completeness of the old answers.

### Published PE correction

The factored Windows Release exporter (SHA-256
`0b38ab6fcde536bc2634c2c8bb65a58de95eb604ecc20cf45362e38f67a31c15`)
finished **with gaps** (exit 3) under the same guard. It used fresh shards
with the same input pair, mode, 8 threads, 4 shards and no record cap.
The input, database and shard hashes matched. Publication took **612.84 s**
with 1,104.6 MB peak working set and 280.9 MB peak process commit. Minimum
available physical memory was 14,764.8 MB. The database occupied 4,514.4 MB,
or 7,269.4 MB including shards. These are finished files, not peak scratch
space. The interrupted attempts do not provide an end-to-end timing baseline.

All **101,970** original site keys matched. These are measured site counts,
not projections. The independent layout walk agreed on every virtual site
key and every set of table address points and bodies, including 723 empty
sets. The signature and load rows overlap; neither implies the other.

| Evidence in the published correction | Originally unresolved | Originally candidate-only |
|---|---:|---:|
| Original sites | 44,688 | 57,282 |
| Member-site signature | 39,545 | 57,256 |
| Declared identity matches image RTTI | 19,596 | 57,243 |
| Same receiver, vfptr and slot loads | 11,090 | 47,624 |
| Both load and declared-identity witnesses | 8,912 | 47,611 |
| Compatible virtual body found | 8,525 | 47,576 |
| Exactly one compatible virtual body | 6,300 | 30,104 |
| More than one compatible virtual body | 2,225 | 17,472 |
| Data-cell / parameter candidates | 528 / 4 | 8 / 2 |
| **Open with any candidates** | **9,057** | **47,586** |
| **Open without candidates** | **35,631** | **9,696** |

Compared with the frozen schema 3 run, 5,143 and 36,052 sites gained
candidates. One site in the second cohort lost its only candidate: a call
intervened between the earlier receiver load and the transfer. No retained
slot displacement changed. Compared instead with the **original schema 2**
candidate-only cohort, 24,876 target-RVA sets were identical, 43 overlapped
partly, 22,667 were disjoint and 9,696 now had no candidate. A recovered
site does not necessarily recover the original guess.

The two cohorts had 37,048 and 4,959,508 distinct site/body pairs across
all candidate kinds. The largest sets had 505 and 5,113 bodies respectively.
Across both, 58,426 site witnesses referred to 11,096 layout searches.
Their 354,420 options represented 14,817,063 virtual paths. Including
1,016 other candidate records gave 14,818,079 logical candidate rows.
Both logical counts were checked against the published views. A path,
a body and a call site have different denominators.

Six native `call-targets` JSONL queries sampled zero, one and the largest
distinct body count in each cohort. All six returned the same open reasons,
target evidence and contextual destinations as SQLite. Completing a query
does not close its target set.

| First missing virtual-call witness at sites without candidates | Originally unresolved | Originally candidate-only |
|---|---:|---:|
| No paired receiver/slot loads (includes nonvirtual calls) | 33,066 | 9,648 |
| Paired loads but no member type | 288 | 0 |
| Member identity without matching RTTI | 1,890 | 13 |
| Slot not recorded | 0 | 7 |
| Thunk destination unresolved | 387 | 28 |

The largest outstanding operand gap is before layout expansion. Of the
sites without candidates, the producer reported 29,803 and 9,643 unknown
operand values, respectively. A missing load pair alone does not establish a
virtual call or runtime dependence. Even with a compatible body, no constructor
store or receiver proof was recorded. The files do not identify the runtime
object or establish that the provider inventory is complete.

Across all 1,986,286 physical sites, all 1,348,451 frozen exact targets
were unchanged. There were 56,643 open sites with candidates, 535,858
open for missing providers and 45,334 other open sites without candidates.
None of the 1,426,762 register facts at 1,011,317 sites established escape.
Across 556,536 bodies, the decoder read 91,495,335 of 91,500,223 requested
bytes. The 125,505 gap rows include 2,409 undecodable spans totaling
4,888 bytes. An empty result does not establish absence or unreachability.

### ELF cross-check with the same factored exporter

The exact Windows executable used for the published PE correction also
processed both unchanged ELF inputs, one at a time, with the same settings.
Both publications finished with gaps. Input, database and shard digests
were checked. Relative to the earlier ELF correction, all body and transfer
file intervals, call-site and answer records, candidates, operand and pointer
facts, register arguments and caller totals matched. Neither ELF build
gained a virtual receiver link.

| ELF input | Seconds | Peak working set MB | Peak commit MB | SQLite MB | With shards MB | Open with candidates | Other open |
|---|---:|---:|---:|---:|---:|---:|---:|
| Optimized | 43.81 | 139.0 | 113.7 | 394.3 | 635.9 | 4,230 | 9,297 |
| Debug | 45.34 | 156.2 | 124.6 | 431.6 | 686.8 | 5,565 | 12,948 |

Here `Other open` includes missing providers. Timing differences on a
shared machine are not a controlled speed comparison.
