# Integrated index comparison, 2026-12-28

**The two PE publications agreed, but neither was complete.** Across the
three local builds the integrated index preserved all previously exact
static destinations. It found candidates at 3,722 more PE sites on balance.
None of those alternatives proves execution, receiver identity or an
exhaustive set of callees.

Producer: `86635a44cb27327d8effc8f5dc8f0575c2896557`, schema 3, Windows
x64 Release, Visual Studio 2026, built-in symbols, SQLite 3.50.4 and
Capstone 5.0.6. The executable SHA-256 was
`95dc7e57f842db868b9b82541f426f0aeaddbe47bedb95ba113a11148d1c9ffc`.
All comparisons below used that executable. The subsequent documentation
and standalone example merge `69f1772` did not change the producer.

## Thread and shard comparison

The PE input was a local x64 debug image and matching PDB. Both SHA-256
digests, the RSDS GUID and the ages in the PDB information and DBI streams
were checked independently. The two exports used the same pinned manifest,
functions mode, `--max-records 0`, **eight shards** and fresh directories.
Jobs ran sequentially on a shared Windows machine with a 12 GiB physical
and commit headroom stop. Inputs were read as files, never executed.

| Threads | Seconds | Peak working set MB | Peak process commit MB | Minimum available physical MB |
|---:|---:|---:|---:|---:|
| 1 | 886.81 | 1,248.3 | 430.8 | 18,582.3 |
| 8 | 734.05 | 1,295.7 | 480.8 | 17,380.6 |

Eight threads took 17.2% less elapsed time in this pair, not a throughput
guarantee. Seven writer lanes received work. Each final database was
5,648.9 MB, or 9,436.1 MB with shards. MB are decimal; finished file
sizes exclude temporary space and the independent comparison.

The manifest differed only in `threads`. Both exports finished with exit
3 and 125,506 gap rows. All shard IDs, plans, hashes and receipt totals
were checked against the files. The database SHA-256 and each corresponding
shard SHA-256 also matched. Physical equality is not required for logical
equivalence.

The independent read-only comparison checked all 207 schema entries,
40 coverage rows, counters and gap contents. It streamed **34,740,204
rows in 70 base tables** in primary-key order and independently recomputed
the logical digest. It also compared **141,712,154 rows in 61 views**,
including SQLite storage classes, values and multiplicity. The view order
used all columns, with explicit leading keys for candidates, virtual paths
(including receiver offset) and actual arguments. Views overlap: their
sum is not a count of distinct facts. Matching digests and row counts alone
would not test view semantics.

The public query check matched 35 requests (79 JSONL lines) byte for byte,
including ten sampled call sites, callback lookups in both directions and
paginated graph traversal checked against the unpaged prefix. It did not
enumerate every possible request. A smaller compiler control also compared
1 thread / 8 shards, 8 / 8 and 1 / 1: the same checks and 79 requests
(181 lines) agreed logically. The one-shard database differed physically.

## PE evidence and fixed populations

The comparison uses the [previous published correction](2026-12-28-index-diagnostics.md#published-pe-correction),
not its earlier projections. The two disjoint populations retain their
original schema 2 membership. Every image/site key, mnemonic, operand
classification and next PC matched. Counts below are **sites**. A site
with a candidate is counted first; otherwise the first missing witness
is counted. Missing a receiver/slot pair does not imply a virtual call.

| Outcome | Originally unresolved: previous | Integrated | Originally candidate-only: previous | Integrated |
|---|---:|---:|---:|---:|
| Open with candidates | 9,057 | 9,064 | 47,586 | 51,301 |
| No paired receiver and slot loads | 33,066 | 31,632 | 9,648 | 5,933 |
| Paired loads but no member type | 288 | 288 | 0 | 0 |
| Member identity without matching RTTI | 1,890 | 3,287 | 13 | 13 |
| Slot not recorded | 0 | 0 | 7 | 7 |
| Thunk destination unresolved | 387 | 417 | 28 | 28 |
| **Total** | **44,688** | **44,688** | **57,282** | **57,282** |

Of the originally unresolved sites, 136 gained candidates and 129 lost
them. Among those previously missing a load pair, 1,407 now reached the
RTTI gap and 32 the thunk gap. Ten previously missing RTTI and two missing
thunk targets now lack a pair. In the second population 3,912 gained
candidates and 197 lost them. Independent instruction checks found a
spill and intervening call for 320 lost virtual candidates; two other
virtual and four parameter uses crossed loop headers. The earlier values
were not established as unchanged. This is lost candidate evidence, not
proof that the old destinations are impossible.

Across 1,986,286 sites, all **1,348,451** previously exact destinations
and their proof kinds remained exact. Of 637,835 open sites, 60,365 had
candidates, 535,858 lacked an identified import provider and 41,612 were
otherwise open without candidates. There were no closed sets. The
15,008,498 candidate rows included 15,007,958 virtual alternatives at
59,826 sites. There were 19,202 PDB classes, 18,192 base records, 10,535
table publics and 14,224 receiver layouts. No virtual option without RTTI
was observed on this input. No constructor store or receiver proof closed
the runtime object question.

The decoder read 91,495,335 of 91,500,223 bytes in the union of 556,536
recorded bodies, leaving 2,409 undecodable spans. This is **not** the
whole executable image. The prior delay-import inventory gap was removed;
one invalid fixed base and the explicit functions-only caller boundary
added two gaps. No body had a `no_other_callers` proof. The reader counted
2,088,463 TPI and 595,639 IPI records; this does not establish a
three-million-type, million-line or million-inline-site acceptance case.

There were 6,984,842 raw ABI inputs and 1,724,354 signature-mapped rows.
Of the latter, 996,103 had no missing-evidence reason. Neither count is
the number of arguments passed at runtime. Of 1,496,799 register argument
facts, 1,472,452 had unknown escape, 19,623 a write through a parameter,
4,487 a returned value and 237 an image store. These display labels do
not replace the 1,499,639 `argument_escape` rows. Four callback links were
possible invocations, not test observations.

## ELF comparison

The original x86-64 embedded-DWARF builds were rechecked against their
input hashes, then processed on Windows with eight threads, four shards,
functions mode and no record cap. Both finished with gaps (exit 3).
All 24,334 prior body intervals and 93,237 transfer file intervals were
preserved. No previously exact target or proof kind changed.

| Input | Seconds | Peak working set MB | Peak commit MB | SQLite MB | With shards MB | Gap rows | Sites | Exact | Open with candidates |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Optimized | 48.57 | 138.1 | 112.7 | 421.0 | 688.9 | 150,873 | 28,417 | 14,847 | 4,165 |
| Debug | 48.06 | 156.1 | 122.9 | 476.3 | 776.2 | 123,849 | 63,569 | 45,056 | 5,565 |

Optimized added 43 open indirect tail candidates (23 memory, 20 register),
not proved tail calls. It lost candidate evidence at 64 relocation sites
and one parameter site. Debug lost 64 relocation sites but gained 64
virtual sites; an unchanged count hid the replacement. All 129 lost
definitions crossed a loop header before use. The optimized build had no
virtual candidate sites. Both covered the requested function bytes, but
neither established full provider, type or source coverage.

## Compiler controls

Five sealed MSVC builds were exported in audit mode and checked with the
same independent 44-marker program. All inputs were scored. All 89,039
previously exact destinations survived. **None passed strict acceptance**:
each export exited 3 and each checker exited 1. The ratios matched the
sealed baseline and exclude global coverage and function-kind gates.

| Build | Direct corroborated / 16 | Indirect corroborated / 28 | Blockers before / after |
|---|---:|---:|---:|
| `/Od` | 15 | 20 | 9 / 9 |
| `/Od` + CFG | 15 | 20 | 9 / 9 |
| `/O2` | 15 | 13 | 6 / 8 |
| `/O2` + CFG | 15 | 13 | 5 / 7 |
| LTCG | 14 | 12 | 16 / 18 |

The added blockers were two field witnesses in each optimized build.
The checker expects the pre-allocation stack origin. The decoder restarts
tracking at the loop header. Independent disassembly showed one 288-byte
allocation and no further stack adjustment through the uses. All 18 frame
coordinates and 12 routes agreed after accounting for that adjustment.
The checker was not relaxed; these are unverified provenance in its
contract, not six target mismatches or six new passes. Other limitations
include open indirect sets, omitted definitions, folded source ownership,
caller completeness and unproved removal. A short far-call witness or a
missing requested CFG lowering does not test that compiler behavior.

The separate [47-label C/C++ example](../../tests/fixtures/transfer_cases/README.md)
was built and rechecked without running its targets. Debug had 47 matching
compiler witnesses; Release had 43. Capture, converted lambda, erased
callable and goto lacked the requested standalone witness. These are not
additional scores for the 44-marker checker.

## Validation boundaries

The native headless Release build with warnings as errors passed 1,172
CTest cases, including publication and module boundaries. Twenty-two
optional cases were skipped (viewer, fixture, DIA and Ghidra dependencies).
The bulk-query controls independently exceeded one million SQLite VM
steps for 1,024 bodies before constraining the signature and slot joins;
both now finish within that budget. No target list was capped.

The private Windows x64 1.0.0 checkpoint ZIP included source fixtures;
45 entries, hashes, private-path checks and extracted smoke tests passed.
Its SHA-256 was
`35d5d941c43b15e5b33b410cc614c463f6e6f0f4047635bd264b15d54b0f4651`.
It is not a tagged release or a two-host package validation. No native
Linux build, WSL build, sanitizer, fuzzing, Binary Ninja comparison or
runtime observation was performed. The inputs are not a pinned inventory
of all modules. Missing results do not establish absence or unreachability.
