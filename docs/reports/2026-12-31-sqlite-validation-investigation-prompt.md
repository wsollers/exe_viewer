# Investigation prompt: Windows cache pressure during SQLite validation

Act as a senior Windows memory-management and SQLite performance engineer. Diagnose why a native Windows x64 C++23 index exporter is being terminated **after committing a roughly 17 GB SQLite database but before publishing it**. Recommend how to finish reliably on a shared, memory-constrained host without weakening correctness or destabilizing the machine.

You do not have the original inputs, server, database or logs. The evidence below is sufficient for an independent assessment. Do not assume that the three machines described below are the same, that a suggested fix has been deployed, or that you can reproduce the incident by reading a small file. Separate **observed facts**, **inferences**, **unknowns** and **experiments**. Challenge the leading hypothesis.

## 1. What failed

An external watchdog terminated `peelf-index` on a single sample below **1.5 GiB of host available physical memory**. It was not a SQLite error, an exporter-reported out-of-memory condition or a failed integrity result. The merged database had committed. The `validate` phase had not completed, so no final digest, publication manifest or normal exporter exit code was obtained. An unpublished database is not an accepted index.

On a different PC, reading a slightly older index, `PRAGMA integrity_check` alone reproduced a large transient rise in the Windows resident system cache. The process itself stayed small. The original server trace did **not** identify the SQL statement running at termination. Explain what we can and cannot infer from that distinction.

## 2. Pipeline and storage contract

The workload is an offline static index of 75 native images, 9 with symbols and 66 without. The incident used functions mode, 6 threads and 8 shards. The target binaries were not executed. The exporter and diagnostic probes ran **natively on Windows, not under WSL**.

```text
plan -> extract -> finish_shards -> merge -> associate -> resolve_calls
  -> validate [COMMIT -> integrity_check -> foreign_key_check
               -> table counts, gap count, coverage and completeness]
  -> digest [canonical rows in primary-key order, table by table]
  -> publish [install database -> file SHA-256 -> finished manifest last]
  -> query [verify publication and database SHA-256 before reading]
```

- Every enabled shard is committed and integrity-checked. Its receipt pins the plan, ID, counts and file SHA-256. Merge checks ownership, inventory and hashes, attaches one shard at a time, copies its rows into the merged database, detaches it and rechecks the hash. Each shard is hashed three times across creation and merge.
- The merged database has global relationships and secondary indexes absent from the raw shards. The shards are retained for verification and remerge, not joined by the normal query reader. Deleting them would not remove the final validation reads.
- The writer uses SQLite 3.50.4, the default Win32 VFS, `trusted_schema=OFF`, `temp_store=FILE`, `cache_size=-16384` (16 MiB suggested pager cache), `journal_mode=DELETE`, `synchronous=FULL` and `foreign_keys=OFF` during construction. It clears cached statements before `COMMIT`. The probes verified `mmap_size=0`; the writer does not explicitly request a large mapping. Desktop Win32 does not use the Windows CE-only `FILE_FLAG_RANDOM_ACCESS` path here.
- `integrity_check` must return `ok`. `foreign_key_check` must return no rows. These are different guarantees. In particular, automatic FK enforcement is off during bulk loading. Successful shard checks cannot certify cross-shard references or the newly built final indexes. `quick_check` and table-by-table checks are not equivalent to full database integrity checking.
- The application steps through SQLite results. Its pager cache target is not a limit on the Windows system file cache. A small result set does not imply a small amount of B-tree or index I/O.
- `--timings phases` reports **completed** phases. The last completed phase on the interrupted run was `resolve_calls`. There were no sub-step timestamps inside `validate`. Counts and summaries are additional reads, not necessarily one complete linear pass. The logical digest and file hash are separate operations. The latter uses buffered 64 KiB reads.
- Normally a finished index may have coverage gaps: exit 0 means complete for the requested scope, 3 can mean a finished index with gaps, and 1 is fatal. A shard-only job can also exit 3, so the finished manifest matters. Coverage, structural integrity, referential integrity and semantic accuracy must not be conflated.

## 3. Machine A: original server incident

Same pinned inputs, older build `c4085d64` versus newer `d12c166d`. The newer build removed a 4,096-address metadata probe cap. It added 13,017 virtual options and 29,117 jump stubs, retained 886,269 bound calls and lost no previously answered sites in the comparison. File size grew only about 0.15%. Do not assume causation from the revision change. The older server run lacks comparable guard and memory telemetry after its first minute.

| Phase, seconds | Older, finished | Newer, interrupted |
|---|---:|---:|
| Plan | 10.5 | 10.4 |
| Extract | 240.6 | 248.0 |
| Finish shards | 96.2 | 83.8 |
| Merge | 343.6 | 353.3 |
| Associate | 172.9 | 176.4 |
| Resolve calls | 603.0 | 778.0 |
| Elapsed through resolution | 1,466.7 | 1,649.8 |
| Validate | 186.6 | Stopped 582 s into this phase |
| Logical digest | 116.4 | Not reached |
| Publish | 64.5 | Not reached |

The newer run stopped at about **2,232 s**. Its committed database was about 17.11 GB, the eight shards totaled 11.31 GB, and peak disk occupancy was about 29.8 GB. Peak exporter private memory across the whole run was 0.91 GiB; peak working set was 1.28 GiB. During validation private memory was only about **0.05 GiB**. System commit stayed at 49.2-49.3 GiB; total RAM and commit limit on this server were not recorded. Machine CPU was 0-3%.

The watchdog sampled about once per second; periodic log rows were written about every 10 s. Selected readings below use **GiB**, except CPU and elapsed seconds. Cache here means `Memory\Cache Bytes`, standby is the sum of the three standby cache counters, and modified means `Memory\Modified Page List Bytes`. These are system-wide measurements.

| Elapsed s | Available | Cache | Standby | Modified | Exporter CPU s, cumulative |
|---:|---:|---:|---:|---:|---:|
| 877 | 12.9 | 1.05 | 12.89 | 0.54 | 836 |
| 1,233 | 13.4 | 1.14 | 13.38 | 0.00 | 1,057 |
| 1,650 | 13.3 | 1.19 | 12.92 | 0.01 | 1,409 |
| 1,661 | 12.8 | 1.66 | 12.48 | 0.00 | 1,410 |
| 1,671 | 9.3 | 5.24 | 8.97 | 0.00 | 1,414 |
| 1,711 | 8.2 | 6.30 | 8.21 | 0.00 | 1,416 |
| 1,772 | 5.9 | 8.62 | 5.87 | 0.00 | 1,420 |
| 1,833 | 5.4 | 9.08 | 5.44 | 0.01 | 1,422 |
| 1,894 | 4.4 | 10.08 | 4.44 | 0.01 | 1,425 |
| 1,945 | 3.6 | 11.03 | 3.59 | 0.04 | 1,427 |
| 2,006 | 3.3 | 11.46 | 3.26 | 0.05 | 1,430 |
| 2,067 | 2.9 | 11.97 | 2.88 | 0.05 | 1,432 |
| 2,128 | 2.5 | 12.53 | 2.46 | 0.04 | 1,435 |
| 2,189 | 2.0 | 13.05 | 1.98 | 0.03 | 1,438 |
| 2,229 | 1.6 | 13.41 | 1.58 | 0.05 | 1,440 |

- The last persisted row at 2,229 s is **not** the later sub-1.5 GiB trigger sample. During the logged 579 s of validation, the exporter used 31 CPU seconds. Cache rose 12.22 GiB, standby fell 11.34 GiB and available fell 11.7 GiB. This is consistent with a change in page residency, not direct per-file or per-page attribution. Standby already counts as available; do not add them.
- Between 1,650 and 1,661 s output excluding shards and temporary files shrank from 16.11 to 15.93 GiB, then held steady. This fits rollback-journal removal near the start of validation; the journal lifetime was not directly logged.
- A **late 15-second sample only**, around 2,210-2,225 s, recorded 11.9, 10.6 and 10.8 MB/s disk reads, 4 KiB requests, 0.42-0.44 ms latency, queue length 1 and almost no writes. Over 5 s the exporter read 10.6 MiB/s, wrote nothing and used about 0.03 CPU s/s. Other disk activity was at most 0.1 MB/s then. The virtual disk reported HDD; physical backing, earlier throughput and filter-driver latency are unknown. Do not extrapolate that sample to the whole phase or to call resolution.
- Subsequent table-level checks across 90 tables reported no errors. This is not proof that the full writer checks finished. The staged database and inputs were later removed, so this exact run cannot be replayed. No confirmed real-world final integrity/FK rejection was found in the limited history reviewed; that is not evidence these protections are unnecessary.

## 4. Machine B: separate reproduction on an older, existing index

The substitute `c4085d64` file was **17,079,390,208 bytes = 4,169,773 pages of 4,096 bytes**. Native Windows PC, about 64 GB RAM, SSD-class read times. No extraction or merge was run. The integrity and FK checks ran in that order on one read-only connection. No WAL, journal or SHM sidecars. The tests below use different Windows cache counters; compare their trends, not their definitions as if identical.

### First replay: substantial physical reads

Python 3.14.4 with SQLite 3.50.4, `mode=ro`, `query_only=ON`, `trusted_schema=OFF`, `temp_store=FILE`, `cache_size=-16384`, `mmap_size=0`. All result rows consumed. One-second samples, no gaps, file size and mtime unchanged. The initial cache state was not controlled.

| Measure | Integrity check | Foreign-key check, second |
|---|---:|---:|
| Result | `ok` | 0 rows |
| Wall time | 491.7 s | 182.1 s |
| Process reads | 43.1 GiB / 12.5 M calls | 55.0 GiB / 17.5 M calls |
| Average physical reads | 33 MiB/s | 0.03 MiB/s |
| Peak process working set | 39.5 MiB | 41.0 MiB |
| Peak system file-cache working set | 14.58 GiB | 1.05 GiB |
| Available, start to minimum | 39.0 to 22.5 GiB | 40.1 to 35.8 GiB |

During integrity checking, `SystemFileCacheInformation.CurrentSize` rose from 0.42 GiB to 14.58 GiB at 329 s, then fell to 0.70 GiB **before the check ended**. Available reached its low at 341 s, then recovered to 36.5 GiB. Standby grew from 13.3 to 28.6 GiB during recovery. Peak process private bytes were 31.9 MiB. System commit varied between 47.6 and 52.5 GiB, modified pages peaked at 1.8 GiB. The PC never approached the server's low-memory condition. This does not tell us how quickly Windows would reclaim pages under actual pressure.

### Second replay: normal versus `FILE_FLAG_SEQUENTIAL_SCAN`

Standalone native Win32 probe, SQLite 3.50.4. Only the actual SQLite main DB handle received the hint in the second run; verified OS file modes were 32 and 36. The probe counted successful main-file `ReadFile` calls, aligned whole-page reads and revisits, plus SQLite cache statistics. Page-history stride 1, 250 ms sampling, no omitted samples. An external monitor recorded drive and host activity. Both passes returned 0, neither hit a guard. This was a read-only experiment, **not** a production sign-off: in this SQLite version read-only schema loading can omit SQL `CHECK` expressions.

The order was fixed: normal, then sequential, one pair only. **Both were warm**; the file had been read about an hour earlier. All processes combined read only 0.025 and 0.012 GiB physically from the database drive over the respective passes. No cache flush. There were 30 s of observation before and 60 s after each pass.

| Integrity check | Normal | Sequential |
|---|---:|---:|
| Wall time | 189.6 s | 167.9 s |
| Process CPU, kernel portion | 180.6 s, 74.5 s | 166.8 s, 65.3 s |
| Process reads | 43.16 GiB | 43.16 GiB |
| System Cache Resident Bytes, start / peak / end, GiB | 0.81 / 14.79 / 0.91 | 0.82 / 14.78 / 0.73 |
| Time to peak / additional time to halve | 31.6 / 92.3 s | 26.8 / 78.6 s |
| Standby range, GiB | 17.39-31.06 | 17.50-31.54 |
| Available, start / low / end, GiB | 35.52 / 22.17 / 35.58 | 38.86 / 24.88 / 39.22 |
| Peak modified list, GiB | 1.29 | 0.05 |
| Peak probe working set | 31.8 MiB | 32.1 MiB |

| Foreign-key check, second | Normal | Sequential |
|---|---:|---:|
| Wall time | 181.5 s | 172.4 s |
| Process CPU, kernel portion | 181.3 s, 88.2 s | 170.9 s, 79.9 s |
| Process reads | 55.76 GiB | 55.76 GiB |
| Resident system cache, GiB | 0.91-1.26 | 0.73-1.08 |
| Available, GiB | 34.15-38.79 | 37.88-39.23 |

| Main-file page order, identical in both modes | Integrity | Foreign keys |
|---|---:|---:|
| Whole-page reads | 10,955,075 | 11,786,910 |
| Revisits | 61.94% | 100% |
| Next page forward | 14.93% | 26.58% |
| Backward | 58.84% | 32.55% |
| Of all reads, immediately preceding page | 28.65% | 0.66% |
| SQLite pager hit rate | 94.91% | 98.28% |

Page tracking carried over into the FK stage: 100% revisits does not mean every FK access hit SQLite's cache or that all FK reads repeated within that stage. Reverse-adjacent reads are a subset of backward reads. The counters measure requested page offsets, not physical device reads or the lifecycle of each physical memory page. Process read bytes exceed counted page reads times 4 KiB; the difference is unattributed.

Whole-run wall time was 372.6 vs 341.5 s. Other workloads differed: whole-PC CPU during integrity was 1,045 vs 438 CPU seconds; another drive read 3.1 GiB vs almost nothing. The apparent 8% improvement is **not attributable to the hint** from this pair. Available memory 60 s after exit was 38.8 vs 38.7 GiB. There was no meaningful reduction in the warm-cache peak. Neither the cold-cache effect of the hint nor a cold FK-first run was measured.

## 5. Machine C: independent proposals, not production evidence

An independent reviewer wrote `Fix.MD` without access to the original workload, server trace or watchdog. That host had about 12 GiB available and at one point 142.6 of 150.9 GiB committed, even without the exporter. Its 2-3 GiB synthetic reads did not reproduce the large resident-cache peak. A separate **12 GiB** headroom rule in earlier build reports is not the incident's **1.5 GiB** watchdog. A separate container workflow checks host commit headroom before launch; do not assume it supplied the runtime kill.

1. **External monitor proposal:** record process private bytes and working set alongside available, commit headroom, resident cache, standby and modified pages. Proposed defaults: stop above 16 GiB process-private or below 2 GiB commit headroom for six consecutive 5 s samples. It removes the physical-availability stop. Only stand-in processes were tested for logging, exit-code forwarding and threshold behavior. No full export ran under it. Evaluate the risk of ignoring real physical pressure and paging stalls even with adequate commit headroom. These thresholds are unapproved examples.
2. **Hashing proposal:** replace buffered `file_digest` reads on Windows with aligned 4 MiB unbuffered reads (`FILE_FLAG_NO_BUFFERING`). The isolated loop reportedly matched reference SHA-256 hashes on six file sizes, including empty and non-aligned tails, and a shared file. It was not integrated into the exporter. It would affect shard and file hashes, **not SQLite's B-tree reads**. Earlier hashing might alter initial cache state, but the final file hash had not started in the failed run. Treat unbuffered SQLite VFS reads as a different, untested proposal, not as the sequential hint or the hashing change.

## 6. Decision and constraints

The selected interim design is an **explicit opt-in** to defer both final SQLite checks on export/merge, not a global switch. The intended interface is `--validation deferred`, with full checking by default. A deferred index is provisional and queryable, not verified. The manifest must say so independently of coverage. Run `peelf-index validate --output DIR` later on the same unchanged database, with a result tied to its SHA-256. Reject a mismatch, failure or missing result; invalidate conclusions based on a failed index. The offline checks must cover the same constraints as the writer. This design is not evidence of a successful large export.

Keep shard checks, ownership, receipts, durability, error handling, resource safeguards, coverage, canonical digest and final file hash. Deferral does not eliminate the reads for counts, coverage, logical digest, publication or later reader verification. The postmortem still needs sufficient resources. Do not suggest manually promoting a staging file, running a global cache flush, changing system-wide cache limits, or assuming that reclaimable memory is instantly available.

## 7. What I want back

1. **Diagnosis.** Give a one-sentence problem statement. Rank the causes of the termination, the cache growth and the long elapsed time separately. For each, cite the strongest evidence, counterevidence and an observation that would falsify it. Identify anything the data cannot establish.
2. **Memory and I/O accounting.** Explain how low process memory, a 16 MiB pager target, high SQLite hit rates, tens of GiB of logical reads, almost no physical reads in the warm pair, and a roughly 15 GiB system-cache peak can coexist. Distinguish standby, resident cache, modified pages, available memory, commit headroom and process-private bytes. Explain what each Windows counter does and does not measure.
3. **Safest operational fix.** Propose a preflight and runtime guard policy for a shared host, including warning, sustained pressure, immediate emergency stop, recovery hysteresis, logging and fail-safe behavior if metrics disappear. Explain how to calibrate thresholds from measurements instead of hard-coding them from another host. State what would make deferral unsafe.
4. **Cheapest decisive experiments.** Start with an existing immutable database, not another full export. Design separate, repeatable warm and cold runs with counterbalanced order, FK first as well as integrity first, and phase-level telemetry. Include equivalent writer checks, commit, counts, coverage, logical digest and hash-only measurements. Specify counters, sampling, stop criteria, success criteria and what needs a real end-to-end export. Include a low-risk way to test under limited headroom without deliberately exhausting a shared PC.
5. **Engineering choices.** Rank deferred validation, guard changes, lower thread memory priority, sequential hints, unbuffered hashing, SQLite cache tuning, a custom VFS and alternative storage layouts by expected benefit, correctness risk and cost. Identify which can affect the observed phase. Explain how to preserve full integrity and cross-shard references. Do not equate `quick_check` with `integrity_check`.
6. **Recommendation.** Give one action now, one experiment next, and one result that would change your recommendation. Cite primary SQLite or Microsoft documentation for API behavior. Label predictions as predictions, not measurements.

Optional source anchors if available: `apps/index/src/export.cpp` (`Writers::finish`, `merge`, `export_index`); `apps/index/src/database.cpp` (`Database::finish`, `Database::digest`, `file_digest`, `Published`); `docs/index/schema.sql`; `docs/index/README.md`. The incident references build `d12c166d`; do not substitute a later implementation when reconstructing its behavior.
