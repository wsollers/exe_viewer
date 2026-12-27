# Run observations and source comparisons

These commands consume published [v1 build indexes](schema.sql) read-only.
They never launch a test, load an image for execution, or collect events.
An observation is a claim in a supplied report, not a fact inferred from the
static call graph.

## Import one run (P1)

```text
peelf-index import-run --output build-out --report run.json --dataset run.sqlite
peelf-index test-observation --output build-out --dataset run.sqlite < requests.jsonl
```

One report is one JSON object, at most **8 MiB**. Replace the illustrative
values with the actual exported IDs and hashes:

```json
{
  "logical_digest": "copy manifest.json logical_digest",
  "build_id": "build-42",
  "variant": "release",
  "scope": "image-1",
  "image_sha256": "copy image.sha256",
  "test_id": "startup-09",
  "method": "counter",
  "granularity": "body",
  "completed": true,
  "event_loss": false,
  "probes": [
    {"body_id": "first exported body ID", "hits": 17},
    {"body_id": "second exported body ID", "hits": 0}
  ]
}
```

All keys shown are required. The only optional top-level fields are `exclusions` and
`uninstrumented`, described below. Use unique JSON keys.
Strings must be nonempty and NUL-free except that `variant` can be `""` if
that is the recorded build variant. `logical_digest` identifies the index,
not its SQLite file hash. `build_id` and `variant` must equal `build.id` and
`build.variant`. `scope` must be one **matched** `image.id` in that build and
`image_sha256` must equal its actual hash. These pins are checked at import
and query time. `test_id` identifies this particular run.

`method` is `counter` or `sample`; `granularity` is `body` or `coarse`.
`completed` and `event_loss` are JSON booleans. `probes` is an array of up
to 100,000 distinct `body.id` values in that image. The normal `hits` value
is an integer in `[0, 9223372036854775807]`. List **instrumented** bodies,
including measured zeros. Omission does not mean zero. For coarse data a
listed body is associated with a wider bucket, not individually measured.

Add either or both of these arrays to the report to explain missing
measurements. Each entry requires `body_id` and a nonempty `reason`.
The 100,000-body limit and uniqueness apply **across all three arrays**.
Exclusion from measurement is not exclusion from compilation.

```json
{
  "exclusions": [{"body_id":"third exported body ID","reason":"outside test scope"}],
  "uninstrumented": [{"body_id":"fourth exported body ID","reason":"probe unavailable"}]
}
```

### Separately finalized counters

Keep `completed` and `event_loss` truthful for the **whole run**. A probe
inherits both flags by default. If the collector independently certifies
an individual counter, add **both** `collection` and `collection_evidence`
to that probe. For example, these entries can coexist in a partial report:

```json
[
  {"body_id":"A","hits":0,"collection":"complete","collection_evidence":"final counter A, record 7"},
  {"body_id":"B","hits":null,"collection":"loss","collection_evidence":"drop log B, record 8"},
  {"body_id":"C","hits":0}
]
```

* `complete` asserts a finalized, lossless counter **for this body only**.
  `collection_evidence` must identify the independent measurement scope
  and record. A numeric count alone does not justify this assertion. It
  cannot make a sample or coarse probe precise or identify a shared owner.
* `loss` requires `hits:null`, nonempty evidence and `event_loss:true`.
  A drop indicator is not a hit count. For an incomplete run with event
  loss, only A's precise counter can establish zero; B and C stay unknown.

Use a new dataset filename in an existing directory. Import publishes one
SQLite file, never appends or replaces it. It contains a single `run` row
(non-array report fields, plus `report_sha256` over the exact input
bytes), `probe(body_id,hits)` and a `seal` checksum over the normalized
facts. Original counter-only reports still produce version 1. Reports with
either omission array use version 2 and also seal
`omission(body_id,kind,reason)`. Per-probe collection records use version
3, with nullable `hits` for loss and sealed `collection` and
`collection_evidence` columns. Reopening checks the dataset version,
checksum and pins in a read transaction. This detects accidental changes;
it does not authenticate the producer or prove that its probe mapping is
correct. Retain the original report for independent verification.

## JSONL requests

Send one JSON object per line (maximum 64 KiB). `request`, `scope`,
`question` and the selectors below are nonempty strings. Each valid request
returns one `type:"result"` followed by a flushed `type:"summary"` with the
same `request`, `scope`, `question` and `status`, plus `count:1`,
`query_complete:true`, a `gaps` array of codes and `missing_evidence` with
`code` and `needed` for each gap. Invalid JSON or selectors
give a summary with `status:"error"`, `error`, `count:0` and
`query_complete:false`; the next request can still run. Oversized lines,
invalid datasets and operational failures terminate the command with an
error. A completed query is not a completeness claim about the evidence.

```json
{"request":"run-1","scope":"image-1","question":"test-observation","body_id":"first exported body ID"}
```

`scope` must match the dataset. Both records include `logical_digest`. The
result identifies `entity:"body"`, `body_id`, `body_evidence_id`, all run
metadata, `report_sha256`, the raw `reported_hits` (null if absent),
`measurement` (`measured`, `lost`, `excluded`, `uninstrumented` or `unlisted`),
`collection` (`run`, `complete`, `loss` or null when no probe exists),
`collection_evidence` (null unless separately supplied),
`reason` (null unless explicitly supplied) and `function_status:"unknown"`.
`measured` means there is a probe record, not that its count is reliable.

| Physical body evidence | `status` |
|---|---|
| Completed lossless body counter with positive hits | `observed` |
| Same, with an explicit zero | `not_observed_in_run` |
| Anything else | `unknown` |

The corresponding gaps are `unknown_body`, `measurement_excluded`,
`not_instrumented` (explicitly uninstrumented or unlisted), `sampling`,
`coarse_probe`, `incomplete_run` and `event_loss`. A body associated with
multiple definitions also has `shared_body_attribution` and the original
`shared_body` code. Its counter still describes that **body**; a hit does
not select a function, alias, inline instance or source line. A zero never
proves that code is unreachable.

## Compare one source digest (P2)

```text
peelf-index compare --output before --other after < comparisons.jsonl
```

```json
{"request":"diff-1","scope":"image-1","question":"compare","other_scope":"image-2","digest":"copy source.digest"}
```

`scope` and optional `other_scope` are image IDs on the left and right;
`other_scope` defaults to `scope`. `digest` is an exact, nonempty
**source content digest**, not a filename, image hash or index digest. The
comparison aggregates all matching compilation contexts within each image.
The result includes `digest`, `left` and `right` evidence (build, variant,
image hash and status, companion status, counts and example record IDs) and
independent `same` / `changed` / `unknown` fields:

* `compilation`: compare `compiled` or `excluded` only if each matched
  image has unanimous, evidence-backed source inventory for the digest.
* `emission`: compare **counts of distinct recorded bodies** with exact,
  evidence-backed instance links via definitions or line spans, excluding
  excluded sources. Both counts must be positive and both image/companion
  pairs matched. Shared bodies count once.
* `metadata`: compare the pair of evidence-backed definition and line-span
  counts. Each side needs at least one record and a matched image/companion
  pair.
* `metadata_availability`: distinguish `recorded` metadata for the digest
  from a matched image's explicitly `stripped` companion status. Missing,
  malformed or mismatched companions are **not** evidence of stripping.
  An availability change alone establishes no loss of code. With a stripped
  input, metadata counts, attribution, emission and observation compare as
  `unknown`; a separate compilation inventory can still be used.
* `attribution`: compare the numbers of distinct instances and line spans
  with exact links to recorded bodies (`exact_instances`, `attributed_lines`).
  Both sides need at least one such instance in a verified pair. The two
  sides can have the same body count but different attribution.
* `observation`: compare the optional pair of supplied runs below. Without
  runs this is `unknown`, not a negative measurement.

Summary gaps are `compilation_unknown`, `emission_unknown`,
`metadata_unknown`, `metadata_availability_unknown`, `attribution_unknown`
and, prefixed by `left:` or `right:`, `source_not_indexed`, `stripped`,
`unverified_pair` or `index_gaps`. Inspect `gap_count`, `example_gap_id`
and the [index](schema.sql) for underlying extraction losses. Overall
`status` is `compared` with no gaps, otherwise `unknown`; usable individual
dimensions remain visible. Equal counts do not imply identical code or
debug information. Different counts describe available evidence only. A
missing record, even on just one side, is not general proof of removal.

### Optional pinned run pair

```json
{"request":"runs","scope":"image-1","question":"compare","digest":"copy source.digest","left_dataset":"before.sqlite","right_dataset":"after.sqlite"}
```

Supply both dataset paths or neither; relative paths use the CLI working
directory. For each side, the dataset checksum, logical build-index digest,
build ID, variant, image ID and image SHA-256 must match the corresponding
publication and requested scope. A bad pin or unreadable dataset is a fatal
input error, even when the source lookup has no rows. The build indexes and
datasets remain read-only. The first paired request rechecks each published
index; each paired request checks the selected datasets.

`left.run` and `right.run` (null when omitted) include the run metadata,
pins, report digest, `reported_bodies`, `positive_bodies`, `excluded_bodies`,
`uninstrumented_bodies`, `unlisted_bodies`, `lost_bodies`, `shared_bodies`
and `status`.
The selected population is the distinct, exactly linked
**physical bodies** for this digest in each verified pair. To compare, each
side needs a nonempty population, no shared definitions and a completed
lossless body counter for **every** member. Unlike an individual body
query, this aggregate still requires a complete, lossless **run**.
At least one positive count
means `observed`; all explicit zeros mean `not_observed_in_run`. The
comparison reports whether those two statuses agree, not a hit-count
delta. Incomplete evidence yields `observation_unknown` plus side-specific
gaps such as `right:event_loss`, `left:measurement_excluded`,
`left:shared_body_attribution` or `right:no_attributed_bodies`. Raw counts
remain visible but do not override these gaps.

Runs may have different test IDs. Choosing comparable workloads is the
caller's responsibility. Results apply only to the indexed body populations,
which can differ; they establish neither function execution nor a behavioral
regression. Static dimensions do not depend on either run.

## Offline counter acceptance

`check_counter_oracle(exe, output, oracle_file)` in
[index_observations.py](../../tests/integration/index_observations.py)
consumes the [fixture bundle](../../tests/fixtures/build_index/README.md)
and a completed export. Pass `expected.json` or its sibling `coverage.json`.
The helper checks the pinned report, image and companion hashes and matches
exported owner names and body starts against independent map RVAs. Only the
ordinary report contract above reaches the CLI. The first three digits of
the seed-3 report are independently finalized hits, zero and shared entries;
the fourth is a simulated drop. The run remains partial. The helper also
withholds the zero's independent evidence and requires `unknown`.
With `missing_metadata` set to a second export of the same image without
usable symbols, it checks that lost attribution does not imply lost code and
that the first export's dataset cannot be reused for the second.
