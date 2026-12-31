# Metadata-only PE jump probes

Compared `e9b0ba3148373bf9be402c4d9a2318f1ec6e00a6` with the uncapped
change in this commit. Both were native Windows x64 MSVC Release builds.
Inputs were synthetic; these are not estimates for large applications.

The `provider-serial` case in
[`check_provider_metadata`](../../tests/integration/build_index.py) has
two clients and a provider with 4,096 early exports. The old index reported
`provider_probe_limit`, stored five jumps and linked one virtual slot to the
body at RVA `0x1006`. The new index stored eleven jumps and linked all three
expected slots. `address-uses-of` returned both additional slots through the
same stub at `0x16200`. Both imports still bound. The two-node cycle had no
resolved body. Neither index claimed to cover the provider's instructions.

For a same-coverage control, export address table entries 3 through 130
(zero-based) were changed to the same non-jump RVA `0x15005`. Both versions
then had identical counts, family coverage and gaps.

| Case | Distinct probes, old / new | Extract, ms | All phases, ms | Peak working set, MiB |
|---|---:|---:|---:|---:|
| Late slots | 4,096 / 4,107 | 911 / 904 | 2,128 / 2,092 | 15.59 / 15.57 |
| Same coverage | 3,979 / 3,979 | 906 / 907 | 2,067 / 2,069 | 15.71 / 15.58 |

Each pair shows old / new medians of three runs, interleaved old, new, new,
old, old, new. Exports used `--mode functions --threads 1 --shards 1
--timings phases` and fresh output directories. Times sum the reported
phases; working sets use process peak samples every 100 ms. Differences
were within run-to-run variation. Probe storage grows with distinct RVAs;
neither small case measures that cost on a large provider.
