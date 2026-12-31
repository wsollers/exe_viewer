# Distinct provider probes

**William chose this on 2026-12-31**, superseding [imported exports first](2026-12-30-imported-exports-first.md).

**Choice.** For each metadata-only x86 or x64 PE, probe distinct unowned
destinations of exports, virtual slots and debug thunks. Follow direct jumps.
Remember rejected addresses too. Stop cycles without inferring a body.
Keep the parser, mapping, decoder and resource safeguards.

**Why.** Prioritizing imports recovered calls but could still leave a virtual
slot without its recorded body just because unrelated exports came first.
Raising the limit or ranking slots first would only move the loss. A scan
of all provider functions would defeat metadata-only extraction.

**Evidence.** [Provider contract](../index/README.md#metadata-only-pe-providers),
[synthetic comparison](../reports/2026-12-31-provider-probes.md) and
[`check_provider_metadata`](../../tests/integration/build_index.py).
