# Imported exports first within the probe limit

**Superseded by [Distinct provider probes](2026-12-31-distinct-provider-probes.md).**

**William chose this on 2026-12-30** for metadata-only PE providers.

**Choice.**

- The limit stays at 4,096 distinct addresses per metadata image. Exports that the supplied images import use it first.
- Imports of fully extracted images come before imports of other metadata images, because only the former have recorded calls.
- The order depends on the supplied files, never on manifest order, threads or shards.
- A request is not evidence. It decides what is read, not what an export means, and `provider_probe_limit` is still reported when anything is left out.

**Why.** Probes used to follow the export table. In one large build a provider reached the limit, and 345 of the 726 names imported from it and 4,750 of 29,057 calls stayed unbound. How many of these the new order recovers has not been measured.

**Rejected.** Raising the limit or adding an option for it: the cost would grow with the DLL's exports, most of which nothing imports.

**Evidence.** [Metadata-only PE providers](../index/README.md#metadata-only-pe-providers). The counts come from an external run; its files are not in this repository.
