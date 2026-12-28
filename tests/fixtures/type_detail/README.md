# Type detail and pointer dispatch

Original BSD-2-Clause Windows x64 sources. In a VS 2026 x64 Native Tools
Command Prompt (English MSVC, Windows SDK, DIA SDK, Python 3.10+), choose a
fresh private root outside the repository:

```bat
python tests\fixtures\type_detail\build.py --out C:\scratch\type-detail
python tests\fixtures\type_detail\build.py --verify C:\scratch\type-detail
```

Generation compiles but never runs or loads the target. The standalone host
reader opens only the PDB via DIA. No product output is used. The `pe`
directory contains `types.exe`, `types.map`, `LICENSE` and `expected.json`.
Keep `work-pe` private. It holds the adjacent image and matching `types.pdb`,
the compiler layout (`layout.txt`), listing (`types.cod`), `dia.txt`,
`disassembly.txt` and linked `.rdata` (`words.txt`). Use that PDB explicitly
for type tests. Its SHA-256 and RSDS GUID:age are in `debug`; generation
checks `dumpbin /pdbpath:verbose`. Offline verification checks the trusted
manifest's file digests, PDB digest **if present**, and record consistency.
A portable copy without the PDB cannot establish product type coverage.

`type-detail-fixture-v1` uses decimal byte offsets and image-relative RVAs:

* `symbols[]` joins `function` (entry `rva`), `name` and `kind` to pointer
  `type`. Start with `inspect_node`'s `object: Combined*` or `current: Node*`.
* `types[]` contains DIA names, sizes, fields, bases and declared virtual
  signatures, checked against MSVC class layouts. `Node::next` is recursive;
  `Opaque` is incomplete (`size: null`), not a zero-sized definition.
  `templates[]` derives nested type and integral arguments from recorded
  specialization names, **not** separate template argument records.
* `VirtualChild` has a virtual `Anchor` base. Its `offset` is null. The
  vbptr offset and vbtable index come from DIA. `complete_offset` applies
  only to this complete object, checked against the linked vbtable.
* `vftables[]` gives each owner, base, object offset, table RVA and slots
  (`offset`, qualified `target`, implementation `rva`). The primary and
  secondary `Combined` tables are checked against constructor stores, map
  symbols and the actual pointer words. Inherited entries remain inherited.
* `dispatch[]` records the actual instruction `rva`, `form`, `slot_offset`
  and possible `targets`. MSVC `/Od` spills the indirect destination:
  `known_dispatch` selects `Combined::transform`; `selected_dispatch`
  selects that or `Alternative::transform` according to its argument.
  These are static alternatives, not runtime observations. A direct
  substitution is `devirtualized`, not an indirect witness. Unrecognized
  compiler sequences fail generation. `scenarios` marks unsupported claims.
