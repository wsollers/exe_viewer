# Offline build-index fixtures

These are original BSD-2-Clause C sources (see the repository `LICENSE`).
`cases.json` is the source-level contract, **not** a claim about a compiled
image. `build.py` uses only Python 3.10+ and the native toolchain. It never
invokes PEELF or reads an index export.

## Generate once per format

Use a fresh, private output root outside the repository. Use a neutral
build path when distributing: full PDBs can retain linker working directories
and tool paths even when source paths are remapped. `--out` compiles two
variants, runs **only the freshly built primary fixture** to read four
counters, and rejects missing required evidence before producing a bundle.

Windows x64, Visual Studio 2026 **x64 Native Tools Command Prompt**, English
tools and Windows SDK:

```bat
python tests\fixtures\build_index\build.py --out C:\scratch\index-fixtures
python tests\fixtures\build_index\build.py --verify C:\scratch\index-fixtures
```

Linux x86-64, GCC with DWARF 5, LLD and GNU binutils (`gcc`, `lld`,
`binutils` and libc development files):

```sh
python3 tests/fixtures/build_index/build.py --out /tmp/index-fixtures
python3 tests/fixtures/build_index/build.py --verify /tmp/index-fixtures
```

Keep `work-pe` / `work-elf` private. They contain the actual `/FAsc` `.cod`
or GCC `-fverbose-asm` `.s` listings, `disassembly.txt`, objects and second
build. Only copy the following bundle files, preserving bytes and paths:

| Directory | Format-specific files | Also in each directory |
|---|---|---|
| `pe` | `fixture.exe`, `fixture.pdb`, `mismatch/fixture.pdb` | `LICENSE`, `expected.json`, `coverage.json`, `fixture.map`, `linker.log` |
| `elf` | `fixture.elf`, `fixture.debug`, `mismatch/fixture.debug` | same |

Combine the two directories under one root and copy **that same root** to
both hosts. Run `--verify ROOT` on each before comparing exports. It checks
the available bundles' digests and expected-record invariants; it does not
execute files or require compilers. Require both `pe` and `elf` for parity.
Do not compare separately rebuilt images. Preserve the trusted manifests:
hashes detect changes to their inputs, not replacement of the manifests.

## Oracle and negative cases

`expected.json` (`build-index-fixture-v1`) names the `format`, `image`,
`companion`, `mismatch`, `map`, `linker_log`, `coverage` and `license`.
Paths and the keys of `sha256` are relative to this manifest. RVAs are
decimal JSON integer byte offsets from `image_base` (preferred PE load
address or zero for this PIE), never file offsets or host runtime addresses.

* `symbols[]`: `{name, unit, rva}` for the selected linked definitions, not
  an exhaustive symbol count. Join by name **and** source unit. The map and
  ICF log must agree on a single address for `folded_a` and `folded_b`.
  Each `local_case` has its own object, address and incoming call.
* `transfers[]`: `{source, kind, mnemonic, rva, target_rva}`. `rva` is the
  instruction site. `direct_call` and `direct_tail` name a fixed destination
  by RVA; `indirect_call`, `indirect_tail` and `return` have null targets.
  The two tail wrappers must end in a jump, without a call or return.
  `conditional_jump` and `local_jump` stay inside `local_flow`; neither is
  a call edge. These are selected x64 witnesses, not an exhaustive ISA matrix.
* `scenarios.inlining.sites[]` gives an outer-to-inner `chain` and witness
  `rva` for each expansion. The nested and single-level instances of
  `inline_leaf` must lack a standalone linked body. MSVC can also discard
  the compiler's unused out-of-line copies. That does **not** erase the
  inlined code. GCC must show the stack via `addr2line -i`.
* `scenarios.split_code` is `verified` only for actual disjoint hot/cold
  `ranges[]` (`name`, `rva`, byte `size`) with a connecting branch. GCC's
  cold hint and LLD order request alone prove nothing. An `unsupported`
  result, including the MSVC recipe, is a gap, not a pass. `cold_path` is
  a separate function, never itself a fragment.
* `scenarios.discard` requires explicit removal of `right.c:discarded`.
  The native link map identifies surviving addresses; its accompanying
  `/VERBOSE:REF` or `--print-gc-sections` log proves removal. For the no-map
  comparison, withhold the map **and its log** from the indexer. Expect
  `unknown`, not `linker_discarded`. Neither absence in a map alone nor
  `cases.json` is evidence to feed the product.
* `scenarios.identity` records the matching and mismatching GUID:age or
  build ID. Generation checks `dumpbin /pdbpath:verbose` with both PDBs or
  ELF build IDs and `.gnu_debuglink` CRCs. In a separate empty directory
  copy the image and **only** the same-named companion from `mismatch/`.
  Disable other symbol sources. Reject its attribution; image-only facts
  may remain. Never edit the reference bundle in place.

`coverage.json` (`build-index-counters-v1`) is an independent fixture
oracle, not an importer format. It binds a run ID, variant and image SHA-256
to one seed-3 invocation. `raw_report` is the four ASCII digits from the
fixture: two hits, zero entries, one shared-body entry and one deliberately
simulated drop. `observations[]` binds names to a body RVA. Only complete
counter scopes have numeric counts. `uninstrumented`, policy-excluded
`cold_path` and synthetic `loss` have null counts, not measured zero.
The shared count belongs to the body, not either definition separately.
This supplies no evidence about indirect targets, other runs or production
collection. Keep it and `expected.json` on the assertion side of tests.
