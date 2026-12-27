# Call facts: compiler witnesses

Original BSD-2-Clause sources. This standalone test generator never runs or
loads a target image or provider. It does not use PEELF. It runs compiler,
linker and inspection tools, including a separate Windows host tool built
from `read_sites.cpp` that opens **only the PDB** with the installed DIA SDK.

Use Python 3.10+ with a fresh private root outside the repository. Windows
x64: use a Visual Studio 2026 **x64 Native Tools Command Prompt** with
English tools, Windows SDK and DIA SDK.

```bat
python tests\fixtures\call_facts\build.py --out C:\scratch\call-facts
python tests\fixtures\call_facts\build.py --verify C:\scratch\call-facts
```

Linux x86-64: GCC with C++23, GNU ld and binutils.

```sh
python3 tests/fixtures/call_facts/build.py --out /tmp/call-facts
python3 tests/fixtures/call_facts/build.py --verify /tmp/call-facts
```

The redistribution allowlist under `pe` or `elf` is `LICENSE`, `calls.map`,
`expected.json` and `calls.exe` or `calls.elf`, respectively. Copy the same
bytes to both hosts. `--verify ROOT` checks all present bundles, not that
both formats exist. It needs no SDK and runs no tools. It checks input hashes
and record invariants, not the authenticity of the trusted manifest. Do not
pass the manifest to the indexer. The ELF map retains only GNU ld symbol rows
to exclude system paths. Do not distribute `work-pe` or `work-elf`: full
debug information, tool output, import providers and build paths are private.

## Evidence and expectations

`expected.json` uses `schema: "call-facts-fixture-v1"`, `format` (`pe` or
`elf`), `image`, `map`, `sha256` (relative name to hex digest), and
`image_base`. Every RVA is a decimal byte offset from that base; `null`
means no such fact. Lists are selected witnesses, not exhaustive totals.

* `symbols[]`: `{name,rva}` from the link map, including the data symbols
  `address_table` and `pointer_slot`. Override names are linker spellings.
* `calls[]`: `{source,rva,kind,target,target_rva,slot_rva,slot_offset,stub_rva}`.
  `rva` is the instruction, not the return address. The listing and final
  disassembly must agree. `direct` is more than **4096 bytes** into
  `far_call`; `tail` must be a jump to the same `direct_target`.
* `import` is `normal_api`; `stub` reaches `stub_api` via `stub_rva`. Both
  are from `normal.dll` or `libnormal.so`. `delay_import` is `late_api`
  from `late.dll`. For these external targets the final name and IAT/GOT
  `slot_rva` are known, not an in-image `target_rva`. The oracle checks PE
  import versus delay descriptors and map slots or ELF dynamic relocations.
  A stub must actually jump via the final slot. ELF lazy PLT binding is not
  a PE delay import.
* `pointer` loads a mutable `pointer_slot`. Its initializer is a candidate,
  not proof of a unique runtime target. `virtual` loads the receiver vptr,
  then calls byte offset 8 (zero-based slot 1). `virtual_slots[]` records
  `{owner,table_rva,slot_offset,slot_rva,target,target_rva}` for two distinct
  overrides. `table_rva` denotes the vptr address point, not the RTTI header.
  `unresolved` must still appear: `no_evidence` takes an incoming pointer
  with no known caller or fixed slot. A known type is not a target.
* `address_taken[]`: `{name,rva,data_rva}`. Each pointer is checked against
  the linked bytes. `table_only` is the second data-table element and has no
  direct call or jump to it. `roots[]` contains `{kind,rva}` for `entry`,
  the selected PE function `export` and reported `guard_cf` function IDs.
  Distinct reasons may share an RVA. A Guard CF entry means eligibility,
  **not** a root, a call or evidence of execution.
* `scenarios` gives a status and reason per case. Missing required
  instruction, table, or linker evidence stops generation with a diagnostic
  instead of producing a successful bundle. Absent optional evidence is
  `unsupported`, not a passing product observation.

## Matching debug information (local only)

Point integration explicitly at `ROOT/work-pe/calls.pdb` or
`ROOT/work-elf/calls.debug` from **this generation**. `debug.name`,
`debug.sha256` and `debug.identity` describe that exact file. `--verify`
checks its digest when present. For a type comparison require that file;
portable bundle verification alone is insufficient. In `work-pe`,
`dumpbin /headers calls.exe` shows RSDS GUID and age and
`dumpbin /pdbpath:verbose calls.exe` must select the adjacent PDB. On Linux
compare `readelf -n` build IDs for `calls.elf` and `calls.debug`.

`site_types[]` is joined by `source` and exact instruction `rva`, independent
of resolution. The DIA reader enumerates `SymTagCallSite` on the exact
function, follows pointer types, and checks the return and sole explicit
parameter are unsigned 32-bit. Verified rows carry `shape` (pointer or
function), `owner` (free or member), `signature`, raw DIA `count` and
`calling_convention`. DIA counts the implicit receiver for the member case.
`work-pe/sites.txt` retains the native observations. Only a **verified**
record with a matching companion supports a missing-type comparison.
No exact site, no usable signature, or unchecked DWARF site types are
explicitly unsupported. The instruction and slot expectations still apply.
