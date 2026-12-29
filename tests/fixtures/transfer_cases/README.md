# C and C++ transfer examples

Start at `main` in [dispatch.cpp](dispatch.cpp). It calls [pointers.c](pointers.c)
in the same EXE and passes `on_result` into [relay.c](relay.c) in a separate
DLL. Follow the `// @site` comments to the [47 source answers](cases.md).
These original BSD-2-Clause examples cover representative combinations, not
every program, ABI, compiler transformation or runtime path.

## Build and check without PEELF

In a Visual Studio 2026 **x64 Native Tools Command Prompt**, use English MSVC,
the Windows SDK, bundled CMake and Python 3.10+. From the repository root,
choose a **new** private directory outside the checkout:

```bat
python tests\fixtures\transfer_cases\build.py --out "%TEMP%\transfer-cases"
```

That one command builds and checks Debug (`/Od`) and Release (`/O2`) serially
with x64 MSBuild and full PDBs. To recheck the same build without recompiling:

```bat
python tests\fixtures\transfer_cases\build.py --verify "%TEMP%\transfer-cases"
```

Neither command runs or loads the EXE or DLL. Keep the entire build private:
PDBs and listings can contain local paths and toolchain source. Each variant's
`build.json` lists both images and adjacent PDBs with SHA-256 digests. Its
`revision` fingerprints the fixture sources and CMake input, not a Git commit.
Verification expects the original build tree and trusted local inputs.

## Reading the results

Each row gives one matching `image+hex byte RVA`, instruction and listing
operand, or reports no matching witness. The checker compares labels with the
table, joins MSVC `/FAcs` offsets to linker map symbols and checks the linked
instructions with `dumpbin`. It checks PDB selection, named direct destinations,
import slots, callback address setup, table and vtable entries, the handler
entry and a separate unwind destructor. A pointer operand is **not proof** of
its possible values. The source answers remain independent of these checks.

On MSVC 19.52 x64 all 47 Debug sites had witnesses. Release had 43: `local`
became direct, both tail wrappers became jumps, and the switch used a register
jump **within** `flow`. `capture` and `converted` lacked separate call sites;
`erased` had an indirect call under the inlined standard header, not the
labeled wrapper call; `goto` shared the conditional branch. Missing attribution
alone cannot distinguish inlining, code motion and removal. The checker allows
these four Release gaps and merged `break`/`continue` jumps. Different compiler
versions, disassembly spellings or lowerings can fail the other checks; inspect
`<target>.dir\<config>\*.cod` and `<config>\*.map` before changing an answer.

## Optional index comparison

With `peelf-index` on PATH, use a fresh output directory. Only the build
inventory goes to the indexer, **not** the source answers or checker output.
Example in PowerShell:

```powershell
$root = Join-Path $env:TEMP 'transfer-cases'
$out = Join-Path $root 'debug-graph'
peelf-index export --mode functions --manifest "$root\Debug\build.json" --output $out --threads 1 --shards 1
'{"request":"calls","scope":"transfers","question":"walk-functions","name":"main","direction":"callees","depth":2,"limit":100,"gap_detail":"grouped"}' | peelf-index query --output $out
```

Use default audit mode instead of `--mode functions` for local branches and
returns. Compare the same variant and image: `module` is an import of our
`relay`; the invocation at `callback` is in that DLL. A missing DLL is missing
first-party evidence, not an opaque library. At `opaque`, stop at CRT `qsort`.
Keep `compare_words` as a visible argument; do not invent a direct call to it
or require any CRT internals. The same external boundary applies to binary
runtime helpers, not templates compiled into the EXE. See the
[transfer contract](../../../docs/index/transfers.md) and the narrower
[call](../call_facts/README.md), [optimized flow](../build_index/README.md)
and [type](../type_detail/README.md) fixtures for deeper checks.
