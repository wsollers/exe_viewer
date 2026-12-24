# Unit 2 · Cross-host image, library and symbol resolution

**Agent assignment.** Define how a Linux viewer analyzes Windows artifacts and a Windows viewer analyzes Linux artifacts. Show that the same captured inputs yield the same lookup decisions on both hosts, including when a target file is absent.

## Scope

Use a separate worktree based on current `origin/main`. The reference layout is merge `3433f23`. Record the actual SHA and status and read applicable repository instructions. Read `ToDo.md` WU-51A/C, `docs/SHARED_SERVICES.md` §§ on cross-host analysis and provider selection, `docs/MODULAR_ARCHITECTURE.md` §2 and `docs/architecture/REPOSITORY_STRUCTURE.md`.

Write new files only in **`docs/architecture/cross-host/`**. Use a private build directory. Leave production code, existing tests, CMake, CI, shared documents and other agents' work untouched. No shims, production resolver, provider registry or network downloads. The image and symbol owners review this proposal. Do not push or mark the checkpoint complete.

## Investigation

1. Trace target layout, image selection and address translation from `libs/foundation/include/peelf/foundation/target_layout.hpp` through `libs/images/src/common/binary_image.cpp`. Identify which facts are declared, inferred, user-supplied or unknown. Preserve slice, endianness, ISA and ABI. A file format alone cannot establish the target OS.
2. Trace `build_dependency_graph` and `build_dependency_graph_from_file` in `libs/images/src/dependencies/dependency_tree.cpp`. Identify where host directories, environment, absolute paths, case handling or implicit defaults can influence lookup. Check the PE, ELF and Mach-O scope actually supported.
3. Follow symbol selection in `libs/symbols/src/discovery/debug_symbols.cpp`, the PDB and DWARF readers, and dump handling under `libs/runtime/src/dumps/`. Explain the portable baseline and optional provider differences. Identify what evidence permits supplementing missing capture bytes from a separate file.
4. Use opaque artifact IDs supplied by a manifest. Unit 1 owns native I/O and lifetime. Unit 3 owns process instance identity. Keep dependencies, symbols and source remapping as independent searches. A recording never grants live access.

## Deliver these files

- **`resolution.md`** — propose the C++23 target descriptor, candidate trace, resolver inputs and typed outcomes. Define deterministic lookup order, path normalization, drive maps, case rules, target symlinks, root containment, ambiguity, symbol identity checks, missing pages and optional providers. Separate observed modules from predicted dependencies. Link each current-state claim to a file and symbol.
- **`matrix.tsv`** — columns for host, target, artifact, mode, operation, provider, expected normalized fields, existing evidence, test and remaining gap. Cover all four Windows/Linux host and target pairings, symbolized and stripped files, matching and mismatched debug data, DLLs, shared objects, minidumps and ELF cores. Record Mach-O baseline and gaps separately. Distinguish an actual run from a simulated host policy.
- **`cases.json` and `validate.py`** — build a Python standard-library checker over small synthetic manifests. Model candidate selection and log every attempted artifact lookup. Include a missing target DLL with a same-name host decoy, an absolute ELF dependency, two target names differing only in case, a symlink escape, conflicting candidates, a wrong PDB identity, a mismatched ELF debug file, an unavailable dump page and a matching recorded module. Include at least one successful PE and ELF resolution.
- **`handoff.md`** — rank findings, name the owning module for each change and give one independently testable adapter migration per format. Identify which evidence must cross the worker boundary and which platform-specific capabilities remain optional.

## Acceptance

Run every scenario with simulated Windows and Linux hosts. Compare normalized status, selected artifact, identity evidence and candidate order. Fail on any attempted host-decoy lookup, even if later discarded. Read fixtures relative to the validator. The resolver model must never query real host directories, environment, registry, network or processes. In `--self-test`, deliberately introduce a forbidden probe and an incorrect identity match and demonstrate rejection.

```sh
python -B docs/architecture/cross-host/validate.py
python -B docs/architecture/cross-host/validate.py --self-test
python -B tests/contracts/module_boundaries.py
git diff --check
git status --short
```

Configure a fresh repository-supported build with tests enabled. Build `peelf_tests` and run `ctest --test-dir <build> --output-on-failure -R "DependencyTreeTest|PdbParserTest|DwarfMatrixTest|CrashDumpTest|DebugSymbols|BinaryImage"`. Run on each available host and confirm the selection contains tests. Report commands, platform, provider availability, passes, skips, failures and gaps. Separate real results from proposed behavior. Finish with artifact paths and the first implementation task ready for review.

- [ ] Before committing, [re-scan changed code](../../../CODE_GUIDELINES.md#final-review) and record the results.
