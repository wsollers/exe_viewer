# Decompiler approach for exe_viewer

> **Snapshot of 2026-12-24 at `61d5e4c`.** It is not updated. The outcome is in the [decision record](../decisions/2026-12-24-ghidra-engine-over-rizin.md).

**Recommendation: skip Rizin, and ship Ghidra’s own C++ decompiler as a small helper program inside exe_viewer.** Rizin + rz-ghidra is a wrapper around that same engine. Using the engine directly gives the same kind of output with no Java, no Rizin and no user install. Keep every existing backend. First, fix a bug that stops the current Ghidra backend on most modern Linux programs.

## Fix first: the Ghidra backend fails on position-independent Linux programs

Most Linux distributions now build position-independent programs, whose addresses start at 0. Ghidra moves these to a different base address (0x100000 for 64-bit), but exe_viewer still asks for the original address. The request fails with “Function bounds exceed executable memory” or “No function at selected address”.

I reproduced this by running the real `GhidraDecompiler` class with Ghidra 12.2. The same source built without position independence worked, and so did a Windows build. The automated tests miss it because the real-Ghidra tests use fixed-address Linux programs, and they are skipped when Ghidra isn’t installed.

Adding `-loader ElfLoader -loader-imagebase 0` to the import command for ELF files made my test case work.

## What the pasted status table gets right and wrong

The table is correct that Rizin is missing and the other parts exist. Two points need correcting:

- **External backends work only in the GUI.** The command line’s `--decompile` always uses the built-in decompiler. The shared operation layer has a slot for another provider, but the shipped program doesn’t fill it.
- **Reuse is real but not automatic.** A new backend needs small edits in about eight places, listed under Effect on the rest of the program.

## Measurements

All runs were on a 4-core Linux cloud machine with Ghidra 12.2, Rizin 0.9.1 and rz-ghidra 0.9.0. The large test is a stripped 4 MB `git`. Treat times as comparisons, not as what your PC will show.

| | Ghidra Headless (today) | Rizin + rz-ghidra | Ghidra engine as a helper (prototype) |
|---|---|---|---|
| Small program, first function | 16 s | 0.3 s for three functions | 0.09 s for three functions |
| Small program, next function | 6–7 s | 0.3 s | 0.09 s, mostly startup |
| 4 MB program, preparation | Still analysing after 6 minutes; the app’s default limit is 3 minutes | 22 s full analysis | 0.05–0.08 s |
| 4 MB program, sample of functions | Not reached | 7 of 14 addresses decompiled; its analysis didn’t recognise the other 7 as functions | 74 of 74 decompiled; median 11 ms, 95% under 0.6 s, slowest 58 s |
| Size to ship or install | About 860 MB plus Java | About 40 MB plus libraries | About 10 MB for the six processor families |
| Licence | Apache 2.0 | LGPL 3.0 | Apache 2.0 |

The prototype also decompiled a Windows x64 program and all eight Linux processor types in the repository’s test set. The packaged Rizin I tested had no RISC-V support and gave unreliable MIPS and PowerPC signatures.

The built-in decompiler shows registers and `goto`s for a function where the Ghidra engine recovers parameters, types and loops. Compare `eax = (uint32_t)(*(uint8_t*)(rdi)); if (al == 0x2d)` with `if (cVar1 == '-')`.

## Options compared

| Option | Gain | Cost | Verdict |
|---|---|---|---|
| Ghidra engine as a bundled helper | Best free engine, works out of the box, fast, usable from GUI and command line | We maintain the code that feeds it, and must supply facts Ghidra’s Java side normally finds | **Do this** |
| Rizin + rz-ghidra as an external program | Little code; the user installs it | Same engine through a second analysis tool. Plugin and Rizin versions must match. Another install for users | Skip |
| Keep a Ghidra process running | Later functions become quick, with Ghidra’s full type libraries | Still needs Java, a large install and the long first analysis | Possible later improvement |
| RetDec | Already present | Its own README says “limited maintenance mode” | Keep, no new work |
| Binary Ninja | Already present | Needs the user’s paid licence for unattended use | Keep, no new work |
| Improve the built-in decompiler to match | No dependencies | Repeats many years of Ghidra’s work | Keep as the fallback |

In the 2025 [DecompileBench](https://arxiv.org/html/2505.11340v1) study, Ghidra scored highest of the free traditional decompilers. Its output behaved like the original in 27.8% of cases, against 41.8% for commercial Hex-Rays and 15.5% for RetDec. No decompiler’s output should be treated as the original source.

## Implementation plan

1. **Repair Ghidra Headless.** Apply the base-address fix and add a position-independent program and a shared library to the tests.
2. **Build the helper.** Compile a pinned release of Ghidra’s decompiler source into a separate `peelf_ghidra_engine` program, with language files for x86, ARM, ARM64, MIPS, PowerPC and RISC-V.
3. **Feed it what exe_viewer already knows.** Pass memory, functions, names, imports, strings and PDB or DWARF types. Return the existing `PEELF_DECOMPILE 3` format, so parsing, caching, renaming and address links stay as they are.
4. **Detect functions that never return.** This is the main technical risk, explained below.
5. **Connect the GUI and command line.** Add it as a selectable backend, then allow `--decompile` to choose it.
6. **Compare before changing any default.** Run the same functions through Ghidra Headless and the helper. Make the helper the default only if the results hold up.

The helper should be a separate program, not linked into exe_viewer. The engine keeps shared global state and can run for a long time on bad input. A separate process can be stopped safely, and several can run in parallel.

### The main risk: functions that never return

Without knowing that functions such as `exit` never return, the engine runs on into the next function. My first prototype took 78 s on one function and finished only 8 of 60 in two minutes. After I added a simple detection step, all 74 functions in a larger sample finished, but one still took 58 s. exe_viewer has no such detection today. The helper therefore needs this step and a time limit per function, with the built-in output as the fallback.

The prototype also lacks library function signatures and friendly type names, so it prints `xunknown8` where Ghidra prints `undefined8`. Ghidra Headless remains better informed when its analysis can finish.

## Effect on the rest of the program

Existing backends don’t change. The new one is added beside them:

- **Settings:** a new value goes at the end of the backend list. An older exe_viewer rejects a settings file that selects it.
- **Code:** the backend list, job dispatch, cache fingerprint, settings reader, capability table, context menu check and Decompiler panel each need an entry.
- **Build and releases:** a new third-party dependency, a second program and about 10 MB of data in each package. Ghidra’s licence and notices must be included.
- **Remote, debugger, monitor and hex features:** no changes needed.

## If you still want Rizin

Add it as an optional external program, never bundled. Run `rizin` with a generated command script, pass function starts and names from exe_viewer, and read the JSON that `pdgj` prints. It carries text offsets with addresses, so it maps onto the existing line links. It touches the same places in the code as the helper, apart from packaging.

## Not tested

- Nothing was run on William's Windows PC. Ghidra ships a Windows build of this engine, so Windows support is expected, but our helper hasn’t been built with MSVC.
- RetDec and Binary Ninja weren’t run.
- I judged output quality by reading samples, not with a correctness benchmark.
- The times for the prototype exclude the work of finding functions and non-returning calls, which took about 3 s for `git` in a test script.

## Sources

- [rz-ghidra project](https://github.com/rizinorg/rz-ghidra) and [releases](https://github.com/rizinorg/rz-ghidra/releases): licence, commands and the version pairing with Rizin
- [RetDec README](https://raw.githubusercontent.com/avast/retdec/master/README.md): maintenance status
- [DecompileBench](https://arxiv.org/html/2505.11340v1): decompiler comparison
- exe_viewer main at `61d5e4c`
