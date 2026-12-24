# Bundled Ghidra engine

**2026-12-24.** Describes the change that adds `peelf_ghidra_engine`, built on `b3cba9f`. It carries out the [decision to bundle Ghidra's engine](../decisions/2026-12-24-ghidra-engine-over-rizin.md).

## Delivered

- A helper program with Ghidra 12.1.4's C++ decompiler, for x86, x86-64, ARM, ARM64, MIPS, PowerPC and little-endian RISC-V. It ships beside the viewer with 4.6 MB of processor descriptions and Ghidra's license files.
- A sixth choice in the **Decompiler** panel, and `--provider ghidra-engine` for `--decompile`.
- Detection of calls that never return, a 60-second limit per function, and a 4 GB memory limit on Linux. When the engine cannot finish, the built-in result appears with the reason.
- A repair of the Ghidra Headless backend. It failed on position-independent ELF files, because Ghidra moved them to another address.

The default backend is unchanged. All existing backends remain.

## Measurements

All on a 4-core Linux machine.

| Check | Result |
|---|---|
| Call graph samples in `bin-matrix` (18 ELF, 2 DLL) | All 20 show the correct call and argument |
| 74 functions sampled from a stripped 4 MB `git` binary | All finish. Median 0.11 s, 95th percentile 0.28 s, slowest 4.7 to 6.2 s |
| Same sample before the last never-return rules | One function exceeded 60 s |

## Compared with Ghidra Headless

Six functions of a small test program were read side by side with Ghidra 12.2 output, on x86-64 with debug information and on ARM64 without.

- Control flow and expressions are nearly the same. Most differences are names and the order of branches.
- Headless is better with debug information. It knows the types of called functions, so it prints `h->next = pnVar3` where the engine prints an offset with casts. The engine receives debug types only for the selected function.
- The engine recognizes the parameters of `main` in the ARM64 file, which Headless left as `param_1` and `param_2`.
- Headless took 28 to 37 s for a new program of this size, with three running at once. The engine took about 0.1 s for each function.

This is a reading of samples, not a correctness benchmark. It does not cover C++ classes or optimized Windows programs.

## Known gaps

- Types of called functions from debug information are not passed to the engine.
- The Decompiler panel passes structure types, but no function signatures from debug information, to any backend.
- Windows has the time limit but no memory limit.
- C++ exceptions and jump tables that the engine cannot recover appear as warnings in its output.
