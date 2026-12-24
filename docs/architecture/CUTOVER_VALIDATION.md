# Module cutover validation

Baseline `2a97d29` and the working tree described by the [source map](SOURCE_MAP.tsv). The checks below used dedicated build trees and local copies of dependency sources. The Windows build used MSVC 19.44 with Ninja. Linux builds ran in Ubuntu 24.04 under WSL with Clang 18 and libc++. Both Debug builds enabled warnings as errors.

| Configuration | Result |
|---|---|
| Windows Debug, static domain libraries, GUI and launcher | 634 passed, 18 skipped, 0 failed |
| Linux Debug, shared libraries, GUI disabled | 647 passed, 22 skipped, 0 failed |
| Linux file and symbol libraries only | Built without fetching third-party libraries |
| Linux Clang 18 fuzz preset | Four ASan and UBSan harnesses completed 100 runs each |
| Windows clang-tidy 19.1.5 | 12 selected translation units passed the configured checks |

## Evidence and reproduction

- Compared the [source map](SOURCE_MAP.tsv) with the baseline Git tree under `apps`, `libs` and `tests`. All 386 original paths have a destination. The MSVC compilation database contains one entry per production C++ translation unit, with 157 units across 24 targets. The separate Windows resource compiler entry is excluded.
- Configure a new build directory for each variant using the [build guide](../../README.md) and [minimal build instructions](REPOSITORY_STRUCTURE.md#file-and-symbol-build). For headless Linux use `cmake --preset clang18-debug -DPEELF_BUILD_GUI=OFF`. Build each with `cmake --build <build> --parallel`, then run `ctest --test-dir <build> --output-on-failure -j 6` where tests are enabled.
- CTest exercised installation, startup without the GUI, source ownership, Unicode dependency paths, transaction handling, script provider selection, project extension preservation and dissection. The Windows DIA test used CMake's paths to this build's test executable and matching PDB. The dissection checks cover compiler-dependent entry bytes and a known ENDBR64 ELF fixture.
- Checked the staged Linux launcher and installed shared libraries with `ldd -r` and `LD_LIBRARY_PATH` unset. No unresolved symbols or build-tree module paths appeared. The installed launcher returned the expected version.
- Built the `clang18-fuzz` preset's image, debug format, dump and parser DSL harnesses and ran each with `-runs=100`. This was a smoke test. CTest also exercised the checked-in regression corpus.
- Used the Windows compilation database and repository `.clang-tidy` for target layout, LLVM tool discovery, project I/O, DOT generation, JSON escaping, inspection and batch serialization, script transactions, batch operations, both CLI sources and the launcher.

## Limits

Skips include unavailable external decompiler integrations and platform or fixture specific checks. No interactive GPU session, release package matrix, full-tree clang-tidy run, extended fuzz campaign or throughput benchmark was performed. The shared scheduler, worker processes, TUI, monitor and remote agent remain [planned work](../MODULAR_ARCHITECTURE.md).
