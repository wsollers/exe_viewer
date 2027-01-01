# PE / ELF Explorer — User Guide

PE / ELF Explorer (`peelf_viewer`) helps you inspect PE, ELF, and Mach-O binaries, follow code and data, stage patches, examine processes and crash dumps, and run automated security checks. This guide describes the controls and APIs implemented in this repository. Feature availability depends on the target, host, permissions, and optional tools; **Target Capabilities** explains those limits.

Related documentation:

- **[System Architecture (`docs/ARCHITECTURE.md`)](ARCHITECTURE.md)** — Module boundaries, unified `IBinaryImage`, threading, and Vulkan 2-frames-in-flight design
- **[Roadmap & C++23 Design (`docs/ROADMAP_DESIGN.md`)](ROADMAP_DESIGN.md)** — Validated `WU-19a..WU-19d` C++23 conformance & `WU-21..WU-28` next-gen specifications
- **[Project Overview (`README.md`)](../README.md)** — Repository summary and quick build overview

---

## Opening and saving files

Opening a static image reads an owned snapshot of a regular file. The default limit is 2 GiB. Reopen the file to see external changes. An edit or export uses the bytes captured at open time.

When overwriting an existing symbolic link, the viewer now updates its target and preserves the link. A dangling link fails. Save to a separate path to keep the original file. Graph exports no longer create or delete a neighboring `.dot` file. Script exports that update a binary and a project publish them in order. If only the binary was published, the command reports that outcome.

## Table of Contents

1. [Quick start and setup](#1-quick-start-and-setup)
2. [Workspace, navigation, and projects](#2-workspace-navigation-and-projects)
3. [Symbols and debug information](#3-symbols-and-debug-information)
4. [References, notes, and strings](#4-references-notes-and-strings)
5. [Disassembly, graphs, and decompilation](#5-disassembly-graphs-and-decompilation)
6. [Structure View and data types](#6-structure-view-and-data-types)
7. [Dependencies](#7-dependencies)
8. [Patching, Shellcode, and Lua scripting](#8-patching-shellcode-and-lua-scripting)
9. [Binary comparison](#9-binary-comparison)
10. [Live process inspection and snapshots](#10-live-process-inspection-and-snapshots)
11. [Crash dump analysis](#11-crash-dump-analysis)
12. [Debugger and remote targets](#12-debugger-and-remote-targets)
13. [Security audit](#13-security-audit)
14. [Headless CLI and automation](#14-headless-cli-and-automation), including the [whole-image index](#144-whole-image-index)
15. [Troubleshooting](#15-troubleshooting)

---

## 1. Quick start and setup

### First analysis

1. Launch the viewer and use **File > Open...** (`Ctrl+O`) to open a binary.
2. Read **File Info** and **Executable Settings** for its format, architecture, entry point, and declared settings. Use **Target Capabilities** if a feature is unavailable.
3. Choose **Navigate > Entry point**, or select a function in **Functions**. Inspect the linked **Disassembly**, **Hex View**, and **Flow Graph** panels.
4. Press `X` for references and notes, or `F5` for decompilation outside a debug session.
5. Use **File > Save Analysis Project...** to preserve your analysis. If you stage byte edits, **File > Save Patched As...** exports a separate binary.

**Address terminology:** a virtual address (VA) is where bytes are mapped in an image or process; a file offset is their position in the disk file. They are not interchangeable. Some virtual regions, such as zero-filled memory, have no file-backed bytes. Universal Mach-O file offsets refer to the container. Live addresses include the module’s actual load base.

### 1.1 Supported Formats, Hosts & Target Architectures

| Dimension | Supported Coverage |
|---|---|
| **Host OS** | Windows 10/11 x64 (MSVC 2022) and Linux / WSL2 Ubuntu 22.04+ (Clang 18) |
| **Static Binary Formats** | **PE32 / PE32+** (`.exe`, `.dll`, `.sys`, `.ocx`, delay-load/bound/forwarded/ordinal tables, `.pdata`, manifest/version/CLR, Authenticode), **ELF32 / ELF64** little- & big-endian (`ET_EXEC`, `ET_DYN`, `ET_REL`, `SHN_XINDEX`/`PN_XNUM`, sectionless `PT_DYNAMIC`-only ELFs), and **Mach-O / Universal FAT** (`MH_MAGIC`/`MH_MAGIC_64`/`MH_CIGAM`/`MH_CIGAM_64`, `FAT_MAGIC`/`FAT_CIGAM_64`, `LC_DYLD_EXPORTS_TRIE`, `LC_DYLD_CHAINED_FIXUPS`, structural `LC_CODE_SIGNATURE`) |
| **Live & Remote Targets** | Local read-only live processes (Win32 / Linux `/proc`), **GDB Remote / QEMU RSP** stubs (`GdbRemoteBackend` read-only & opt-in debug), and opt-in local `ptrace` / Win32 debugging |
| **Offline Crash Dumps** | Windows Minidumps (`.dmp` `MDMP`), Linux ELF Core Dumps (`ET_CORE`, 32/64-bit LE/BE), and macOS / iOS Mach-O Core Dumps (`MH_CORE`, thin & Universal `x86`/`x86_64`/`ARM`/`ARM64`) |
| **Target Architectures** | `x86` (32-bit), `x86_64`, `ARM` (ARM32 + Thumb-2), `ARM64` (`AArch64` / `arm64e`), `RISC-V` (`RV32`/`RV64`), `MIPS` (`MIPS32`/`MIPS64` LE/BE), `PowerPC` (`PPC32`/`PPC64` LE/BE) |

> On WSL2, keep builds and analysis caches in the Linux filesystem (for example `/home/<user>/projects/exe_viewer`) for better I/O performance. Default recovery and Ghidra cache paths avoid `/mnt/c`.

### 1.2 CMake Presets & Build Commands

Install CMake 3.25+, Git, and a C++23 compiler. GUI builds also need the Vulkan SDK and GLFW platform dependencies; see the [README prerequisites](../README.md#prerequisites). On Linux, the Clang presets use libc++.

Third-party libraries (Dear ImGui docking, GLFW, Capstone, AsmJit/AsmTK, nativefiledialog-extended, and GoogleTest) are fetched and pinned via CMake `FetchContent` (`third_party/dependencies.cmake`). Every preset enforces zero warnings (`-Werror` on Clang/GCC; `/W4 /WX /FS` on MSVC).

#### Linux / WSL2 (Clang 18 + Ninja)

```bash
# 1. Debug build and tests
cmake --preset clang18-debug
cmake --build --preset clang18-debug
ctest --preset clang18-debug

# 2. AddressSanitizer + UndefinedBehaviorSanitizer validation
cmake --preset clang18-asan-ubsan
cmake --build --preset clang18-asan-ubsan
ctest --preset clang18-asan-ubsan

# 3. Optimized Release build
cmake --preset clang18-release
cmake --build --preset clang18-release

# 4. Opt-in Clang libFuzzer + ASan + UBSan parser harnesses (-DPEELF_ENABLE_FUZZERS=ON)
cmake --preset clang18-fuzz
cmake --build --preset clang18-fuzz
ASAN_OPTIONS=detect_leaks=1:alloc_dealloc_mismatch=0:halt_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
  ./out/build/clang18-fuzz/tests/fuzz/fuzz_binary_image -max_total_time=20 -rss_limit_mb=2048 -timeout=5

# 5. Headless CLI-only build (no Vulkan SDK, X11/Wayland, or GTK3 required)
cmake -S . -B out/build/headless-cli -G Ninja \
  -DCMAKE_C_COMPILER=clang-18 -DCMAKE_CXX_COMPILER=clang++-18 \
  -DCMAKE_BUILD_TYPE=Release -DPEELF_BUILD_GUI=OFF
cmake --build out/build/headless-cli
```

#### Windows x64 (Visual Studio 2022 + LunarG Vulkan SDK)

```powershell
cmake --preset msvc-debug
cmake --build --preset msvc-debug
ctest --test-dir out/build/msvc-debug -C Debug --output-on-failure
.\out\build\msvc-debug\apps\viewer\Debug\peelf_viewer.exe
```

#### Relocatable Installation & Portable `CPack` Archives

`cmake --install` stages a relocatable runtime tree (`INSTALL_RPATH` configured with `$ORIGIN` on Linux; `peelf_gui.dll` and `resources/` beside `peelf_viewer.exe` on Windows), and `cpack` packages single-archive distributions (`TGZ` on Linux/macOS, `ZIP` on Windows):

```bash
# Linux / WSL2 Release install + portable .tar.gz archive
cmake --install out/build/clang18-release --prefix /opt/peelf-explorer
/opt/peelf-explorer/bin/peelf_viewer --version
cpack --config out/build/clang18-release/CPackConfig.cmake -B dist
```

```powershell
# Windows x64 Release install + portable .zip archive
cmake --build --preset msvc-release
cmake --install out/build/msvc-debug --config Release --prefix C:\Tools\peelf-explorer
C:\Tools\peelf-explorer\bin\peelf_viewer.exe --version
cpack --config out/build/msvc-debug/CPackConfig.cmake -C Release -B dist
```

Tagged `v*` release workflows automatically build, smoke-test, checksum (`SHA256SUMS.txt`), and publish `peelf-explorer-<ver>-linux-x86_64.tar.gz` and `peelf-explorer-<ver>-windows-x64.zip` via [`.github/workflows/release.yml`](../.github/workflows/release.yml).

#### Launch Interactive GUI or Headless CLI

```bash
# Interactive Vulkan GUI (loads libpeelf_gui.so / peelf_gui.dll dynamically)
./out/build/clang18-debug/apps/viewer/peelf_viewer
./out/build/clang18-debug/apps/viewer/peelf_viewer /bin/ls

# Vulkan-free Headless CLI (never loads peelf_gui or touches GPU drivers)
./out/build/clang18-debug/apps/viewer/peelf_viewer --headless /bin/ls
./out/build/clang18-debug/apps/viewer/peelf_viewer --help
```

### 1.3 External Tool Setup (Optional Providers)

The GUI needs its graphics dependencies and bundled resources. Static inspection and the built-in pseudo-C decompiler do not require an external analysis program. Assembly provider availability depends on build configuration. Optional tools add these capabilities:

1. **Ghidra — Decompilation**:
   - Unpack a Ghidra installation and install the JDK required by that release.
   - In **Decompiler > Backend settings**, enter the Ghidra root folder and Java executable, then click **Save settings**. `GHIDRA_INSTALL_DIR` and `JAVA_HOME` supply discovery defaults. Settings persist in `decompiler.ini` beside the viewer executable.
   - The first request analyzes the binary; later requests can reuse the Ghidra workspace. Set the timeout in **Backend settings**, use **Cancel** to stop a request, **Re-analyze** to refresh the current function, or **Clear Cache** to remove cached results and workspaces.
   - Cache roots are `$PEELF_CACHE_DIR/ghidra`, otherwise `$XDG_CACHE_HOME/peelf_viewer/ghidra` on Linux or `%LOCALAPPDATA%\peelf_viewer\ghidra` on Windows, with temporary-directory fallbacks. Linux defaults avoid `/mnt/c`.
2. **LLVM Machine Code Playground (`llvm-mc`) — Non-x86 Assembly Patching**:
   - `AsmTK`, when enabled in the build, assembles `x86` and `x86_64` in-process.
   - Installing `llvm` (`sudo apt install llvm-18` or LLVM for Windows on `PATH` so `llvm-mc` / `llvm-mc-18` is discoverable) enables interactive assembly patching across `ARM`, `Thumb-2`, `ARM64`, `RISC-V 32/64`, `MIPS 32/64`, and `PowerPC 32/64`.
3. **Graphviz (`dot`) — Graph Layout**:
   - Interactive `Flow Graph` cards render natively in ImGui. Installing `graphviz` (`dot` on `PATH`) additionally enables Graphviz coordinate layout. The current graph toolbar does not expose image export.
4. **Symbol Discovery Paths, Cross-Platform PDB, `.dSYM` & `debuginfod`**:
   - **Cross-Platform PDB (`peelf/symbols/pdb/pdb.hpp` + Optional Windows DIA)**: Built-in MSF 7.00 & CodeView parsing loads `.pdb` public/module symbols, C13 source file:line mappings, and TPI structs/unions/enums/bitfields natively on **both Linux and Windows** without external SDKs; use `--pdb-provider dia` to request the Windows DIA reader explicitly. `.pdb` files from a local symbol cache or beside the program can also be selected via **File > Open Debug Symbols...**.
   - **Linux Split Debug**: The DWARF loader looks beside the program for the files named by `.gnu_debuglink` and `.note.gnu.build-id`. To fetch files that are not there from Microsoft or a Linux distribution, see [Downloading debug symbols](#downloading-debug-symbols).
   - **macOS / Apple `.dSYM` Bundles**: Embedded `__DWARF,__debug_*` sections and companion `<binary>.dSYM/Contents/Resources/DWARF/<name>` bundles (matching thin or Universal slices via 16-byte `LC_UUID`) are discovered automatically, or you can pass either a `.dSYM` bundle directory or inner DWARF file to **File > Open Debug Symbols...**.

---

## 2. Workspace, navigation, and projects

```mermaid
flowchart LR
    open["File > Open / Recent / CLI"] --> model["BinaryModel + IBinaryImage"]
    proj["File > Open Analysis Project<br/>(.peproj v2 + SHA-256 check)"] --> model
    model --> nav["ViewerSelection + NavigationRequestQueue"]
    nav --> hex["Hex View<br/>(Synced Offsets & Patches)"]
    nav --> dis["Disassembly & Flow Graph"]
    nav --> str["Structure & Details"]
    bmk["Bookmarks (Ctrl+B) &<br/>Comments / Renames"] --> save["Atomic .peproj v2 Save +<br/>Off-/mnt/c Recovery Journal"]
```

### 2.1 Opening Files, Universal Mach-O Slices & Navigating the Workspace

- **Open a Binary**: Press **`Ctrl+O`** (**File > Open...**), pick an entry under **File > Recent Binaries**, or pass a file path on the command line (PE, ELF, or thin/Universal Mach-O).
- **Universal Mach-O Slice Selector**: When a multi-architecture Universal (`FAT_MAGIC` / `FAT_CIGAM_64`) Mach-O container is loaded, use the top **Universal Slice** combo (e.g. `arm64`, `arm64e`, `x86_64`) to switch active slices safely between frames; all container-absolute file offsets, load commands, exports tries, chained fixups, security findings, and patches rebind to the chosen slice.
- **Workspaces**: Use **View > Workspaces** to select *Static Reverse Engineering*, *Live Process / VMMap*, *Debugger*, *Binary Diff*, or *Minimal*. **Reset Current Workspace Layout** restores the selected preset. Drag panel tabs to rearrange or dock them; reopen hidden panels through **View**.
- **Universal Capability-Aware Entity Context Menus**: Right-click any row or address across **File Info**, **Sections**, **Imports**, **Exports**, **Functions & Names**, **Disassembly**, **Memory Map**, or **Security Audit** to invoke:
  - **Copy**: `Copy Virtual Address`, `Copy File Offset`, `Copy Label`, or `Copy JSON Summary` (deterministic RFC 8259 snippet with provenance).
  - **Navigate & Act**: `Follow in Hex`, `Follow in Disassembly`, `Follow in Decompiler`, `Follow in Structure View`, `Add Bookmark`, or `Toggle Software Breakpoint` (unavailable actions remain visible-disabled with explicit `TargetCapabilityMatrix` explanations rather than failing silently).
- **`Target Capabilities` & `Observed<T>` Provenance**: Open **View > Target Capabilities** to inspect the target's `TargetProfile`, `ProviderFacts`, `BackingImageIdentity` verification, and per-domain `SupportState` (`SupportedValidated`, `SupportedExperimental`, `Partial`, `Unsupported` — defaulting strictly to `Unsupported` without validation evidence). Capture stamps and provenance distinguish file declarations from runtime observations, partial captures, and unavailable information. Read the explanation beside unsupported or partial capabilities.
- **`Executable & Settings` Static & Runtime Overview**: Open **View > Executable Settings** to inspect declared static metadata side-by-side with observed runtime state:
  - **PE**: Bounded `RT_MANIFEST` XML (requested execution level, DPI awareness, Windows compatibility GUIDs), `RT_VERSION` (`VS_FIXEDFILEINFO` + multi-locale `StringFileInfo`), and CLR `.NET` `BSJB` metadata summary.
  - **ELF**: `PT_INTERP`, `.note.ABI-tag`, `.note.gnu.build-id`, `DT_SONAME`/`DT_RPATH`/`DT_RUNPATH`, and `DT_FLAGS`/`DF_1_*`.
  - **Mach-O**: File type, `LC_BUILD_VERSION` / `LC_VERSION_MIN_*` platform & SDK versions, `LC_MAIN` / `LC_UNIXTHREAD` entry point, `LC_ID_DYLIB` / `LC_RPATH`, `LC_UUID`, and `LC_CODE_SIGNATURE` flags/entitlements summary.
  - **Observed Runtime Settings**: Live command line, working directory, security posture, and environment variables (**sensitive secret values are redacted by default** unless explicitly revealed).
- **Structure Tree, Omni-Search Command Palette (`Ctrl+K`) & Symbolic Go-To (`Ctrl+G`)**:
  - The left **Structure** panel presents a unified hierarchy (`File/Image -> Headers -> Sections -> Segments -> Imports -> Exports -> Symbols -> Relocations / Notes / Dynamic / Debug`).
  - Press **`Ctrl+K`** or **`Ctrl+Shift+P`** to open the **Omni-Search Command Palette** and fuzzy-search across functions/symbols (`@`), commands/panels/workspace presets (`>`), strings (`#`), Go-To expressions (`:`), or types & security rules (`?`).
  - Press **`Ctrl+G`** (**Navigate > Go to Address / Expression...**) or use the top Jump bar to evaluate symbolic expressions such as `0x140001000`, `rva:0x1000`, `off:0x400`, `main + 0x24`, `.text + 0x100`, `$entry`, `$here`, or live/dump register names (`rip`, `rsp + 0x18`).

### 2.2 Keyboard Shortcuts & Menu Reference

| Shortcut | Menu Path / Context | Action |
|---|---|---|
| **`Ctrl+O`** | `File > Open...` | Open a static PE, ELF, or Mach-O binary |
| Menu command | `File > Attach to Process...` | Open the read-only attach dialog. The menu advertises `Ctrl+P`, but this revision does not register that keyboard shortcut. |
| **`Ctrl+Shift+S`** | `File > Save Patched As...` | Write staged patches to a new binary file (never overwrites original) |
| **`Ctrl+K`** / **`Ctrl+Shift+P`** | `Navigate > Command Palette / Omni-Search...` | Open fuzzy Omni-Search across functions, symbols, strings, types, bookmarks, panels, presets, and commands |
| **`Ctrl+G`** | `Navigate > Go to Address / Expression...` | Evaluate a VA, `rva:...`, `off:...`, `sym + offset`, `.section + offset`, `$entry`, or register expression |
| **`Ctrl+F5`** | `File > Refresh Process Memory Map` | Re-enumerate live process regions and modules |
| **`Alt+Left`** / **`Backspace`** | `Navigate > Back` | Navigate backward in address selection history |
| **`Alt+Right`** / **`Shift+Backspace`** | `Navigate > Forward` | Navigate forward in address selection history |
| **`Ctrl+B`** | `Navigate > Bookmark selection` | Toggle a named bookmark at the active VA / file offset |
| **`X`** | `Navigate > References & Notes` | Focus incoming/outgoing cross-references and inline notes for current VA |
| **`N`** *(in Disasm / Decompiler)* | `Disassembly` / `Decompiler` | Rename the selected function or local/parameter variable (`DecompilerOverrideStore` / `annotations_`) |
| **`Y`** *(in Decompiler)* | `Decompiler` | Set C type on a local/parameter variable or override the function return type / C prototype |
| **`F5`** *(outside a debug session)* | `Navigate > Decompile selection` | Decompile the function containing the current selection |
| **`F5`** *(debugger paused)* | `Inspect > Continue` | Resume execution in an active opt-in `IDebugSession` |
| **`F9`** | `Inspect > Toggle Breakpoint at Selection` | Set or remove a software breakpoint at the selected VA |
| **`F10`** | `Inspect > Step Over` | Step over the current instruction in an active `IDebugSession` |
| **`F11`** | `Inspect > Step Into` | Step into a single instruction in an active `IDebugSession` |
| **`Shift+F11`** | `Inspect > Step Out` | Execute until the current frame returns (`IDebugSession`) |
| **`Space`** *(in Disasm / Graph)* | `Analyze > Call graph` / `Disassembly` | Toggle focus between linear **Disassembly** and **Flow Graph** |
| **`Enter`** *(in Disasm / Graph)* | Canvas / Table | Follow the direct branch or call target of the selected instruction |
| **`Alt+F4`** | `File > Exit` | Close PE / ELF Explorer (note: `Esc` closes popups only and never exits) |

### 2.3 Bookmarks (`Ctrl+B`), Annotations & `.peproj` v2 Analysis Sessions

1. **Bookmarks & Notes**:
   - Press **`Ctrl+B`** (or click **Bookmark** next to the Jump bar) to bookmark any VA. View, rename, filter, or delete bookmarks in **References & Notes** (`X`).
   - Rename functions/labels in the **References & Notes** name field and attach inline comments; renamed symbols propagate immediately into **Disassembly**, **Flow Graph**, **Strings**, and **Decompiler**.
2. **Saving & Reopening `.peproj` v2 Projects**:
   - Choose **File > Save Analysis Project...** to write a `.peproj` v2 text session (headed `PEELF_PROJECT 2`, not JSON) containing:
     - Cryptographic target identity: **`source_sha256`** (64-hex SHA-256) + **`source_size`**,
     - Both `source` and **`relative_source`** (relative to the `.peproj` directory so projects can be moved across machines or git checkouts),
     - User symbol renames, comments, bookmarks, custom C `struct`/`union`/`enum`/`#pragma pack` definitions, per-function **Decompiler** variable/parameter renames & C-type/prototype overrides (`DECOMPILER_OVERRIDES 1`), pinned **Structure View** bindings, and staged patch intervals.
   - Atomic persistence writes `<name>.peproj.tmp` and renames it atomically to avoid replacing the saved project with a partially written file.
3. **Moved or Changed Binaries**:
   - Projects record both absolute and relative source paths plus the original size and SHA-256. If the source cannot be found or its identity differs, **Relocate or Verify Project Binary** displays the problem.
   - Enter the binary path and choose **Open with Specified Path**. For a changed binary, **Load Annotations & Bookmarks Anyway** allows recovery of metadata; compatible saved patches may be restored, while incompatible patches are skipped with a Log diagnostic. Addresses may no longer describe the same code after a rebuild.
4. **Crash Recovery**:
   - Dirty sessions periodically write a recovery journal. When a newer journal is found, use **Restore Autosave** or **Discard Autosave** in the recovery banner. Save the project after restoring.
   - Recovery uses `$PEELF_CACHE_DIR/recovery`, otherwise `$XDG_CACHE_HOME/peelf_viewer/recovery` on Linux or `%LOCALAPPDATA%\peelf_viewer\recovery` on Windows, with temporary-directory fallbacks. Linux ignores `/mnt/c` cache overrides.

Projects also preserve navigation history, ARM/Thumb mode, debug-symbol paths, and workspace layout. A project references its source binary; keep both when transferring an analysis. Saving a project does not export a patched executable.

### 2.4 Panel directory

All 41 workspace panels are listed below (`kWorkspaceLayoutSchemaVersion = 14`). Open them through **View** or `Ctrl+K`; **Navigate > Symbols** opens **Functions & Names**, and **Navigate > Structure** opens the tree rather than the typed **Structure View**.

| Panel | What to use it for |
|---|---|
| File Info | File identity, image properties and flags, or process/dump summary and session controls. |
| Structure | Browse headers, sections, segments, imports, exports, symbols, and other format-specific records. Select a node to inspect it. |
| Details | Read the selected object's location, fields, and available symbol/debug information. |
| Sections | Compare section addresses, file ranges, sizes, permissions, and entropy; select a section to inspect its bytes. |
| Hex View | Inspect bytes and ASCII, select ranges, copy hex, and stage static edits. |
| Entropy & Digram | GPU/CPU 2D Hilbert/linear byte-entropy map and $256 \times 256$ Cantor-dust adjacent-byte digram plot with diff/patch/string overlays. |
| Disassembly | Follow decoded instructions and targets; select ARM **Thumb mode** when needed. |
| Flow Graph | Explore function control flow, call fan-out, or interactive **`GPU Galaxy`** whole-binary/CFG Barnes-Hut force layouts. |
| Functions | Filter functions by name/address and origin, then navigate to their code. |
| Functions & Names | Search symbols and names; use **Functions only** and demangling filters. |
| Imports | Filter by library or symbol and inspect imported addresses, ordinals, and delay-load entries. |
| Exports | Filter names or forwarders and navigate to exported code/data. |
| PE Headers | Inspect PE-specific DOS, file, and optional-header fields. |
| PE Imports | Inspect PE import descriptors and their entries. |
| PE Exports | Inspect the PE export directory and filter its entries. |
| .NET / CLR | Inspect ECMA-335 `BSJB` metadata, `Assembly`/`AssemblyRef` identities, `TypeDef`/`MethodDef`/`Field` signatures, Tiny/Fat CIL bytecode & EH clauses, `ImplMap` P/Invoke imports, and `#US` user strings. |
| Classes & VTables | Recover C++ MSVC (`vftable` / `CompleteObjectLocator`) and Itanium (`__type_info` / `_ZTV`) class hierarchies, base-class subobject offsets, and virtual method tables with one-click jumps to **Disassembly**, **Decompiler**, **Hex View**, and **Structure View**. |
| References & Notes | Follow incoming/outgoing references; edit names, comments, and categorized bookmarks. |
| Strings | Filter extracted text by encoding, region, length, and reference count. |
| Data Structures | Search recovered structures, members, and types; **Apply** a layout or browse **Data symbols**. |
| Structure View | Decode built-in, PDB/DWARF, or custom C `struct`/`union`/`enum` layouts at an address, follow pointers, and pin bindings. |
| Signatures & Crypto | Inspect PE `Rich` header toolchains, static/live cryptographic & packer constant detections, and custom YARA-lite rule scans. |
| Dependencies | Resolve libraries and symbol bindings, adjust search paths, and review missing dependencies. |
| Executable Settings | Compare declared metadata with observed environment/runtime state and snapshot differences. |
| Target Capabilities | Inspect support states, provider explanations, target identity, and capture provenance. |
| Patch Set | Preview and stage hex/assembly edits; revert changes and import/export patch bundles. |
| Shellcode | Convert byte text or assembly to bytes and stage the result at a selection. |
| Scripting | Run sandboxed Lua analysis or explicitly permitted transactions. |
| Binary Diff | Compare files or live module memory against disk and inspect matched functions and changed bytes. |
| Memory Map | Browse process regions/modules, memory usage charts, protection flags, and address ranges. |
| Memory Heatmap | GPU/CPU 2D Hilbert or linear live RAM residency, soft-dirty page delta watcher, and RWX/allocator tile map. |
| Process Internals | Inspect handles/file descriptors, sockets, and security state. |
| Threads & Stack | Select threads, inspect stack bytes/call frames/registers, and refresh context. |
| Thread Locals | Inspect TLS metadata, variables, and available thread-specific slots. |
| Memory Search | Search bytes, numeric values, and text in a file or selected process scope. |
| PEB / TEB & Flags | Run the security audit and inspect header flags, process blocks, and thread blocks. |
| Handlers | Filter recovered handlers and inspect available Linux signal dispositions. |
| Execution Timeline | Tracy-style GPU-instanced thread swimlanes, live thread state/IP monitor, and snapshot/debug event stream. |
| System Monitor | Watch the machine and its processes, a recording or a remote stream. See [10.7](#107-system-monitor). |
| Autostart | See what this machine starts by itself and open the programs. See [10.7](#107-system-monitor). |
| Debugger | Control an opt-in session, breakpoints/watchpoints, registers, stack, and debug events. |
| Decompiler | Select a backend, configure it, and inspect address-linked output. |
| Log | Read timestamped load, analysis, backend, and error diagnostics. |

PE-specific panels require a PE image. Runtime panels depend on a process or captured dump and may have partial data. The **Log** is the first place to look when an action fails.

### 2.5 Appearance and help

Use **View > Interface scale** to change interface size. Edit `resources/theme.ini` beside the executable and choose **View > Reload theme** to apply colors and spacing; missing or invalid values fall back to defaults. **View > Reset Layout** restores docking. **Help > About PE/ELF Explorer** shows application information.

---

## 3. Symbols and debug information

### 3.1 Multi-Language Symbol Demangling

Toggle **View > Demangle symbols** (enabled by default) to decode mangled compiler symbols across **Symbols**, **Functions & Names**, **Imports**, **Exports**, **Disassembly**, **Flow Graph**, **Threads & Stack**, and **Decompiler**:

- **Itanium C++ ABI** (`_Z...`) — GCC / Clang Linux, MinGW, and embedded toolchains
- **Rust v0 (`_R...`) & Legacy Rust (`_ZN...17h<hex>E`)** — Clean crate/module/trait paths without trailing hash noise
- **MSVC C++ (`?...`)** — Visual C++ decorated functions, constructors/destructors, templates, and vtables

### 3.2 Cross-Platform CodeView / PDB (`peelf/symbols/pdb/pdb.hpp`) & RSDS GUID+Age Verification

1. When opening a PE executable or DLL containing an `IMAGE_DEBUG_DIRECTORY` (`IMAGE_DEBUG_TYPE_CODEVIEW` `RSDS` record), PE / ELF Explorer extracts the embedded **PDB GUID**, **Age**, and `.pdb` path.
2. Sibling and configured paths are checked automatically, or you can load an explicit `.pdb` via **File > Open Debug Symbols...**.
3. **PDB Identity Verification & Clean-Room Cross-Platform Parsing (`WU-34`)**: Before merging symbols, the built-in MSF 7.00 & CodeView parser (`peelf/symbols/pdb/pdb.hpp`) decodes the superblock, PDB Info Stream (Stream 1), and DBI Stream (Stream 3) to verify that the **GUID and Age match** the binary's `RSDS` record (rejecting mismatched or corrupt `.pdb` files with an explicit diagnostic), and natively extracts GSI/PSI public symbols (`S_PUB32`), module procedure symbols (`S_GPROC32`/`S_LPROC32`), C13 `DEBUG_S_LINES` source file:line tables, and TPI Stream 2 `LF_STRUCTURE`/`LF_CLASS`/`LF_UNION`/`LF_ENUM`/`LF_BITFIELD` layouts on **both Linux and Windows** without external SDKs.
4. The portable PDB reader is the default on both platforms. A Windows build configured for DIA accepts `--pdb-provider dia`. An unavailable provider is reported as an error. The provider does not choose the PDB file.

### 3.3 Cross-Platform ELF, MinGW & Mach-O DWARF v2–v5 + `.debug` / `.dSYM` Sidecars

On Windows and Linux hosts without external libraries, the built-in DWARF v2–v5 reader (`peelf/symbols/dwarf/dwarf.hpp`) parses both ELF/MinGW `.debug_*` sections and Mach-O `__DWARF,__debug_*` sections (including 16-character truncated `__DWARF,__debug_str_offs`):

- `.debug_info`, `.debug_abbrev`, `.debug_str`, `.debug_line_str`, `.debug_str_offsets` / `__debug_str_offs` (`DW_FORM_strx*`), `.debug_addr` (`DW_FORM_addrx*`), `.debug_line` (source file + line numbers), `.debug_ranges`, and DWARF v5 `.debug_rnglists` (`DW_RLE_*`).
- Recovering function boundaries (`DW_TAG_subprogram`), variables, formal parameters, source file:line mappings, and composite `DW_TAG_structure_type` / `DW_TAG_union_type` layouts.
- **Automatic Split-Debug & `.dSYM` Bundle Discovery (`WU-05`, `WU-39`)**:
  - `.gnu_debuglink` — looks beside the program and in its `.debug` folder and verifies the **CRC32** checksum.
  - `.note.gnu.build-id` — looks for `<build ID>.debug` in the same places. `--symbol-root` adds folders. The viewer does not search `/usr/lib/debug` by itself.
  - Sections compressed with zlib or zstd are expanded. Types that `dwz` moved to a shared file are read when that file is in the same folder or cache.
  - **macOS `.dSYM` Bundles (`LC_UUID`)** — searches `<binary>.dSYM/Contents/Resources/DWARF/<name>` and sibling `.dSYM` bundles, selects the matching architecture slice on Universal `.dSYM` companions, and enforces 16-byte **`LC_UUID`** identity verification (you can also pass either a `.dSYM` bundle directory or inner DWARF file to **File > Open Debug Symbols...**).

### 3.4 `.NET / CLR` ECMA-335 Metadata & CIL Bytecode Inspector (`WU-47`)

When a PE binary contains Data Directory 14 (`IMAGE_COR20_HEADER` + ECMA-335 `BSJB` metadata root), open **View > .NET / CLR** (or run `peelf_viewer --headless <assembly.exe> --clr`):

- **Streams & Assembly Identity**: Displays CLR runtime version, `COMIMAGE_FLAGS_*` (`ILONLY`, `32BITREQUIRED`, `32BITPREFERRED`, `STRONGNAMESIGNED`, `NATIVE_ENTRYPOINT`), `BSJB` metadata streams (`#~`/`#-`, `#Strings`, `#US`, `#GUID`, `#Blob`), `Assembly` identity, and `AssemblyRef` versioned dependencies.
- **Types, Methods, P/Invoke & `#US` Literals**: Browse `TypeDef` / `MethodDef` / `Field` tables with decoded `#Blob` signatures, `ImplMap` unmanaged P/Invoke DLL/symbol bindings, and UTF-16 `#US` user strings; click any RVA-backed method to inspect its Tiny or Fat header (`max_stack`, local-var token, EH clauses) and full **CIL bytecode disassembly** (single-byte + `0xFE` two-byte opcodes, resolved metadata tokens, and `switch` branch targets) synchronized with **Hex View**.

### 3.5 C++ RTTI & Virtual Method Table (`vftable` / `_ZTV`) Inspector (`WU-49`)

Open **View > Classes & VTables** (or **Navigate > Classes & VTables**, or run `peelf_viewer --headless <binary> --rtti`) to inspect recovered C++ polymorphic types across stripped and symbol-backed binaries:

- **MSVC & Itanium C++ ABI Recovery**: Recovers PE32 (`signature == 0`) & PE32+ x64/ARM64 (`signature == 1`, `pSelf`-validated) `_RTTICompleteObjectLocator` / `_RTTITypeDescriptor` / `_RTTIClassHierarchyDescriptor` chains and ELF/Mach-O 32/64 LE/BE `__class_type_info`, `__si_class_type_info`, and `__vmi_class_type_info` hierarchies (plus `-fno-rtti` `_ZTV` orphan vtables).
- **Subobject VTables, `SymbolIndex` & `Structure View` Synthesis**: Distinguishes single, multiple, virtual, and diamond/VMI inheritance, lists base-class byte/vbase offsets (`mdisp`, `pdisp`, `vdisp`), tags pure-virtual slots (`_purecall` / `__cxa_pure_virtual`), registers unnamed virtual methods into `SymbolIndex`, and synthesizes `<Class>::vftable` `DataTypeRecord` structs usable directly in **Structure View** and **Decompiler** `Y` type overrides.

---

## 4. References, notes, and strings

### 4.1 Resumable Background Cross-Reference Scanner

Cross-reference scanning runs in the background and reports its coverage:

- The scanner indexes executable sections and regions in the background. Choose **To selection** for incoming references, **From selection** for outgoing references, or **All**; filter by text or confidence. Incomplete coverage means references may still be undiscovered.
- Open **References & Notes** (**Navigate > References & Notes** or press **`X`** on any instruction, symbol, or data item) to monitor scan progress (`Scanned X / Y MiB (Z%)`), **Pause**, **Resume**, **Refresh references**, or **Scan Full Binary**.
- Each xref displays its source VA, target VA, resolved symbol/section + offset, reference kind (`Call`, `ConditionalJump`, `UnconditionalJump`, `DataRead`, `DataWrite`, `AddressLoad`), **Confidence** (`Direct`, `IndirectTable`, `IndirectPointerSlot`, `HeuristicConstant`), and **Evidence** tag.

### 4.2 Multi-Arch Indirect-Branch & Switch Jump-Table Recovery

Beyond direct PC-relative calls and branches, `ReferenceIndex` recovers indirect control-flow targets and wires them directly into **References & Notes** and **Flow Graph**:

- **x86 / x86_64**: RIP-relative and PIC base+i32 offset switch jump tables (`lea rdx, [rip+tbl]; movsxd rax, [rdx+rcx*4]; add rax, rdx; jmp rax`), absolute pointer jump tables, and IAT / GOT indirect `call [rip+disp]` / `jmp [rip+disp]` slots.
- **ARM32 / Thumb-2**: `tbb [pc, rn]` and `tbh [pc, rn, lsl #1]` byte/halfword branch tables.
- **ARM64 (`AArch64`)**: `adr`/`adrp` + `ldrb`/`ldrh`/`ldrsw` + `add` + `br` PC-relative switch tables and GOT page loads.

### 4.3 Xref-Linked `Strings` Browser

Open **Strings** (**Navigate > Strings** or **View > Strings**) to inspect literals extracted across `.rodata`, `.rdata`, `.data`, or live readable regions:

- **Encodings**: Automatic classification of `ASCII`, `UTF-8` multi-byte sequences, `UTF-16LE` (Windows wide strings), and `UTF-16BE` (big-endian targets).
- **Filtering & Sorting**: Filter by substring, VA, encoding dropdown (`All Encodings`, `ASCII`, `UTF-8`, `UTF-16LE`, `UTF-16BE`), or containing section/region; sort by `Address`, `Section`, `Encoding`, `Length`, **`XRefs` count**, or `String` text.
- **One-Click Xref Triage**: Sort descending by **`XRefs`** to spot heavily referenced error messages, registry keys, URLs, or format strings; click a row to jump **Hex View** to the string and inspect discovered referencing functions in **References & Notes**.

Use **Min len** to control the minimum string length and **Referenced only (xrefs > 0)** to hide strings without discovered references. **All live regions** broadens a live scan beyond the active module.

---

## 5. Disassembly, graphs, and decompilation

```mermaid
flowchart LR
    sel["Select Function / Press F5"] --> cfg["FunctionIndex + Capstone CFG"]
    cfg --> canvas["Interactive Flow Graph Canvas<br/>(Pan / Zoom / Drag / Follow Branch)"]
    sel --> cache{"DecompileCache Hit?"}
    cache -->|Yes| ui["Decompile Panel<br/>(Line <-> VA Sync)"]
    cache -->|No| ghidra["Ghidra Persistent Workspace<br/>(analyzeHeadless + PeelfDecompile)"]
    sel -->|Choose built-in provider| pseudo["Structured Pseudo-C"]
    cache -->|Bundled engine chosen| engine["Ghidra engine<br/>(helper program, one function)"]
    engine --> ui
    ghidra --> ui
    pseudo --> ui
```

### 5.1 Virtualized Linear Disassembly, Branch-Arc Gutter & Patched-Hex UX

In **Hex View**, `ImGuiListClipper` displays visible rows from `ByteLease` and `PagedBinaryImage` without loading whole-file UI tables. Toggle the left address gutter between **File Offset**, **RVA**, and **VA**, click a byte and Shift-click another to select a contiguous range, or press **`Ctrl+G`** to jump to a symbolic expression. When a selection targets unmapped or zero-filled `.bss` space without readable bytes, **Hex View** displays an explicit **`(Hex Not Available)`** state rather than stale bytes.

On a static file, enter replacement hex and choose **Apply bytes**, or double-click a byte to open the quick-patch popup and choose **Stage Patch**. Staged patch bytes are highlighted with distinct tinting and hover tooltips showing **original vs. patched** hex values; unreadable live-process bytes show `??`.

In **Disassembly** (`WU-35`), switch **Scope** between **Whole Binary**, **Active Section**, and **Active Function** to scroll seamlessly across lazy-decoded 4 KiB code chunks. A multi-lane **branch-arc gutter** draws intra-function forward/backward jumps with directional arrowheads, function header banners surface demangled signatures, `[file:line]` debug rows, incoming xrefs, and user comments, and patched instructions display inline `[PATCHED]` indicators. Use Up/Down to step instructions, `Enter` or double-click to follow a branch/call target, and `Space` to switch between **Flow Graph** and **Disassembly**. For ARM32 code, **Thumb mode** changes instruction decoding and persists in `.peproj` v2.

![Disassembly and linked hex view](screenshots/disassembly-hex.png)

### 5.2 2D Byte-Entropy & Cantor-Dust Minimap (`Entropy & Digram`)

Open **Entropy & Digram** (**View > Entropy & Digram**) to triage packed, compressed, encrypted, machine-code, ASCII/UTF-16 string, and zero-padded regions across an entire image or selected section without scrolling megabytes of hex:

1. **Spatial 2D Byte Map (`Hilbert` vs. `Linear`)**:
   - Unfolds contiguous file or live-module bytes along a locality-preserving **2D Hilbert curve** (keeping adjacent bytes spatially clustered) or **Linear** row-major strips.
   - Switch **Color Mode** between **Shannon Entropy** ($0.0\text{–}8.0$ bits/byte), **Byte Class** (nulls, printable ASCII, low control bytes, high bytes), and **Chi-Square Randomness** (distinguishing compressed/encrypted payloads from high-entropy native code).
   - Toggle **Overlays** to highlight staged patches, extracted strings, cross-reference targets, and active **Binary Diff** modified/added ranges directly on the map.
2. **$256 \times 256$ Adjacent-Byte Digram ("Cantor Dust")**:
   - Plots log-normalized transition density $(b_i, b_{i+1})$ across the active byte window (`Whole Binary`, `Selected Section`, or `Hex Viewport`), instantly revealing x86/ARM opcode lattices, UTF-16 alternating zero lanes, ASCII text squares, or uniform cryptographic noise.
3. **Interactive Navigation**:
   - Scroll the mouse wheel to zoom around the cursor, middle-drag (or background-drag) to pan, hover any tile to inspect exact offset/VA, section name, entropy, and byte-class breakdown, and left-click to jump **Hex View** and **Disassembly** directly to that block. When Vulkan compute is unavailable, rendering falls back automatically to the deterministic CPU rasterizer.

### 5.3 Interactive `Flow Graph` — Graphviz CFG/Calls & `GPU Galaxy`

Open **Flow Graph** (**Analyze > Call graph** or press **`Space`** inside **Disassembly**):

1. **Hierarchical Graphviz Modes (`Control flow` & `Calls`)**:
   - Choose **Calls** to inspect entry/export call relationships (including resolved PE CRT->`main`/`WinMain`, PDB symbols, and ELF `_start -> __libc_start_main -> main` + GOT/PLT targets) or **Control flow** to view basic blocks, fallthroughs, true/false conditional edges, and recovered switch jump-table edges.
   - If Graphviz `dot` is not installed or times out on a large function, click the **Switch to GPU Galaxy** button in the banner to render immediately on the built-in GPU force-layout engine without external tools.
2. **Whole-Binary & CFG `GPU Galaxy` Force Layout**:
   - Select the **`GPU Galaxy`** radio button to explore $10,000+$ functions and $50,000+$ call/tail-jump edges smoothly via an $O(N \log N + E)$ Barnes-Hut quadtree solver (`BarnesHutGalaxyLayout`) and Vulkan instanced SDF edge/node pipelines:
     - **Scope**: Switch between **Whole-Binary Call Galaxy**, **Active Function CFG**, and **Active Symbol Fanout**.
     - **Color By**: Overlay **Origin / Section**, **Entry Reachability** (`EntryPoint`, `ReachableFromEntry`, `UnreachableInternal`, `ExternalImport`), **Security Findings** (`SecurityAudit` rule severity per function), **Binary Diff** (`Unchanged`, `Relocated`, `Modified`, `Added`, `Removed`), or **Call Degree Heat**.
     - **Progressive Layout Controls**: Toggle **Play / Pause Layout**, click **Reheat** to re-anneal node positions, or **Fit** to frame the graph.
     - **Spotlight & Shortest Call Path**: Selecting a node highlights its **1-hop callers & callees** while dimming unrelated clusters; click **Trace Entry -> Selected** to run a directed BFS and highlight the exact shortest call chain from an entry point to the selected function.
3. **Canvas & Node Interaction**:
   - **Mouse Wheel**: Cursor-anchored `ViewportCamera2D` zoom (`Fit` and `100%` buttons in toolbar).
   - **Left-Drag on Background / Middle-Drag**: Pan across the canvas.
   - **Left-Drag on a Node**: Pin and reposition a node interactively (`GPU Galaxy` keeps pinned nodes anchored while neighboring clusters relax around them; Graphviz mode reroutes splines live).
   - **Search, Double-Click & Context Menu**: Filter functions via **Find node**, hover for a rich tooltip (demangled name, VA, size, in/out degree, reachability, security/diff badges), **double-click** a node to jump **Disassembly** / **Hex View** / **Decompiler**, or **right-click** any node to open the universal `InspectableEntity` context menu.

> **Headless CLI Export**: Static `entry`, symbol `fanout`, and intra-procedural `cfg` graphs can also be exported without a GPU or display server via `peelf_viewer --headless <binary> --graph <entry|fanout|cfg>` in `dot`, `svg`, `png`, or `json` formats (see [Section 14](#14-headless-cli-and-automation)).

![Flow graph](screenshots/flow-graph.png)

### 5.4 Decompilation (`F5`) — Built-In Pseudo-C vs. Persistent Headless Ghidra

Select any function or instruction and press **`F5`** (**Navigate > Decompile selection**):

1. **Backend Selection**:
   - **Ghidra** is the primary external provider. Select **Structured Pseudo-C (built-in)** to work without an external decompiler. If a provider fails, inspect its diagnostic and use **Decompile with Structured Pseudo-C**.
   - Switch backends explicitly in the **Decompiler** toolbar dropdown (`Ghidra`, `Binary Ninja HLIL`, `Annotated assembly`, `Structured Pseudo-C (built-in)`, `RetDec CLI`, `Ghidra engine (bundled)`).
   - **Ghidra engine (bundled)** runs Ghidra's native decompiler from a small helper program, `peelf_ghidra_engine`, that ships beside the viewer. It needs neither Java nor a Ghidra installation. It analyzes only the selected function, so most results appear in well under a second. It supports x86, x86-64, ARM, ARM64, MIPS, PowerPC and little-endian RISC-V. If a function needs more than 60 seconds, or the engine cannot read it, the panel shows the built-in result and says why.
   - **Debug information improves every backend.** With a PDB or DWARF information loaded, the selected function shows its declared return type, parameters and local variables, and your own renames and types go on top. **Ghidra engine (bundled)** also uses the declarations of the functions that it calls, so calls show the right arguments, including those of functions like `printf` that take any number of them. This works for programs on disk, core files and Windows crash dumps. A dump never opens the files that it names, so load their symbols with **File > Open Debug Symbols...** when they are missing. The viewer leaves a declaration out when the compiler changed how the function is called, or when a structure is passed by value to the bundled engine.
   - A full **Ghidra** installation analyzes the whole program first. It can recover some types and parameters that the bundled engine cannot see from one function.
2. **Persistent Workspaces & `DecompileCache`**:
   - First-time Ghidra decompilation of a binary creates a keyed headless project in your local cache directory; decompiling additional functions in the same binary reuses the analyzed project (`-noanalysis`) and stores `(binary_revision, backend, function_va)` results in `DecompileCache` for reuse.
   - Staging or undoing a binary patch bumps `edit_revision`, automatically invalidating stale cached pseudo-C so re-pressing `F5` reflects patched instructions.
3. **Bidirectional Line <-> Disassembly Synchronization**:
   - Clicking a C statement in **Decompiler** highlights its originating instruction address in **Disassembly** and **Hex View**; clicking an instruction in **Disassembly** highlights the corresponding pseudo-C line(s).
   - Recovered parameter/struct types (`DataTypeRecord`) appear in the **Data Structures** drawer (**View > Data Structures**) and feed **Structure View**.
4. **Interactive Variable/Parameter Renaming (`N`) & C-Type / Prototype Overrides (`Y`, `WU-48`)**:
   - Select any line in **Decompiler** (including local declaration lines without an instruction VA) or right-click a row:
     - Press **`N`** (**Rename (N)** / **Rename Function / Variable...**) to rename any discovered stack variable (`stack_var_10`, `local_18`), register/parameter (`rcx`, `rdi`, `param_1`, `uVar1`), or the enclosing function itself. Identifier validation enforces clean C syntax (`[A-Za-z_][A-Za-z0-9_]*`, rejecting C keywords), and C-token-boundary-safe rewriting updates declarations and expressions across **Structured Pseudo-C**, **Ghidra**, **Binary Ninja HLIL**, and **RetDec** without touching string literals, hex constants, `struct` member fields, or `/* was <orig> */` provenance comments.
     - Press **`Y`** (**Set Type (Y)** / **Set C Type / Prototype...**) to assign a C type to a local/parameter variable or override the function's return type and custom parameter list, with clickable completion suggestions drawn from built-in C types (`const char*`, `size_t`, `uint32_t`, `void*`, ...) plus loaded PDB/DWARF and custom C `struct`/`union`/`enum` definitions.
   - Expand **`Local Variables & Overrides (k)`** inside **Decompiler** to review active overrides for the current function with 1-click **Edit**, **Type**, and **Reset** buttons. All overrides invalidate only the affected function's `DecompileCache` entry and persist inside `.peproj` v2 (`DECOMPILER_OVERRIDES 1`) and autosave crash-recovery journals.

---

Decompiler mappings are approximate: one statement can correspond to several disjoint instruction ranges, while braces and declarations may have no address. Recovered pseudo-C is an analysis aid, not the original source.

**RetDec CLI** requires a configured local executable. **Binary Ninja HLIL** requires a Python interpreter with the Binary Ninja API and a license that permits headless use. **Annotated assembly** produces an annotated listing rather than C.

![Ghidra decompiler](screenshots/ghidra-decompiler.png)

---

## 6. Structure View and data types

Open **Structure View** (**View > Structure View**) to overlay strongly typed layouts onto raw static file offsets or live process virtual addresses:

1. **Built-In Format & OS Runtime Schemas (`StructureCatalog`)**:
   - **PE Header**: `IMAGE_DOS_HEADER`, `IMAGE_NT_HEADERS32`, `IMAGE_NT_HEADERS64`, `IMAGE_SECTION_HEADER`
   - **Win32 Runtime**: `PEB32`, `PEB64`, `RTL_USER_PROCESS_PARAMETERS64`, `TEB64`
   - **ELF Header**: `Elf32_Ehdr`, `Elf64_Ehdr`, `Elf64_Phdr`, `Elf64_Shdr`
   - **Linux Runtime**: `r_debug64`, `link_map64`
2. **Interactive Custom C Type Definitions (`WU-37`) & Debug Types (`Debug / User` Category)**:
   - Click **`Define Custom C Types...`** in **Structure View** (or **Data Structures**) to write or paste standard C header declarations (`struct`, `union`, `enum`, `typedef`, nested structs, pointers, multi-dimensional arrays, C ABI bitfields `: width`, `#pragma pack(push, 1)` / `#pragma pack(pop)`, and `__attribute__((packed))`) with live `line:col` syntax diagnostics. Parsed custom C source persists directly inside `.peproj` v2 session files, and enum/bitfield members decode symbolically in **Structure View**.
   - C/C++ `struct`, `union`, and `enum` layouts from cross-platform `.pdb` (`peelf/symbols/pdb/pdb.hpp`), Windows DIA, ELF/MinGW/Mach-O DWARF v2–v5 (`.debug` / `.dSYM`), or Ghidra also populate the **`Debug / User`** schema group automatically.
   - Browse all discovered and user-defined layouts at any time via **View > Data Structures**.
3. **Address Mode, Endianness, Array Stride & Pointer Dereferencing**:
   - Choose **`Virtual Addr`** or **`File Offset`** on static files (live processes read **`Live VA`** directly through `read_memory_tolerant`, rendering unreadable guard pages cleanly without failing the rest of the struct).
   - Click **`Use Selection`** (or enable **`Sync`** to follow `ViewerSelection` live as you click in Hex/Disassembly).
   - Set **`Count`** (`1..64`) to decode contiguous arrays of structs (e.g., an array of `IMAGE_SECTION_HEADER` or `Elf64_Phdr` entries using each schema's exact byte stride), and override **`Endian`** (`Auto` / `Little` / `Big`) or **`Ptr`** (`Auto` / `32-bit` / `64-bit`) when inspecting cross-architecture blobs.
   - **Pointer Following**: Fields typed as pointers display a clickable target VA badge (`-> 0x... [preview]`). Left-click to jump to that VA, or right-click a pointer field and choose **`Dereference as <PointeeStruct>`** to re-anchor **Structure View** at the pointee address with its target type!
4. **Persisted Structure Bindings**:
   - Give an overlay an optional label and click **`Pin Binding`**. Pinned bindings appear in the **Pinned Structure Bindings** strip for one-click recall and are saved inside `.peproj` v2 session files.

---

## 7. Dependencies

### Sampling processes and replaying recordings

This is the frame-by-frame view of single samples. For a dashboard with history, see [System Monitor](#107-system-monitor).

Use **File → Process Samples**. Select **Live** for a one-second subscription. To review an existing file, enter its path and choose **Open recording**. Step with **Next frame** or **Restart**. The recording view cannot attach to a recorded PID. Expand **Source and coverage** to check clock units, logical CPU count, sequence numbers, limits and missed frames.

~~~sh
peelf_viewer --processes --format text
peelf_viewer --processes --rates --interval-ms 500 --format csv
peelf_viewer --processes --samples 10 --record run.pfs
peelf_viewer --processes --replay run.pfs --format tui
peelf_viewer --headless --processes --replay run.pfs --script summary.lua
~~~

The default output is one JSON object per frame, one frame for a live request and all frames for playback. `--samples N` limits output. `--rates` takes a baseline first and includes it in a new recording. The interval ranges from 250 to 60,000 ms and defaults to one second. Terminal mode accepts Enter to advance, `/name` or `/pid` to filter, `/` to clear and `q` to quit. Live input continues while the terminal waits. A slow reader receives the newest frame with a coalesced count.

A script receives a private copy of each projected frame. For example, `summary.lua` can print each process and its CPU usage.

~~~lua
local frame = peelf.process_sample()
for _, row in ipairs(frame.rows) do
    print(row.pid, row.name, row.cpu_one_core_percent)
end
~~~

Fields use strings to preserve full-width counters and reasons such as `first_sample`, `denied`, `instance_changed` and `not_captured`. CPU relative to one core may exceed 100 percent. Host share uses the recorded logical CPU count. Linux reports RSS, file descriptors and logical read/write bytes. Windows reports working set, handles and transfer bytes. The rates include more than disk activity. An interval longer than 2.5 requested periods invalidates rates. A measured zero remains a number.

A recording contains process names, identifiers, source scope, times and counters. It excludes usernames, command lines, executable paths, environment contents, endpoints and memory bytes. Treat recordings as potentially sensitive. The writer creates a new file and refuses to overwrite one. Playback never consults a local PID. This command keeps a recording in memory until it ends, up to 256 MiB. For longer recordings use `monitor --record`, which writes as it goes. Recordings made with the earlier `PEELF-SAMPLES/1` format are refused with a message.

Snapshot capture now leaves process execution and environment variables alone by default. Select **Pause and capture thread contexts** or **Capture environment** explicitly in the settings panel if needed.

### Resolving files from another machine

**Behavior change.** Dependency predictions use the supplied files. The viewer no longer searches its own system directories, environment or working directory implicitly. This can change which library wins, which imports are missing and whether `--fail-on` returns exit code 2. Windows and Linux both use the portable PDB reader by default.

Run these examples from the folder containing your collected files. They work with the headless inspection command on either host.

~~~sh
peelf_viewer --headless rootfs/opt/app/bin/meter --sysroot rootfs --loader-profile glibc --target-cwd /opt/app --target-ld-path /opt/lib --symbol-root symbols --format json
peelf_viewer --headless win/app/ledger.exe --sysroot win --system-folder C:/Windows/System32 --search-root plugins --symbol-root symbols --format json
peelf_viewer --headless crash.dmp --module-root copies --format json
~~~

| Option | Meaning |
|---|---|
| `--sysroot` | Mount a local folder as the target's `/` or `C:/`. Use a common parent when a loader path climbs from `bin` to `../lib`. Without a sysroot a static file's folder is mounted as `/@image` or `C:/@image`. |
| `--search-root` | Add an ordered directory for library names. Absolute target paths and ELF names with slashes never retry by basename. |
| `--target-cwd`, `--target-ld-path` | Set the target's absolute POSIX working directory and one recorded ELF library directory per flag. |
| `--loader-profile glibc`, `--system-folder` | Enable target glibc default directories or specify the target Windows system directory. Neither grants host access. |
| `--symbol-root` | Enable verified static sidecar discovery with an additional symbol folder. `--debug-file` selects explicit inputs instead. An explicit mismatch fails. An explicit file with insufficient evidence carries a warning. |
| `--module-root` | Offer a folder of same-named copies for the selected dump module. A sysroot can also supply its recorded path. Only a verified, unambiguous copy supplies file metadata. Memory reads still report gaps. |

Repeat search, module, symbol and target library folders as needed. In the GUI, use **Dependencies → Target sysroot** and **Re-scan**. The system directory checkbox enables target defaults. The **Target lookup** details and JSON `dependencies.predictions` list attempted names in order. A predicted import does not prove a module was loaded. Check `observation` and, for a dump with supplied copies, `module_resolution`. A shared-cache or API-set answer requires no host file access.

### Downloading debug symbols

The viewer can fetch the debug file that belongs to a program, a running process or a crash dump. It never does this by itself, because the request tells the server which file you are looking at.

- **In the window:** choose **File > Download Symbols...**. The window names the servers and what they will be told. Press **Download** to start. For a process or dump, choose the modules on the call stacks or all modules.
- **On the command line:** add `--download-symbols`.

~~~sh
peelf_viewer --headless crash.dmp --download-symbols --format text
peelf_viewer --headless core.1234 --download-symbols=all --format json
peelf_viewer --headless /usr/bin/ls --download-symbols --symbol-server debuginfod=https://debuginfod.ubuntu.com
~~~

| Target | Server | What is sent |
|---|---|---|
| Windows programs, DLLs and minidumps | Microsoft, `https://msdl.microsoft.com/download/symbols` | PDB file name, GUID and age |
| Linux programs, libraries and core files | `https://debuginfod.elfutils.org`, which forwards to many distributions | Build ID |

| Option | Meaning |
|---|---|
| `--download-symbols[=all]` | Allow downloads for this run. For a dump, `all` covers every module instead of those on the call stacks. |
| `--symbol-server <kind=url>` | Ask this server instead of the default. Kinds are `microsoft` and `debuginfod`. Repeat it to ask several in order. |
| `--symbol-cache <dir>` | Keep downloaded files in this folder. |

`_NT_SYMBOL_PATH` and `DEBUGINFOD_URLS` replace the default servers, as they do in other debuggers. Files are kept in `%LOCALAPPDATA%\peelf_viewer\symbols` on Windows and `~/.cache/peelf_viewer/symbols` on Linux. `PEELF_CACHE_DIR` moves that folder. Git ignores the downloaded files, also when the folder is inside a repository. Both kinds of file work on both systems.

A file is used only if its GUID and age or its build ID matches the module, also when it comes from the cache. For a dump, the report adds **Symbol Downloads** and a named **Call Stack** for each thread. A frame marked **(guess)** was found by searching the stack for code addresses and can be left over from an older call. This is common in small minidumps, which contain no code. `--symbol-root <dir>` names call stacks from your own files without a server. Your own programs are on no public server, so use it for them. A core file must contain the first page of each library, which Linux and `gdb` include by default.

Downloads use `curl`, which Windows 10 and later include. On Linux install `curl`. Set `PEELF_CURL` to use another copy.

### Reading the tree

Open **Dependencies** (**View > Dependencies**) to audit transitive shared-library trees and symbol bindings across both static disk images and attached live processes:

- **PE Dependency Resolution**:
  - Parses standard `IMAGE_DIRECTORY_ENTRY_IMPORT`, **Delay-Load** imports (`ImgDelayDescr`), **Bound** imports, ordinal-only imports, and **Forwarded Exports** (`NTDLL.RtlAllocateHeap`).
  - Recognizes Windows **`api-ms-win-*` and `ext-ms-win-*` virtual API-set contracts** (`VirtualApiSet` badge) so virtual OS redirection DLLs are never misreported as missing files on disk.
- **ELF Dependency Resolution**:
  - Parses `PT_INTERP` dynamic loader path, `DT_NEEDED` libraries, `DT_SONAME`, `DT_RPATH`, and `DT_RUNPATH` (recovering dynamic dependencies even on stripped sectionless `PT_DYNAMIC`-only ELFs).
  - Expands `$ORIGIN` / `${ORIGIN}`, `$LIB`, and `$PLATFORM` tokens accurately relative to each importing binary's directory, with a target sysroot and optional recorded library folders.
- **Mach-O Dependency Resolution**:
  - Parses `LC_LOAD_DYLIB`, `LC_LOAD_WEAK_DYLIB`, `LC_REEXPORT_DYLIB`, `LC_LAZY_LOAD_DYLIB`, `LC_LOAD_UPWARD_DYLIB`, and `LC_RPATH`, expanding `@executable_path`, `@loader_path`, and `@rpath` chains inside the supplied target view while honestly classifying Apple system paths (`/usr/lib/...`, `/System/Library/Frameworks/...`) as **`DyldSharedCacheExpected`** rather than false missing-file errors when no extracted shared cache is mounted.
- **Shared Dependencies**: A library that several others use is expanded once, at its shallowest position. Its other entries are marked `[shared]` and `[expanded elsewhere]`.
- **Triage Filters & Symbol Binding Status**:
  - Adjust **Depth** (`1..12`), add semicolon-separated **Extra Search Roots** (ideal for cross-compiled embedded rootfs directories or app bundles), and toggle **`Missing / Issues only`** to immediately isolate:
    - `Unresolved` (red — missing `.dll`/`.so`),
    - `ArchitectureMismatch` (orange — e.g. 64-bit binary finding a 32-bit library first on search path),
    - `UnboundMissingExport` (imported symbol or ordinal absent from target library's export table).
  - Clicking an imported symbol selects its IAT/GOT call site and shows cross-references in **References & Notes**.

---

After changing dependency search roots, **System dirs**, **LD_LIBRARY_PATH**, or **Depth**, click **Re-scan**. A missing library can reflect the host search environment rather than a broken target installation. Use **Slot** and **Caller** on a binding where available to inspect the import slot or referring instruction.

---

## 8. Patching, Shellcode, and Lua scripting

```mermaid
flowchart LR
    sel["Select Offset / VA in<br/>Disassembly or Hex View"] --> mode{"Patch Mode"}
    mode -->|Hex Bytes| hexp["Hex Replacement Preview"]
    mode -->|Assemble at VA| asmp["AsmTK (x86/x64) or<br/>llvm-mc (ARM/RISC-V/MIPS/PPC)"]
    hexp --> cfg["Boundary & Before/After<br/>Basic-Block CFG Check"]
    asmp --> cfg
    cfg --> stage["Stage into PagedBinaryImage<br/>(Undo / Redo Stack)"]
    stage --> out1["File > Save Patched As...<br/>(Ctrl+Shift+S)"]
    stage --> out2["Export / Import<br/>.pepatch.json Bundle"]
```

> **Static patch behavior**: Original input files on disk are **never** modified in place, and static patch controls are disabled for process and dump sessions.

### 8.1 Staging Raw Hex or Multi-Arch Assembly Patches

Open **Patch Set** (**Edit > Patch workspace** or **View > Patch Set**) and select a target instruction in **Disassembly** or byte offset in **Hex View**:

1. **Mode 1 — `Hex Bytes`**:
   - Enter hex bytes (e.g. `90 90` or `B8 01 00 00 00 C3`; **Edit > Byte input workspace** / `Shellcode` also converts C arrays, escaped `\x..` strings, and hex dumps) and click **`Preview Replacement`**.
2. **Mode 2 — `Assemble at Selection / VA`**:
   - Type multi-line assembly instructions directly (using `AsmTK` in-process for `x86`/`x86_64`, or `llvm-mc` for `ARM`, `Thumb`, `ARM64`, `RISC-V`, `MIPS`, and `PowerPC`).
   - As you type, `Patch Set` encodes instructions against the exact target **Virtual Address** (so relative `call`/`jmp`/`b`/`jal` displacements compute accurately) and shows a **Live Capstone Round-Trip** disassembly + byte count.
   - **NOP Padding**: Check **`Pad trailing overwritten instruction slack with NOPs`** to automatically emit architecture-appropriate NOPs (`0x90` on x86/x64, `0xD503201F` on ARM64, `0x00000013` on RISC-V, etc.) when your replacement is shorter than the overwritten instruction span, preventing misaligned mid-instruction fallthrough!
   - Click **`Preview Assembly Patch`** to inspect boundary warnings and a side-by-side **Before vs. After Basic-Block CFG** table.
3. **Commit to Staging, Analyst Notes, Undo/Redo & Save As**:
   - Enter an optional **Analyst note** alongside your hex or assembly patch, then click **`Stage Patch`** to commit a `PatchTransaction` (stamped with its UTC commit timestamp and note) into `PagedBinaryImage`. Multi-megabyte generated spans automatically spill to a private `0600` unlinked temp workspace off `/mnt/c` so memory usage stays bounded, while modified bytes highlight immediately in **Hex View**, **Disassembly**, and **Patch Set > Transaction History**.
   - Use **Edit > Undo patch** / **Edit > Redo patch** to step backward or forward across transactions.
   - Press **`Ctrl+Shift+S`** (**File > Save Patched As...**) to export the patched executable to a new file path, or **File > Export Patch Report...** for an audit log.

### 8.2 Reusable `.pepatch.json` Patch Bundles & `IPS` / `IPS32` Binary Patches

Share deterministic patches with teammates without redistributing proprietary binaries:

- **Export `.pepatch.json`**: In **Patch Set**, specify a bundle path (`<binary>.pepatch.json`), description, and click **Export Patch Bundle...**. Each hunk records `offset`, `virtual_address`, `original_bytes_hex`, `patched_bytes_hex`, optional `asm_source`, analyst `note`, `timestamp_unix_ms`, plus target `expected_sha256` and `expected_size`.
- **Export `IPS` / `IPS32`**: Specify an `.ips` path and click **Export IPS...** to emit standard `"PATCH"..."EOF"` records (`24-bit` offsets, automatic `> 0xFFFF` chunking, and `0x454F46` `"EOF"` offset collision handling) or automatic `"IPS32"..."EEOF"` (`32-bit` offsets when patches touch `>= 16 MiB`, cleanly rejecting `>= 4 GiB`).
- **Import & Pre-Apply Conflict Verification**: Load a `.pepatch.json` bundle to inspect a per-hunk conflict preview (`Ready`, `AlreadyApplied`, `OriginalBytesMismatch`, `OutOfBounds`, or whole-file `SHA-256` mismatch). Applying stages **all** hunks as a single atomic, undoable `PatchTransaction`—if any hunk conflicts, zero bytes are mutated.

Bundle controls include **Import & Preview Patch Bundle...**, **Apply Patch Bundle Atomically**, and **Dismiss Bundle Preview**. **Allow SHA-256 mismatch when all original byte spans match** relaxes whole-file identity checking, but does not bypass conflicting byte spans. Use **Revert** on a staged interval to restore that interval.

### 8.3 Sandboxed Lua 5.4 Transactional `Scripting` Console

Open **Scripting** (**View > Scripting** or **Edit > Scripting console**) to automate analysis, pattern scanning, workspace labeling, and multi-hunk patching inside a sandboxed **Lua 5.4** VM:

1. **Hardened Execution Sandbox & Quotas (`ScriptLimits`)**:
   - Standard host-escape libraries (`io`, `os`, `debug`, `package`, `dofile`, `loadfile`) are **never loaded**, and precompiled Lua bytecode chunks are rejected (`"t"` text-only loader).
   - Configure **Max Insns** (default `1,000,000`), **Memory (MiB)** (default `16 MiB` via custom `lua_Alloc`), and **Timeout (ms)** (default `5,000 ms`). Scripts run in the background. Use **Run Script** to execute and **Cancel** to request cancellation; review output and the mutation summary before saving results.
   - The timeout and **Cancel** also stop error handlers and single long calls, such as a slow `string.find` pattern. To make that possible, `setmetatable` refuses metatables with a `__gc` finalizer.
2. **Dry-Run Staging by Default vs. Opt-In `Allow Target Mutations`**:
   - **Starter Templates**: Pick from built-in templates via the **Template** combo (*Inspect Target & Sections*, *Scan High-Entropy / RWX Sections*, *Auto-Label Entry & Exports (Dry-Run)*, *Stage NOP Patch + Commit*).
   - **Mutation Permission and Dry Runs**: **Allow Target Mutations** must be enabled even to stage a dry-run patch or annotation. With permission disabled, mutation calls fail. With permission enabled, omit `peelf.commit()` to preview changes without applying them. A successful run that calls `peelf.commit()` applies the transaction; errors, cancellation, or quota failures roll it back. Reads within the run see staged bytes.
   - **Capability Protection**: On read-only live processes, offline crash dumps, and remote GDB RSP targets, **Allow Target Mutations** is automatically disabled with an explicit capability explanation. When enabled on a static binary and `peelf.commit()` succeeds, the UI thread atomically harvests patches into `PagedBinaryImage` (fully undoable via **Edit > Undo patch**) and annotations into `ProjectWorkspace`.
   - **Click-to-Navigate Summary**: Every staged/committed label, comment, bookmark, and byte patch is listed in the **Mutations Summary** table—click any row to jump **Hex View** / **Disassembly** directly to its VA or file offset.
3. **`peelf.*` Lua API Reference**:

| Lua function | Behavior |
|---|---|
| `peelf.target_info()` | Returns `format`, `kind`, `arch`, `bitness`, `endianness`, `image_base`, `entry_point`, `is_read_only`, and `allow_mutations`. |
| `peelf.capabilities()` | Returns entries keyed by capability name, including `state`, `can_execute`, `provider_name`, and `reason`. |
| `peelf.sections()` / `peelf.segments()` | Returns 1-indexed records with addresses, file offsets, sizes, and read/write/execute permissions. |
| `peelf.symbols()` / `peelf.imports()` / `peelf.exports()` | Returns parsed symbol, import, or export records. |
| `peelf.strings([limit])` | Returns extracted strings with value, encoding, section, address, offset, and byte length. |
| `peelf.va_to_offset(va)` / `peelf.offset_to_va(off)` | Converts addresses and file offsets; returns `nil` for an unmapped location. |
| `peelf.read_bytes(va, len)` | Returns a raw Lua byte string, including staged changes. Maximum single read: 16 MiB. Addresses are VAs. |
| `peelf.read_u8(va[, endian])` / `read_u16` / `read_u32` / `read_u64` | Reads an unsigned value using target endianness, or explicit `"le"` / `"be"`. Prefix each function with `peelf.`. |
| `peelf.disassemble(va[, count])` | Returns instruction records containing address, size, bytes, mnemonic, operands, and text. |
| `peelf.security_audit()` | Returns severity counts and a `findings` array with rule IDs, evidence, and remediation. |
| `peelf.set_label(va, name)` / `peelf.get_label(va)` | Stages or reads a workspace name. |
| `peelf.set_comment(va, text)` / `peelf.get_comment(va)` | Stages or reads a comment. |
| `peelf.add_bookmark(va, label)` / `peelf.bookmarks()` | Stages a bookmark or lists workspace bookmarks. |
| `peelf.stage_patch(va, bytes)` | Stages a patch at a VA. Supply a raw byte string, such as `string.char(0x90)`, or a byte table, such as `{0x90, 0x90}`. A string such as `"90 90"` is literal text, not decoded hex. |
| `peelf.commit([label])` / `peelf.rollback()` | Requests commit on successful completion, or discards staged changes. |
| `peelf.log(msg)` / `print(...)` | Writes to script output. |

For example, run this read-only script in the console or save it as `inspect.lua` for the CLI:

```lua
local info = peelf.target_info()
print(info.format, info.arch, info.bitness)
for _, section in ipairs(peelf.sections()) do
  print(section.name, string.format("0x%x", section.virtual_address))
end
local audit = peelf.security_audit()
print("Errors:", audit.error_count, "Warnings:", audit.warning_count)
```

The script API does not expose `find_bytes`, `assemble`, `write_bytes`, or `security_findings`. Use **Memory Search** for pattern searches, **Patch Set** or **Shellcode** for assembly, `stage_patch` for scripted patches, and `security_audit().findings` for audit results.

### 8.4 Shellcode conversion scratchpad

Open **View > Shellcode** or **Edit > Byte input workspace**. Paste byte text into the input area, or enable **Assembly input** and enter instructions. The output shows encoded bytes and Capstone round-trip disassembly. Assembly uses the loaded target’s architecture, endianness, ARM/Thumb mode, and selection address; check the displayed **Base VA** before encoding relative branches.

Conversion does not execute the bytes. Choose a file-backed selection and click **Stage Patch** to add the result to the static patch set. **Undo** and **Redo** use patch history; **Clear** empties the scratchpad input. Conversion remains available for a live target, but staging into its memory is disabled. Export a static result with **File > Save Patched As...**.

---

## 9. Binary comparison

Open **Binary Diff** via **File > Compare With Binary...** (static A vs. static B) or **File > Compare Active Live Module vs. Disk** (live in-memory module vs. its backing `.exe`/`.dll`/`.so` on disk):

1. **Cancellable Background Diffing**:
   - Diff jobs run asynchronously on `AsyncBinaryDiffController` (`std::jthread` + `std::stop_token`) so comparing multi-megabyte builds keeps the UI responsive and supports **Cancel** or re-selection.
2. **Structural & 3-Tier Relocation-Tolerant Function Diffing**:
   - Compares **Headers** (entry point, image base, security flags, timestamps), **Sections** (size, entropy/byte delta, permission changes), **Imports**, and **Exports**.
   - Matches functions across builds in 3 tiers: (1) exact symbol name, (2) relocation-normalized fingerprint, and (3) instruction n-gram similarity—classifying functions as `Identical`, **`IdenticalRelocated`** (code moved addresses between builds, only fixup slots changed), `Modified`, `Added`, or `Removed`.
3. **Live-RAM vs. Disk Hook & Tampering Triage**:
   - Normalizes expected loader relocations (`IMAGE_REL_BASED_*` / ELF `R_*_RELATIVE`) and normal IAT/GOT dynamic linker slots so legitimate ASLR rebasing does not flood you with false positives.
   - Highlights anomalous modifications in bright coral as:
     - **`InlineCodeHook`** — `.text` prologue detours (`jmp`/`call`/`push+ret` trampolines or patched instructions in RX pages),
     - **`IatGotPointerHook`** — import/PLT pointers redirected outside expected loaded export modules,
     - **`ReadOnlyDataModified`** — mutated `.rdata`/`.rodata` vtables or constants.
4. **Synchronized Dual Hex & Disassembly View**:
   - Click any modified function or byte hunk to inspect synchronized left-vs-right **Disassembly** and **Hex** panes side by side, or jump the main workspace directly to the hunk VA.

---

Use **Changes / Hooks only** and the text filter to narrow results. **Include .data/.bss** adds writable live data, which normally changes during execution. In **Synchronized Side-by-Side Hex & Disasm**, use **Lockstep Scroll**, **Prev Hunk**, **Next Hunk**, and **Jump Main View Here**. Hook classifications are investigation leads; inspect the evidence before attributing a change.

---

## 10. Live process inspection and snapshots

```mermaid
flowchart TD
    p1["File > Attach to Process<br/>Strictly Read-Only Default"] --> ro["IProcessSession<br/>(is_read_only == true)"]
    p2["File > Open Crash Dump...<br/>(.dmp Minidump / ELF ET_CORE)"] --> ro
    p3["Inspect > Start / Attach Debugger<br/>(Explicit Opt-In Warning)"] --> dbg["IDebugSession<br/>(ptrace / Win32 Debug Loop)"]
    ro --> panels["Memory Map (VMMap) · Internals · Search<br/>Threads & Stack · Live Binary Diff"]
    dbg --> dbgui["Breakpoints (F9) · Watchpoints (DR0..7)<br/>Stepping (F10/F11) · Shadowed Memory"]
```

### 10.1 Attaching read-only

Choose **File > Attach to Process...** or **Inspect > Attach to Process (Read-Only Default)...**:

- Filter processes by name, PID, user, or command line; toggle **Accessible only** or cycle-safe **Tree view (PPID)** hierarchy, sort or hide any of the 11 inventory columns (`PID`, `PPID`, `Name`, `Arch`, `Threads`, `Memory (RSS)`, `Handles/FDs`, `CPU`, `User / Integrity`, `Access`, `Executable / Command Line`), enter a manual PID, or click **Attach Self** to inspect `peelf_viewer` itself.
- **Strict Read-Only Guarantee**: Read-only sessions do not write target memory. Unmapped or guard-paged ranges render safely as `??` in **Hex View** via `read_memory_tolerant`.
- Switch between loaded `.exe`/`.dll`/`.so`/`[vdso]` modules in the **Memory Map** active-module selector or the **Structure** tree (`Modules (...)`)—all headers, symbols, imports, exports, disassembly, and decompilation rebase onto the live ASLR address automatically!
- Read-only attachment prevents byte writes; **Pause Process**, **Resume Process**, and thread pause/resume controls still affect execution when explicitly used.
- Press **`Ctrl+F5`** (**File > Refresh Process Memory Map**) to refresh mappings, or **File > Pause Process** / **Resume Process** when inspecting live thread stacks.

### 10.2 Sysinternals VMMap-Style Visual RAM Explorer (`Memory Map`)

Open **Memory Map** (**View > Memory Map**) for a complete virtual & physical footprint breakdown (`/proc/<pid>/smaps` on Linux; `VirtualQueryEx` + `QueryWorkingSetEx` on Windows):

- **Stacked Proportional Bars**: Interactive horizontal bars break down total **Committed / Virtual**, **Resident (RSS)**, **Proportional Set Size (PSS)**, **Private Dirty/Clean**, **Shared Dirty/Clean**, and **Swap** across:
  - **Categories**: `Image` (azure), `Heap` (amber), `Stack` (violet, attributed to owning `TID`), `MappedFile` (teal), `Anonymous` (green), `[vdso]` (gold), and `Reserved` (slate).
  - **Protections**: `RX`, `R--`, `RW-`, **`RWX`** (high-attention coral), and `---`/Guard.
- **Compressed Canonical VA Heat Strip**: Visualizes address-space layout and ASLR entropy across 32-bit or 48/57-bit canonical virtual memory; click any segment, category bar, or table row to filter or jump **Hex View** / **Disassembly** directly to that region.

Use **Exec**, **Write**, **Modules**, and the region text filter to narrow the map. **Clear Chart Filters** removes a chart selection. **Refresh** updates the map; unavailable memory statistics remain marked rather than treated as zero.

### 10.3 Live RAM, Dirty-Page & Allocator 2D Hilbert Heatmap (`Memory Heatmap`)

Open **Memory Heatmap** (**View > Memory Heatmap**) to inspect page-level physical residency, write activity, and protection anomalies across a process or crash dump on an interactive 2D canvas:

- **Hilbert vs. Linear Layout**: Unfolds virtual memory pages along a **2D Hilbert curve** (preserving 2D spatial locality across neighboring pages and allocations) or **Linear** address rows.
- **Page-Level Residency & Dirty-Page Watcher**:
  - Harvests Linux `/proc/<pid>/pagemap` (present in RAM, swapped, file-backed/shared, soft-dirty) or Windows `QueryWorkingSetEx` (`VirtualAttributes` residency, share count, and protection) without modifying target memory.
  - Enable **Watch Dirty / Poll** (`MemoryHeatmapDeltaTracker`) to highlight pages newly faulted in, written/dirtied, or whose permissions transitioned (such as **`RW- -> RWX`** JIT/unpacking transitions) between refreshes.
- **Color Modes & Click-to-Navigate**: Color tiles by **Residency & Dirty Delta**, **Protection (`RX` / `RW-` / `RWX` / Guard)**, or **Allocator Category (`Image` / `Heap` / `Stack` / `Mapped` / `Anon`)**. Wheel-zoom, pan, hover any tile for page VA, owning module/TID, and residency flags, and click to jump **Hex View** / **Memory Map** directly to that page.

### 10.4 Bounded Endian-Aware `Memory Search`

Open **Memory Search** (**Edit > Memory Search** or **Navigate > Memory Search**):

- **Scopes** (on live processes): `Heap (default)`, `Selected Region`, `Active Module`, or `All Readable Memory` (automatically skipping multi-terabyte sparse/unresident sanitizer shadow reservations).
- **14 Value Types**: `Hex Pattern` with `??` byte wildcards (e.g. `48 8B ?? 10`), signed/unsigned integers (`Int8`/`UInt8` .. `Int64`/`UInt64`), IEEE floats (`Float32`, `Float64`), `Text (UTF-8 / ASCII)`, `Text (UTF-16)`, and safe bounded **`Regex (UTF-8)`** (guarded against invalid syntax, backreferences, excessive nesting/quantifiers, and catastrophic backtracking via NUL-delimited 2 KiB sliding windows).
- Configure **Endianness** (`Target Auto`, `Little-Endian`, `Big-Endian`), **Alignment** (`1`, `2`, `4`, `8` bytes), `Case-sensitive`, and `Max hits`; click any match to inspect in **Hex View** or **Structure View**.

For static files, the scope is **Static Binary Image**. Enter a query and click **Search** or press Enter. Check the report’s scanned/skipped regions and limits before treating an empty result as exhaustive.

### 10.5 `Process Internals`, `Threads & Stack`, `Thread Locals`, `PEB / TEB` & `Handlers`

- **Process Internals** (**Navigate > Process Internals**):
  - **Handles / FDs**: Open files, directories, pipes, `memfd`, `anon_inode` (`epoll`/`eventfd`), devices, registry keys, and sync objects with flags/offsets and filter combos.
  - **Sockets**: Active `TCP`, `TCPv6`, `UDP`, `UDPv6`, and `UNIX` domain endpoints correlated directly to owning FD/inode and remote peer `IP:port` + connection state.
  - **Security & Mitigations**: UID/GID, Linux capability bitmasks (`CapEff`/`CapPrm`/`CapBnd`), `Seccomp` mode, `NoNewPrivs`, LSM label, namespaces/cgroups, and Windows Token user/groups, Integrity Level, elevation, privileges, and `GetProcessMitigationPolicy` flags (DEP, ASLR, CFG,ACG, CET Shadow Stack). Every tab displays an explicit `[Available]`, `[Partial]`, or `[Unavailable]` status banner rather than silently omitting restricted kernel fields.
- **Threads & Stack** (**Navigate > Threads & Stack**): Enumerates threads with state, wait reason, start address + symbol, user/kernel **CPU% delta**, general-purpose registers, and unwound stack frames distinguishing concrete frame-pointer chains from heuristic stack-scan candidates.
- **Thread Locals**, **PEB / TEB & Flags**, and **Handlers**: Inspect TLS slots (`PT_TLS`/DTV & `.tls`/TEB), `PEB`/`TEB` or Linux `auxv`/`r_debug`, and registered VEH/SEH/signal/`atexit` handlers.

Select a thread before inspecting **Stack View (Highlighted)**, **Call Frames**, or **Registers & Flags**. Use **Refresh Threads & Context** and **Refresh TLS** after the process changes. Thread pause/resume requires OS support and permission. Handler recovery can be partial; Linux signal masks identify caught/ignored/blocked signals without necessarily revealing handler addresses.

### 10.6 Timestamped `ProcessStateSnapshot`, `SnapshotDiff`, GPU `Execution Timeline` & `Live Thread Monitor`

Track how a live or debugged process evolves over time without losing uncertainty or sampling boundaries:

1. **Point-in-Time `ProcessStateSnapshot` & `SnapshotDiff`**:
   - Capture timestamped snapshots from **Executable Settings** (`Capture Snapshot`) and compare any two revisions sharing the same `TargetInstanceId` (PID reuse across distinct process instances is rejected automatically).
   - `SnapshotDiff` surfaces loaded/unloaded modules, added/removed/split/merged virtual memory regions and **new `RWX` protection transitions**, created/exited threads + stack-pointer shifts, opened/closed handles & FDs (**detecting FD number reuse** when kernel object identity changes), and socket state transitions—propagating partial-capture uncertainty honestly rather than reporting false removals.
2. **Tracy-Style GPU `Execution Timeline` & Read-Only `Live Thread Monitor`**:
   - Open **Execution Timeline** (**View > Execution Timeline**) and select **GPU Swimlanes** (alongside **Classic Swimlanes** and **Chronological Event Stream**) to render thousands of thread execution spans and debug/snapshot markers via Vulkan instanced SDF swimlanes (`TimelineViewportModel`):
     - **Nanosecond-to-Hour Zoom & Multi-LOD Coalescing**: Mouse-wheel zoom smoothly around the cursor from nanosecond instruction stops out to multi-hour session overviews; sub-pixel bursts coalesce automatically into high-density LOD summary bars with event counts.
     - **Read-Only `Live Thread Monitor`**: Toggle **Monitor Threads** on any attached `IProcessSession` to sample per-thread execution state (`Running`, `Sleeping/Waiting`, `Stopped`), instruction pointer + resolved symbol, CPU delta, and OS wait reason at a configurable millisecond cadence on a background `std::jthread`—without injecting breakpoints or `ptrace` traps.
   - **Honest Loss & Gap Markers**: Unsampled intervals render explicit hatched **`SamplingGap`** bands, and ring-buffer overflows render **`DroppedEvents`** markers so analysts never mistake unrecorded intervals for target inactivity. Click any span or event marker to jump **Disassembly**, **Hex View**, or **Threads & Stack** to its thread and instruction address.

---

To compare snapshots in **Executable Settings**, capture at least two, select **Baseline** and **Target**, then click **Diff Snapshots**. **Pause during capture** requests a more stable capture when supported; **Clear Snapshots** removes the retained snapshots.

In **Execution Timeline**, start with **Capture Baseline Snapshot**, then use **Record Snapshot Delta** after the target changes. **Pause to capture** controls capture behavior. Choose **Per-Thread Swimlanes** or **Chronological Event Stream**, filter event categories/text, and enable **Auto-scroll** as needed. **Ring Capacity** sets retained event capacity; **Clear Timeline** clears the timeline. Select an event to inspect its details and follow its linked address. This is sampled observation, not a recording of every executed instruction.

---

### 10.7 System Monitor

See what the whole machine is doing, without opening a file and without attaching to anything. The same numbers appear in the panel, the terminal, the commands and in Lua. A value that could not be read shows its reason, such as `denied` or `first sample`, and never a zero.

**Panel.** Open **View > System Monitor**. Choose **This machine**, **Open recording** or **Remote stream**. Select a row to inspect it. **Hold** freezes the display while sampling goes on. **Pin** marks a moment to compare with, so the growth and change tables have a starting point. **Tree** shows families and **Group** adds up accounts, services, control groups or jobs. The buttons above a selected process open it in the inspector, memory map, threads, modules, its program file or the debugger. All but **Debug** attach read-only. Expand **Sampling, recording and layout files** to change the interval and history length, record, or save the arrangement.

**Commands.**

```sh
peelf_viewer ps --sort rss_bytes:desc --limit 20             # one list
peelf_viewer top --interval 1s --count 60 --group owner      # repeated, grouped by account
peelf_viewer ps --where 'cpu_percent>5' --format json        # filter, machine-readable
peelf_viewer monitor                                         # dashboard in the terminal
peelf_viewer monitor --details threads --pid 1234            # one process in depth
peelf_viewer monitor --record import.peelfrec --duration 90s
peelf_viewer monitor --replay import.peelfrec --from 35s --to 48s --format csv
peelf_viewer monitor --script watch.lua --duration 60s
```

**Who is using this file or port?** `who` searches every process once. The panel has the same search above the table (**Navigate > Who Uses a File or Port...**), and in the terminal dashboard press `f`.

```sh
peelf_viewer who C:\data\report.xlsx            # who keeps this file open
peelf_viewer who /mnt/usb                        # everything in use below a folder
peelf_viewer who :8080                           # who has this port
peelf_viewer who remote:443                      # who talks to this port elsewhere
peelf_viewer who listening --format json         # everything that waits for connections
peelf_viewer who sqlite --kind mapped            # who has loaded this library
peelf_viewer who --pid 1234                      # everything that one process uses
```

A target with a slash or backslash, and any name that exists, is a path. Other text is looked for in names, addresses and registry keys, in any letter case. Use `--file`, `--port`, `--remote-port` or `--text` to say which one you mean. The kinds are `file`, `folder`, `mapped` (in the address space, without a handle), `program`, `cwd` (current folder), `root`, `device`, `pipe`, `socket`, `registry` and `object`.

A normal account cannot look into the processes of others. The answer then says how many it could not read, and exits with `3`. Run as administrator or root for a full answer. On Windows, ports always name their process (the owner stays empty when you may not read it), and a search for one exact file also names processes that you may not open. On Linux, a port whose process is hidden shows the PID `unknown` and the account. The PID `none` marks a connection that only the system still holds. On Linux a deleted file that is still open shows `(deleted)`. On Windows pipes have no name here, because asking for it can block. The search only reads. It never closes a handle or a connection.

**What starts by itself?** `autostart` lists the programs, services, drivers, scheduled tasks and libraries that this machine starts without being asked, and where each comes from. Open the panel with **Navigate > What Starts Automatically**, and double-click an entry to take its program apart. In the terminal dashboard press `a`.

```sh
peelf_viewer autostart                           # everything
peelf_viewer autostart --third-party             # without what comes with the system
peelf_viewer autostart --kind service,driver     # only some kinds
peelf_viewer autostart updater --format json     # part of a name, program or publisher, all columns
```

| Kind | Windows | Linux |
|---|---|---|
| `startup` | Run and RunOnce keys, startup folders, Active Setup, logon scripts, store apps | Desktop autostart files |
| `service` | Services that start at boot or on a trigger. The program is the library of a shared host. | What systemd starts at boot, at logon, on a connection or a changed file, start scripts and `rc.local` |
| `driver` | Drivers that start at boot or on a trigger. One that Windows switched to manual start for this computer is left out. | Modules from `modules-load.d` and `/etc/modules` |
| `task` | Scheduled tasks with a trigger | systemd timers and cron |
| `library` | AppInit, AppCert, security, print and network provider libraries | `/etc/ld.so.preload` |
| `system` | Winlogon, boot commands, command prompt AutoRun, and debuggers put in front of a program | |

`origin` says how far a program can be traced. On Windows it is the signature, in the file or in a catalog of the system: `signed`, `untrusted` (the publisher is not trusted), `invalid` (changed after signing) or `unsigned`. The check stays offline, so it does not notice a certificate that was withdrawn. On Linux programs carry no signature, so it is the installed package that owns the file. That works with dpkg, pacman and apk, not yet with RPM, and does not prove that the file is unchanged.

`--third-party` hides programs that Microsoft made, but not drivers that it only tested for others. On Linux it hides an entry when packages own both its program and the files that define it. A shell or script host that runs something else is never hidden. Hidden does not mean harmless.

The list only reads. It never runs, changes or downloads anything, and never opens a file on another machine. A normal account does not see everything, and the answer then says what is missing. Not covered: shell and browser extensions, Office add-ins, WMI event consumers, shell profiles, `udev` rules and `at` jobs. On Linux the unit files are read as they are, so a unit whose conditions are not met is listed too.

Durations need a unit: `ms`, `s`, `m` or `h`. An unknown field name prints the list of fields. The exit code is `0` when complete, `2` for an invalid request, `3` when something was missing or cut, `4` for a failure and `130` after Ctrl+C.

**Another machine.** The remote side needs the same program and nothing that listens:

```sh
ssh HOST peelf_viewer monitor --stream | peelf_viewer monitor --connect -
```

Accounts, control groups and services are left out of recordings and streams unless you add `--include-owners`. The other way of recording, `--processes --record`, writes the same format, so either command can replay either file. A recording or a stream never falls back to your own machine, and it holds no process details.

**Terminal keys.**

| Key | Action |
|---|---|
| Arrows, `Enter`, `d` | Select a row, inspect it, next kind of detail |
| `/` | Filter, for example `name~sql` or `rss_bytes>1GiB` |
| `<` `>`, `g`, `t` | Sort column, group, family tree |
| `Space`, Left, Right | Hold, then step through the last samples |
| `f` | Who uses a file, folder or port. `Enter` inspects the process, `Esc` closes the results. |
| `a` | What starts by itself. `/` filters, `s` hides what comes with the system, `r` reads again. |
| `p`, `Tab` | Pin the row, switch the view |
| `:` | Commands: `columns`, `sort`, `group`, `layout`, `interval 500ms`, `history 600`, `record`, `stop`, `save` |
| `?`, `q` | More keys, quit |

**Lua.** Scripts run with `monitor --script`, and scripts in the **Scripting** panel, have a `monitor` table:

| Function | Result |
|---|---|
| `monitor.inventory(options)` | One list. `values` holds the numbers, `missing` the reasons. |
| `monitor.subscribe{interval="1s"}` | A stream with `next()` and `close()` |
| `monitor.query(options)`, `monitor.export(options, format)` | The same filters and formats as the commands |
| `monitor.range(field, {pid=, from=, to=})`, `monitor.growth(field, limit)`, `monitor.changes(limit)` | Minimum, mean, maximum and gaps, the largest changes since the pin, and the processes that started or ended since it |
| `monitor.pin()`, `monitor.details(pid, kind)` | Keep the newest sample for comparison, read one process |
| `monitor.who(target, {pid=, kind=, listening=, limit=})` | Who uses a file, folder, port or name. `rows` holds texts, `complete` says whether all could be read and `note` what is missing. |
| `monitor.autostart({text=, kind=, third_party=, signatures=, limit=})` | What starts by itself. The same `rows`, `complete` and `note`. |
| `monitor.fields(scope)`, `monitor.source()` | Available fields, and what is being read |

A script cannot open files or choose another source.

**Layouts and scopes.** The built-in layouts are `overview`, `cpu`, `memory`, `storage`, `network`, `services` and `compact`. `--scope` lists something other than processes: `host`, `core`, `device`, `filesystem` or `interface`.

**What the numbers mean.** CPU is percent of one core, and `host_cpu_percent` is the share of the machine. Read and write rates count what a process transferred, including pipes and the network on Windows, so they are not disk traffic. Pressure is the share of time in which work waited for a resource, and only Linux reports it. Network and user-space file systems are listed without sizes, because asking an unreachable server would block. A partition repeats the traffic of its disk. Resident memory of several processes added together counts shared pages more than once. A process that starts and ends between two samples is not seen.

---

## 11. Crash dump analysis

Analyze post-mortem production crashes on **any** host OS (for example, open a Windows `.dmp` or macOS `MH_CORE` dump on Linux/WSL2, or a Linux ARM64/RISC-V `ET_CORE` dump on Windows) without executing the crashed binary:

1. **Opening a Crash Dump**:
   - Choose **File > Open Crash Dump...** (or pass a `.dmp` / `core` file to `peelf_viewer` on the command line).
   - All three crash dump readers implement the read-only `IProcessSession` + `ICrashDumpSession` interface:
     - **Windows Minidump (`MDMP`)**: Parses `ThreadListStream`, `ModuleListStream`, `MemoryListStream` & `Memory64ListStream` (full-memory dumps), `ExceptionStream` (faulting `TID`, exception code such as `0xC0000005` `EXCEPTION_ACCESS_VIOLATION`, read/write fault target VA), `SystemInfoStream`, `MiscInfoStream`, `HandleDataStream`, and `UnloadedModuleListStream`.
     - **Linux ELF Core (`ET_CORE`)**: Parses 32/64-bit little- and big-endian `PT_LOAD` memory segments plus `PT_NOTE` records (`NT_PRSTATUS` per-thread signal & registers across x86, x86_64, ARM, ARM64, RISC-V 64, MIPS, PowerPC; `NT_PRPSINFO` command line/PID; `NT_SIGINFO` `si_signo`/`si_code`/`si_addr`; `NT_AUXV`; and **`NT_FILE` mapped module filenames & offsets**).
     - **macOS / iOS Mach-O Core (`MH_CORE`, `WU-39`)**: Parses thin and Universal 32/64-bit little- and big-endian `MH_CORE` dumps, mapping `LC_SEGMENT` / `LC_SEGMENT_64` regions (cleanly zero-filling `[filesize, vmsize)` tails), decoding `LC_THREAD` / `LC_UNIXTHREAD` register and exception flavors (`x86_THREAD_STATE64`/`x86_EXCEPTION_STATE64`, `x86_THREAD_STATE32`/`x86_EXCEPTION_STATE32`, `ARM_THREAD_STATE64` with PAC stripping + `ARM_EXCEPTION_STATE64` `far`/`esr`, and `ARM_THREAD_STATE32`), and recovering mapped `MH_EXECUTE` / `MH_DYLIB` / `MH_DYLINKER` images (`LC_ID_DYLIB`) directly from core memory.
2. **Triage Workflow**:
   - Upon load, PE / ELF Explorer automatically selects the **faulting thread**, displays a crash summary banner (signal / exception code + fault address), and jumps **Disassembly**, **Hex View**, and **Threads & Stack** to the faulting instruction pointer!
   - Load matching debug symbols where supported. Symbolization, unwinding, and decompilation depend on captured memory, module backing files, and available symbols; a small dump may omit the needed bytes. Use **Jump to Faulting IP** in **Threads & Stack** to revisit the crash location.
   - Choose **File > Close Crash Dump** when finished.

---

## 12. Debugger and remote targets

### 12.1 Start or attach a debugger

Choose **Inspect > Start / Attach Debugger (Opt-in)...**, review the execution-control notice, and give explicit consent. Use **Launch Executable (Opt-In)** to enter an executable, arguments, and working directory, or **Attach to Running PID (Opt-In)** to select a process. Debugging can pause the target and modify registers and breakpoint bytes.

Open **View > Debugger** for session status and controls:

| Control | Effect |
|---|---|
| Continue (`F5`) | Resume a paused target. The panel’s **Pass signal/exception** option controls delivery of the pending signal/exception. |
| Pause | Interrupt a running target. |
| Step Into (`F11`) | Execute one machine instruction. |
| Step Over (`F10`) | Step past an instruction or call where supported. |
| Step Out (`Shift+F11`) | Resume toward the caller’s return location where supported. |
| Jump to IP | Navigate to the stopped instruction. |
| Detach Cleanly | Remove debugger breakpoints and release the target without requesting termination. Check diagnostics if cleanup fails. |
| Terminate | End the target process. |

During a debug session, `F5` is reserved for Continue and does nothing while the target is running. Use **Navigate > Decompile selection** to request decompilation in that session.

### 12.2 Breakpoints, registers, and events

Select an instruction and press `F9` to toggle a software breakpoint. In the **Breakpoints** tab, enter a VA or symbol name, choose the breakpoint kind and any supported watchpoint width, add an optional label, and click **Add Breakpoint**. Use the enabled checkbox or **Delete** to manage existing entries.

Hardware execute breakpoints and write/read-write watchpoints depend on the architecture and backend. Local x86 targets typically have four hardware slots; alignment, widths, and remote-stub support impose additional limits. **Target Capabilities** and operation diagnostics describe availability. Reads through the debugger hide its software trap bytes so code views can show the original instructions.

**Registers (Step-Diff Highlighted)** highlights values changed since the previous stop. When paused, enter a register name and hexadecimal value and click **Write Register** to edit it. The **Stack** tab shows captured frames; **Debug Events** records available thread, module, signal, exception, and breakpoint events. **Clear Events** clears that event list.

### 12.3 GDB Remote / QEMU connections

Use **Inspect > Connect GDB Remote / QEMU (Read-Only)...** for inspection, or **Inspect > Connect GDB Remote Debugger (Opt-in)...** for execution control. These connect to an already running RSP server, such as a QEMU GDB stub or gdbserver; they do not start the server for you.

Supply **Endpoint Host**, **TCP Port**, **Timeout (ms)**, and **Fallback Architecture** if the stub cannot describe its target. Non-loopback connections require acknowledgement of unencrypted plaintext RSP. Debug connections additionally require explicit debug consent.

Read-only connections query available memory, registers, mappings, and modules without enabling memory/register writes or breakpoints. Debug connections add supported continue, interrupt, step, breakpoint/watchpoint, and register-write operations. Availability depends on the stub and its target description. Check **Target Capabilities**, partial-data indicators, and connection diagnostics rather than assuming all local process information is available remotely.

---

## 13. Security audit

The security audit selects applicable checks from 25 security hardening rules (`peelf/analysis/audit/security_audit.hpp`), viewable in **PEB / TEB & Flags > Security Audit (BinSkim)** and exported via `--headless`. Filter by severity or text, and inspect the evidence and remediation for each finding. Only rules applicable to the format and available runtime data run; a missing observation is not proof of a secure setting:

### 13.1 Windows PE Rules (`PE1001 .. PE1008`)

| Rule ID | Rule Name | Default Fail Level | What It Verifies & Compiler/Linker Remediation |
|---|---|---|---|
| **`PE1001`** | `EnableAddressSpaceLayoutRandomization` | `Error` | `IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE` (`/DYNAMICBASE`) plus `HIGH_ENTROPY_VA` (`/HIGHENTROPYVA`) on 64-bit PE32+ images |
| **`PE1002`** | `EnableDataExecutionPrevention` | `Error` | `IMAGE_DLLCHARACTERISTICS_NX_COMPAT` (`/NXCOMPAT`) hardware DEP/NX |
| **`PE1003`** | `EnableControlFlowGuard` | `Warning` | `IMAGE_DLLCHARACTERISTICS_GUARD_CF` + `LoadConfig` Guard CF function table (`/guard:cf`) |
| **`PE1004`** | `EnableSafeSEH` | `Error` *(32-bit x86)* | Valid `SEHandlerTable` in `LoadConfig` or `IMAGE_DLLCHARACTERISTICS_NO_SEH` (`/SAFESEH`; N/A `Pass` on 64-bit `.pdata` targets) |
| **`PE1005`** | `SignBinaryWithAuthenticode` | `Note` / `Error` | Inspects Data Directory 4 (`WIN_CERTIFICATE`). **Strictly separates structural presence from cryptographic trust**: on Windows, invokes `WinVerifyTrust` (`WINTRUST_ACTION_GENERIC_VERIFY_V2`) to verify signature digest & certificate chain; on non-Windows hosts (where OS trust roots aren't evaluated), reports structural presence as `Note` (`Unverified`) rather than claiming cryptographic `Pass`. Malformed/out-of-bounds certificate entries report `Error`/`Warning`. |
| **`PE1006`** | `EnableCetShadowStack` | `Note` | Extended DLL characteristic `IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT` (`/CETCOMPAT`) |
| **`PE1007`** | `DoNotMarkSectionsWritableAndExecutable` | `Error` | Flags any section with both `IMAGE_SCN_MEM_WRITE` and `IMAGE_SCN_MEM_EXECUTE` (W^X violation) |
| **`PE1008`** | `DoNotUseWritableSharedSections` | `Error` | Flags any section with both `IMAGE_SCN_MEM_WRITE` and `IMAGE_SCN_MEM_SHARED` (cross-process tampering risk) |

### 13.2 Linux / Embedded ELF Rules (`ELF2001 .. ELF2008`)

| Rule ID | Rule Name | Default Fail Level | What It Verifies & Compiler/Linker Remediation |
|---|---|---|---|
| **`ELF2001`** | `EnablePositionIndependentExecutable` | `Error` | Executables built as PIE (`ET_DYN` rather than fixed-base `ET_EXEC`; `-fPIE -pie`) |
| **`ELF2002`** | `MarkStackNonExecutable` | `Error` | Presence of `PT_GNU_STACK` without `PF_X` (`-Wl,-z,noexecstack`) |
| **`ELF2003`** | `EnableRelocationReadOnly` | `Warning` / `Error` | `PT_GNU_RELRO` + `BIND_NOW` (`DT_BIND_NOW` / `DF_1_NOW`) for **Full RELRO** (`-Wl,-z,relro,-z,now`); Partial RELRO emits `Warning`, missing RELRO emits `Error` |
| **`ELF2004`** | `EnableStackProtector` | `Warning` | Stack canary symbols (`__stack_chk_fail` / `__stack_chk_guard`; `-fstack-protector-strong`) |
| **`ELF2005`** | `FortifySourceFunctions` | `Warning` | Fortified `*_chk` libc bounds-checked imports vs. unfortified libc calls (`-O2 -D_FORTIFY_SOURCE=3`) |
| **`ELF2006`** | `DoNotUseWritableExecutableSegments` | `Error` | Flags RWX `PT_LOAD` segments (`PF_W | PF_X`), `SHF_WRITE | SHF_EXECINSTR` sections, and `DT_TEXTREL` text relocations |
| **`ELF2007`** | `DoNotUseInsecureRunpath` | `Error` / `Warning` | Audits `DT_RPATH` / `DT_RUNPATH` for empty segments (`::`), `.`, relative paths, `/tmp`, or world-writable directories |
| **`ELF2008`** | `EnableControlFlowEnforcement` | `Note` | `.note.gnu.property` hardware CFI: x86_64 Intel CET (`IBT` + `SHSTK`, `-fcf-protection=full`) or AArch64 `BTI` + `PAC` (`-mbranch-protection=standard`) |

### 13.3 Live Process Rules (`LIVE3001 .. LIVE3003`)

| Rule ID | Rule Name | Level | What It Verifies |
|---|---|---|---|
| **`LIVE3001`** | `AvoidLiveReadWriteExecuteRegions` | `Warning` | Enumerates live virtual memory regions currently mapped `rwx` |
| **`LIVE3002`** | `InspectUnbackedExecutableMemory` | `Warning` | Flags anonymous/private executable pages not backed by an on-disk image (JIT / shellcode / unpacker stubs) |
| **`LIVE3003`** | `VerifyProcessRuntimeMitigations` | `Warning` | Checks OS-level runtime ASLR, DEP, Seccomp, `NoNewPrivs`, and process mitigation policy state |

### 13.4 macOS / Apple Mach-O Rules (`MACHO4001 .. MACHO4006`)

| Rule ID | Rule Name | Default Fail Level | What It Verifies & Compiler/Linker Remediation |
|---|---|---|---|
| **`MACHO4001`** | `EnablePieAndZeroPage` | `Error` | `MH_PIE` on `MH_EXECUTE` and an unmapped `__PAGEZERO` guard segment (`vmaddr == 0`, `vmsize >= 4096`, `initprot == 0`, `maxprot == 0`) |
| **`MACHO4002`** | `EnableMemoryProtectionAndWxorX` | `Error` / `Warning` | Absence of `MH_ALLOW_STACK_EXECUTION`, `MH_NO_HEAP_EXECUTION` on 32-bit executables, and zero `RWX` segments/sections across `initprot` & `maxprot` |
| **`MACHO4003`** | `EnableStackProtectorAndArcIndicators` | `Warning` | Stack-canary symbol (`___stack_chk_fail` / `___stack_chk_guard`) and Objective-C ARC indicator (`_objc_release`) when `__OBJC` / `__objc_*` metadata exists (`Note` when stripped) |
| **`MACHO4004`** | `CodeSignatureAndHardenedRuntime` | `Error` / `Warning` / `Note` | Inspects `LC_CODE_SIGNATURE` (`CS_ADHOC`, `CS_RUNTIME`, identifier/team ID, CMS blob) while strictly separating structural presence (`Note` when unverified offline/cross-OS) from cryptographic Apple trust |
| **`MACHO4005`** | `SafeDylibRpathAndDyldHardening` | `Error` / `Warning` | Rejects world-writable (`/tmp`, `/var/tmp`), unanchored relative, or escaping `..` `LC_RPATH` / `LC_LOAD_*_DYLIB` paths; checks `MH_TWOLEVEL` and `__RESTRICT,__restrict` |
| **`MACHO4006`** | `PointerAuthAndSegmentEncryption` | `Warning` / `Note` | Reports `arm64e` Pointer Authentication (`PAC`) posture on `arm64` slices and warns when `LC_ENCRYPTION_INFO(_64)` has `cryptid != 0` |

### 13.5 PE Rich Header, Crypto/Packer Constant Detector & YARA-Lite Rule Scanner (`Signatures & Crypto`, `WU-38`)

Open **View > Signatures & Crypto** (or pass `--rules <file_or_dir>` to `--headless`) to inspect toolchain provenance, cryptographic/packer tables, and custom pattern rules across static images, live processes, and offline crash dumps:

1. **PE `Rich` Header Toolchain Decoder**:
   - Locates the `Rich` marker between the DOS stub and `PE\0\0` signature, XOR-decodes the `DanS` payload, validates the rolling DOS-header/entry checksum, and lists every `(ProductId, BuildNumber, UseCount)` entry mapped to human-readable Microsoft MSVC / MASM / Linker tool names.
2. **Static & Live Crypto / Hash / Compression / Packer Constant Scanner**:
   - Scans image sections and readable live/core memory regions (with endian-aware integer constant matching) for **AES** S-Box/InvS-Box/Rcon, **DES** SP-boxes, **Blowfish** P-array, **ChaCha20 / Salsa20** `"expand 32-byte k"`, **TEA / XTEA** delta `0x9E3779B9`, **SHA-256 / SHA-512 / SHA-1 / MD5** IVs & round constants, **CRC32** `0xEDB88320` / `0x82F63B78`, **zlib / Deflate**, **LZ4 / Zstd / Brotli** frame magics, **UPX / VMProtect / Themida / ASPack / MPRESS / Enigma** section & stub markers, and high-entropy ($\ge 7.20$ bits/byte) executable sections. A scan lists at most 4,096 matches per signature, and the last one listed says when that limit was reached. Click any match to jump **Hex View** / **Disassembly** directly to its offset/VA.
3. **Clean-Room YARA-Lite Rule Editor & Scanner**:
   - Load `.yar` / `.yara` files or author rules live in the **YARA-Lite Rules** tab using `meta:` (`description`, `author`, `severity`), `strings:` (text literals with `ascii`, `wide`, `nocase`, `fullword`, plus hex strings `{ 4D 5A ?? [2-8] 50 45 00 00 }` with byte/nibble wildcards and bounded jumps), and `condition:` (`all/any/N of them`, `$id`, `#id`, `@id`, `filesize`, `uint8/16/32/16be/32be(...)`, `pe.is_pe`, `pe.imports("dll", "sym")`, `pe.section_exists(".upx0")`, `elf.is_elf`, `macho.is_macho`, `entropy(off, len) >= 7.2`).

---

## 14. Headless CLI and automation

```mermaid
flowchart LR
    cli["peelf_viewer --headless <binary><br/>(Zero Vulkan / Zero GUI Deps)"] --> parse["IBinaryImage + DependencyGraph<br/>+ SecurityAudit (+ BinaryDiff)"]
    cli --> graph["CallGraph Builder<br/>(--graph entry | fanout | cfg)"]
    parse --> fmt{"--format"}
    fmt -->|json| json["Deterministic JSON Report<br/>(Summary · Deps · Security · Diff)"]
    fmt -->|sarif| sarif["OASIS SARIF 2.1.0<br/>(GitHub Code Scanning Upload)"]
    fmt -->|csv| csv["RFC 4180 CSV Summary<br/>(Findings · Sections · Imports · Exports)"]
    graph --> gfmt["--graph-format<br/>DOT · SVG · PNG · JSON"]
    parse --> gate{"--fail-on<br/>none | error | warning"}
    gate -->|Pass| e0["Exit Code 0"]
    gate -->|Policy Violation| e2["Exit Code 2"]
```

`peelf_viewer --headless` uses the launcher and headless libraries (plus headless Capstone/Graphviz graph builders for `--graph`) without loading `peelf_gui`, initializing GLFW, or requiring a GPU/display server.

### 14.1 CLI Synopsis, Options & Exit Codes

```text
peelf_viewer --headless [<binary_or_dump>] [options]
```

| Option | Description |
|---|---|
| `--headless` | Run in Vulkan-free CLI mode (passing `--headless` alone with no path performs a fast readiness check and exits `0`) |
| `<binary_or_dump>` | Path to a PE, ELF, Mach-O / Universal fat binary, Windows `.dmp` Minidump, Linux ELF `ET_CORE`, or macOS/iOS Mach-O `MH_CORE` file |
| `--slice <index\|arch>` | Select a specific Universal Mach-O slice by 0-based index (e.g. `0`, `1`) or architecture name (e.g. `arm64`, `arm64e`, `x86_64`) |
| `--rules <path>` | Repeatable path to a YARA-lite rule file (directories are not accepted); matches are emitted in `--format json` (`signatures.yara_matches`) and `--format sarif`, and participate in `--fail-on` policy gates |
| `--no-builtin-rules` | Disable the built-in YARA-lite starter rules; custom `--rules` files still run |
| `--compare <other_binary>` | Run structural, function, and byte-hunk `BinaryDiff` against `<other_binary>` (static binaries only; matches Universal Mach-O slices automatically or via `--slice`) |
| `--format <json\|sarif\|csv\|text>` | Output format: structured `json` (default for audits), **OASIS SARIF 2.1.0** (`sarif`), **RFC 4180 CSV** (`csv`, emitting properly quoted `summary`, `section`, `import`, `export`, `finding`, `yara_match`, `crypto_packer`, and `diff` rows), or human-readable `text`. Audits accept `json` (default), `sarif`, `csv`, or `text`; scripts accept `text` (default) or `json` |
| `--output <path>` | Write audit report, `--graph` artifact, or `--script` output atomically to `<path>` instead of `stdout` |
| `--debug-file <path>` | Repeatable explicit external `.pdb` (MSF 7.00, RSDS GUID/Age verified) or DWARF `.debug` / `.dSYM` bundle path (rejected with exit 1 when its format, architecture, build ID or debug link CRC does not match the binary) located outside the target binary directory; hydrates symbols, C13/DWARF `source_file`/`source_line` tables, and DWARF/PDB parameters & local variables across `--headless`, `--graph`, `--decompile`, `--xrefs`, `--trace-to`, and `--dissect` |
| `--graph <entry\|fanout\|cfg[,...]>` | Export one or more static code-flow graphs (repeatable or comma-separated, e.g. `--graph fanout,cfg`): `entry` (entry-point reachability call graph), `fanout` (1-hop incoming callers + multi-hop outgoing callees centered on `--symbol`), and `cfg` (basic-block CFG for `--symbol` with resolved call targets). With `--graph-format json`, resolved DWARF/PDB `source_file` & `source_line` are emitted on nodes and instructions; requesting multiple `--graph` kinds, multiple `--symbol`s, or `--symbols-file` emits `peelf_graph_batch/1` in a single parse pass |
| `--symbol <name_or_addr>` | Repeatable target function selector (alias `--function`) for `--graph`, `--decompile`, and `--dissect`: accepts `0x...` hex VA, exact mangled/unversioned/demangled name, C++ base name, or unique substring |
| `--symbols-file <path>` | Newline-delimited list of symbol names or `0xVA` addresses (`#` comments and blank lines ignored) for batch `--graph`, `--decompile`, and `--dissect` |
| `--graph-depth <N>` | Outgoing BFS call-graph traversal depth for `--graph entry` and `--graph fanout` (`1..64`, default `3`) |
| `--graph-max-nodes <N>` | Maximum nodes emitted in each exported graph (`1..8192`, default `64`) |
| `--graph-format <dot\|svg\|png\|json>` | Graph export format (alias `--format` in `--graph` mode; defaults to `json` in batch mode, else inferred from `--output` extension or `dot` on `stdout`) |
| `--decompile <symbol\|0xVA>` | Repeatable headless native `StructuredPseudoC` decompilation (compatible with `--symbols-file`); supports `--format text`/`c` (annotated C with source provenance) and `--format json` (`peelf_decompile/1`), automatically applying DWARF/PDB parameter & stack-buffer variable names/types when present |
| `--provider <structured\|ghidra-engine>` | Decompiler for `--decompile`. `structured` (default) is the built-in one. `ghidra-engine` is the bundled Ghidra engine. When it cannot finish a function, the output uses the built-in decompiler and a note on stderr gives the reason |
| `--xrefs <sym\|0xVA\|substr>` | Repeatable cross-reference harvester (`peelf_xrefs/1` JSON or `text`) emitting incoming `xrefs_to` (`call`/`jump`/`data_ref` + vtable slots + PLT/IAT thunk aliases + `source_file`/`source_line`) and outgoing `xrefs_from` (`calls`, `imports`, decoded `strings`, `globals`) for functions, imports, vtables, or string literal substrings |
| `--trace-to <sink\|0xVA>` | Repeatable entry-to-sink shortest call-chain tracer (`peelf_trace/1` JSON or `text`) from public entry roots (`main`, exports, `.init_array`/TLS callbacks, RTTI vtable methods, or explicit `--from <entry>`) up to `--max-depth <1..16>` (default `8`), summarizing dominating CFG conditional guard instructions (`cmp`/`test` + branch + arm) at every hop |
| `--from <entry\|0xVA>` | Repeatable explicit entry function selector for `--trace-to` |
| `--max-depth <1..16>` | Maximum call-chain depth for `--trace-to` (default `8`) |
| `--dissect <symbol\|0xVA>` | Repeatable unified `peelf_dissection/1` LLM function dissection bundle (compatible with `--symbols-file`, `--max-instructions <1..4096>`, `--max-xrefs <1..512>`), combining `posture` (`stack_frame_bytes`, `has_stack_canary`, `has_indirect_branch_tracking`, `dangerous_callees`), DWARF/PDB/stack `parameters` & `locals` (`is_buffer`), `xrefs_to`, `xrefs_from`, `cfg_summary` (`loop_headers`, `guard_branches`), `pseudo_c`, and `annotated_disassembly` in a single pass |
| `--script <file.lua>` | Execute a sandboxed Lua 5.4 script (`peelf.*` API) against `<binary_or_dump>` in **read-only mode by default** |
| `--script-allow-mutations` | Explicitly permit `--script` to stage and `peelf.commit()` byte patches and workspace annotations on static binaries |
| `--allow-modified-binary` | In script mode, allow loading a `.peproj` whose recorded source SHA-256 differs from the input binary |
| `--output-binary <path>` | Write committed `--script` byte patches to `<path>` (requires `--script-allow-mutations` and `peelf.commit()`; never overwrites input by default) |
| `--project <workspace.peproj>` | Load existing `.peproj` v2 annotations before `--script` runs and persist committed labels/comments/bookmarks + patch metadata on success |
| `--script-max-instructions <N>` | Override `ScriptLimits::max_instructions` quota for `--script` (default `1000000`) |
| `--script-timeout-ms <ms>` | Override wall-clock execution timeout for `--script` (default `5000`) |
| `--search-root <dir>` | Repeatable sysroot / staging directory prefix for resolving `DT_NEEDED` / DLL dependencies |
| `--include-strings` | Extract and embed printable ASCII/UTF-8/UTF-16 strings in the JSON report |
| `--min-string-len <N>` | Minimum character length for `--include-strings` (default `4`) |
| `--clr` | Parse `.NET` / CLR ECMA-335 metadata and export runtime version, assembly identity, `AssemblyRef` list, `TypeDef`/`MethodDef` counts, and `ImplMap` P/Invoke imports across `text`, `json`, RFC 4180 `csv`, and **SARIF 2.1.0** (`CLR5001` sensitive native P/Invoke warnings, `CLR5002` P/Invoke boundary notes, `CLR5003` metadata anomalies) |
| `--rtti` | Recover C++ RTTI class hierarchies (MSVC & Itanium ABIs), base-class subobjects, and virtual method tables (`vftable` / `_ZTV`) across `text`, `json`, RFC 4180 `csv`, and **SARIF 2.1.0** (`RTTI6001` anomalies, `RTTI6002` `-fno-rtti` orphan vtables, `RTTI6003` multiple/virtual/diamond hierarchies) |
| `--fail-on <none\|error\|warning>` | CI policy gate (`none` default), including YARA-lite match severities:<br/>• `error`: exits `2` on any security `Error` finding, error/high/critical rule match, missing library, arch mismatch, or unresolved symbol<br/>• `warning`: exits `2` on those dependency errors or any security `Error` **or** `Warning` finding or non-informational rule match |
| `-V`, `--version` | Print deterministic version string (`peelf_viewer 1.0.0`) and exit `0` |
| `-h`, `--help` | Print CLI usage and exit `0` |

**Exit Codes**:

- **`0`** — Analysis, `--graph` export, or `--script` execution succeeded and `--fail-on` policy passed.
- **`1`** — Invalid CLI arguments, unreadable/malformed input, unresolved/ambiguous `--symbol` or unavailable Graphviz `dot` for `--graph`, or Lua `--script` syntax/runtime/quota/mutation-permission failure.
- **`2`** — Analysis succeeded, but one or more findings violated `--fail-on error` or `--fail-on warning`.

Audit options (`--compare`, `--search-root`, `--include-strings`, `--min-string-len`, `--rules`, `--no-builtin-rules`, `--clr`, and `--fail-on`), `--graph` options (`--graph`, `--symbol`, `--graph-depth`, `--graph-max-nodes`, `--graph-format`), and `--script` options are mutually exclusive modes. All three modes accept `--slice` and `--output` (`--format` is also accepted as an alias for `--graph-format` in `--graph` mode). `--graph` and `--script` require an input binary path. Mutation permission permits staging; a successful `peelf.commit()` is also required to persist changes.

### 14.2 Common Headless Recipes

Replace the example binary paths with your own. Save the read-only Lua example above as `inspect.lua`; `patch_and_label.lua` below represents a script you supply that stages changes and calls `peelf.commit()`.

```bash
# 1. Full JSON audit of a release binary with custom sysroot dependency resolution
peelf_viewer --headless ./build/my_service \
  --sysroot /opt/my_service --loader-profile glibc \
  --format json --output audit.json --fail-on error

# 2. Audit a specific Universal Mach-O slice & emit OASIS SARIF 2.1.0 for GitHub Code Scanning
peelf_viewer --headless ./macos/MyApp.app/Contents/MacOS/MyApp \
  --slice arm64 --format sarif --output results.sarif --fail-on error

# 3. Automated release-vs-previous binary comparison in CI
peelf_viewer --headless ./release/v1.1/app.exe \
  --compare ./release/v1.0/app.exe \
  --format json --output diff_v1.0_v1.1.json

# 4. Read-only batch Lua 5.4 inspection script emitting structured JSON
peelf_viewer --headless ./build/my_service \
  --script ./inspect.lua --format json

# 5. Transactional headless Lua patching + .peproj annotation update
peelf_viewer --headless ./firmware.elf \
  --script ./scripts/patch_and_label.lua \
  --script-allow-mutations \
  --output-binary ./firmware.patched.elf \
  --project ./firmware.peproj --format json

# 6. Scan a binary or offline crash dump with custom YARA-lite rules & gate CI on matches
peelf_viewer --headless ./suspect_sample.exe \
  --rules ./rules/packers_and_crypto.yar \
  --format sarif --output signatures.sarif --fail-on warning

# 7. Export entry reachability call graph (SVG) & symbol neighborhood fan-out (JSON)
peelf_viewer --headless ./build/my_service \
  --graph entry --graph-depth 4 --graph-max-nodes 96 --output entry_calls.svg
peelf_viewer --headless ./build/my_service \
  --graph fanout --symbol parse_header --graph-format json --output fanout.json

# 8. Export intra-procedural function CFG by symbol name or stripped hex VA (DOT / PNG)
peelf_viewer --headless ./build/my_service \
  --graph cfg --symbol 0x4012a0 --graph-format dot --output sub_4012a0.dot

# 9. Batch multi-kind / multi-symbol graph export + external read-only debug symbols
peelf_viewer --headless ./sandbox/my_service.stripped \
  --debug-file ./symstore/my_service.debug \
  --graph fanout,cfg --symbols-file ./targets.txt \
  --graph-format json --output batch_graphs.json

# 10. Headless native StructuredPseudoC decompilation, xrefs, sink call-chain trace & LLM dissection
peelf_viewer --headless ./build/my_service --decompile handle_request --format json
peelf_viewer --headless ./build/my_service --decompile handle_request --provider ghidra-engine
peelf_viewer --headless ./build/my_service --xrefs popen --format json
peelf_viewer --headless ./build/my_service --trace-to popen --max-depth 8 --format json
peelf_viewer --headless ./build/my_service --dissect handle_request --output dissect.json
```

### 14.3 GitHub Actions workflow example

This template requires a runner with the [build prerequisites](../README.md#prerequisites), a built target binary at the indicated path, and code-scanning upload access. Adjust the target build/download step for your project.

```yaml
name: Binary Hardening Audit
on: [push, pull_request]

jobs:
  security-audit:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4

      - name: Build Headless Auditor
        run: |
          cmake -S . -B build-cli -G Ninja -DCMAKE_BUILD_TYPE=Release -DPEELF_BUILD_GUI=OFF -DPEELF_BUILD_TESTS=OFF
          cmake --build build-cli --target peelf_viewer

      - name: Audit Release Artifacts & Emit SARIF 2.1.0
        continue-on-error: true
        id: audit
        run: |
          ./build-cli/apps/viewer/peelf_viewer --headless ./path/to/target_binary \
            --format sarif --output binary-audit.sarif --fail-on error

      - name: Upload SARIF to GitHub Code Scanning
        if: always() && hashFiles('binary-audit.sarif') != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: binary-audit.sarif

      - name: Enforce Hardening Gate
        if: always() && steps.audit.outcome != 'success'
        run: exit 2
```

### 14.4 Whole-image index

`peelf-index` traces static calls without running the program. Build target `peelf_index` with `PEELF_BUILD_INDEX` and `PEELF_BUILD_ANALYSIS` enabled. See the [index reference](index/README.md) for build commands, manifests, query selectors and [SQLite views](index/schema.sql).

By default, final exports and merges check SQLite integrity and foreign keys before publication. For earlier access to **provisional** results, add `--validation deferred`, then run `peelf-index validate --output DIR` on the same offline index. Keep its result with the matching database hash. See [deferring final validation](index/README.md#deferring-final-validation) for requirements and failure handling.

On 64-bit Windows, `export`, `merge` and `validate` can [measure committed SQLite reads](index/README.md#measuring-mapped-reads-on-64-bit-windows) with `--validation-io buffered` or `--validation-io mapped`. The experimental mapped mode temporarily caps the process working set at 1 GiB or less. It does not change which checks run. Buffered I/O remains the default.

**Find calls from `driver`.** Run this [example](../tests/fixtures/debug_calls/debug_calls.c) from the repository root in PowerShell with `peelf-index` on `PATH` and a fresh output directory:

```powershell
$sample = 'tests\fixtures\debug_calls\debug_calls-x64'
peelf-index export --image "$sample.exe" --debug "$sample.pdb" --output out\guide-audit
@'
{"request":"identity","scope":"build","question":"verify-build","gap_detail":"grouped"}
{"request":"out","scope":"image-1","question":"callees-of","name":"driver","limit":5,"gap_detail":"grouped"}
'@ | peelf-index query --output out\guide-audit
```

PE debug evidence requires a matching PDB (GUID and age). For embedded DWARF use `--image "$sample.elf"` alone; for separate DWARF add `--debug` with the matching file (build ID or debug-link CRC). The indexer does not discover dependencies on disk. Use `--manifest build.json` instead of `--image` and `--debug` to list images and pin their hashes.

The default `audit` scans executable sections. Exit **3** means incomplete evidence here. If `manifest.json` says `finished:true`, you can still query `index.sqlite`. Check identity, coverage and gaps. Each JSON Lines request ends with a `summary`; repeat the request with its `continuation` for another page. `query_complete` does not imply complete build coverage.

For larger builds, `--threads 8` shares up to eight workers across images, transfer scans and shard writes. It does not require eight shards. Add `--timings phases` to `export` or `merge` to see [per-phase times](index/README.md#determinism-failure-and-scale-gates) in microseconds as JSON Lines on stderr.

**Compare a direct call and its callback.** The first site is in `driver`; the second is inside `apply`. For other builds, copy `site` from `callees-of`: the instruction's image-relative byte offset in 16 lowercase hex digits. `image-1` is the single-image scope.

```powershell
@'
{"request":"direct","scope":"image-1","question":"call-targets","site":"0000000000001131","gap_detail":"grouped"}
{"request":"callback","scope":"image-1","question":"call-targets","site":"000000000000109c","gap_detail":"grouped"}
'@ | peelf-index query --output out\guide-audit
```

`matched` means a query found a record, not that it proved a target. Inspect the operand and `thunks` for evidence. Here `exact` identifies `apply` as the direct destination. The callback is `open`: `compare_keys` is a candidate, but `reason` explains why other inputs cannot be ruled out. `closed` means a complete set under the listed `assumptions`. Count distinct target bodies, not paths or names. Even an exact destination does not prove a tail call or runtime execution.

**Follow a split.** Read `flow_status` first: `exact` identifies a proven destination, `inferred` gives candidate bodies, `external` stops at an unbound import and `unresolved` has no such evidence. A bound import still has `external_boundary:true`. With `runtime_choice:true`, check `choices` for the basis and match `pointer_paths` or `receiver_paths` to `targets` by `body_id`. A path with `path_gap:"unknown_arm"` has no body to follow. The other arm can still be useful. `false` means no supported split was found, not that the result is unique.

For example, walk both levels from `driver` in a functions index:

```powershell
peelf-index export --mode functions --image "$sample.exe" --debug "$sample.pdb" --output out\guide-graph
'{"request":"walk","scope":"image-1","question":"walk-functions","name":"driver","direction":"callees","depth":2,"gap_detail":"grouped"}' | peelf-index query --output out\guide-graph
```

Use an edge's `image_id` and `site` in `call-targets` to see all its siblings. Follow `target_body_id` with another walk using `body_id` in place of `name`. `proof_status` and `proof_reason` describe the strict site answer, not which branch ran. See [runtime choices](index/README.md#runtime-choices) for limits and older indexes.

**Follow a call into a DLL.** `external_targets` lists imported functions that a virtual call or pointer can reach, with the module, name or ordinal, and `provider_status`. You see them even if the DLL is not in the build. To continue into its code, add the DLL and its PDB to the manifest with both hashes and export again. Forwarded exports are followed through every module you supply. `bound` and `candidate` link to a body; the other values say where the chain stopped. While one alternative has no body, the top-level `destination_location` is null: read each entry in `destinations` instead. A listed DLL is a possible provider, not proof of what Windows loads. See [imported targets and providers](index/README.md#imported-targets-and-providers).

**Stop at the DLL boundary.** With `--mode functions`, set `"extraction":"metadata"` on a PE provider in a [mixed manifest](index/README.md#metadata-only-pe-providers). Leave it off the client. You can still follow imports, forwarders and virtual slots into the DLL, but its function bodies are not scanned. Expect exit **3** and `provider_metadata_only` gaps. On x86 and x64, the indexer checks each distinct address outside recorded ranges reached from exports, virtual slots, thunks and their direct jump chains. A cycle supplies no target. Re-export older indexes with `provider_probe_limit` to a fresh directory to remove the old cutoff. To trace calls inside the DLL, remove `extraction` or set it to `"full"` before exporting.

**Which copy of a DLL would Windows use?** Pin the images and declare `loader_contexts` in the build manifest. The indexer never runs the target or searches the host for DLLs. In the [example context](index/README.md#windows-dll-provider-predictions), `app` imports `work` from `plug.dll`:

```powershell
peelf-index export --mode functions --manifest build.json --output out\guide-dll
'{"request":"which","scope":"app","question":"import-providers","library":"plug.dll","name":"work","context":"application"}' | peelf-index query --output out\guide-dll
```

Read `hops` to see why the application copy wins over the system copy. `predicted` depends on the listed `assumptions`; `open` gives the stopping reason. An omitted search stage is unknown, not empty. Without contexts, omit the `context` filter to see name candidates only.

`call-targets` shows `loader_predictions` when contexts were supplied. Two copies of one DLL alone do not set `runtime_choice`. A prediction never proves a call target, but a contradiction can reopen a proof with `loader_context_conflict`. Re-export to a fresh directory to use `import-providers` on an older build or change the target facts.

**See which virtual targets are missing.** In `call-targets`, `unresolved_slot_count` counts unresolved slots in recorded tables. `unrecorded_class_count` counts class names for which the index could not identify an applicable table. Check `unresolved_receivers` for the reason, slot and public names where known. If `library` names a module, add its DLL and PDB to continue. That is a lead, not a target. The class can be abstract, and the module may have no function for this call. See [virtual alternatives without a body](index/README.md#virtual-alternatives-without-a-body).

**Cross a `catch` block.** On x64 PE, a graph walk also shows where an exception can go: rows with `entity:"exception_transfer"` link a function to its catch, cleanup, filter and `__finally` code. They are not calls and do not mean that an exception was thrown. A call after a `switch`, a loop or a `catch` lists each function that some path can supply. `open_flow` in `lookup-function` or on a call marks code with an entry the indexer could not identify; nothing carried into it in a register is reported as exact. See [control flow and exceptions](index/README.md#control-flow-and-exceptions).

**Find entry points and stored addresses.** A functions index answers `roots` and `address-uses-of` too. `roots` lists the image entry, exports, TLS callbacks, initializers and exception handlers. `address-uses-of` shows which instruction, table or relocation holds a function's address. These are leads, not calls. Check `evidence_scope` per image: `recorded_functions` covers recorded ranges, while `provider_metadata` omits the function scan. Neither searches all data, so zero rows prove nothing. See [entry points and address uses](index/README.md#entry-points-and-address-uses).

```powershell
@'
{"request":"entries","scope":"image-1","question":"roots"}
{"request":"uses","scope":"image-1","question":"address-uses-of","name":"apply"}
'@ | peelf-index query --output out\guide-graph
```

**Find code boundaries.** Set `code_owner` on each known image in the build manifest, for example `"application"` for your EXE and `"third_party"` for a supplier DLL. Use [contribution rules](index/README.md#code-ownership-and-physical-calls) for mixed images. Unidentified code stays `unknown`. A statically linked CRT function can be `microsoft_runtime` inside a `pe_exe`.

```powershell
@'
{"request":"fn","scope":"image-1","question":"lookup-function","name":"apply"}
{"request":"site","scope":"image-1","question":"call-targets","site":"0000000000001131"}
{"request":"data","scope":"image-1","question":"lookup-variable","name":"sink"}
'@ | peelf-index query --output out\guide-graph
```

Compare `caller_code_provenance` with each `destinations[].code_provenance`. Read `dispatch_kind` alongside `raw_dispatch`: a direct instruction can enter an import thunk. `source_location` identifies the instruction; each `destination_location` identifies a body in **its own** module. Even in a callers walk these are not reversed. An unbound `requested_import` can hint at `windows_os` but has no physical provider. This does not show an observed OS transition.

For a parameter, send `{"request":"arg","scope":"image-1","question":"symbol-detail","name":"apply","local":"function"}` with the original `--image` and `--debug` pair. A variable's `code_provenance` describes the declaration, not where its value or pointee came from. Passing a callback is not calling it. Re-export to a fresh directory for the new data, ownership and location evidence.

**See why a virtual call omits a sibling override.** On Windows x64, use `call-targets` on `step()` inside `Left::run`. Even if `Base` declares `step`, evidence that the call uses `Left`'s own `this` can rule out a sibling's table. Each `receiver_limits` entry names the declaring and enclosing classes and counts `excluded_tables`, not functions. An empty or absent list does not mean every possible implementation was found. See [the conditions](index/README.md#narrowing-by-the-calling-class).

**Check which base owns a slot.** For `D : A, B`, byte offset 8 can name different methods in the two base tables. On Windows x64, compare `receiver_adjustment` in `site_types` or `argument_signatures` with `receiver_paths[].receiver_offset`. The first is the byte offset in the class named by the signature; the second is the position in a particular complete object. A null PDB adjustment is unknown, not zero. If `unresolved_receivers` says `subobject_not_identified`, the index could not locate that receiver. It does not substitute the primary table. See [adjusted receivers](index/README.md#adjusted-receivers).

**Check a saved virtual call.** In `p->pick(left())`, the compiler can save the target before calling `left`. On Windows x64, look for `vfptr_load`, `slot_load` and `spill` in `receiver_paths`. Even if a loop passes `&buffer[i]` to a helper, a typed member call can still list local candidates in `targets` and imported alternatives in `external_targets`. The [saved target](index/README.md#saved-virtual-targets) leaves the result `open`: neither the saved word nor the receiver is known to be unchanged.

MSVC functions exports also use alternate PDB publics and module data symbols for local classes, anonymous namespaces and lambda-based implementations. Overrides on simple types inside two nested anonymous namespaces can now appear alongside the base implementation.

`receiver_table_missing:true` on a site or graph edge warns that an applicable x64 PE virtual table was independently identified but omitted. It does not supply another target. False does not guarantee completeness, especially without RTTI or relocations. Indexes predating the warning omit it. Indexes predating `receiver_adjustment` omit that field and retain their original targets. **Re-export to a fresh directory** for corrected calls, warnings and argument paths.

| Question | What to inspect |
|---|---|
| Which override fits? | On x64, `virtual-paths` links receiver types and slot loads to compatible tables and bodies. Check `contexts` in `call-targets` for logical callers sharing an instruction. A compatible slot does not identify the live object. |
| What was passed? | Compare `argument_signatures` with `abi_inputs` and `actual_arguments` for Windows x64 or System V AMD64. `frame_address` is an address in the frame, not the value stored there. A `stack_load` can be unconditional even when the value varies. Check `argument_registers` and `stack_argument_paths` for `selector_site`, `taken` and each `value`. A null selection value is an unknown arm. See the [examples](index/README.md#destination-and-argument-evidence). |
| Where did a pointer go? | `pointer-writes` traces possible origins. `argument_escapes` separates forwarding, return, writes through parameters and image stores. A store does not prove lifetime. Query `callback-invocations` by `registration_site` or invocation `site`; registration alone is not execution. The write can be in another module, so read `write_site` with `write_image_id`. `kind:"field_writer"` in `pointer_paths` is a function stored in the same field of the same class, perhaps in another object. [Pointer paths](index/README.md#pointer-paths) explains the steps and their limits. |
| Which modules might supply a function? | `dependencies` lists PE imports, delay imports and ELF `DT_NEEDED` requests by library. Use `import-providers` for a PE import by name or ordinal and its conditional prediction per target. |
| Who else can call this body? | In `callers-of`, `scope` selects the callee; callers may come from other listed images. `caller-inventory` shows blockers. `no-other-callers` applies only to static body entries in a fully covered, pinned x64 PE audit under stated assumptions. Neither zero rows nor `unknown` proves absence. |
| Was a function removed? | `function-state` distinguishes inline-only definitions, folded bodies and split ranges. `no_body_found` is not removal. For `explain-presence`, supply `context`, `compiler_id` and source `digest`. `absent_in_scope` requires affirmative [removal evidence](index/README.md#scoped-removal) in every expected image. |

**Graph walks and protections.** Export to a new directory with `--mode functions` to scan recorded function ranges only. Select a `name` or `body_id` for either query:

- `walk-functions` follows `callers` or `callees` (set `direction` and a positive `depth`).
- `lookup-function` reports ranges, signatures and `protections`: PE CFG, Guard membership and CET compatibility, or ELF IBT and shadow-stack properties. For x64 PDB frame, cookie and variable locations, pass the same `--image` and `--debug` to `query` and request `symbol-detail`. These records do not prove per-variable protection or runtime enforcement.

---

## 15. Troubleshooting

| Symptom / Question | Cause & Resolution |
|---|---|
| **Linux live attach or opt-in `ptrace` says `Permission denied (EPERM)`** | Linux Yama LSM restricts non-child `ptrace` / `/proc/<pid>/mem` reads by default (`kernel.yama.ptrace_scope = 1`). Attach to processes you launched, run with `CAP_SYS_PTRACE`, or temporarily allow same-UID attach during local debugging via `sudo sysctl -w kernel.yama.ptrace_scope=0`. |
| **Ghidra decompilation fails or is slow on WSL2** | Verify the Ghidra root and Java executable in **Backend settings** and check that Java meets the installed Ghidra release’s requirements. On WSL2, ensure neither `XDG_CACHE_HOME` nor the target binary resides on `/mnt/c` (cross-filesystem I/O can slow analysis). For a local alternative, select **Structured Pseudo-C (built-in)** or click **Decompile with Structured Pseudo-C** after a failure. |
| **`Patch Set` says `Assembler Unavailable` on ARM64 / RISC-V / MIPS / PowerPC** | `x86` and `x86_64` assemble in-process via `AsmTK`, whereas non-x86 targets invoke `llvm-mc`. Install LLVM (`sudo apt install llvm-18` or add `llvm-mc` to `PATH`) and re-select the instruction. |
| **`PE1005` (`SignBinaryWithAuthenticode`) shows `[NOTE]` instead of `[PASS]` on Linux** | Expected design: on Linux/WSL2, PE / ELF Explorer validates the structural `WIN_CERTIFICATE` table (`Note: Authenticode certificate present, cryptographic chain unverified on non-Windows host`) rather than falsely claiming cryptographic `WinVerifyTrust` verification. Run on Windows to evaluate OS root-store trust. |
| **PDB file is rejected when using `File > Open Debug Symbols...`** | Check the **Log** panel: `debug_symbols.cpp` verifies the MSF 7.00 `RSDS` **GUID and Age** against the binary's `IMAGE_DEBUG_DIRECTORY`. Ensure the `.pdb` came from the exact same link invocation as the `.exe`/`.dll`. |
| **Headless CLI fails to start on a minimal Docker container** | Make sure you pass `--headless` (or build with `-DPEELF_BUILD_GUI=OFF`). The launcher uses its headless targets. The `--headless` path does not load `libpeelf_gui.so`, `libvulkan.so.1`, or X11/Wayland libraries. |
| **Panels look crowded or moved off-screen after resizing monitors** | Click **View > Reset Layout** to rebuild the default dockspace and adjust **View > Interface scale**  for HiDPI displays. |
