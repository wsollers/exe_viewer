# Third-Party Dependencies

This project does **not** vendor third-party source into this directory. All
third-party libraries are fetched and built automatically by CMake `FetchContent`
at configure time, driven by `dependencies.cmake` in this folder (which the
top-level `CMakeLists.txt` includes).

There are therefore **no** `glfw/`, `imgui/`, `Vulkan-Headers/`, etc.
subdirectories to populate, and no vendoring step to run.

## What gets fetched (`dependencies.cmake`)

| Library | Version / ref | Notes |
| --- | --- | --- |
| GLFW | `3.4` | Windowing/input. Docs, tests, examples, install disabled. |
| Dear ImGui | `docking` @ `2af6dd96` (pinned) | Built here as a static `imgui` target with the GLFW + Vulkan backends; links `glfw` and `Vulkan::Vulkan`. |
| nativefiledialog-extended (NFD) | `v1.2.1` | Native open/save file dialogs (`nfd` target). |
| Capstone | `5.0.6` | Disassembler. Static only; X86, ARM, ARM64, MIPS, PowerPC, and RISC-V enabled. |
| SQLite | `3.50.4` | Public domain amalgamation, pinned by SHA-256; static, extension loading omitted. Only for `PEELF_BUILD_INDEX`. |
| zlib | `1.3.1` | Expands compressed debug sections. Only the sources that inflate are built, statically (`debug_compression.cmake`). |
| Zstandard | `1.5.6` | Same purpose. Only the decompressor is built, statically (`debug_compression.cmake`). BSD licence. |
| AsmJit | `0bd5787b` | Optional assembly-to-bytes dependency when `PEELF_ENABLE_ASMTK=ON`; built static with tests/install disabled. |
| AsmTK | `1261a46f` | Optional assembly parser frontend when `PEELF_ENABLE_ASMTK=ON`; built by the project from its small source list because upstream currently requires newer CMake than this project. |
| Graphviz | `13.0.0` | Optional. Enable with `PEELF_ENABLE_GRAPHVIZ=ON` to fetch upstream Graphviz source for future DOT rendering hooks; default builds still emit DOT without requiring Graphviz. |
| Ghidra decompiler | `12.1.4` @ `8b6bbb85` | Native decompiler sources and processor descriptions for `peelf_ghidra_engine`, enabled by `PEELF_BUILD_GHIDRA_ENGINE=ON` (default). See `ghidra_engine.cmake`. Only about 24 MB of the repository is downloaded. Apache 2.0: its `LICENSE` and `NOTICE` are installed with the processor descriptions. |

> **Reproducibility note:** Dear ImGui is pinned to a specific `docking`-branch
> commit (`2af6dd96`, 2026-06-04), verified to contain the Vulkan-backend
> `ImGui_ImplVulkan_InitInfo` fields the viewer uses. To move it, pick a newer
> docking commit and re-verify those fields in `backends/imgui_impl_vulkan.h`
> (see the comment in `dependencies.cmake`).

## Not fetched: the Vulkan SDK

`dependencies.cmake` calls `find_package(Vulkan REQUIRED)`, so the Vulkan loader
and headers come from an installed **Vulkan SDK** (LunarG), not FetchContent. The
commented-out `Vulkan-Headers` block is intentionally disabled. Install the SDK
and ensure `VULKAN_SDK` is set (the installer does this).

## How it's used

The top-level `CMakeLists.txt` does:

```cmake
include(third_party/dependencies.cmake)
```

after which targets can link `glfw`, `imgui`, `nfd`, `capstone`,
`peelf::asmtk`, `peelf::graphviz`, and `Vulkan::Vulkan`. The **first** configure clones and
builds the mandatory dependencies, so it takes noticeably longer than subsequent
configures. `peelf::asmtk` and `peelf::graphviz` are always available as interface targets; with
`PEELF_ENABLE_ASMTK=ON`, CMake fetches and builds the pinned AsmJit/AsmTK sources. With
`PEELF_ENABLE_GRAPHVIZ=ON`, CMake also fetches the pinned Graphviz source tree.

## Legacy scripts

The helpers under `../scripts/` (`bootstrap_deps.ps1`, `bootstrap_deps.sh`,
`getdeps.ps1`) are from an earlier *vendoring* approach and are **no longer used
or supported** — they fetch different versions and would write a different
`dependencies.cmake` / `README.md` than the build actually uses. Do not run them.
See `../scripts/README.md`.
