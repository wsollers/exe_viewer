# Agent instructions

exe_viewer (PE / ELF Explorer) is a C++23 tool for Windows and Linux that takes executables and live processes apart. These instructions apply to every coding agent.

## Look things up only when you need them

Do not read the documents below up front. They are long, and most tasks need one or two of them. Find the row that matches your question, open that file, and search for the section you need.

| When you need | Look in |
|---|---|
| Which library owns some code, or may depend on another | `docs/architecture/REPOSITORY_STRUCTURE.md` |
| Where a file moved in the reorganization | `docs/architecture/SOURCE_MAP.tsv` (search for the old path) |
| How a subsystem works, data flow, threading | `docs/ARCHITECTURE.md` |
| Commands, panels, shortcuts and CLI options | `docs/USER_GUIDE.md` |
| Prerequisites, build presets and options | `README.md`, from "Prerequisites" to "Build options" |
| Review checklist and required checks | `docs/CODE_GUIDELINES.md` |
| Instructions for a code review of the project, one area or a diff | [`CodeReview.MD`](CodeReview.MD) |
| Instructions for checking and updating the documentation against the code | [`DocumentationValidationAndUpdate.MD`](DocumentationValidationAndUpdate.MD) |
| What is planned, open or done, by ID (`WU-`, `SM-`, `RA-`) | `ToDo.md` (search for the ID, never read it whole) |
| Specs of planned features | `docs/ROADMAP_DESIGN.md` |
| Why something was chosen, or whether it is already settled | `docs/decisions/README.md` (an index) |
| Past audits, measurements and final reports | `docs/reports/README.md` (an index) |
| Modular architecture and multicore plan (WU-51) | `docs/MODULAR_ARCHITECTURE.md` |
| Contracts and task lists of one WU-51A package | `docs/architecture/<package>/`, starting with its `README.md` or `handoff.md` |
| System Monitor and process sampling | `docs/SYSTEM_MONITOR.md`, `docs/architecture/process-sampling/handoff.md` |
| Remote agent | `docs/REMOTE_AGENT.md` |
| Whole-image index, evidence, transfers, queries and acceptance | `docs/index/README.md` |
| Third-party code and test fixtures | `third_party/README.md`, `tests/fixtures/README.md` |

Before you reopen a design question, check the decisions index for that topic.

## Working rules

- **No pull requests.** Commit finished, tested work and merge it to local `main`. Push to `origin` only when William asks.
- **Protect other work.** Several agents share this repository. Run `git status` first. Never reset, discard, overwrite or commit changes you did not make. Use a separate branch and worktree for larger work.
- **Review before every commit.** Follow the final review in `docs/CODE_GUIDELINES.md`.
- **Test every change to code.** Add tests with it, and pass the full CTest suite before it is merged. Say which platform you tested and what you skipped.
- **Move code directly.** Leave no compatibility shims, forwarding headers or duplicate implementations behind.

## Build and test

Windows, in PowerShell with Visual Studio 2022 installed:

```powershell
cmake --preset msvc-debug
cmake --build --preset msvc-debug
ctest --test-dir out/build/msvc-debug -C Debug --output-on-failure
```

Linux, with Clang 18:

```sh
cmake --preset clang18-debug
cmake --build --preset clang18-debug
ctest --test-dir out/build/clang18-debug --output-on-failure
```

Add `-DPEELF_BUILD_GUI=OFF` to the first command to build without the Vulkan SDK.

## Keep the record current

Commit these together with the work they belong to:

- **A settled decision** that later work must respect: a short file in `docs/decisions/`.
- **An audit, comparison or final report**: a dated file in `docs/reports/`.

Each folder's `README.md` gives the format and holds the index. Add your row there. Do not commit status updates or scratch notes. If you add a document that others will need to find, add one row to the table above, and keep this file short.
