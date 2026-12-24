# Bundle Ghidra's decompiler engine, not Rizin

**Decided by William on 2026-12-24.**

**Choice.** Build Ghidra's own C++ decompiler into a separate helper program that ships with exe_viewer.

**Why.** Rizin with rz-ghidra wraps the same engine. Using the engine directly gives the same kind of output without Java, Rizin or a separate install.

**Limits.**

- Keep every existing backend, and repair the current Ghidra Headless backend for position-independent ELF files.
- Do not change the default backend until its results have been compared with Ghidra Headless.
- Keep the engine in its own process. It holds global state and can run for a long time on bad input.

**Rejected.** Adding Rizin as an external program, and only repairing the current backend.

**Evidence.** [Decompiler approach report](../reports/2026-12-24-decompiler-approach.md).
