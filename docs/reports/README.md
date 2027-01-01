# Reports

Dated audits, comparisons and final reports. Each one describes the revision it names and is not updated later. Open one only when your task needs it.

| Report | Look here for |
|---|---|
| [2026-12-23 C++23 audit](2026-12-23-cpp23-audit.md) | Known defects by ID (P1-xx, P2-xx), with location, consequence and suggested fix |
| [2026-12-24 System Monitor](2026-12-24-system-monitor.md) | What was delivered, tested and left out |
| [2026-12-24 Decompiler approach](2026-12-24-decompiler-approach.md) | Measurements of Ghidra, Rizin and the bundled engine, the risks and the plan |
| [2026-12-24 Bundled Ghidra engine](2026-12-24-bundled-ghidra-engine.md) | What was delivered, timings, comparison with Ghidra Headless and known gaps |
| [2026-12-24 WU-60 review](2026-12-24-wu60-review.md) | Symbol downloads, dump stacks, malformed debug data and regression tests |
| [2026-12-28 Function-index diagnostics](2026-12-28-index-diagnostics.md) | Static calls and arguments on three local builds, measured receiver candidates by original cohort, shared layout costs and remaining gaps |
| [2026-12-28 Integrated index comparison](2026-12-28-index-integration.md) | Compiler scores, fixed PE cohorts, ELF changes, resource measurements and full one- versus eight-thread comparison |
| [2026-12-29 Offline call graph](2026-12-29-index-call-graph.md) | Seven call graph improvements, targets gained and lost, review findings, validation and remaining limits |
| [2026-12-31 Metadata-only PE jump probes](2026-12-31-provider-probes.md) | Late virtual slots and synthetic old/new time and memory measurements |
| [2026-12-31 SQLite validation memory pressure](2026-12-31-sqlite-validation-investigation-prompt.md) and its [diagram](2026-12-31-sqlite-publication-stop.mmd) | A 17 GB export at `d12c166d` stopped by a low-memory guard during final validation: server and replay measurements, open questions and the interim decision |

Name a new report `YYYY-MM-DD-topic.md`, state the revision it describes, and add a row here. This repository is public, so leave out secrets, machine names and private links.
