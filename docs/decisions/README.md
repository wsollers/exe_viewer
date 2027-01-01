# Decisions

One short file per decision that later work must respect. Open only the one your task touches.

| Topic | Where |
|---|---|
| Whole-image build evidence: static attribution and observations are independent | [Index design](../index/README.md#data-flow-and-evidence) |
| Final SQLite checks: full by default, explicit deferral with a hash-bound postmortem | [Index validation](../index/README.md#deferring-final-validation) |
| Offline DLL provider predictions are separate from program dispatch and do not establish call proofs | [Windows DLL provider predictions](../index/README.md#windows-dll-provider-predictions) |
| Metadata-only providers: follow distinct jump-stub addresses without a fixed cap | [2026-12-31](2026-12-31-distinct-provider-probes.md) |
| Superseded: probe imported exports first within a fixed limit | [2026-12-30](2026-12-30-imported-exports-first.md) |
| Decompiler engine: bundle Ghidra's, not Rizin | [2026-12-24](2026-12-24-ghidra-engine-over-rizin.md) |
| Symbol downloads: only on request, through `curl` | [2026-12-24](2026-12-24-symbol-downloads-on-request.md) |
| Process sampling: one foundation for all monitoring | [2026-12-24](2026-12-24-one-process-sampling-foundation.md) |
| Offline operations: debug file mismatches, Lua dispatch, exit codes, duplicate names | [Operations handoff](../architecture/operations/handoff.md#decisions) |
| Core dump gaps, saving through links, PDB reader, library search order, snapshot defaults | [WU-51A integration record](../architecture/wu-51a-integration/README.md#decisions) |
| Module ownership and dependency direction | [Repository structure](../architecture/REPOSITORY_STRUCTURE.md#ownership-decisions) |
| Early product choices: GUI stack, platforms, toolchains, live process and patching limits | [ToDo.md, section 2](../../ToDo.md#2-key-decisions--open-questions) |

## Adding one

Name it `YYYY-MM-DD-topic.md` and add a row here. Keep it under about 20 lines: what was chosen, who decided, why, what was rejected, and a link to the evidence. Record settled choices only. Status, plans and open questions belong in [ToDo.md](../../ToDo.md).

If a decision changes, write a new file and mark the old one as superseded with a link. If a decision is already recorded in a design document, add a row that points to it and do not copy it.
