# WU-51A · Three parallel assignments

Give each agent **one linked brief**. Each brief includes its own instructions and can be handed over independently. All three agents can start from the same checkout in separate worktrees. One agent working alone should take them in the order below.

| Unit | Assignment | Exclusive output under `docs/architecture/` | Reviewer | Final step |
|---|---|---|---|---|
| 1 | [Shared file services](01-file-services.md) | `file-services/` | Projects and editing owner | [Re-scan changed code](../../../CODE_GUIDELINES.md#final-review) |
| 2 | [Cross-host image and symbol resolution](02-cross-host.md) | `cross-host/` | Image and symbol provider owners | [Re-scan changed code](../../../CODE_GUIDELINES.md#final-review) |
| 3 | [Windows and Linux process sampling](03-process-sampling.md) | `process-sampling/` | Snapshot and System Monitor owners | [Re-scan changed code](../../../CODE_GUIDELINES.md#final-review) |

**Expected result** — three reviewable contracts, evidence from current code and executable examples before production implementation begins. Existing offline operation and shared execution assignments remain separate. No agent owns another team's output.

## Coordination

| Decision | Authority | How other units proceed in parallel |
|---|---|---|
| Native host paths, byte lifetime and file transactions | Unit 1 | Unit 2 uses opaque artifact IDs in fixtures until the byte-source interface is reviewed. |
| Target paths, artifact identity, format and symbol matching | Unit 2 | Unit 1 treats target names as opaque data. Unit 3 records a module identity reference only when available. |
| Process instance identity, observation interval and metric availability | Unit 3 | Unit 2 models recorded modules using capture IDs. It never queries a live host to fill missing facts. |
| Cross-team types, public names, CMake changes and final approval | Integration owner | Each agent lists unresolved decisions in its handoff. No agent creates a competing shared header. |

## Integration review

1. Verify all three submissions identify the same baseline or explain differences. Review Unit 1's byte lifetime and transaction failure guarantees before accepting the Unit 2 adapter proposal.
2. Walk one example across units. A Windows recording names a DLL, the Linux viewer resolves a matching captured artifact, and a missing page stays unavailable. Repeat with an ELF shared object on Windows. Require distinct evidence for captured and file-backed bytes. A same-named host artifact or reused PID must never supply missing evidence.
3. Run the following checks from the repository root after receiving the submissions. Each validator must also work outside the repository root and must fail when an expected result is intentionally corrupted in a temporary copy.

```sh
python -B docs/architecture/file-services/validate.py --self-test
python -B docs/architecture/cross-host/validate.py --self-test
python -B docs/architecture/process-sampling/validate.py --self-test
python -B tests/contracts/module_boundaries.py
git diff --check
git status --short
```

4. Require a disposition for every disputed field, dependency and side effect. Return any unsupported claim to its owner. Record the remaining implementation tasks and review decisions before updating the shared TODO. These three units cover part of WU-51A. System Monitor presentation, remote transport, the full operation inventory and scheduler implementation have their own scopes.
5. Before committing, [re-scan changed code](../../../CODE_GUIDELINES.md#final-review) and record the results.
