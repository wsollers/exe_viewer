# Remote sessions · WU-51A

This proposal translates [the remote agent brief](../../REMOTE_AGENT.md) into ownership and acceptance decisions for `a785a6e`. The [offline C++ demonstration](offline-demo.md) exercises monitoring, passive inspection, loss and recording replay with a fake endpoint. The Python traces below cover the broader policy model. There is no listener, native attachment, credential handling or network client. The [local worker protocol](../../MODULAR_ARCHITECTURE.md#worker-process-and-publication-rules) has a different trust boundary and no remote authority.

## Responsibilities and permissions

The viewer initiates a visible connection to an explicitly configured endpoint. CLI, GUI, TUI and Lua use the same application session. The target owner starts a foreground agent with access disabled by default. The operator enables a named peer, permitted scope, expiry and individual services. A headless viewer needs prior consent. Never auto-start, elevate or install on another host.

The [protocol](PROTOCOL.md) carries typed, bounded records. Keep native handles with their owning provider behind the [runtime](../../../libs/runtime/include/peelf/runtime/contracts/process.hpp) and [debugger](../../../libs/runtime/include/peelf/runtime/debugger/debugger.hpp) contracts. The [GDB provider](../../../libs/runtime/include/peelf/runtime/gdb/gdb_remote.hpp) is independent. The viewer owns storage, [monitor history](../system-monitor/README.md), symbol resolution, scripts, indexing, disassembly and decompilation. Resolve captured modules through the [artifact owner](../../SHARED_SERVICES.md#windows-and-linux-cross-host-analysis). A matching path or PID alone carries no authority.

| Independent grant | Minimum scope and evidence | Result when unavailable |
|---|---|---|
| Monitor | Named host, boot, peer and approved overview fields. Recheck every publication. | No stream. A denied field in an otherwise authorized scope is null with reason. |
| Inspect | Exact live instance and permitted passive categories. Validate creation identity before and after collection. | Partial snapshot with redaction, or discard the entire result on identity change. No implicit stop. |
| Debug | Separate local consent tied to peer, session, instance and a short exclusive lease. Require a tested cleanup policy. | Denied, busy, unsupported or cleanup blocked. No implicit grant to other services. |

At admission, dispatch and delivery, intersect authenticated peer scope, operator grant, requested service, native rights and provider availability. Empty intersection denies. Give untrusted peers no inventory. Reject unsupported operations without downgrading or redirecting to a local target. Exclude shell commands, script upload, arbitrary file browsing and deployment. Routine data excludes environment, arguments, file paths, credentials and memory contents. Redact before enqueue. Record local time, pseudonymous peer, request, target reference, decision, effect category, expiry, interruption and cleanup outcome locally. Bound and rotate logs under operator policy. Refuse new controlled sessions when required audit cannot be written.

## Session and control lifetimes

```mermaid
stateDiagram-v2
    [*] --> Disabled
    Disabled --> Authenticate : local opt in
    Authenticate --> Negotiate : verified peer
    Authenticate --> Closed : failure
    Negotiate --> Ready : compatible limits and version
    Negotiate --> Closed : incompatible
    Ready --> Draining : revoke, expiry, exit or link loss
    Draining --> Closed : cleanup confirmed
    Draining --> Blocked : cleanup uncertain
    Blocked --> Closed : local recovery confirmed
    Closed --> [*]
```

```mermaid
stateDiagram-v2
    [*] --> Free
    Free --> Held : independent grant and exclusive reservation
    Held --> Releasing : close, expiry, failure or loss
    Releasing --> Free : ownership reconciled
    Releasing --> Quarantined : unconfirmed
    Quarantined --> Free : local confirmation
```

The agent serializes session transitions and target reservations across all peers. A move-only lease records session-owned resources and a monotonic deadline. Proposed maximum 30 seconds of control per explicit renewal within a finite grant. No silent extension. Expire locally even if the viewer stalls. A destructor schedules best-effort release, while explicit completion requires backend confirmation. On any terminal path stop admission, discard queued sensitive data, cancel reads, reconcile only owned state, preserve external suspension and report cleanup. Retain a conflict barrier and alert the operator on failure. An uncertain pending effect stays unknown even if release succeeds. After an agent crash require target-local reconciliation before allowing new control. Disable each native control capability until its crash and independent-suspension behavior is proven.

Viewer loss marks data stale, inserts a gap and terminates subscriptions. Reconnection requires fresh trust, negotiation, identity, grants and rate baselines. No automatic resumption of changes. Replay reads recorded data offline.

## Implementation order and ownership

| Single editor and proposed path | Prerequisite and acceptance | Reviewer | Final step |
|---|---|---|---|
| Contract owner, `libs/remote_contracts/` | Approve envelopes, compatibility and limits. Test truncation, unknown required fields and length overflow using inert vectors. | Client and session owners | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| Policy owner, `apps/agent/session/` | Contract frozen. Fake clock and providers must pass the traces below plus revocation during delivery, two viewers and audit failure. | Runtime owner | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| Client owner, `libs/remote_client/` | Contract frozen. Fake endpoint must preserve partial results, reject stale data, mark uncertainty and replay offline. | Monitor owner | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| Packaging owner, `apps/agent/` excluding session | Review transport dependency, platform trust stores and native provider split. Verify install contents and idle behavior on both OS families. | Build owner | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| Integration owner, composition and build files | All prior gates. Independently enable only proven capabilities. Run the matrix with operator-owned fixtures. | Platform owners | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |

Use C++23 owning values, fixed-width identifiers, checked frame arithmetic and typed [Result](../../../libs/foundation/include/peelf/foundation/error.hpp) failures. Contain exceptions at executor and transport boundaries. Avoid callbacks into a locked owner. No OS or transport headers in the shared schema. Keep UI, GPU, Lua, symbol readers, analysis providers and local worker dependencies out of the agent. Verify a standalone monitor-only build by inspecting dependencies and the installed manifest. The existing runtime dependency chain needs review before linking it wholesale.

## Acceptance matrix

| Viewer → agent | Additional evidence required | Final step |
|---|---|---|
| Windows → Windows | Compare local and remote observations of one instance under equal rights. | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| Windows → Linux | Check namespace scope and matching ELF/DWARF evidence from a recording. | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| Linux → Windows | Check target path semantics and PE/PDB identity with a missing-symbol case. | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |
| Linux → Linux | Compare scoped native readings across restart and PID reuse. | [Re-scan changed code](../../CODE_GUIDELINES.md#final-review) |

For each pair exercise monitor-only, passive partial inspection, denied control and separately approved control on an owned fixture. Check normal and interrupted cleanup with an independent local observer. Compare ordered records across interfaces. Measure a release build for 10 minutes with one viewer, 250 visible processes and 1 s samples. Target average CPU below 1% of a logical core, resident memory below 32 MiB and average outbound below 100 KiB/s after inventory. Report peak memory, traffic, sample p95, missed intervals, package size, no-subscriber idle cost and separate detail costs. Stop periodic inventory when idle. These targets have no measurements yet.

```sh
python -B docs/architecture/remote-sessions/validate.py
python -B docs/architecture/remote-sessions/validate.py --self-test
```

[Traces](scenarios.json) declare synthetic settings, expected handshake and ordered event/outcome pairs. The harness assumes a configured trusted peer and all rights unless overridden. Missing grants always deny. A debug lease models one owned hold alongside an external hold. An injected expiry represents a deadline notification. Queue overflow for ordered events is injected directly. Self-test corrupts each trace in memory. This checks abstract transitions only. Real timing, TLS, concurrent clients, wire parsing, process failure and native release remain independent gates.
