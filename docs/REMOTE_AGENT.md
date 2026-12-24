# Lightweight remote agent

**WU-51A design proposal** · [Architecture](MODULAR_ARCHITECTURE.md) · [System Monitor](SYSTEM_MONITOR.md) · [Backlog](../ToDo.md)

Run a small, headless `peelf_agent` on a Windows or Linux machine you administer. Connect from Explorer on either platform. Watch the machine, inspect a permitted running process and, with separate authorization, debug that process. Keep the expensive analysis and presentation on the viewer machine. The agent and its commands are proposed work.

**Example.** From a Linux laptop, observe a Windows photo import. Select the CPU peak, inspect the decoder's threads and identify the loaded DLL. Open the matching image and PDB on the laptop. With the target operator's approval, attach the debugger to the same process instance, examine a stop and detach. Continue monitoring without keeping the debugger attached. The reverse workflow uses a Windows viewer, Linux agent and ELF/DWARF.

## Deployment and ownership

```text
Viewer on Windows or Linux                    Agent on Windows or Linux
GUI · TUI · CLI · Lua                          Local operator policy
          │                                             │
Application operations                         Session and access checks
          │                                             │
Remote provider  ← authenticated channel →  Bounded request dispatcher
          │                                  ├─ Shared system sampler
History, symbols, disassembly,               ├─ Native process inspection
decompilation and recording                  └─ Optional native debugger
```

| Owner | Proposed location | Responsibility | Final step |
|---|---|---|---|
| Build and packaging | `apps/agent/` | Produce an independently installable foreground executable. Support an agent-only build with viewer, GUI and analysis dependencies disabled. Publish version, platform, dependency and size reports. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| Shared contracts | `libs/remote_contracts/` | Versioned messages, limits, target identities, capability reasons, test vectors and compatibility policy. Keep transport and OS headers private. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| Agent session owner | `apps/agent/session/` | Authenticate peers, enforce local policy, manage subscriptions, serialize target control, track expiry and own cleanup and local diagnostics. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| Native provider owners | [Runtime and platform families](SHARED_SERVICES.md#where-code-belongs) | Reuse the Windows and Linux providers behind narrow contracts. A target-side OS handle or debugger object never crosses the connection. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| Viewer integration | `libs/remote_client/` | Adapt remote results to monitor, inspection and debugger operations. Own time correlation, caching, recording, offline replay and presentation of interruptions. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |

The integration owner should select only the [runtime and host services](architecture/REPOSITORY_STRUCTURE.md#planned-extensions) needed by the agent. The agent should build without a window system, GPU, embedded scripting engine, PDB/DWARF readers, disassembler, decompiler or external analysis tool. Keep the native debugger optional so monitoring-only deployments can omit it. Starting the viewer must never install or start the agent on another machine.

## Three independently authorized services

| Service | User experience | Agent contract | Final step |
|---|---|---|---|
| Monitor | Browse a remote host in [System Monitor](SYSTEM_MONITOR.md), pin process instances, group workloads and record selected time ranges | Provide permitted host, device and process summaries. Share one sampler across subscribers. No debugger attachment or process suspension. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| Inspect | Open one process in the existing inspector. Request modules, mappings, threads, resource counts, files and endpoints as permitted | Recheck identity and rights for each detail request. Return bounded snapshots with coverage, provenance and redaction. Mark fields that require stopping the target unavailable in passive mode. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| Debug | Explicitly attach to an approved running instance. Inspect stop reason, registers, stack and source context. Use supported breakpoint, pause, continue, step and detach operations | Require a separate short-lived control grant and one controller per target. Use the agent's native debugger and expose only operations the target and policy permit. A monitor or inspector cannot acquire control implicitly. | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |

Use the current [process backend](../libs/runtime/include/peelf/runtime/contracts/process.hpp#L517), [debug session](../libs/runtime/include/peelf/runtime/debugger/debugger.hpp#L195) and [native attach](../libs/runtime/include/peelf/runtime/debugger/debugger.hpp#L267) as integration points. Keep the existing [GDB remote provider](../libs/runtime/include/peelf/runtime/gdb/gdb_remote.hpp#L590) available for compatible stubs. It is a separate provider. The agent must work without a GDB server and must not expose an unauthenticated debugger port.

## Trust and session lifecycle

- **Local operator control.** Default to a visible, user-started process with remote access disabled until configured. Allow a target owner to authorize a viewer, narrow the permitted processes, revoke access and end a session locally. Run with ordinary user permissions by default. Report OS denials without automatic elevation.
- **Transport.** Use a maintained library for mutually authenticated TLS with verified peer identities, explicit trust configuration and revocation. Reject unknown peers, expired credentials and plaintext fallback. See [OWASP transport guidance](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html).
- **Access.** Deny by default. Enforce the intersection of local policy, authenticated identity, requested scope, target rights and provider support on every operation, including subscriptions when policy changes. Follow [OWASP authorization guidance](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html). Bind control consent to a particular peer, target instance and expiry. Noninteractive clients need an explicit prior grant. A command-line flag alone grants nothing.
- **Data boundary.** Send requested typed results only. Exclude unrestricted shell commands, arbitrary file browsing, program deployment and script execution on the target. Run Lua on the viewer. Keep environment data, arguments, sensitive paths and memory contents out of routine telemetry. Record access decisions, controller identity, actions and cleanup results locally without recording secrets or inspected payloads.
- **Control loss.** Define a finite lease and target-local cleanup policy before allowing debugger attachment. On expiry, revocation, viewer failure or disconnect, reject new control, remove only session-owned breakpoints, release only session-owned stops and detach through the native backend. Preserve pre-existing suspension. If cleanup fails, retain recoverable state where possible, warn the target operator and block conflicting control. Never report a successful detach without confirmation.
- **Recovery.** A timed-out state change has an unknown outcome until reconciled. Never replay it automatically. A reconnect negotiates a new session and verifies host, boot, agent generation and process creation identity. Mark history gaps and reset rate baselines. Never substitute a local process with the same PID. For agent termination or OS failure, document and test actual native debugger behavior before enabling each control capability.

## Data flow and resource limits

1. Authenticate, then negotiate compatible protocol versions, platform, capabilities, size limits, cadence and available operations. Reject incompatible major versions before accessing target data. New optional fields must be safely skippable.
2. Identify each request by session, request ID, target instance, deadline and effect. Return a final status with cancellation, partial results and per-source diagnostics. Use explicit field widths and units. Carry the target ABI and address layout independently of the viewer.
3. Stream immutable frames with source timestamps, interval bounds, sequence numbers and loss markers. Calculate rates using the target monotonic clock. Display estimated clock offset and uncertainty for cross-host comparisons. Keep transport latency separate from collection time.
4. Prioritize debugger events and cancellation over telemetry. Bound per-peer queues, output sizes, history and outstanding operations. Coalesce stale overview updates and mark dropped intervals. Preserve ordered control events or explicitly flag a lost session. A slow viewer must never stall target cleanup.
5. Share the [process sampling contract](PROCESS_RUNTIME.md) and reuse bounded native I/O threads. Run indexing, symbolization, disassembly, decompilation and historical comparisons in the viewer's [multicore execution runtime](MODULAR_ARCHITECTURE.md#5-multicore-execution-contract). Match images and symbols by identity before showing source or pseudocode. A remote path alone is insufficient.

**Proposed initial performance budgets.** Measure a release agent on each OS with 250 visible processes, a one-second overview and one viewer for ten minutes. Target under 1% of one logical CPU on average, 32 MiB resident memory and 100 KiB/s average outbound traffic after the initial inventory. Report package size, idle usage, CPU and memory peaks, traffic, sample latency and missed intervals. Measure detailed inspection and debugging separately. These are design targets requiring measurement. Adjust them using recorded evidence. With no subscribers, stop periodic inventory work.

## Delivery and acceptance

**WU-51A** defines contracts, ownership, local trust and consent, failure handling, target identity, test fixtures and resource budgets. **WU-51B–C** supplies a fake endpoint and a headless demonstration of monitoring, selecting an instance and replaying the capture. Implement the native agent in stages after the shared boundaries are established.

| Viewer | Agent | Required test on an owned fixture | Final step |
|---|---|---|---|
| Windows | Linux | Observe a workload, inspect an ELF module, verify DWARF mapping, debug and detach | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| Linux | Windows | Observe a workload, inspect a PE module, verify PDB mapping, debug and detach | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| Windows | Windows | Compare local and remote observations and debugger state for the same instance | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |
| Linux | Linux | Compare local and remote observations under matching namespace and access limits | [Re-scan changed code](CODE_GUIDELINES.md#final-review) |

For every pairing, test monitoring without debugger rights, inspection under partial permissions and separately authorized debugging. Exercise the GUI, TUI, CLI and Lua through the same operation catalog. Verify an agent-only build, no GUI on the target and no target-side analysis dependency. Compare normalized outcomes against local providers on the target.

Require rejection tests for untrusted peers, expired grants, incompatible versions, stale IDs, duplicate control requests and a second controller. Exercise target exit, PID reuse, delayed frames, policy revocation, disconnect during a stop, agent restart and failed detach. Confirm an independently paused fixture stays paused. Replay recordings offline with network access disabled. Extend the existing [consent tests](../tests/integration/gdb_remote_debug_test.cpp#L729) with equivalent agent-specific tests and an independent native cleanup check.

- [ ] Before committing, [re-scan changed code](CODE_GUIDELINES.md#final-review) and record the results.
