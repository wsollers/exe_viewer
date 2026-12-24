# WU-51A · Local analysis worker protocol v1

**Proposed contract.** This protocol connects one coordinator to one locally supervised child for read-only analysis. [Runtime contract](RUNTIME_CONTRACT.md) defines jobs, subscribers, replay and publication. [Remote agent](../../REMOTE_AGENT.md) traffic and provider-specific bridges have separate contracts. A worker accepts no network connections, user commands, debugger authority or write destinations. Its responses are untrusted until validated.

## Transport and lifetime

Use a dedicated bidirectional local channel or two private pipes, with only the approved endpoints inherited. Separate and bound diagnostic output. Associate each channel with one child incarnation and a fresh opaque `channel_id`. One attempt runs at a time per channel. The child may compute across the assigned slots. The coordinator maintains separate input, output and diagnostic pumps so a slow consumer cannot prevent cancellation.

The [platform subprocess API](https://github.com/wsollers/exe_viewer/blob/a785a6e2ca725af39410fc6052df3756067043c5/libs/platform/include/peelf/platform/subprocess.hpp#L23) supplies a fixed input and returns captured output after the process runs. A new platform-owned channel must support writes during execution and exact frame reads. Reuse the [existing process supervision](https://github.com/wsollers/exe_viewer/blob/a785a6e2ca725af39410fc6052df3756067043c5/libs/platform/src/subprocess.cpp#L628), with Windows job ownership and POSIX process groups, explicit endpoint closure and child reap. Keep current one-shot providers on their own adapters until migrated. A generic output capture that silently clips a frame cannot carry this protocol.

Each frame starts with an unsigned 32-bit little-endian length **excluding** the prefix, followed by exactly that many bytes of UTF-8 JSON. Read incrementally. Accept lengths 1 through 1,048,576 inclusive and check the limit before allocating. Bound decoded allocations separately. Reject malformed UTF-8, invalid JSON, duplicate keys, trailing non-whitespace data, unknown fields or kinds, invalid enums, overflows and depth above 16. Each object or array contributes one level. Restrict identifiers to 1–128 printable ASCII bytes. Limit individual diagnostic strings to 4,096 UTF-8 bytes.

Use JSON integers for positive versions, CPU slots, attempt numbers and zero-based sequence numbers, each within unsigned 32-bit range. Encode byte counts, time budgets, address values, offsets and revisions as unsigned 64-bit decimal strings with no sign, whitespace or redundant leading zeroes. This preserves exact values across scripting clients. The operation descriptor validates its own options and result schema. Host-native pointers, C++ object layouts, credentials and raw handle numbers never appear on the wire.

## Session and messages

Every envelope has `kind` and `channel_id`. After negotiation it also carries `version`. The `ready` response selects the highest mutually supported exact version. The coordinator offers only versions for which it has a decoder. If negotiation fails, reject the channel before dispatch and report `incompatible_version` or `unsupported_provider` as appropriate. Do not silently change providers.

All attempt messages repeat `job_id`, `attempt`, `revision` and `snapshot_id`. Bind this tuple to the current channel, operation and provider. IDs are coordinator-issued and never reused within that coordinator lifetime. A retry retains the job ID and changes both attempt and channel. The coordinator alone knows subscriber ordinals.

| Kind | Direction and state | Required fields beyond the envelope and applicable attempt tuple |
|---|---|---|
| `hello` | Coordinator → new child, once | `versions` array, `max_frame_bytes`, `max_slots`. Version 1 uses the fixed framing above. |
| `ready` | Child → coordinator, once | `version`, `max_slots`, `providers` listing provider ID/version, supported operation ID/version pairs and target capabilities. Enter idle only after validation. |
| `run` | Coordinator → idle child | `operation_id`, `operation_version`, `provider_id`, `provider_version`, `snapshot`, `target`, `range`, `options`, `limits`. One previously validated reservation per attempt. |
| `progress` | Child → coordinator, active only | `stage`, `done`, `total` as bounded counters with `done ≤ total` per stage. Optional message. Coalesce repeated updates. |
| `chunk` | Child → coordinator, active only | `seq` and `data`. Sequence starts at 0 with no gaps, repeats or wrap. Data is a nonempty array of complete operation records in provider-defined stable order. |
| `cancel` | Coordinator → active child | `reason` drawn from `cancelled`, `timed_out`, `stale` or `shutdown`. Idempotent for this attempt. A crossed cancellation for the immediately completed attempt carries no authority over the next job. |
| `complete` | Child → coordinator, once per attempt | `status`, `chunk_count`, `record_count`, `partial`, `omissions`, `code`, `diagnostic`. Send after compute threads stop and per-attempt mappings, locks and scratch are released. Return to idle on valid completion. |
| `shutdown` | Coordinator → idle child | No payload. Stop receiving work and close retained resources. |
| `bye` | Child → coordinator after shutdown | No payload. Close the channel and exit. The parent must still wait for process termination. |

### Request validation

- `snapshot` carries an opaque local mapping token, byte length and content digest, plus slice, edit, debug, symbol, type and override identities. The coordinator owns a read-only immutable snapshot and separately registers the token with the child's platform adapter. Prefer a bounded copy when bytes may change. A local file path alone cannot identify input. The adapter verifies the lease, length and revision before exposing bytes. Release the mapping only when the last consumer is done.
- `target` preserves format, target OS, ABI, architecture, pointer width, byte order, mode, layout, module identity and load base, including explicit unknown values. Never infer these from the worker host. `range` has an address space, start and length. Validate translation and each byte extent using `start ≤ size` and `length ≤ size - start` in its backing store. Check execution mode and instruction boundaries before splitting work.
- `limits` carries positive `slots`, `scratch_bytes`, `output_bytes`, `max_chunks`, `max_records` and `remaining_ms`. The coordinator owns the absolute monotonic deadline and recomputes remaining time before dispatch. The child sets its local deadline on receipt. Transport delay never extends the coordinator deadline. Reject an expired request, missing operation, unsupported target or excess reservation before work.

### Response validation and cleanup

Count the total encoded bytes of `chunk` bodies against `output_bytes`. Check cumulative bytes, chunk and record counts before adding data. Bound decoded records and temporary framing buffers through the same ledger. Reserve space for terminal messages separately. Coalesce progress to the latest state, throttle the sender and drain bounded diagnostics independently. Do not let result consumers control pipe draining.

Status is `succeeded`, `failed`, `timed_out` or `cancelled`. Validate the counts against all chunks actually received. Success requires a schema-valid result, the declared provider and complete identity match. Empty success is allowed when the operation permits zero records. Partial success requires `partial=true`, explicit omissions and descriptor permission. Other success uses `partial=false` and an empty omissions array. Failure reports a stable nonempty code and diagnostic. Discard every chunk for a non-success. Staleness is a coordinator decision. No worker response can publish a cache entry, write an export or override a local stop decision.

On cancellation, stop accepting content for publication and continue draining until completion or the grace deadline. On unrecoverable protocol violations, terminate the channel immediately. On shutdown, cancel active attempts before requesting idle exit. Proposed initial limits are five seconds for handshake and one second for cooperative cancellation or idle shutdown. If the worker fails to exit, terminate its process tree and reap it. Release the worker slot only after confirmed exit. An unconfirmed reap keeps the reservation charged and exposes a cleanup error. Never retry after a protocol violation. A valid `complete` followed by idle process loss cannot duplicate a completed result.

## Failure matrix

Use a fake worker and controllable clock for deterministic tests, then repeat child lifecycle tests with native processes on Windows and Linux.

| Stimulus | Expected coordinator decision |
|---|---|
| Prefix delivered byte by byte, two frames in one read, valid maximum frame | Decode exactly one envelope at a time, preserving trailing bytes for the next read. |
| Length 0 or 1,048,577, partial prefix or partial body at EOF | Reject before oversize allocation or report truncation. Discard the attempt and retire the child. |
| Incompatible versions or unknown provider | No `run` message. Release reservation and return a capability error. |
| Unknown mapping, changed revision or out-of-range slice | Refuse input. No work or publication. |
| Wrong tuple, missing chunk, duplicate terminal, inconsistent counts or excess bytes | Reject the invalid frame, retire the worker and prevent any new publication from the invalid stream. |
| EOF at a frame boundary during active work without a terminal | Record `worker_lost`, discard output and reap. At most one retry under the runtime rules. |
| Provider timeout, cancellation racing success or reload before publication | Discard private output. Report the coordinator's terminal decision once per ordinal. |
| Stalled consumer, noisy diagnostics, ignored cancellation or inherited pipe held open | Respect byte caps, preserve control capacity, terminate and reap within the cleanup policy. Confirm no surviving child. |

The [coordinator scenarios](scenarios.json) exercise decisions above the transport layer. Wire decoding, endpoint ownership and process termination still require WU-51B tests. Review the proposed numeric limits, operation-specific schemas and platform mapping transport with integration, provider and storage owners before freezing version 1.

- [ ] Before committing, [re-scan changed code](../../CODE_GUIDELINES.md#final-review) and record the results.
