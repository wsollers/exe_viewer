# Session envelope v1.1 · proposal

This is a semantic contract for the [session owner](README.md). Serialization, TLS library selection and credential provisioning require integration review. Keep the channel independent of worker IPC. No unbounded payloads or executable content.

## Negotiation

Require a maintained mutually authenticated TLS implementation with explicit trust configuration on both sides. Reject unknown, expired or revoked credentials and any attempt at plaintext fallback. Negotiate only after successful identity verification. Exchange supported major and minor ranges, platform, ABI, target address width, byte order, allowed service descriptors, size ceilings and cadence. Reject incompatible major or disjoint minor ranges before reading target data. Choose highest common minor, intersect services and take the stricter limits. Skip only length-bounded optional fields. Reject missing required fields, duplicates, unknown effects and unrecognized mandatory features.

Bind an opaque new session ID to the authenticated peer, host, boot, agent generation, approved scope, policy epoch and deadlines. Target references add process creation identity and any thread instance key supplied by the sampling owner. Carry PID only for display. No identity fallback when evidence is unavailable. Compare all bindings again before publication.

## Typed envelopes

| Record | Required fields and constraints |
|---|---|
| Common | Major and minor u16, kind enum, payload length u32 bytes, opaque session ID, request ID u64 increasing within session. No wrap or reuse. |
| Request | Target or host scope, service, operation ID, declared effect, remaining budget u32 ms, selected fields and negotiated bounds. The receiver checks effect against its own catalog and clips the deadline to local policy and lease. |
| Response | Correlated request, status enum, terminal flag, evidence identity, coverage, bounded source diagnostics and optional typed result. At most one terminal response per accepted request. |
| Telemetry | Subscription ID, sequence u64 starting at one, target monotonic start/end u64 ns, UTC correlation with uncertainty, source and generation, loss count, units and quality per metric. |
| Cancellation | Its own request ID and a referenced in-flight ID in the same session. Release only this interest. Repeated cancellation is idempotent. |
| Session end | Reason and separately confirmed, failed or unknown cleanup. Record locally even if no peer can receive the terminal status. |

Logical example using decimal strings for wide integers. Assume a negotiated synthetic host binding and a request catalog containing the read-only overview. Common framing length is supplied by the eventual codec.

```json
{"major":1,"minor":1,"kind":"request","session":"demo","request":"7","scope":"host-A","service":"monitor","operation":"overview","effect":"read","budget_ms":750,"fields":["available"],"max_rows":1}
{"major":1,"minor":1,"kind":"response","session":"demo","request":"7","status":"partial","terminal":true,"evidence":"host-A","coverage":{"eligible":1,"known":0},"diagnostics":["restricted"],"result":{"available":null,"unit":"bytes","quality":"denied"}}
```

Statuses distinguish complete, partial, denied, unavailable, stale, invalid, duplicate, busy, cancelled, expired, interrupted, unknown and failed. A cancelled read cannot publish subsequent data. If completion already won, preserve its terminal outcome. A timeout or disconnect after a possible effect leaves the viewer with an unknown result until independently reconciled. Never retry automatically. On stream loss retain the last delivered sequence and show gaps. Use target time for rates and record network latency separately.

## Proposed initial limits

Allow two peers, eight active requests per peer, 64 KiB requests, 256 KiB response chunks and 1 MiB total per finite result. Limit nested values to eight levels and diagnostics to 16 entries of 256 UTF-8 bytes each. Count bytes before allocation and reject truncated or oversize frames. Use a bounded request high-water mark to reject replays. Stop before identifier exhaustion. Limit overview delivery to one frame per second. Each peer gets two queued overview frames up to 256 KiB each plus a separate ordered queue of 32 events capped at 64 KiB total. Charge in-flight data to a 2 MiB per-peer budget. Bound concurrent work before accepting it.

Evict oldest unsent telemetry first. A receiver observes missing sequences once, drops late frames and breaks rate continuity. Reserve capacity for cancellation and session closure independent of telemetry. If ordered events cannot be preserved, terminate the session and reconcile locally. Local lease expiry and cleanup never require a successful send. Test all byte and count boundaries independently of the synthetic queue traces.
