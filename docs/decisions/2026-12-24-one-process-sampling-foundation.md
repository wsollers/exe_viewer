# One process sampling foundation for all monitoring

**Decided by William on 2026-12-24.**

**Choice.** The process sampling published in `e6a5333` is the authoritative foundation. The System Monitor and later monitoring features build on it.

**Why.** Two implementations had been written in parallel. One had to own the shared behavior, with the other's unique features carried over.

**Limits.** Do not duplicate its collectors, sampling, process identity, rates, recording or replay. When something is missing, extend the shared contract in place and document the change.

**Rejected.** A second set of collectors and a second sampler inside the System Monitor.

**Evidence.** [Process sampling handoff](../architecture/process-sampling/handoff.md) and [System Monitor report](../reports/2026-12-24-system-monitor.md).
