# T6 — Decompile one snapshot function

The `peelf_analysis` target owns `function.decompile`. It uses the existing T2
request and result types, the immutable T3 snapshot and the T4/T5 resolution
and decode path. The legacy headless session still handles CLI query syntax
and its text and JSON schemas. No frontend or mutable session is needed by the
operation.

```cpp
#include <peelf/analysis/operations/decompile.hpp>
#include <peelf/analysis/operations/snapshot.hpp>

using namespace peelf::operations;

OperationResult<FunctionDecompile> inspect(Snapshot snapshot, std::stop_token stop) {
    OperationRequest<FunctionDecompile> request{
        .request_id = "inspect-main",
        .snapshot = std::move(snapshot),
        .input = NameSelector{"main"}};
    request.limits.pseudo_c_bytes_per_item = 32768;
    return decompile_function(request, stop);
}
```

## Results

A successful value owns the canonical function, provider identity and
`DecompiledUnit`, including per-line addresses, code ranges and type records.
Check `status` and `diagnostics` before treating a prefix as a whole function.
Provider and selector failures use the operation error codes, including the
original ambiguity candidates.

The single-request entry point calls `decompile_item(request, ordinal, stop,
binding)` with ordinal zero. A collector can call that same primitive for
each selected item. The item retains a resolved function and the backend's
status and diagnostic when the provider returns a failure. Provider exceptions
become `provider.failed`. Scheduling, coalescing, stale-publication checks
and subprocess supervision remain separate responsibilities.

## Providers and identity

An omitted provider selects the built-in `structured` implementation. Version
`1` identifies this adapter's contract. It accepts no provider-specific settings.
For another provider, the composition root supplies a configured
`DecompileBinding` with matching ID, version, settings and capability state.
Its implementation must remain alive throughout the synchronous call. Supply a
separate instance per worker unless a provider supports simultaneous calls.
A missing or unsupported provider produces a typed error without fallback.
Only bindings that request the complete image receive a private byte copy.

Provider identity includes a SHA-256 digest of the force-reanalysis flag and
the ordered, length-prefixed settings. Snapshot identity tracks the image,
slice, edits, symbols and annotations separately. Snapshot labels and types
take precedence over discovered records. An explicit per-function override
takes precedence over inferred debug-variable overrides.

## Bounds and cancellation

The default typed request decodes up to 256 instructions. The existing CLI
retains its 64 KiB preview window. The operation never enlarges that window.
CFG construction consumes the validated decoded prefix. No instruction is
decoded twice to build the graph. The pseudo-C budget counts each line in bytes
including a trailing newline. The result budget also counts mapped addresses,
ranges and type payloads. Lines have priority. If the next line does not fit
with all its mappings, the unused bytes remain available for complete types.
Both budgets keep complete records. They bound the returned payload. Provider
scratch space and the serialized envelope can exceed those limits.

Cancellation is cooperative. The stop token reaches T5 and the provider.
The operation checks cancellation and deadlines after decoding, graph construction,
symbol preparation, type preparation and any requested image copy. It rejects late
provider output. A synchronous provider that ignores cancellation can block
until it returns. A hard timeout requires a supervised worker process.

Run `ctest --test-dir BUILD -R "OfflineDecompile|HeadlessDissectionCli|FunctionResolve|OfflineDisassembly"`.

[Re-scan changed code](../../CODE_GUIDELINES.md#final-review) before committing any follow-up.
