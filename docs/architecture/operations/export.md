# T9 — Export a disassembly or decompilation result

Use [the reports API](../../../libs/reports/include/peelf/reports/operations/export.hpp)
from a caller linked with `peelf_reports`. The input is a completed T2 result for
`function.disassemble`, `range.disassemble`, `function.decompile` or
`function.decompile_batch`. Both entry points are synchronous. The caller owns
the source and keeps it unchanged through the call.

```cpp
#include <peelf/analysis/operations/decompile.hpp>
#include <peelf/reports/operations/export.hpp>

namespace op = peelf::operations;

op::OperationResult<op::ResultExport>
save_function(op::Snapshot image, const std::filesystem::path& path, std::stop_token stop) {
    const auto source = op::decompile_function(
        {.request_id = "r3", .snapshot = image, .input = op::NameSelector{"first"}}, stop);
    op::OperationRequest<op::ResultExport> save{
        .request_id = "r4", .snapshot = image, .input = {"result:r3", path, "json"}};
    save.limits.result_bytes = 8 * 1024 * 1024;
    return op::export_result(save, source, stop);
}
```

The caller resolves the handle before calling the exporter. The supplied ID must
match the source request ID, either directly or with the `result:` prefix.
A supplied snapshot must match the entire source identity. Dispatch and session
freshness checks remain with the application. Schedule one writer per destination.

## Output formats

- `json` writes a UTF-8 `peelf_operation_result/1` document followed by LF.
  It carries the operation ID and version, request ID, snapshot identity,
  outcome, diagnostics and optional error. Addresses and file offsets use
  uppercase hexadecimal digits with a `0x` prefix. Missing optional fields are
  omitted. Instruction bytes are unsigned numbers. Decompilations retain
  provider identity, each line and its code ranges, and the complete type records.
  A batch includes counts, unique work count and one item per input ordinal,
  including failed and repeated selectors. Cache hits and timing are runtime
  observations and do not change the document.
- `text` writes a readable listing with status, addresses, instruction text or
  pseudo-C, and batch ordinals and failures. Use JSON for field-level processing.
- `c` writes raw pseudo-C lines with LF endings. Only complete decompilations
  qualify. A partial batch must use a format that can describe missing output.

`serialize_result(source, format, limits, stop)` returns the encoded string or
a typed error without filesystem access. It can describe failed, cancelled or
stale operations. File export accepts complete and partial results only.
The existing CLI keeps its flags, exit codes and `peelf_decompile/1` and
`peelf_dissection/1` documents. The new API can be called directly while
operation dispatch and frontend binding remain separate tasks.

## Publication

The file encoder writes at most 32 KiB per call to the injected `IOutputStore`.
The output byte limit covers escaped text, metadata and the final LF. Invalid
UTF-8, an exceeded limit, a failed transaction or cancellation before publication
leaves an existing destination intact. Creating missing parent directories is
allowed. No output is truncated to meet the limit.

The default policy creates a new file or reports `export.exists`. Set
`options.overwrite = true` to authorize replacement. Cancellation and deadlines
are cooperative. Once the store starts publishing, its commit outcome wins.
A successful receipt carries the requested path, exact byte count and SHA-256
of the encoded bytes. Publication requests visible output without a durability
guarantee across power loss.

Run the focused checks with
`ctest --test-dir BUILD -R "OperationExport|OperationContract|Architecture.OperationExamples|OfflineDecompile" --output-on-failure`.

[Re-scan changed code](../../CODE_GUIDELINES.md#final-review) before committing any follow-up.
