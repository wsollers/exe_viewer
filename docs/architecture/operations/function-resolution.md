# T4 · Function resolution

[Contract](contracts.md#6-addresses-and-function-identity) · [Public API](../../../libs/analysis/include/peelf/analysis/operations/function_resolver.hpp) · [Resolver](../../../libs/analysis/src/operations/function_resolver.cpp) · [Snapshot ownership](snapshots.md)

## Release note for existing scripts

Previously, a duplicate exact name could silently select a different function depending on the order of the symbol records. A query that matches several distinct function entries now fails with `selector.ambiguous`. The CLI includes up to six matching entries in ascending address order. Use an entry address from the same image and slice to disambiguate. For example, replace `--decompile first` with `--decompile 0x40112A` when the desired entry in the current file is `0x40112A`.

A function query using an address inside a known function now reports `selector.not_an_entry` with its containing function. Use the reported entry to retry. The GUI decompiler asks for the containing function directly. Cross-references can still target individual instructions, data, imports and strings. An ambiguous function name stops lookup before the string search.

Text commands retain their C++ base-name and unique substring searches. Fully spelled names win over shortened names. The typed API only searches substrings when `NameSelector::allow_partial` is true. Existing graph, disassembly and decompiler output schemas are unchanged.

## Typed queries

```cpp
using namespace peelf::operations;
OperationRequest<FunctionResolve> query{
    .request_id = "source-selection",
    .snapshot = snapshot,
    .input = AddressSelector{AddressSpace::FileOffset, offset, AddressMatch::Containing}
};
auto result = resolve_function(query);
```

On success, `result.value` owns a `FunctionRef`. Its extent carries the entry VA, file offset, byte count, source and truncation flag. An unknown executable entry has a synthetic name and `FunctionExtentSource::Synthetic`. The reference also owns the selected label, alternative names and decode mode. On failure, inspect `result.error->code` and `result.error->candidates`. The snapshot ID and caller request ID travel with the result.

- The resolver groups aliases at the same entry. It prefers user labels, debug names, image symbols, exports and synthetic names in that order. Equal priorities use byte order. `Entry Point` remains an alias.
- RVAs use the image base with checked addition. File offsets refer to the entire input, including a universal container. Offsets outside the selected slice fail. On ARM, bit zero selects Thumb and is cleared before lookup. An incompatible explicit mode fails with `request.invalid`.
- `limits.unique_functions` bounds returned candidates. Even a limit of one leaves an ambiguous request ambiguous. `limits.function_bytes` bounds the selected extent. A deadline is checked before and after lookup. Scheduling, cancellation of queued work and transport-size enforcement belong to the execution and dispatch layers.
- The graph exporter, disassembly session and GUI decompiler use the same selection logic. Mutable GUI state stays on the caller side. The typed operation reads only a frozen snapshot. No scheduler or process-monitor dependency is required.

## Verification

The [headless tests](../../../tests/system/headless_dissection_test.cpp) create two distinct ELF functions with the same name in a private fixture. They check graph, dissection, decompilation and cross-reference outcomes, candidate limits, alias ranking, interior addresses, synthetic extents, offset conversion, deadlines and Thumb. The [universal image test](../../../tests/unit/macho_image_test.cpp) verifies selection across Mach-O slices.

```sh
ctest --test-dir <build> --output-on-failure -R "FunctionResolve|HeadlessDissection|HeadlessGraph|Decompiler.ContainingFunction|MachOImageTest.Universal"
```

Both full Debug suites completed on the T4 worktree based on `63f1ab2`. The Windows build included the GUI and the Linux build was headless. The GUI was compiled but not exercised interactively.

| Host | Passed | Skipped | Failed |
|---|---:|---:|---:|
| Windows, MSVC 19.44 | 745 | 18 | 0 |
| Ubuntu 24.04 on WSL2, Clang 18 and libc++ | 766 | 22 | 0 |

The five `FunctionResolve` tests and the universal Mach-O selection test passed on both hosts. All eight architecture validators and the module boundary check passed.

[Re-scan changed code](../../CODE_GUIDELINES.md#final-review) before committing any follow-up.
