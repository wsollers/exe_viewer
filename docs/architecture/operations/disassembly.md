# T5 · Offline function and range disassembly

[Operation contract](contracts.md#3-requests-and-results) · [Public API](../../../libs/analysis/include/peelf/analysis/operations/disassembly.hpp) · [Implementation](../../../libs/analysis/src/operations/disassembly.cpp) · [Selection rules](function-resolution.md)

## Calling the two operations

Use the same [frozen snapshot](snapshots.md) for related queries. Both functions return owned instruction records with virtual addresses, original bytes, mnemonics, operands and decoder metadata. They echo the request ID and snapshot identity. Neither call reopens the file or reads frontend state.

```cpp
using namespace peelf::operations;
OperationRequest<FunctionDisassemble> function{
    .request_id = "main",
    .snapshot = snapshot,
    .input = NameSelector{"main"}
};
auto body = disassemble_function(function, stop);

OperationRequest<RangeDisassemble> range{
    .request_id = "first-eight",
    .snapshot = snapshot,
    .input = AddressRange{AddressSpace::FileOffset, offset, InstructionCount{8}}
};
auto listing = disassemble_range(range, stop);
```

`function.disassemble` resolves the selector through T4. Ambiguous names return ordered candidates. Successful results include the resolved function and its bounded extent. The listing follows byte order through the extent, including bytes beyond a return instruction. Use a graph operation for control-flow order.

`range.disassemble` accepts a virtual address, an RVA relative to the image base or an offset in the whole file. Supply a positive instruction count or an exclusive end in the same address space. A range may start inside a function. An odd ARM entry selects Thumb and the low bit is removed before measuring the range. A conflicting explicit mode fails. For untagged ARM ranges without an explicit mode, the decoder follows the image's ARM and Thumb hints.

## Interpreting the result

| Condition | Outcome | Evidence |
|---|---|---|
| Reached the requested byte end, instruction count or full function extent | `Complete` | Range stop `Completed` |
| Hit a byte, instruction or instruction payload limit | `Partial` | `limit.exceeded` and range stop `Limit` |
| Reached the end of the executable mapping early | `Partial` | `address.unmapped` and range stop `Unmapped` |
| Invalid encoding or exclusive end inside an instruction | `Partial` | `disassembly.invalid_instruction` and range stop `InvalidInstruction` |
| Caller requested cancellation or a deadline expired | `Cancelled` | `job.cancelled` or `job.deadline_exceeded` and range stop `Cancelled` |
| Invalid selector, missing snapshot, unmapped start or unavailable decoder | `Failed` | Structured error with no listing |

Check the status before using a listing. A partial result may have an empty prefix. The decoder never emits a fragment of an instruction. It stops at the first executable region boundary, even when another section is adjacent. The byte window is also bounded by the retained file, selected Mach-O slice and, for loaded ELF images, the executable file-backed part of the load segment.

Each call has its own decoder. The default budgets allow 256 instructions and 65,536 source bytes. `limits.result_bytes` bounds the sum of each emitted instruction's eight-byte address, machine bytes and text fields. Snapshot IDs, aliases, object overhead and serialization framing are separate from this payload count. Capstone receives batches of at most 64 instructions. Cancellation and time limits are cooperative. An in-progress lookup or decoder call can return before a stop is observed.

## Scope and tests

T5 adds the two C++ operations. Dispatch, worker scheduling, serialization and new CLI, Lua, TUI and GUI bindings remain with their assigned work packages. Existing command output is unchanged.

[Integration tests](../../../tests/integration/linear_disassembly_test.cpp) cover PE, ELF, ARM and Thumb, file-backed limits, incomplete instructions, cancellation, ownership and concurrent calls. The [universal Mach-O test](../../../tests/unit/macho_image_test.cpp) verifies an ARM64 instruction in one slice and rejects a file offset in the other slice.

```sh
ctest --test-dir <build> --output-on-failure -R "OfflineDisassembly|LinearDisassemblyViewTest|MachOImageTest.Universal|FunctionResolve|OperationContract"
```

## Validation on the T5 worktree

The two Debug suites ran from the T5 worktree based on `07a5b4c`. Both builds treated warnings as errors.

| Build | Passed | Skipped | Failed |
|---|---:|---:|---:|
| Windows MSVC 19.44 with GUI | 751 | 18 | 0 |
| Ubuntu 24.04 on WSL2, Clang 18 and libc++, headless | 772 | 22 | 0 |

The separate Linux ThreadSanitizer build passed all 12 focused tests covering the six new disassembly cases, five resolver cases and universal Mach-O selection. The first Mach-O fixture used undecodable marker bytes. The final run recompiled both test sources with the corrected ARM64 instruction. All eight architecture validators and the module boundary check passed. No manual GUI interaction or full sanitizer suite was run.

[Re-scan changed code](../../CODE_GUIDELINES.md#final-review) before committing any follow-up.
