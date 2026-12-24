# T10 — Offline operation catalog and dispatcher

Link `peelf_batch` and include [dispatch.hpp](../../../libs/application/include/peelf/application/operations/dispatch.hpp).
The application supplies an executor, an image reader and an output store. These
objects and any external decompiler must outlive their dispatcher. The dispatcher
owns no open image, result history, worker pool or user interface.

## Discover a route

`offline_catalog()` returns the 20 non-presentation descriptors from the
[inventory](inventory.json). Each descriptor uses the ID and version of its T2
type. `find_operation(id, version)` requires an exact match. Check `available`
before offering a command. Each `run` overload accepts a typed request.

| Routes | What runs |
| --- | --- |
| `image.open`, `image.select_slice` | Read the approved source once, or reselect from the snapshot bytes. Return container info and a new snapshot. |
| `symbols.load`, `symbols.verify`, `symbols.discover` | Explicit ordered loads, identity checks without changing the index, or opt-in discovery. |
| `symbols.list`, `function.list` | Filter names, page by offset and limit, and report the total before pagination. |
| `address.convert`, `function.resolve`, `function.disassemble`, `range.disassemble` | Use T4 and T5 selection and target address rules. |
| `decompiler.list`, `decompiler.configure` | Report supplied providers and validate a configuration to get its identity. Configuration is per request. |
| `function.decompile`, `function.decompile_batch` | Execute the T6 item directly or through the supplied T7 serial or thread pool executor. |
| `result.export` | Supply the resolved result by reference to the [transactional exporter](export.md). |

`function.cfg`, `function.inspect`, `job.cancel` and `job.result` are reserved.
The dispatcher has no background job registry. A caller can cancel running work
and observe progress through `BatchControl`. Frontend bindings and supervised
worker processes are separate work packages.

## Run a batch

```cpp
#include <peelf/application/operations/dispatch.hpp>

namespace op = peelf::operations;
namespace exec = peelf::execution;

exec::BatchResult inspect(op::Snapshot image, exec::BatchExecutor& executor,
                          std::stop_token stop) {
    peelf::storage::NativeByteReader reader;
    peelf::storage::NativeOutputStore output;
    op::OfflineDispatcher dispatch({executor, reader, output});
    exec::BatchRequest request{
        .request_id = "r3",
        .snapshot = std::move(image),
        .input = {op::NameSelector{"first"}, op::NameSelector{"second"},
                  op::NameSelector{"first"}}};
    return dispatch.run(request, {.cancel = stop});
}
```

The executor receives one snapshot and the same provider identity that T6 uses.
T7 groups equivalent entry addresses and decode modes, enforces admission limits
and publishes outcomes in input order. Forced reanalysis bypasses coalescing.
When only one duplicate is cancelled, the other can still finish. An external
binding used with a thread pool must support concurrent calls.

The default task reservation is one slot, 8 MiB scratch and 4 MiB result space.
The dispatcher adds the image length for providers requiring a private copy.
Set `OfflineServices::task_cost` for the expected workload. Reservations are
estimates. They cannot enforce a hard memory ceiling on provider allocations.
Set `limits.result_bytes` to bound published batch data and a separate byte
limit on the encoded export.

## File access and publication

- `image.open` uses the supplied byte reader. A captured image or artifact ID
  never grants access to a host symbol directory.
- `symbols.load` uses the existing local symbol providers. It reports the
  identity and accepted count from each load. Failure leaves the incoming
  snapshot unchanged. A verification request parses the file without rebuilding
  the snapshot.
- `symbols.discover` takes the image path explicitly. Disabled discovery does
  no lookup. Listed directories replace the image directory. The existing
  locator exposes the selected file only. Its rejected candidate paths are
  unavailable to the dispatcher. A miss returns the unchanged snapshot.
- Keep each returned snapshot and pass it explicitly to the next request.
  `result.export` checks the supplied snapshot and request ID. The session
  owner remains responsible for checking the active revision before publication.

The [contract tests](../../../tests/unit/operation_contract_test.cpp) exercise
the inventory, file and provider binding, mixed serial and threaded batches,
rollback, cancellation, and exact exported bytes. Run
`ctest --test-dir BUILD -R "OfflineDispatch|DispatchFixture|OperationExport" --output-on-failure`.

[Re-scan changed code](../../CODE_GUIDELINES.md#final-review) before committing any follow-up.
