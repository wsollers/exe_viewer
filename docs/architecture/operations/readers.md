# Substituting offline image and sidecar readers

The [WU-51C proof of pluggability](../../SHARED_SERVICES.md#registration-and-selection)
uses the same typed [offline dispatcher](dispatch.md) as other callers.
Configure the providers once at the composition root. A catalog belongs to an
`OfflineServices` value. It installs no global state and needs no GUI.

## Bind a catalog

The [reader contracts](../../../libs/analysis/include/peelf/analysis/operations/readers.hpp)
describe trusted, in-process C++ providers. For example, a caller that already
owns a storage reader, output store and executor can add an image reader and
replace the sidecar reader together.

```cpp
#include <peelf/application/operations/dispatch.hpp>

namespace op = peelf::operations;

peelf::Result<op::OfflineDispatcher> bind_readers(
    op::OfflineServices services, op::ImageReader image, op::SidecarReader symbols) {
    auto catalog = op::ReaderCatalog::create({std::move(image)}, std::move(symbols));
    if (!catalog) return std::unexpected(catalog.error());
    services.readers = std::move(*catalog);
    return op::OfflineDispatcher{std::move(services)};
}
```

The dispatcher borrows the executor, storage reader and output store. The
catalog owns its registered callbacks. Use owned captures and make shared state
safe for concurrent calls. A snapshot retains its image reader for later slice
selection, including after the original dispatcher goes away. A sidecar load
uses the calling dispatcher's reader, so callers can change symbol readers on
the same immutable snapshot.

## Open and inspect

1. Storage opens the explicit source under the normal image limit. A read
   error ends the operation with `input.unreadable` before any provider runs.
2. Built-in PE, ELF and Mach-O signatures take precedence in automatic mode.
   The built-in parser keeps responsibility for malformed recognized input.
   For other signatures, each custom probe sees at most the first 4 KiB.
   No match returns `input.unsupported_format`. Two matches end selection
   with `request.invalid` and both candidate IDs.
3. To select a registered image reader explicitly, pass its ID as the third
   argument to `ReaderCatalog::create`. A missing ID fails configuration.
   A pinned reader that rejects the prefix returns `provider.unsupported`.
   There is no automatic retry after a provider failure.
4. The selected reader opens the original immutable bytes with the requested
   options and stop token. It must honor architecture names and slice options,
   preserve file offsets, and supply both the image and container metadata.
   The snapshot checks the selected index, architecture, format, and slice
   bounds. Describing a custom container never invokes a built-in parser.
5. The snapshot retains the raw file digest. Its initial symbol index identity
   includes the custom reader ID and version. Bump the implementation version
   when interpretation changes. Built-in identities remain unchanged.

A catalog accepts up to 32 additional image readers and one sidecar reader.
Contract version 1 requires unique, nonempty IDs of at most 96 ASCII letters,
digits, dots, underscores or hyphens, a positive implementation version, and
all required callbacks. A custom container can report at most 4,096 slices.
Callbacks must respect the input policy, check cancellation during long work
and manage their own allocations. These limits do not sandbox native code.

## Load sidecars

Verification and loading call the same sidecar reader. Discovery only calls
its finder when enabled by the request. If the reader has no finder, discovery
returns no candidates. The built-in local finder remains available when no
override is configured. Embedded DWARF processing stays with image analysis.

A successful replacement reader supplies the lowercase SHA-256 digest of
the bytes it consumed, an identity verdict and evidence. A mismatched verdict
overrides a claimed success. A missing SDK returns `provider.unavailable`.
A failing multi-file load publishes no partially updated snapshot.
The returned file record names the registered provider and version.

## Repeat the proof

Run `ctest --test-dir <build> -R "DispatchFixture|OfflineDispatch|Snapshot" --output-on-failure`.
The [dispatch fixtures](../../../tests/unit/operation_contract_test.cpp)
use a memory-backed artifact with a different magic byte and unchanged file
offsets. They cover simultaneous catalogs, provider removal, failure and
cancellation, explicit selection, slice validation and reader lifetimes.
The sidecar tests simulate an absent SDK and reject conflicting identities.
This checks provider substitution in the offline operations. The full
cross-host artifact matrix, live replay and frontend parity have separate
acceptance criteria.

[Re-scan changed code](../../CODE_GUIDELINES.md#final-review) before committing any follow-up.
