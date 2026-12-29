# Offline call graph: seven recommendations, 2026-12-29

**All seven recommendations are implemented. No target listed before was
lost in the measured index. Calls that wrongly named one `exact` target now
list each known one.** Everything was built and tested on Windows x64 with MSVC. Linux
was not run.

Revision: `a255443`, with the review fixes of the commit that adds this line.
Baseline: `9acae1a`, with `ab72599` (provenance) and
`405e4cd` (RTTI back-references) merged in.

## What changed

| # | Recommendation | Result | Commit |
|---|---|---|---|
| 1 | False exact answers around switches and exceptions | Fallthrough, `catch`, `__except` and `__finally` paths are joined. `exception_transfer` keeps them apart from calls. A function with an unresolved jump is open in full. | `4e6fa00`, `a255443` |
| 2 | Forwarded callbacks | A parameter passed on unchanged is followed through calls, tail jumps and thunks, on demand. Registration is not shown as a call. | `63d6802` |
| 3 | Evidence in functions mode | Entry, export, TLS, handler and initializer roots, relocations, table slots and address uses are recorded. `evidence_scope` says how much was read. | `1e02e9c` |
| 4 | Calls across modules | Imports, delay imports, forwarders and `GetProcAddress` bind to supplied modules. Without one, the module and the name or ordinal stay visible in `external_targets`. | `01a3974`, `a538e13` |
| 5 | Overbroad virtual dispatch | A call on the caller's own `this` leaves out sibling classes, but only if their complete RTTI contradicts the calling class. | `b0499bc` |
| 6 | Pointer values from address to call | Fields, globals, registries, returned pointers and callbacks across modules are followed in a bounded solver. Results are possible targets. | `a538e13` |
| 7 | Convergent control flow | Joins, loops and switch tables are solved to a fixed point. A path that is not known leaves the answer open. | `4e6fa00` |

[The index reference](../index/README.md) describes each field and limit.

## Measured result

The input was a local x64 Debug build of `peelf-index` with its PDB, in
functions mode. Both indexers read the same two files.

| | Baseline | Now |
|---|---:|---:|
| Indirect sites, without import slots | 1,067 | 1,067 |
| Sites with at least one possible target | 563 | 616 |
| Sites without one | 504 | 451 |
| Site and target pairs | 1,178 | 1,367 |
| Pairs lost | | 0 |
| Largest set of targets | 43 | 43 |

All these sites stay open. The new pairs are candidates, not proof that a
call happens. This is one program: other code will differ, and no large
private build was exported for this work.

The false answers and the narrowing were measured on small synthetic
programs, compiled with and without optimization. They compare actual
sites with the functions they can reach, and include near misses: a
callback that is only registered, an overwritten pointer, a sibling
override, a module with the wrong digest. Narrowing removed only one
table from one set in the index above, which has almost no such calls.

**Cost:** the Debug self-index grew by 15%, an optimized image without
new debug facts by 18%. A Debug indexer took about 7.4 minutes instead of
5.9. A Release indexer took 113 seconds with one thread and 94 with eight.

## Review

An independent review of `405e4cd..b0499bc` found six problems. All are
fixed in `a255443`, each with a test that fails on the earlier code.

1. Code before undecodable bytes could keep an exact answer although a
   later jump in the same function was unresolved.
2. A bounded byte load that belonged to no switch could mark code as data.
3. Handler data shared by many functions could take excessive time and memory.
4. Overlapping indexed tables could record an excessive number of slots.
5. A long or circular chain of export forwarders had no fixed limit.
6. A callback through a forwarded export was lost if the module was listed
   but not pinned.

The integration review of `f2cfd69` found seven more. All are fixed, each
with a test that fails on `f2cfd69`.

1. An indexed store such as `[rsp+rdx*8+32]` left a saved pointer in place, so
   a call could be `exact` for a value that the store may have replaced. Vector
   and other stores that the decoder reports as reads had the same effect.
2. A switch counted as resolved after a check of only part of its index, or of
   flags that a later instruction had changed.
3. A virtual slot in the EXE that leads into a DLL gave the body the table's
   module. The table and the body now each keep their own.
4. The top-level destination named the one local body although another
   alternative was an import without a body. It is now null.
5. Callback queries compared addresses in different modules. Rows now have
   `write_image_id`, and order counts only inside one function.
6. Unwind data that could not be read was not listed if the image had no
   recognized handler.
7. Two supplied DLLs with the same name made one import look like a
   `runtime_choice`. This affected virtual slots, indexed tables and callbacks.

A separate commit then made one more loss visible. The search for pointer
values recorded the gap `pointer_path_limit` when it stopped early, but call,
callback and caller queries left it out. They now list it.

The review of that commit found that a walk across images listed only the
losses of the image it started in. A `callers` walk now lists the losses that
can hide a caller in any image, and a `callees` walk those of the images it
reached. `symbol-detail` had the same fault for its incoming calls. An index
from an earlier version can store `pointer_path_limit` without naming it in its
own list of caller losses. Caller queries now show it there as well.

A virtual call then still hid some of its alternatives. A class whose function
has no recorded body, or whose table is in a DLL that was not supplied, left no
trace, so the one known body looked like the only destination. A separate commit
now accounts for each selected table as a body, an import, the pure-call trap or
an unresolved slot with its reason, and names admitted classes without a table.
In the new fixture, three calls out of nine change their main answer: two lose a
destination that was not the only one, and one gains the import behind an
adjusting thunk. No body is added, and the known ones stay. In the self-index,
68 sites now name a class without a table. No slot was unresolved, and all
answers and pairs are the same. Large private builds were not measured. The
ELF trap was tested on a synthetic file.

The review of that commit found that the import of a class was matched by name
across all PE images. A class with the same name in an image for another machine
could attach its DLL to an unrelated call and remove the destination. An import
now counts only for its own image and for matched images of the same format and
machine. The commit message also said that missing alternatives always withhold
proof. That is wrong for a class without a table and without such an import: an
`audit` answer can still be `closed`, on the stated assumption that the build is
complete. A test now covers both.

Correcting the switch check opened two more functions in an optimized image.
None of its 63,351 answers and 36,384 targets changed. The self-index
kept all 1,367 pairs and the same runtime choices.

## Validation

- Full Debug CTest after the corrections: 1,233 passed, 21 skipped, none
  failed. The skipped tests need files or a decompiler that this build does
  not have.
- The run of `f2cfd69` had **1 failure**,
  `MonitoringRecordingTest.EveryCutKeepsWholeFramesAndEveryChangeIsSafe`. It
  replaces one file hundreds of times, and Windows sometimes refuses a
  replacement. A separate script that only replaces files got the same access
  error 3 times in 1,500. That code is the same as in the baseline, and the
  test passed in the later run. It can fail again.
- Release: 231 of 231 index, packaging and architecture tests passed.
- The native compiler fixtures, the four native oracles and the packaging
  test passed.
- One and eight threads produced byte-identical databases: 83 tables,
  2,901,893 rows. The multi-module and control flow fixtures also compare
  one and four threads.
- **Not run:** Linux, CI and large private builds. ELF input was
  read on Windows only, in unit tests and small packaged examples.

## Remaining limits

- A switch stays open if its bound needs an earlier sign check, or if its index
  is extended separately on several paths.
- An address inside a stack array exposes the whole frame, because the
  index does not read the extent of each local.
- Linux landing pads are not read. Calls there stay open.
- A receiver that is reloaded, reassigned, adjusted or reached through a
  virtual base is not narrowed. Neither is a class without RTTI.
- Narrowing assumes that `this` is a live object of the calling class.
- Several values stored in one shared place are all listed, but this alone
  does not set `runtime_choice`.
- In functions mode, a pointer in data that no recorded instruction or
  relocation leads to is not found.
- At most 16 values per join, 32 forwarders and 16,384 nodes per pointer
  search. Beyond a limit, the site stays open.
- Older indexes lack the new evidence. Export again to a fresh directory.
