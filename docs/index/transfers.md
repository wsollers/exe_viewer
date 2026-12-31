# Native transfer evidence

[`scan_transfers`](../../libs/analysis/include/peelf/analysis/graphs/transfers.hpp) walks
the executable sections of **one image**, not a list of known functions. It uses the
project's Capstone 5.0.6 backends in detail mode. A row is evidence of an instruction
at a possible boundary, **not** a proven call graph edge, executed path, source-level
call, or compiler optimization decision.

`--mode functions` instead uses `scan_function_transfers` over the union of
recorded extents. It retains calls, possible tails, unresolved unconditional
jumps and static-slot stub evidence, **not** ordinary intra-body jumps, returns,
interrupts or a section-wide address inventory. An x86/x64 `lea` or pointer-sized
`mov` of a recorded entry or jump stub is kept as an
[address use](README.md#entry-points-and-address-uses), not a call. A referenced
x86/x64 destination outside the union can be probed for one near jump; this
does not extend the coverage denominator. [Metadata-only PE providers](README.md#metadata-only-pe-providers)
skip the body scan and follow direct jumps from exports, virtual slots and
thunk destinations, probing each distinct unowned RVA once.

## What a row means

`site` and non-null `target` are image-relative byte offsets. The decoder runs at the
section's virtual address; the scanner subtracts `image_base()` after interpreting the
instruction. A representable direct target need not be in a known function, mapped,
or itself an instruction boundary. The scanner never uses a pointer slot, displacement
on a register operand, bit number, stack adjustment or segment selector as a callee.
`mnemonic` preserves Capstone's spelling. `resolution` records the addressing form or
the reason a classification could not be made.

For x86/x64 register and memory calls and jumps, the following fields describe the
operand independently of the transfer kind:

* `base_register` holds the indirect register itself (e.g. `rax` for `call rax`)
  or the memory base (`rip` for `[rip+32]`). `index_register` holds the memory index,
  if present. Missing register names are empty. These fields are not a complete
  effective address expression: scale and segment are not recorded.
* `displacement` is the signed memory displacement reported by the decoder, including
  zero for `[rax]`. It is null for a register-only or direct transfer, **not** a
  direct branch's relative immediate.
* `slot` is the RVA of a statically addressable pointer location, **never its contents**.
  Unindexed, unsegmented absolute memory operands use the encoded address width.
  RIP-relative slots use checked addition of the signed displacement to the next
  instruction VA; EIP-relative addressing uses the architectural 32-bit wrap.
  Overflow, an address below the image base, a segment override, an index or a
  runtime-dependent base leaves `slot` null. A zero RVA is valid. No mapping,
  import, pointer value or callee identity is inferred. These fields are empty/null
  on other ISAs.
* `next_pc` is the byte immediately following this instruction, not a prediction of
  control flow. An x64 `loaded_slot` records a RIP-relative load into the next call's
  register only for the adjacent pair with no known entries or gaps between them.
  With x64 operand tracking, an intervening join must also preserve that load.
  It is not the operand's `slot`. Static x86/x64 LEA and pointer-width MOV immediates
  are recorded as address-use candidates, not transfers.
* In PE x64 and supported SysV x86-64 ELF exports, `call_operand` tracks register copies, stack
  homes, and the two receiver-relative loads when the receiver still agrees with
  the call's `rcx` (Windows) or `rdi` (SysV). Two reads of an unchanged stack
  word can agree without identifying the pointer stored there. Partial writes,
  possible aliases, calls and joins invalidate that unknown word's identity.
  Separately, a saved Win64 virtual target can survive bounded argument
  calls. If a loop forms an indexed frame address, a matching PDB member
  call can still support a candidate. Matching receiver reads do not prove
  the object stayed unchanged or bind an incoming parameter. See
  [saved virtual targets](README.md#saved-virtual-targets).
  `slot_offset` is from the slot load, never the stack offset.
  A recognized PE Guard dispatch operand selects the target value in `rax`; the
  helper slot is evidence, not a destination. Lost provenance at joins, writes,
  unsupported operations or decoder gaps does not justify falling back to an
  arbitrary displacement. This is not a general interprocedural value analysis.
* The extent of a store comes from the instruction, not from the disassembler's
  access flags, which mark stores such as `movups [mem], xmm0` as reads. A store with
  an index register, a `rep` prefix or no known size can reach any word of the frame.
* Operand tracking takes two passes over x64 code. The first collects loops, readable
  jump tables, labels and handler stores; the second reports. A function with loops is
  read once more so that a value from a backedge reaches the loop header. An optional
  `ControlHints` argument supplies labels and funclets known from unwind data.
  `ScanStats::open` lists intervals with an unknown incoming path. No register address
  is reported as the only value there. See
  [control flow and exceptions](README.md#control-flow-and-exceptions).

The [post-merge resolver](README.md#call-evidence-and-read-only-queries) preserves
these raw facts. The Windows x64 [compiler oracle](../../tests/fixtures/call_facts/README.md)
verified a deep direct call, direct tail, import, delay import, stub, loaded pointer,
virtual slot and unresolved register. Five signatures had independent site-type
evidence. The two virtual targets remain candidates; neither was observed executing.
There is no equivalent verified ELF or alternate-ISA call-type claim.

Additional MSVC x64 compiler checks distinguish operand recovery from target-set
completeness. The following are export-time results, not runtime observations.

| Form | Verified evidence | Remaining gap |
|---|---|---|
| Register or spilled virtual call, including Guard dispatch | Receiver-relative load, slot offset, distinct primary/secondary base tables, virtual base adjustment, member thunk and cross-image override | A complete nonempty partition depends on the [receiver assumptions](README.md#destination-and-argument-evidence). A missing class leaves the physical union open, even if its other logical contexts close. |
| Function-pointer branch or indexed table | Local address alternatives and bounded read-only cells with relocations. Repeated witnesses for the same cell count once. [Runtime choices](README.md#runtime-choices) keep a bound arm alongside missing cells or an unknown address. | Partial and mutable tables, unbounded loads and joins with an unknown path remain open. |
| Parameter, object field, global and registry | Synthetic builds corroborate selected writes, argument positions, typed returns, recursive forwarding and candidate bodies. | Passing is not retention. An untyped return can support candidates, not escape. Observed writes do not prove that every writer was found. |
| Imported, delayed, dynamically looked-up and callback targets | Pinned import/export joins, constant lookup, function argument and cross-image parameter-call paths | An unresolved provider or callback input is not a unique target. A registration is not a callback invocation. |

| `kind` | Evidence | Not established |
|---|---|---|
| `direct_call` | Immediate call or branch with link. `direct` normally has a target; `segmented`, `below_image_base`, `target_overflow` and `missing_operand` do not. | Destination identity, execution of a predicated call, or whether a link idiom is really making a call. |
| `indirect_call` | Register or memory call (`register`, `conditional_register`, `memory`, `indexed_memory`). | No unique target follows from the operand. Additional import, load or virtual-slot evidence is separate. |
| `intra_body_jump` | Direct unconditional jump; the whole instruction and target belong uniquely to the same physical extent. | Whether this is a loop, branch to an epilogue or jump to an alias. |
| `tail_candidate` | Direct unconditional jump from one uniquely owned instruction to the **start** of a different uniquely owned extent. | A true tail call. Thunks, split/cold bodies and mistaken boundaries can look identical. No requirement that it be the last instruction: optimized code can have multiple exits. |
| `indirect_tail_candidate` | x86/x64 near register or unindexed memory `jmp` ending **exactly** at the exclusive end of one known body. Resolution stays `register` or `memory`; target stays null. | Target or a proven tail. No promotion across a gap, section boundary, or indexed addressing in the body, including an indexed load followed by a register jump. This conservative filter can miss real tails; switches not using indexed operands can still look like tails. |
| `conditional_jump` | Predicate, counter, compare, bit test or conditional control transfer. May have a target; never promoted to a tail. | Taken path or fall-through. |
| `dispatch` | Unresolved indirect jump, table branch or PC write. Resolution names the operand (`register`, `memory`, `indexed_memory`, `pc_write`). | Switch cases, vtable identity, indirect target or tail status. |
| `unknown_jump` | Unconditional jump with `unowned`, `ambiguous_ownership` or `other_body_interior` evidence, or an unrepresentable target. A usable target is retained. | Unique caller/callee relationship. |
| `return` | Return opcode or conventional link-register/stack return idiom, including conditional and system variants. | Continuation address or stack discipline. |
| `unknown` | Interrupt/system group, unclassified control group or missing/unrecognized operand. | A normal function call, jump or return. |

The caller supplies **distinct**, half-open physical ranges sorted by starting RVA.
An empty list is valid. Nested extents are not collapsed and the nearest preceding
start does not win. Two owners intersecting even one instruction byte preclude
promotion; exact aliases sharing a single physical range are the caller's responsibility
to deduplicate. Calls do not require body membership. Source-level instances, inlines
and names are separate evidence.

## ISA review matrix

Tests below are the exact GoogleTest names in
[`index_transfers_test.cpp`](../../tests/unit/index_transfers_test.cpp). All 44 ran on
a Windows x64 host with the built-in Capstone backends. These are synthetic instruction
streams, not certification of every encoding, OS ABI, compiler or execution host. LE/BE
refer to instruction bytes unless noted. Native Linux remains unverified.

The [optimized compiler fixture](../../tests/fixtures/build_index/README.md) independently
verified 11 x64 sites on Windows: direct and indirect calls, direct and indirect tail
candidates, local and conditional jumps and returns. Its compiler did not reproduce
split code. Stub and import resolution, address uses, call-site types and virtual
candidates require separate evidence beyond these instruction classifications.

The [C and C++ transfer examples](../../tests/fixtures/transfer_cases/README.md)
have a separate source answer table. MSVC x64 produced matching listing and
linked-image witnesses for 47 Debug and 43 Release labels. Those counts
are not recovered targets or the [44-marker index scores](../reports/2026-12-28-index-integration.md#compiler-controls).

| ISA / mode | Calls | Jumps, dispatch and returns | Capability boundary / untested variants | Test and status |
|---|---|---|---|---|
| Function mode, x64 | Deep direct and indirect sites; union of disjoint/overlapping extents | Selected tails, unresolved jumps and exact jump-stub probes | No padding rows. Missing backing is reported; non-x86 point stubs unsupported. No claim of per-ISA graph parity. | `IndexTransfers.FunctionScanVisitsOnlyRecordedRegionsWithoutAWindowLimit`, `IndexTransfers.FunctionScanClipsAtEntriesAndDoesNotProveTailsAcrossSections`, `IndexTransfers.FunctionScanDistinguishesAliasesOverlapsAndUnresolvedJumps`, `IndexTransfers.FunctionScanKeepsLoadAndEntryJumpSlotsAndAddressOperands`, `IndexTransfers.FunctionScanPartitionsOnlyRequestedBytesAcrossMappingsAndHoles`, `IndexTransfers.FunctionScanPreservesModesAndReportsUnsupportedOrAbsentCoverage`, `IndexTransfers.PointStubDecodesOneExactDirectOrImportJump` — passed (Windows x64) |
| x86, 32-bit LE | Near relative, register and memory `call`; far immediate `lcall` is segmented, not a flat RVA. | Near `jmp`, far `ljmp`, Jcc/JCXZ family, LOOP family, XBEGIN abort target, RET/RETF/IRET and system exits. Same indirect-tail filter as x64. | No 16-bit mode, segment translation or indirect target recovery. High-bit 32-bit addresses preserved. | `IndexTransfers.X86HighAddressesLoopsAndFarTransfers` — passed (Windows x64) |
| x86-64, LE | Relative `call`, register, RIP-relative and other memory calls. | Direct near jump classification, Jcc, loops, register/memory dispatch, returns. | No IAT/PLT dereference, switch expansion or proof of code boundaries. | `IndexTransfers.X64RelativeCallsSlotsAndTailEvidence`, `IndexTransfers.UnrepresentableTargetDoesNotWrapIntoAnRva` — passed (Windows x64) |
| x86/x64 indirect tail heuristic | Does not change calls. | Only a terminal, uniquely owned near `jmp` with an unresolved register or unindexed memory operand. | Indexed branches, possible indexed switch sequences, incomplete bodies, overlaps and ordinary unresolved jumps remain `dispatch`. Synthetic case runs in x64 mode. | `IndexTransfers.IndirectTailsNeedCleanUniqueBodyEnds` — passed (Windows x64) |
| x86/x64 operand facts | Register, memory displacement and statically computable pointer-slot RVA. | Same facts on indirect jumps; `target` remains null. | x86 absolute slot, x64 positive/negative RIP-relative slots, indexed, segmented, below-base and overflow cases. | `IndexTransfers.X86HighAddressesLoopsAndFarTransfers`, `IndexTransfers.X64RelativeCallsSlotsAndTailEvidence`, `IndexTransfers.X64OperandFactsNeverDereferenceSlotsOrRegisters`, `IndexTransfers.RipSlotArithmeticRejectsWrapAndBelowBaseButKeepsZeroRva` — passed (Windows x64) |
| x64 address selection | Forward conditionals, compatible stack homes, register copies and 64-bit conditional moves. Preserve known definitions and an explicit unknown arm. | The same operand tracker applies at supported indirect tail candidates, not arbitrary dispatches. | No path feasibility, loop-carried values or promotion from one surviving arm to exact. | `IndexTransfers.PartialSelectionsKeepOnlyTheSupportedArm`, `IndexTransfers.ForwardLadderKeepsBothKnownArmsAndTheUnknownDefault`, `index_type_detail.py` |
| x86/x64 materialized addresses | LEA and pointer-width MOV immediate operands are candidate uses, not calls. | No new jump edges. | Exact target entry needed. Narrow, dynamic or unrepresentable addresses excluded. | `IndexTransfers.AddressUsesAreMaterializedOperandsNotCallees`, `IndexTransfers.X86AddressUsesRespectWidthAndImageBase`, `IndexTransfers.AddressUsesExcludeNarrowDynamicAndUnrepresentableSources` — passed (Windows x64) |
| x64 adjacent register loads | RIP-relative MOV and matching register call retain the source slot. | No control-flow following. | A gap, conflicting entry, section boundary or mismatched register prevents pairing. No general register tracking. | `IndexTransfers.RegisterCallKeepsAdjacentLoadSourceSeparateFromItsOperand`, `IndexTransfers.RegisterLoadEvidenceRequiresOneUnambiguousAdjacentPair`, `IndexTransfers.RegisterLoadEvidenceStopsAtImageEntryAndSectionBoundaries` — passed (Windows x64) |
| x64 receiver reloads | Same unchanged frame word, vfptr and nonnegative aligned slot load. | The transfer's own stack displacement does not select a virtual slot. | No runtime class proof. Partial overwrite, alias, join and changed RSP controls. | `IndexTransfers.RepeatedReceiverHomeNeedsNoAssumedValueAndLosesIdentityOnWrites` — passed (Windows x64) |
| x64 loop headers | Invalidate first-iteration register, argument and spill values at a backedge target. | The induction recognizer can still check a bounded cursor. | A new stack origin is not evidence of an unchanged value across iterations. | `IndexTransfers.BackedgesCannotPublishTheFirstIterationAsTheOnlyValue`, `IndexTransfers.LoopHeadersForgetPriorSpillsAndIncomingArgumentValues` — passed (Windows x64) |
| PE x64 virtual operands | Receiver copy, spilled slot and Guard dispatch target register. | A Guard helper is not the implementation. | Displacement-only and clobbered operands do not establish slots. | `IndexTransfers.PeSpilledSlotRetainsItsReceiverAndBothLoads`, `IndexTransfers.PeGuardDispatchUsesLoadedTargetNotHelperOrStackOffset`, `IndexTransfers.PeDisplacementAloneAndClobberedValuesAreNotVirtualSlots` — passed (Windows x64) |
| PE x64 saved virtual targets | Global or field reload; fixed or probed stack slot across argument calls, including typed calls in loops. | Keep the slot loads and spill, not a claim about the live receiver. | A join needs the same word, home and load on every path. An indexed address is not itself a write. An overlapping store, an unbounded outgoing area or direct exposure of the saved word can invalidate the chain. | `IndexTransfers.PrivateSpillKeepsGlobalAndFieldReadsButNotPossibleAliases`, `IndexTransfers.SavedVirtualSlotIsNotAReceiverBindingOrAnOutgoingArgument`, `IndexTransfers.ProbedFrameRequiresAnIndependentSizeAndFreshTarget`, `index_spills.py` (aggregate escape and loop controls) |
| x64 joined pointer arguments | Separate the reload from the selected addresses, including an unknown arm or a copy to the stack. | A direct callee can be exact while its argument varies. | Not a formal argument count or a unique value. | `IndexTransfers.JoinedArgumentsKeepReloadAndSeparateKnownAndUnknownArms`, `index_spills.py` (MSVC x64) |
| MSVC x64 table inventory | Alternate publics, module-local vftables, function-local RTTI names and repeated anonymous scopes on simple types. | `receiver_table_missing` flags a witnessed omission for the applicable receiver set, not every site. | Missing fixups or type links can prevent a warning. Unlisted tables never generate candidates. | `IndexPdb.RetainsAlternateVftableSymbolsWithTheirOwnStreamAndAddress`, `IndexClassFacts.UnlistedReceiverRequiresRelocatedCompleteHeaderAndCode`, `IndexClassFacts.MsvcNestedAnonymousScopeKeepsTheLocatorAndRejectsInvalidBackReferences`, `index_type_detail.py` |
| PE x64 pointer operands | Address choices, parameter and field inputs, writes and bounded table cursors. | Loop evidence requires a matching bound, increment and backedge. | Not proof of all writers or of argument retention. | `IndexTransfers.PePointerChoicesPreserveDefinitionsNotClobberedRegisters`, `IndexTransfers.PePointerSourcesAndWritesKeepArgumentAndIndexEvidence`, `IndexTransfers.PeArrayCursorNeedsMatchingStrideBoundAndLoop`, `IndexTransfers.PeSpilledCursorRequiresTheBackedgeToItsOwnIncrement` — passed (Windows x64) |
| PE x64 incoming homes | Unaliased incoming register homes can preserve forwarding across a nested call. | Outgoing stack arguments are writable; taking a frame address disables preservation. | Not a complete memory model. An indexed store relative to RSP leaves every home only possible. | `IndexTransfers.OnlyPrivateWin64IncomingHomesSurviveNestedCalls`, `index_type_detail.py` — passed (Windows x64) |
| x64 forwarded arguments | A formal still in its own register at a call is an ordinary `incoming` ABI input. Resolution adds a pointer step when a callee calls, stores or returns it. | Includes direct tail candidates and thunk targets. | Not recorded for every forwarded object. No stack arguments or narrowed values. | `index_pointer_paths.py` (MSVC `/O2`, `/Od`, incremental link) |
| x64 stored pointers | A store records the object, offset and value; a call records the words of a frame object that it passes. | Same at indirect tail candidates. | Same function only; [resolution](README.md#pointer-paths) connects functions. No 128-bit stores. | `IndexTransfers.PointerFactsNameObjectsAndTheStoreThatReachesACall`, `index_pointer_paths.py` (MSVC `/O2`, `/Od`) |
| PE x64 local address spills | Preserve a private pointer above shadow space and below the return address across a direct register-only call. | A unique complete PDB procedure signature must establish the bound. A single incremental jump must agree with its bytes. | Unknown or stack arguments, variadics, or frame exposure on any joined path invalidate the spill. | `IndexTransfers.LocalAddressNeedsBoundedDirectCalleeAndPrivateFrameOnEveryPath`, `index_type_detail.py` — passed (Windows x64) |
| PE x64 PDB-backed slots | Qualified table publics and compatible nonvirtual offsets, including two folded subobjects. | Probe jumps reached only from a recorded slot or debug thunk. A cycle stays open. | Without RTTI these are candidate paths, not a receiver proof. | `index_type_detail.py` — passed (Windows x64) |
| ELF64 x86-64 SysV | Integer-register copies, frame homes, field writes, indirect source and RDI-relative slot evidence. | ABI register evidence also applies to supported tail candidates. | No assumed process parameters, Windows home space or closed register sets. [Local ELF comparison](../reports/2026-12-28-index-integration.md#elf-comparison) found virtual alternatives in Debug only. | `IndexTransfers.SysVTracksIntegerPositionsAfterFrameSetupAndInvalidatesVolatileState`, `IndexTransfers.SysVSlotRequiresSameRdiAndDoesNotAssumeProcessArguments`, `BuildIndex.Publication` — passed (Windows x64 host) |
| ARM A32, LE/BE (BE8 uses LE instructions) | BL, BLX immediate/register; BLXNS register when decoded. | B/Bcc, BX family, conventional BX LR, MOV PC,LR, POP/LDM with PC, other identified PC writes. | `$a`, `$t`, `$d` ELF mapping symbols select mode/data. Without marks, entry bit or PE ARMNT selects Thumb, otherwise A32. Stripped mixed-mode code and literal pools remain uncertain. BE/BE8 not exercised. | `IndexTransfers.ArmMappingSymbolsSwitchModeAndExcludeLiterals` — passed (Windows x64) |
| ARM Thumb / Thumb-2 | BL, BLX. | B/Bcc, CBZ/CBNZ, BX, TBB/TBH dispatch and return idioms. | Same mapping assumptions as A32. No following runtime mode changes or jump-table entries. | `IndexTransfers.ArmMappingSymbolsSwitchModeAndExcludeLiterals` — passed (Windows x64) |
| AArch64, LE instructions | BL, BLR and authenticated BLR variants. | B/B.cond, BC, CBZ/CBNZ, TBZ/TBNZ, BR, RET, ERET and authenticated variants. | Uses the last operand for target, not the tested bit. `$x`/`$d` honored. Authenticated forms not exercised; pointers not resolved. | `IndexTransfers.Arm64UsesTargetRatherThanTestedBit` — passed (Windows x64) |
| MIPS32, LE/BE | JAL/JALX, BAL, classic conditional link branches, JALR including hazard-barrier form. | J, B, grouped conditional branches, JR/JALR-to-zero, JR RA and ERET. | BE case. No delay-slot execution analysis. MIPS16, microMIPS and Release 6 flags rejected, not silently decoded as classic MIPS. | `IndexTransfers.BigEndianMipsAndPowerPcLinkAndRegisterBranches` — passed (Windows x64) |
| MIPS64, LE/BE | Same classic link forms. | Same classic jumps and return idioms. | Same exclusions; BE case, not high-region pseudo-direct addressing. | `IndexTransfers.BigEndianMipsAndPowerPcLinkAndRegisterBranches` — passed (Windows x64) |
| PowerPC32, LE/BE | Immediate B/BC with LK, linked LR/CTR/TAR branches. | Unlinked B/BC, branch-option tests, CTR/TAR dispatch, LR return idiom. | Opcode, BO and LK bits disambiguate aliases. BE case; no VLE, pointer or descriptor resolution. | `IndexTransfers.BigEndianMipsAndPowerPcLinkAndRegisterBranches` — passed (Windows x64) |
| PowerPC64, LE/BE | Same LK forms. | Same B/BC and indirect branch families. | BE case. No ELFv1 descriptor following or TOC tracking. | `IndexTransfers.BigEndianMipsAndPowerPcLinkAndRegisterBranches` — passed (Windows x64) |
| RISC-V RV32 + C, LE | JAL/JALR with nonzero destination, C.JAL/C.JALR. | JAL/JALR with x0 destination, C.J/C.JR, Bxx, C.BEQZ/C.BNEZ, zero-offset link-register return and privileged returns. | PC-relative operands are displacements. Link writes are a convention, not proof. No AUIPC/JALR folding. | `IndexTransfers.RiscvLinksAliasReturnsAndJalrDisplacements` — passed (Windows x64) |
| RISC-V RV64 + C, LE | JAL/JALR with nonzero destination, C.JALR. | Same branch and return rules; compressed JR exercised. | No BE or unsupported extension decoding. No claim that every nonzero destination is an ABI link register. | `IndexTransfers.RiscvLinksAliasReturnsAndJalrDisplacements` — passed (Windows x64) |
| Unknown, unsupported mode or missing backend | None inferred. | No fallback decoder or fabricated transfer. | File-backed executable section ranges become `unsupported_isa` gaps. Test covers Unknown and BE x86/RV64; no executable ranges is a separate gap. | `IndexTransfers.UnsupportedIsaAndAbsentSectionsAreNotCoverage` — passed (Windows x64) |
| ELF executable `PT_LOAD`, any ISA | No calls inferred outside executable sections. | No fallback disassembly of headers, padding or other unclassified bytes. | Report disjoint uncovered ranges even with partial section coverage or overlapping segments. Distinguish a sectionless load from an empty image. | `IndexTransfers.ExecutableLoadsReportOnlyTheDisjointSectionComplement`, `IndexTransfers.SectionlessLoadsDistinguishBackedTruncatedAndEmptyRanges` — passed (Windows x64) |

## Coverage and failure semantics

The scanner uses one reusable `cs_insn` per continuous decoding region over a borrowed
file span. There is no instruction, transfer, function or byte limit inherited from
display, reference or neighborhood scans. It stores section/load boundaries, ARM mapping
markers and a sampled ownership index (at most 65,536 prefix summaries), **not** a
copy of the code or a growing list of decoded instructions or results. Callbacks run
synchronously in increasing site order. Copy any row needed after the callback.
An exception aborts the scan and propagates; consumers must discard partial output.

The optional final callback `processed_range(start, end)` receives maximal half-open
RVA spans of successfully decoded instructions, including non-transfers. The scanner
keeps one pending span and flushes it on a gap, a nonadjacent instruction or successful
completion. Adjacent sections coalesce. A gap or unmapped hole is never bridged.
On success, the sum of reported lengths equals `processed`; an empty or wholly
undecodable image reports no processed spans. Omitting the callback does not change
the counters, gaps or transfers.

* `processed` counts successfully decoded bytes; `instructions` includes non-transfers.
  `unread` counts skipped bytes. Their byte sum covers the **union** of nonempty
  executable section ranges (virtual size, or file size when virtual size is zero)
  and declared file-backed executable ELF `PT_LOAD` ranges (`p_filesz`, not `p_memsz`).
  Section file padding and load zero-fill do not independently contribute bytes.
* Subtract the executable-section union from the executable-load union. Each remaining
  file-backed interval yields `uncovered_executable_segment` and contributes to `unread`
  once, even without section headers. Missing file bytes yield `truncated` unless
  another load supplies the same address. Segment boundaries never split a section
  instruction. Only an empty union yields `no_executable_sections` at `[0,0)`, a
  zero-byte diagnostic, not proof of absence of code.
* Gaps are half-open RVAs. `overlapping_sections` skips multiply mapped ranges once;
  `truncated` means missing declared file bytes, `not_file_backed` a virtual-only tail.
  `mapped_data` skips ARM data marks, `ambiguous_mode` conflicting mapping symbols,
  `misaligned_code` an unaligned prefix, `unsupported_isa` an unavailable decoder/mode.
* `undecodable` coalesces failed attempts, advancing one byte on x86, two on Thumb
  and RISC-V, four on other fixed-width ISAs, clipped to remaining input. A successful
  resynchronization is not evidence that the new boundary is correct. Linear decoding
  can also accept data, padding, stale relocations or code in the wrong mode without
  reporting a gap. **Decoded byte coverage is not semantic completeness.**
* Empty/reversed body ranges, out-of-order starts, unavailable callbacks,
  unrepresentable section/load addresses and executable loads with `p_filesz > p_memsz`
  fail with a typed error. Decoder initialization
  or allocation failures are errors rather than successful empty scans.

| Cross-cutting check (x64 synthetic input) | Test and status |
|---|---|
| Ambiguous source/target ownership, straddling instruction and interior targets | `IndexTransfers.NestedRangesAndStraddlingInstructionsDoNotProveTails` — passed (Windows x64) |
| Invalid bytes, recovery, truncation and virtual tails | `IndexTransfers.DecodeRecoveryAndMissingBytesAreAccountedOnce` — passed (Windows x64) |
| Exact recovered spans, adjacent sections, holes and ELF executable-load complement | `IndexTransfers.ProcessedRangesCoalesceAdjacentCodeButNotRecoveryGaps`, `IndexTransfers.ExecutableLoadsReportOnlyTheDisjointSectionComplement` — passed (Windows x64) |
| Overlaps, raw padding, zero-length PE sections, non-executable sections and malformed file offset | `IndexTransfers.SweepsOverlapsWithoutDuplicateSitesOrRawPadding`, `IndexTransfers.PeZeroExtentDoesNotTurnFilePaddingIntoUnscannedCode` — passed (Windows x64) |
| Malformed extents, section and sectionless load address arithmetic | `IndexTransfers.RejectsInvalidRangesBeforeCallingSinks` — passed (Windows x64) |
| Synchronous abort from transfer, gap and processed-range callbacks | `IndexTransfers.CallbackExceptionsAbortSynchronously` — passed (Windows x64) |
| Transfer after one million non-transfers | `IndexTransfers.ScansBeyondDisplaySizedWindows` — passed (Windows x64) |
