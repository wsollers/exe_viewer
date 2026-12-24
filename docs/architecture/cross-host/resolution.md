# Cross-host image, library and symbol resolution

[Matrix](matrix.tsv) · [Scenarios](cases.json) · [Validator](validate.py) · [Handoff](handoff.md) · [Shared services](../../SHARED_SERVICES.md#windows-and-linux-cross-host-analysis)

**One rule drives this contract.** Which file answers "what did the target load" depends on the target, the files the analyst supplied and the request. It never depends on the machine running the viewer.

**Status.** Sections marked *Today* describe source at `3b22896fad26388b338c9b7d41610468ba1bcc16`. Claims labelled **tested** were observed on Linux in a probe or test listed in the [handoff](handoff.md#validation). **Source** means read and not run. Everything under *Proposed* is a design with no implementation. Nothing here was run on Windows.

## 1. Today

### Target facts

| Fact | Where it comes from | Gap |
|---|---|---|
| Format, architecture, width, byte order | Declared by the file. [`open_binary_image`](../../../libs/images/src/common/binary_image.cpp#L486) parses it and [`from_image`](../../../libs/foundation/include/peelf/foundation/target_layout.hpp#L74) copies it. | [`AddressWidth::Bits64`](../../../libs/foundation/include/peelf/foundation/target_layout.hpp#L45) and little endian are defaults. A layout nobody filled in looks like a 64-bit little-endian fact. |
| Architecture of a session | Reported by the session | When unknown, the viewer [`Architecture::X86_64`](../../../libs/application/src/sessions/binary_model_live.cpp#L207) is assumed without a mark (source). |
| Universal slice | Chosen by index, slice name or architecture | [`parse_rebased_image`](../../../libs/images/src/common/binary_image.cpp#L535) and [`parse_mapped_image`](../../../libs/images/src/common/binary_image.cpp#L555) take no slice option. A universal file reopened for a live or dumped module gets slice 0 (source). |
| OS and ABI | Mostly declared. [`classify_elf_abi_and_os`](../../../libs/runtime/src/contracts/capability_matrix.cpp#L318) uses the ELF header and notes, then infers from the interpreter name. ELF alone stays unknown, as required. | [`TargetProfile`](../../../libs/runtime/include/peelf/runtime/contracts/capability_matrix.hpp#L84) does not say whether a value was declared, inferred or supplied. A Mach-O file gets no OS. ARM float ABI and arm64e are not expressed. |
| Address translation | [`virtual_address_to_file_offset`](../../../libs/images/src/mapping/image_mapping.cpp#L134) uses ELF segments or PE sections and returns nothing for bytes with no file backing | None found for this unit |

The dependency resolver compares format, width, architecture and byte order in [`images_compatible`](../../../libs/images/src/dependencies/dependency_tree.cpp#L132). It ignores OS and ABI.

### Where the host leaks into dependency lookup

`build_dependency_graph` and `build_dependency_graph_from_file` support imports, delay imports, forwarders and API sets for PE, interpreter, RPATH and RUNPATH for ELF, and rpath, loader tokens and re-exports for Mach-O. All three read the host file system directly.

| Route | Effect | Status |
|---|---|---|
| ELF absolute name | With a sysroot set, the resolver still adds the [`"direct ELF path"`](../../../libs/images/src/dependencies/dependency_tree.cpp#L985). An empty sysroot resolved libc from the host. | tested |
| ELF absolute RUNPATH or RPATH | [`probe_expanded_rpath`](../../../libs/images/src/dependencies/dependency_tree.cpp#L922) never applies the sysroot. The host libc was found with a sysroot set **and** system folders disabled. No option prevents this. | tested |
| ELF relative name with a slash | Falls back to the viewer's working directory, also with system folders disabled | tested |
| PE system folder | [`"SystemRoot"`](../../../libs/images/src/dependencies/dependency_tree.cpp#L848) is read after the sysroot folders. A decoy there was selected. | tested |
| PE name case | [`directory_iterator`](../../../libs/images/src/dependencies/dependency_tree.cpp#L527) order picks one of `LEDGER.dll` and `Ledger.dll`. The other is not reported. | tested |
| ELF name case | The exact name goes to the host file system. NTFS normally ignores case, so a Windows viewer can open a different file. | source |
| Links | [`is_regular_file`](../../../libs/images/src/dependencies/dependency_tree.cpp#L520) follows them. A link inside the sysroot reached a file outside it. | tested |
| Mach-O rpath and install name | An absolute LC_RPATH is probed as is. A [`"direct Mach-O install name"`](../../../libs/images/src/dependencies/dependency_tree.cpp#L1264) is probed on the host before the shared cache rule applies, unless system folders are off. | source |
| Environment | [`"LD_LIBRARY_PATH"`](../../../libs/images/src/dependencies/dependency_tree.cpp#L555) is read only when a flag asks for it. The GUI offers that flag. | source |
| Caller defaults | [`build_dependency_graph`](../../../libs/analysis/src/audit/security_audit.cpp#L2591) in the headless report sets search roots and leaves system folders on, for files and dumps. The report has no sysroot option. | tested |

[Shared services](../../SHARED_SERVICES.md#keep-the-target-separate-from-the-host) describes the first and fourth routes as active when system folders are enabled. That understates the problem. The RUNPATH and working-directory routes stay open when they are disabled.

One loader rule is also wrong. For a library that has its own RPATH, `ld.so` searches that RPATH before the executable's. The resolver starts from the ancestors and [`child_rpaths`](../../../libs/images/src/dependencies/dependency_tree.cpp#L1696) appends the library's own folders last. The same test program loaded `B/libleaf.so` when run and was reported as `A/libleaf.so` (**tested**).

### Recorded modules and memory

| Behavior | Status |
|---|---|
| **An ELF core read returns bytes from a host file.** [`read_memory`](../../../libs/runtime/src/dumps/crash_dump_elf_core.cpp#L576) calls [`try_read_from_nt_file`](../../../libs/runtime/src/dumps/crash_dump_elf_core.cpp#L688), which opens the path recorded in the core. No identity is checked and the caller gets a plain byte count. A core that recorded build ID `9b1f0c5d…` returned `22 22 22…` from a decoy with build ID `dec0dec0…`. | tested |
| **Uncaptured pages read as zeros.** When a segment has fewer file bytes than memory bytes, [`std::fill_n`](../../../libs/runtime/src/dumps/crash_dump_elf_core.cpp#L642) writes zeros. The comment calls this a `.bss` tail. The Linux kernel also writes such segments when it saves only the first page of a mapped file. In a real core with default settings, libc offset `0x1000` returned zeros. The true bytes are `cc 0b 00 00 cf 00 00 00`. | tested |
| **The identity check can compare a file with itself.** [`verify_live_module_backing_identity`](../../../libs/runtime/src/contracts/provenance.cpp#L457) reads module headers through the same `read_memory`. When the core lacks the header page, the decoy supplied it and the result was "Backing image identity verified". | tested |
| **Module images come from the host first.** [`load_live_module_image`](../../../libs/runtime/src/processes/common/process_common.cpp#L1559) opens the recorded path for dumps as well as live processes. For the main module it can also search the viewer's `PATH` through [`resolve_executable_from_command_line`](../../../libs/runtime/src/processes/common/process_common.cpp#L1584). A result that could not be compared is accepted. | source |
| **Minidump identity is dropped.** The module parser reads base, size and [`name_rva`](../../../libs/runtime/src/dumps/crash_dump_minidump.cpp#L895). It skips the timestamp, checksum and CodeView record in the same 108-byte entry. [`ModuleInfo`](../../../libs/runtime/include/peelf/runtime/contracts/process.hpp#L343) has no field for them. | source |
| Minidump memory is honest. [`read_memory`](../../../libs/runtime/src/dumps/crash_dump_minidump.cpp#L534) returns captured bytes only and an error for a hole. | source |

### Symbols

| Data | Today | Status |
|---|---|---|
| PDB found by search | [`find_local_codeview_pdb`](../../../libs/symbols/src/discovery/debug_symbols.cpp#L846) tries the recorded path when it is [`is_absolute`](../../../libs/symbols/src/discovery/debug_symbols.cpp#L854) on the host, then the image folder. `C:\build\x.pdb` is absolute only on Windows, so the two hosts search different places. A recorded UNC path can cause network access on Windows. | source |
| PDB identity | [`pdb_matches_codeview_entry`](../../../libs/symbols/src/discovery/debug_symbols.cpp#L56) requires the GUID, and an age equal to either the info age or the DBI age. An image without a GUID accepts any PDB. | GUID and age tested, missing GUID source |
| ELF and MinGW debug files | [`find_debug_file_mismatch`](../../../libs/symbols/src/dwarf/dwarf.cpp#L2091) compares format, architecture, build ID and debug-link CRC. A file named by the caller fails on a mismatch, and search skips it and continues. Operations task T1 added this while this package was being written. | tested |
| ELF debug files, what is left | A file with nothing to compare is accepted without a mark. [`find_separate_debug_file`](../../../libs/symbols/src/dwarf/dwarf.cpp#L2136) still looks below the viewer's [`/usr/lib/debug`](../../../libs/symbols/src/dwarf/dwarf.cpp#L2211). | source |
| Mach-O dSYM | [`validate_macho_uuid_matches_target`](../../../libs/symbols/src/discovery/debug_symbols.cpp#L158) compares UUIDs when both exist | tested |

**Portable baseline.** The built-in PDB and DWARF readers compile on both hosts. DIA is optional and exists only in Windows builds with [`PEELF_HAS_DIA`](../../../libs/symbols/src/discovery/debug_symbols.cpp#L323). When present it is preferred, and it adds static library names and its own symbol and type lists. The built-in reader still supplies lines and local variables. The same PDB can therefore give different symbol lists on two hosts (**source**). DWARF split units (`.dwo`, `.dwp`) and `.gnu_debugaltlink` files are not opened. [`dia_sdk_available`](../../../libs/runtime/src/contracts/capability_matrix.cpp#L466) reports DIA as available on every Windows build, including those compiled without it (**source**).

## 2. Proposed types

These are sketches for review. `ArtifactId` and byte access belong to the file services unit. Process identity and capture intervals belong to the process sampling unit.

```cpp
// peelf_foundation, beside TargetLayout. OsKind and AbiKind move here from runtime.
enum class FactBasis : std::uint8_t { Unknown, Declared, Inferred, UserSupplied };

template <class T>
struct TargetFact {
    T value{};
    FactBasis basis{FactBasis::Unknown};
    std::string source;                       // "EI_OSABI", "PT_INTERP", "request"
    bool operator==(const TargetFact&) const = default;
};

struct TargetDescriptor {                     // replaces TargetProfile
    Format format{Format::Unknown};
    ImageKind kind{ImageKind::Unknown};
    TargetFact<TargetLayout> layout;          // architecture, width, byte order
    TargetFact<OsKind> os;
    TargetFact<AbiKind> abi;
    TargetFact<std::string> isa_variant;      // "arm64e", "x86_64h", "armv7"
    std::optional<std::size_t> slice_index;   // set for universal containers
    bool operator==(const TargetDescriptor&) const = default;
};
```

```cpp
// peelf_images
enum class IdentityVerdict : std::uint8_t { Verified, Mismatched, Unproven };
enum class IdentityOrigin : std::uint8_t { ImageBytes, CaptureRecord, CapturedMemory };

struct ImageIdentity {                        // replaces BackingImageIdentity
    // Same build identifiers as today: CodeView, PE header, build ID, UUID, SHA-256.
    // backing_path and dump_nonce are gone. A path is not an identity.
    IdentityOrigin origin;
};
struct IdentityComparison {                   // replaces BackingIdentityMatchResult
    IdentityVerdict verdict{IdentityVerdict::Unproven};
    std::vector<IdentityEvidence> evidence;   // identifier, both values, equal or not
};
[[nodiscard]] IdentityComparison compare_image_identity(
    const TargetDescriptor& target, const ImageIdentity& recorded, const ArtifactFacts& candidate);

```

Target names use `RecordedPath` from the [file services contract](../file-services/contract.md#4-paths-and-authority): a flavor plus raw POSIX bytes or WTF-8. The resolver never converts one to `std::filesystem::path`.

```cpp
// peelf_dependencies. It no longer links peelf_runtime or peelf_storage.
class TargetView;                             // immutable: entries, links, drives, folders, options

struct ArtifactFacts {                        // owned, safe to move between threads
    ArtifactId id;
    std::string content_sha256;
    TargetDescriptor target;
    ImageIdentity identity;
    LoaderFacts loader;                       // imports, SONAME, RPATH, RUNPATH, interpreter
};
class IArtifactProbe {                        // the resolver's only way to learn about a file
public:
    virtual ~IArtifactProbe() = default;
    [[nodiscard]] virtual Result<ArtifactFacts> probe(const ArtifactId& id, std::stop_token stop) = 0;
};

struct ObservedModule {                       // copied from a capture, no session pointer
    std::string capture_id;                   // opaque, from the process sampling unit
    RecordedPath recorded_path;
    std::uint64_t load_base{0};
    std::uint64_t mapped_size{0};
    ImageIdentity recorded_identity;
};
struct ObservedModuleRequest { ObservedModule module; };
struct DependencyRequest {
    ArtifactId application, requester;
    std::vector<ArtifactId> loaded_by;        // nearest first
    std::string name;                         // exact bytes from the image
};

enum class ResolutionStatus : std::uint8_t {
    Resolved, NotFound, Ambiguous, Mismatched, Unproven, Unreachable, VirtualContract };
enum class CandidateOutcome : std::uint8_t {
    Selected, Duplicate, Ambiguous, RejectedArchitecture, RejectedIdentity, Unproven,
    Absent, Unmapped, NeedsBase, OutsideRoot, LinkCycle, Unreadable, VirtualContract };

struct CandidateTrace {
    SearchStep step;                          // enum per rule in section 4
    RecordedPath path;
    std::optional<ArtifactId> artifact;       // absent when the name led nowhere
    CandidateOutcome outcome;
    std::vector<IdentityEvidence> evidence;
};
struct Resolution {
    ResolutionStatus status;
    std::optional<ArtifactId> selected;
    IdentityVerdict verdict{IdentityVerdict::Unproven};
    std::vector<CandidateTrace> candidates;   // in lookup order
};
[[nodiscard]] Result<Resolution> resolve(const ObservedModuleRequest&, const TargetDescriptor&,
                                         const TargetView&, IArtifactProbe&, std::stop_token);
[[nodiscard]] Result<Resolution> resolve(const DependencyRequest&, const TargetDescriptor&,
                                         const TargetView&, IArtifactProbe&, std::stop_token);
```

`Result` reports an invalid request, cancellation or an exhausted limit. "Not found" is an ordinary answer and uses `ResolutionStatus`. Selecting nothing is never success with an empty path. A damaged candidate is `Unreadable` and the search continues.

**Existing types.** `TargetLayout`, `Result`, `Evidence`, `Observed<T>`, `CaptureStamp` stay. `TargetInstanceId` keeps its image fields, and the [process sampling contract](../process-sampling/sampling.md#2-identity) replaces its process fields. `TargetFact` is separate from `Observed<T>` because image code sits below the runtime library and has no capture stamp. A session wraps it without loss: declared becomes `DiskFile` or `CrashDump`, inferred becomes `HeuristicInference`, supplied becomes `UserAnnotated`. The verdict names match the operations proposal. Remove [`has_mismatch`](../../../libs/runtime/include/peelf/runtime/contracts/provenance.hpp#L529), because "could not compare" passes that test today. Remove [`same_identity`](../../../libs/runtime/include/peelf/runtime/contracts/provenance.hpp#L458) too. It treats a different path as a different image and treats one missing build ID as a mismatch.

## 3. Three independent questions

| Question | Input | What decides | Selected file means |
|---|---|---|---|
| Which file is this **observed** module? | A capture's module record | Recorded build identity | "This is the image that was loaded" |
| Which file would satisfy this **predicted** dependency? | An import name and the target loader's rules | Search order and architecture | "The loader would pick this from the supplied files" |
| Which **debug file** or **source file** belongs to this image? | The image's debug records, or a source path | Debug identity or source checksum | "These names and lines describe this build" |

- Each question has its own inputs. Source prefix rules never affect modules or debug files. Symbol folders never affect dependencies.
- An import name carries no build identity, so a predicted file keeps the verdict `Unproven`. The result also says how it relates to the capture: `agrees`, `differs`, `unproven`, `not_observed` or `not_compared`. Neither answer overwrites the other.
- A recording grants no live access. The resolver takes no process ID, session or backend. A live session copies its module list into `ObservedModule` values first.

## 4. Lookup order

The resolver tries steps in order and records every one, including names that led nowhere. It stops at the first usable match, except for observed modules, where it examines every same-named candidate.

**Observed module.** (1) The recorded path, mapped through the view. (2) Every other image in the view with the same file name, in byte order of its path. All verified candidates with one content hash give the first one. Different hashes give `Ambiguous`.

**PE dependency.**

1. An `api-ms-` or `ext-ms-` name goes to the view's API set map. Without a map the answer is `VirtualContract` and no file is tried.
2. The folder of the application image.
3. Folders the analyst added to the view, in order.
4. The view's system folder. The view states `System32` or `SysWOW64`. Then its parent.

**ELF dependency, name without a slash.** The view names a loader profile such as `glibc-x86_64`. Without one, step 5 is empty.

1. RPATH of the requesting file, then of each file that loaded it, nearest first. Skipped when the requesting file has a RUNPATH. A file with a RUNPATH contributes no RPATH.
2. Folders the analyst added to the view, in order.
3. The target's recorded `LD_LIBRARY_PATH`, if the view contains it.
4. RUNPATH of the requesting file.
5. The profile's default folders.

**ELF name with a slash.** Only that path. A relative one needs the target's working directory. There is no retry by file name.

A wrong architecture is recorded and the search continues, as both loaders do for ELF and as the current PE code does.

**Debug file.** An explicit file is the only candidate. Otherwise: for a PDB, the recorded path through the view, the image folder, then listed symbol folders. For DWARF, the debug-link name in the image folder, its `.debug` folder and listed folders, then `.build-id` below listed folders. Host-wide folders are searched only when the caller lists them.

**Changes to today's results.** The PE resolver starts in the importing module's folder and then uses the application's. It checks search roots before API sets. The ELF resolver has the RPATH order described above and retries absolute names by file name in search roots. Each change needs a release note.

**Not covered.** KnownDLLs, side-by-side manifests, DLL redirection, `ld.so.cache`, hardware-capability folders and `LD_PRELOAD`. Add each as a new step with its own fixture.

## 5. Paths and containment

- **Keep the original.** A target path is stored as recorded, with its flavor. It is never passed to a host file call. Only the view turns it into an `ArtifactId`.
- **Windows syntax.** Treat `/` as `\`. Accept drive and UNC roots and the `\\?\` prefix. Collapse `.` and `..` in the text. Drop trailing dots and spaces from each part. A drive-relative or rooted path without a base gives `NeedsBase`.
- **Drive map.** The view lists each known drive or share and the target prefix it stands for. This also covers `subst`. Anything unlisted, including `\Device\…` names, gives `Unmapped`. A UNC path is never contacted.
- **POSIX syntax.** Walk one part at a time and follow recorded links as they appear, so `..` applies after a link. Allow at most 40 links.
- **Links.** Links belong to the view and hold their recorded text. An absolute link restarts at the target root. A link or path that climbs above the root gives `OutsideRoot`. A real root would clamp it. Refusing is safer when only part of a system was collected.
- **Case.** The view's flavor decides, never the host file system. POSIX names are exact bytes. Windows names ignore ASCII case. If a collected folder holds two files that differ only in case, a Windows lookup gives `Ambiguous`, even when one spelling is exact. Names that differ only in non-ASCII case stay distinct and are reported, because the volume's own table is not known.
- **Building a view.** The file services unit opens files without following host links out of the approved root, and lists original names. On a case-insensitive host two such names need a manifest or archive, not a plain folder.

## 6. Identity

| Pair | Verified | Mismatched | Unproven |
|---|---|---|---|
| Recorded module and PE | Every identifier present in both agrees: CodeView GUID and age, timestamp and image size, SHA-256 | Any of them differs, or a basic property differs | No identifier in common |
| Recorded module and ELF | Build ID or SHA-256 equal | Either differs, or a basic property differs | No identifier in common |
| PE and PDB | GUID equal, and image age equal to the PDB info age or DBI age | GUID or age differs, or the CPU differs | The image has no CodeView GUID |
| Image and DWARF file | Build IDs equal. Without two build IDs, the CRC of the opened file equals the debug link. | Build ID differs, even if the CRC agrees. CRC differs. Basic property differs. | Neither exists |
| Mach-O and dSYM | UUID and slice equal | UUID or CPU differs | A UUID is missing |

1. The recorded side comes from the capture alone. If the identity bytes were not captured, the verdict is `Unproven`. A candidate never supplies them.
2. An explicit mismatched file fails the request. A discovered one is recorded and skipped.
3. An explicit unproven file loads and stays marked. A discovered one is reported and not loaded unless the caller allows it.
4. A GUID and age link an image to its PDB. They do not prove that every image byte is equal. That is why two verified files with different hashes are ambiguous.

## 7. Missing pages

A memory answer has two lists that are never merged.

| List | Contents | Evidence |
|---|---|---|
| `observed` | Every requested range, each `captured` or `unavailable` | Capture ID, `CrashDump` tag, offset in the capture |
| `file_backed` | Ranges from a file, only when requested | Artifact ID, content hash, `DiskFile` tag, file offset, identity evidence |

File bytes may be offered for an uncaptured range when all of these hold: the caller asked, the module is `Verified`, the range is file-backed in that image, and the mapping is not writable. The page stays `unavailable` in `observed` and the status stays `partial`. The file bytes show what the file holds. Relocations, hooks and import tables can make memory differ, so callers label them as file content. Zeros are an answer only when the capture stored zeros.

## 8. Providers

- `auto` always means the portable reader: `symbols.pdb.native` or `symbols.dwarf`. Results then do not depend on what is installed.
- DIA is used only when requested by name. If it is missing the file choice stands and the read fails with provider unavailable.
- The result names the provider and version. File choice finishes before any provider starts, so a provider can never change which file was selected.

## 9. Worked example in both directions

| Step | Windows recording on a Linux viewer | Linux recording on a Windows viewer |
|---|---|---|
| Record | `capture:win-ledger`, PID 4312, `ledger.dll` at `0x180000000`, GUID `6F1C2B7A…` age 2 | `capture:linux-meter`, PID 977, `libmeter.so.2` at `0x7f3a10000000`, build ID `9b1f0c5d…` |
| Resolve | `artifact:ledger-dll-captured`, verified by CodeView and PE header | `artifact:libmeter-captured`, verified by build ID |
| Decoy | `artifact:host-decoy-ledger` is never opened | `artifact:host-decoy-libmeter` is never opened |
| Missing page | RVA `0x3000` is unavailable. Local PID 4312 is not asked. | Offset `0x5000` is unavailable |
| With file bytes | A separate range at file offset `0x2400` of the verified copy | A separate range at file offset `0x5000` of the verified copy |

These are the six cases with a `walkthrough` in [cases.json](cases.json). They run against simulated hosts. They show that the rules are consistent, not that C++ code follows them.

## 10. Local analysis stays possible

Looking at this machine's own programs is a normal use. The application builds a view of the local system and passes it in. That is a visible choice recorded in the result, with the same resolver and the same trace. It is never a fallback for a missing target file.
