# File services contract

[Inventory](inventory.tsv) · [Scenarios](cases.json) · [Validator](validate.py) · [Handoff](handoff.md)

This document proposes one way to read bytes and save files, for every parser, project, patch and report, on Windows and Linux. A test can replace the native provider with an in-memory one and leave the consumer unchanged. Nothing here is implemented. The projects and editing owner has not reviewed it.

**Baseline** `3b22896fad26388b338c9b7d41610468ba1bcc16`. Probes ran at `b5c61ff`; the only production change since is the debug file identity check, which none of them exercises. Statements about today's code are marked *tested* (run on Linux) or *source-derived* (read, not run). Observations named OBS-nn are recorded in the [handoff](handoff.md#observations). Every interface and rule for the new design is *proposed*.

## 1. Problems this solves

| Today | Status | Rule that prevents it |
|---|---|---|
| A failed Graphviz run replaces the user's existing report with partial output, and a file named `<output>.dot` is deleted even on success (OBS-01) | tested | Tools write in a private workspace. Only complete results are staged. |
| Opening a folder as a binary aborts the viewer. A named pipe blocks it forever (OBS-02). | tested | Regular files only, checked on the open handle, with a required size limit |
| Saving through a symbolic link replaces the link and leaves the real file old (OBS-03) | tested | The destination is resolved once, when output is staged |
| A failed save empties the recent files list (OBS-04) | tested | All saves use staged output |
| Another program can truncate a mapped file and kill the viewer (OBS-05) | tested | Input is copied into owned memory. Only private files may be mapped. |
| A file changed after opening gives a saved image that mixes two versions (OBS-12) | tested | The session and its editor share one lease |
| A page missing from a core dump is filled with host bytes or zeros (OBS-10) | tested | Reads report holes. No function turns a hole into bytes. |

The [inventory](inventory.tsv) lists all call sites. [SHARED_SERVICES](../../SHARED_SERVICES.md#path-and-file-rules) already states most of the target rules. It also says application, panel and session callers share the path functions. At this baseline several do not, for example [`project.source`](../../../libs/application/src/operations/batch.cpp#L203) and [`resolved_path`](../../../frontends/gui/src/workspace/ui_app_project.cpp#L272) (source-derived).

## 2. Ownership at a glance

| Value | Owns | Ends when | Threads |
|---|---|---|---|
| `SourceRef` | A description of what to open. No handle and no bytes. | Value type | Copy into any job |
| `IByteSource` | One open handle or capture, and its size and revision | Destroyed | Concurrent `read` calls allowed |
| `ByteLease` | A share of immutable bytes | The last lease on the block is destroyed | Copy into any job |
| `std::span` from a lease | Nothing | The last lease on the block is destroyed | Must not enter a queue, callback or coroutine |
| `TempWorkspace` | A private folder and everything in it | `close()` or destructor | One owner, movable |
| `StagedOutput`, `PreparedOutput` | One temporary file beside the destination | Commit, discard or destructor | One owner, movable |

Storage is a low layer and depends only on foundation. Consumers receive the single interface they need as a function argument. There is no global service and no bundle of all services.

## 3. Errors

```cpp
// libs/storage/include/peelf/storage/error.hpp
namespace peelf::storage {

enum class StorageErrc : std::uint8_t {
    // text and authority
    empty_path, embedded_nul, invalid_utf8, not_representable, foreign_path,
    relative_without_base, outside_authority, link_loop, invalid_leaf,
    // reading
    not_found, access_denied, not_a_regular_file, unknown_artifact, unsupported_source,
    too_large, out_of_range, incomplete, source_changed, read_failed,
    // saving
    already_exists, write_failed, flush_failed, replace_failed, stage_closed,
    cancelled,
};

struct StorageError {
    StorageErrc code;
    std::error_code os;                // original errno or GetLastError value, if any
    std::string subject;               // display label, never reopened
    std::vector<std::string> residue;  // labels of temporary objects that remain
};

template <class T>
using StorageResult = std::expected<T, StorageError>;

// The only conversion to the repository-wide error. Domain functions call it at their boundary.
[[nodiscard]] Error to_error(
    const StorageError& error,
    const std::source_location& location = std::source_location::current());

}  // namespace peelf::storage
```

- `StorageResult` follows the [`using Result`](../../../libs/foundation/include/peelf/foundation/error.hpp#L23) convention and adds a stable code. `Result` and `Error` stay as they are.
- It replaces [`MapErrc`](../../../libs/storage/include/peelf/storage/mapping/file_mapping.hpp#L22) and its error category, which report a missing file and a denied file in the same way.
- **Exceptions.** An expected input or OS failure is a result. `std::bad_alloc` may still escape, but only within a limit the caller chose. All operations give the strong guarantee for the destination: it holds the complete old content or the complete new content. Destructors, moves, swaps and lease copies are `noexcept`. Factories, reads, writes and `slice` allocate and are not.
- An operation adapter maps these to the codes in the open operations proposal (PR 11). Read failures become `input.unreadable`, `already_exists` becomes `export.exists`, and other save failures become `export.failed`.

## 4. Paths and authority

```cpp
// libs/foundation/include/peelf/foundation/recorded_path.hpp
namespace peelf {

enum class PathFlavor : std::uint8_t { Posix, Windows };
struct RecordedPath {   // lossless, from this host or from a target
    PathFlavor flavor;
    std::string bytes;  // raw POSIX bytes, or WTF-8 for Windows UTF-16 units
    bool operator==(const RecordedPath&) const = default;
};

}  // namespace peelf

// libs/storage/include/peelf/storage/paths.hpp
namespace peelf::storage {

[[nodiscard]] StorageResult<std::filesystem::path> native_path_from_utf8(std::string_view text);
[[nodiscard]] StorageResult<std::string> native_path_to_utf8(const std::filesystem::path& path);

struct PathLabel {
    std::string text;  // always valid UTF-8 without control characters
    bool exact;        // false when anything was escaped
};
[[nodiscard]] PathLabel path_label(const std::filesystem::path& path);

[[nodiscard]] RecordedPath record_path(const std::filesystem::path& path);
[[nodiscard]] StorageResult<std::filesystem::path> restore_path(const RecordedPath& record);

}  // namespace peelf::storage
```

Four forms, never mixed:

| Form | Use | Rule |
|---|---|---|
| `std::filesystem::path` | Host calls and cache keys | Never built with `path::string()` or from a plain `std::string`. On Windows both use the active code page (source-derived). |
| UTF-8 text | User input, projects, command lines | Decoded from exactly the given slice. Empty text, embedded NUL and invalid UTF-8 are errors. |
| `PathLabel` | Messages and reports | Undecodable bytes appear as `\xE9`, unpaired surrogates as `\uD800`, and `\` is doubled in such a label. There is no function from a label back to a path. |
| `RecordedPath` | Machine-readable output and saved state for a path without exact UTF-8. Cross-host resolution uses the same type for names found in a target. | Restored only on the same host family. Elsewhere `restore_path` gives `foreign_path`, and only the target view can give the name a meaning. |

These replace [`path_from_utf8`](../../../libs/storage/include/peelf/storage/paths.hpp#L10) and [`path_to_utf8`](../../../libs/storage/include/peelf/storage/paths.hpp#L15). The first accepts a NUL that shortens the name, and the second returns bytes that are not UTF-8 (OBS-07, OBS-08, tested).

```cpp
// libs/foundation/include/peelf/foundation/artifact_id.hpp
namespace peelf {

class ArtifactId {  // opaque: consumers compare and store it, nothing more
public:
    [[nodiscard]] static Result<ArtifactId> parse(std::string_view text);  // "artifact:<label>"
    [[nodiscard]] std::string_view text() const& noexcept { return text_; }
    std::string_view text() const&& = delete;
    auto operator<=>(const ArtifactId&) const = default;

private:
    explicit ArtifactId(std::string text) noexcept : text_(std::move(text)) {}
    std::string text_;
};

}  // namespace peelf

// libs/storage/include/peelf/storage/source.hpp
namespace peelf::storage {

class ApprovedRoot {  // a folder the user or project owner allowed
public:
    [[nodiscard]] static StorageResult<ApprovedRoot> approve(const std::filesystem::path& folder);
    [[nodiscard]] const std::filesystem::path& folder() const& noexcept { return folder_; }

private:
    explicit ApprovedRoot(std::filesystem::path folder) noexcept : folder_(std::move(folder)) {}
    std::filesystem::path folder_;
};

class NativeSource {
public:
    // The user named this file. `base` is used only when `path` is relative.
    [[nodiscard]] static StorageResult<NativeSource> explicit_file(
        const std::filesystem::path& path, const std::filesystem::path& base);
    // A search or a project named this file. The opened file must lie inside `root`.
    [[nodiscard]] static StorageResult<NativeSource> within(
        ApprovedRoot root, const std::filesystem::path& relative);
    [[nodiscard]] const std::filesystem::path& path() const& noexcept { return path_; }
    [[nodiscard]] const std::optional<ApprovedRoot>& root() const& noexcept { return root_; }

private:
    NativeSource(std::filesystem::path path, std::optional<ApprovedRoot> root) noexcept
        : path_(std::move(path)), root_(std::move(root)) {}
    std::filesystem::path path_;
    std::optional<ApprovedRoot> root_;
};

using SourceRef = std::variant<NativeSource, ArtifactId>;

}  // namespace peelf::storage
```

- **Relative paths.** The frontend reads the working folder once at startup and passes it as `base`. No library reads it later.
- **Links.** A file the user named may be a link to anywhere, because the user has that authority. Under an approved root the final file decides: a link or `..` that leaves the root gives `outside_authority`. The check applies to the file that was opened, not to an earlier look at the path. The Linux `openat2` flag `RESOLVE_BENEATH` and the final path of a Windows handle are candidate mechanisms (unverified).
- **Target names stay outside.** A path recorded in a dump, a DLL name or an RPATH is never a `NativeSource`. Unit 2 turns it into an `ArtifactId` or reports why it cannot.
- **No fallback.** A provider that does not serve a kind of source returns `unsupported_source`. An unknown ID gives `unknown_artifact`. Neither tries a host path.

## 5. Reading

```cpp
// libs/storage/include/peelf/storage/bytes.hpp
namespace peelf::storage {

struct ByteRange {
    std::uint64_t offset;
    std::uint64_t length;
};

class ByteLease {
public:
    ByteLease() noexcept = default;
    [[nodiscard]] static ByteLease adopt(std::vector<std::uint8_t> bytes);
    ByteLease(const ByteLease&) noexcept = default;
    ByteLease& operator=(const ByteLease&) noexcept = default;
    ByteLease(ByteLease&& other) noexcept;             // leaves `other` empty
    ByteLease& operator=(ByteLease&& other) noexcept;  // leaves `other` empty
    ~ByteLease() = default;

    [[nodiscard]] std::span<const std::uint8_t> bytes() const& noexcept { return view_; }
    std::span<const std::uint8_t> bytes() const&& = delete;
    [[nodiscard]] std::string_view text() const& noexcept;
    std::string_view text() const&& = delete;
    [[nodiscard]] StorageResult<ByteLease> slice(ByteRange range) const;  // shares ownership

private:
    std::shared_ptr<const void> owner_;
    std::span<const std::uint8_t> view_;
};

enum class HoleReason : std::uint8_t { not_captured, unreadable };
struct Hole {
    HoleReason reason;
};
struct Segment {
    ByteRange range;
    std::variant<ByteLease, Hole> data;
};

class RangeRead {  // segments in order, covering the requested range exactly
public:
    explicit RangeRead(std::vector<Segment> segments) noexcept : segments_(std::move(segments)) {}
    [[nodiscard]] std::span<const Segment> segments() const& noexcept { return segments_; }
    std::span<const Segment> segments() const&& = delete;
    [[nodiscard]] StorageResult<ByteLease> complete() const;  // `incomplete` if there is a hole

private:
    std::vector<Segment> segments_;
};

struct SourceRevision {
    std::uint64_t size;
    std::optional<std::array<std::uint8_t, 32>> sha256;  // set once all bytes were read
};

class ReadPolicy {
public:
    explicit constexpr ReadPolicy(std::uint64_t max_bytes) noexcept : max_bytes_(max_bytes) {}
    [[nodiscard]] constexpr std::uint64_t max_bytes() const noexcept { return max_bytes_; }

private:
    std::uint64_t max_bytes_;
};

class IByteSource {
public:
    virtual ~IByteSource() = default;
    [[nodiscard]] virtual SourceRevision revision() const noexcept = 0;
    [[nodiscard]] virtual StorageResult<RangeRead> read(ByteRange range, std::stop_token stop) const = 0;
};

class IByteReader {
public:
    virtual ~IByteReader() = default;
    [[nodiscard]] virtual StorageResult<std::unique_ptr<IByteSource>> open(
        const SourceRef& source, ReadPolicy policy, std::stop_token stop) const = 0;
};

// Open, read everything, close. This is what most consumers call.
[[nodiscard]] StorageResult<ByteLease> read_file(
    const IByteReader& reader, const SourceRef& source, ReadPolicy policy, std::stop_token stop);

}  // namespace peelf::storage
```

- **Limit.** `ReadPolicy` has no default, so each consumer states its own limit. A larger source gives `too_large` before any allocation. A file that grows while it is read is stopped at the size seen when it was opened.
- **Range.** Valid when `offset <= size && length <= size - offset`. This form cannot overflow. An invalid range is an error, never a shorter result. A zero-length read at the end succeeds. An empty file is a valid source of size 0.
- **Regular files.** The provider opens without blocking and checks the type on the handle. A folder, pipe or device gives `not_a_regular_file`.
- **Changes.** The provider compares file size and time on the handle before and after reading and returns `source_changed` on a difference. This cannot detect a writer that restores the time. The SHA-256 names what was actually read. Jobs and caches compare that.
- **Captured memory is its own source.** The session registers the memory of a captured module under one `ArtifactId` and a collected copy of the file under another. The two IDs never stand for each other.
- **Holes.** A capture reports a page it does not hold as a `Hole`. `complete()` fails if there is one. Filling a hole from a matching file is a separate read of another source with its own evidence, decided by Unit 2.
- **Cancellation.** Checked before opening and between chunks. A cancelled read returns no bytes.
- **When a copy is made.** Native input is always copied once, into the lease. `slice` and shared leases do not copy. `complete()` copies only when it must join several segments.

**Async use.** A job captures the `ByteLease` by value and calls `bytes()` inside the job. When the session opens another file it drops only its own lease. The old bytes live until the last job ends, and the job's result carries the old revision so that the session can reject it. A `SourceRef` is captured instead when the job should read for itself. No C++ check can catch a span kept after the last lease. The deleted overloads stop only temporaries, so review and AddressSanitizer cover the rest.

## 6. Mapping

Native input is not mapped, because the viewer cannot stop another program from truncating it (OBS-05). [`FileMapping`](../../../libs/storage/include/peelf/storage/mapping/file_mapping.hpp#L76), both backends and the unused [`writable_span`](../../../libs/storage/include/peelf/storage/mapping/file_mapping.hpp#L183) are deleted. The one production user, [`load_or_get_disk_module`](../../../libs/images/src/dependencies/dependency_tree.cpp#L640), unmaps before it returns, and the parsed image already keeps [`raw_bytes_`](../../../libs/images/include/peelf/images/common/image_layout.hpp#L150) (source-derived). It therefore gains nothing from a mapping that outlives the call.

Mapping remains useful for large data handed to a worker process. It is allowed only for a file that this product created in a private workspace and finished writing: `ScratchFile::seal()` below. The result is an ordinary `ByteLease` whose owner is the mapping, so consumers do not change. **Do not implement `seal()` until the worker transport is chosen and measured.**

## 7. Temporary workspace

```cpp
// libs/storage/include/peelf/storage/workspace.hpp
namespace peelf::storage {

class ICleanupLog {  // receives failures from destructors, called from any thread
public:
    virtual ~ICleanupLog() = default;
    virtual void left_behind(const std::filesystem::path& object, std::error_code why) noexcept = 0;
};

class ScratchFile {
public:
    ScratchFile(ScratchFile&&) noexcept;
    ScratchFile& operator=(ScratchFile&&) noexcept;
    ~ScratchFile();
    [[nodiscard]] StorageResult<std::uint64_t> append(std::span<const std::uint8_t> bytes);  // offset
    [[nodiscard]] StorageResult<void> read_at(std::uint64_t offset, std::span<std::uint8_t> out) const;
    [[nodiscard]] StorageResult<ByteLease> seal() &&;  // see section 6

private:
    struct State;
    std::unique_ptr<State> state_;
};

class TempWorkspace {
public:
    TempWorkspace(TempWorkspace&&) noexcept;
    TempWorkspace& operator=(TempWorkspace&&) noexcept;
    ~TempWorkspace();  // removes the folder, reports failure to ICleanupLog
    [[nodiscard]] const std::filesystem::path& folder() const& noexcept;  // for a child process
    [[nodiscard]] StorageResult<std::filesystem::path> child(std::string_view leaf) const;
    [[nodiscard]] StorageResult<NativeSource> source(std::string_view leaf) const;  // stays inside
    [[nodiscard]] StorageResult<ScratchFile> scratch();
    [[nodiscard]] StorageResult<void> close() &&;  // removes the folder and returns the failure

private:
    struct State;
    std::unique_ptr<State> state_;
};

class IWorkspaceFactory {
public:
    virtual ~IWorkspaceFactory() = default;
    [[nodiscard]] virtual StorageResult<TempWorkspace> create() const = 0;
};

}  // namespace peelf::storage
```

- The folder is created with owner-only access and an unpredictable name. An existing folder is never reused.
- `child` accepts one plain name. Separators, `.`, `..` and NUL give `invalid_leaf`.
- The factory holds the one rule for choosing the base folder. It replaces the four rules at [`ExclusiveTempFile::create`](../../../libs/storage/src/transactions/atomic_file_writer.cpp#L460), [`resolve_guarded_spill_temp_dir`](../../../libs/editing/src/patches/patching.cpp#L37), [`safe_decompiler_scratch_directory`](../../../libs/analysis/src/decompile/decompiler.cpp#L497) and [`ScopedGraphvizTempDir`](../../../frontends/gui/src/workspace/ui_app_graph.cpp#L128).
- Stop and join the child process before the workspace is closed. On Windows an open file blocks removal (unverified).
- Tool output is read back through `IByteReader` with a limit.
- A persistent cache such as the one behind [`ScopedWorkspaceFileLock`](../../../libs/analysis/src/decompile/ghidra_decompiler.cpp#L95) is not a temporary workspace and stays with its owner.

## 8. Staged output

```cpp
// libs/storage/include/peelf/storage/output.hpp
namespace peelf::storage {

enum class Publish : std::uint8_t { create_new, replace_existing };
enum class Durability : std::uint8_t { visible, durable };
enum class Parents : std::uint8_t { must_exist, create };

class OutputPolicy {
public:
    constexpr OutputPolicy(Publish publish, Durability durability, Parents parents) noexcept
        : publish_(publish), durability_(durability), parents_(parents) {}
    [[nodiscard]] constexpr Publish publish() const noexcept { return publish_; }
    [[nodiscard]] constexpr Durability durability() const noexcept { return durability_; }
    [[nodiscard]] constexpr Parents parents() const noexcept { return parents_; }

private:
    Publish publish_;
    Durability durability_;
    Parents parents_;
};

struct CommitReceipt {
    bool replaced;          // false: the file is new
    std::uint64_t bytes;
    Durability achieved;    // can be less than what was asked for
    std::error_code folder_sync;  // why `durable` was not reached
    std::vector<std::string> residue;
};

class PreparedOutput {  // complete, flushed and closed, not yet visible
public:
    PreparedOutput(PreparedOutput&&) noexcept;
    PreparedOutput& operator=(PreparedOutput&&) noexcept;
    ~PreparedOutput();  // discards if not committed
    [[nodiscard]] StorageResult<CommitReceipt> commit(std::stop_token stop) &&;
    [[nodiscard]] StorageResult<void> discard() &&;

private:
    struct State;
    std::unique_ptr<State> state_;
};

class StagedOutput {
public:
    StagedOutput(StagedOutput&&) noexcept;
    StagedOutput& operator=(StagedOutput&&) noexcept;
    ~StagedOutput();  // discards
    [[nodiscard]] StorageResult<void> write(std::span<const std::uint8_t> bytes, std::stop_token stop);
    [[nodiscard]] StorageResult<PreparedOutput> prepare(std::stop_token stop) &&;
    [[nodiscard]] StorageResult<void> discard() &&;

private:
    struct State;
    std::unique_ptr<State> state_;
};

class IOutputStore {
public:
    virtual ~IOutputStore() = default;
    [[nodiscard]] virtual StorageResult<StagedOutput> stage(
        const NativeSource& destination, OutputPolicy policy) const = 0;
};

// Stage, write, prepare, commit. This is what a report or project save calls.
[[nodiscard]] StorageResult<CommitReceipt> save_file(
    const IOutputStore& store, const NativeSource& destination, OutputPolicy policy,
    std::span<const std::uint8_t> bytes, std::stop_token stop);

}  // namespace peelf::storage
```

| Step | Temporary file | Destination | On failure or stop |
|---|---|---|---|
| `stage` | Created beside the resolved destination, with a short unpredictable name | Untouched | Nothing remains |
| `write` | Short writes continue until all bytes are stored | Untouched | Removed. Every later call returns `stage_closed`. |
| `prepare` | Flushed to the device and closed | Untouched | Removed |
| `commit` | Renamed onto the destination in one step | Old or new, never partial | Removed. The old file stays. |

- **Who commits.** The function that owns the user's request: the session for a project, the command for a report. A worker returns bytes or a prepared temporary result. It never publishes.
- **Overwrite.** `create_new` uses an operation that fails if the name is taken, so a file created after staging wins and is left alone. A separate existence check is never used. If the file system has no such operation, the result is `replace_failed`.
- **Cancellation.** `commit` checks the stop request once, on entry. After that the outcome is reported as it happened. This is one reading of "after commit starts" in PR 11.
- **Atomic is not durable.** Atomic means a reader sees the old or the new file. `visible` promises that and flushes file content. `durable` also syncs the parent folder. Today the folder is never synced (OBS-09, tested). If that last sync fails the new file is already visible, so `commit` succeeds and the receipt says `achieved = visible` with the OS error.
- **Links.** The destination link is followed once at staging. The linked file is replaced and the link stays. This changes today's behavior (OBS-03) and needs a decision.
- **Metadata.** Permission bits of a replaced file are kept, as today. Owner, access lists and extended attributes are not, as today (source-derived).
- **Cleanup.** A temporary file that cannot be removed is named in `residue`. A destructor reports it to `ICleanupLog`.
- **Two files.** Prepare both, then commit both. That removes every failure except the second rename. The pair is still not atomic, and the caller reports which file was published. [`write_effective_to`](../../../libs/application/src/operations/batch.cpp#L419) needs this.
- **Competing saves.** With `replace_existing` the last commit wins. A check that the destination is still the version the user loaded is an open decision.

It replaces [`AtomicFileWriter::open`](../../../libs/storage/src/transactions/atomic_file_writer.cpp#L172), [`write_bytes_atomically`](../../../libs/storage/src/transactions/atomic_file_writer.cpp#L402) and [`write_text_atomically`](../../../libs/storage/src/transactions/atomic_file_writer.cpp#L416).

## 9. One service, two consumers

```cpp
// libs/projects: small text, strict limit, bytes dropped after decoding
namespace viewer {
peelf::Result<AnalysisProject> load_project(const peelf::storage::IByteReader& reader,
                                            const peelf::storage::SourceRef& source,
                                            std::stop_token stop) {
    const auto file = peelf::storage::read_file(
        reader, source, peelf::storage::ReadPolicy{kMaxProjectFileBytes}, stop);
    if (!file) return std::unexpected(peelf::storage::to_error(file.error()));
    return decode_project(file->text());
}
}  // namespace viewer

// libs/images: large binary, larger limit, lease kept because the session edits the same bytes
namespace peelf {
struct LoadedImage {
    storage::ByteLease bytes;
    std::unique_ptr<IBinaryImage> image;
};
Result<LoadedImage> load_image(const storage::IByteReader& reader, const storage::SourceRef& source,
                               storage::ReadPolicy policy, std::stop_token stop) {
    auto file = storage::read_file(reader, source, policy, stop);
    if (!file) return std::unexpected(storage::to_error(file.error()));
    auto image = open_binary_image(file->bytes(), BinaryOpenOptions{});
    if (!image) return std::unexpected(image.error());
    return LoadedImage{*std::move(file), *std::move(image)};
}
}  // namespace peelf
```

Neither function knows whether the bytes came from a Windows file, a Linux file, a capture or a test. The project reader keeps [`kMaxProjectFileBytes`](../../../libs/projects/include/peelf/projects/project_io.hpp#L12). The image limit is chosen by the caller, because no limit exists today for the main binary (source-derived).

The interface blocks above and these two functions were joined and compiled with Clang 18 against the baseline headers, syntax check only (tested). Nothing was linked or run.

## 10. Existing types

| Type | Disposition |
|---|---|
| `Result`, `Error` | Unchanged. `to_error` is the bridge. |
| `FileMapping`, `MapMode`, `MapErrc`, both mapping backends | Deleted (task M1) |
| `AtomicFileWriter`, `write_bytes_atomically`, `write_text_atomically` | Deleted (task M2) |
| `ExclusiveTempFile`, `PatchSpillWorkspace` | Deleted (task M3) |
| `path_from_utf8`, `path_to_utf8`, `generic_path_to_utf8` | Replaced (task M4) |
| `PagedBinaryImage` | Kept. It takes a `ByteLease` instead of a path. |
| `Observed<T>`, `Evidence`, `CaptureStamp`, `TargetInstanceId`, `TargetLayout` | Unchanged and not used by storage. The consumer attaches evidence to the bytes it receives. |
| `BackingImageIdentity` | Belongs to Unit 2. Storage reports size and SHA-256 only. |

## 11. What the model does and does not show

[cases.json](cases.json) covers each rule with inputs, injected failures, and the expected files, temporary objects and opened sources after the run. The validator computes every outcome and audits it with separate rules. The two `walkthrough` cases show the captured Windows DLL on Linux and the captured ELF object on Windows. Each has two sources. The module's captured memory returns a hole for the missing page. The captured copy of the file is a separate source with its own lease. Neither read opens the same-named host file.

**Model results establish design consistency only.** The model has no real file system, threads, file locks, power loss or Windows path rules. It reads a whole file at open, so it cannot show a change between two range reads. It reports use of an expired view as `view_expired`, while in C++ that is undefined behavior.
