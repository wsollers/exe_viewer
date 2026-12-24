#include "internal.hpp"
#include <atomic>
#include <cstdio>
#include <mutex>
#include <peelf/storage/workspace.hpp>
#ifdef _WIN32
#include <windows.h>

#include <sddl.h>
#else
#include <sys/stat.h>
#endif

namespace peelf::storage {
namespace fs = std::filesystem;
struct TempWorkspace::State {
    State() = default;
    State(const State&) = delete;
    State& operator=(const State&) = delete;
    State(State&&) = delete;
    State& operator=(State&&) = delete;

    fs::path folder;
    std::shared_ptr<ICleanupLog> log;
    bool owned = false;
    std::error_code cleanup() noexcept {
        std::error_code ec;
        if (std::exchange(owned, false)) {
            try {
                fs::remove_all(folder, ec);
            } catch (...) {
                ec = std::make_error_code(std::errc::io_error);
            }
            if (ec && log)
                log->left_behind(folder, ec);
        }
        return ec;
    }
    ~State() { cleanup(); }
};

TempWorkspace::TempWorkspace(std::shared_ptr<State> state) noexcept : state_(std::move(state)) {}
TempWorkspace::TempWorkspace(TempWorkspace&&) noexcept = default;
TempWorkspace& TempWorkspace::operator=(TempWorkspace&&) noexcept = default;
TempWorkspace::~TempWorkspace() = default;

StorageResult<TempWorkspace> NativeWorkspaceFactory::create() const {
    std::error_code ec;
    auto base = fs::temp_directory_path(ec);
#ifndef _WIN32
    if (ec || base == "/mnt/c" || base.native().starts_with("/mnt/c/"))
        base = "/tmp";
#else
    if (ec)
        return fail(StorageErrc::write_failed, base, ec);
#endif
    auto state = std::make_shared<TempWorkspace::State>();
    state->log = log_;
    state->folder = base / unique_name();
#ifdef _WIN32
    // Protected DACL, inheritable by children, full access for owner only.
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;OICI;FA;;;OW)", SDDL_REVISION_1, &descriptor, nullptr))
        return fail(StorageErrc::access_denied, state->folder,
                    {static_cast<int>(GetLastError()), std::system_category()});
    SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), descriptor, FALSE};
    state->owned = CreateDirectoryW(state->folder.c_str(), &attributes) != 0;
    const auto code = GetLastError();
    LocalFree(descriptor);
    if (!state->owned)
        return fail(StorageErrc::write_failed, state->folder,
                    {static_cast<int>(code), std::system_category()});
#else
    if (::mkdir(state->folder.c_str(), 0700))
        return fail(StorageErrc::write_failed, state->folder, {errno, std::generic_category()});
    state->owned = true;
#endif
    return TempWorkspace{std::move(state)};
}
const fs::path& TempWorkspace::folder() const& noexcept { return state_->folder; }
StorageResult<fs::path> TempWorkspace::child(std::string_view leaf) const {
    if (!state_)
        return fail(StorageErrc::stage_closed);
    if (leaf == "." || leaf == ".." || leaf.find_first_of("/\\:") != std::string_view::npos)
        return fail(StorageErrc::invalid_leaf);
    auto name = native_path_from_utf8(leaf);
    if (!name)
        return fail(StorageErrc::invalid_leaf);
    return folder() / *name;
}
StorageResult<NativeSource> TempWorkspace::source(std::string_view leaf) const {
    auto path = child(leaf);
    if (!path)
        return std::unexpected(path.error());
    auto root = ApprovedRoot::approve(folder());
    if (!root)
        return std::unexpected(root.error());
    return NativeSource::within(std::move(*root), path->filename());
}
StorageResult<ByteLease> TempWorkspace::read(std::string_view leaf, ReadPolicy limit,
                                             std::stop_token stop) const {
    auto ref = source(leaf);
    if (!ref)
        return std::unexpected(ref.error());
    return read_file(NativeByteReader{}, *ref, limit, stop);
}
StorageResult<void> TempWorkspace::close() && {
    if (!state_)
        return fail(StorageErrc::stage_closed);
    auto state = std::move(state_);
    if (auto ec = state->cleanup())
        return fail(StorageErrc::write_failed, state->folder, ec);
    return {};
}
struct ScratchFile::State {
    State() = default;
    State(const State&) = delete;
    State& operator=(const State&) = delete;
    State(State&&) = delete;
    State& operator=(State&&) = delete;

    std::shared_ptr<TempWorkspace::State> owner;
    std::FILE* file = nullptr;
    std::mutex mutex;
    std::atomic<std::uint64_t> size = 0;
    ~State() {
        if (file)
            std::fclose(file);
    }
    bool seek(std::uint64_t offset) const {
#ifdef _WIN32
        return _fseeki64(file, static_cast<std::int64_t>(offset), SEEK_SET) == 0;
#else
        return ::fseeko(file, static_cast<off_t>(offset), SEEK_SET) == 0;
#endif
    }
};
ScratchFile::ScratchFile(std::unique_ptr<State> state) noexcept : state_(std::move(state)) {}
ScratchFile::ScratchFile(ScratchFile&&) noexcept = default;
ScratchFile& ScratchFile::operator=(ScratchFile&&) noexcept = default;
ScratchFile::~ScratchFile() = default;

StorageResult<ScratchFile> TempWorkspace::scratch() {
    if (!state_)
        return fail(StorageErrc::stage_closed);
    auto state = std::make_unique<ScratchFile::State>();
    state->owner = state_;
    auto path = folder() / unique_name();
#ifdef _WIN32
    state->file = _wfopen(path.c_str(), L"w+bDNx");
#else
    state->file = std::fopen(path.c_str(), "w+bxe");
    if (state->file) {
        std::error_code ec;
        fs::remove(path, ec);
        if (ec)
            return fail(StorageErrc::write_failed, path, ec);
    }
#endif
    if (!state->file)
        return fail(StorageErrc::write_failed, path, {errno, std::generic_category()});
    return ScratchFile{std::move(state)};
}
std::uint64_t ScratchFile::bytes_written() const noexcept { return state_->size.load(); }
const fs::path& ScratchFile::directory() const& noexcept { return state_->owner->folder; }
StorageResult<std::uint64_t> ScratchFile::append(std::span<const std::uint8_t> bytes) {
    std::scoped_lock lock(state_->mutex);
    auto pos = bytes_written();
    if (bytes.size() > INT64_MAX - pos)
        return fail(StorageErrc::too_large);
    if (!state_->seek(pos) ||
        (!bytes.empty() &&
         std::fwrite(bytes.data(), 1, bytes.size(), state_->file) != bytes.size()) ||
        std::fflush(state_->file))
        return fail(StorageErrc::write_failed, directory(), {errno, std::generic_category()});
    state_->size = pos + bytes.size();
    return pos;
}
StorageResult<void> ScratchFile::read_at(std::uint64_t offset, std::span<std::uint8_t> out) const {
    std::scoped_lock lock(state_->mutex);
    if (offset > bytes_written() || out.size() > bytes_written() - offset)
        return fail(StorageErrc::out_of_range);
    if (!out.empty() && (!state_->seek(offset) ||
                         std::fread(out.data(), 1, out.size(), state_->file) != out.size()))
        return fail(StorageErrc::read_failed, directory(), {errno, std::generic_category()});
    return {};
}
} // namespace peelf::storage
