#include "internal.hpp"
#include <algorithm>
#include <mutex>
#include <peelf/foundation/sha256.hpp>
#include <peelf/storage/bytes.hpp>
#ifdef _WIN32
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __linux__
#include <linux/openat2.h>
#include <sys/syscall.h>
#endif
#endif

namespace peelf::storage {
namespace fs = std::filesystem;
ByteLease ByteLease::adopt(std::vector<std::uint8_t> bytes) {
    auto block = std::make_shared<const std::vector<std::uint8_t>>(std::move(bytes));
    ByteLease result;
    result.view_ = *block;
    result.owner_ = std::move(block);
    return result;
}
ByteLease::ByteLease(ByteLease&& other) noexcept
    : owner_(std::move(other.owner_)), view_(std::exchange(other.view_, {})) {}
ByteLease& ByteLease::operator=(ByteLease&& other) noexcept {
    if (this != &other) {
        owner_ = std::move(other.owner_);
        view_ = std::exchange(other.view_, {});
    }
    return *this;
}
std::string_view ByteLease::text() const& noexcept {
    return empty() ? std::string_view{}
                   : std::string_view{reinterpret_cast<const char*>(data()), size()};
}
StorageResult<ByteLease> ByteLease::slice(ByteRange range) const {
    if (range.offset > size() || range.length > size() - range.offset)
        return fail(StorageErrc::out_of_range);
    ByteLease part = *this;
    part.view_ = view_.subspan(static_cast<std::size_t>(range.offset),
                               static_cast<std::size_t>(range.length));
    return part;
}
StorageResult<ByteLease> RangeRead::complete() const {
    if (segments_.empty())
        return ByteLease{};
    auto cursor = segments_.front().range.offset;
    for (const auto& segment : segments_) {
        auto lease = std::get_if<ByteLease>(&segment.data);
        if (!lease || segment.range.offset != cursor || lease->size() != segment.range.length ||
            segment.range.length > UINT64_MAX - cursor)
            return fail(StorageErrc::incomplete);
        cursor += segment.range.length;
    }
    if (segments_.size() == 1)
        return std::get<ByteLease>(segments_.front().data);
    std::vector<std::uint8_t> joined;
    const auto total = cursor - segments_.front().range.offset;
    if (total > joined.max_size())
        return fail(StorageErrc::too_large);
    joined.reserve(static_cast<std::size_t>(total));
    for (const auto& segment : segments_) {
        auto bytes = std::get<ByteLease>(segment.data).bytes();
        joined.insert(joined.end(), bytes.begin(), bytes.end());
    }
    return ByteLease::adopt(std::move(joined));
}

namespace {
struct Stamp {
    std::uint64_t size{};
    std::int64_t time{};
    long nanos{};
    bool operator==(const Stamp&) const = default;
};
#ifdef _WIN32
using Handle = HANDLE;
const Handle invalid = INVALID_HANDLE_VALUE;
void release(Handle h) { CloseHandle(h); }
std::error_code last_error() { return {static_cast<int>(GetLastError()), std::system_category()}; }
StorageResult<Stamp> inspect(Handle h) {
    BY_HANDLE_FILE_INFORMATION info{};
    if (GetFileType(h) != FILE_TYPE_DISK)
        return fail(StorageErrc::not_a_regular_file);
    if (!GetFileInformationByHandle(h, &info))
        return fail(StorageErrc::read_failed, {}, last_error());
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
        return fail(StorageErrc::not_a_regular_file);
    const auto time = info.ftLastWriteTime;
    return Stamp{
        (std::uint64_t{info.nFileSizeHigh} << 32) | info.nFileSizeLow,
        static_cast<std::int64_t>((std::uint64_t{time.dwHighDateTime} << 32) | time.dwLowDateTime)};
}
fs::path final_path(Handle h) {
    std::wstring path(32768, L'\0');
    auto n = GetFinalPathNameByHandleW(h, path.data(), static_cast<DWORD>(path.size()), 0);
    if (!n || n >= path.size())
        return {};
    path.resize(n);
    return fs::path(std::move(path));
}
Handle open_disk(const fs::path& p) {
    return CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr,
                       OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
}
#else
using Handle = int;
constexpr Handle invalid = -1;
void release(Handle h) { ::close(h); }
std::error_code last_error() { return {errno, std::generic_category()}; }
StorageResult<Stamp> inspect(Handle h) {
    struct stat info{};
    if (::fstat(h, &info))
        return fail(StorageErrc::read_failed, {}, last_error());
    if (!S_ISREG(info.st_mode) || info.st_size < 0)
        return fail(StorageErrc::not_a_regular_file);
    return Stamp{static_cast<std::uint64_t>(info.st_size), info.st_mtim.tv_sec,
                 info.st_mtim.tv_nsec};
}
#endif

} // namespace

Result<ByteLease> map_file(const fs::path& path) {
#ifdef _WIN32
    auto file = open_disk(path);
#else
    auto file = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
#endif
    if (file == invalid)
        return make_error("cannot open data mapping: " + last_error().message());
    const auto info = inspect(file);
    if (!info || info->size > PTRDIFF_MAX || !info->size) {
        release(file);
        if (info && !info->size)
            return ByteLease{};
        return make_error("invalid data mapping extent");
    }
    const auto length = static_cast<std::size_t>(info->size);
    ByteLease lease;
#ifdef _WIN32
    const auto mapping = CreateFileMappingW(file, nullptr, PAGE_READONLY, 0, 0, nullptr);
    release(file);
    if (!mapping)
        return make_error("cannot create read-only file mapping");
    const auto* data = MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0);
    CloseHandle(mapping);
    if (!data)
        return make_error("cannot map read-only data");
    lease.owner_.reset(data, [](const void* p) { UnmapViewOfFile(p); });
#else
    auto* data = ::mmap(nullptr, length, PROT_READ, MAP_PRIVATE, file, 0);
    release(file);
    if (data == MAP_FAILED)
        return make_error("cannot map read-only data");
    lease.owner_.reset(data, [length](void* p) { ::munmap(p, length); });
#endif
    lease.view_ = {static_cast<const std::uint8_t*>(data), length};
    return lease;
}

class DiskSource final : public IByteSource {
  public:
    DiskSource() = default;
    DiskSource(const DiskSource&) = delete;
    DiskSource& operator=(const DiskSource&) = delete;
    DiskSource(DiskSource&&) = delete;
    DiskSource& operator=(DiskSource&&) = delete;

    ~DiskSource() override {
        if (handle_ != invalid)
            release(handle_);
    }
    StorageResult<void> open(const NativeSource& src, ReadPolicy policy) {
        const auto& path = src.path();
#ifdef _WIN32
        handle_ = open_disk(path);
        if (handle_ != invalid && src.root()) {
            DiskSource root;
            root.handle_ = open_disk(src.root()->folder());
            if (root.handle_ == invalid)
                return fail(StorageErrc::outside_authority, path, last_error());
            const auto base = final_path(root.handle_);
            const auto target = final_path(handle_);
            const auto rel = target.lexically_relative(base);
            if (base.empty() || target.empty() || rel.empty() || *rel.begin() == "..")
                return fail(StorageErrc::outside_authority, path);
        }
#else
        constexpr int flags = O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY;
        if (src.root()) {
#ifdef SYS_openat2
            DiskSource root;
            root.handle_ = ::open(src.root()->folder().c_str(), O_DIRECTORY | O_NOFOLLOW | flags);
            if (root.handle_ < 0)
                return fail(StorageErrc::outside_authority, path, last_error());
            const auto rel = path.lexically_relative(src.root()->folder());
            open_how how{};
            how.flags = flags;
            how.resolve = RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS;
            handle_ = static_cast<int>(
                ::syscall(SYS_openat2, root.handle_, rel.c_str(), &how, sizeof(how)));
            if (handle_ < 0 && (errno == EXDEV || errno == ENOSYS || errno == ELOOP))
                return fail(StorageErrc::outside_authority, path, last_error());
#else
            return fail(StorageErrc::unsupported_source, path);
#endif
        } else
            handle_ = ::open(path.c_str(), flags);
#endif
        if (handle_ == invalid) {
            const auto ec = last_error();
            auto code = StorageErrc::read_failed;
            if (ec == std::errc::no_such_file_or_directory)
                code = StorageErrc::not_found;
            if (ec == std::errc::permission_denied)
                code = StorageErrc::access_denied;
            if (ec == std::errc::too_many_symbolic_link_levels)
                code = StorageErrc::link_loop;
            return fail(code, path, ec);
        }
        auto stamp = inspect(handle_);
        if (!stamp)
            return fail(stamp.error().code, path, stamp.error().os);
        if (stamp->size > policy.max_bytes())
            return fail(StorageErrc::too_large, path);
        stamp_ = *stamp;
        return {};
    }
    SourceRevision revision() const noexcept override {
        std::scoped_lock lock(mutex_);
        // Hash on demand. Whole-file consumers often compute their own digest
        // after closing the source, and should not pay for a second pass.
        if (complete_ && !digest_)
            digest_ = sha256_bytes(complete_->bytes());
        return {stamp_.size, digest_};
    }
    StorageResult<RangeRead> read(ByteRange range, std::stop_token stop) const override {
        if (range.offset > stamp_.size || range.length > stamp_.size - range.offset)
            return fail(StorageErrc::out_of_range);
        std::scoped_lock lock(mutex_);
        if (stop.stop_requested())
            return fail(StorageErrc::cancelled);
        if (inspect(handle_) != stamp_)
            return fail(StorageErrc::source_changed);
        if (range.length > PTRDIFF_MAX)
            return fail(StorageErrc::too_large);
        // No initialization pass over the file. The buffer remains private until
        // every byte has been read and the final stamp has been checked.
        const auto length = static_cast<std::size_t>(range.length);
        auto block = std::make_shared_for_overwrite<std::uint8_t[]>(length);
        std::span<std::uint8_t> data{block.get(), length};
        const bool full = range.length == stamp_.size;
#ifdef _WIN32
        LARGE_INTEGER offset{};
        offset.QuadPart = static_cast<LONGLONG>(range.offset);
        if (!SetFilePointerEx(handle_, offset, nullptr, FILE_BEGIN))
            return fail(StorageErrc::read_failed, {}, last_error());
#endif
        for (std::size_t pos = 0; pos < data.size();) {
            if (stop.stop_requested())
                return fail(StorageErrc::cancelled);
            auto chunk =
                data.subspan(pos, std::min<std::size_t>(data.size() - pos, 1u << 20));
#ifdef _WIN32
            DWORD count = 0;
            if (!ReadFile(handle_, chunk.data(), static_cast<DWORD>(chunk.size()), &count, nullptr))
                return fail(StorageErrc::read_failed, {}, last_error());
#else
            const auto count = ::pread(handle_, chunk.data(), chunk.size(),
                                       static_cast<off_t>(range.offset + pos));
            if (count < 0 && errno == EINTR)
                continue;
            if (count < 0)
                return fail(StorageErrc::read_failed, {}, last_error());
#endif
            if (!count)
                return fail(StorageErrc::source_changed);
            pos += static_cast<std::size_t>(count);
        }
        if (stop.stop_requested())
            return fail(StorageErrc::cancelled);
        if (inspect(handle_) != stamp_)
            return fail(StorageErrc::source_changed);
        ByteLease lease;
        lease.owner_ = std::move(block);
        lease.view_ = data;
        if (full) {
            complete_ = lease;
            digest_.reset();
        }
        return RangeRead{{Segment{range, std::move(lease)}}};
    }

  private:
    Handle handle_ = invalid;
    Stamp stamp_;
    mutable std::mutex mutex_;
    mutable std::optional<ByteLease> complete_;
    mutable std::optional<Sha256Digest> digest_;
};

StorageResult<std::unique_ptr<IByteSource>>
NativeByteReader::open(const SourceRef& ref, ReadPolicy policy, std::stop_token stop) const {
    if (stop.stop_requested())
        return fail(StorageErrc::cancelled);
    const auto* native = std::get_if<NativeSource>(&ref);
    if (!native)
        return fail(StorageErrc::unknown_artifact);
    auto disk = std::make_unique<DiskSource>();
    if (auto result = disk->open(*native, policy); !result)
        return std::unexpected(result.error());
    return disk;
}

StorageResult<ByteLease> read_file(const IByteReader& reader, const SourceRef& ref,
                                   ReadPolicy policy, std::stop_token stop) {
    auto source = reader.open(ref, policy, stop);
    if (!source)
        return std::unexpected(source.error());
    const auto size = (*source)->revision().size;
    if (size > policy.max_bytes())
        return fail(StorageErrc::too_large);
    auto range = (*source)->read({0, size}, stop);
    if (!range)
        return std::unexpected(range.error());
    if (stop.stop_requested())
        return fail(StorageErrc::cancelled);
    if (!range->segments().empty() && range->segments().front().range.offset != 0)
        return fail(StorageErrc::incomplete);
    auto result = range->complete();
    if (result && result->size() != size)
        return fail(StorageErrc::incomplete);
    return result;
}

Result<ByteLease> load_file(const fs::path& path, ReadPolicy policy, std::stop_token stop,
                            const IByteReader& reader) {
    auto source = NativeSource::local(path);
    if (!source)
        return std::unexpected(to_error(source.error()));
    auto lease = read_file(reader, *source, policy, stop);
    if (!lease)
        return std::unexpected(to_error(lease.error()));
    return std::move(*lease);
}
} // namespace peelf::storage
