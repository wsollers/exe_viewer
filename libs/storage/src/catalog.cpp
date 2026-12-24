#include "internal.hpp"
#include <algorithm>
#include <peelf/foundation/sha256.hpp>
#include <peelf/storage/catalog.hpp>
#ifdef _WIN32
#include <windows.h>
#else
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#endif
namespace peelf::storage {
namespace fs = std::filesystem;
using O = CandidateOutcome;
StorageResult<void> ArtifactCatalog::mount(std::string_view prefix, const fs::path& folder) {
    auto local = NativeSource::local(folder);
    if (!local)
        return std::unexpected(local.error());
    auto root = ApprovedRoot::approve(local->path());
    if (!root)
        return std::unexpected(root.error());
    auto key = target_key(prefix, flavor_);
    if (!key.starts_with('/') || folders_.contains(key))
        return fail(StorageErrc::outside_authority, folder);
    folders_.emplace(key, Folder{std::move(*root), {}});
    entries_[key] = {O::Directory};
    return {};
}
void ArtifactCatalog::list(const std::string& prefix, const Folder& folder) const {
    auto& state = listed_[prefix];
    state = O::Unreadable;
    auto dir = folder.root.folder() / folder.relative;
    std::error_code ec;
#ifdef _WIN32
    // Directory links are represented by their text, never traversed by the host.
    auto current = folder.root.folder();
    for (const auto& part : folder.relative) {
        current /= part;
        if ((GetFileAttributesW(current.c_str()) & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
            return;
    }
#else
    struct Descriptor {
        int value;
        explicit Descriptor(int fd) noexcept : value(fd) {}
        Descriptor(const Descriptor&) = delete;
        Descriptor& operator=(const Descriptor&) = delete;
        ~Descriptor() {
            if (value >= 0)
                ::close(value);
        }
    } fd{::open(folder.root.folder().c_str(), O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC | O_RDONLY)};
    for (const auto& part : folder.relative) {
        if (fd.value < 0)
            return;
        const int child =
            ::openat(fd.value, part.c_str(), O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
        ::close(fd.value);
        fd.value = child;
    }
    if (fd.value < 0)
        return;
    dir = fs::path("/proc/self/fd") / std::to_string(fd.value);
#endif
    for (fs::directory_iterator it(dir, ec), end; it != end && !ec; it.increment(ec)) {
        auto leaf = it->path().filename();
        const auto raw = record_path(leaf).bytes;
        auto part = target_key(raw, flavor_);
        if (flavor_ == PathFlavor::Windows) {
            if (part.contains('/') || part.contains(':'))
                continue;
            while (!part.empty() && (part.back() == '.' || part.back() == ' '))
                part.pop_back();
            if (part.empty())
                continue;
        }
        auto key = (prefix == "/" ? "" : prefix) + "/" + part;
        if (key.size() > 32768 || budget_ < key.size() + 256) {
            state = O::Limit;
            return;
        }
        budget_ -= key.size() + 256;
        auto relative = folder.relative / leaf;
        TargetEntry item{O::Unreadable};
        std::error_code error;
        auto status = it->symlink_status(error);
        if (fs::is_symlink(status)) {
            auto link = fs::read_symlink(it->path(), error);
            if (!error)
                item = {O::Link, {}, record_path(link).bytes};
        } else if (fs::is_directory(status)) {
            item.outcome = O::Directory;
        } else if (fs::is_regular_file(status)) {
            auto source = NativeSource::within(folder.root, relative);
            if (source) {
                auto id = ArtifactId::parse(
                    "artifact:" +
                    sha256_hex({reinterpret_cast<const std::uint8_t*>(key.data()), key.size()}));
                if (id) {
                    item = {O::Selected, *id};
                    sources_.try_emplace(*id, std::move(*source));
                }
            }
        }
        if (auto existing = entries_.find(key); existing != entries_.end()) {
            if (auto f = folders_.find(key); f != folders_.end() && f->second.relative.empty())
                continue;
            existing->second = {O::Ambiguous};
        } else {
            if (item.outcome == O::Directory)
                folders_.emplace(key, Folder{folder.root, std::move(relative)});
            entries_.emplace(std::move(key), std::move(item));
        }
    }
    if (!ec)
        state = O::Selected;
}
TargetEntry ArtifactCatalog::entry(std::string_view name) const {
    std::string key{name};
    if (auto it = folders_.find(key); it != folders_.end() && it->second.relative.empty())
        return {O::Directory};
    const auto parent = target_folder(key);
    auto folder = folders_.find(parent);
    if (folder == folders_.end())
        return {};
    if (!listed_.contains(parent))
        list(parent, folder->second);
    if (auto state = listed_.at(parent); state != O::Selected)
        return {state};
    auto it = entries_.find(key);
    return it == entries_.end() ? TargetEntry{} : it->second;
}
const NativeSource* ArtifactCatalog::source(const ArtifactId& id) const {
    auto it = sources_.find(id);
    return it == sources_.end() ? nullptr : &it->second;
}
StorageResult<std::unique_ptr<IByteSource>>
ArtifactCatalog::open(const SourceRef& ref, ReadPolicy policy, std::stop_token stop) const {
    if (const auto* id = std::get_if<ArtifactId>(&ref))
        if (auto src = source(*id))
            return NativeByteReader{}.open(*src, policy, stop);
    return fail(StorageErrc::unknown_artifact);
}
} // namespace peelf::storage
