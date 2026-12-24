#include "internal.hpp"
#include <algorithm>
#include <peelf/storage/output.hpp>
#ifdef _WIN32
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace peelf::storage {
namespace fs = std::filesystem;
namespace {
#ifdef _WIN32
using File = HANDLE;
const File invalid = INVALID_HANDLE_VALUE;
std::error_code last_error() { return {static_cast<int>(GetLastError()), std::system_category()}; }
bool close_file(File f) { return CloseHandle(f) != 0; }
#else
using File = int;
constexpr File invalid = -1;
std::error_code last_error() { return {errno, std::generic_category()}; }
bool close_file(File f) { return ::close(f) == 0; }
#endif
class Transaction final : public IOutputTransaction {
  public:
    Transaction(const Transaction&) = delete;
    Transaction& operator=(const Transaction&) = delete;
    Transaction(Transaction&&) = delete;
    Transaction& operator=(Transaction&&) = delete;

    Transaction(fs::path dest, OutputPolicy policy)
        : dest_(std::move(dest)), parent_(dest_.parent_path()), tmp_(parent_ / unique_name()),
          policy_(policy) {}
    ~Transaction() override {
        if (file_ != invalid)
            close_file(file_);
        if (owned_) {
            std::error_code ec;
            fs::remove(tmp_, ec);
        }
    }
    StorageResult<void> create() {
#ifdef _WIN32
        file_ = CreateFileW(tmp_.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                            FILE_ATTRIBUTE_NORMAL, nullptr);
#else
        file_ = ::open(tmp_.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
#endif
        if (file_ == invalid)
            return fail(StorageErrc::write_failed, tmp_, last_error());
        owned_ = true;
        return {};
    }
    StorageResult<void> discard() override {
        if (file_ != invalid)
            close_file(std::exchange(file_, invalid));
        if (!owned_)
            return {};
        std::error_code ec;
        fs::remove(tmp_, ec);
        if (ec)
            return fail(StorageErrc::write_failed, tmp_, ec);
        owned_ = false;
        return {};
    }
    StorageResult<void> write(std::span<const std::uint8_t> bytes, std::stop_token stop) override {
        while (!bytes.empty()) {
            if (stop.stop_requested())
                return fail(StorageErrc::cancelled);
            const auto count = std::min<std::size_t>(bytes.size(), 1u << 20);
#ifdef _WIN32
            DWORD n = 0;
            if (!WriteFile(file_, bytes.data(), static_cast<DWORD>(count), &n, nullptr))
                return fail(StorageErrc::write_failed, dest_, last_error());
#else
            const auto n = ::write(file_, bytes.data(), count);
            if (n < 0 && errno == EINTR)
                continue;
            if (n < 0)
                return fail(StorageErrc::write_failed, dest_, last_error());
#endif
            if (n == 0)
                return fail(StorageErrc::write_failed, dest_);
            bytes = bytes.subspan(static_cast<std::size_t>(n));
            count_ += static_cast<std::uint64_t>(n);
        }
        return {};
    }
    StorageResult<void> prepare() override {
#ifdef _WIN32
        if (!FlushFileBuffers(file_))
            return fail(StorageErrc::flush_failed, dest_, last_error());
#else
        struct stat st{};
        if (policy_.publish() == Publish::replace_existing && ::stat(dest_.c_str(), &st) == 0 &&
            S_ISREG(st.st_mode) && ::fchmod(file_, st.st_mode & 0777u) != 0)
            return fail(StorageErrc::flush_failed, dest_, last_error());
        if (::fsync(file_) != 0)
            return fail(StorageErrc::flush_failed, dest_, last_error());
#endif
        if (!close_file(std::exchange(file_, invalid)))
            return fail(StorageErrc::flush_failed, dest_, last_error());
        return {};
    }
    StorageResult<CommitReceipt> publish() override {
        const bool replace = policy_.publish() == Publish::replace_existing;
        std::error_code ec;
        CommitReceipt receipt{
            replace && fs::exists(dest_, ec), count_, Durability::visible, {}, {}};
#ifdef _WIN32
        const DWORD flags = MOVEFILE_WRITE_THROUGH | (replace ? MOVEFILE_REPLACE_EXISTING : 0u);
        if (!MoveFileExW(tmp_.c_str(), dest_.c_str(), flags)) {
            const auto err = last_error();
            return fail(err == std::errc::file_exists ? StorageErrc::already_exists
                                                      : StorageErrc::replace_failed,
                        dest_, err);
        }
        owned_ = false;
        // Write-through is requested, but there is no portable directory flush on Windows.
        if (policy_.durability() == Durability::durable)
            receipt.folder_sync = std::make_error_code(std::errc::operation_not_supported);
#else
        if (replace) {
            if (::rename(tmp_.c_str(), dest_.c_str()))
                return fail(StorageErrc::replace_failed, dest_, last_error());
            owned_ = false;
        } else {
            if (::link(tmp_.c_str(), dest_.c_str())) {
                const auto err = last_error();
                return fail(err == std::errc::file_exists ? StorageErrc::already_exists
                                                          : StorageErrc::replace_failed,
                            dest_, err);
            }
            if (::unlink(tmp_.c_str()))
                receipt.residue.push_back(path_label(tmp_).text);
            else
                owned_ = false;
        }
        if (policy_.durability() == Durability::durable) {
            const int dir = ::open(parent_.c_str(), O_RDONLY | O_CLOEXEC | O_DIRECTORY);
            if (dir < 0 || ::fsync(dir))
                receipt.folder_sync = last_error();
            else
                receipt.achieved = Durability::durable;
            if (dir >= 0)
                ::close(dir);
        }
#endif
        return receipt;
    }

  private:
    fs::path dest_, parent_, tmp_;
    OutputPolicy policy_;
    File file_ = invalid;
    bool owned_ = false;
    std::uint64_t count_ = 0;
};

using State = std::unique_ptr<IOutputTransaction>;
auto abort_stage(State state, StorageError error) {
    if (auto discarded = state->discard(); !discarded)
        error.residue.push_back(discarded.error().subject);
    return std::unexpected(std::move(error));
}
} // namespace

StorageResult<StagedOutput> NativeOutputStore::stage(const NativeSource& target,
                                                     OutputPolicy policy) const {
    if (target.root())
        return fail(StorageErrc::outside_authority, target.path());
    auto path = target.path();
    if (path.filename().empty() || path.filename() == "." || path.filename() == "..")
        return fail(StorageErrc::invalid_leaf, path);
    std::error_code ec;
    if (policy.parents() == Parents::create)
        fs::create_directories(path.parent_path(), ec);
    if (ec)
        return fail(StorageErrc::write_failed, path, ec);
    auto parent = fs::canonical(path.parent_path(), ec);
    if (ec)
        return fail(StorageErrc::write_failed, path, ec);
    path = parent / path.filename();
    const auto status = fs::symlink_status(path, ec);
    if (ec && ec != std::errc::no_such_file_or_directory)
        return fail(StorageErrc::write_failed, path, ec);
    if (policy.publish() == Publish::replace_existing && fs::exists(status)) {
        auto resolved = fs::canonical(path, ec);
        if (ec)
            return fail(ec == std::errc::too_many_symbolic_link_levels
                            ? StorageErrc::link_loop
                            : StorageErrc::replace_failed,
                        path, ec);
        if (!fs::is_regular_file(resolved, ec))
            return fail(StorageErrc::not_a_regular_file, path, ec);
        path = std::move(resolved);
    }
    auto tx = std::make_unique<Transaction>(std::move(path), policy);
    if (auto result = tx->create(); !result)
        return std::unexpected(result.error());
    return StagedOutput{std::move(tx)};
}
StagedOutput::StagedOutput(StagedOutput&&) noexcept = default;
StagedOutput& StagedOutput::operator=(StagedOutput&&) noexcept = default;
StagedOutput::~StagedOutput() = default;
PreparedOutput::PreparedOutput(PreparedOutput&&) noexcept = default;
PreparedOutput& PreparedOutput::operator=(PreparedOutput&&) noexcept = default;
PreparedOutput::~PreparedOutput() = default;

StorageResult<void> StagedOutput::write(std::span<const std::uint8_t> bytes, std::stop_token stop) {
    if (!state_)
        return fail(StorageErrc::stage_closed);
    if (stop.stop_requested())
        return abort_stage(std::move(state_), {StorageErrc::cancelled});
    auto written = state_->write(bytes, stop);
    if (!written)
        return abort_stage(std::move(state_), std::move(written.error()));
    return {};
}
StorageResult<PreparedOutput> StagedOutput::prepare(std::stop_token stop) && {
    if (!state_)
        return fail(StorageErrc::stage_closed);
    if (stop.stop_requested())
        return abort_stage(std::move(state_), {StorageErrc::cancelled});
    auto result = state_->prepare();
    if (!result)
        return abort_stage(std::move(state_), std::move(result.error()));
    return PreparedOutput{std::move(state_)};
}
StorageResult<CommitReceipt> PreparedOutput::commit(std::stop_token stop) && {
    if (!state_)
        return fail(StorageErrc::stage_closed);
    auto tx = std::move(state_);
    if (stop.stop_requested())
        return abort_stage(std::move(tx), {StorageErrc::cancelled});
    auto receipt = tx->publish();
    if (!receipt)
        return abort_stage(std::move(tx), std::move(receipt.error()));
    return receipt;
}
StorageResult<void> StagedOutput::discard() && {
    if (!state_)
        return fail(StorageErrc::stage_closed);
    return std::exchange(state_, {})->discard();
}
StorageResult<void> PreparedOutput::discard() && {
    if (!state_)
        return fail(StorageErrc::stage_closed);
    return std::exchange(state_, {})->discard();
}
StorageResult<CommitReceipt> save_file(const IOutputStore& store, const NativeSource& dest,
                                       OutputPolicy policy, std::span<const std::uint8_t> bytes,
                                       std::stop_token stop) {
    if (stop.stop_requested())
        return fail(StorageErrc::cancelled);
    auto stage = store.stage(dest, policy);
    if (!stage)
        return std::unexpected(stage.error());
    if (auto wr = stage->write(bytes, stop); !wr)
        return std::unexpected(wr.error());
    auto ready = std::move(*stage).prepare(stop);
    if (!ready)
        return std::unexpected(ready.error());
    return std::move(*ready).commit(stop);
}
Result<void> save_file(const fs::path& path, std::span<const std::uint8_t> bytes,
                       OutputPolicy policy, std::stop_token stop, const IOutputStore& store) {
    auto target = NativeSource::local(path);
    if (!target)
        return std::unexpected(to_error(target.error()));
    auto result = save_file(store, *target, policy, bytes, stop);
    if (!result)
        return std::unexpected(to_error(result.error()));
    return {};
}
Result<void> save_file(const fs::path& path, std::string_view text, OutputPolicy policy,
                       std::stop_token stop, const IOutputStore& store) {
    return save_file(path, {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()},
                     policy, stop, store);
}
} // namespace peelf::storage
