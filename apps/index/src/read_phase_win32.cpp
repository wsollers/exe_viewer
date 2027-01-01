// SPDX-License-Identifier: BSD-2-Clause
#include "database.hpp"

#define NOMINMAX
#include <windows.h>

#include <chrono>
#include <exception>
#include <format>
#include <iostream>

namespace peelf::index {
namespace {
constexpr SIZE_T gib = SIZE_T{1} << 30;

struct Limits {
    SIZE_T minimum{}, maximum{};
    DWORD flags{};

    static Limits current() {
        Limits result;
        if (!GetProcessWorkingSetSizeEx(GetCurrentProcess(), &result.minimum, &result.maximum,
                                        &result.flags))
            throw std::runtime_error("cannot read process working-set limits");
        return result;
    }

    bool hard_max() const { return (flags & QUOTA_LIMITS_HARDWS_MAX_ENABLE) != 0; }
    bool hard_min() const { return (flags & QUOTA_LIMITS_HARDWS_MIN_ENABLE) != 0; }

    void apply() const {
        const DWORD policy =
            (hard_min() ? QUOTA_LIMITS_HARDWS_MIN_ENABLE : QUOTA_LIMITS_HARDWS_MIN_DISABLE) |
            (hard_max() ? QUOTA_LIMITS_HARDWS_MAX_ENABLE : QUOTA_LIMITS_HARDWS_MAX_DISABLE);
        if (!SetProcessWorkingSetSizeEx(GetCurrentProcess(), minimum, maximum, policy))
            throw std::runtime_error("cannot set process working-set limits");
    }

    void verify() const {
        const auto actual = current();
        if (actual.minimum != minimum || actual.maximum != maximum ||
            actual.hard_min() != hard_min() || actual.hard_max() != hard_max())
            throw std::runtime_error("process working-set limits do not match requested policy");
    }
};

struct Counts {
    std::uint64_t mapped{}, high{}, tail_misses{}, header_bytes{}, tail_bytes{}, other_bytes{};
    sqlite3_int64 highest_end{};
    bool fallback{};
};

// Decorate just the quiescent main file for this call. No default VFS or process
// syscall table changes. Win32 xRead may itself memcpy from a map, so only
// non-null xFetch results count as direct mapped page access.
class FileReads final : public sqlite3_io_methods {
  public:
    FileReads(sqlite3_file& file, Counts& counts, sqlite3_int64 size, sqlite3_int64 page)
        : sqlite3_io_methods(*file.pMethods), file_(file), native_(file.pMethods), counts_(counts),
          page_(page) {
        SYSTEM_INFO info{};
        GetSystemInfo(&info);
        // winMapfile rounds down; winFetch also needs a 256-byte EOF guard.
        end_ = size - size % info.dwPageSize - 256;
        xFetch = fetch;
        xRead = read;
        file.pMethods = this;
    }
    ~FileReads() { file_.pMethods = native_; }
    FileReads(const FileReads&) = delete;
    FileReads& operator=(const FileReads&) = delete;

  private:
    static int fetch(sqlite3_file* file, sqlite3_int64 offset, int amount, void** data) noexcept {
        const auto& self = *static_cast<const FileReads*>(file->pMethods);
        const auto rc = self.native_->xFetch(file, offset, amount, data);
        if (rc != SQLITE_OK)
            return rc;
        auto& c = self.counts_;
        if (*data) {
            ++c.mapped;
            if (offset >= 2 * static_cast<sqlite3_int64>(gib))
                ++c.high;
            if (offset + amount > c.highest_end)
                c.highest_end = offset + amount;
        } else if (offset + amount > self.end_) {
            ++c.tail_misses;
        } else {
            c.fallback = true;
            return SQLITE_IOERR_MMAP;
        }
        return SQLITE_OK;
    }

    static int read(sqlite3_file* file, void* data, int amount, sqlite3_int64 offset) noexcept {
        const auto& self = *static_cast<const FileReads*>(file->pMethods);
        const auto rc = self.native_->xRead(file, data, amount, offset);
        if (rc == SQLITE_OK) {
            auto& c = self.counts_;
            auto& bytes = offset < self.page_           ? c.header_bytes
                          : offset + amount > self.end_ ? c.tail_bytes
                                                        : c.other_bytes;
            bytes += static_cast<std::uint64_t>(amount);
        }
        return rc;
    }

    sqlite3_file& file_;
    const sqlite3_io_methods* native_;
    Counts& counts_;
    sqlite3_int64 page_, end_{};
};

void mapping(sqlite3* db, sqlite3_int64 size) {
    Statement setting(db, std::format("PRAGMA main.mmap_size={}", size));
    if (!setting.next() || sqlite3_column_int64(setting.get(), 0) != size || setting.next())
        throw std::runtime_error("SQLite rejected the requested mapping size");
    setting.finish();
}
} // namespace

void Database::read_committed(ValidationIo mode, std::string_view stage,
                              const std::function<void()>& work, bool timings) {
    if (mode == ValidationIo::normal)
        return work();
    sqlite3_vfs* vfs{};
    sqlite3_file* file{};
    sqlite3_int64 size{};
    const char* name = sqlite3_db_filename(get(), "main");
    if (!name || !*name || sqlite3_txn_state(get(), "main") == SQLITE_TXN_WRITE ||
        sqlite3_file_control(get(), "main", SQLITE_FCNTL_VFS_POINTER, &vfs) != SQLITE_OK || !vfs ||
        std::string_view(vfs->zName) != "win32" ||
        sqlite3_file_control(get(), "main", SQLITE_FCNTL_FILE_POINTER, &file) != SQLITE_OK ||
        !file || !file->pMethods || file->pMethods->iVersion != 3 || !file->pMethods->xFetch ||
        file->pMethods->xFileSize(file, &size) != SQLITE_OK || size <= 0 ||
        scalar("PRAGMA main.mmap_size") != "0")
        throw std::runtime_error("expected an unmapped, committed Win32 SQLite file");
    const auto page = std::stoll(scalar("PRAGMA main.page_size"));
    const bool mapped = mode == ValidationIo::mapped;
    const auto prior = Limits::current();
    auto active = prior;
    const bool change = mapped && (!prior.hard_max() || prior.maximum > gib);
    if (change) {
        if (prior.minimum > gib)
            throw std::runtime_error("process working-set minimum exceeds the 1 GiB limit");
        active.maximum = gib;
        active.flags |= QUOTA_LIMITS_HARDWS_MAX_ENABLE;
    }

    // The CLI joins its writer lanes before these intervals. Cleanup can
    // itself fail, so check both restorations even when the read throws.
    Counts counts;
    using Clock = std::chrono::steady_clock;
    std::chrono::microseconds elapsed{};
    std::exception_ptr failure;
    try {
        if (change)
            active.apply();
        active.verify();
        if (mapped)
            mapping(get(), size);
        FileReads observer(*file, counts, size, page);
        const auto start = Clock::now();
        work();
        elapsed = std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - start);
        active.verify();
        sqlite3_int64 after{};
        if (file->pMethods->xFileSize(file, &after) != SQLITE_OK || after != size)
            throw std::runtime_error("SQLite file size changed during committed reads");
    } catch (...) {
        failure = std::current_exception();
    }
    if (mapped) {
        try {
            mapping(get(), 0);
        } catch (...) {
            failure = std::current_exception();
        }
    }
    if (change)
        prior.apply();
    prior.verify();
    if (counts.fallback)
        throw std::runtime_error("SQLite mapping failed: unexpected interior xFetch fallback");
    if (failure)
        std::rethrow_exception(failure);
    if (mapped != (counts.mapped != 0))
        throw std::runtime_error("SQLite mapped read activity does not match requested mode");
    if (!timings) {
        std::cerr
            << std::format(
                   R"({{"stage":"{}","io":"{}","elapsed_us":{},"file_bytes":{},"hard_max_bytes":{},)"
                   R"("restored":true,"mapped_fetches":{},"fetches_above_2gib":{},"highest_end":{},)"
                   R"("tail_misses":{},"header_read_bytes":{},"tail_read_bytes":{},"other_read_bytes":{}}})",
                   stage, mapped ? "mapped" : "buffered", elapsed.count(), size,
                   active.hard_max() ? active.maximum : 0, counts.mapped, counts.high,
                   counts.highest_end, counts.tail_misses, counts.header_bytes, counts.tail_bytes,
                   counts.other_bytes)
            << '\n';
        if (!std::cerr.flush())
            throw std::runtime_error("cannot write SQLite I/O measurements");
    }
}
} // namespace peelf::index
