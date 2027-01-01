// SPDX-License-Identifier: BSD-2-Clause
#include "database.hpp"

#define NOMINMAX
#include <windows.h>

#include <gtest/gtest.h>
#include <peelf/storage/workspace.hpp>

namespace peelf::index {
namespace {
struct Policy {
    SIZE_T minimum{}, maximum{};
    DWORD flags{};
    bool operator==(const Policy&) const = default;
};

Policy current() {
    Policy value;
    EXPECT_TRUE(GetProcessWorkingSetSizeEx(GetCurrentProcess(), &value.minimum, &value.maximum,
                                           &value.flags));
    return value;
}

TEST(IndexReadPhase, RejectsWritersAndRestoresLimitsAfterErrors) {
    auto workspace = storage::NativeWorkspaceFactory{}.create();
    ASSERT_TRUE(workspace);
    Database db(workspace->folder() / "test.sqlite", Database::Open::create);
    db.exec("CREATE TABLE data(value BLOB); BEGIN; INSERT INTO data VALUES(zeroblob(65536))");
    const auto before = current();
    auto forbidden = [] { FAIL() << "entered a mapped interval"; };
    EXPECT_THROW(db.read_committed(ValidationIo::mapped, "writer", forbidden), std::runtime_error);
    Database memory(":memory:", Database::Open::create);
    EXPECT_THROW(memory.read_committed(ValidationIo::mapped, "memory", forbidden),
                 std::runtime_error);
    db.commit();
    EXPECT_EQ(current(), before);

    EXPECT_THROW(db.read_committed(ValidationIo::mapped, "no_fetches", [] {}), std::runtime_error);
    EXPECT_EQ(current(), before);
    EXPECT_EQ(db.scalar("PRAGMA main.mmap_size"), "0");

    auto interrupted = [&] {
        db.integrity_check();
        const auto policy = current();
        EXPECT_NE(policy.flags & QUOTA_LIMITS_HARDWS_MAX_ENABLE, 0u);
        EXPECT_LE(policy.maximum, 1ull << 30);
        throw std::logic_error("interrupted");
    };
    EXPECT_THROW(db.read_committed(ValidationIo::mapped, "test", interrupted), std::logic_error);
    EXPECT_EQ(current(), before);
    EXPECT_EQ(db.scalar("PRAGMA main.mmap_size"), "0");

    // Leave the pager requesting mapped pages but remove the VFS mapping
    // after a successful scan. Earlier fetches must not hide the fallback.
    auto fallback = [&] {
        db.integrity_check();
        sqlite3_int64 size{};
        ASSERT_EQ(sqlite3_file_control(db.get(), "main", SQLITE_FCNTL_MMAP_SIZE, &size), SQLITE_OK);
        ASSERT_GT(size, 0);
        db.integrity_check();
    };
    try {
        db.read_committed(ValidationIo::mapped, "test", fallback);
        FAIL() << "accepted a null interior fetch";
    } catch (const std::runtime_error& error) {
        EXPECT_NE(std::string_view(error.what()).find("interior xFetch fallback"),
                  std::string_view::npos);
    }
    EXPECT_EQ(current(), before);
    EXPECT_EQ(db.scalar("PRAGMA main.mmap_size"), "0");
    EXPECT_NO_THROW(db.integrity_check());
}

TEST(IndexReadPhase, KeepsStricterHardMaximum) {
    auto workspace = storage::NativeWorkspaceFactory{}.create();
    ASSERT_TRUE(workspace);
    Database db(workspace->folder() / "test.sqlite", Database::Open::create);
    db.exec("CREATE TABLE data(value BLOB); INSERT INTO data VALUES(zeroblob(65536))");
    const auto before = current();
    constexpr SIZE_T limit = 256ull << 20;
    if (before.minimum > limit)
        GTEST_SKIP() << "incompatible process working-set minimum";
    const bool stricter =
        (before.flags & QUOTA_LIMITS_HARDWS_MAX_ENABLE) && before.maximum <= limit;
    if (!stricter)
        ASSERT_TRUE(SetProcessWorkingSetSizeEx(GetCurrentProcess(), before.minimum, limit,
                                               QUOTA_LIMITS_HARDWS_MAX_ENABLE));
    const auto restricted = current();
    auto check = [&] {
        EXPECT_EQ(current(), restricted);
        db.integrity_check();
    };
    EXPECT_NO_THROW(db.read_committed(ValidationIo::mapped, "test", check));
    EXPECT_EQ(current(), restricted);
    if (!stricter) {
        const DWORD flags = (before.flags & QUOTA_LIMITS_HARDWS_MAX_ENABLE)
                                ? QUOTA_LIMITS_HARDWS_MAX_ENABLE
                                : QUOTA_LIMITS_HARDWS_MAX_DISABLE;
        EXPECT_TRUE(
            SetProcessWorkingSetSizeEx(GetCurrentProcess(), before.minimum, before.maximum, flags));
    }
    EXPECT_EQ(current(), before);
}
} // namespace
} // namespace peelf::index
