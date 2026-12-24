#include <peelf/runtime/processes/common/linux_host.hpp>

#include <gtest/gtest.h>

#include <vector>

/// The parsers take text, so these tests run on every platform.
using peelf::ReadingReason;

TEST(LinuxHostTest, ParsesHostTables) {
    const auto cpu = peelf::parse_linux_cpu_times("cpu  100 20 30 1000 50 6 7 8 90 10\n"
                                                  "cpu0 60 10 15 500 25 3 4 4 45 5\n"
                                                  "cpu3 40 10 15 500 25 3 3 4 45 5\n"
                                                  "intr 12345 0 9\n");
    // Guest time is already inside user and nice.
    EXPECT_EQ(cpu.total.busy.value(), 171u);
    EXPECT_EQ(cpu.total.total.value(), 1221u);
    ASSERT_EQ(cpu.cores.size(), 2u);
    EXPECT_EQ(cpu.cores[1].time.busy.value(), 75u);
    EXPECT_EQ(cpu.cores[1].id, 3u);  // The kernel's number. Core 1 and 2 are offline.

    const auto memory = peelf::parse_linux_meminfo("MemTotal:       1000 kB\nMemFree: 1 kB\n"
                                                   "MemAvailable:    600 kB\nSwapTotal: 50 kB\n"
                                                   "SwapFree: 50 kB\n");
    EXPECT_EQ(memory.total_bytes.value(), 1000u * 1024u);
    EXPECT_EQ(memory.available_bytes.value(), 600u * 1024u);
    EXPECT_EQ(memory.swap_used_bytes.value(), 0u);  // Measured, not missing.
    EXPECT_EQ(peelf::parse_linux_uptime("12.34 99.00\n").value(), 12'340'000'000u);

    const auto disks = peelf::parse_linux_diskstats(
        "   8       0 sda 10 1 200 5 20 2 400 6 0 0 0 0 0 0 0 0 0\n"
        "   8       1 sda1 9 1 100 5 20 2 400 6 0 0 0 0 0 0 0 0 0\n"
        " 259       0 nvme0n1 1 0 2 0 3 0 4 0 0 0 0\n"
        " 259       1 nvme0n1p2 1 0 2 0 3 0 4 0 0 0 0\n"
        " 253       1 dm-1 0 0 0 0 0 0 0 0 0 0 0\n"
        " 253      10 dm-10 0 0 0 0 0 0 0 0 0 0 0\n");
    EXPECT_EQ(disks.reason, ReadingReason::None);
    ASSERT_EQ(disks.rows.size(), 6u);
    EXPECT_EQ(disks.rows[0].read_bytes.value(), 200u * 512u);
    EXPECT_EQ(disks.rows[0].write_bytes.value(), 400u * 512u);
    EXPECT_EQ(disks.rows[0].read_ops.value(), 10u);
    EXPECT_EQ(disks.rows[0].write_ops.value(), 20u);
    std::vector<bool> partitions;
    for (const auto& disk : disks.rows) {
        partitions.push_back(disk.partition);
    }
    EXPECT_EQ(partitions, (std::vector<bool>{false, true, false, true, false, false}));

    const auto links = peelf::parse_linux_net_dev(
        "Inter-|   Receive            |  Transmit\n"
        " face |bytes    packets errs drop fifo frame compressed multicast|bytes packets errs drop "
        "fifo colls carrier compressed\n"
        "    lo: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16\n"
        "eth0:1:100 2 0 4 5 6 7 8 900 10 1 12 13 14 15 16\n");
    EXPECT_EQ(links.reason, ReadingReason::None);
    ASSERT_EQ(links.rows.size(), 2u);
    EXPECT_TRUE(links.rows[0].loopback);
    EXPECT_EQ(links.rows[0].receive_errors.value(), 3u);
    EXPECT_EQ(links.rows[0].transmit_errors.value(), 11u);
    EXPECT_EQ(links.rows[1].name, "eth0:1");
    EXPECT_EQ(links.rows[1].receive_bytes.value(), 100u);
    EXPECT_EQ(links.rows[1].transmit_bytes.value(), 900u);
}

TEST(LinuxHostTest, DamagedHostTextIsMissingAndNeverZero) {
    const auto failed = [](const peelf::Reading<std::uint64_t>& value) {
        return !value.value() && value.reason() == ReadingReason::SourceFailed;
    };
    for (const char* text : {"", "cpu", "cpu  1 2 3 4\n", "cpu  1 2 x 4 5 6 7 8\n",
                             "cpu  1 2 3 4 5 6 7 8"}) {  // The last number may be cut.
        const auto cpu = peelf::parse_linux_cpu_times(text);
        EXPECT_TRUE(failed(cpu.total.busy)) << text;
        EXPECT_TRUE(failed(cpu.total.total)) << text;
    }
    // One bad processor keeps its place, because rates match processors by position.
    const auto cores = peelf::parse_linux_cpu_times("cpu0 1 1 1 1 1 1 1 1\ncpu1 1 1\n").cores;
    ASSERT_EQ(cores.size(), 2u);
    EXPECT_TRUE(cores[0].time.busy.value());
    EXPECT_TRUE(failed(cores[1].time.busy));
    const auto overflow =
        peelf::parse_linux_cpu_times("cpu  18446744073709551615 1 0 0 0 0 0 0\n");
    EXPECT_EQ(overflow.total.busy.reason(), ReadingReason::Overflow);

    EXPECT_TRUE(failed(peelf::parse_linux_meminfo("").total_bytes));
    EXPECT_TRUE(failed(peelf::parse_linux_meminfo("MemTotal: 12").total_bytes));
    EXPECT_TRUE(failed(peelf::parse_linux_meminfo("MemTotal: 1 kB\nMemAva").available_bytes));
    EXPECT_EQ(peelf::parse_linux_meminfo("MemTotal: 1 kB\n").available_bytes.reason(),
              ReadingReason::Unsupported);
    EXPECT_TRUE(failed(
        peelf::parse_linux_meminfo("SwapTotal: 1 kB\nSwapFree: 2 kB\n").swap_used_bytes));
    EXPECT_EQ(peelf::parse_linux_meminfo("MemTotal: 18446744073709551615 kB\n")
                  .total_bytes.reason(),
              ReadingReason::Overflow);
    for (const char* text : {"", "12", "12.3 4.5\n", "x.00 1\n", "1.00\n"}) {
        EXPECT_TRUE(failed(peelf::parse_linux_uptime(text))) << text;
    }

    const auto disks = peelf::parse_linux_diskstats("8 0 sda 1 0 2 0 3\n8 16 sdb 1 0 2 0 3 0 4");
    EXPECT_EQ(disks.reason, ReadingReason::SourceFailed);
    ASSERT_EQ(disks.rows.size(), 1u);
    EXPECT_EQ(disks.rows[0].read_bytes.value(), 1024u);
    EXPECT_TRUE(failed(disks.rows[0].write_bytes));
    EXPECT_EQ(peelf::parse_linux_diskstats("").reason, ReadingReason::None);  // No block devices.
    EXPECT_EQ(peelf::parse_linux_diskstats("8 0\n").reason, ReadingReason::SourceFailed);

    const auto links = peelf::parse_linux_net_dev("eth0: 1 2 3\nwlan0 4\nlo: 5 6");
    EXPECT_EQ(links.reason, ReadingReason::SourceFailed);
    ASSERT_EQ(links.rows.size(), 1u);
    EXPECT_EQ(links.rows[0].receive_bytes.value(), 1u);
    EXPECT_TRUE(failed(links.rows[0].transmit_bytes));
    EXPECT_EQ(peelf::parse_linux_net_dev("").reason, ReadingReason::SourceFailed);
}

TEST(LinuxHostTest, ParsesLoadPressureAndCommit) {
    const auto load = peelf::parse_linux_loadavg("0.52 1.05 12.00 3/900 12345\n");
    EXPECT_EQ(load.one.value(), 520u);
    EXPECT_EQ(load.five.value(), 1050u);
    EXPECT_EQ(load.fifteen.value(), 12'000u);
    EXPECT_EQ(peelf::parse_linux_loadavg("0.52 x\n").five.reason(), ReadingReason::SourceFailed);

    const auto memory = peelf::parse_linux_pressure(
        "some avg10=0.00 avg60=0.00 avg300=0.00 total=1234\n"
        "full avg10=0.00 avg60=0.00 avg300=0.00 total=56\n");
    EXPECT_EQ(memory.some.value(), 1234u);
    EXPECT_EQ(memory.full.value(), 56u);
    const auto processor =
        peelf::parse_linux_pressure("some avg10=0.00 avg60=0.00 avg300=0.00 total=9\n");
    EXPECT_EQ(processor.some.value(), 9u);
    EXPECT_EQ(processor.full.reason(), ReadingReason::Unsupported);
    EXPECT_FALSE(peelf::parse_linux_pressure("").some.value());

    const auto totals =
        peelf::parse_linux_meminfo("MemTotal: 9 kB\nCommitLimit: 100 kB\nCommitted_AS: 40 kB\n");
    EXPECT_EQ(totals.commit_limit_bytes.value(), 100u * 1024u);
    EXPECT_EQ(totals.commit_used_bytes.value(), 40u * 1024u);
}

TEST(LinuxHostTest, PlacesAProcessInItsGroupAndService) {
    const auto unified = peelf::parse_linux_cgroup("0::/system.slice/nginx.service\n");
    ASSERT_TRUE(unified);
    EXPECT_EQ(unified->cgroup, "/system.slice/nginx.service");
    EXPECT_EQ(unified->service, "nginx.service");

    const auto nested = peelf::parse_linux_cgroup(
        "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-term.scope\n");
    ASSERT_TRUE(nested);
    EXPECT_EQ(nested->service, "app-term.scope");

    const auto outside = peelf::parse_linux_cgroup("0::/\n");
    ASSERT_TRUE(outside);
    EXPECT_EQ(outside->cgroup, "/");
    EXPECT_TRUE(outside->service.empty());  // In no service, which is a measured answer.
    EXPECT_FALSE(peelf::parse_linux_cgroup(""));
}

TEST(LinuxHostTest, ListsVolumesOnceAndNeverMarksANetworkMountAsLocal) {
    const auto mounts = peelf::parse_linux_mountinfo(
        "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
        "23 22 0:5 / /proc rw - proc proc rw\n"
        "24 22 8:1 /srv /srv\\040data rw - ext4 /dev/sda1 rw\n"
        "25 22 0:50 / /mnt/share rw - nfs4 server:/x rw\n");
    EXPECT_EQ(mounts.reason, ReadingReason::None);
    ASSERT_EQ(mounts.rows.size(), 2u);
    EXPECT_EQ(mounts.rows[0].point, "/");
    EXPECT_TRUE(mounts.rows[0].local);
    EXPECT_EQ(mounts.rows[1].point, "/mnt/share");
    EXPECT_FALSE(mounts.rows[1].local);
}
