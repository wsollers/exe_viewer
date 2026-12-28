// SPDX-License-Identifier: BSD-2-Clause
#include <peelf/analysis/graphs/receiver_flow.hpp>

#include <gtest/gtest.h>

namespace {
using peelf::index::constructor_stores;
using peelf::index::receiver_dispatch;
using Bytes = std::vector<std::uint8_t>;

// Original MSVC /Od witness, with rel32 operands from the linked listing. Never executed.
const Bytes single{0x89, 0x4c, 0x24, 8,    0x48, 0x83, 0xec, 0x78,             // home x; allocate
                   0x48, 0x8d, 0x4c, 0x24, 0x30, 0xe8, 0x8e, 0xfd, 0xff, 0xff, // construct local
                   0x48, 0x8d, 0x44, 0x24, 0x30, 0x48, 0x89, 0x44, 0x24, 0x20, // receiver
                   0x48, 0x8b, 0x44, 0x24, 0x20, 0x48, 0x8b, 0,    0x48, 0x8b, 0x40, 8,    0x48,
                   0x89, 0x44, 0x24, 0x28, 0x8b, 0x94, 0x24, 0x80, 0,    0,    0,    0x48, 0x8b,
                   0x4c, 0x24, 0x20, 0xff, 0x54, 0x24, 0x28, 0x48, 0x83, 0xc4, 0x78, 0xc3};

const Bytes selected{0x89, 0x4c, 0x24, 8,    0x48, 0x81, 0xec, 0x98, 0,    0,    0,    0x48,
                     0x8d, 0x4c, 0x24, 0x50, 0xe8, 0x8b, 0xfc, 0xff, 0xff, 0x48, 0x8d, 0x4c,
                     0x24, 0x38, 0xe8, 0x31, 0xfc, 0xff, 0xff, 0x8b, 0x84, 0x24, 0xa0, 0,
                     0,    0,    0x83, 0xe0, 1,    0x85, 0xc0, 0x74, 0x0c, // selector
                     0x48, 0x8d, 0x44, 0x24, 0x50, 0x48, 0x89, 0x44, 0x24, 0x20, 0xeb, 0x0a,
                     0x48, 0x8d, 0x44, 0x24, 0x38, 0x48, 0x89, 0x44, 0x24, 0x20, 0x48, 0x8b,
                     0x44, 0x24, 0x20, 0x48, 0x89, 0x44, 0x24, 0x28, // join
                     0x48, 0x8b, 0x44, 0x24, 0x28, 0x48, 0x8b, 0,    0x48, 0x8b, 0x40, 8,
                     0x48, 0x89, 0x44, 0x24, 0x30, 0x8b, 0x94, 0x24, 0xa0, 0,    0,    0,
                     0x48, 0x8b, 0x4c, 0x24, 0x28, 0xff, 0x54, 0x24, 0x30, 0x48, 0x81, 0xc4,
                     0x98, 0,    0,    0,    0xc3};

const Bytes derived{0x48, 0x89, 0x4c, 0x24, 8,    0x57, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8b, 0x4c,
                    0x24, 0x30, 0xe8, 0x6c, 0,    0,    0, // first base
                    0x48, 0x8b, 0x44, 0x24, 0x30, 0x48, 0x83, 0xc0, 0x10, 0x48, 0x8b, 0xc8, 0xe8,
                    0x8b, 0,    0,    0,    0x48, 0x8b, 0x44, 0x24, 0x30, 0x48, 0x8d, 0x0d, 0x9f,
                    0x21, 0,    0,    0x48, 0x89, 8,    0x48, 0x8b, 0x44, 0x24, 0x30, 0x48, 0x8d,
                    0x0d, 0xb0, 0x21, 0,    0,    0x48, 0x89, 0x48, 0x10, 0x48, 0x8b, 0x44, 0x24,
                    0x30, 0x48, 0x83, 0xc0, 0x20, 0x48, 0x8b, 0xf8, // fill destination
                    0x33, 0xc0, 0xb9, 0x18, 0,    0,    0,    0xf3, 0xaa, 0x48, 0x8b, 0x44, 0x24,
                    0x30, 0x48, 0xc7, 0x40, 0x38, 0,    0,    0,    0,    0x48, 0x8b, 0x44, 0x24,
                    0x30, 0x48, 0x83, 0xc4, 0x20, 0x5f, 0xc3};

struct Change {
    std::size_t at;
    std::uint8_t byte;
};

TEST(IndexReceiverFlow, FollowsOneAddressThroughTheTableSlotSpillAndRcx) {
    const auto paths = receiver_dispatch(single, 0x12b0, 0x12e9);
    ASSERT_TRUE(paths) << paths.error().message;
    ASSERT_EQ(paths->size(), 1u);
    const auto& path = paths->front();
    EXPECT_FALSE(path.selector_site);
    EXPECT_EQ(path.entry_rsp_offset, -72);
    EXPECT_EQ(path.object_capacity, 72u);
    EXPECT_EQ(path.constructor_address_site, 0x12b8u);
    EXPECT_EQ(path.constructor_site, 0x12bdu);
    EXPECT_EQ(path.constructor_target, 0x1050u);
    EXPECT_EQ(path.receiver_site, 0x12c2u);
    EXPECT_EQ(path.receiver_load, 0x12ccu);
    EXPECT_EQ(path.vfptr_load, 0x12d1u);
    EXPECT_EQ(path.vfptr_offset, 0u);
    EXPECT_EQ(path.slot_load, 0x12d4u);
    EXPECT_EQ(path.slot_offset, 8u);
    EXPECT_EQ(path.spill_site, 0x12d8u);
    EXPECT_EQ(path.rcx_load, 0x12e4u);
}

TEST(IndexReceiverFlow, ComputesObjectAndTableDisplacementsIndependently) {
    auto bytes = single;
    bytes[0x27] = 24;
    bytes[0x23] = 0x40;
    bytes.insert(bytes.begin() + 0x24, 16);
    const auto paths = receiver_dispatch(bytes, 0x3000, 0x303a);
    ASSERT_TRUE(paths) << paths.error().message;
    EXPECT_EQ(paths->front().vfptr_offset, 16u);
    EXPECT_EQ(paths->front().slot_offset, 24u);
    EXPECT_EQ(paths->front().slot_load, 0x3025u);
    bytes[0x24] = 72;
    EXPECT_FALSE(receiver_dispatch(bytes, 0x3000, 0x303a));
}

TEST(IndexReceiverFlow, RetainsTheTwoSelectorOutcomesWithDistinctConstructors) {
    const auto paths = receiver_dispatch(selected, 0x13b0, 0x141a);
    ASSERT_TRUE(paths) << paths.error().message;
    ASSERT_EQ(paths->size(), 2u);
    const auto& first = paths->front();
    const auto& second = paths->back();
    EXPECT_EQ(first.selector_site, 0x13dbu);
    EXPECT_EQ(second.selector_site, first.selector_site);
    EXPECT_FALSE(first.taken);
    EXPECT_TRUE(second.taken);
    EXPECT_EQ(first.entry_rsp_offset, -72);
    EXPECT_EQ(second.entry_rsp_offset, -96);
    EXPECT_EQ(second.object_capacity, 24u);
    EXPECT_EQ(first.constructor_site, 0x13c0u);
    EXPECT_EQ(second.constructor_site, 0x13cau);
    EXPECT_EQ(first.constructor_target, 0x1050u);
    EXPECT_EQ(second.constructor_target, 0x1000u);
    EXPECT_EQ(first.receiver_site, 0x13ddu);
    EXPECT_EQ(second.receiver_site, 0x13e9u);
    EXPECT_EQ(first.vfptr_load, 0x1402u);
    EXPECT_EQ(second.slot_load, 0x1405u);
}

TEST(IndexReceiverFlow, RejectsBrokenEdgesOrOneUnprovedArmInsteadOfReportingTheOther) {
    constexpr Change changes[]{{0x2c, 13},   {0x38, 9},    {0x3d, 0x50}, {0x42, 0x28},
                               {0x22, 0x98}, {0x2a, 0xc9}, {0x28, 0}};
    for (const auto [at, value] : changes) {
        auto bytes = selected;
        bytes[at] = value;
        EXPECT_FALSE(receiver_dispatch(bytes, 0x13b0, 0x141a)) << at;
    }
}

TEST(IndexReceiverFlow, RejectsAliasedOrChangedHomesAndInterveningWrites) {
    constexpr Change changes[]{{0x16, 0x38}, {0x1b, 0x30}, {0x20, 0x28}, {0x27, 7},
                               {0x2c, 0x20}, {0x38, 0x28}, {0x3c, 0x20}, {0x1b, 0x18}};
    for (const auto [at, value] : changes) {
        auto bytes = single;
        bytes[at] = value;
        EXPECT_FALSE(receiver_dispatch(bytes, 0x12b0, 0x12e9)) << at;
    }
    for (const auto& write : {Bytes{0x89, 0x54, 0x24, 0x24}, Bytes{0x48, 0x89, 0x02},
                              Bytes{0x48, 0x89, 0x4c, 0x24, 0x28}}) {
        auto bytes = single;
        bytes.insert(bytes.begin() + 0x34, write.begin(), write.end());
        EXPECT_FALSE(receiver_dispatch(bytes, 0x12b0, 0x12e9 + write.size()));
    }
}

TEST(IndexReceiverFlow, ChecksExactCallBoundaryAndWorkLimits) {
    EXPECT_FALSE(receiver_dispatch(single, 0x12b0, 0x12ea));
    EXPECT_FALSE(receiver_dispatch(single, 0x12b0, 0x12bd));
    EXPECT_FALSE(receiver_dispatch(std::span(single).first(0x3c), 0x12b0, 0x12e9));
    EXPECT_FALSE(receiver_dispatch(single, UINT32_MAX, UINT32_MAX));
    auto local = single;
    for (std::size_t i = 0x0e; i < 0x12; ++i)
        local[i] = 0;
    EXPECT_FALSE(receiver_dispatch(local, 0x12b0, 0x12e9));
    Bytes bytes(128, 0x90);
    bytes.insert(bytes.end(), single.begin(), single.end());
    EXPECT_FALSE(receiver_dispatch(bytes, 0x12b0, 0x1369));
}

TEST(IndexReceiverFlow, FindsSeparateFinalTablesAfterBaseConstructionAndBoundedInitialization) {
    const auto stores = constructor_stores(derived, 0x1050);
    ASSERT_TRUE(stores) << stores.error().message;
    ASSERT_EQ(stores->size(), 2u);
    const auto& first = stores->front();
    const auto& second = stores->back();
    EXPECT_EQ(first.base_call_site, 0x105fu);
    EXPECT_EQ(first.base_call_target, 0x10d0u);
    EXPECT_EQ(first.address_site, 0x107au);
    EXPECT_EQ(first.store_site, 0x1081u);
    EXPECT_EQ(first.table_rva, 0x3220u);
    EXPECT_EQ(first.vfptr_offset, 0u);
    EXPECT_EQ(second.base_call_site, 0x1070u);
    EXPECT_EQ(second.base_call_target, 0x1100u);
    EXPECT_EQ(second.address_site, 0x1089u);
    EXPECT_EQ(second.store_site, 0x1090u);
    EXPECT_EQ(second.table_rva, 0x3240u);
    EXPECT_EQ(second.vfptr_offset, 16u);
    EXPECT_EQ(second.required_object_bytes, 64u);
}

TEST(IndexReceiverFlow, AcceptsLeafStoresButRejectsAnOverlappingInitializer) {
    Bytes leaf{0x48, 0x89, 0x4c, 0x24, 8,    0x48, 0x8b, 0x44, 0x24, 8,    0x48, 0x8d, 0x0d,
               0x17, 0x21, 0,    0,    0x48, 0x89, 8,    0x48, 0x8b, 0x44, 0x24, 8,    0xc7,
               0x40, 8,    1,    0,    0,    0,    0x48, 0x8b, 0x44, 0x24, 8,    0xc3};
    const auto stores = constructor_stores(leaf, 0x10d0);
    ASSERT_TRUE(stores) << stores.error().message;
    ASSERT_EQ(stores->size(), 1u);
    EXPECT_FALSE(stores->front().base_call_site);
    EXPECT_EQ(stores->front().table_rva, 0x31f8u);
    leaf[0x1b] = 4;
    EXPECT_FALSE(constructor_stores(leaf, 0x10d0));
}

TEST(IndexReceiverFlow, RequiresFinalStoreAfterSingleBaseCall) {
    Bytes alternative{0x48, 0x89, 0x4c, 0x24, 8,    0x48, 0x83, 0xec, 0x28, 0x48, 0x8b,
                      0x4c, 0x24, 0x30, 0xe8, 0xbd, 0,    0,    0,    0x48, 0x8b, 0x44,
                      0x24, 0x30, 0x48, 0x8d, 0x0d, 0x31, 0x22, 0,    0,    0x48, 0x89,
                      8,    0x48, 0x8b, 0x44, 0x24, 0x30, 0x48, 0x83, 0xc4, 0x28, 0xc3};
    const auto stores = constructor_stores(alternative, 0x1000);
    ASSERT_TRUE(stores) << stores.error().message;
    ASSERT_EQ(stores->size(), 1u);
    EXPECT_EQ(stores->front().base_call_target, 0x10d0u);
    EXPECT_EQ(stores->front().table_rva, 0x3250u);
    EXPECT_EQ(stores->front().store_site, 0x101fu);
    alternative.erase(alternative.begin() + 0x13, alternative.begin() + 0x22);
    EXPECT_FALSE(constructor_stores(alternative, 0x1000));
}

TEST(IndexReceiverFlow, RejectsAmbiguousBaseCallsFillsOverwritesAndTruncatedReturns) {
    constexpr Change changes[]{{0x1c, 8},  {0x29, 0x28}, {0x43, 0}, {0x4c, 16},
                               {0x53, 25}, {0x57, 0xf2}, {0x61, 0}, {0x6e, 0x28}};
    for (const auto [at, value] : changes) {
        auto bytes = derived;
        bytes[at] = value;
        EXPECT_FALSE(constructor_stores(bytes, 0x1050)) << at;
    }
    auto bytes = derived;
    bytes.insert(bytes.begin() + 0x44, {0x48, 0x8b, 0x4c, 0x24, 0x30, 0xe8, 0, 1, 0, 0});
    EXPECT_FALSE(constructor_stores(bytes, 0x1050));
    EXPECT_FALSE(constructor_stores(std::span(derived).first(derived.size() - 1), 0x1050));
}
} // namespace
