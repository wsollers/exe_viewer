// SPDX-License-Identifier: BSD-2-Clause
#include <peelf/analysis/graphs/argument_flow.hpp>

#include <gtest/gtest.h>

namespace {
using peelf::index::ArgumentValue;
using peelf::index::x64_call_prefix;
using Bytes = std::vector<std::uint8_t>;

TEST(IndexArgumentFlow, NormalizesParameterHomeAcrossAllocationAndStopsAtFirstCall) {
    const Bytes bytes{0x48, 0x89, 0x4c, 0x24, 8,    0x48, 0x83, 0xec,
                      0x28, 0xff, 0x54, 0x24, 0x30, 0xff, 0xd0};
    const auto call = x64_call_prefix(bytes, 0x1000, std::array{8u});
    ASSERT_TRUE(call);
    EXPECT_EQ(call->site, 0x1009u);
    EXPECT_EQ(call->next, 0x100du);
    EXPECT_EQ(call->frame, 40u);
    EXPECT_EQ(call->operand.origin, ArgumentValue::Origin::parameter);
    ASSERT_EQ(call->operand.steps.size(), 2u);
    EXPECT_EQ(call->operand.steps.back().entry_rsp_offset, 8);
    EXPECT_FALSE(x64_call_prefix(bytes, 0x1000, std::array{4u}));
}

TEST(IndexArgumentFlow, KillsOldRegisterValueRatherThanMatchingByRegister) {
    const Bytes code{0x48, 0x8d, 0x05, 0x10, 0, 0, 0, 0x48, 0x89, 0xd0, 0xff, 0xd0};
    const auto call = x64_call_prefix(code, 0x1000, {});
    ASSERT_TRUE(call);
    EXPECT_EQ(call->operand.origin, ArgumentValue::Origin::unknown);
    EXPECT_FALSE(call->direct);
}

TEST(IndexArgumentFlow, RefusesPartialOverwritesBranchesAliasesAndClobbers) {
    for (const Bytes& op : {Bytes{0x89, 0x54, 0x24, 0x0c}, Bytes{0x75, 0}, Bytes{0x48, 0x89, 0x0a},
                            Bytes{0x48, 0x31, 0xc0}, Bytes{0x66, 0x89, 0xc8}}) {
        Bytes bytes{0x48, 0x89, 0x4c, 0x24, 8};
        bytes.insert(bytes.end(), op.begin(), op.end());
        bytes.insert(bytes.end(), {0xff, 0x54, 0x24, 8});
        EXPECT_FALSE(x64_call_prefix(bytes, 0x1000, std::array{8u}));
    }
}

TEST(IndexArgumentFlow, BoundsPrefixAndNeverReadsOutsideProcedure) {
    Bytes bytes(128, 0x90);
    bytes.insert(bytes.end(), {0xe8, 0, 0, 0, 0});
    EXPECT_FALSE(x64_call_prefix(bytes, 0x1000, {}));
    const auto code = std::span(bytes).subspan(1);
    ASSERT_TRUE(x64_call_prefix(code, 0x1001, {}));
    EXPECT_FALSE(x64_call_prefix(code.first(code.size() - 1), 0x1001, {}));
    EXPECT_FALSE(x64_call_prefix(code, UINT32_MAX, {}));
}
} // namespace
