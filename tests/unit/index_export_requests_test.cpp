#include <peelf/analysis/graphs/export_requests.hpp>

#include <gtest/gtest.h>

#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <utility>

namespace {
using namespace peelf::index;
using peelf::Architecture;

ExportKey ordinal(std::uint32_t n) { return {{}, n}; }
ExportKey name(std::string text) { return {std::move(text), {}}; }

const ExportModule shared{"shared.dll", Architecture::X86_64};

// Two images named shared.dll forward one export to different modules, and only
// one of them forwards the other. They are followed as one module.
TEST(IndexExportRequests, ImagesOfOneModuleShareRequestsAndKeepAllForwarders) {
    const ExportModule left{"left.dll", shared.machine}, right{"right.dll", shared.machine};
    const ExportModule other{"shared.dll", Architecture::X86};
    ExportLinks links;
    links.modules[left];
    links.modules[right];
    links.modules[other][name("Open")] = {ExportLink{"left.dll", name("X86")}};
    links.modules[shared][name("Open")] = {ExportLink{"left.dll", name("L")},
                                           ExportLink{"right.dll", ordinal(7)}};
    links.modules[shared][ordinal(2)] = {ExportLink{"right.dll", name("R")}};
    links.imports[0][shared] = {name("Open"), ordinal(2), name("Missing")};
    links.imports[1][shared] = {name("Open"), name("Late")};
    links.imports[0][ExportModule{"absent.dll", shared.machine}] = {name("Open")};

    const auto result = follow_export_requests(links);
    ASSERT_EQ(result.size(), links.modules.size());
    using Keys = std::set<ExportKey>;
    // A request that no image satisfies stays: nothing is cut to fit.
    EXPECT_EQ(result.at(shared).ranks[0], (Keys{name("Open"), ordinal(2), name("Missing")}));
    EXPECT_EQ(result.at(shared).ranks[1], (Keys{name("Open"), name("Late")}));
    EXPECT_EQ(result.at(left).ranks[0], Keys{name("L")});
    EXPECT_EQ(result.at(right).ranks[0], (Keys{ordinal(7), name("R")}));
    EXPECT_EQ(result.at(right).ranks[1], Keys{ordinal(7)});
    EXPECT_TRUE(result.at(other).ranks[0].empty() && result.at(other).ranks[1].empty());

    EXPECT_EQ(result.at(shared).rank("Open", 9), 0u);
    EXPECT_EQ(result.at(shared).rank("Late", std::nullopt), 1u);
    EXPECT_EQ(result.at(shared).rank("", 2), 0u);
    EXPECT_EQ(result.at(shared).rank("open", 9), std::nullopt);
}

// A full image reaches ordinal 1 after 32 forwarders and stops there. A metadata
// image starts at ordinal 1, so its own visit continues.
TEST(IndexExportRequests, EachRankFollowsThirtyTwoForwardersFromItsOwnImports) {
    ExportLinks links;
    auto& forwards = links.modules[shared];
    for (std::uint32_t n = 33; n > 0; --n)
        forwards[ordinal(n)] = {ExportLink{shared.name, ordinal(n - 1)}};
    forwards[name("Loop")] = {ExportLink{shared.name, name("Loop")}};
    links.imports[0][shared] = {ordinal(33), name("Loop")};
    links.imports[1][shared] = {ordinal(1)};

    const auto result = follow_export_requests(links);
    const auto& ranks = result.at(shared).ranks;
    EXPECT_EQ(ranks[0].size(), 34u); // ordinals 33 to 1, and Loop once
    EXPECT_FALSE(ranks[0].contains(ordinal(0)));
    EXPECT_EQ(ranks[1], (std::set<ExportKey>{ordinal(1), ordinal(0)}));
}
} // namespace
