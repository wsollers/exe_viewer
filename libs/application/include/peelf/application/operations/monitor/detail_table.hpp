#pragma once

#include <peelf/foundation/error.hpp>
#include <peelf/monitoring/query.hpp>
#include <peelf/runtime/contracts/process_observer.hpp>

#include <string>
#include <string_view>
#include <vector>

namespace viewer::monitor {

/// A detail result as text, so that every interface shows the same columns. A value that the
/// source did not provide is `unknown`, never empty or zero.
struct DetailTable {
    std::vector<std::string_view> columns{};
    std::vector<std::vector<std::string>> rows{};
    peelf::SubsystemStatus status{};
};

[[nodiscard]] DetailTable make_detail_table(
    const peelf::Result<peelf::ProcessDetail>& detail);
/// One line about what is missing. Empty when the detail is complete.
[[nodiscard]] std::string missing_text(const DetailTable& table);
[[nodiscard]] peelf::Result<peelf::DetailKind> parse_detail_kind(std::string_view name);

} // namespace viewer::monitor
