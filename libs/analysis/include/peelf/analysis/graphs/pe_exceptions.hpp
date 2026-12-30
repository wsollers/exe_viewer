// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <peelf/analysis/graphs/transfers.hpp>

#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace peelf::index {

// A transfer the exception runtime can make, not a call instruction. An
// "except" edge resumes at a label of the same function. A "destructor" edge
// calls an ordinary function. Every other kind runs a funclet on the frame of
// the function: "catch", "unwind", "filter" and "finally".
struct ExceptionEdge {
    std::uint64_t function{}, handler{};
    std::string_view kind;
    std::string_view provider;                   // Metadata format, not the runtime version.
    std::uint64_t metadata{};                    // RVA of the record that names the handler.
    std::optional<std::uint64_t> type{};         // Catch type descriptor. Absent for catch (...).
    std::optional<std::uint64_t> start{}, end{}; // Smallest interval over all protected ranges.
    std::uint64_t ranges{};                      // How many protected ranges that interval holds.
};

struct ExceptionLoss {
    std::uint64_t function{}, metadata{};
    std::string_view reason;
    bool handled{true}; // False if the unwind data cannot tell whether there is a handler.
};

struct ExceptionFlow {
    ControlHints hints;
    std::vector<ExceptionEdge> edges;
    // A function here may have a handler that can resume or write its frame,
    // but its metadata is not in one of the supported formats.
    std::vector<ExceptionLoss> losses;
    std::uint64_t functions{}; // Runtime functions with a language handler.
};

// Reads x64 PE unwind data for the C++ frame handlers (FH3 and FH4) and the
// C scope table. Empty for any other image. A frame that only checks its
// stack cookie has no handlers and is not a loss.
[[nodiscard]] ExceptionFlow pe_exceptions(const IBinaryImage& image,
                                          std::span<const std::uint8_t> bytes);

} // namespace peelf::index
