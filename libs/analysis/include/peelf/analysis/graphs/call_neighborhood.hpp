// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <peelf/analysis/functions/function_index.hpp>
#include <peelf/analysis/references/reference_index.hpp>
#include <peelf/runtime/internals/handlers.hpp>
#include <peelf/symbols/discovery/debug_symbols.hpp>

namespace viewer {

enum class CallEvidence { Direct, Indirect, PointerSlot, Unresolved, Stack, Handler };
[[nodiscard]] std::string_view call_evidence_name(CallEvidence evidence) noexcept;

struct CallNode {
    std::uint64_t address{};
    std::string label;
    std::string origin;
    std::string source;
    bool on_stack{};
    bool handler{};
};

struct CallLink {
    std::uint64_t from{};
    std::optional<std::uint64_t> to{};
    std::optional<std::uint64_t> site{}; // Only decoded instructions have a call site.
    std::optional<std::uint64_t> target{}; // Exact destination or slot, before grouping by function.
    CallEvidence evidence{};
    bool incoming{};
    unsigned depth{};
    bool cycle{};
    std::string detail;
};

struct CallNeighborhood {
    std::uint64_t center{};
    std::map<std::uint64_t, CallNode> nodes;
    std::vector<CallLink> links;
    bool truncated{};
    bool incomplete_scan{};
    bool cancelled{};
};

struct CallInputs {
    std::span<const FunctionEntry> functions; // FunctionIndex order, ascending VA
    const ReferenceIndex& references;
    const SymbolIndex* symbols{};
    std::span<const SourceLineMapping> lines{}; // ascending VA
    std::span<const peelf::HandlerEntry> handlers{};
    std::span<const std::uint64_t> stack{}; // innermost PC first, then return PCs
};

struct CallLimits {
    unsigned depth{2};
    std::size_t nodes{128};
    std::size_t links{512};
    std::size_t fanout{32};
};

// The result owns all values. Query on the index owner thread between scan chunks.
[[nodiscard]] CallNeighborhood call_neighborhood(const CallInputs&, std::uint64_t address,
                                                  CallLimits = {}, std::stop_token = {});

} // namespace viewer
