// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include "export.hpp"

#include <peelf/analysis/graphs/class_facts.hpp>
#include <peelf/analysis/graphs/export_requests.hpp>
#include <peelf/analysis/graphs/image_facts.hpp>
#include <peelf/analysis/graphs/transfers.hpp>
#include <peelf/symbols/index/records.hpp>

#include <array>
#include <map>
#include <set>
#include <unordered_map>

namespace peelf::index {

struct StubProbes {
    bool metadata, limited{};
    std::vector<Extent> covered;
    std::set<std::uint64_t> pending;
    // Metadata images only: the rest of a requested jump chain, then requested
    // exports by rank. All of these come before pending.
    std::array<std::set<std::uint64_t>, 3> requested;
    std::map<std::uint64_t, bool> inspected; // whether the address holds a jump stub

    explicit StubProbes(bool bounded) : metadata(bounded) {}
    bool owned(std::uint64_t target) const;
    void offer(std::uint64_t target);
    void request(std::uint64_t target, std::size_t rank) { prioritize(target, rank + 1); }
    // Add the target of the jump stub at the address that next returned last.
    void follow(std::uint64_t target);
    // The next address to inspect. A metadata image has none after the limit.
    std::optional<std::uint64_t> next();

  private:
    bool following_{};
    void prioritize(std::uint64_t target, std::size_t queue);
};

class FactWriter final : public ImageFactSink, public ClassFactSink, public CallRecordSink {
  public:
    FactWriter(ImageWriter& writers, std::string image, Sink& sink, bool metadata,
               const ExportRequests& requests,
               std::function<std::string(std::string, unsigned)> evidence,
               std::function<void()> consume)
        : writers_(writers), image_(std::move(image)), sink_(sink), requests_(requests),
          evidence_(std::move(evidence)), consume_(std::move(consume)), probes_(metadata) {}

    Result<void> root(const ImageRoot&) override;
    Result<void> import(const ImageImport&) override;
    Result<void> dependency(const ImageDependency&) override;
    Result<void> export_forward(const ImageForward&) override;
    Result<void> guard_table(const ImageGuardTable&) override;
    Result<void> guard_target(const ImageGuardTarget&) override;
    Result<void> relocation(const ImageRelocation&) override;
    Result<void> address_use(const ImageAddressUse&) override;
    Result<void> loss(const ImageLoss&) override;
    Result<void> coverage(const ImageCoverage&) override;
    Result<void> on_class(const ClassFact&) override;
    Result<void> on_base(const ClassBaseFact&) override;
    bool check_unlisted_tables() const override { return true; }
    Result<void> on_unlisted_table(const VtableFact&) override;
    Result<void> on_vtable(const VtableFact&) override;
    Result<void> on_slot(const VtableSlotFact&) override;
    Result<void> on_loss(const ClassFactLoss&) override;
    Result<void> on_counts(const ClassFactCounts&) override;
    void pdb_class(const PdbClassLayout&, std::string locator);
    std::optional<std::uint16_t> primary_slots(std::string_view name) const override;
    void function_type(const FunctionType&) override;
    void call_site(const DebugCallSite&) override;
    void compiler_relation(const CompilerRelation&) override;
    void thunk(const DebugThunk&) override;
    void set_abi(X64Abi abi) { abi_ = abi; }
    void procedure(std::uint64_t entry);
    Win64CallBounds call_bounds(const IBinaryImage&, std::span<const std::uint8_t>,
                                std::uint64_t entry, std::uint64_t site,
                                std::optional<std::uint64_t> target) const;
    void code_use(std::uint64_t site, std::uint64_t target, std::string_view kind);
    void protection(const IBinaryImage&, std::span<const std::uint8_t>);
    void load_policy(const IBinaryImage&);
    bool needs_classes() const { return member_calls_; }
    StubProbes& probes() { return probes_; }
    std::span<const Extent> thunk_ranges() const { return thunk_ranges_; }
    std::span<const std::uint64_t> stub_targets() const { return stub_targets_; }
    const std::set<std::uint64_t>& root_targets() const { return root_targets_; }

  private:
    ImageWriter& writers_;
    std::string image_;
    Sink& sink_;
    const ExportRequests& requests_;
    std::function<std::string(std::string, unsigned)> evidence_;
    std::function<void()> consume_;
    StubProbes probes_;
    bool member_calls_{};
    X64Abi abi_{X64Abi::unsupported};
    struct Procedure {
        bool ambiguous{}, registers{};
        std::optional<std::uint32_t> outgoing;
        std::optional<Win64Frame> frame;
    };
    std::unordered_map<std::uint64_t, Procedure> procedures_;
    struct SiteBounds {
        std::optional<std::uint32_t> outgoing;
        bool member_call{};
    };
    std::unordered_map<std::uint64_t, SiteBounds> site_bounds_;
    std::unordered_map<std::uint64_t, std::optional<std::uint64_t>> incremental_;
    std::vector<Extent> thunk_ranges_;
    std::vector<std::uint64_t> stub_targets_;
    std::set<std::uint64_t> root_targets_;
    void stub_target(std::uint64_t target);
    std::map<std::string, std::optional<std::uint16_t>, std::less<>> primary_slots_;

    template <class... Values>
    std::string write(unsigned shard, std::string locator, std::string_view sql, Values... values) {
        consume_();
        auto ev = evidence_(std::move(locator), shard);
        writers_.add(shard, [image = image_, sql, ev, ... args = std::move(values)](Database& db) {
            db.run(sql, image, args..., ev);
        });
        return ev;
    }
    unsigned unit_shard(const std::string& unit) const;
    std::optional<std::string> instance(const std::string& function) const;
    bool signature(const CallSignature&, const std::string& locator, const std::string& unit,
                   const std::string& function, const DebugCallSite* site);
};
} // namespace peelf::index
