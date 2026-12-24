#pragma once
#include <peelf/foundation/target_view.hpp>
#include <peelf/images/common/image_identity.hpp>
#include <stop_token>
namespace peelf {
struct ArtifactFacts {
    ArtifactId id;
    ImageIdentity identity;
    std::shared_ptr<const IBinaryImage> image;
    std::uint64_t length{};
};
class IArtifactProbe {
  public:
    virtual ~IArtifactProbe() = default;
    [[nodiscard]] virtual Result<ArtifactFacts> probe(const ArtifactId&, const BinaryOpenOptions&,
                                                      std::stop_token) = 0;
};
struct CandidateTrace {
    std::string step;
    RecordedPath path;
    CandidateOutcome outcome;
    std::optional<ArtifactId> artifact{};
    std::vector<IdentityEvidence> evidence{};
};
struct ObservedModule {
    RecordedPath recorded_path;
    ImageIdentity identity;
    std::uint64_t load_base{};
    std::uint64_t mapped_size{};
    std::string capture_id{};
};
enum class ResolutionStatus : std::uint8_t { Resolved, NotFound, Ambiguous, Mismatched, Unproven };
struct Resolution {
    ResolutionStatus status{ResolutionStatus::NotFound};
    std::optional<ArtifactFacts> selected{};
    std::vector<CandidateTrace> candidates{};
};
[[nodiscard]] Result<Resolution> resolve_observed(const ObservedModule&, const TargetView&,
                                                  IArtifactProbe&,
                                                  std::span<const std::string> alternatives = {},
                                                  std::stop_token stop = {});
enum class LoaderProfile : std::uint8_t { None, Glibc };
struct DependencyPlan {
    std::uint32_t max_depth{8};
    std::string root_path{};
    std::vector<std::string> search_roots{}, ld_library_paths{};
    std::string system_folder{};
    std::map<std::string, std::string> api_sets{};
    LoaderProfile loader{LoaderProfile::None};
    std::vector<ObservedModule> observed{};
};
} // namespace peelf
