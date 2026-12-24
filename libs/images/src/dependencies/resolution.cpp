#include <algorithm>
#include <peelf/images/dependencies/resolution.hpp>
#include <set>
namespace peelf {
Result<Resolution> resolve_observed(const ObservedModule& module, const TargetView& view,
                                    IArtifactProbe& probe,
                                    std::span<const std::string> alternatives,
                                    std::stop_token stop) {
    using O = CandidateOutcome;
    if (module.recorded_path.flavor != view.flavor)
        return make_error("Wrong target path flavor");
    if (stop.stop_requested())
        return make_error("Resolution cancelled");
    const auto& path = module.recorded_path.bytes;
    const auto name = target_leaf(target_key(path, view.flavor));
    if (name.empty())
        return make_error("Missing recorded module name");
    std::set<std::string> others;
    auto add = [&](const std::string& candidate) {
        if (candidate != path && target_leaf(target_key(candidate, view.flavor)) == name)
            others.insert(candidate);
    };
    for (const auto& p : alternatives)
        add(p);
    for (const auto& [p, item] : view.manifest)
        if (item.artifact)
            add(view.flavor == PathFlavor::Windows ? "c:" + p : p);
    if (others.size() > 4096)
        return make_error("Too many observed module candidates");
    Resolution result;
    std::set<ArtifactId> seen;
    bool ambiguous = false;
    bool exhausted = false;
    BinaryOpenOptions options;
    if (module.identity.architecture != Architecture::Unknown &&
        module.identity.format == Format::MachO)
        options.preferred_architecture = module.identity.architecture;
    auto visit = [&](const std::string& p) {
        auto found = view.lookup(p);
        auto& trace = result.candidates.emplace_back(p == path ? "recorded" : "same name",
                                                     RecordedPath{view.flavor, p}, found.outcome,
                                                     found.artifact);
        if (found.outcome == O::Ambiguous)
            ambiguous = true;
        if (found.outcome == O::Limit)
            exhausted = true;
        if (!found.artifact)
            return;
        if (!seen.insert(*found.artifact).second) {
            trace.outcome = O::Duplicate;
            return;
        }
        auto facts = probe.probe(*found.artifact, options, stop);
        if (!facts || facts->id != *found.artifact) {
            trace.outcome = O::Unreadable;
            return;
        }
        auto comparison = compare_image_identity(facts->identity, module.identity);
        trace.evidence = std::move(comparison.evidence);
        if (!comparison.verified()) {
            trace.outcome = comparison.mismatched() ? O::RejectedIdentity : O::Unproven;
            if (!result.selected &&
                (comparison.mismatched() || result.status == ResolutionStatus::NotFound))
                result.status = comparison.mismatched() ? ResolutionStatus::Mismatched
                                                        : ResolutionStatus::Unproven;
            return;
        }
        if (result.selected) {
            if (facts->identity.file_sha256.empty() ||
                result.selected->identity.file_sha256 != facts->identity.file_sha256) {
                trace.outcome = O::Ambiguous;
                ambiguous = true;
            } else
                trace.outcome = O::Duplicate;
        } else {
            result.selected = std::move(*facts);
            result.status = ResolutionStatus::Resolved;
        }
    };
    visit(path);
    for (const auto& p : others) {
        if (stop.stop_requested())
            return make_error("Resolution cancelled");
        visit(p);
    }
    if (stop.stop_requested())
        return make_error("Resolution cancelled");
    if (exhausted)
        return make_error("Module lookup budget exhausted");
    if (ambiguous) {
        result.status = ResolutionStatus::Ambiguous;
        result.selected.reset();
        for (auto& trace : result.candidates)
            if (trace.outcome == O::Selected)
                trace.outcome = O::Ambiguous;
    }
    return result;
}
} // namespace peelf
