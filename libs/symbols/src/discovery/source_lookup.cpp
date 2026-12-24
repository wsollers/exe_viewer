#include <algorithm>
#include <peelf/symbols/discovery/source_lookup.hpp>
namespace peelf {
SourceChoice resolve_source(const RecordedPath& source, std::span<const SourcePrefix> rules,
                            const TargetView& view, std::string_view expected,
                            const std::map<ArtifactId, std::string>& checksums) {
    const auto key = target_key(source.bytes, source.flavor);
    const SourcePrefix* best = nullptr;
    for (const auto& rule : rules) {
        const auto n = rule.from.bytes.size();
        if (rule.from.flavor != source.flavor || !n || (best && best->from.bytes.size() >= n))
            continue;
        if (key.starts_with(target_key(rule.from.bytes, source.flavor)) &&
            (key.size() == n || key[n] == '/' || key[n - 1] == '/'))
            best = &rule;
    }
    std::string path = source.bytes;
    if (best) {
        auto tail = source.bytes.substr(best->from.bytes.size());
        if (source.flavor == PathFlavor::Windows)
            std::ranges::replace(tail, '\\', '/');
        path = best->to + (tail.empty() || tail.starts_with('/') ? "" : "/") + tail;
    } else if (source.flavor != view.flavor)
        return {{{CandidateOutcome::Unmapped}, {}}};
    SourceChoice result{view.lookup(path)};
    if (result.candidate.artifact && !expected.empty()) {
        if (auto it = checksums.find(*result.candidate.artifact);
            it != checksums.end() && !it->second.empty()) {
            if (expected == it->second)
                result.identity = IdentityVerdict::Verified;
            else {
                result.identity = IdentityVerdict::Mismatched;
                result.candidate.outcome = CandidateOutcome::RejectedIdentity;
                result.candidate.artifact.reset();
            }
        }
    }
    return result;
}
} // namespace peelf
