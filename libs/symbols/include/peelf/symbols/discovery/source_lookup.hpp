#pragma once
#include <peelf/foundation/target_view.hpp>
#include <peelf/images/common/image_identity.hpp>
namespace peelf {
struct SourcePrefix {
    RecordedPath from;
    std::string to;
};
struct SourceChoice {
    TargetLookup candidate;
    IdentityVerdict identity{IdentityVerdict::Unproven};
};
// Checksums include the algorithm prefix. They are supplied by the debug record
// and the source catalog respectively. These mappings never enter the loader.
[[nodiscard]] SourceChoice resolve_source(const RecordedPath&, std::span<const SourcePrefix>,
                                          const TargetView&,
                                          std::string_view expected_checksum = {},
                                          const std::map<ArtifactId, std::string>& checksums = {});
} // namespace peelf
