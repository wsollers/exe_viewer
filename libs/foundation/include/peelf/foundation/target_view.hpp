#pragma once
#include <map>
#include <optional>
#include <peelf/foundation/artifact_id.hpp>
#include <peelf/foundation/recorded_path.hpp>
#include <vector>
namespace peelf {
enum class CandidateOutcome : std::uint8_t {
    Selected,
    Duplicate,
    Ambiguous,
    RejectedArchitecture,
    RejectedIdentity,
    Unproven,
    Absent,
    Unmapped,
    NeedsBase,
    OutsideRoot,
    LinkCycle,
    Unreadable,
    VirtualContract,
    Directory,
    Link,
    Limit
};
[[nodiscard]] std::string_view to_string(CandidateOutcome outcome) noexcept;
struct TargetEntry {
    CandidateOutcome outcome{CandidateOutcome::Absent};
    std::optional<ArtifactId> artifact{};
    std::string link{};
};
struct TargetLookup : TargetEntry {
    std::string path{};
};
[[nodiscard]] std::string target_key(std::string_view name, PathFlavor flavor);
[[nodiscard]] std::string target_folder(std::string_view path);
[[nodiscard]] std::string target_leaf(std::string_view path);
class ITargetDirectory {
  public:
    virtual ~ITargetDirectory() = default;
    // Keys are normalized target names. The implementation owns enumeration and containment.
    [[nodiscard]] virtual TargetEntry entry(std::string_view key) const = 0;
};
struct TargetView {
    PathFlavor flavor{PathFlavor::Posix};
    const ITargetDirectory* directory{};
    std::map<std::string, std::string> drives{}; // drive or share -> absolute virtual prefix
    std::string cwd{};
    std::map<std::string, TargetEntry> manifest{};
    void add(std::string_view path, TargetEntry entry);
    [[nodiscard]] TargetLookup lookup(std::string_view recorded) const;
};
} // namespace peelf
