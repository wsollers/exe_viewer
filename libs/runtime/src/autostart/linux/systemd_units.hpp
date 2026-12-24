#pragma once

#if defined(__linux__)
#include "linux_files.hpp"

#include <peelf/runtime/autostart/linux_files.hpp>

#include <map>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace peelf::autostart {

/// A service that one systemd manager starts by itself.
struct StartedUnit {
    std::string name{};         ///< The service, or the timer that starts it.
    std::string description{};
    bool timer{};
    std::vector<std::string> when{};
    std::string account{};
    std::vector<std::string> commands{};
    std::vector<std::string> files{};  ///< Its unit files and changes to them, the main one first.
};

/// The units of one systemd manager, read from its folders without asking it.
class SystemdUnits {
public:
    /// The first folder that has a unit wins.
    SystemdUnits(const Root& root, const std::vector<std::string>& folders);
    [[nodiscard]] bool knows(const std::string& name) const { return files_.contains(name); }
    [[nodiscard]] bool denied() const noexcept { return denied_; }
    /// Follows everything that the given target pulls in. `at_start` names that moment.
    [[nodiscard]] std::vector<StartedUnit> started(const std::vector<std::string>& targets,
                                                   std::string_view at_start) const;

private:
    struct Unit {
        std::vector<Setting> settings{};
        std::vector<std::string> files{};
    };
    [[nodiscard]] std::string real_name(std::string name) const;
    [[nodiscard]] Unit load(const std::string& name) const;

    const Root& root_;
    std::map<std::string, std::string> files_{};    ///< Path, or empty when masked.
    std::map<std::string, std::string> aliases_{};
    std::map<std::string, std::set<std::string>> wants_{};
    std::map<std::string, std::map<std::string, std::string>> changes_{};
    bool denied_{};
};

}  // namespace peelf::autostart
#endif
