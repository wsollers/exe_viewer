#if defined(__linux__)
#include "systemd_units.hpp"

#include <peelf/runtime/autostart/command_text.hpp>

#include <algorithm>
#include <array>
#include <deque>
#include <ranges>
#include <utility>

namespace peelf::autostart {
namespace fs = std::filesystem;
namespace {

[[nodiscard]] bool is_unit(std::string_view name) {
    constexpr auto kTypes = std::to_array<std::string_view>(
        {".service", ".timer", ".socket", ".path", ".target", ".mount", ".automount", ".swap",
         ".slice", ".scope", ".device"});
    return std::ranges::any_of(kTypes, [&](auto type) { return name.ends_with(type); });
}

/// `getty@.service` for `getty@tty1.service`, otherwise empty.
[[nodiscard]] std::string template_of(const std::string& name) {
    const auto at = name.find('@');
    const auto dot = name.rfind('.');
    if (at == std::string::npos || dot == std::string::npos || dot <= at + 1) {
        return {};
    }
    return name.substr(0, at + 1) + name.substr(dot);
}

[[nodiscard]] std::string with_type(const std::string& name, std::string_view type) {
    return name.substr(0, name.rfind('.')) + std::string{type};
}

/// The last value wins.
[[nodiscard]] std::string value_of(const std::vector<Setting>& settings, std::string_view section,
                                   std::string_view key) {
    std::string out;
    for (const auto& setting : settings) {
        if (setting.section == section && setting.key == key) {
            out = setting.value;
        }
    }
    return out;
}

/// All values. An empty one drops those before it.
[[nodiscard]] std::vector<std::string> values_of(const std::vector<Setting>& settings,
                                                 std::string_view section, std::string_view key) {
    std::vector<std::string> out;
    for (const auto& setting : settings) {
        if (setting.section == section && setting.key == key) {
            if (setting.value.empty()) {
                out.clear();
            } else {
                out.push_back(setting.value);
            }
        }
    }
    return out;
}

[[nodiscard]] std::string timer_text(const std::vector<Setting>& settings) {
    constexpr auto kKinds = std::to_array<std::pair<std::string_view, std::string_view>>({
        {"OnCalendar", ""},
        {"OnBootSec", " after boot"},
        {"OnStartupSec", " after start"},
        {"OnActiveSec", " after the timer starts"},
        {"OnUnitActiveSec", " after the last start"},
        {"OnUnitInactiveSec", " after the last end"},
    });
    std::string out;
    for (const auto& [key, suffix] : kKinds) {
        for (const auto& value : values_of(settings, "Timer", key)) {
            out += (out.empty() ? "" : ", ") + value + std::string{suffix};
        }
    }
    return out.empty() ? "timer" : out;
}

[[nodiscard]] std::string path_text(const std::vector<Setting>& settings) {
    for (const std::string_view key :
         {"PathExists", "PathExistsGlob", "PathChanged", "PathModified", "DirectoryNotEmpty"}) {
        if (const auto values = values_of(settings, "Path", key); !values.empty()) {
            return "change of " + values.front();
        }
    }
    return "change of a file";
}

} // namespace

SystemdUnits::SystemdUnits(const Root& root, const std::vector<std::string>& folders)
    : root_(root) {
    for (const auto& folder : folders) {
        const auto listing = list_folder(root.real(folder));
        denied_ = denied_ || listing.denied;
        for (const auto& path : listing.paths) {
            const auto name = path.filename().string();
            const auto inside = root.inside(path);
            std::error_code ignored;
            for (const std::string_view suffix : {".wants", ".requires", ".upholds"}) {
                if (name.ends_with(suffix)) {
                    auto& wanted = wants_[name.substr(0, name.size() - suffix.size())];
                    for (const auto& link : list_folder(path).paths) {
                        wanted.insert(link.filename().string());
                    }
                }
            }
            if (name.ends_with(".d")) {
                for (const auto& change : list_folder(path).paths) {
                    if (change.extension() == ".conf") {
                        changes_[name.substr(0, name.size() - 2)].try_emplace(
                            change.filename().string(), root.inside(change));
                    }
                }
                continue;
            }
            if (!is_unit(name) || files_.contains(name) || aliases_.contains(name) ||
                fs::is_directory(path, ignored)) {
                continue;
            }
            if (fs::is_symlink(path, ignored)) {
                const auto target = fs::read_symlink(path, ignored);
                if (target == "/dev/null") {
                    files_[name] = {};
                    continue;
                }
                const auto other = target.filename().string();
                if (other != name && is_unit(other)) {
                    aliases_[name] = other;
                    continue;
                }
            }
            files_[name] = inside;
        }
    }
}

std::string SystemdUnits::real_name(std::string name) const {
    for (int step = 0; step < 8; ++step) {
        const auto alias = aliases_.find(name);
        if (alias == aliases_.end()) {
            break;
        }
        // `autovt@.service` stands for `getty@.service`.
        name = alias->second;
    }
    return name;
}

SystemdUnits::Unit SystemdUnits::load(const std::string& name) const {
    Unit out;
    const auto base = template_of(name);
    auto file = files_.find(name);
    if (file == files_.end() && !base.empty()) {
        file = files_.find(real_name(base));
    }
    if (file == files_.end() || file->second.empty()) {
        return out;
    }
    const auto add = [&](const std::string& path) {
        const auto resolved = root_.resolve(path);
        const auto text = read_text(root_.real(resolved.empty() ? path : resolved));
        if (!text) {
            return false;
        }
        for (auto& setting : parse_settings(*text)) {
            setting.value = expand_unit_text(setting.value, name);
            out.settings.push_back(std::move(setting));
        }
        out.files.push_back(path);
        return true;
    };
    if (!add(file->second)) {
        return out;
    }
    std::map<std::string, std::string> changes;
    for (const auto& unit : {name, base}) {
        if (const auto found = changes_.find(unit); found != changes_.end()) {
            changes.insert(found->second.begin(), found->second.end());
        }
    }
    for (const auto& [ignored, path] : changes) {
        static_cast<void>(add(path));
    }
    return out;
}

std::vector<StartedUnit> SystemdUnits::started(const std::vector<std::string>& targets,
                                               std::string_view at_start) const {
    struct Step {
        std::string name;
        std::string when;
        std::string timer; ///< The timer that starts it.
    };
    std::deque<Step> steps;
    std::set<std::string> seen;
    std::vector<StartedUnit> out;
    const auto follow = [&] {
        while (!steps.empty()) {
            const auto step = std::move(steps.front());
            steps.pop_front();
            const auto name = real_name(step.name);
            const auto known = std::ranges::find_if(out, [&](const StartedUnit& unit) {
                return unit.name == (step.timer.empty() ? name : step.timer);
            });
            if (known != out.end() && !std::ranges::contains(known->when, step.when)) {
                known->when.push_back(step.when);
            }
            if (!seen.insert(step.timer + "\n" + name).second) {
                continue;
            }
            const auto unit = load(name);
            for (const std::string_view key : {"Wants", "Requires", "BindsTo", "Upholds"}) {
                for (const auto& value : values_of(unit.settings, "Unit", key)) {
                    for (auto& other : split_words(value)) {
                        steps.push_back({std::move(other), step.when, {}});
                    }
                }
            }
            for (const auto& owner : {name, template_of(name), step.name}) {
                if (const auto wanted = wants_.find(owner); wanted != wants_.end()) {
                    for (const auto& other : wanted->second) {
                        steps.push_back({other, step.when, {}});
                    }
                }
            }
            if (unit.files.empty()) {
                continue;
            }
            const auto target = [&](std::string_view section, std::string_view key) {
                const auto given = value_of(unit.settings, section, key);
                return given.empty() ? with_type(name, ".service") : given;
            };
            if (name.ends_with(".timer")) {
                steps.push_back({target("Timer", "Unit"), timer_text(unit.settings), name});
            } else if (name.ends_with(".path")) {
                steps.push_back({target("Path", "Unit"), path_text(unit.settings), {}});
            } else if (name.ends_with(".socket")) {
                const auto accept = value_of(unit.settings, "Socket", "Accept");
                const bool each =
                    accept == "yes" || accept == "true" || accept == "on" || accept == "1";
                steps.push_back({each ? with_type(name, "@.service") : target("Socket", "Service"),
                                 "connection",
                                 {}});
            } else if (name.ends_with(".service")) {
                StartedUnit row{.name = step.timer.empty() ? name : step.timer,
                                .description = value_of(unit.settings, "Unit", "Description"),
                                .timer = !step.timer.empty(),
                                .when = {step.when},
                                .account = value_of(unit.settings, "Service", "User"),
                                .commands = values_of(unit.settings, "Service", "ExecStart"),
                                .files = unit.files};
                if (row.timer) {
                    if (const auto file = files_.find(step.timer); file != files_.end()) {
                        row.files.insert(row.files.begin(), file->second);
                    }
                }
                for (auto& command : row.commands) {
                    command.erase(0, std::min(command.find_first_not_of("@-:+!|"), command.size()));
                }
                if (!row.commands.empty()) {
                    out.push_back(std::move(row));
                }
            }
        }
    };
    for (const auto& name : targets) {
        steps.push_back({name, std::string{at_start}, {}});
    }
    follow();
    // Units that belong to another moment, such as going to sleep.
    for (const auto& [owner, wanted] : wants_) {
        if (owner.starts_with("initrd")) {
            continue; // Only in the start image, never in the running system.
        }
        for (const auto& name : wanted) {
            if (!seen.contains("\n" + real_name(name))) {
                steps.push_back({name, "with " + owner, {}});
            }
        }
        follow();
    }
    return out;
}

} // namespace peelf::autostart
#endif
