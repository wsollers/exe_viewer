#if defined(__linux__)
#include "../common/native_autostart.hpp"
#include "linux_files.hpp"
#include "linux_packages.hpp"
#include "systemd_units.hpp"

#include <peelf/runtime/autostart/command_text.hpp>
#include <peelf/runtime/autostart/linux_files.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <format>
#include <map>
#include <ranges>
#include <set>
#include <unistd.h>
#include <utility>

namespace peelf::autostart {
namespace fs = std::filesystem;
namespace {

constexpr std::string_view kSearchPath =
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

struct Account {
    std::string name{};
    std::string home{};
};

void replace_all(std::string& text, std::string_view from, std::string_view to) {
    for (auto at = text.find(from); at != std::string::npos; at = text.find(from, at + to.size())) {
        text.replace(at, from.size(), to);
    }
}

/// An entry together with the files that define it. All of them must come from a package before
/// the entry counts as part of the system.
struct Found {
    AutostartEntry entry{};
    std::vector<std::string> files{};
    bool own_text{}; ///< The command is in a file that people edit, whoever installed it.
};

class LinuxAutostarts {
  public:
    LinuxAutostarts(const fs::path& root, const AutostartQuery& query, const Limits& limits)
        : root_(root), query_(query), limits_(limits), debian_(exists("/etc/debian_version")) {}

    Autostarts run() {
        read_accounts();
        read_systemd();
        read_start_scripts();
        read_cron();
        read_desktop();
        read_modules();
        read_preload();
        if (denied_homes_ > 0) {
            gap(std::format("{} home {} could not be read.", denied_homes_,
                            denied_homes_ == 1 ? "folder" : "folders"));
        }
        if (remote_homes_ > 0) {
            gap(std::format("{} home {} on another machine {} left out.", remote_homes_,
                            remote_homes_ == 1 ? "folder" : "folders",
                            remote_homes_ == 1 ? "was" : "were"));
        }
        if (query_.check_trust) {
            check_packages();
        }
        for (auto& found : found_) {
            out_.rows.push_back(std::move(found.entry));
        }
        return std::move(out_);
    }

  private:
    void gap(std::string text) { out_.gaps.push_back(std::move(text)); }
    [[nodiscard]] bool exists(std::string_view path) const { return !root_.resolve(path).empty(); }

    /// A file of the system, with a gap when it is there but may not be read.
    [[nodiscard]] std::optional<std::string> text_of(const std::string& path) {
        const auto resolved = root_.resolve(path);
        auto text = read_text(root_.real(resolved.empty() ? path : resolved));
        if (text) {
            return *std::move(text);
        }
        if (text.error() == std::errc::permission_denied) {
            gap(path + " may not be read.");
        }
        return std::nullopt;
    }

    [[nodiscard]] std::vector<std::string> list(const std::string& folder) {
        const auto resolved = root_.resolve(folder);
        if (resolved.empty()) {
            return {};
        }
        const auto listing = list_folder(root_.real(resolved));
        if (listing.denied) {
            gap(folder + " may not be read.");
        }
        std::vector<std::string> out;
        for (const auto& path : listing.paths) {
            out.push_back(folder + "/" + path.filename().string());
        }
        return out;
    }

    [[nodiscard]] bool is_program(const std::string& path) const {
        std::error_code error;
        const auto status = fs::status(root_.real(path), error);
        return !path.empty() && !error && status.type() == fs::file_type::regular &&
               (status.permissions() & (fs::perms::owner_exec | fs::perms::group_exec |
                                        fs::perms::others_exec)) != fs::perms::none;
    }

    [[nodiscard]] std::optional<std::string> find_program(std::string_view name,
                                                          std::string_view search) const {
        if (name.empty()) {
            return std::nullopt;
        }
        if (name.contains('/')) {
            return name.starts_with('/') && is_program(root_.resolve(name))
                       ? std::optional{std::string{name}}
                       : std::nullopt;
        }
        for (const auto part : search | std::views::split(':')) {
            auto path = std::string{part.begin(), part.end()} + "/" + std::string{name};
            if (is_program(root_.resolve(path))) {
                return path;
            }
        }
        return std::nullopt;
    }

    void add(AutostartEntry entry, std::vector<std::string> files, bool shell,
             std::string_view search = kSearchPath, bool own_text = false) {
        if (!entry.command.empty()) {
            auto program = linux_program(entry.command, shell, [&](std::string_view name) {
                return find_program(name, search.empty() ? kSearchPath : search);
            });
            entry.launcher = program.launcher;
            entry.file = program.found                   ? AutostartEntry::File::Found
                         : program.path.starts_with('/') ? AutostartEntry::File::Missing
                                                         : AutostartEntry::File::Unknown;
            entry.program = std::move(program.path);
        }
        found_.push_back({std::move(entry), std::move(files), own_text});
    }

    void read_accounts() {
        const auto text = read_text(root_.real("/etc/passwd"));
        if (!text) {
            gap("The list of accounts could not be read.");
            return;
        }
        // Looking into a home folder on a server that does not answer would block.
        std::vector<std::string> remote;
        if (const auto mounts = read_text(root_.real("/proc/self/mounts"))) {
            constexpr auto kRemote = std::to_array<std::string_view>(
                {"9p", "afs", "autofs", "ceph", "cifs", "ncpfs", "nfs", "nfs4", "smb3", "smbfs"});
            for (const auto part : *mounts | std::views::split('\n')) {
                const auto words = split_words(std::string_view{part.begin(), part.end()});
                if (words.size() > 2 && words[1] != "/" &&
                    (std::ranges::contains(kRemote, words[2]) || words[2].starts_with("fuse."))) {
                    remote.push_back(words[1]);
                }
            }
        }
        std::set<std::string> seen;
        for (const auto part : *text | std::views::split('\n')) {
            std::vector<std::string> fields;
            for (const auto field : part | std::views::split(':')) {
                fields.emplace_back(field.begin(), field.end());
            }
            if (fields.size() < 7) {
                continue;
            }
            Account account{.name = fields[0], .home = fields[5]};
            if (account.home.size() < 2 || !account.home.starts_with('/') ||
                !seen.insert(account.home).second) {
                continue;
            }
            if (std::ranges::any_of(remote, [&](const std::string& mount) {
                    return account.home == mount || account.home.starts_with(mount + "/");
                })) {
                ++remote_homes_;
                continue;
            }
            std::error_code error;
            static_cast<void>(fs::directory_iterator{root_.real(account.home + "/.config"), error});
            if (error == std::errc::permission_denied) {
                ++denied_homes_;
                continue;
            }
            accounts_.push_back(std::move(account));
        }
    }

    void add_units(const std::vector<StartedUnit>& units, std::string_view owner,
                   std::string_view home) {
        for (const auto& unit : units) {
            const auto kind = unit.timer ? AutostartKind::Task : AutostartKind::Service;
            if (!query_.wants(kind)) {
                continue;
            }
            std::string when;
            for (const auto& moment : unit.when) {
                when += (when.empty() ? "" : ", ") + moment;
            }
            for (auto command : unit.commands) {
                if (!home.empty()) {
                    replace_all(command, "%h", home);
                    replace_all(command, "%u", owner);
                }
                add({.kind = kind,
                     .name = unit.name,
                     .title = unit.description,
                     .when = when,
                     .account = unit.account.empty() ? std::string{owner} : unit.account,
                     .location = unit.files.front(),
                     .command = command},
                    unit.files, false);
            }
        }
    }

    void read_systemd() {
        if (!query_.wants(AutostartKind::Service) && !query_.wants(AutostartKind::Task)) {
            return;
        }
        const SystemdUnits system(root_,
                                  {"/run/systemd/generator.early", "/etc/systemd/system",
                                   "/run/systemd/system", "/run/systemd/generator",
                                   "/usr/local/lib/systemd/system", "/usr/lib/systemd/system",
                                   "/lib/systemd/system", "/run/systemd/generator.late"});
        const auto system_units = system.started({"default.target"}, "boot");
        for (const auto& unit : system_units) {
            units_.insert(unit.name);
        }
        add_units(system_units, "root", "/root");
        if (system.denied()) {
            gap("Some systemd folders may not be read.");
        }

        const std::vector<std::string> shared{"/etc/systemd/user",
                                              "/run/systemd/user",
                                              "/usr/local/lib/systemd/user",
                                              "/usr/lib/systemd/user",
                                              "/usr/local/share/systemd/user",
                                              "/usr/share/systemd/user"};
        const std::vector<std::string> targets{"default.target", "graphical-session.target"};
        const auto for_all = SystemdUnits(root_, shared).started(targets, "logon");
        add_units(for_all, {}, {});
        for (const auto& account : accounts_) {
            const auto own = account.home + "/.config/systemd/user";
            const auto data = account.home + "/.local/share/systemd/user";
            if (!exists(own) && !exists(data)) {
                continue;
            }
            auto folders = shared;
            folders.insert(folders.begin(), own);
            folders.push_back(data);
            auto units = SystemdUnits(root_, folders).started(targets, "logon");
            std::erase_if(units, [&](const StartedUnit& unit) {
                return std::ranges::any_of(for_all, [&](const StartedUnit& other) {
                    return other.name == unit.name && other.when == unit.when &&
                           other.commands == unit.commands;
                });
            });
            add_units(units, account.name, account.home);
        }
    }

    void read_start_scripts() {
        if (!query_.wants(AutostartKind::Service)) {
            return;
        }
        std::set<std::string> seen;
        for (const char level : {'2', '3', '4', '5', 'S'}) {
            for (const auto& link : list(std::format("/etc/rc{}.d", level))) {
                auto name = fs::path{link}.filename().string();
                if (name.size() < 4 || name.front() != 'S') {
                    continue;
                }
                name.erase(0, 3);
                // systemd runs a script only when no unit has its name.
                const auto unit = name + ".service";
                if (units_.contains(unit) || exists("/etc/systemd/system/" + unit) ||
                    exists("/usr/lib/systemd/system/" + unit) ||
                    exists("/lib/systemd/system/" + unit) || !seen.insert(name).second) {
                    continue;
                }
                const auto script = root_.resolve(link);
                add({.kind = AutostartKind::Service,
                     .name = name,
                     .title = "Start script",
                     .when = "boot",
                     .account = "root",
                     .location = link,
                     .command = (script.empty() ? link : script) + " start"},
                    {}, false);
            }
        }
        for (const std::string path : {"/etc/rc.local", "/etc/rc.d/rc.local"}) {
            const auto script = root_.resolve(path);
            const bool listed = std::ranges::any_of(found_, [&](const Found& found) {
                return root_.resolve(found.entry.program) == script;
            });
            if (!script.empty() && is_program(script) && !listed) {
                add({.kind = AutostartKind::Service,
                     .name = "rc.local",
                     .title = "Start script of the administrator",
                     .when = "boot",
                     .account = "root",
                     .location = path,
                     .command = script},
                    {}, false, kSearchPath, true);
            }
        }
    }

    void add_crontab(const std::string& path, std::string_view account) {
        const auto text = text_of(path);
        if (!text) {
            return;
        }
        for (auto& job : parse_crontab(*text, account.empty())) {
            // Files of the system carry the name of the job. In the others only the command does.
            const auto words = split_words(job.command);
            const bool named = path.starts_with("/etc/cron.d/") || words.empty();
            add({.kind = AutostartKind::Task,
                 .name = fs::path{named ? path : words.front()}.filename().string(),
                 .when = "cron " + job.when,
                 .account = account.empty() ? job.account : std::string{account},
                 .location = path,
                 .command = job.command},
                {path}, true, job.path, path == "/etc/crontab" || !account.empty());
        }
    }

    void read_cron() {
        if (!query_.wants(AutostartKind::Task)) {
            return;
        }
        // Debian passes over every name with a dot, such as one that an update left behind.
        const auto runs = [this](const std::string& path) {
            const auto name = fs::path{path}.filename().string();
            return !name.starts_with('.') && !name.ends_with('~') &&
                   (!debian_ || !name.contains('.'));
        };
        add_crontab("/etc/crontab", {});
        for (const auto& path : list("/etc/cron.d")) {
            if (runs(path)) {
                add_crontab(path, {});
            }
        }
        for (const std::string folder : {"/var/spool/cron/crontabs", "/var/spool/cron"}) {
            for (const auto& path : list(folder)) {
                std::error_code error;
                if (fs::is_regular_file(root_.real(path), error)) {
                    add_crontab(path, fs::path{path}.filename().string());
                }
            }
        }
        for (const std::string when : {"hourly", "daily", "weekly", "monthly", "yearly"}) {
            for (const auto& path : list("/etc/cron." + when)) {
                const auto script = root_.resolve(path);
                if (runs(path) && !script.empty() && is_program(script)) {
                    add({.kind = AutostartKind::Task,
                         .name = fs::path{path}.filename().string(),
                         .when = when,
                         .account = "root",
                         .location = path,
                         .command = path},
                        {path}, false);
                }
            }
        }
    }

    void read_desktop() {
        if (!query_.wants(AutostartKind::Startup)) {
            return;
        }
        std::map<std::string, std::string> commands; // Of the shared entries.
        const auto read = [&](const std::string& folder, const std::string& account) {
            for (const auto& path : list(folder)) {
                if (!path.ends_with(".desktop")) {
                    continue;
                }
                const auto text = text_of(path);
                if (!text) {
                    continue;
                }
                const auto file = fs::path{path}.filename().string();
                AutostartEntry entry{.kind = AutostartKind::Startup,
                                     .name = fs::path{path}.stem().string(),
                                     .when = "logon",
                                     .account = account,
                                     .location = path};
                for (const auto& [section, key, value] : parse_settings(*text)) {
                    if (section != "Desktop Entry") {
                        continue;
                    }
                    if (key == "Name") {
                        entry.title = value;
                    } else if (key == "Exec") {
                        entry.command = value;
                    } else if (key == "OnlyShowIn") {
                        entry.when = "logon to " + value.substr(0, value.find_last_not_of(';') + 1);
                    } else if ((key == "Hidden" && value == "true") ||
                               (key == "X-GNOME-Autostart-enabled" && value == "false")) {
                        entry.enabled = false;
                    }
                }
                if (account.empty()) {
                    commands[file] = entry.command;
                } else if (entry.command.empty()) {
                    // An account switches a shared entry off with a file of the same name.
                    entry.command = commands[file];
                }
                if (!entry.command.empty()) {
                    add(std::move(entry), {path}, false);
                }
            }
        };
        read("/etc/xdg/autostart", {});
        for (const auto& account : accounts_) {
            read(account.home + "/.config/autostart", account.name);
        }
    }

    void read_modules() {
        if (!query_.wants(AutostartKind::Driver)) {
            return;
        }
        const auto plain = [](std::string name) {
            std::ranges::replace(name, '-', '_');
            return name;
        };
        std::map<std::string, std::string> files;
        auto release = read_text(root_.real("/proc/sys/kernel/osrelease")).value_or("");
        release.resize(std::min(release.find('\n'), release.size()));
        const auto folder = "/lib/modules/" + release + "/";
        bool indexed = false;
        if (const auto text = read_text(root_.real(root_.resolve(folder + "modules.dep")),
                                        std::size_t{64} << 20u);
            text && !release.empty()) {
            indexed = true;
            for (const auto part : *text | std::views::split('\n')) {
                const std::string_view line{part.begin(), part.end()};
                const auto path = line.substr(0, line.find(':'));
                const auto file = path.substr(path.rfind('/') + 1);
                files.emplace(plain(std::string{file.substr(0, file.find(".ko"))}), path);
            }
        }
        std::map<std::string, std::string> lists; // Name to path. The first folder wins.
        for (const std::string from :
             {"/etc/modules-load.d", "/run/modules-load.d", "/usr/local/lib/modules-load.d",
              "/usr/lib/modules-load.d"}) {
            for (const auto& path : list(from)) {
                if (path.ends_with(".conf")) {
                    lists.try_emplace(fs::path{path}.filename().string(), path);
                }
            }
        }
        if (root_.resolve("/etc/modules-load.d/modules.conf") != root_.resolve("/etc/modules") ||
            !exists("/etc/modules")) {
            lists.try_emplace("/etc/modules", "/etc/modules");
        }
        for (const auto& [ignored, path] : lists) {
            const auto text = exists(path) ? text_of(path) : std::nullopt;
            if (!text) {
                continue;
            }
            for (const auto part : *text | std::views::split('\n')) {
                const auto words = split_words(std::string_view{part.begin(), part.end()});
                if (words.empty() || words[0].starts_with('#') || words[0].starts_with(';')) {
                    continue;
                }
                Found found{.entry = {.kind = AutostartKind::Driver,
                                      .name = words[0],
                                      .title = "Kernel module",
                                      .when = "boot",
                                      .location = path},
                            .files = {path},
                            .own_text = path == "/etc/modules"};
                if (const auto file = files.find(plain(words[0])); file != files.end()) {
                    found.entry.program = folder + file->second;
                    found.entry.file = !exists(found.entry.program) ? AutostartEntry::File::Missing
                                                                    : AutostartEntry::File::Found;
                } else if (indexed) {
                    found.entry.title = "Kernel module, built in or not installed";
                }
                found_.push_back(std::move(found));
            }
        }
    }

    void read_preload() {
        if (!query_.wants(AutostartKind::Library) || !exists("/etc/ld.so.preload")) {
            return;
        }
        auto text = text_of("/etc/ld.so.preload").value_or("");
        std::ranges::replace(text, ':', ' ');
        for (const auto& path : split_words(text)) {
            const auto file = root_.resolve(path);
            found_.push_back({.entry = {.kind = AutostartKind::Library,
                                        .name = fs::path{path}.filename().string(),
                                        .title = "Loaded into every program",
                                        .when = "every program",
                                        .location = "/etc/ld.so.preload",
                                        .command = path,
                                        .program = path,
                                        .file = file.empty() ? AutostartEntry::File::Missing
                                                             : AutostartEntry::File::Found},
                              .files = {"/etc/ld.so.preload"}});
        }
    }

    void check_packages() {
        std::vector<std::string> paths;
        for (const auto& found : found_) {
            if (found.entry.file == AutostartEntry::File::Found) {
                // A link says nothing about the file that it leads to.
                paths.push_back(root_.resolve(found.entry.program));
            }
            paths.insert(paths.end(), found.files.begin(), found.files.end());
        }
        const PackageOwners packages(root_.folder(), paths, limits_);
        if (!packages.available()) {
            if (!limits_.over()) {
                gap("Which package owns a file is only known for dpkg, pacman and apk.");
            }
            return;
        }
        for (auto& found : found_) {
            auto& entry = found.entry;
            if (entry.file != AutostartEntry::File::Found) {
                continue;
            }
            entry.publisher = packages.owner(root_.resolve(entry.program));
            entry.trust =
                entry.publisher.empty() ? ProgramTrust::Unpackaged : ProgramTrust::Packaged;
            entry.from_system = !entry.publisher.empty() && !found.own_text &&
                                std::ranges::none_of(found.files, [&](const std::string& path) {
                                    return packages.owner(path).empty();
                                });
        }
    }

    Root root_;
    const AutostartQuery& query_;
    const Limits& limits_;
    bool debian_;
    Autostarts out_{};
    std::vector<Found> found_{};
    std::vector<Account> accounts_{};
    std::set<std::string> units_{};
    std::size_t denied_homes_{};
    std::size_t remote_homes_{};
};

} // namespace

Autostarts collect_linux(const fs::path& root, const AutostartQuery& query, std::stop_token stop) {
    const Limits limits{.stop = std::move(stop),
                        .deadline = std::chrono::steady_clock::now() + query.time_limit};
    return LinuxAutostarts(root, query, limits).run();
}

void collect_native(Autostarts& out, const AutostartQuery& query, const Limits& limits) {
    out = LinuxAutostarts("/", query, limits).run();
    out.administrator = ::geteuid() == 0;
}

} // namespace peelf::autostart
#endif
