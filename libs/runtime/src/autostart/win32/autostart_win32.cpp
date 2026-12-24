#ifdef _WIN32
#include "../common/native_autostart.hpp"
#include "com_win32.hpp"
#include "registry.hpp"
#include "scheduled_tasks.hpp"
#include "signature_win32.hpp"

#include "../../processes/common/native_observer.hpp"
#include "../../processes/win32/handle_table.hpp"

#include <peelf/runtime/autostart/command_text.hpp>

#include <propsys.h>
#include <shlobj.h>
#include <shobjidl.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <format>
#include <map>
#include <memory>
#include <optional>
#include <ranges>
#include <thread>
#include <utility>

namespace peelf::autostart {
namespace {

using File = AutostartEntry::File;

constexpr std::string_view kCurrent = R"(Software\Microsoft\Windows\CurrentVersion\)";
constexpr std::string_view kNt = R"(Software\Microsoft\Windows NT\CurrentVersion\)";
constexpr std::string_view kControl = R"(SYSTEM\CurrentControlSet\Control\)";
constexpr std::string_view kStartupFolder = R"(\Microsoft\Windows\Start Menu\Programs\Startup)";

[[nodiscard]] std::string join(std::string_view a, std::string_view b) {
    std::string out{a};
    out += b;
    return out;
}

[[nodiscard]] std::string expand(const std::string& text) {
    const auto source = wide(text);
    const DWORD needed = ::ExpandEnvironmentStringsW(source.c_str(), nullptr, 0);
    std::wstring out(needed, L'\0');
    const DWORD size = ::ExpandEnvironmentStringsW(source.c_str(), out.data(), needed);
    if (size == 0 || size > needed) {
        return text;
    }
    out.resize(size - 1);
    return utf8(out);
}

[[nodiscard]] std::string known_folder(const KNOWNFOLDERID& id) {
    PWSTR raw = nullptr;
    const auto status = ::SHGetKnownFolderPath(id, KF_FLAG_DONT_VERIFY, nullptr, &raw);
    const std::unique_ptr<wchar_t, decltype(&::CoTaskMemFree)> owned(raw, &::CoTaskMemFree);
    return SUCCEEDED(status) && raw != nullptr ? utf8(raw) : std::string{};
}

[[nodiscard]] bool is_administrator() {
    HANDLE raw = nullptr;
    if (::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &raw) == FALSE) {
        return false;
    }
    const win32::ScopedHandle token(raw);
    TOKEN_ELEVATION elevation{};
    DWORD size = 0;
    return ::GetTokenInformation(token.h, TokenElevation, &elevation, sizeof(elevation), &size) !=
               FALSE &&
           elevation.TokenIsElevated != 0;
}

struct FolderFile {
    std::string name{};
    std::string path{};
};
struct FolderFiles {
    std::vector<FolderFile> files{};
    bool denied{};
};
[[nodiscard]] FolderFiles list_files(const std::string& folder) {
    FolderFiles out;
    WIN32_FIND_DATAW data{};
    const HANDLE search = ::FindFirstFileW(wide(folder + "\\*").c_str(), &data);
    if (search == INVALID_HANDLE_VALUE) {
        out.denied = ::GetLastError() == ERROR_ACCESS_DENIED;
        return out;
    }
    do {
        if ((data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            const auto name = utf8(data.cFileName);
            out.files.push_back({name, folder + "\\" + name});
        }
    } while (::FindNextFileW(search, &data) != FALSE);
    ::FindClose(search);
    return out;
}

/// The app that a shortcut opens when it leads to a store app and not to a file.
[[nodiscard]] std::string shortcut_app(IShellLinkW* link) {
    constexpr PROPERTYKEY kTarget{
        // System.Link.TargetParsingPath
        {0xb9b4b3fc, 0x2b51, 0x4a42, {0xb5, 0xd8, 0x32, 0x41, 0x46, 0xaf, 0xcf, 0x25}},
        2};
    ComPointer<IPropertyStore> store;
    PROPVARIANT value{};
    if (!store.query(link) || FAILED(store->GetValue(kTarget, &value))) {
        return {};
    }
    const std::unique_ptr<PROPVARIANT, decltype(&::PropVariantClear)> owned(&value,
                                                                            &::PropVariantClear);
    const bool text = value.vt == VT_LPWSTR && value.pwszVal != nullptr;
    auto out = text ? utf8(value.pwszVal) : std::string{};
    return out.contains('!') ? out : std::string{}; // `Package_publisher!App`
}

struct Shortcut {
    std::string command{};
    std::string app{};
};
/// What a shortcut opens. It is only read, so Windows does not go and look for the target.
[[nodiscard]] Shortcut read_shortcut(const std::string& path) {
    ComPointer<IShellLinkW> link;
    ComPointer<IPersistFile> file;
    if (FAILED(::CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER,
                                  __uuidof(IShellLinkW), reinterpret_cast<void**>(link.put()))) ||
        !file.query(link.get()) || FAILED(file->Load(wide(path).c_str(), STGM_READ))) {
        return {};
    }
    std::vector<wchar_t> text(32'768);
    if (FAILED(link->GetPath(text.data(), static_cast<int>(text.size()), nullptr, SLGP_RAWPATH)) ||
        text.front() == L'\0') {
        return {.app = shortcut_app(link.get())};
    }
    auto out = '"' + utf8(text.data()) + '"';
    text.front() = L'\0';
    if (SUCCEEDED(link->GetArguments(text.data(), static_cast<int>(text.size()))) &&
        text.front() != L'\0') {
        out += " " + utf8(text.data());
    }
    return {.command = std::move(out)};
}

struct Account {
    std::string sid{};
    std::string name{};
    std::string profile{};
    bool loaded{}; ///< Its registry is there because it is signed in.
};

class WindowsAutostarts {
  public:
    WindowsAutostarts(Autostarts& out, const AutostartQuery& query, const Limits& limits)
        : out_(out), query_(query), limits_(limits), windows_(expand("%SystemRoot%")) {}

    void run() {
        const ComSession com;
        out_.administrator = is_administrator();
        read_accounts();
        if (query_.wants(AutostartKind::Startup)) {
            read_startup();
        }
        if (query_.wants(AutostartKind::System)) {
            read_system();
        }
        if (query_.wants(AutostartKind::Library)) {
            read_libraries();
        }
        if (query_.wants(AutostartKind::Service) || query_.wants(AutostartKind::Driver)) {
            read_services();
        }
        if (query_.wants(AutostartKind::Task)) {
            read_tasks();
        }
        if (query_.check_trust) {
            check_signatures();
        }
    }

  private:
    static constexpr std::array<REGSAM, 2> kViews{KEY_WOW64_64KEY, KEY_WOW64_32KEY};

    void gap(std::string text) { out_.gaps.push_back(std::move(text)); }
    [[nodiscard]] std::string rights_hint() const {
        return out_.administrator ? "" : " Run as administrator to include them.";
    }

    /// `HKLM\Software\Wow6432Node\...` for the 32-bit view.
    [[nodiscard]] static std::string machine_name(std::string_view path, REGSAM view) {
        constexpr std::string_view kSoftware = R"(Software\)";
        if (view == KEY_WOW64_32KEY && path.starts_with(kSoftware)) {
            return R"(HKLM\Software\Wow6432Node\)" + std::string{path.substr(kSoftware.size())};
        }
        return join(R"(HKLM\)", path);
    }

    // --- Programs ---

    /// The full path when the file is there. Never looks at another machine.
    [[nodiscard]] std::optional<std::string> find_file(std::string_view given) {
        auto name = std::string{given};
        for (const std::string_view prefix : {R"(\??\)", R"(\\?\)"}) {
            if (name.starts_with(prefix)) {
                name.erase(0, prefix.size());
            }
        }
        constexpr std::string_view kRoot = R"(\SystemRoot\)";
        if (name.size() > kRoot.size() &&
            same_text(std::string_view{name}.substr(0, kRoot.size()), kRoot)) {
            name = windows_ + "\\" + name.substr(kRoot.size());
        }
        if (name.empty()) {
            return std::nullopt;
        }
        std::vector<std::string> places;
        if (name.size() > 2 && name[1] == ':') {
            places.push_back(name);
        } else if (name.starts_with('\\') || name.starts_with('/')) {
            return std::nullopt;
        } else {
            // Drivers are named from the Windows folder, everything else as on the search path.
            places = {windows_ + "\\System32\\" + name, windows_ + "\\" + name};
            if (!name.contains('\\')) {
                for (const auto part : search_path_ | std::views::split(';')) {
                    std::string folder{part.begin(), part.end()};
                    if (folder.size() > 2 && folder[1] == ':') {
                        places.push_back(std::move(folder) + "\\" + name);
                    }
                }
            }
        }
        const bool typed =
            name.rfind('.') != std::string::npos && name.rfind('.') > name.find_last_of('\\') + 1;
        for (auto& place : places) {
            if (is_remote(place)) {
                continue;
            }
            if (is_file(place)) {
                return std::move(place);
            }
            if (!typed && is_file(place + ".exe")) {
                return place + ".exe";
            }
        }
        if (!name.contains('\\')) {
            const auto file = typed ? name : name + ".exe";
            const RegistryKey key(HKEY_LOCAL_MACHINE, join(kCurrent, "App Paths\\") + file);
            if (const auto value = key.value("")) {
                auto path = expand(value->text());
                std::erase(path, '"');
                if (path.size() > 2 && path[1] == ':' && !is_remote(path) && is_file(path)) {
                    return path;
                }
            }
        }
        return std::nullopt;
    }

    [[nodiscard]] bool is_file(const std::string& path) {
        const auto attributes = ::GetFileAttributesW(wide(path).c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES) {
            denied_ = denied_ || ::GetLastError() == ERROR_ACCESS_DENIED;
            return false;
        }
        return (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0;
    }

    [[nodiscard]] static bool is_remote(const std::string& path) {
        if (path.starts_with(R"(\\)")) {
            return !path.starts_with(R"(\\?\)") && !path.starts_with(R"(\\.\)");
        }
        return path.size() > 2 && path[1] == ':' &&
               ::GetDriveTypeW(wide(path.substr(0, 2) + "\\").c_str()) == DRIVE_REMOTE;
    }

    void set_program(AutostartEntry& entry, const std::string& command) {
        denied_ = false;
        auto program =
            windows_program(command, [this](std::string_view name) { return find_file(name); });
        entry.launcher = program.launcher;
        // Some entries hold only an argument, such as `/UserInstall`. That is no missing file.
        const bool names_file = !program.path.starts_with('/') &&
                                program.path.find_first_of(".\\") != std::string::npos;
        entry.file = program.found             ? File::Found
                     : is_remote(program.path) ? File::Remote
                     : denied_ || !names_file  ? File::Unknown
                                               : File::Missing;
        entry.program = std::move(program.path);
    }

    /// Texts of an account that is not the current one name its folders, not ours.
    [[nodiscard]] std::string expand_for(std::string text, const Account* account) const {
        if (account != nullptr && !account->profile.empty()) {
            const std::array<std::pair<std::string_view, std::string>, 4> known{{
                {"%userprofile%", account->profile},
                {"%appdata%", account->profile + R"(\AppData\Roaming)"},
                {"%localappdata%", account->profile + R"(\AppData\Local)"},
                {"%username%", account->name.substr(account->name.rfind('\\') + 1)},
            }};
            for (const auto& [name, value] : known) {
                for (std::size_t at = 0; at + name.size() <= text.size(); ++at) {
                    if (same_text(std::string_view{text}.substr(at, name.size()), name)) {
                        text.replace(at, name.size(), value);
                        at += value.size();
                    }
                }
            }
        }
        return expand(text);
    }

    void add(AutostartEntry entry, const Account* account = nullptr) {
        if (account != nullptr) {
            entry.account = account->name;
        }
        if (!entry.command.empty()) {
            set_program(entry, expand_for(entry.command, account));
        }
        out_.rows.push_back(std::move(entry));
    }

    /// A library that is named without its folder or type.
    void add_library(AutostartEntry entry) {
        auto name = expand(entry.command);
        std::erase(name, '"');
        const auto dot = name.rfind('.');
        const auto slash = name.rfind('\\');
        if (dot == std::string::npos || (slash != std::string::npos && dot < slash)) {
            name += ".dll";
        }
        denied_ = false;
        const auto found = find_file(name);
        entry.file = found             ? File::Found
                     : is_remote(name) ? File::Remote
                     : denied_         ? File::Unknown
                                       : File::Missing;
        entry.program = found.value_or(name);
        out_.rows.push_back(std::move(entry));
    }

    // --- Accounts ---

    void read_accounts() {
        const RegistryKey list(HKEY_LOCAL_MACHINE, join(kNt, "ProfileList"));
        std::size_t signed_out = 0;
        for (const auto& sid : list.subkeys()) {
            if (!sid.starts_with("S-1-5-21-") && !sid.starts_with("S-1-12-1-")) {
                continue;
            }
            const RegistryKey key(HKEY_LOCAL_MACHINE, join(kNt, "ProfileList\\") + sid);
            const auto profile = key.value("ProfileImagePath");
            const RegistryKey registry(HKEY_USERS, sid);
            Account account{.sid = sid,
                            .name = sampling::account_name(sid),
                            .profile = profile ? expand(profile->text()) : std::string{},
                            .loaded = static_cast<bool>(registry)};
            signed_out += account.loaded ? 0 : 1;
            accounts_.push_back(std::move(account));
        }
        if (signed_out > 0) {
            gap(std::format("The registry of {} other {} could not be read, because {} not signed "
                            "in or may not be read.",
                            signed_out, signed_out == 1 ? "account" : "accounts",
                            signed_out == 1 ? "it is" : "they are"));
        }
    }

    template <class Use> void each_account(Use use) {
        for (const auto& account : accounts_) {
            if (account.loaded) {
                use(account, account.sid + "\\", "HKU\\" + account.sid + "\\");
            }
        }
    }

    // --- Programs that start when someone signs in ---

    /// The switch in Task Manager and Settings.
    [[nodiscard]] static bool approved(HKEY root, const std::string& prefix, std::string_view list,
                                       const std::string& name) {
        const RegistryKey key(root, prefix + join(kCurrent, R"(Explorer\StartupApproved\)") +
                                        std::string{list});
        const auto value = key.value(name);
        return !value || value->bytes.empty() || (value->bytes.front() & 1U) == 0;
    }

    void add_run_key(HKEY root, const std::string& prefix, std::string_view path, REGSAM view,
                     const std::string& location, const Account* account) {
        const RegistryKey key(root, prefix + std::string{path}, view);
        if (key.denied()) {
            gap(location + " may not be read.");
        }
        const bool once = path.ends_with("RunOnce");
        const bool switched = path == join(kCurrent, "Run");
        for (const auto& value : key.values()) {
            if (value.text().empty()) {
                continue;
            }
            AutostartEntry entry{.kind = AutostartKind::Startup,
                                 .name = value.name.empty() ? "(default)" : value.name,
                                 .when = once ? "next logon" : "logon",
                                 .location = location,
                                 .command = value.text()};
            if (switched) {
                entry.enabled =
                    approved(root, prefix, view == KEY_WOW64_32KEY ? "Run32" : "Run", value.name);
            }
            add(std::move(entry), account);
        }
    }

    void add_startup_folder(const std::string& folder, HKEY root, const std::string& prefix,
                            const Account* account) {
        const auto listing = list_files(folder);
        if (listing.denied) {
            gap(folder + " may not be read." + rights_hint());
        }
        for (const auto& [name, path] : listing.files) {
            if (same_text(name, "desktop.ini")) {
                continue;
            }
            const bool link = name.size() > 4 &&
                              same_text(std::string_view{name}.substr(name.size() - 4), ".lnk");
            auto target = link ? read_shortcut(path) : Shortcut{.command = '"' + path + '"'};
            add({.kind = AutostartKind::Startup,
                 .name = name,
                 .title = target.app.empty() ? std::string{} : "Store app " + target.app,
                 .when = "logon",
                 .enabled = approved(root, prefix, "StartupFolder", name),
                 .location = path,
                 .command = std::move(target.command)},
                account);
        }
    }

    void read_startup() {
        for (const auto view : kViews) {
            for (const std::string_view name : {"Run", "RunOnce"}) {
                const auto path = join(kCurrent, name);
                add_run_key(HKEY_LOCAL_MACHINE, {}, path, view, machine_name(path, view), nullptr);
            }
            read_active_setup(view);
        }
        const auto policy = join(kCurrent, R"(Policies\Explorer\Run)");
        add_run_key(HKEY_LOCAL_MACHINE, {}, policy, KEY_WOW64_64KEY,
                    machine_name(policy, KEY_WOW64_64KEY), nullptr);
        add_startup_folder(known_folder(FOLDERID_CommonStartup), HKEY_LOCAL_MACHINE, {}, nullptr);
        each_account(
            [&](const Account& account, const std::string& prefix, const std::string& shown) {
                for (const std::string_view name : {"Run", "RunOnce", R"(Policies\Explorer\Run)"}) {
                    const auto path = join(kCurrent, name);
                    add_run_key(HKEY_USERS, prefix, path, KEY_WOW64_64KEY, shown + path, &account);
                }
                const auto windows = join(kNt, "Windows");
                const RegistryKey old(HKEY_USERS, prefix + windows);
                for (const std::string name : {"Load", "Run"}) {
                    if (const auto value = old.value(name); value && !value->text().empty()) {
                        add({.kind = AutostartKind::Startup,
                             .name = name,
                             .when = "logon",
                             .location = shown + windows,
                             .command = value->text()},
                            &account);
                    }
                }
                const RegistryKey environment(HKEY_USERS, prefix + "Environment");
                if (const auto value = environment.value("UserInitMprLogonScript")) {
                    add({.kind = AutostartKind::Startup,
                         .name = "Logon script",
                         .when = "logon",
                         .location = shown + "Environment",
                         .command = value->text()},
                        &account);
                }
                read_store_apps(account);
            });
        for (const auto& account : accounts_) {
            if (!account.profile.empty()) {
                add_startup_folder(account.profile + R"(\AppData\Roaming)" +
                                       std::string{kStartupFolder},
                                   HKEY_USERS, account.sid + "\\", &account);
            }
        }
    }

    /// Commands that run once for each account, at its first logon after an installation.
    void read_active_setup(REGSAM view) {
        constexpr std::string_view kPath =
            R"(Software\Microsoft\Active Setup\Installed Components)";
        const RegistryKey list(HKEY_LOCAL_MACHINE, std::string{kPath}, view);
        for (const auto& id : list.subkeys()) {
            const auto path = join(kPath, "\\") + id;
            const RegistryKey key(HKEY_LOCAL_MACHINE, path, view);
            const auto command = key.value("StubPath");
            if (!command || command->text().empty()) {
                continue;
            }
            const auto title = key.value("");
            const auto installed = key.value("IsInstalled");
            const auto name = title ? title->text() : std::string{};
            add({.kind = AutostartKind::Startup,
                 .name = name.empty() ? id : name,
                 .title = "Setup for each account",
                 .when = "first logon",
                 .enabled = !installed || installed->bytes.empty() || installed->bytes[0] != 0,
                 .location = machine_name(path, view),
                 .command = command->text()});
        }
    }

    /// Store apps have no file here, only the package that they belong to.
    void read_store_apps(const Account& account) {
        const auto path = account.sid + R"(_Classes\Local Settings\)" +
                          join(kCurrent, R"(AppModel\SystemAppData)");
        const RegistryKey list(HKEY_USERS, path);
        for (const auto& package : list.subkeys()) {
            const RegistryKey app(HKEY_USERS, path + "\\" + package);
            for (const auto& task : app.subkeys()) {
                const auto location = path + "\\" + package + "\\" + task;
                const RegistryKey key(HKEY_USERS, location);
                const auto state = key.value("State");
                if (!state ||
                    (!key.value("UserEnabledStartupOnce") && !key.value("LastDisabledTime"))) {
                    continue; // Something else that the app keeps here.
                }
                add({.kind = AutostartKind::Startup,
                     .name = task,
                     .title = "Store app " + package,
                     .when = "logon",
                     .enabled = state->number == 2 || state->number == 4,
                     .location = "HKU\\" + location},
                    &account);
            }
        }
    }

    // --- Parts of the system ---

    void add_value(HKEY root, const std::string& prefix, const std::string& path, REGSAM view,
                   const std::string& name, std::string_view when, const std::string& location,
                   const Account* account) {
        const RegistryKey key(root, prefix + path, view);
        const auto value = key.value(name);
        if (!value) {
            return;
        }
        // Some values hold several commands with commas in between.
        const auto text = value->text();
        for (const auto part : text | std::views::split(',')) {
            const std::string command{part.begin(), part.end()};
            if (command.find_first_not_of(' ') != std::string::npos) {
                add({.kind = AutostartKind::System,
                     .name = name,
                     .when = std::string{when},
                     .location = location,
                     .command = command},
                    account);
            }
        }
    }

    void read_system() {
        const auto logon = join(kNt, "Winlogon");
        for (const std::string name : {"Shell", "Userinit", "Taskman"}) {
            add_value(HKEY_LOCAL_MACHINE, {}, logon, KEY_WOW64_64KEY, name, "logon",
                      machine_name(logon, KEY_WOW64_64KEY), nullptr);
        }
        const std::string processor = R"(Software\Microsoft\Command Processor)";
        for (const auto view : kViews) {
            add_value(HKEY_LOCAL_MACHINE, {}, processor, view, "AutoRun", "every command prompt",
                      machine_name(processor, view), nullptr);
        }
        each_account(
            [&](const Account& account, const std::string& prefix, const std::string& shown) {
                add_value(HKEY_USERS, prefix, logon, KEY_WOW64_64KEY, "Shell", "logon",
                          shown + logon, &account);
                add_value(HKEY_USERS, prefix, processor, KEY_WOW64_64KEY, "AutoRun",
                          "every command prompt", shown + processor, &account);
            });

        const auto session = join(kControl, "Session Manager");
        const RegistryKey manager(HKEY_LOCAL_MACHINE, session);
        for (const std::string name : {"BootExecute", "SetupExecute", "Execute"}) {
            for (const auto& command : manager.value(name).value_or(RegistryValue{}).texts) {
                AutostartEntry entry{.kind = AutostartKind::System,
                                     .name = name,
                                     .when = "boot",
                                     .location = join(R"(HKLM\)", session),
                                     .command = command};
                // `autocheck autochk *`: the first word only names the entry.
                constexpr std::string_view kLabel = "autocheck ";
                set_program(entry,
                            command.starts_with(kLabel) ? command.substr(kLabel.size()) : command);
                out_.rows.push_back(std::move(entry));
            }
        }
        for (const auto view : kViews) {
            read_program_hooks(join(kNt, "Image File Execution Options"), view, "Debugger",
                               "instead of ");
            read_program_hooks(join(kNt, "SilentProcessExit"), view, "MonitorProcess",
                               "at the end of ");
        }
    }

    void read_program_hooks(const std::string& path, REGSAM view, const std::string& value_name,
                            std::string_view when) {
        const RegistryKey list(HKEY_LOCAL_MACHINE, path, view);
        for (const auto& program : list.subkeys()) {
            const RegistryKey key(HKEY_LOCAL_MACHINE, path + "\\" + program, view);
            if (const auto value = key.value(value_name); value && !value->text().empty()) {
                add({.kind = AutostartKind::System,
                     .name = program,
                     .title = value_name,
                     .when = join(when, program),
                     .location = machine_name(path + "\\" + program, view),
                     .command = value->text()});
            }
        }
    }

    // --- Libraries ---

    void read_libraries() {
        for (const auto view : kViews) {
            const auto path = join(kNt, "Windows");
            const RegistryKey key(HKEY_LOCAL_MACHINE, path, view);
            const auto enabled = key.value("LoadAppInit_DLLs");
            auto list = key.value("AppInit_DLLs").value_or(RegistryValue{}).text();
            std::ranges::replace(list, ',', ' ');
            for (const auto& name : words_of(list)) {
                add_library({.kind = AutostartKind::Library,
                             .name = "AppInit_DLLs",
                             .when = "every program with a window",
                             .enabled = enabled && enabled->number != 0,
                             .location = machine_name(path, view),
                             .command = name});
            }
        }
        const auto session = join(kControl, R"(Session Manager\AppCertDlls)");
        for (const auto& value : RegistryKey(HKEY_LOCAL_MACHINE, session).values()) {
            if (!value.text().empty()) {
                add_library({.kind = AutostartKind::Library,
                             .name = value.name,
                             .when = "every program that starts another",
                             .location = join(R"(HKLM\)", session),
                             .command = value.text()});
            }
        }
        for (const std::string_view part : {"Lsa", R"(Lsa\OSConfig)"}) {
            const auto path = join(kControl, part);
            const RegistryKey key(HKEY_LOCAL_MACHINE, path);
            for (const std::string name :
                 {"Authentication Packages", "Notification Packages", "Security Packages"}) {
                for (const auto& library : key.value(name).value_or(RegistryValue{}).texts) {
                    if (library != "\"\"") {
                        add_library({.kind = AutostartKind::Library,
                                     .name = name,
                                     .when = "boot",
                                     .account = "SYSTEM",
                                     .location = join(R"(HKLM\)", path),
                                     .command = library});
                    }
                }
            }
        }
        for (const auto& [part, value_name] :
             {std::pair{R"(Print\Monitors)", "Driver"}, {R"(Print\Providers)", "Name"}}) {
            const auto path = join(kControl, part);
            for (const auto& name : RegistryKey(HKEY_LOCAL_MACHINE, path).subkeys()) {
                const RegistryKey key(HKEY_LOCAL_MACHINE, path + "\\" + name);
                if (const auto value = key.value(value_name); value && !value->text().empty()) {
                    add_library({.kind = AutostartKind::Library,
                                 .name = name,
                                 .title = "Part of the print service",
                                 .when = "print service",
                                 .account = "SYSTEM",
                                 .location = join(R"(HKLM\)", path) + "\\" + name,
                                 .command = value->text()});
                }
            }
        }
        const RegistryKey order(HKEY_LOCAL_MACHINE, join(kControl, R"(NetworkProvider\Order)"));
        const auto providers = order.value("ProviderOrder").value_or(RegistryValue{}).text();
        for (const auto part : providers | std::views::split(',')) {
            const std::string name{part.begin(), part.end()};
            const auto path =
                R"(SYSTEM\CurrentControlSet\Services\)" + name + R"(\NetworkProvider)";
            if (const auto value = RegistryKey(HKEY_LOCAL_MACHINE, path).value("ProviderPath");
                value && !value->text().empty()) {
                add_library({.kind = AutostartKind::Library,
                             .name = name,
                             .title = "Network provider",
                             .when = "logon",
                             .location = join(R"(HKLM\)", path),
                             .command = value->text()});
            }
        }
    }

    [[nodiscard]] static std::vector<std::string> words_of(const std::string& text) {
        std::vector<std::string> out;
        for (const auto part : text | std::views::split(' ')) {
            if (!part.empty()) {
                out.emplace_back(part.begin(), part.end());
            }
        }
        return out;
    }

    // --- Services and drivers ---

    /// Read from the registry, because the service manager leaves out what this account may not
    /// ask about, and that is what should not go unseen.
    void read_services() {
        const std::string path = R"(SYSTEM\CurrentControlSet\Services)";
        const RegistryKey list(HKEY_LOCAL_MACHINE, path);
        if (!list) {
            gap("The services could not be read.");
            return;
        }
        const std::unique_ptr<std::remove_pointer_t<SC_HANDLE>, decltype(&::CloseServiceHandle)>
            manager(::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT), &::CloseServiceHandle);
        std::size_t unreadable = 0;
        std::size_t hidden_libraries = 0;
        for (const auto& name : list.subkeys()) {
            const auto own = path + "\\" + name;
            const RegistryKey key(HKEY_LOCAL_MACHINE, own);
            unreadable += key.denied() ? 1 : 0;
            const auto type = key.value("Type");
            const auto start = start_type(key, own);
            if (!type || !start) {
                continue;
            }
            constexpr std::uint32_t kDriver = 0x0f;
            constexpr std::uint32_t kInstance = 0x80; // Copy of a service for one logon.
            const bool driver = (type->number & kDriver) != 0;
            const auto kind = driver ? AutostartKind::Driver : AutostartKind::Service;
            const auto when = start_text(key, own, *start);
            if (!query_.wants(kind) || (type->number & kInstance) != 0 || when.empty()) {
                continue;
            }
            const auto account = key.value("ObjectName");
            auto command = key.value("ImagePath").value_or(RegistryValue{}).text();
            if (command.empty() && driver) {
                command = R"(\SystemRoot\System32\drivers\)" + name + ".sys";
            }
            AutostartEntry entry{.kind = kind,
                                 .name = name,
                                 .title = display_name(manager.get(), key, name),
                                 .when = when,
                                 .account = driver || !account ? std::string{} : account->text(),
                                 .location = join(R"(HKLM\)", own),
                                 .command = std::move(command)};
            const RegistryKey parameters(HKEY_LOCAL_MACHINE, own + R"(\Parameters)");
            hidden_libraries += !driver && parameters.denied() ? 1 : 0;
            auto library = parameters.value("ServiceDll");
            if (!library) {
                library = key.value("ServiceDll");
            }
            if (library && !library->text().empty() && !driver) {
                // The program is a host that many services share.
                auto host = entry.command;
                entry.command = library->text();
                add_library(std::move(entry));
                out_.rows.back().command = std::move(host);
            } else {
                add(std::move(entry));
            }
        }
        if (unreadable > 0) {
            gap(std::format("{} {} may not be read.{}", unreadable,
                            unreadable == 1 ? "service" : "services", rights_hint()));
        }
        if (hidden_libraries > 0) {
            gap(std::format("The settings of {} {} may not be read, so only the program and not a "
                            "library in it is shown.",
                            hidden_libraries, hidden_libraries == 1 ? "service" : "services"));
        }
    }

    /// Windows switches a driver that this computer does not need to manual start with an override
    /// and leaves `Start` as it was.
    [[nodiscard]] static std::optional<std::uint32_t> start_type(const RegistryKey& key,
                                                                 const std::string& path) {
        const auto start = key.value("Start");
        if (!start) {
            return std::nullopt;
        }
        const RegistryKey changed(HKEY_LOCAL_MACHINE, path + R"(\StartOverride)");
        return changed.value("0").value_or(*start).number;
    }

    [[nodiscard]] static std::string display_name(SC_HANDLE manager, const RegistryKey& key,
                                                  const std::string& name) {
        std::array<wchar_t, 512> text{};
        auto size = static_cast<DWORD>(text.size());
        if (manager != nullptr &&
            ::GetServiceDisplayNameW(manager, wide(name).c_str(), text.data(), &size) != FALSE) {
            return utf8(text.data());
        }
        const auto stored = key.value("DisplayName").value_or(RegistryValue{}).text();
        return stored.starts_with('@') ? std::string{} : stored;
    }

    /// Empty for a service that does not start by itself.
    [[nodiscard]] static std::string start_text(const RegistryKey& key, const std::string& path,
                                                std::uint32_t start) {
        switch (start) {
        case SERVICE_BOOT_START:
            return "boot, before Windows";
        case SERVICE_SYSTEM_START:
            return "boot, with Windows";
        case SERVICE_AUTO_START: {
            const auto delayed = key.value("DelayedAutostart");
            return delayed && delayed->number != 0 ? "boot, delayed" : "boot";
        }
        case SERVICE_DEMAND_START:
            break;
        default:
            return {};
        }
        std::string out;
        const RegistryKey list(HKEY_LOCAL_MACHINE, path + R"(\TriggerInfo)");
        for (const auto& index : list.subkeys()) {
            const RegistryKey trigger(HKEY_LOCAL_MACHINE, path + R"(\TriggerInfo\)" + index);
            const auto type = trigger.value("Type");
            const auto action = trigger.value("Action");
            if (!type || !action || action->number != 1) { // 1 starts it, 2 stops it.
                continue;
            }
            const auto text = trigger_text(type->number);
            if (!out.contains(text)) {
                out += (out.empty() ? "" : ", ") + std::string{text};
            }
        }
        return out;
    }

    [[nodiscard]] static std::string_view trigger_text(std::uint32_t type) {
        switch (type) {
        case 1:
            return "device arrival";
        case 2:
            return "network address";
        case 3:
            return "domain change";
        case 4:
            return "firewall port";
        case 5:
            return "policy change";
        case 6:
            return "request";
        case 7:
            return "system state";
        default:
            return "event";
        }
    }

    // --- Scheduled tasks ---

    void read_tasks() {
        auto tasks = read_scheduled_tasks(limits_);
        if (!tasks.available) {
            gap("The scheduled tasks could not be read.");
            return;
        }
        if (tasks.unreadable > 0) {
            gap(std::format("{} scheduled {} may not be read.{}", tasks.unreadable,
                            tasks.unreadable == 1 ? "task" : "tasks", rights_hint()));
        } else if (!out_.administrator) {
            gap("Windows leaves out scheduled tasks that this account may not see. Run as "
                "administrator to include them.");
        }
        for (auto& [entry, class_id] : tasks.actions) {
            if (entry.account.starts_with("S-1-")) {
                entry.account = sampling::account_name(entry.account);
            }
            if (class_id.empty()) {
                add(std::move(entry));
                continue;
            }
            for (const std::string_view server : {"InprocServer32", "LocalServer32"}) {
                const auto path = R"(Software\Classes\CLSID\)" + class_id + "\\";
                const auto found =
                    RegistryKey(HKEY_LOCAL_MACHINE, path + std::string{server}).value("");
                if (found && !found->text().empty()) {
                    set_program(entry, expand(found->text()));
                    break;
                }
            }
            out_.rows.push_back(std::move(entry));
        }
    }

    // --- Signatures ---

    void check_signatures() {
        std::map<std::string, FileSignature> files;
        for (const auto& entry : out_.rows) {
            if (entry.file == File::Found) {
                files.try_emplace(entry.program);
            }
        }
        std::vector<std::pair<const std::string, FileSignature>*> work;
        for (auto& file : files) {
            work.push_back(&file);
        }
        // Most of the time goes into hashing files, so a few of them side by side.
        std::atomic<std::size_t> next{0};
        {
            std::vector<std::jthread> workers;
            const auto count = std::clamp(std::thread::hardware_concurrency() / 2, 1U, 4U);
            for (unsigned i = 0; i < count; ++i) {
                workers.emplace_back([&] {
                    for (auto at = next++; at < work.size() && !limits_.over(); at = next++) {
                        work[at]->second = check_signature(work[at]->first);
                    }
                });
            }
        }
        for (auto& entry : out_.rows) {
            if (const auto found = files.find(entry.program); found != files.end()) {
                entry.trust = found->second.trust;
                entry.publisher = found->second.publisher;
                // A shell of the system that runs a stranger's script is not the system.
                entry.from_system = found->second.from_microsoft && !entry.launcher;
            }
        }
    }

    Autostarts& out_;
    const AutostartQuery& query_;
    const Limits& limits_;
    std::string windows_;
    std::string search_path_{expand("%PATH%")};
    std::vector<Account> accounts_{};
    bool denied_{};
};

} // namespace

void collect_native(Autostarts& out, const AutostartQuery& query, const Limits& limits) {
    WindowsAutostarts(out, query, limits).run();
}

} // namespace peelf::autostart
#endif
