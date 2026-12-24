#include <peelf/runtime/autostart/command_text.hpp>

#include <algorithm>
#include <array>
#include <utility>

namespace peelf::autostart {
namespace {

constexpr std::string_view kBlank = " \t\r\n";

[[nodiscard]] std::string lower(std::string_view text) {
    std::string out{text};
    std::ranges::transform(out, out.begin(), [](char c) {
        return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
    });
    return out;
}

[[nodiscard]] std::string_view trim_left(std::string_view text) {
    return text.substr(std::min(text.find_first_not_of(kBlank), text.size()));
}

/// Without the switches in front, such as `/s` or `-n`.
[[nodiscard]] std::string_view skip_switches(std::string_view text) {
    while (text.starts_with('/') || text.starts_with('-')) {
        text = trim_left(text.substr(std::min(text.find_first_of(kBlank), text.size())));
    }
    return text;
}

[[nodiscard]] std::string base_name(std::string_view path) {
    const auto slash = path.find_last_of("/\\");
    return lower(slash == std::string_view::npos ? path : path.substr(slash + 1));
}

/// Programs that run whatever their arguments say, so their own origin proves little.
[[nodiscard]] bool runs_others(std::string_view path) {
    constexpr auto kNames = std::to_array<std::string_view>(
        {"ash",  "bash",    "busybox", "cmd",      "conhost",     "cscript",  "csh",
         "dash", "dllhost", "env",     "fish",     "flock",       "forfiles", "ionice",
         "java", "javaw",   "ksh",     "lua",      "msbuild",     "mshta",    "msiexec",
         "nice", "node",    "nohup",   "pcalua",   "perl",        "php",      "powershell",
         "pwsh", "python",  "pythonw", "regsvr32", "ruby",        "rundll32", "run-parts",
         "sh",   "su",      "sudo",    "svchost",  "systemd-run", "tcsh",     "wscript",
         "wsl",  "xargs",   "zsh"});
    auto name = base_name(path);
    if (name.ends_with(".exe")) {
        name.resize(name.size() - 4);
    }
    if (std::ranges::contains(kNames, name)) {
        return true;
    }
    name.resize(name.find_last_not_of(".0123456789") + 1); // `python3.12` is `python`.
    return std::ranges::contains(kNames, name);
}

struct Head {
    std::string program{};
    std::string_view rest{};
    bool found{};
};

[[nodiscard]] Head windows_head(std::string_view command, const FindFile& find) {
    command = trim_left(command);
    if (command.starts_with('"')) {
        const auto end = command.find('"', 1);
        const auto name = command.substr(1, end == std::string_view::npos ? end : end - 1);
        const auto rest =
            end == std::string_view::npos ? std::string_view{} : command.substr(end + 1);
        auto path = find(name);
        const bool found = path.has_value();
        return {found ? *std::move(path) : std::string{name}, rest, found};
    }
    for (auto end = command.find_first_of(" \t");; end = command.find_first_of(" \t", end + 1)) {
        const auto name = command.substr(0, end);
        if (auto path = find(name)) {
            return {*std::move(path),
                    end == std::string_view::npos ? std::string_view{} : command.substr(end), true};
        }
        if (end == std::string_view::npos) {
            break;
        }
    }
    // Nothing exists. A name such as `C:\Program Files\x.exe /start` still ends at its type.
    const auto text = lower(command);
    auto end = command.find_first_of(" \t");
    for (const std::string_view type : {".exe", ".sys", ".dll", ".com", ".bat", ".cmd", ".scr"}) {
        const auto at = text.find(type);
        const auto after = at == std::string::npos ? at : at + type.size();
        if (after != std::string::npos && (after == text.size() || kBlank.contains(text[after]))) {
            end = after;
            break;
        }
    }
    return {std::string{command.substr(0, end)},
            end >= command.size() ? std::string_view{} : command.substr(end), false};
}

} // namespace

std::vector<std::string> split_words(std::string_view text) {
    std::vector<std::string> out;
    std::string word;
    bool started = false;
    char quote = '\0';
    for (std::size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        if (c == '\\' && quote != '\'' && i + 1 < text.size()) {
            word += text[++i];
            started = true;
        } else if (quote != '\0') {
            c == quote ? static_cast<void>(quote = '\0') : word.push_back(c);
        } else if (c == '"' || c == '\'') {
            quote = c;
            started = true;
        } else if (kBlank.contains(c)) {
            if (std::exchange(started, false)) {
                out.push_back(std::exchange(word, {}));
            }
        } else {
            word += c;
            started = true;
        }
    }
    if (started) {
        out.push_back(std::move(word));
    }
    return out;
}

ProgramOfCommand windows_program(std::string_view command, const FindFile& find) {
    auto head = windows_head(command, find);
    ProgramOfCommand out{.path = std::move(head.program), .found = head.found};
    const auto name = base_name(out.path);
    const auto rest = trim_left(head.rest);
    out.launcher = !rest.empty() && runs_others(name);
    if (name == "rundll32.exe" || name == "rundll32") {
        // `rundll32 "C:\a b\x.dll",Entry` and `rundll32 x.dll,Entry argument`
        const auto target = skip_switches(rest);
        const bool quoted = target.starts_with('"');
        const auto library =
            quoted ? target.substr(1, target.find('"', 1) - 1) : target.substr(0, target.find(','));
        if (auto path = library.empty() ? std::nullopt : find(library)) {
            return {.path = *std::move(path), .found = true};
        }
    } else if (name == "regsvr32.exe" || name == "regsvr32") {
        // The library is the last argument. `/i:address` can run a script from anywhere.
        const auto text = lower(rest);
        const auto library = skip_switches(rest);
        if (!text.contains("/i:") && !text.contains("-i:") && !library.empty()) {
            auto dll = windows_head(library, find);
            if (dll.found) {
                return {.path = std::move(dll.program), .found = true};
            }
        }
    }
    return out;
}

ProgramOfCommand linux_program(std::string_view command, bool shell, const FindFile& find) {
    auto words = split_words(command);
    const auto assigned = [](const std::string& word) {
        const auto equals = word.find('=');
        return equals != std::string::npos && equals > 0 && word.find('/') > equals;
    };
    if (shell) {
        words.erase(words.begin(), std::ranges::find_if_not(words, assigned));
    }
    if (words.empty()) {
        return {};
    }
    constexpr auto kInside = std::to_array<std::string_view>(
        {"!", ".", "[", "[[", "case", "cd", "command", "eval", "exec", "export", "for", "if", "set",
         "source", "test", "umask", "until", "while", "{"});
    const bool by_shell = shell && (std::ranges::contains(kInside, words.front()) ||
                                    words.front().find_first_of("(`$") != std::string::npos);
    if (by_shell) {
        return {.path = find("/bin/sh").value_or("/bin/sh"), .found = true, .launcher = true};
    }
    auto path = find(words.front());
    ProgramOfCommand out{.path = path.value_or(words.front()), .found = path.has_value()};
    out.launcher = (words.size() > 1 && runs_others(out.path)) ||
                   (shell && command.find_first_of("|&;<>`$(") != std::string_view::npos);
    return out;
}

} // namespace peelf::autostart
