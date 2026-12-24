#include <peelf/runtime/autostart/linux_files.hpp>

#include <algorithm>

namespace peelf::autostart {
namespace {

constexpr std::string_view kBlank = " \t\r";

[[nodiscard]] std::string_view trim(std::string_view text) {
    text.remove_prefix(std::min(text.find_first_not_of(kBlank), text.size()));
    return text.substr(0, text.find_last_not_of(kBlank) + 1);
}

/// Cuts the next line off `text`.
[[nodiscard]] std::string_view next_line(std::string_view& text) {
    const auto end = text.find('\n');
    const auto line = text.substr(0, end);
    text.remove_prefix(end == std::string_view::npos ? text.size() : end + 1);
    return line;
}

/// Cuts the next word off `text`.
[[nodiscard]] std::string_view next_word(std::string_view& text) {
    text = trim(text);
    const auto end = std::min(text.find_first_of(kBlank), text.size());
    const auto word = text.substr(0, end);
    text = trim(text.substr(end));
    return word;
}

} // namespace

std::vector<Setting> parse_settings(std::string_view text) {
    std::vector<Setting> out;
    std::string section;
    std::string pending; // A line that ends with a backslash goes on in the next one.
    while (!text.empty()) {
        const auto line = trim(next_line(text));
        if (line.starts_with('#') || line.starts_with(';')) {
            continue;
        }
        pending += line;
        if (pending.ends_with('\\') && !text.empty()) {
            pending.back() = ' ';
            continue;
        }
        const auto whole = std::exchange(pending, {});
        const auto equals = whole.find('=');
        if (whole.starts_with('[') && whole.ends_with(']')) {
            section = whole.substr(1, whole.size() - 2);
        } else if (equals != std::string::npos) {
            const std::string_view view{whole};
            out.push_back({section, std::string{trim(view.substr(0, equals))},
                           std::string{trim(view.substr(equals + 1))}});
        }
    }
    return out;
}

std::vector<CronJob> parse_crontab(std::string_view text, bool with_account) {
    std::vector<CronJob> out;
    std::string path;
    while (!text.empty()) {
        auto line = trim(next_line(text));
        if (line.empty() || line.starts_with('#')) {
            continue;
        }
        const auto first = line.front();
        const bool schedule = first == '@' || first == '*' || (first >= '0' && first <= '9');
        if (!schedule) {
            const auto equals = line.find('=');
            if (equals != std::string_view::npos && trim(line.substr(0, equals)) == "PATH") {
                auto value = trim(line.substr(equals + 1));
                if (value.size() > 1 && (value.front() == '"' || value.front() == '\'')) {
                    value = value.substr(1, value.size() - 2);
                }
                path = value;
            }
            continue;
        }
        CronJob job{.path = path};
        for (int field = first == '@' ? 4 : 0; field < 5; ++field) {
            job.when += job.when.empty() ? "" : " ";
            job.when += next_word(line);
        }
        if (with_account) {
            job.account = next_word(line);
        }
        job.command = line;
        if (!job.command.empty()) {
            out.push_back(std::move(job));
        }
    }
    return out;
}

std::string expand_unit_text(std::string_view text, std::string_view unit) {
    const auto dot = unit.rfind('.');
    const auto name = unit.substr(0, dot);
    const auto at = name.find('@');
    const auto prefix = name.substr(0, at);
    const auto instance = at == std::string_view::npos ? std::string_view{} : name.substr(at + 1);
    std::string out;
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (text[i] != '%' || i + 1 == text.size()) {
            out += text[i];
            continue;
        }
        switch (text[++i]) {
        case 'i':
            out += instance;
            break;
        case 'I': {
            auto plain = std::string{instance};
            std::ranges::replace(plain, '-', '/');
            out += plain;
            break;
        }
        case 'n':
            out += unit;
            break;
        case 'N':
            out += name;
            break;
        case 'p':
        case 'P':
            out += prefix;
            break;
        case '%':
            out += '%';
            break;
        default:
            out += '%';
            out += text[i];
        }
    }
    return out;
}

} // namespace peelf::autostart
