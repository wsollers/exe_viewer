#pragma once

#include <peelf/runtime/contracts/autostart.hpp>

#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace peelf::autostart {

struct Setting {
    std::string section{};
    std::string key{};
    std::string value{};
};
/// Reads the format that systemd units and desktop entries share.
[[nodiscard]] std::vector<Setting> parse_settings(std::string_view text);

struct CronJob {
    std::string when{};
    std::string account{};
    std::string command{};
    std::string path{};  ///< PATH as set above the line.
};
/// Reads a crontab. System-wide ones name an account in every line.
[[nodiscard]] std::vector<CronJob> parse_crontab(std::string_view text, bool with_account);

/// Fills in the instance and name of a systemd unit, as in `getty@tty1.service`.
[[nodiscard]] std::string expand_unit_text(std::string_view text, std::string_view unit);

#if defined(__linux__)
/// Reads the Linux system below `root`. Links are only followed inside it.
[[nodiscard]] Autostarts collect_linux(const std::filesystem::path& root,
                                       const AutostartQuery& query, std::stop_token stop);
#endif

}  // namespace peelf::autostart
