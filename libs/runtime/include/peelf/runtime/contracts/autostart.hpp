#pragma once

#include <peelf/foundation/error.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <stop_token>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace peelf {

enum class AutostartKind : std::uint8_t {
    Startup,  ///< Starts when someone signs in, from the registry or a startup folder.
    Service,
    Driver,   ///< Driver or kernel module.
    Task,     ///< Scheduled task, timer or cron job.
    Library,  ///< Loaded into programs or services that start.
    System,   ///< Part of signing in or booting, or put in front of another program.
};
inline constexpr std::size_t kAutostartKinds = 6;
[[nodiscard]] std::string_view to_string(AutostartKind kind) noexcept;
[[nodiscard]] constexpr std::uint32_t autostart_mask(
    std::initializer_list<AutostartKind> kinds) noexcept {
    std::uint32_t mask = 0;
    for (const auto kind : kinds) { mask |= 1u << std::to_underlying(kind); }
    return mask;
}
inline constexpr std::uint32_t kAllAutostarts = (1u << kAutostartKinds) - 1u;

/// Where a program file comes from, as far as this system can prove it.
enum class ProgramTrust : std::uint8_t {
    NotChecked,
    Signed,      ///< Valid signature of a trusted publisher.
    Untrusted,   ///< The signature fits the file, but its publisher is not trusted or expired.
    Invalid,     ///< The file was changed after signing, or its signature is damaged.
    Unsigned,
    Packaged,    ///< Linux: an installed package owns the file. Its content is not compared.
    Unpackaged,
};
[[nodiscard]] std::string_view to_string(ProgramTrust trust) noexcept;

struct AutostartEntry {
    enum class File : std::uint8_t {
        Unknown,  ///< The entry does not say which file runs, or it may not be looked at.
        Found,
        Missing,
        Remote,   ///< On another machine. It is never contacted.
    };
    AutostartKind kind{AutostartKind::Startup};
    std::string name{};
    std::string title{};     ///< Longer name or description.
    std::string when{};      ///< "boot", "logon", "daily 03:00".
    bool enabled{true};
    std::string account{};   ///< Runs as, or belongs to. Empty for whoever signs in.
    std::string location{};  ///< Registry key, file or task folder that holds the entry.
    std::string command{};   ///< As written.
    std::string program{};   ///< The file that runs, for a service host its library.
    File file{File::Unknown};
    bool launcher{};         ///< The program only runs what the command names, as a shell does.
    ProgramTrust trust{ProgramTrust::NotChecked};
    std::string publisher{}; ///< Name in the certificate, or the package.
    bool from_system{};      ///< Proven to come with the system: Microsoft, or a package.
    bool operator==(const AutostartEntry&) const = default;
};

struct AutostartQuery {
    std::uint32_t kinds{kAllAutostarts};
    std::string text{};       ///< Part of any text of an entry. Letter case is ignored.
    bool third_party{};       ///< Leave out what is proven to come with the system.
    bool check_trust{true};
    std::size_t max_rows{10'000};
    std::chrono::milliseconds time_limit{std::chrono::minutes{2}};

    [[nodiscard]] bool wants(AutostartKind kind) const noexcept {
        return (kinds & autostart_mask({kind})) != 0;
    }
    bool operator==(const AutostartQuery&) const = default;
};
[[nodiscard]] Result<void> validate_autostart(const AutostartQuery& query);
/// Whether an entry belongs to the answer. Views use it to narrow a list they already have.
[[nodiscard]] bool matches(const AutostartEntry& entry, const AutostartQuery& query);

struct Autostarts {
    std::vector<AutostartEntry> rows{};
    std::vector<std::string> gaps{};  ///< Sentences that say what could not be read.
    bool administrator{};
    bool rows_capped{};
    bool timed_out{};

    [[nodiscard]] bool complete() const noexcept {
        return gaps.empty() && !rows_capped && !timed_out;
    }
};

/// Reads what this machine starts by itself. Never changes, runs or downloads anything.
[[nodiscard]] Result<Autostarts> collect_autostarts(const AutostartQuery& query,
                                                    std::stop_token stop);

}  // namespace peelf
