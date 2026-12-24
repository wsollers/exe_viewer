#include "native_autostart.hpp"

#include <algorithm>
#include <tuple>

namespace peelf {
namespace {

[[nodiscard]] char lower(char letter) noexcept {
    return letter >= 'A' && letter <= 'Z' ? static_cast<char>(letter - 'A' + 'a') : letter;
}

[[nodiscard]] bool contains(std::string_view text, std::string_view part) {
    return !std::ranges::search(text, part, {}, lower, lower).empty();
}

} // namespace

std::string_view to_string(AutostartKind kind) noexcept {
    switch (kind) {
    case AutostartKind::Startup:
        return "startup";
    case AutostartKind::Service:
        return "service";
    case AutostartKind::Driver:
        return "driver";
    case AutostartKind::Task:
        return "task";
    case AutostartKind::Library:
        return "library";
    case AutostartKind::System:
        return "system";
    }
    return "unknown";
}

std::string_view to_string(ProgramTrust trust) noexcept {
    switch (trust) {
    case ProgramTrust::NotChecked:
        return "not checked";
    case ProgramTrust::Signed:
        return "signed";
    case ProgramTrust::Untrusted:
        return "untrusted";
    case ProgramTrust::Invalid:
        return "invalid";
    case ProgramTrust::Unsigned:
        return "unsigned";
    case ProgramTrust::Packaged:
        return "package";
    case ProgramTrust::Unpackaged:
        return "no package";
    }
    return "unknown";
}

Result<void> validate_autostart(const AutostartQuery& query) {
    if ((query.kinds & kAllAutostarts) == 0 || (query.kinds & ~kAllAutostarts) != 0) {
        return make_error("Choose at least one kind of entry");
    }
    if (query.max_rows == 0 || query.max_rows > 10'000) {
        return make_error("The limit must be from 1 to 10000 rows");
    }
    if (query.time_limit <= std::chrono::milliseconds{0}) {
        return make_error("The time limit must be longer than zero");
    }
    if (query.third_party && !query.check_trust) {
        return make_error("Leaving out system entries needs the signature check");
    }
    return {};
}

bool matches(const AutostartEntry& entry, const AutostartQuery& query) {
    if (!query.wants(entry.kind) || (query.third_party && entry.from_system)) {
        return false;
    }
    return query.text.empty() ||
           std::ranges::any_of(
               std::initializer_list<std::string_view>{
                   entry.name, entry.title, entry.when, entry.account, entry.location,
                   entry.command, entry.program, entry.publisher, to_string(entry.trust)},
               [&](std::string_view text) { return contains(text, query.text); });
}

Result<Autostarts> collect_autostarts(const AutostartQuery& query, std::stop_token stop) {
    if (const auto valid = validate_autostart(query); !valid) {
        return std::unexpected(valid.error());
    }
    const autostart::Limits limits{.stop = stop,
                                   .deadline = std::chrono::steady_clock::now() + query.time_limit};
    Autostarts out;
    autostart::collect_native(out, query, limits);
    if (stop.stop_requested()) {
        return make_error("process.cancelled");
    }
    out.timed_out = out.timed_out || limits.late();
    std::erase_if(out.rows, [&](const auto& entry) { return !matches(entry, query); });
    std::ranges::stable_sort(out.rows, {}, [](const AutostartEntry& entry) {
        return std::tie(entry.kind, entry.location, entry.name);
    });
    if (out.rows.size() > query.max_rows) {
        out.rows.resize(query.max_rows);
        out.rows_capped = true;
    }
    return out;
}

#if !defined(_WIN32) && !defined(__linux__)
void autostart::collect_native(Autostarts& out, const AutostartQuery&, const Limits&) {
    out.gaps.emplace_back("This system is not supported.");
}
#endif

} // namespace peelf
