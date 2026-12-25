#include <peelf/platform/http_client.hpp>

#include <peelf/platform/environment.hpp>
#include <peelf/platform/subprocess.hpp>

#include <algorithm>
#include <charconv>
#include <filesystem>
#include <format>
#include <limits>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace peelf {
namespace {

constexpr std::string_view kHttps = "https://";
constexpr std::string_view kHttp = "http://";
constexpr std::string_view kStatusMarker = "peelf-http-status:";

[[nodiscard]] std::filesystem::path curl_program() {
    if (auto chosen = environment_path("PEELF_CURL"); !chosen.empty()) {
        return chosen;
    }
#ifdef _WIN32
    // By full path, so that a curl.exe in the working folder is never run instead.
    std::wstring folder(MAX_PATH, L'\0');
    const UINT length = ::GetSystemDirectoryW(folder.data(), static_cast<UINT>(folder.size()));
    if (length == 0 || length >= folder.size()) {
        return {};
    }
    folder.resize(length);
    return std::filesystem::path(folder) / "curl.exe";
#else
    return "curl";
#endif
}

[[nodiscard]] std::vector<std::string> curl_arguments(const DownloadRequest& request) {
    const std::string protocols = request.url.starts_with(kHttps) ? "=https" : "=http,https";
    return {
        "-q", // must come first: ignores the user's curl configuration
        "--silent",
        "--show-error",
        "--globoff",
        "--location",
        "--max-redirs",
        "5",
        "--proto",
        protocols,
        "--proto-redir",
        protocols,
        "--connect-timeout",
        "10",
        // debuginfod servers can stay silent while they unpack a package.
        "--speed-limit",
        "1",
        "--speed-time",
        "90",
        "--max-time",
        std::format("{}", request.time_limit.count()),
        "--max-filesize",
        std::format("{}", request.max_bytes),
        "--user-agent",
        "peelf_explorer",
        "--write-out",
        std::format("%{{stderr}}\n{}%{{http_code}}", kStatusMarker),
        "--url",
        request.url,
    };
}

[[nodiscard]] int reported_status(std::string_view diagnostics) {
    const auto marker = diagnostics.rfind(kStatusMarker);
    if (marker == std::string_view::npos) {
        return 0;
    }
    const auto text = diagnostics.substr(marker + kStatusMarker.size());
    int status = 0;
    (void)std::from_chars(text.data(), text.data() + text.size(), status);
    return status;
}

[[nodiscard]] std::string first_line(std::string_view text) {
    return std::string(text.substr(0, text.find_first_of("\r\n")));
}

} // namespace

bool is_download_url(std::string_view url) noexcept {
    const auto scheme = url.starts_with(kHttps)  ? kHttps
                        : url.starts_with(kHttp) ? kHttp
                                                 : std::string_view{};
    if (scheme.empty()) {
        return false;
    }
    const auto host = url.substr(scheme.size(), url.find('/', scheme.size()) - scheme.size());
    return !host.empty() && !host.contains('@') && std::ranges::all_of(url, [](char c) {
        return c > ' ' && c < '\x7f' && c != '"' && c != '\\';
    });
}

DownloadResult CurlDownloader::get(const DownloadRequest& request, std::stop_token stop) const {
    if (!is_download_url(request.url)) {
        return {.problem = "The address must start with https:// or http://"};
    }
    constexpr auto grace = std::chrono::seconds{10};
    constexpr auto max_timeout =
        std::chrono::duration_cast<std::chrono::seconds>(std::chrono::milliseconds::max());
    if (request.time_limit <= std::chrono::seconds::zero() ||
        request.time_limit > max_timeout - grace ||
        request.max_bytes == std::numeric_limits<std::size_t>::max()) {
        return {.problem = "Invalid download limits"};
    }
    SubprocessOptions options;
    options.timeout = request.time_limit + grace;
    options.stop_token = std::move(stop);
    options.search_path = true;
    // One byte more than allowed shows that the file was too large.
    options.max_output_bytes = request.max_bytes + 1u;

    auto run = run_subprocess_bounded(curl_program(), curl_arguments(request), options);
    if (run.cancelled) {
        return {.problem = "Cancelled", .cancelled = true};
    }
    if (!run.launched) {
        return {.problem = "The curl program could not be started: " + run.launch_error};
    }
    DownloadResult result{.status = reported_status(run.stderr_text)};
    if (run.timed_out) {
        result.problem = "The download took too long";
    } else if (run.exit_code != 0) {
        result.problem = first_line(run.stderr_text);
        if (result.problem.empty()) {
            result.problem = std::format("curl stopped with error {}", run.exit_code);
        }
    } else if (run.stdout_text.size() > request.max_bytes) {
        result.problem = std::format("The file is larger than {} MiB", request.max_bytes >> 20u);
    } else {
        result.body = std::move(run.stdout_text);
    }
    return result;
}

} // namespace peelf
