#pragma once

#include <chrono>
#include <cstddef>
#include <stop_token>
#include <string>
#include <string_view>

namespace peelf {

struct DownloadRequest {
    std::string url{};
    std::size_t max_bytes = 0;
    std::chrono::seconds time_limit{600};
};

struct DownloadResult {
    /// HTTP status of the final answer. Zero when no server answered.
    int status = 0;
    std::string body{};
    /// Why there is no usable answer. Empty after any complete answer, including "not found".
    std::string problem{};
    bool cancelled = false;
};

class IDownloader {
  public:
    virtual ~IDownloader() = default;
    [[nodiscard]] virtual DownloadResult get(const DownloadRequest& request,
                                             std::stop_token stop) const = 0;
};

/// True for an `https://` or `http://` address without spaces, control characters or credentials.
[[nodiscard]] bool is_download_url(std::string_view url) noexcept;

/// Downloads with the `curl` program, which Windows 10 and later and nearly every Linux system
/// include. It brings the system's certificates and proxy settings with it. An `https` address
/// never falls back to `http`, also not through a redirect.
/// `PEELF_CURL` names another copy of the program.
class CurlDownloader final : public IDownloader {
  public:
    [[nodiscard]] DownloadResult get(const DownloadRequest& request,
                                     std::stop_token stop) const override;
};

} // namespace peelf
