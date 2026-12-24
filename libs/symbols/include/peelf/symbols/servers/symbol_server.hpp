#pragma once

#include <peelf/foundation/error.hpp>
#include <peelf/images/common/image_identity.hpp>
#include <peelf/platform/http_client.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
#include <vector>

namespace peelf {

enum class SymbolServerKind : std::uint8_t {
    Microsoft,  ///< PDB files, found by name, GUID and age.
    Debuginfod, ///< ELF debug files, found by build ID.
};

struct SymbolServer {
    SymbolServerKind kind = SymbolServerKind::Microsoft;
    std::string url{};

    bool operator==(const SymbolServer&) const = default;
};

struct SymbolServerSettings {
    /// Folders the user named. Searched first, and nothing is written there.
    std::vector<std::filesystem::path> folders{};
    std::vector<SymbolServer> servers{};
    std::filesystem::path cache{};
    std::chrono::seconds time_limit{600};
    std::size_t max_file_bytes = 512u * 1024u * 1024u;
};

/// Microsoft's public server and the federated debuginfod server of the elfutils project.
/// `_NT_SYMBOL_PATH` and `DEBUGINFOD_URLS` replace the server of their kind when they name one.
[[nodiscard]] SymbolServerSettings default_symbol_servers();

/// Reads `microsoft=<url>` or `debuginfod=<url>`.
[[nodiscard]] Result<SymbolServer> parse_symbol_server(std::string_view text);

/// Download addresses in a Windows debugger symbol path, such as `srv*C:\symbols*https://host/x`.
[[nodiscard]] std::vector<std::string> urls_in_nt_symbol_path(std::string_view text);

/// Addresses in `DEBUGINFOD_URLS`, which separates them with spaces.
[[nodiscard]] std::vector<std::string> urls_in_debuginfod_list(std::string_view text);

/// Where servers and the cache keep one debug file, relative to their own root.
struct SymbolFileKey {
    SymbolServerKind kind = SymbolServerKind::Microsoft;
    std::vector<std::string> parts{};

    bool operator==(const SymbolFileKey&) const = default;
};

/// Nothing when the module recorded no PDB or build ID, or when the record is not usable as a
/// file name. The record comes from the examined file, so it is checked before it is used.
[[nodiscard]] std::optional<SymbolFileKey> symbol_file_key(const ImageIdentity& module);

enum class SymbolFetchStatus : std::uint8_t {
    Downloaded,
    Cached,
    Local,           ///< In a folder the user named.
    NotFound,        ///< Every server of this kind answered, and none has the file.
    NotIdentifiable, ///< The module does not say which debug file it belongs to.
    Failed,
    Cancelled,
};

[[nodiscard]] std::string_view to_string(SymbolFetchStatus status) noexcept;

struct SymbolFetch {
    SymbolFetchStatus status = SymbolFetchStatus::NotFound;
    std::filesystem::path path{};
    std::string source{}; ///< Address it was downloaded from.
    std::string detail{}; ///< What went wrong, or what is missing.

    [[nodiscard]] bool available() const noexcept {
        return status == SymbolFetchStatus::Downloaded || status == SymbolFetchStatus::Cached ||
               status == SymbolFetchStatus::Local;
    }
};

/// Finds debug files in the cache or on the servers. A file is kept only if its own identity
/// matches the module's. Several threads may use one store.
class SymbolStore {
  public:
    explicit SymbolStore(
        SymbolServerSettings settings,
        std::shared_ptr<const IDownloader> downloader = std::make_shared<const CurlDownloader>());

    /// `file_name` also finds an unstripped copy of the module in the user's folders.
    [[nodiscard]] SymbolFetch fetch(const ImageIdentity& module, std::string_view file_name = {},
                                    std::stop_token stop = {});
    [[nodiscard]] const SymbolServerSettings& settings() const noexcept { return settings_; }

  private:
    [[nodiscard]] SymbolFetch fetch_file(const SymbolFileKey& key, const ImageIdentity& module,
                                         std::stop_token stop);
    void fetch_shared_file(SymbolFetch& debug_file, std::stop_token stop);
    [[nodiscard]] std::optional<std::string> earlier_failure(const std::string& url) const;

    SymbolServerSettings settings_;
    std::shared_ptr<const IDownloader> downloader_;
    mutable std::mutex mutex_;
    /// Servers that did not answer, and why. They are not asked again.
    std::map<std::string, std::string> unreachable_;
};

} // namespace peelf
