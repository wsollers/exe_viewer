#include <peelf/symbols/servers/symbol_server.hpp>

#include <peelf/platform/environment.hpp>
#include <peelf/storage/bytes.hpp>
#include <peelf/storage/output.hpp>
#include <peelf/storage/paths.hpp>
#include <peelf/symbols/dwarf/dwarf.hpp>
#include <peelf/symbols/pdb/pdb.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <format>
#include <span>
#include <system_error>
#include <utility>

namespace peelf {
namespace {

constexpr std::string_view kMicrosoftServer = "https://msdl.microsoft.com/download/symbols";
constexpr std::string_view kDebuginfodServer = "https://debuginfod.elfutils.org";

[[nodiscard]] std::string without_trailing_slashes(std::string_view url) {
    const auto end = url.find_last_not_of('/');
    return std::string(url.substr(0, end == std::string_view::npos ? 0 : end + 1u));
}

[[nodiscard]] std::string environment_text(const char* name) {
    return storage::native_path_to_utf8(environment_path(name)).value_or(std::string{});
}

[[nodiscard]] std::filesystem::path default_cache_folder() {
    if (const auto custom = environment_path("PEELF_CACHE_DIR"); !custom.empty()) {
        return custom / "symbols";
    }
#ifdef _WIN32
    if (const auto local = environment_path("LOCALAPPDATA"); !local.empty()) {
        return local / "peelf_viewer" / "symbols";
    }
#else
    if (const auto xdg = environment_path("XDG_CACHE_HOME"); !xdg.empty()) {
        return xdg / "peelf_viewer" / "symbols";
    }
    if (const auto home = environment_path("HOME"); !home.empty()) {
        return home / ".cache" / "peelf_viewer" / "symbols";
    }
#endif
    return {};
}

[[nodiscard]] std::vector<std::string> split_urls(std::string_view text,
                                                  std::string_view separators) {
    std::vector<std::string> urls;
    while (!text.empty()) {
        const auto end = text.find_first_of(separators);
        const auto item = text.substr(0, end);
        if (is_download_url(item)) {
            urls.push_back(without_trailing_slashes(item));
        }
        text = end == std::string_view::npos ? std::string_view{} : text.substr(end + 1u);
    }
    return urls;
}

// The name becomes a file name here and part of a web address, and it comes from the examined file.
[[nodiscard]] bool is_plain_file_name(std::string_view name) {
    constexpr std::size_t kLongestName = 200;
    if (name.empty() || name.size() > kLongestName || name.front() == '.' || name.back() == '.' ||
        name.back() == ' ' || !storage::native_path_from_utf8(name)) {
        return false;
    }
    if (std::ranges::any_of(name, [](char c) {
            return static_cast<unsigned char>(c) < 0x20u || c == '\x7f' ||
                   std::string_view("<>:\"/\\|?*").contains(c);
        })) {
        return false;
    }
    // Windows gives these names to devices, whatever extension follows.
    std::string stem(name.substr(0, name.find('.')));
    std::ranges::transform(stem, stem.begin(),
                           [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
    while (stem.ends_with(' ')) {
        stem.pop_back();
    }
    constexpr std::array<std::string_view, 6> kDevices{"CON", "PRN",    "AUX",
                                                       "NUL", "CONIN$", "CONOUT$"};
    const bool numbered_device = (stem.starts_with("COM") || stem.starts_with("LPT")) &&
                                 stem.size() > 3u && stem.size() <= 5u &&
                                 !std::isalpha(static_cast<unsigned char>(stem[3]));
    return !numbered_device && std::ranges::find(kDevices, stem) == kDevices.end();
}

[[nodiscard]] bool is_lower_hex(std::string_view text) {
    return std::ranges::all_of(
        text, [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}

// Data1, Data2 and Data3 of a GUID are stored little endian but written as numbers.
[[nodiscard]] std::string microsoft_guid_text(std::string_view stored_hex) {
    constexpr std::array<std::size_t, 16> kByteOrder{3, 2, 1,  0,  5,  4,  7,  6,
                                                     8, 9, 10, 11, 12, 13, 14, 15};
    std::string text;
    for (const std::size_t byte : kByteOrder) {
        text += stored_hex.substr(byte * 2u, 2u);
    }
    std::ranges::transform(text, text.begin(),
                           [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
    return text;
}

[[nodiscard]] SymbolFileKey debuginfod_key(std::string build_id) {
    return {SymbolServerKind::Debuginfod, {"buildid", std::move(build_id), "debuginfo"}};
}

[[nodiscard]] std::string percent_encoded(std::string_view text) {
    std::string out;
    for (const char c : text) {
        const auto byte = static_cast<unsigned char>(c);
        if (byte < 0x80u && (std::isalnum(byte) != 0 || std::string_view("-._~").contains(c))) {
            out.push_back(c);
        } else {
            out += std::format("%{:02X}", byte);
        }
    }
    return out;
}

[[nodiscard]] std::string address_of(const std::string& server, const SymbolFileKey& key) {
    std::string url = server;
    for (const std::string& part : key.parts) {
        url += "/" + percent_encoded(part);
    }
    return url;
}

[[nodiscard]] std::filesystem::path cache_folder(const std::filesystem::path& cache,
                                                 SymbolServerKind kind) {
    return cache / (kind == SymbolServerKind::Microsoft ? "microsoft" : "debuginfod");
}

/// The user can put the cache inside a source tree. Git then ignores the downloaded files. Not
/// being able to write this file is no reason to lose a download.
void keep_out_of_git(const std::filesystem::path& folder) {
    const auto rules = folder / ".gitignore";
    std::error_code error;
    if (!std::filesystem::exists(rules, error)) {
        (void)storage::save_file(rules, std::string_view("*\n"), storage::report_output);
    }
}

[[nodiscard]] std::filesystem::path cache_path(const std::filesystem::path& cache,
                                               const SymbolFileKey& key) {
    auto path = cache_folder(cache, key.kind);
    for (const std::string& part : key.parts) {
        path /= storage::native_path_from_utf8(part).value_or(std::filesystem::path{});
    }
    return path;
}

[[nodiscard]] std::vector<std::filesystem::path>
places_in_folder(const std::filesystem::path& folder, const SymbolFileKey& key,
                 std::string_view file_name) {
    const auto name = [](std::string_view text) {
        return storage::native_path_from_utf8(text).value_or(std::filesystem::path{});
    };
    std::vector<std::filesystem::path> places;
    if (key.kind == SymbolServerKind::Microsoft) {
        places = {folder / name(key.parts[0]),
                  folder / name(key.parts[0]) / key.parts[1] / name(key.parts[2])};
    } else {
        const std::string& id = key.parts[1];
        places = {folder / ".build-id" / id.substr(0, 2) / (id.substr(2) + ".debug"),
                  folder / "buildid" / id / "debuginfo"};
        if (is_plain_file_name(file_name)) {
            places.push_back(folder / name(std::string(file_name) + ".debug"));
            places.push_back(folder / name(file_name));
        }
    }
    return places;
}

[[nodiscard]] bool belongs_to(std::span<const std::uint8_t> file, SymbolServerKind kind,
                              const ImageIdentity& module) {
    if (kind == SymbolServerKind::Microsoft) {
        const auto id = read_pdb_identity(file);
        return id && compare_pdb_identity(*id, module) == IdentityVerdict::Verified;
    }
    const auto image = parse_image(file);
    return image && extract_image_identity(**image).elf_build_id_hex == module.elf_build_id_hex;
}

[[nodiscard]] bool file_belongs_to(const std::filesystem::path& path, SymbolServerKind kind,
                                   const ImageIdentity& module) {
    if (kind == SymbolServerKind::Microsoft) {
        const auto id = read_pdb_identity(path);
        return id && compare_pdb_identity(*id, module) == IdentityVerdict::Verified;
    }
    const auto file = storage::load_file(path, storage::image_limit);
    return file && belongs_to(file->bytes(), kind, module);
}

[[nodiscard]] bool means_absent(int status) noexcept { return status == 404 || status == 410; }

} // namespace

std::vector<std::string> urls_in_nt_symbol_path(std::string_view text) {
    return split_urls(text, ";*");
}

std::vector<std::string> urls_in_debuginfod_list(std::string_view text) {
    return split_urls(text, " \t\r\n");
}

SymbolServerSettings default_symbol_servers() {
    auto microsoft = urls_in_nt_symbol_path(environment_text("_NT_SYMBOL_PATH"));
    if (microsoft.empty()) {
        microsoft.emplace_back(kMicrosoftServer);
    }
    auto debuginfod = urls_in_debuginfod_list(environment_text("DEBUGINFOD_URLS"));
    if (debuginfod.empty()) {
        debuginfod.emplace_back(kDebuginfodServer);
    }
    SymbolServerSettings settings;
    for (auto& url : microsoft) {
        settings.servers.push_back({SymbolServerKind::Microsoft, std::move(url)});
    }
    for (auto& url : debuginfod) {
        settings.servers.push_back({SymbolServerKind::Debuginfod, std::move(url)});
    }
    settings.cache = default_cache_folder();
    return settings;
}

Result<SymbolServer> parse_symbol_server(std::string_view text) {
    const auto separator = text.find('=');
    const auto kind = text.substr(0, separator);
    const auto url =
        separator == std::string_view::npos ? std::string_view{} : text.substr(separator + 1u);
    if ((kind != "microsoft" && kind != "debuginfod") || !is_download_url(url)) {
        return make_error("A symbol server is written as microsoft=https://... or "
                          "debuginfod=https://...");
    }
    return SymbolServer{kind == "microsoft" ? SymbolServerKind::Microsoft
                                            : SymbolServerKind::Debuginfod,
                        without_trailing_slashes(url)};
}

std::optional<SymbolFileKey> symbol_file_key(const ImageIdentity& module) {
    constexpr std::size_t kGuidDigits = 32;
    constexpr std::size_t kFewestBuildIdDigits = 8;
    constexpr std::size_t kMostBuildIdDigits = 128;
    if (const auto& guid = module.codeview_guid_hex; guid.size() == kGuidDigits &&
                                                     is_lower_hex(guid) && module.codeview_age &&
                                                     is_plain_file_name(module.codeview_pdb_name)) {
        return SymbolFileKey{
            SymbolServerKind::Microsoft,
            {module.codeview_pdb_name,
             std::format("{}{:X}", microsoft_guid_text(guid), *module.codeview_age),
             module.codeview_pdb_name}};
    }
    if (const auto& id = module.elf_build_id_hex;
        id.size() >= kFewestBuildIdDigits && id.size() <= kMostBuildIdDigits && is_lower_hex(id)) {
        return debuginfod_key(id);
    }
    return std::nullopt;
}

std::string_view to_string(SymbolFetchStatus status) noexcept {
    switch (status) {
    case SymbolFetchStatus::Downloaded:
        return "downloaded";
    case SymbolFetchStatus::Cached:
        return "cached";
    case SymbolFetchStatus::Local:
        return "found locally";
    case SymbolFetchStatus::NotFound:
        return "not found";
    case SymbolFetchStatus::NotIdentifiable:
        return "not identifiable";
    case SymbolFetchStatus::Failed:
        return "failed";
    case SymbolFetchStatus::Cancelled:
        return "cancelled";
    }
    return "unknown";
}

SymbolStore::SymbolStore(SymbolServerSettings settings,
                         std::shared_ptr<const IDownloader> downloader)
    : settings_(std::move(settings)), downloader_(std::move(downloader)) {}

SymbolFetch SymbolStore::fetch(const ImageIdentity& module, std::string_view file_name,
                               std::stop_token stop) {
    if (stop.stop_requested()) {
        return {.status = SymbolFetchStatus::Cancelled, .detail = "Cancelled"};
    }
    const auto key = symbol_file_key(module);
    if (!key) {
        return {.status = SymbolFetchStatus::NotIdentifiable,
                .detail = "The module records no PDB or build ID to look up"};
    }
    for (const auto& folder : settings_.folders) {
        for (const auto& place : places_in_folder(folder, *key, file_name)) {
            if (stop.stop_requested()) {
                return {.status = SymbolFetchStatus::Cancelled, .detail = "Cancelled"};
            }
            if (file_belongs_to(place, key->kind, module)) {
                return {.status = SymbolFetchStatus::Local, .path = place};
            }
        }
    }
    if (settings_.servers.empty()) {
        return {.status = SymbolFetchStatus::NotFound, .detail = "Not in the given folders"};
    }
    auto result = fetch_file(*key, module, stop);
    if (key->kind == SymbolServerKind::Debuginfod && result.available() && !stop.stop_requested()) {
        fetch_shared_file(result, stop);
    }
    if (stop.stop_requested()) {
        return {.status = SymbolFetchStatus::Cancelled, .detail = "Cancelled"};
    }
    return result;
}

SymbolFetch SymbolStore::fetch_file(const SymbolFileKey& key, const ImageIdentity& module,
                                    std::stop_token stop) {
    if (settings_.cache.empty()) {
        return {.status = SymbolFetchStatus::Failed, .detail = "No folder is set for the cache"};
    }
    const auto path = cache_path(settings_.cache, key);
    if (file_belongs_to(path, key.kind, module)) {
        return {.status = SymbolFetchStatus::Cached, .path = path};
    }
    if (!downloader_) {
        return {.status = SymbolFetchStatus::Failed, .detail = "No downloader is available"};
    }

    std::string problem;
    bool asked = false;
    for (const SymbolServer& server : settings_.servers) {
        if (stop.stop_requested()) {
            return {.status = SymbolFetchStatus::Cancelled, .detail = "Cancelled"};
        }
        if (server.kind != key.kind) {
            continue;
        }
        asked = true;
        if (auto earlier = earlier_failure(server.url)) {
            problem = std::move(*earlier);
            continue;
        }
        const auto url = address_of(server.url, key);
        const auto answer =
            downloader_->get({url, settings_.max_file_bytes, settings_.time_limit}, stop);
        if (answer.cancelled || stop.stop_requested()) {
            return {.status = SymbolFetchStatus::Cancelled, .detail = "Cancelled"};
        }
        if (means_absent(answer.status)) {
            continue;
        }
        constexpr int kHttpOk = 200;
        if (!answer.problem.empty() || answer.status != kHttpOk) {
            problem =
                std::format("{}: {}", server.url,
                            answer.problem.empty() ? std::format("HTTP status {}", answer.status)
                                                   : answer.problem);
            if (answer.status == 0) {
                const std::scoped_lock lock(mutex_);
                unreachable_.emplace(server.url, problem);
            }
            continue;
        }
        if (answer.body.size() > settings_.max_file_bytes) {
            problem = server.url + " exceeded the download size limit";
            continue;
        }
        const std::span bytes(reinterpret_cast<const std::uint8_t*>(answer.body.data()),
                              answer.body.size());
        if (!belongs_to(bytes, key.kind, module)) {
            problem = server.url + " sent a file that does not belong to this module";
            continue;
        }
        if (stop.stop_requested()) {
            return {.status = SymbolFetchStatus::Cancelled, .detail = "Cancelled"};
        }
        keep_out_of_git(cache_folder(settings_.cache, key.kind));
        if (const auto saved = storage::save_file(path, bytes, storage::report_output); !saved) {
            return {.status = SymbolFetchStatus::Failed, .detail = saved.error().message};
        }
        return {.status = SymbolFetchStatus::Downloaded, .path = path, .source = url};
    }
    if (!asked) {
        return {.status = SymbolFetchStatus::Failed,
                .detail = "No server is set for this kind of file"};
    }
    if (!problem.empty()) {
        return {.status = SymbolFetchStatus::Failed, .detail = std::move(problem)};
    }
    return {.status = SymbolFetchStatus::NotFound, .detail = "No server has this file"};
}

// Distributions move types that several programs share into one extra file. Without it the names of
// functions still work, but some types have none.
void SymbolStore::fetch_shared_file(SymbolFetch& debug_file, std::stop_token stop) {
    const auto file = storage::load_file(debug_file.path, storage::image_limit);
    if (!file) {
        return;
    }
    const auto image = parse_image(file->bytes());
    if (!image) {
        return;
    }
    ImageIdentity shared;
    shared.format = Format::ELF;
    shared.elf_build_id_hex = supplementary_build_id(**image, file->bytes());
    if (!symbol_file_key(shared)) {
        return;
    }
    const auto fetched = fetch_file(debuginfod_key(shared.elf_build_id_hex), shared, stop);
    if (!fetched.available()) {
        debug_file.detail = "The file with shared types is missing: " + fetched.detail;
    }
}

std::optional<std::string> SymbolStore::earlier_failure(const std::string& url) const {
    const std::scoped_lock lock(mutex_);
    const auto found = unreachable_.find(url);
    return found == unreachable_.end() ? std::nullopt : std::optional(found->second);
}

} // namespace peelf
