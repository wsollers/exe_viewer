#include "symbol_download_arguments.hpp"

#include <peelf/storage/bytes.hpp>
#include <peelf/storage/paths.hpp>

#include <algorithm>
#include <ostream>
#include <utility>

namespace peelf::cli {

bool SymbolDownloadArguments::owns(std::string_view flag) noexcept {
    return flag == "--download-symbols" || flag == "--symbol-server" || flag == "--symbol-cache";
}

bool SymbolDownloadArguments::accept(std::string_view flag,
                                     std::optional<std::string_view> inline_value,
                                     const NextValue& next, std::ostream& errors) {
    if (flag == "--download-symbols") {
        if (inline_value && *inline_value != "all") {
            errors << "Error: --download-symbols takes no value or =all\n";
            return false;
        }
        options_.emplace();
        options_->scope =
            inline_value ? viewer::SymbolScope::AllModules : viewer::SymbolScope::CallStacks;
        return true;
    }
    const auto value = next(flag);
    if (!value) {
        return false;
    }
    if (flag == "--symbol-cache") {
        cache_ = storage::argument_path(*value);
        if (cache_.empty()) {
            errors << "Error: --symbol-cache requires a folder path\n";
            return false;
        }
        return true;
    }
    auto server = parse_symbol_server(*value);
    if (!server) {
        errors << "Error: " << server.error().message << "\n";
        return false;
    }
    servers_.push_back(std::move(*server));
    return true;
}

bool SymbolDownloadArguments::finish(std::ostream& errors) {
    if (!options_) {
        if (!servers_.empty() || !cache_.empty()) {
            errors << "Error: --symbol-server and --symbol-cache need --download-symbols\n";
            return false;
        }
        return true;
    }
    options_->settings = default_symbol_servers();
    auto& chosen = options_->settings.servers;
    for (const SymbolServer& server : servers_) {
        std::erase_if(chosen, [&](const SymbolServer& s) {
            return s.kind == server.kind && !std::ranges::contains(servers_, s);
        });
        if (!std::ranges::contains(chosen, server)) {
            chosen.push_back(server);
        }
    }
    if (!cache_.empty()) {
        options_->settings.cache = cache_;
    }
    return true;
}

void add_downloaded_debug_file(const std::optional<SymbolDownloadOptions>& options,
                               const std::filesystem::path& binary,
                               std::vector<std::filesystem::path>& debug_files,
                               std::ostream& messages) {
    if (!options || !debug_files.empty()) {
        return;
    }
    const auto file = storage::load_file(binary, storage::image_limit);
    if (!file) {
        return; // The command itself reports a file that cannot be read.
    }
    const auto image = parse_image(file->bytes());
    if (!image) {
        return;
    }
    const auto found = SymbolStore(options->settings).fetch(extract_image_identity(**image));
    messages << "Symbols: " << to_string(found.status);
    if (!found.detail.empty()) {
        messages << " - " << found.detail;
    }
    messages << "\n";
    if (found.available()) {
        debug_files.push_back(found.path);
    }
}

} // namespace peelf::cli
