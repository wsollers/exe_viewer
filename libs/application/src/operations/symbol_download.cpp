#include <peelf/application/operations/symbol_download.hpp>

#include <algorithm>
#include <format>
#include <utility>

namespace viewer {

SymbolDownload::SymbolDownload(std::shared_ptr<const peelf::IDownloader> downloader)
    : downloader_(std::move(downloader)) {}

void SymbolDownload::start(std::vector<ModuleSymbolTarget> targets,
                           peelf::SymbolServerSettings settings) {
    requested_ = targets.size();
    finished_ = std::make_shared<std::atomic<std::size_t>>(0);
    stop_ = {};
    task_.start([targets = std::move(targets), settings = std::move(settings),
                 downloader = downloader_, finished = finished_, own_stop = stop_](
                    std::stop_token closing) mutable -> peelf::Result<std::vector<ModuleSymbols>> {
        const std::stop_callback link(closing, [&own_stop] { own_stop.request_stop(); });
        peelf::SymbolStore store(std::move(settings), std::move(downloader));
        return fetch_module_symbols(
            store, targets, own_stop.get_token(),
            [&finished](std::size_t done, std::size_t, const ModuleSymbols&) { *finished = done; });
    });
}

void SymbolDownload::cancel() { stop_.request_stop(); }

std::size_t SymbolDownload::finished_modules() const noexcept { return *finished_; }

std::optional<std::vector<ModuleSymbols>> SymbolDownload::take_finished() {
    if (!task_.poll()) {
        return std::nullopt;
    }
    auto modules = task_.result()->value_or(std::vector<ModuleSymbols>{});
    task_.clear();
    return modules;
}

std::string describe_symbol_request(const std::vector<ModuleSymbolTarget>& targets,
                                    const peelf::SymbolServerSettings& settings) {
    std::string text;
    for (const auto kind :
         {peelf::SymbolServerKind::Microsoft, peelf::SymbolServerKind::Debuginfod}) {
        const auto count = std::ranges::count_if(targets, [kind](const ModuleSymbolTarget& target) {
            const auto key = peelf::symbol_file_key(target.identity);
            return key && key->kind == kind;
        });
        if (count == 0) {
            continue;
        }
        std::string servers;
        for (const auto& server : settings.servers) {
            if (server.kind == kind) {
                servers += (servers.empty() ? "" : ", ") + server.url;
            }
        }
        text += std::format(
            "{} {} will be looked up by {} at {}.\n", count, count == 1 ? "module" : "modules",
            kind == peelf::SymbolServerKind::Microsoft ? "PDB file name and ID" : "build ID",
            servers);
    }
    return text.empty() ? "Nothing here says which debug files belong to it.\n" : text;
}

} // namespace viewer
