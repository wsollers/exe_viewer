#pragma once

#include <peelf/application/operations/monitor/background_task.hpp>
#include <peelf/symbols/discovery/module_symbols.hpp>

#include <atomic>
#include <cstddef>
#include <memory>
#include <optional>
#include <stop_token>
#include <string>
#include <vector>

namespace viewer {

/// Fetches debug files in the background, for a window that must keep responding.
class SymbolDownload {
  public:
    /// Another downloader is only for tests.
    explicit SymbolDownload(std::shared_ptr<const peelf::IDownloader> downloader =
                                std::make_shared<const peelf::CurlDownloader>());

    void start(std::vector<ModuleSymbolTarget> targets, peelf::SymbolServerSettings settings);
    /// Ends soon after. Modules that are already finished are kept.
    void cancel();

    [[nodiscard]] bool running() const noexcept { return task_.running(); }
    [[nodiscard]] std::size_t finished_modules() const noexcept;
    [[nodiscard]] std::size_t requested_modules() const noexcept { return requested_; }

    /// Hands the modules over once, when all of them are done.
    [[nodiscard]] std::optional<std::vector<ModuleSymbols>> take_finished();

  private:
    std::shared_ptr<const peelf::IDownloader> downloader_;
    std::shared_ptr<std::atomic<std::size_t>> finished_ =
        std::make_shared<std::atomic<std::size_t>>(0);
    std::size_t requested_ = 0;
    std::stop_source stop_{};
    monitor::BackgroundTask<std::vector<ModuleSymbols>> task_{};
};

/// What the user has to know before anything is sent: which servers will be asked about how many
/// modules. Names only servers that serve the kinds of file the targets need.
[[nodiscard]] std::string describe_symbol_request(const std::vector<ModuleSymbolTarget>& targets,
                                                  const peelf::SymbolServerSettings& settings);

} // namespace viewer
