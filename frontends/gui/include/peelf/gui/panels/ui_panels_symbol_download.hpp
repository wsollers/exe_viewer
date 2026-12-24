#pragma once

#include <peelf/application/operations/symbol_download.hpp>
#include <peelf/application/sessions/binary_model.hpp>
#include <peelf/gui/panels/ui_panel.hpp>

#include <functional>
#include <string>
#include <vector>

namespace viewer {

/// Shows what would be asked from which server, and downloads only when the user says so.
class SymbolDownloadPanel : public UiPanel {
  public:
    using Apply = std::function<void(std::vector<ModuleSymbols>)>;

    SymbolDownloadPanel(BinaryModel& model, Apply apply);

    /// Opens the window for the file, process or dump that is loaded now.
    void open();

  protected:
    bool begin() override;
    void draw_contents() override;

  private:
    struct Row {
        std::string module;
        std::string outcome;
        std::size_t names;
    };

    void prepare();
    void draw_results() const;

    BinaryModel& model_;
    Apply apply_;
    SymbolDownload download_{};
    peelf::SymbolServerSettings settings_{};
    std::string cache_label_{};
    std::vector<ModuleSymbolTarget> targets_{};
    std::string request_{};
    std::uint64_t prepared_for_ = 0; ///< Content generation that `targets_` describe.
    bool all_modules_ = false;
    std::vector<Row> results_{};
};

} // namespace viewer
