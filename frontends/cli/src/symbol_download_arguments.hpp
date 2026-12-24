#pragma once

#include <peelf/analysis/audit/security_audit.hpp>

#include <filesystem>
#include <functional>
#include <iosfwd>
#include <optional>
#include <string_view>
#include <vector>

namespace peelf::cli {

/// `--download-symbols`, `--symbol-server` and `--symbol-cache`, shared by all headless modes.
class SymbolDownloadArguments {
  public:
    using NextValue = std::function<std::optional<std::string_view>(std::string_view flag)>;

    static constexpr std::string_view kHelp =
        "  --download-symbols[=all]     Fetch matching debug files. For a dump: of modules on the "
        "call stacks, or all\n"
        "  --symbol-server <kind=url>   Ask microsoft=<url> or debuginfod=<url> instead of the "
        "default (repeatable)\n"
        "  --symbol-cache <dir>         Folder that keeps downloaded debug files\n";

    [[nodiscard]] static bool owns(std::string_view flag) noexcept;
    /// False after printing what is wrong.
    [[nodiscard]] bool accept(std::string_view flag, std::optional<std::string_view> inline_value,
                              const NextValue& next, std::ostream& errors);
    /// Call after the last argument. False after printing what is wrong.
    [[nodiscard]] bool finish(std::ostream& errors);
    /// Nothing unless the user asked for a download.
    [[nodiscard]] const std::optional<SymbolDownloadOptions>& options() const noexcept {
        return options_;
    }

  private:
    std::optional<SymbolDownloadOptions> options_{};
    std::vector<SymbolServer> servers_{};
    std::filesystem::path cache_{};
};

/// Adds the debug file of `binary` to `debug_files`, unless the user already named one. Says on
/// `messages` what was found, because these modes print only their result.
void add_downloaded_debug_file(const std::optional<SymbolDownloadOptions>& options,
                               const std::filesystem::path& binary,
                               std::vector<std::filesystem::path>& debug_files,
                               std::ostream& messages);

} // namespace peelf::cli
