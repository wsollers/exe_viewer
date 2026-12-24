#pragma once

#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace peelf::autostart {

/// Splits as a shell does, with single quotes, double quotes and backslashes.
[[nodiscard]] std::vector<std::string> split_words(std::string_view text);

struct ProgramOfCommand {
    std::string path{};
    bool found{};
    bool launcher{};
};
/// Returns the full path of an existing file, or nothing.
using FindFile = std::function<std::optional<std::string>(std::string_view)>;

/// The file that a Windows command line starts. Without quotes Windows tries every space as the
/// end of the name, and so does this. A `rundll32` or `regsvr32` command names its library.
[[nodiscard]] ProgramOfCommand windows_program(std::string_view command, const FindFile& find);

/// The file that a Linux command starts. `shell` says that a shell reads the command, so
/// `cd /x && y` starts whatever the shell decides.
[[nodiscard]] ProgramOfCommand linux_program(std::string_view command, bool shell,
                                             const FindFile& find);

}  // namespace peelf::autostart
