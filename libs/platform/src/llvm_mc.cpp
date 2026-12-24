#include <peelf/platform/llvm_mc.hpp>
#include <peelf/platform/subprocess.hpp>

#include <array>
#include <chrono>
#include <cstdlib>
#include <format>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#ifndef _WIN32
#include <unistd.h>
#endif

namespace peelf {
namespace {

[[nodiscard]] std::filesystem::path tool_environment(const char* name) {
#ifdef _WIN32
    const std::wstring wide_name = std::filesystem::path(name).wstring();
    wchar_t* value = nullptr;
    std::size_t length = 0;
    if (::_wdupenv_s(&value, &length, wide_name.c_str()) != 0 || value == nullptr) {
        return {};
    }
    const std::unique_ptr<wchar_t, decltype(&std::free)> storage(value, &std::free);
    return std::filesystem::path(storage.get());
#else
    const char* value = std::getenv(name);
    return value != nullptr ? std::filesystem::path(value) : std::filesystem::path{};
#endif
}

[[nodiscard]] std::string display_path(const std::filesystem::path& path) {
    const auto text = path.u8string();
    return {reinterpret_cast<const char*>(text.data()), text.size()};
}

[[nodiscard]] std::string trim_output(std::string_view text) {
    constexpr std::string_view whitespace = " \t\r\n\f\v";
    const auto first = text.find_first_not_of(whitespace);
    if (first == std::string_view::npos) {
        return {};
    }
    return std::string(text.substr(first, text.find_last_not_of(whitespace) - first + 1u));
}

[[nodiscard]] bool is_executable_file(const std::filesystem::path& p) {
    std::error_code ec;
    if (!std::filesystem::is_regular_file(p, ec)) {
        return false;
    }
#if defined(_WIN32)
    return true;
#else
    return ::access(p.c_str(), X_OK) == 0;
#endif
}

[[nodiscard]] std::filesystem::path discover_llvm_mc_executable(
    const std::filesystem::path& explicit_path) {
    if (!explicit_path.empty()) {
        return is_executable_file(explicit_path) ? explicit_path : std::filesystem::path{};
    }

    auto override_path = tool_environment("PEELF_LLVM_MC");
    if (!override_path.empty() && is_executable_file(override_path)) {
        return override_path;
    }

#if defined(_WIN32)
    constexpr std::array<std::string_view, 2> candidates{"llvm-mc.exe", "llvm-mc"};
    constexpr wchar_t path_sep = L';';
#else
    constexpr std::array<std::string_view, 8> candidates{
        "llvm-mc", "llvm-mc-20", "llvm-mc-19", "llvm-mc-18",
        "llvm-mc-17", "llvm-mc-16", "llvm-mc-15", "llvm-mc-14"};
    constexpr char path_sep = ':';
#endif

    const auto path_env = tool_environment("PATH");
    if (!path_env.empty()) {
        using PathView = std::basic_string_view<std::filesystem::path::value_type>;
        const PathView sv(path_env.native());
        std::size_t start = 0;
        while (start <= sv.size()) {
            const std::size_t sep = sv.find(path_sep, start);
            const PathView dir_sv =
                sep == PathView::npos ? sv.substr(start) : sv.substr(start, sep - start);
            if (!dir_sv.empty()) {
                const std::filesystem::path dir(dir_sv);
                for (std::string_view name : candidates) {
                    const std::filesystem::path cand = dir / name;
                    if (is_executable_file(cand)) {
                        return cand;
                    }
                }
            }
            if (sep == PathView::npos) {
                break;
            }
            start = sep + 1u;
        }
    }

#if defined(_WIN32)
    std::filesystem::path llvm_default = "C:\\Program Files\\LLVM\\bin\\llvm-mc.exe";
    if (is_executable_file(llvm_default)) {
        return llvm_default;
    }
#endif
    return {};
}

}  // namespace

ForgivingValue<std::filesystem::path> probe_llvm_mc(const std::filesystem::path& explicit_path) {
    auto path = discover_llvm_mc_executable(explicit_path);
    if (path.empty()) {
        auto detail = explicit_path.empty()
            ? std::string("llvm-mc executable not found on PATH (install LLVM tools or set "
                          "PEELF_LLVM_MC for ARM/AArch64/RISC-V/MIPS/PowerPC assembly)")
            : std::format("Configured llvm-mc path '{}' was not found or is not executable",
                          display_path(explicit_path));
        return {std::nullopt, SubsystemStatus::unavailable("llvm-mc", std::move(detail))};
    }

    const std::array<std::string, 1> args{"--version"};
    const auto probe = run_subprocess_bounded(path, args, {}, std::chrono::milliseconds{5000});
    if (!probe.launched || probe.timed_out || probe.exit_code != 0) {
        const auto reason = probe.timed_out ? "process timed out"
            : (!probe.launch_error.empty() ? probe.launch_error : trim_output(probe.stderr_text));
        return {std::nullopt, SubsystemStatus::unavailable(
            "llvm-mc", std::format("Failed to run '{} --version': {}", display_path(path), reason))};
    }

    auto first_line = trim_output(probe.stdout_text);
    if (const auto nl = first_line.find('\n'); nl != std::string::npos) {
        first_line = trim_output(std::string_view(first_line).substr(0, nl));
    }
    auto status = SubsystemStatus::available(
        display_path(path), first_line.empty() ? "External multi-arch llvm-mc assembler ready" : first_line);
    return {std::move(path), std::move(status)};
}

}  // namespace peelf
