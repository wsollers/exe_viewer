#pragma once
#include <peelf/analysis/decompile/decompiler.hpp>

namespace viewer {

// Ghidra's native decompiler, shipped beside the viewer as a small helper program. It needs
// neither Java nor a Ghidra installation, and it analyzes one function instead of the
// whole file. The helper runs in its own process with a deadline and a memory limit.
class GhidraEngineDecompiler final : public IDecompiler {
  public:
    struct Location {
        std::filesystem::path executable;
        std::filesystem::path languages; // Processor descriptions (.ldefs, .sla, .cspec, .pspec).
    };
    static constexpr std::string_view provider_id = "ghidra-engine";
    static constexpr std::string_view provider_name = "Ghidra engine (bundled)";
    // Ordinary functions take milliseconds. One that needs longer rarely finishes at all.
    static constexpr std::chrono::seconds default_timeout{60};

    // Location of the helper for a viewer that runs from `executable_directory`.
    [[nodiscard]] static Location bundled(const std::filesystem::path& executable_directory);

    GhidraEngineDecompiler(Location location, const IBackendRunner& runner,
                           std::chrono::seconds timeout = default_timeout)
        : location_(std::move(location)), runner_(runner), timeout_(timeout) {}

    [[nodiscard]] bool available() const;
    [[nodiscard]] DecompiledUnit decompile(const DecompileRequest&,
                                           std::stop_token = {}) const override;

  private:
    Location location_;
    const IBackendRunner& runner_;
    std::chrono::seconds timeout_;
};

// Uses the built-in decompiler when the engine is missing, fails or exceeds its deadline.
// The result then names the built-in provider, and its diagnostic gives the reason.
class GhidraEngineWithFallback final : public IDecompiler {
  public:
    explicit GhidraEngineWithFallback(const GhidraEngineDecompiler& engine) : engine_(engine) {}
    [[nodiscard]] DecompiledUnit decompile(const DecompileRequest&,
                                           std::stop_token = {}) const override;

  private:
    const GhidraEngineDecompiler& engine_;
};

// The input format of the helper program. Exposed for tests.
[[nodiscard]] std::string encode_ghidra_engine_job(const DecompileRequest& request,
                                                   std::string_view language);
// Ghidra's language and compiler id, or an empty string for an unsupported target.
[[nodiscard]] std::string ghidra_language_id(peelf::Architecture architecture,
                                             peelf::Endianness endianness, peelf::Format format);
} // namespace viewer
