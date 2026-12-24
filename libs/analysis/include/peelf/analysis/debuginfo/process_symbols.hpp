#pragma once

#include <peelf/runtime/contracts/process.hpp>
#include <peelf/symbols/discovery/module_symbols.hpp>

#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace viewer {

enum class SymbolScope : std::uint8_t {
    /// The main program and every module that a thread is running in or will return to.
    CallStacks,
    AllModules,
};

/// Says which debug files a process or crash dump needs. The identities come from what the dump
/// recorded or from the process's own memory, never from a file on this computer.
[[nodiscard]] std::vector<ModuleSymbolTarget>
symbol_targets(peelf::IProcessSession& session, std::span<const peelf::ModuleInfo> modules,
               std::span<const peelf::MemoryRegion> regions,
               std::span<const peelf::ThreadInfo> threads, SymbolScope scope);

struct NamedFrame {
    std::uint64_t address = 0;
    std::string label{}; ///< `module!function+0x10`, `module+0x10`, or empty outside all modules.
    /// Found by searching the stack for code addresses, so it can be left over from an older call.
    bool guess = false;
};

struct NamedCallStack {
    peelf::ThreadId thread_id = 0;
    std::vector<NamedFrame> frames{};
};

/// Leaves out guesses that the symbols show to be outside any function.
[[nodiscard]] std::vector<NamedCallStack>
named_call_stacks(peelf::IProcessSession& session, std::span<const peelf::ModuleInfo> modules,
                  std::span<const peelf::MemoryRegion> regions,
                  std::span<const peelf::ThreadInfo> threads,
                  std::span<const ModuleSymbols> symbols);

} // namespace viewer
