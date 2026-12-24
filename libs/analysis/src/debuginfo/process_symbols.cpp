#include <peelf/analysis/debuginfo/process_symbols.hpp>

#include <peelf/foundation/format_hex.hpp>
#include <peelf/runtime/contracts/provenance.hpp>
#include <peelf/runtime/stacks/stack_tls.hpp>

#include <algorithm>
#include <cstddef>
#include <set>
#include <utility>

namespace viewer {
namespace {

constexpr std::size_t kMostThreads = 256;

[[nodiscard]] std::span<const peelf::ThreadInfo>
first_threads(std::span<const peelf::ThreadInfo> threads) {
    return threads.first(std::min(threads.size(), kMostThreads));
}

[[nodiscard]] std::set<std::size_t> modules_on_stacks(peelf::IProcessSession& session,
                                                      std::span<const peelf::ModuleInfo> modules,
                                                      std::span<const peelf::MemoryRegion> regions,
                                                      std::span<const peelf::ThreadInfo> threads) {
    std::set<std::size_t> found;
    const auto add = [&](std::uint64_t address) {
        const auto module = std::ranges::find_if(
            modules, [address](const peelf::ModuleInfo& m) { return m.contains(address); });
        if (module != modules.end()) {
            found.insert(static_cast<std::size_t>(module - modules.begin()));
        }
    };
    for (const peelf::ThreadInfo& thread : first_threads(threads)) {
        const auto context = session.thread_context(thread.tid);
        if (!context.status.has_data()) {
            continue;
        }
        const auto stack = peelf::unwind_and_inspect_stack(session, context, regions, modules);
        for (const peelf::StackFrame& frame : stack.frames) {
            add(frame.instruction_pointer);
        }
        // Unwinding can stop early in optimized code. The remaining code addresses on the stack
        // still show which modules take part.
        for (const peelf::StackSlotEntry& slot : stack.slots) {
            if (slot.points_to_executable) {
                add(slot.value);
            }
        }
    }
    return found;
}

/// Small dumps contain no code, so the stack search cannot check that a call precedes an address.
/// Pointers to data in a module then look like return addresses. Symbols tell them apart.
[[nodiscard]] bool outside_known_functions(std::uint64_t address,
                                           std::span<const ModuleSymbols> symbols) {
    const auto match = find_module_symbol(symbols, address - 1);
    return match ? !match->symbol->function
                 : std::ranges::any_of(symbols, [address](const ModuleSymbols& module) {
                       return !module.symbols.empty() && address >= module.base_address &&
                              address - module.base_address < module.size;
                   });
}

[[nodiscard]] NamedFrame named_frame(std::uint64_t address, bool is_return_address, bool guess,
                                     std::span<const peelf::ModuleInfo> modules,
                                     std::span<const ModuleSymbols> symbols) {
    // A call that never returns can be the last instruction of its function. The address after it
    // then belongs to the next one.
    const std::uint64_t back = is_return_address && address != 0 ? 1 : 0;
    if (auto match = find_module_symbol(symbols, address - back)) {
        match->offset += back;
        return {address, match->label(), guess};
    }
    const auto module = std::ranges::find_if(
        modules, [address](const peelf::ModuleInfo& m) { return m.contains(address); });
    return {address,
            module == modules.end()
                ? std::string{}
                : module->name + "+" + peelf::format_hex(address - module->base_address),
            guess};
}

} // namespace

std::vector<ModuleSymbolTarget> symbol_targets(peelf::IProcessSession& session,
                                               std::span<const peelf::ModuleInfo> modules,
                                               std::span<const peelf::MemoryRegion> regions,
                                               std::span<const peelf::ThreadInfo> threads,
                                               SymbolScope scope) {
    const auto wanted = scope == SymbolScope::CallStacks
                            ? modules_on_stacks(session, modules, regions, threads)
                            : std::set<std::size_t>{};
    std::vector<ModuleSymbolTarget> targets;
    for (std::size_t i = 0; i < modules.size(); ++i) {
        const peelf::ModuleInfo& module = modules[i];
        if (scope == SymbolScope::AllModules || module.is_main_module || wanted.contains(i)) {
            targets.push_back(
                {.name = module.name,
                 .identity = peelf::captured_module_identity(session, module, regions),
                 .base_address = module.base_address,
                 .size = module.size});
        }
    }
    return targets;
}

std::vector<NamedCallStack> named_call_stacks(peelf::IProcessSession& session,
                                              std::span<const peelf::ModuleInfo> modules,
                                              std::span<const peelf::MemoryRegion> regions,
                                              std::span<const peelf::ThreadInfo> threads,
                                              std::span<const ModuleSymbols> symbols) {
    std::vector<NamedCallStack> stacks;
    for (const peelf::ThreadInfo& thread : first_threads(threads)) {
        const auto context = session.thread_context(thread.tid);
        if (!context.status.has_data()) {
            continue;
        }
        const auto unwound = peelf::unwind_and_inspect_stack(session, context, regions, modules);
        NamedCallStack stack{.thread_id = thread.tid};
        for (const peelf::StackFrame& frame : unwound.frames) {
            const std::uint64_t address = frame.instruction_pointer;
            const bool guess = frame.unwind_method == "stack-scan";
            if (guess && outside_known_functions(address, symbols)) {
                continue;
            }
            stack.frames.push_back(
                named_frame(address, !stack.frames.empty(), guess, modules, symbols));
        }
        stacks.push_back(std::move(stack));
    }
    return stacks;
}

} // namespace viewer
