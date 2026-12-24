#pragma once

#include "job.hpp"

#include <architecture.hh>

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

namespace ghidra_engine {

// Follows control flow before the decompiler does. Compilers put unrelated code, or data,
// directly after a call that never returns. The decompiler would run on into it and can
// then need minutes instead of milliseconds.
class FlowAnalysis {
  public:
    struct Names {
        // The symbol of a function that starts at this address, or null.
        std::function<const std::string*(std::uint64_t)> function;
        // The external function whose address the loader stores in this slot, or null.
        std::function<const std::string*(std::uint64_t)> import_slot;
        // Whether the compiler placed a trap here, as it does after calls that never return.
        std::function<bool(std::uint64_t)> trap;
    };

    FlowAnalysis(const ghidra::Translate& translate, const std::vector<ghidra::TypeOp*>& operations,
                 ghidra::AddrSpace* code_space, std::uint64_t entry, std::uint64_t size,
                 Names names);

    // Functions that the analyzed function calls directly. Calls behind a jump table are missing.
    [[nodiscard]] std::set<std::uint64_t> direct_callees();
    // Calls in the analyzed function with nothing of the function after them.
    [[nodiscard]] const std::set<std::uint64_t>& final_calls() const { return final_calls_; }
    [[nodiscard]] bool never_returns(std::uint64_t function) { return never_returns(function, 1); }

    // When a function only jumps through an import slot (a PLT stub or an import thunk),
    // the name of the import.
    [[nodiscard]] const std::string* import_behind(std::uint64_t function);

  private:
    struct Operation {
        ghidra::OpCode code{};
        std::optional<ghidra::VarnodeData> output;
        std::vector<ghidra::VarnodeData> inputs;
    };
    struct Instruction {
        std::vector<Operation> operations;
        std::uint64_t next{};
        bool internal_branch{}; // Conditional execution inside one machine instruction.
    };
    struct Value {
        std::uint64_t number{};
        bool loaded{}; // The value stored at address `number`, instead of the number itself.
    };
    using Values = std::map<ghidra::VarnodeData, Value>;
    enum class Answer : std::uint8_t { InProgress, Returns, NeverReturns };

    [[nodiscard]] const Instruction* decode(std::uint64_t address);
    void evaluate(const Operation& operation, Values& values) const;
    [[nodiscard]] std::optional<Value> value_of(const ghidra::VarnodeData& node,
                                                const Values& values) const;
    [[nodiscard]] const std::string* indirect_import(const Instruction& instruction) const;
    [[nodiscard]] bool never_returns(std::uint64_t function, int depth);
    // Whether the function's code ends here: only padding is left before the next function.
    [[nodiscard]] bool code_ends(std::uint64_t function, std::uint64_t address);
    [[nodiscard]] bool reaches_return(std::uint64_t function, int depth,
                                      std::set<std::uint64_t>* callees);

    const ghidra::Translate& translate_;
    const std::vector<ghidra::TypeOp*>& behaviors_;
    ghidra::AddrSpace* code_space_;
    std::uint64_t entry_;
    std::uint64_t size_;
    Names names_;
    std::unordered_map<std::uint64_t, std::optional<Instruction>> decoded_;
    std::unordered_map<std::uint64_t, Answer> answers_;
    std::set<std::uint64_t> final_calls_;
    std::uint64_t budget_;
};

[[nodiscard]] bool is_known_never_returning(const std::string& name);

} // namespace ghidra_engine
