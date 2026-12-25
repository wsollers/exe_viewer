#include "flow_analysis.hpp"

#include <algorithm>
#include <array>
#include <string_view>
#include <utility>

namespace ghidra_engine {
namespace {

// Enough for the largest real functions. Beyond it, callees are assumed to return.
constexpr std::uint64_t instruction_budget = 400'000;
constexpr int maximum_depth = 24;
constexpr int stub_instructions = 6;
constexpr int padding_instructions = 16;

class OperationCollector final : public ghidra::PcodeEmit {
  public:
    using Sink = std::function<void(ghidra::OpCode, const ghidra::VarnodeData*,
                                    const ghidra::VarnodeData*, int)>;
    explicit OperationCollector(Sink sink) : sink_(std::move(sink)) {}
    void dump(const ghidra::Address&, ghidra::OpCode code, ghidra::VarnodeData* output,
              ghidra::VarnodeData* inputs, ghidra::int4 count) override {
        sink_(code, output, inputs, count);
    }

  private:
    Sink sink_;
};

} // namespace

bool is_known_never_returning(const std::string& name) {
    static constexpr auto known = std::to_array<std::string_view>({
        "ExitProcess",
        "ExitThread",
        "FatalAppExitA",
        "FatalAppExitW",
        "FatalExit",
        "FreeLibraryAndExitThread",
        "RaiseFailFastException",
        "RtlExitUserProcess",
        "RtlExitUserThread",
        "RtlFailFast",
        "RtlRaiseStatus",
        "_CxxThrowException",
        "_Exit",
        "_Unwind_Resume",
        "__assert",
        "__assert_fail",
        "__assert_perror_fail",
        "__assert_rtn",
        "__chk_fail",
        "__cxa_bad_cast",
        "__cxa_bad_typeid",
        "__cxa_call_unexpected",
        "__cxa_pure_virtual",
        "__cxa_rethrow",
        "__cxa_throw",
        "__cxa_throw_bad_array_new_length",
        "__fastfail",
        "__fortify_fail",
        "__invoke_watson",
        "__libc_fatal",
        "__longjmp_chk",
        "__report_gsfailure",
        "__report_rangecheckfailure",
        "__report_securityfailure",
        "__stack_chk_fail",
        "__stack_chk_fail_local",
        "__stack_smash_handler",
        "__std_terminate",
        "_abort",
        "_amsg_exit",
        "_c_exit",
        "_exit",
        "_invalid_parameter_noinfo_noreturn",
        "_invoke_watson",
        "_longjmp",
        "_o__exit",
        "_o_abort",
        "_o_exit",
        "_o_terminate",
        "_wassert",
        "abort",
        "err",
        "errc",
        "errx",
        "exit",
        "longjmp",
        "pthread_exit",
        "quick_exit",
        "siglongjmp",
        "terminate",
        "thrd_exit",
        "verr",
        "verrx",
        "_ZSt9terminatev",
        "_ZSt10unexpectedv",
        "std::terminate",
        "std::unexpected",
        "core::panicking::panic",
        "core::panicking::panic_fmt",
        "core::panicking::panic_bounds_check",
        "core::result::unwrap_failed",
        "core::option::unwrap_failed",
        "core::option::expect_failed",
    });
    std::string_view view = name;
    view = view.substr(0, std::min(view.find('('), view.size()));
    return std::ranges::find(known, view) != known.end() || view.starts_with("std::__throw_") ||
           (view.starts_with("_ZSt") && view.contains("__throw_"));
}

FlowAnalysis::FlowAnalysis(const ghidra::Translate& translate,
                           const std::vector<ghidra::TypeOp*>& operations,
                           ghidra::AddrSpace* code_space, std::uint64_t entry, std::uint64_t size,
                           Names names)
    : translate_(translate), behaviors_(operations), code_space_(code_space), entry_(entry),
      size_(size), names_(std::move(names)), budget_(instruction_budget) {}

const FlowAnalysis::Instruction* FlowAnalysis::decode(std::uint64_t address) {
    if (const auto found = decoded_.find(address); found != decoded_.end())
        return found->second ? &*found->second : nullptr;
    auto& entry = decoded_[address];
    if (budget_ == 0)
        return nullptr;
    --budget_;
    Instruction instruction;
    OperationCollector collector([&](ghidra::OpCode code, const ghidra::VarnodeData* output,
                                     const ghidra::VarnodeData* inputs, int count) {
        Operation operation{.code = code, .output = {}, .inputs = {inputs, inputs + count}};
        if (output != nullptr)
            operation.output = *output;
        if ((code == ghidra::CPUI_BRANCH || code == ghidra::CPUI_CBRANCH) &&
            inputs[0].space->getType() == ghidra::IPTR_CONSTANT)
            instruction.internal_branch = true;
        instruction.operations.push_back(std::move(operation));
    });
    try {
        const auto length =
            translate_.oneInstruction(collector, ghidra::Address(code_space_, address));
        if (length <= 0)
            return nullptr;
        instruction.next = address + static_cast<std::uint64_t>(length);
    } catch (const ghidra::LowlevelError&) {
        return nullptr; // Unreadable memory or an unknown instruction ends the path.
    }
    entry = std::move(instruction);
    return &*entry;
}

std::optional<FlowAnalysis::Value> FlowAnalysis::value_of(const ghidra::VarnodeData& node,
                                                          const Values& values) const {
    if (node.space->getType() == ghidra::IPTR_CONSTANT)
        return Value{.number = node.offset};
    if (const auto found = values.find(node); found != values.end())
        return found->second;
    if (node.space == code_space_)
        return Value{.number = node.offset, .loaded = true};
    return std::nullopt;
}

void FlowAnalysis::evaluate(const Operation& operation, Values& values) const {
    if (!operation.output)
        return;
    const auto store = [&](std::optional<Value> value) {
        if (value)
            values.insert_or_assign(*operation.output, *value);
        else
            values.erase(*operation.output);
    };
    const auto& inputs = operation.inputs;
    const auto first = inputs.empty() ? std::nullopt : value_of(inputs[0], values);
    if (operation.code == ghidra::CPUI_LOAD) {
        const auto pointer = value_of(inputs[1], values);
        return store(pointer && !pointer->loaded
                         ? std::optional(Value{.number = pointer->number, .loaded = true})
                         : std::nullopt);
    }
    if (!first)
        return store(std::nullopt);
    if (first->loaded) {
        // Clearing the Thumb bit, or widening, still leaves the address of the import.
        const bool keeps = operation.code == ghidra::CPUI_COPY ||
                           operation.code == ghidra::CPUI_INT_ZEXT ||
                           operation.code == ghidra::CPUI_INT_AND;
        return store(keeps ? first : std::nullopt);
    }
    const auto output_size = static_cast<ghidra::int4>(operation.output->size);
    const auto input_size = static_cast<ghidra::int4>(inputs[0].size);
    const auto* behavior = behaviors_[static_cast<std::size_t>(operation.code)];
    try {
        switch (operation.code) {
        case ghidra::CPUI_COPY:
        case ghidra::CPUI_INT_ZEXT:
        case ghidra::CPUI_INT_SEXT:
            return store(
                Value{.number = behavior->evaluateUnary(output_size, input_size, first->number)});
        case ghidra::CPUI_INT_ADD:
        case ghidra::CPUI_INT_SUB:
        case ghidra::CPUI_INT_AND:
        case ghidra::CPUI_INT_OR:
        case ghidra::CPUI_INT_LEFT:
        case ghidra::CPUI_INT_RIGHT:
        case ghidra::CPUI_SUBPIECE: {
            const auto second = value_of(inputs[1], values);
            if (!second || second->loaded)
                return store(std::nullopt);
            return store(Value{.number = behavior->evaluateBinary(output_size, input_size,
                                                                  first->number, second->number)});
        }
        default:
            return store(std::nullopt);
        }
    } catch (const ghidra::LowlevelError&) {
        store(std::nullopt);
    }
}

const std::string* FlowAnalysis::indirect_import(const Instruction& instruction) const {
    Values values;
    for (const auto& operation : instruction.operations) {
        if (operation.code == ghidra::CPUI_BRANCHIND || operation.code == ghidra::CPUI_CALLIND) {
            const auto target = value_of(operation.inputs[0], values);
            return target && target->loaded ? names_.import_slot(target->number) : nullptr;
        }
        evaluate(operation, values);
    }
    return nullptr;
}

const std::string* FlowAnalysis::import_behind(std::uint64_t function) {
    Values values;
    std::uint64_t address = function;
    for (int count = 0; count < stub_instructions; ++count) {
        const auto* instruction = decode(address);
        if (instruction == nullptr || instruction->internal_branch)
            return nullptr;
        for (const auto& operation : instruction->operations) {
            switch (operation.code) {
            case ghidra::CPUI_BRANCHIND: {
                const auto target = value_of(operation.inputs[0], values);
                return target && target->loaded ? names_.import_slot(target->number) : nullptr;
            }
            case ghidra::CPUI_BRANCH:
            case ghidra::CPUI_CBRANCH:
            case ghidra::CPUI_CALL:
            case ghidra::CPUI_CALLIND:
            case ghidra::CPUI_RETURN:
            case ghidra::CPUI_STORE:
                return nullptr;
            default:
                evaluate(operation, values);
            }
        }
        address = instruction->next;
    }
    return nullptr;
}

bool FlowAnalysis::never_returns(std::uint64_t function, int depth) {
    if (const auto found = answers_.find(function); found != answers_.end())
        return found->second == Answer::NeverReturns;
    if (const auto* name = names_.function(function);
        name != nullptr && is_known_never_returning(*name)) {
        answers_[function] = Answer::NeverReturns;
        return true;
    }
    if (const auto* import = import_behind(function)) {
        const bool never = is_known_never_returning(*import);
        answers_[function] = never ? Answer::NeverReturns : Answer::Returns;
        return never;
    }
    if (depth >= maximum_depth)
        return false;
    // A recursive call counts as returning until the walk of the function has finished.
    answers_[function] = Answer::InProgress;
    const bool never = !reaches_return(function, depth, nullptr);
    answers_[function] = never ? Answer::NeverReturns : Answer::Returns;
    return never;
}

bool FlowAnalysis::code_ends(std::uint64_t function, std::uint64_t address) {
    if (names_.trap(address))
        return true;
    for (int count = 0; count < padding_instructions; ++count) {
        if (address != function && names_.function(address) != nullptr)
            return true;
        if (function == entry_ && size_ != 0 && address == entry_ + size_)
            return true;
        const auto* instruction = decode(address);
        if (instruction == nullptr || !instruction->operations.empty())
            return false;
        address = instruction->next;
    }
    return false;
}

bool FlowAnalysis::reaches_return(std::uint64_t function, int depth,
                                  std::set<std::uint64_t>* callees) {
    std::vector<std::uint64_t> pending{function};
    std::set<std::uint64_t> seen;
    bool returns = false;
    // For callees the first return decides. The analyzed function is walked in full.
    while (!pending.empty() && (callees != nullptr || !returns)) {
        const auto address = pending.back();
        pending.pop_back();
        if (!seen.insert(address).second)
            continue;
        const auto* instruction = decode(address);
        if (instruction == nullptr) {
            // Undecodable code is no evidence that a function never returns.
            returns = true;
            continue;
        }
        bool falls_through = true;
        for (const auto& operation : instruction->operations) {
            const auto target = operation.inputs.empty() ? 0 : operation.inputs[0].offset;
            const bool direct =
                !operation.inputs.empty() && operation.inputs[0].space == code_space_;
            switch (operation.code) {
            case ghidra::CPUI_RETURN:
                returns = true;
                falls_through = false;
                break;
            case ghidra::CPUI_CBRANCH:
                if (direct)
                    pending.push_back(target);
                break;
            case ghidra::CPUI_BRANCH: {
                if (!direct)
                    break;
                falls_through = false;
                const bool inside = function == entry_ && size_ != 0 && target - entry_ < size_;
                const bool tail_call =
                    target != function && !inside && names_.function(target) != nullptr;
                if (!tail_call) {
                    pending.push_back(target);
                    break;
                }
                if (callees != nullptr)
                    callees->insert(target);
                if (!never_returns(target, depth + 1))
                    returns = true;
                break;
            }
            case ghidra::CPUI_BRANCHIND: {
                falls_through = false;
                // A jump table or a tail call through a pointer. Neither proves anything.
                const auto* import = indirect_import(*instruction);
                if (import == nullptr || !is_known_never_returning(*import))
                    returns = true;
                break;
            }
            case ghidra::CPUI_CALL:
                if (!direct)
                    break;
                if (callees != nullptr)
                    callees->insert(target);
                if (never_returns(target, depth + 1)) {
                    falls_through = false;
                } else if (target != instruction->next && code_ends(function, instruction->next)) {
                    // The compiler knew more than the callee's code shows. Other calls may still
                    // return.
                    if (function == entry_)
                        final_calls_.insert(address);
                    falls_through = false;
                }
                break;
            case ghidra::CPUI_CALLIND: {
                const auto* import = indirect_import(*instruction);
                if (import != nullptr && is_known_never_returning(*import)) {
                    falls_through = false;
                } else if (code_ends(function, instruction->next)) {
                    if (function == entry_)
                        final_calls_.insert(address);
                    falls_through = false;
                }
                break;
            }
            default:
                break;
            }
        }
        if (falls_through || instruction->internal_branch)
            pending.push_back(instruction->next);
    }
    return returns;
}

std::set<std::uint64_t> FlowAnalysis::direct_callees() {
    std::set<std::uint64_t> callees;
    answers_[entry_] = Answer::InProgress;
    (void)reaches_return(entry_, 0, &callees);
    callees.erase(entry_);
    return callees;
}

} // namespace ghidra_engine
