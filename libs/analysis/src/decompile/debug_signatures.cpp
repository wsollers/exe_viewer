#include <peelf/analysis/decompile/debug_signatures.hpp>

#include <algorithm>
#include <array>
#include <format>
#include <iterator>
#include <ranges>
#include <string>
#include <utility>

namespace viewer {
namespace {

struct ShownParameter {
    std::string type;
    std::string name;
};

struct ShownSignature {
    std::string return_type;
    std::optional<std::vector<ShownParameter>> parameters; // Absent when one cannot be shown.
    bool variadic = false;
};

// Function pointers have no simple spelling, so those show as what is passed.
[[nodiscard]] std::string shown_type(std::string_view type, std::string_view storage_type) {
    for (const auto text : {type, storage_type}) {
        if (auto normalized = normalize_decompiler_c_type(text); normalized && !normalized->empty())
            return std::move(*normalized);
    }
    return {};
}

[[nodiscard]] ShownSignature shown_signature(const DebugFunctionVariableSet& function) {
    ShownSignature result;
    std::vector<peelf::PrototypeParameter> declared;
    if (function.prototype) {
        result.return_type =
            shown_type(function.prototype->return_type, function.prototype->return_storage_type);
        result.variadic = function.prototype->variadic;
        declared = function.prototype->parameters;
    } else {
        if (!function.return_or_signature_type.contains('('))
            result.return_type = shown_type(function.return_or_signature_type, {});
        for (const auto& parameter : function.parameters)
            declared.push_back(
                {.name = parameter.name, .type = parameter.type_name, .storage_type = {}});
        if (declared.empty())
            return result;
    }
    std::vector<ShownParameter> shown;
    for (const auto& parameter : declared) {
        auto type = shown_type(parameter.type, parameter.storage_type);
        if (type.empty())
            return result;
        const bool named =
            parameter.name == "this" || is_valid_decompiler_c_identifier(parameter.name);
        shown.push_back(
            {.type = std::move(type),
             .name = named ? parameter.name : std::format("param_{}", shown.size() + 1)});
    }
    result.parameters = std::move(shown);
    return result;
}

// Whether each parameter takes exactly one general-purpose register or stack slot. Only then
// is the third one certain to be what a decompiler without debug information calls param_3.
[[nodiscard]] bool parameters_map_one_to_one(const DebugFunctionVariableSet& function,
                                             bool pointers_are_64_bit) {
    static constexpr auto words = std::to_array<std::string_view>(
        {"const",    "volatile", "unsigned", "signed",   "int",      "char",      "short",
         "bool",     "_Bool",    "int8_t",   "uint8_t",  "int16_t",  "uint16_t",  "int32_t",
         "uint32_t", "size_t",   "wchar_t",  "char16_t", "char32_t", "uintptr_t", "intptr_t"});
    static constexpr auto wide_words =
        std::to_array<std::string_view>({"long", "int64_t", "uint64_t"});
    return function.prototype &&
           std::ranges::all_of(function.prototype->parameters, [&](const auto& parameter) {
               const std::string_view type =
                   parameter.storage_type.empty() ? parameter.type : parameter.storage_type;
               if (type.ends_with('*') || type.ends_with('&'))
                   return true;
               return std::ranges::all_of(std::views::split(type, ' '), [&](const auto& part) {
                   const std::string_view word(part.begin(), part.end());
                   return std::ranges::contains(words, word) ||
                          (pointers_are_64_bit && std::ranges::contains(wide_words, word));
               });
           });
}

// The name that the built-in decompiler gives to a variable on the stack.
[[nodiscard]] std::string stack_slot_name(const DebugVariableRecord& local) {
    constexpr std::int64_t limit = 0x10000;
    if (!local.frame_offset)
        return {};
    const std::int64_t offset = *local.frame_offset;
    const auto at = [&](std::string_view base) { return local.location.starts_with(base); };
    if (at("[fbreg-") && offset < -16 && offset >= -limit - 16)
        // On x86-64 System V, CFA = rbp + 16, so [rbp - K] == [fbreg - (K + 16)]
        return std::format("stack_var_{:X}", -(offset + 16));
    if (offset < 0 && offset >= -limit && (at("[rbp-") || at("[ebp-") || at("[fp-")))
        return std::format("stack_var_{:X}", -offset);
    if (offset >= 0 && offset <= limit && (at("[rsp") || at("[esp") || at("[sp")))
        return std::format("stack_slot_{:X}", offset);
    return {};
}

[[nodiscard]] bool same_call(const peelf::FunctionPrototype& left,
                             const peelf::FunctionPrototype& right) {
    return left.return_type == right.return_type && left.variadic == right.variadic &&
           left.calling_convention == right.calling_convention &&
           std::ranges::equal(left.parameters, right.parameters, {},
                              &peelf::PrototypeParameter::type, &peelf::PrototypeParameter::type);
}

[[nodiscard]] bool has_64_bit_pointers(peelf::Architecture architecture) {
    using enum peelf::Architecture;
    switch (architecture) {
    case X86_64:
    case ARM64:
    case MIPS64:
    case PowerPC64:
    case RISCV64:
        return true;
    default:
        return false;
    }
}

} // namespace

std::vector<DecompileFunctionPrototype>
describe_function_prototypes(std::span<const DebugFunctionVariableSet> functions) {
    std::vector<const DebugFunctionVariableSet*> declared;
    for (const auto& function : functions) {
        if (function.prototype && function.virtual_address != 0)
            declared.push_back(&function);
    }
    std::ranges::stable_sort(declared, {}, &DebugFunctionVariableSet::virtual_address);
    std::vector<DecompileFunctionPrototype> result;
    result.reserve(declared.size());
    const auto same_address = [](const auto* left, const auto* right) {
        return left->virtual_address == right->virtual_address;
    };
    for (const auto group : std::views::chunk_by(declared, same_address)) {
        const auto& first = *group.front();
        if (std::ranges::all_of(group, [&](const auto* function) {
                return same_call(*first.prototype, *function->prototype);
            }))
            result.push_back({.address = first.virtual_address, .prototype = *first.prototype});
    }
    return result;
}

const DebugFunctionVariableSet*
find_debug_function(std::span<const DebugFunctionVariableSet> functions, std::uint64_t address,
                    std::string_view name) {
    const DebugFunctionVariableSet* found = nullptr;
    for (const auto& function : functions) {
        if (function.virtual_address != address)
            continue;
        if (function.name == name)
            return &function;
        if (found == nullptr)
            found = &function;
    }
    return found;
}

std::optional<DecompilerFunctionOverride> text_override(const DecompileRequest& request) {
    if (!request.debug_function)
        return request.function_override;
    const auto& function = *request.debug_function;
    auto signature = shown_signature(function);
    DecompilerFunctionOverride result{.function_address = request.address,
                                      .return_type = signature.return_type,
                                      .signature_override = {},
                                      .variables = {}};

    if (signature.parameters &&
        parameters_map_one_to_one(function, has_64_bit_pointers(request.architecture))) {
        for (std::size_t i = 0; i < signature.parameters->size(); ++i) {
            auto generated = std::format("param_{}", i + 1);
            if (const auto& name = (*signature.parameters)[i].name; name != generated)
                result.variables.push_back(
                    {.original_name = std::move(generated), .renamed_to = name, .c_type = {}});
        }
    }
    const auto first_local = static_cast<std::ptrdiff_t>(result.variables.size());
    for (const auto& local : function.locals) {
        const auto type = normalize_decompiler_c_type(local.type_name);
        if (!type || type->empty() || !is_valid_decompiler_c_identifier(local.name))
            continue;
        auto slot = stack_slot_name(local);
        // A variable without a stack slot still gets its declaration.
        DecompilerVariableOverride variable{.original_name = slot.empty() ? local.name : slot,
                                            .renamed_to = slot.empty() ? std::string{} : local.name,
                                            .c_type = *type};
        const bool taken = std::ranges::any_of(
            result.variables | std::views::drop(first_local), [&](const auto& other) {
                return other.original_name == variable.original_name ||
                       other.original_name == local.name || other.renamed_to == local.name;
            });
        if (!taken)
            result.variables.push_back(std::move(variable));
    }

    if (request.function_override) {
        const auto& user = *request.function_override;
        if (!user.return_type.empty())
            result.return_type = user.return_type;
        for (const auto& change : user.variables) {
            if (signature.parameters) {
                for (auto& parameter : *signature.parameters) {
                    if (parameter.name != change.original_name)
                        continue;
                    if (!change.renamed_to.empty())
                        parameter.name = change.renamed_to;
                    if (!change.c_type.empty())
                        parameter.type = change.c_type;
                }
            }
            // The user saw the name from the debug information, not the generated one.
            bool known = false;
            for (auto& variable : result.variables) {
                if (variable.original_name != change.original_name &&
                    variable.renamed_to != change.original_name)
                    continue;
                known = known || variable.original_name == change.original_name;
                if (!change.renamed_to.empty())
                    variable.renamed_to = change.renamed_to;
                if (!change.c_type.empty())
                    variable.c_type = change.c_type;
            }
            if (!known)
                result.variables.push_back(change);
        }
    }
    if (signature.parameters) {
        std::string text;
        for (const auto& parameter : *signature.parameters) {
            // An array parameter reads as "char name[16]".
            const auto bracket = std::min(parameter.type.find('['), parameter.type.size());
            std::format_to(std::back_inserter(text), "{}{} {}{}", text.empty() ? "" : ", ",
                           parameter.type.substr(0, bracket), parameter.name,
                           parameter.type.substr(bracket));
        }
        if (signature.variadic)
            text += text.empty() ? "..." : ", ...";
        if (auto normalized = normalize_decompiler_signature_override(
                std::format("({})", text.empty() ? "void" : text)))
            result.signature_override = std::move(*normalized);
    }
    if (request.function_override && !request.function_override->signature_override.empty())
        result.signature_override = request.function_override->signature_override;
    if (result.empty())
        return std::nullopt;
    return result;
}

} // namespace viewer
