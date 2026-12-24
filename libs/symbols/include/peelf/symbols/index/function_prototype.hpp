#pragma once

#include <string>
#include <vector>

namespace peelf {

struct PrototypeParameter {
    std::string name{}; // Empty when the debug information does not name it.
    std::string type{};
    // The same type with typedefs, enumerations and function types replaced by what the
    // processor passes. Empty when `type` already says that.
    std::string storage_type{};

    bool operator==(const PrototypeParameter&) const = default;
};

// How to call one function, as its debug information declares it.
struct FunctionPrototype {
    std::string return_type{};
    std::string return_storage_type{};
    std::vector<PrototypeParameter> parameters{}; // Includes `this` of a member function.
    bool variadic = false;
    std::string calling_convention{}; // Such as "__stdcall". Empty for the system's default.

    bool operator==(const FunctionPrototype&) const = default;
};

} // namespace peelf
