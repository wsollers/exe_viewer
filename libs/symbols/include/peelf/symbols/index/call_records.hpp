// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace peelf::index {

// Type IDs are scoped to the matched debug input. A missing parameter list is
// different from a recorded empty one. Parameters exclude the implicit object.
struct CallSignature {
    std::string type_id, convention, return_type, class_name;
    std::optional<std::uint32_t> parameter_count;
    std::vector<std::string> parameters;
    bool member{}, pointer{}, variadic{};
    // Empty if no names were recorded; otherwise parallel to parameters, with
    // an empty string for each unnamed slot. Never synthesize an object name.
    std::vector<std::string> parameter_names{};
    std::string object_name{};
    std::string parameter_name_basis{};
    // CodeView unique name or scoped Itanium type encoding, never the display name.
    std::string class_unique_name{};
    std::string class_type_id{};
    std::string first_pointee_unique_name{};
    std::string first_pointee_name{};
    std::string first_pointee_type_id{};
    // Static LF_MFUNCTION records have a class but no implicit argument.
    bool has_object{};
    bool implicit_receiver{}; // Unadjusted object pointer is the first ABI input.
    // Where in an object of the class the first ABI input points. Only
    // CodeView records it. Another place in a derived object can apply.
    std::optional<std::int32_t> receiver_adjustment{};
};

// Fixed RSP frame only. The first named local bounds the outgoing argument
// area from above; absence of locals does not imply register-only calls.
struct Win64Frame {
    std::uint32_t bytes{};
    std::optional<std::uint32_t> first_local;
};

struct FunctionType {
    std::string locator, unit, function;
    CallSignature signature;
    // Physical procedure only, never an inline copy or a partial signature.
    std::optional<std::uint64_t> complete_entry{};
    std::optional<Win64Frame> frame{};
};

struct DebugCallSite {
    std::string locator, unit, function;
    std::optional<std::uint64_t> site, return_site;
    CallSignature signature;
    std::string origin;
    std::optional<bool> tail;
    bool complete_signature{};
};

// Compiler relationships do not establish an instruction address or a direct edge.
struct CompilerRelation {
    std::string locator, unit, function, kind, type_id, name;
    std::optional<std::uint32_t> invocations;
    std::string owner_compiler_id; // A disjoint inline owner need not identify one instance.
};

struct DebugThunk {
    std::string locator, unit, name, kind;
    std::uint64_t start{}, size{};
    std::optional<std::uint64_t> target;
};

class CallRecordSink {
  public:
    virtual ~CallRecordSink() = default;
    virtual void function_type(const FunctionType&) = 0;
    virtual void call_site(const DebugCallSite&) = 0;
    virtual void compiler_relation(const CompilerRelation&) = 0;
    virtual void thunk(const DebugThunk&) = 0;
};
} // namespace peelf::index
