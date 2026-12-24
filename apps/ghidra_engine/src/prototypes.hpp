#pragma once

#include "job.hpp"

#include <architecture.hh>

#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace ghidra_engine {

// Turns C type names from debug information into the engine's types. Structures are
// created on first use, because a program can describe thousands that one function ignores.
class TypeResolver {
  public:
    TypeResolver(ghidra::Architecture& architecture, bool windows, const std::vector<Type>& types);

    // Null when the text is not a type this resolver understands.
    // A pointer to an unknown type becomes a pointer to void.
    [[nodiscard]] ghidra::Datatype* resolve(std::string_view text);
    [[nodiscard]] ghidra::Datatype* undefined(std::uint64_t size);

    // Parses "(int count, char *name)". `outtype` is null when the return type is unknown.
    [[nodiscard]] std::optional<ghidra::PrototypePieces>
    prototype(const std::string& name, std::string_view return_type, std::string_view parameters);

    // Null when a type is unknown, or when only the compiler knows how it passes one.
    [[nodiscard]] std::optional<ghidra::PrototypePieces> prototype(const std::string& name,
                                                                   const Prototype& declared);

    // The declaration of a common C or Windows library function.
    [[nodiscard]] std::optional<ghidra::PrototypePieces> library_prototype(const std::string& name);

  private:
    [[nodiscard]] ghidra::Datatype* resolve(std::string_view text, bool accept_unknown_targets);
    [[nodiscard]] ghidra::Datatype* passed_type(const Declaration& declaration);
    [[nodiscard]] bool is_composite(std::string_view text) const;
    [[nodiscard]] ghidra::Datatype* bytes(std::uint64_t size);
    [[nodiscard]] ghidra::Datatype* base_type(std::string_view name);
    [[nodiscard]] ghidra::Datatype* composite(const Type& type);

    ghidra::Architecture& architecture_;
    bool windows_;
    std::unordered_map<std::string_view, const Type*> declared_;
    std::unordered_map<const Type*, ghidra::Datatype*> composites_;
};

// The names Ghidra users know, instead of the engine's own int4 and xunknown8.
void create_core_types(ghidra::TypeFactory& types);

} // namespace ghidra_engine
