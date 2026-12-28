// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <peelf/foundation/error.hpp>
#include <peelf/symbols/index/call_records.hpp>

#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace peelf {
class IBinaryImage;
}

namespace peelf::index {

// IDs are local to the matched PDB, in TPI unless explicitly marked IPI.
// For embedded records, offset is relative to the containing record's payload.
struct TypeRecord {
    std::uint32_t id{};
    std::uint16_t leaf{};
    std::uint32_t offset{};
};

struct TypeRef {
    std::uint32_t type_id{};
    std::string name;
    std::optional<std::uint64_t> byte_size;
    std::uint16_t leaf{};
    std::optional<std::uint32_t> target_id;  // Referent, modified, element or storage type.
    std::optional<std::uint32_t> attributes; // Raw LF_POINTER or LF_MODIFIER flags.
};

struct TypeField {
    TypeRecord record;
    std::string kind, name; // member, static, nested
    TypeRef type;
    std::uint16_t attributes{};
    std::optional<std::uint64_t> offset;
    std::optional<std::uint8_t> bit_offset, bit_size;
};

struct TypeBase {
    TypeRecord record;
    TypeRef type;
    std::uint16_t attributes{};
    bool is_virtual{}, indirect{};
    std::optional<std::uint64_t> offset; // Non-virtual base only.
    std::optional<TypeRef> vbptr;
    // Raw CodeView values, not an absolute subobject offset or an RVA.
    std::optional<std::uint64_t> vbptr_offset, vbtable_displacement;
};

struct TypeMethod {
    TypeRecord record;
    // ordinary, virtual, static, friend, introducing, pure, pure_introducing or unknown.
    std::string name, property;
    std::uint16_t attributes{};
    std::uint32_t type_id{};
    std::optional<TypeRecord> overload;      // LF_METHODLIST entry
    std::optional<std::int32_t> slot_offset; // Introducing virtual, bytes.
    std::optional<CallSignature> signature;
    std::optional<std::uint32_t> class_id, this_id, return_type_id, argument_list_id;
    std::optional<std::int32_t> this_adjustment;
};

struct TypeShape {
    std::uint32_t type_id{};
    std::vector<std::uint8_t> descriptors;
};

struct TypeVfptr {
    TypeRecord record;
    TypeRef type;
    std::optional<std::int32_t> offset; // LF_VFUNCOFF only.
    std::optional<std::uint32_t> shape_id;
};

struct TypeEnumerator {
    TypeRecord record;
    std::string name;
    std::uint64_t value{}; // Sign-extended two's complement if is_signed.
    bool is_signed{};
};

struct TypeSource {
    TypeRecord record; // IPI
    std::uint32_t file_id{}, line{};
    std::optional<std::uint16_t> module;
    std::string path;
};

struct TypeDefinition {
    std::uint32_t type_id{};
    std::uint16_t leaf{}, properties{};
    // Keep the exact specialization spelling. Standard CodeView UDT leaves
    // have no independent template-argument list; never parse it from a name.
    std::string kind, name, unique_name;
    std::optional<std::uint64_t> byte_size;
    std::uint32_t field_list_id{}, shape_id{};
    std::optional<TypeRef> underlying;
    std::vector<TypeField> fields;
    std::vector<TypeBase> bases;
    std::vector<TypeMethod> methods;
    std::vector<TypeShape> shapes;
    std::vector<TypeVfptr> vfptrs;
    std::vector<TypeEnumerator> enumerators;
    std::vector<TypeSource> sources;
    std::optional<CallSignature> signature; // Direct procedure/method type query.
};

struct TypeLoss {
    std::string scope, code, needed;
    TypeRecord record;
    bool ipi{};
    std::uint32_t owner_id{}; // Containing definition, zero for a stream/search loss.
};

struct TypeDetails {
    std::vector<TypeRef> path;                // Followed pointer, modifier and alias chain.
    std::vector<TypeDefinition> declarations; // Forward records, never layouts.
    std::vector<TypeDefinition> definitions;
    std::vector<TypeLoss> losses;
    bool search_complete{true}; // Whether the candidate set is exhaustive.
    bool sources_complete{};    // False if omitted, absent or incomplete.
};

struct TablePublic {
    std::uint32_t stream{}, offset{};
    std::string name;
};

// Caller matches the PDB first and keeps its bytes alive and unchanged for
// the reader's lifetime. The result owns its data. An exact ID names only
// that record unless a wrapper/forward must be resolved. Name lookup retains
// all competing definitions. Disable source lookup for recursive base walks.
class PdbTypeReader {
  public:
    [[nodiscard]] static Result<PdbTypeReader> open(std::span<const std::uint8_t> pdb);
    [[nodiscard]] TypeDetails find(std::uint32_t type_id, bool sources = true) const;
    [[nodiscard]] TypeDetails find(std::string_view name, bool sources = true) const;
    [[nodiscard]] Result<std::vector<TablePublic>> table_publics(const IBinaryImage& image,
                                                                 std::uint64_t rva) const;

  private:
    struct Impl;
    explicit PdbTypeReader(std::shared_ptr<const Impl> impl);
    std::shared_ptr<const Impl> impl_;
};

} // namespace peelf::index
