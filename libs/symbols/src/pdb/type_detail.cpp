// SPDX-License-Identifier: BSD-2-Clause
#include "type_detail_reader.hpp"

#include <peelf/foundation/parse_budget.hpp>

#include <algorithm>
#include <array>
#include <map>
#include <set>
#include <utility>

namespace peelf::codeview {
namespace {
using namespace index;
using Status = TypeAccess::Status;
using Scratch = std::vector<std::uint8_t>;
constexpr std::size_t kDepth = 16u;
constexpr std::size_t kMatches = 64u;
constexpr std::size_t kContinuations = 64u;
constexpr std::size_t kPathBytes = 64u << 10;

std::string_view tag_kind(std::uint16_t leaf) {
    switch (leaf) {
    case kLfClass:
        return "class";
    case kLfStructure:
        return "struct";
    case kLfInterface:
        return "interface";
    case kLfUnion:
        return "union";
    case kLfEnum:
        return "enum";
    default:
        return {};
    }
}

// A failed field invalidates its record, not just that individual value.
struct Cursor {
    std::span<const std::uint8_t> data;
    std::size_t pos{};
    bool valid{true};

    std::uint16_t u16() {
        if (!valid || data.size() - pos < 2u) {
            valid = false;
            return 0;
        }
        const auto value = static_cast<std::uint16_t>(data[pos] | (data[pos + 1u] << 8u));
        pos += 2u;
        return value;
    }

    std::uint32_t u32() {
        const auto low = u16();
        return low | (static_cast<std::uint32_t>(u16()) << 16u);
    }

    std::string_view text() {
        if (!valid || pos == data.size()) {
            valid = false;
            return {};
        }
        const auto tail = data.subspan(pos);
        const auto end = std::ranges::find(tail, std::uint8_t{});
        if (end == tail.end()) {
            valid = false;
            return {};
        }
        const auto size = static_cast<std::size_t>(end - tail.begin());
        pos += size + 1u;
        return {reinterpret_cast<const char*>(tail.data()), size};
    }

    std::uint64_t number() {
        const auto value = integer(data, pos);
        if (!value || (value->is_signed && static_cast<std::int64_t>(value->value) < 0)) {
            valid = false;
            return 0;
        }
        return value->value;
    }

    bool end() {
        while (valid && pos < data.size() && data[pos] >= 0xf0u) {
            const auto n = std::max(1u, data[pos] & 15u);
            if (n > data.size() - pos) {
                valid = false;
                break;
            }
            pos += n;
        }
        if (data.size() - pos <= 3u &&
            std::ranges::all_of(data.subspan(pos), [](auto b) { return b == 0; }))
            pos = data.size();
        return pos == data.size();
    }
};

// These views never outlive their single scan callback or lookup scratch.
struct Tag {
    std::uint16_t properties{}, count{};
    std::uint32_t fields{}, shape{}, underlying{};
    std::optional<std::uint64_t> size;
    std::string_view name, unique;

    bool forward() const { return (properties & kCvPropForwardRef) != 0; }
};

std::optional<Tag> tag_header(Leaf leaf) {
    Cursor c{leaf.data};
    Tag tag;
    tag.count = c.u16();
    tag.properties = c.u16();
    if (leaf.kind == kLfEnum)
        tag.underlying = c.u32();
    tag.fields = c.u32();
    if (leaf.kind != kLfUnion && leaf.kind != kLfEnum) {
        c.u32(); // Obsolete derivation list.
        tag.shape = c.u32();
    }
    if (leaf.kind != kLfEnum) {
        const auto size = c.number();
        if (!tag.forward())
            tag.size = size;
    }
    tag.name = c.text();
    if (tag.properties & kCvPropUniqueName) {
        tag.unique = c.text();
        if (tag.unique.empty())
            return {};
    }
    if (!c.valid)
        return {};
    return tag;
}

bool same_family(std::uint16_t a, std::uint16_t b) {
    return a == b || ((a == kLfClass || a == kLfStructure) && (b == kLfClass || b == kLfStructure));
}

struct ArrayHeader {
    std::uint32_t element{};
    std::uint64_t size{};
    std::string_view name;
};

std::optional<ArrayHeader> array_header(Leaf leaf) {
    Cursor c{leaf.data};
    ArrayHeader array;
    array.element = c.u32();
    c.u32(); // Index type.
    array.size = c.number();
    array.name = c.text();
    if (!c.valid)
        return {};
    return array;
}

class Decoder {
  public:
    explicit Decoder(TypeAccess& types) : types_(types) {}

    TypeDetails run(std::optional<std::uint32_t> id, std::string_view name, bool sources) {
        if (id)
            select(*id);
        else if (!name.empty())
            search(name, nullptr);
        else
            loss("search", {}, "empty-name", "Exact qualified type name");
        if (result_.definitions.empty() && !result_.declarations.empty()) {
            const auto& decl = result_.declarations.front();
            loss("layout", {decl.type_id, decl.leaf}, "unresolved-forward",
                 "A matching complete type definition");
        }
        for (auto& type : result_.definitions) {
            owner_ = type.type_id;
            if (exhausted({type.type_id, type.leaf}))
                break;
            if (type.shape_id)
                shape(type, type.shape_id);
            if (type.field_list_id)
                fields(type);
        }
        owner_ = 0;
        if (sources && !output_.exhausted() && !types_.limited())
            locations();
        return std::move(result_);
    }

  private:
    TypeAccess& types_;
    TypeDetails result_;
    std::uint32_t owner_{};
    detail::ParseBudget output_{8u << 20}, strings_{1u << 20};
    std::set<std::pair<std::uint32_t, std::uint32_t>> seen_shapes_;

    void loss(std::string_view scope, TypeRecord record, std::string_view code,
              std::string_view needed) {
        const bool ipi = scope == "source";
        if (ipi)
            result_.sources_complete = false;
        if (scope == "search")
            result_.search_complete = false;
        if (result_.losses.size() < 128u) {
            result_.losses.push_back(
                {std::string(scope), std::string(code), std::string(needed), record, ipi, owner_});
        } else if (result_.losses.size() == 128u) {
            result_.losses.push_back(
                {"diagnostics", "resource-limit", "More diagnostic slots", record, ipi, owner_});
        }
    }

    bool exhausted(TypeRecord record, std::uint64_t bytes = 0, std::string_view scope = "layout") {
        if (!types_.limited() && output_.charge(bytes))
            return false;
        loss(scope, record, "resource-limit", "Smaller type graph or larger detail budget");
        return true;
    }

    void status(Status state, std::string_view scope, TypeRecord record, std::string_view needed) {
        if (state != Status::Complete)
            loss(scope, record,
                 state == Status::Limited || types_.limited() ? "resource-limit"
                 : state == Status::Malformed                 ? "malformed-record"
                                                              : "unsupported-record",
                 needed);
    }

    bool save(TypeRecord record, const Tag& tag) {
        auto& list = tag.forward() ? result_.declarations : result_.definitions;
        if (list.size() == kMatches) {
            loss("search", record, "result-limit", "Fewer matching types or a more specific ID");
            return tag.forward();
        }
        if (exhausted(record, sizeof(TypeDefinition) + tag.name.size() + tag.unique.size(),
                      "search"))
            return false;
        auto& type = list.emplace_back();
        type.type_id = record.id;
        type.leaf = record.leaf;
        type.kind = tag_kind(record.leaf);
        type.name = tag.name;
        type.unique_name = tag.unique;
        type.properties = tag.properties;
        type.byte_size = tag.size;
        if (!tag.forward()) {
            type.field_list_id = tag.fields;
            type.shape_id = tag.shape;
            owner_ = type.type_id;
            if (type.leaf == kLfEnum) {
                type.underlying = reference(tag.underlying);
                type.byte_size = type.underlying->byte_size;
                if (exhausted(record, type.underlying->name.size()))
                    type.underlying.reset();
            }
            if (tag.count && !tag.fields)
                loss("layout", record, "missing-field-list", "Nonzero LF_FIELDLIST index");
            owner_ = 0;
        }
        return true;
    }

    void search(std::string_view name, const TypeDefinition* forward) {
        TypeRecord stopped;
        bool full = false;
        const auto visit = [&](std::uint32_t id, Leaf leaf) {
            const TypeRecord record{id, leaf.kind};
            if (tag_kind(leaf.kind).empty()) {
                loss("search", record, "unsupported-tag", "Supported UDT record version");
                return true;
            }
            if (forward && !same_family(forward->leaf, leaf.kind))
                return true;
            const auto tag = tag_header(leaf);
            if (!tag) {
                loss("search", record, "malformed-tag", "Complete UDT header and recorded names");
                return true;
            }
            if (forward && tag->forward())
                return true;
            const bool match = forward && !forward->unique_name.empty()
                                   ? tag->unique == forward->unique_name
                                   : tag->name == name;
            full = match && !save(record, *tag);
            return !full;
        };
        const auto state = types_.scan(false, visit, stopped);
        if (!full)
            status(state, "search", stopped, "Complete TPI definition search");
    }

    void select(std::uint32_t id) {
        Scratch scratch;
        for (std::size_t depth = 0; depth < kDepth; ++depth) {
            if (std::ranges::find(result_.path, id, &TypeRef::type_id) != result_.path.end()) {
                loss("search", {id}, "type-cycle", "Acyclic type wrappers");
                return;
            }
            if (id && id < 0x1000u) {
                auto type = reference(id);
                if (!result_.losses.empty()) {
                    loss("search", {id}, "unsupported-builtin", "Recognized CodeView primitive");
                    return;
                }
                auto& def = result_.definitions.emplace_back();
                def.type_id = id;
                def.name = std::move(type.name);
                def.kind = "builtin";
                def.byte_size = type.byte_size;
                return;
            }
            const auto leaf = types_.lookup(id, scratch);
            const TypeRecord record{id, leaf.kind};
            if (exhausted(record, 0, "search"))
                return;
            if (leaf.kind == kLfModifier || leaf.kind == kLfPointer || leaf.kind == kLfAlias) {
                auto type = reference(id);
                if (!type.target_id) {
                    loss("search", record, "invalid-wrapper", "Recorded target type");
                    return;
                }
                if (exhausted(record, sizeof(type) + type.name.size(), "search"))
                    return;
                id = *type.target_id;
                result_.path.push_back(std::move(type));
                continue;
            }
            if (leaf.kind == kLfArray) {
                const auto array = array_header(leaf);
                if (!array) {
                    loss("search", record, "malformed-array", "Complete LF_ARRAY record");
                    return;
                }
                auto& def = result_.definitions.emplace_back();
                def.type_id = id;
                def.leaf = leaf.kind;
                def.kind = "array";
                def.name = array->name;
                def.byte_size = array->size;
                def.underlying = reference(array->element);
                return;
            }
            if (leaf.kind == kLfProcedure || leaf.kind == kLfMFunction) {
                auto& def = result_.definitions.emplace_back();
                def.type_id = id;
                def.leaf = leaf.kind;
                def.kind = leaf.kind == kLfProcedure ? "procedure" : "member_function";
                def.signature = signature(record);
                return;
            }
            if (tag_kind(leaf.kind).empty()) {
                loss("search", record, leaf.kind ? "unsupported-type" : "missing-type",
                     "Supported TPI type record at this index");
                return;
            }
            const auto tag = tag_header(leaf);
            if (!tag) {
                loss("search", record, "malformed-tag", "Complete UDT header and recorded names");
                return;
            }
            if (save(record, *tag) && tag->forward()) {
                const auto& decl = result_.declarations.front();
                if (decl.name.empty() && decl.unique_name.empty())
                    loss("search", record, "unnamed-forward", "UDT name or unique name");
                else
                    search(decl.name, &decl);
            }
            return;
        }
        loss("search", {id}, "resource-limit", "Shorter type wrapper chain");
    }

    TypeRef reference(std::uint32_t id, TypeField* field = nullptr, std::size_t depth = 0) {
        TypeRef ref;
        ref.type_id = id;
        if (depth == kDepth || !id) {
            loss("reference", {id}, id ? "resource-limit" : "missing-type", "Finite type chain");
            return ref;
        }
        Scratch scratch;
        if (id >= 0x1000u) {
            const auto leaf = types_.lookup(id, scratch);
            ref.leaf = leaf.kind;
            const TypeRecord record{id, leaf.kind};
            Cursor c{leaf.data};
            if (!tag_kind(leaf.kind).empty()) {
                if (const auto tag = tag_header(leaf)) {
                    ref.name = tag->name;
                    ref.byte_size = tag->size;
                } else {
                    loss("reference", record, "malformed-tag", "Complete referenced UDT");
                }
                return ref;
            }
            if (leaf.kind == kLfPointer) {
                const auto target = c.u32();
                const auto flags = c.u32();
                if (c.valid) {
                    ref.attributes = flags;
                    if (const auto size = (flags >> 13u) & 63u)
                        ref.byte_size = size;
                    const auto mode = (flags >> 5u) & 7u;
                    if (mode != 0 && mode != 1 && mode != 4) {
                        loss("reference", record, "unsupported-pointer", "Supported pointer mode");
                        return ref;
                    }
                    ref.target_id = target;
                }
            } else if (leaf.kind == kLfBitfield || leaf.kind == kLfModifier ||
                       leaf.kind == kLfAlias) {
                const auto target = c.u32();
                const auto attrs = leaf.kind == kLfAlias ? 0u : c.u16();
                const auto alias = leaf.kind == kLfAlias ? c.text() : std::string_view{};
                if (!c.valid) {
                    loss("reference", record, "malformed-wrapper", "Complete type wrapper");
                    return ref;
                }
                ref.target_id = target;
                auto base = reference(target, field, depth + 1u);
                ref.byte_size = base.byte_size;
                ref.name = std::move(base.name);
                if (leaf.kind == kLfBitfield && field) {
                    field->bit_size = static_cast<std::uint8_t>(attrs);
                    field->bit_offset = static_cast<std::uint8_t>(attrs >> 8u);
                } else if (leaf.kind == kLfAlias) {
                    ref.name = alias;
                } else if (leaf.kind == kLfModifier) {
                    ref.attributes = attrs;
                    if (attrs & 4u)
                        ref.name.insert(0, "__unaligned ");
                    if (attrs & 2u)
                        ref.name.insert(0, "volatile ");
                    if (attrs & 1u)
                        ref.name.insert(0, "const ");
                }
                return ref;
            } else if (leaf.kind == kLfArray) {
                if (const auto array = array_header(leaf)) {
                    ref.target_id = array->element;
                    ref.byte_size = array->size;
                } else {
                    loss("reference", record, "malformed-array", "Complete LF_ARRAY record");
                    return ref;
                }
            }
        }
        status(types_.describe(ref), "reference", {id, ref.leaf}, "Supported recorded type name");
        return ref;
    }

    std::optional<CallSignature> signature(TypeRecord record) {
        CallSignature sig;
        const auto state = types_.signature(record.id, sig);
        status(state, "signature", record, "Complete procedure type and arguments");
        if (sig.convention.empty())
            return {};
        auto bytes = sizeof(sig) + sig.type_id.size() + sig.convention.size() +
                     sig.return_type.size() + sig.class_name.size() + sig.class_unique_name.size() +
                     sig.class_type_id.size() + sig.first_pointee_unique_name.size() +
                     sig.first_pointee_name.size() + sig.first_pointee_type_id.size() +
                     sig.parameters.size() * sizeof(std::string);
        for (const auto& p : sig.parameters)
            bytes += p.size();
        if (exhausted(record, bytes, "signature"))
            return {};
        return sig;
    }

    void shape(TypeDefinition& type, std::uint32_t id);
    void fields(TypeDefinition& type);
    void method(TypeDefinition& type, TypeMethod entry, std::string_view name);
    void overloads(TypeDefinition& type, TypeRecord record, std::uint16_t count, std::uint32_t list,
                   std::string_view name);
    bool item_string(std::uint32_t id, std::string& path, std::size_t depth);
    void locations();
};

void Decoder::shape(TypeDefinition& type, std::uint32_t id) {
    if (!seen_shapes_.emplace(type.type_id, id).second)
        return;
    Scratch scratch;
    const auto leaf = types_.lookup(id, scratch);
    const TypeRecord record{id, leaf.kind};
    Cursor c{leaf.data};
    const auto count = c.u16();
    if (leaf.kind != kLfVtShape || !c.valid || (count + 1u) / 2u > c.data.size() - c.pos) {
        loss("shape", record, "invalid-shape", "LF_VTSHAPE with all four-bit descriptors");
        return;
    }
    if (exhausted(record, sizeof(TypeShape) + count))
        return;
    auto& table = type.shapes.emplace_back();
    table.type_id = id;
    table.descriptors.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        const auto byte = c.data[c.pos + i / 2u];
        table.descriptors.push_back(static_cast<std::uint8_t>(i % 2u ? byte & 15u : byte >> 4u));
    }
}

std::uint16_t property(std::uint16_t attributes) { return (attributes >> 2u) & 7u; }

void slot(Cursor& c, TypeMethod& entry) {
    const auto kind = property(entry.attributes);
    if (kind == 4u || kind == 6u)
        entry.slot_offset = static_cast<std::int32_t>(c.u32());
}

void Decoder::method(TypeDefinition& type, TypeMethod entry, std::string_view name) {
    constexpr std::array properties{"ordinary",    "virtual", "static",           "friend",
                                    "introducing", "pure",    "pure_introducing", "unknown"};
    const auto record = entry.overload.value_or(entry.record);
    if (exhausted(record, sizeof(entry) + name.size()))
        return;
    entry.name = name;
    entry.property = properties[property(entry.attributes)];
    if (entry.property == "unknown")
        loss("method", record, "unknown-property", "Supported CodeView method property");
    Scratch scratch;
    const auto leaf = types_.lookup(entry.type_id, scratch);
    const bool member = leaf.kind == kLfMFunction;
    if ((member || leaf.kind == kLfProcedure) && leaf.data.size() >= (member ? 24u : 12u)) {
        Cursor c{leaf.data};
        entry.return_type_id = c.u32();
        if (member) {
            entry.class_id = c.u32();
            entry.this_id = c.u32();
        }
        c.u32(); // Calling convention, flags and argument count.
        entry.argument_list_id = c.u32();
        if (member)
            entry.this_adjustment = static_cast<std::int32_t>(c.u32());
    }
    entry.signature = signature({entry.type_id, leaf.kind});
    type.methods.push_back(std::move(entry));
}

void Decoder::overloads(TypeDefinition& type, TypeRecord record, std::uint16_t count,
                        std::uint32_t list, std::string_view name) {
    Scratch scratch;
    const auto leaf = types_.lookup(list, scratch);
    TypeRecord at{list, leaf.kind};
    Cursor c{leaf.data};
    if (!count || leaf.kind != kLfMethodList) {
        loss("method", at, "invalid-overload-list", "Nonempty LF_METHODLIST");
        return;
    }
    for (std::uint32_t i = 0; i < count; ++i) {
        at.offset = static_cast<std::uint32_t>(c.pos);
        TypeMethod entry;
        entry.record = record;
        entry.overload = at;
        entry.attributes = c.u16();
        c.u16(); // Padding between attributes and type index.
        entry.type_id = c.u32();
        slot(c, entry);
        if (!c.valid)
            break;
        method(type, std::move(entry), name);
        if (exhausted(at))
            return;
    }
    if (!c.end() || !c.valid)
        loss("method", at, "invalid-overload-count", "Consistent LF_METHOD and LF_METHODLIST");
}

void Decoder::fields(TypeDefinition& type) {
    std::set<std::uint32_t> seen;
    auto next = type.field_list_id;
    Scratch scratch;
    while (next) {
        const auto id = std::exchange(next, 0u);
        if (seen.size() == kContinuations || !seen.insert(id).second) {
            loss("layout", {id, kLfFieldList},
                 seen.size() == kContinuations ? "resource-limit" : "field-list-cycle",
                 "Acyclic LF_INDEX chain within the continuation budget");
            return;
        }
        const auto leaf = types_.lookup(id, scratch);
        TypeRecord at{id, leaf.kind};
        if (leaf.kind != kLfFieldList) {
            loss("layout", at, "missing-field-list", "Valid LF_FIELDLIST type");
            return;
        }
        Cursor c{leaf.data};
        while (c.valid && !c.end()) {
            if (exhausted(at))
                return;
            at.offset = static_cast<std::uint32_t>(c.pos);
            at.leaf = c.u16();
            const auto attrs = c.u16();
            if (!c.valid)
                break;
            if (at.leaf == kLfEnumerate) {
                const auto number = integer(c.data, c.pos);
                const auto name = c.text();
                if (!number || !c.valid) {
                    c.valid = false;
                    break;
                }
                if (exhausted(at, sizeof(TypeEnumerator) + name.size()))
                    return;
                type.enumerators.push_back(
                    {at, std::string(name), number->value, number->is_signed});
                continue;
            }
            if (at.leaf == kLfIndex16 || at.leaf == kLfIndex) {
                next = at.leaf == kLfIndex16 ? attrs : c.u32();
                if (!next || !c.end() || !c.valid) {
                    loss("layout", at, "invalid-continuation", "Terminal LF_INDEX and target");
                    return;
                }
                break;
            }
            const auto target = c.u32();
            switch (at.leaf) {
            case kLfMember:
            case kLfStMember:
            case kLfNestType:
            case kLfNestTypeEx: {
                TypeField field;
                field.record = at;
                field.attributes = attrs;
                field.kind = at.leaf == kLfMember     ? "member"
                             : at.leaf == kLfStMember ? "static"
                                                      : "nested";
                if (at.leaf == kLfMember)
                    field.offset = c.number();
                const auto name = c.text();
                if (!c.valid)
                    break;
                field.type = reference(target, &field);
                if (exhausted(at, sizeof(field) + name.size() + field.type.name.size()))
                    return;
                field.name = name;
                type.fields.push_back(std::move(field));
                break;
            }
            case kLfBClass:
            case kLfBInterface:
            case kLfVBClass:
            case kLfIVBClass: {
                TypeBase base;
                base.record = at;
                base.attributes = attrs;
                base.indirect = at.leaf == kLfIVBClass;
                base.is_virtual = base.indirect || at.leaf == kLfVBClass;
                if (base.is_virtual) {
                    const auto vbptr = c.u32();
                    base.vbptr_offset = c.number();
                    base.vbtable_displacement = c.number();
                    if (c.valid)
                        base.vbptr = reference(vbptr);
                } else {
                    base.offset = c.number();
                }
                if (!c.valid)
                    break;
                base.type = reference(target);
                if (exhausted(at, sizeof(base) + base.type.name.size() +
                                      (base.vbptr ? base.vbptr->name.size() : 0u)))
                    return;
                type.bases.push_back(std::move(base));
                break;
            }
            case kLfVFuncTab:
            case kLfVFuncOff: {
                TypeVfptr ptr;
                ptr.record = at;
                ptr.type.type_id = target;
                if (at.leaf == kLfVFuncOff)
                    ptr.offset = static_cast<std::int32_t>(c.u32());
                if (!c.valid)
                    break;
                Scratch ptr_scratch;
                const auto pointer = types_.lookup(target, ptr_scratch);
                ptr.type.leaf = pointer.kind;
                if (pointer.kind == kLfPointer && pointer.data.size() >= 8u) {
                    Cursor p{pointer.data};
                    ptr.type.target_id = p.u32();
                    ptr.shape_id = ptr.type.target_id;
                    ptr.type.attributes = p.u32();
                    if (const auto size = (*ptr.type.attributes >> 13u) & 63u)
                        ptr.type.byte_size = size;
                } else if (pointer.kind == kLfVtShape) {
                    ptr.shape_id = target;
                } else {
                    loss("shape", {target, pointer.kind}, "invalid-vfptr", "Recorded vfptr type");
                }
                if (ptr.shape_id)
                    shape(type, *ptr.shape_id);
                if (exhausted(at, sizeof(ptr)))
                    return;
                type.vfptrs.push_back(std::move(ptr));
                break;
            }
            case kLfOneMethod: {
                TypeMethod entry;
                entry.record = at;
                entry.attributes = attrs;
                entry.type_id = target;
                slot(c, entry);
                const auto name = c.text();
                if (c.valid)
                    method(type, std::move(entry), name);
                break;
            }
            case kLfMethod: {
                const auto name = c.text();
                if (c.valid)
                    overloads(type, at, attrs, target, name);
                break;
            }
            case kLfFriendFcn:
            case kLfFriendClass:
                if (at.leaf == kLfFriendFcn)
                    c.text();
                loss("layout", at, "unsupported-friend", "Friend declaration semantics");
                break;
            default:
                // Embedded leaves have no lengths; guessing where to resume
                // could turn arbitrary name bytes into invented fields.
                loss("layout", at, "unsupported-field", "Decoder for this field-list leaf");
                return;
            }
        }
        if (!c.valid) {
            loss("layout", at, "malformed-field", "Complete field-list entry and padding");
            return;
        }
    }
}

bool Decoder::item_string(std::uint32_t id, std::string& path, std::size_t depth) {
    if (depth == kDepth || !strings_.charge(32u))
        return false;
    Scratch scratch;
    const auto leaf = types_.lookup(id, scratch, true);
    if (leaf.kind != kLfStringId)
        return false;
    Cursor c{leaf.data};
    const auto prefix = c.u32();
    const auto text = c.text();
    if (!c.valid)
        return false;
    if (prefix) {
        Scratch list_scratch;
        const auto list = types_.lookup(prefix, list_scratch, true);
        Cursor items{list.data};
        const auto count = items.u32();
        if (list.kind != kLfSubstrList || !items.valid || count > (items.data.size() - 4u) / 4u)
            return false;
        for (std::uint32_t i = 0; i < count; ++i) {
            if (!item_string(items.u32(), path, depth + 1u))
                return false;
        }
    }
    if (text.size() > kPathBytes - path.size() || !strings_.charge(text.size()))
        return false;
    path.append(text);
    return true;
}

void Decoder::locations() {
    std::map<std::uint32_t, TypeDefinition*> targets;
    for (auto* list : {&result_.definitions, &result_.declarations}) {
        for (auto& type : *list) {
            if (!tag_kind(type.leaf).empty())
                targets.emplace(type.type_id, &type);
        }
    }
    if (targets.empty())
        return;
    result_.sources_complete = true;
    TypeRecord stopped;
    const auto visit = [&](std::uint32_t id, Leaf leaf) {
        TypeSource source;
        source.record = {id, leaf.kind};
        Cursor c{leaf.data};
        const auto target = c.u32();
        if (!c.valid) {
            loss("source", source.record, "missing-owner", "IPI UDT source owner");
            return true;
        }
        const auto match = targets.find(target);
        if (match == targets.end())
            return true;
        owner_ = target;
        source.file_id = c.u32();
        source.line = c.u32();
        if (leaf.kind == kLfUdtModSrcLine)
            source.module = c.u16();
        if (!c.valid) {
            loss("source", source.record, "truncated-location", "Complete IPI UDT source record");
        } else {
            if (source.module || source.file_id < 0x1000u)
                source.path = types_.filename(source.file_id);
            else if (!item_string(source.file_id, source.path, 0u))
                source.path.clear();
            if (source.path.empty())
                loss("source", source.record,
                     strings_.exhausted() ? "resource-limit" : "unresolved-filename",
                     "Recorded source string for this file ID");
            if (!source.line)
                loss("source", source.record, "missing-line", "Nonzero recorded source line");
            if (exhausted(source.record, sizeof(source) + source.path.size(), "source"))
                return false;
            match->second->sources.push_back(std::move(source));
        }
        owner_ = 0;
        return true;
    };
    const auto state = types_.scan(true, visit, stopped);
    status(state, "source", stopped, "IPI stream with complete UDT source mappings");
}

} // namespace

bool candidate(std::uint16_t kind, bool ipi) {
    if (ipi)
        return kind == kLfUdtSrcLine || kind == kLfUdtModSrcLine;
    // Account for the older Pascal-name/16-bit tags and extended UDT records.
    return !tag_kind(kind).empty() || (kind >= 4u && kind <= 7u) ||
           (kind >= 0x1004u && kind <= 0x1007u) || (kind >= 0x1608u && kind <= 0x160bu);
}

index::TypeDetails read_types(TypeAccess& types, std::optional<std::uint32_t> id,
                              std::string_view name, bool sources) {
    return Decoder(types).run(id, name, sources);
}
} // namespace peelf::codeview
