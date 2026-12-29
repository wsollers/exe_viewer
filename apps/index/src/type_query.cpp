// SPDX-License-Identifier: BSD-2-Clause
#include "export.hpp"
#include "type_detail.hpp"

#include <algorithm>
#include <bit>
#include <charconv>
#include <format>

namespace peelf::index {
namespace {
std::string boolean(bool value) { return value ? "true" : "false"; }
std::string value(std::string_view text) { return text.empty() ? "null" : quote(text); }
template <class T> std::string number(std::optional<T> n) {
    return n ? std::to_string(*n) : "null";
}
std::string id(std::uint32_t n, bool ipi = false) {
    return n ? quote((ipi ? "ipi:" : "tpi:") + std::to_string(n)) : "null";
}

template <class Items, class Encode> std::string array(const Items& items, Encode encode) {
    std::string result = "[";
    for (const auto& item : items) {
        if (result.size() > 1)
            result += ',';
        result += encode(item);
    }
    return result + ']';
}

std::string record(const TypeRecord& r, bool ipi = false) {
    return std::format(R"({{"id":{},"leaf":{},"offset":{}}})", id(r.id, ipi), r.leaf, r.offset);
}
std::string reference(const TypeRef& ref) {
    return std::format(
        R"({{"type_id":{},"name":{},"size":{},"leaf":{},"target_id":{},"attributes":{}}})",
        id(ref.type_id), value(ref.name), number(ref.byte_size), ref.leaf,
        id(ref.target_id.value_or(0)), number(ref.attributes));
}

std::string signature(const std::optional<CallSignature>& sig) {
    if (!sig)
        return "null";
    return std::format(
        R"({{"type_id":{},"class_name":{},"return_type":{},"convention":{},"parameters":{},"member":{},"variadic":{}}})",
        value(sig->type_id), value(sig->class_name), value(sig->return_type),
        value(sig->convention), sig->parameter_count ? array(sig->parameters, value) : "null",
        boolean(sig->member), boolean(sig->variadic));
}

std::string method(const TypeMethod& m) {
    return std::format(
        R"({{"record":{},"name":{},"type_id":{},"property":{},"attributes":{},"overload":{},"signature":{},"class_id":{},"this_id":{},"this_adjustment":{},"slot_offset":{},"return_type_id":{},"argument_list_id":{}}})",
        record(m.record), value(m.name), id(m.type_id), value(m.property), m.attributes,
        m.overload ? record(*m.overload) : "null", signature(m.signature),
        id(m.class_id.value_or(0)), id(m.this_id.value_or(0)), number(m.this_adjustment),
        number(m.slot_offset), id(m.return_type_id.value_or(0)),
        id(m.argument_list_id.value_or(0)));
}

std::string base_record(const TypeBase& base) {
    return std::format(
        R"({{"record":{},"type":{},"attributes":{},"virtual":{},"indirect":{},"offset":{},"vbptr":{},"vbptr_offset":{},"vbtable_displacement":{}}})",
        record(base.record), reference(base.type), base.attributes, boolean(base.is_virtual),
        boolean(base.indirect), number(base.offset), base.vbptr ? reference(*base.vbptr) : "null",
        number(base.vbptr_offset), number(base.vbtable_displacement));
}

std::string field_record(const TypeField& f) {
    return std::format(
        R"({{"record":{},"kind":{},"name":{},"type":{},"attributes":{},"offset":{},"bit_offset":{},"bit_size":{}}})",
        record(f.record), value(f.kind), value(f.name), reference(f.type), f.attributes,
        number(f.offset), number(f.bit_offset), number(f.bit_size));
}

// A decorated specialization is evidence for the spelling, not for the
// kind, identity, value or even the arity of its template parameters.
std::string specialization(std::string_view name) {
    const auto open = name.find('<');
    if (open == name.npos || !name.ends_with('>'))
        return "null";
    return std::format(
        R"({{"basis":"spelling_only","argument_text":{},"recorded_arguments":null,"needed":"Independent template argument records"}})",
        quote(name.substr(open + 1, name.size() - open - 2)));
}

std::string sources(sqlite3* db, const MatchedPdb& pair, const TypeDefinition& type,
                    std::size_t& remaining) {
    return array(type.sources, [&](const TypeSource& src) {
        std::string result = std::format(
            R"({{"record":{},"file_id":{},"module":{},"path":{},"line":{},"path_matches":[)",
            record(src.record, true), src.file_id, number(src.module), value(src.path), src.line);
        if (!src.path.empty() && remaining) {
            --remaining;
            Statement rows(db, R"sql(
                SELECT s.id,s.digest,s.unit_id FROM source s INDEXED BY source_path
                JOIN unit u ON u.id=s.unit_id WHERE s.path=? AND u.image_id=?
                ORDER BY s.id LIMIT 17)sql");
            rows.bind(1, src.path);
            rows.bind(2, pair.scope);
            unsigned count = 0;
            while (rows.next()) {
                if (++count > 16 || !remaining) {
                    result += R"(],"needed":"More source matches than the path lookup budget"})";
                    return result;
                }
                --remaining;
                if (count > 1)
                    result += ',';
                result +=
                    std::format(R"({{"source_id":{},"digest":{},"unit_id":{}}})",
                                quote(rows.text(0)), value(rows.text(1)), quote(rows.text(2)));
            }
        }
        if (result.back() == '[')
            return result +
                   R"(],"needed":"Matching source path in the image within the query budget"})";
        return result + "]}";
    });
}

std::string identity(const TypeDefinition& def) {
    return std::format(
        R"({{"type_id":{},"leaf":{},"properties":{},"kind":{},"name":{},"unique_name":{},"size":{})",
        id(def.type_id), def.leaf, def.properties, value(def.kind), value(def.name),
        value(def.unique_name), number(def.byte_size));
}

std::string definition(sqlite3* db, const MatchedPdb& pair, const PdbTypeReader& reader,
                       const TypeDefinition& def, std::size_t& remaining,
                       std::size_t& table_budget) {
    auto json = identity(def);
    json += R"(,"field_list_id":)" + id(def.field_list_id) + R"(,"shape_id":)" + id(def.shape_id);
    json += R"(,"specialization":)" + specialization(def.name);
    json += R"(,"fields":)" + array(def.fields, field_record);
    json += R"(,"bases":)" + array(def.bases, base_record);
    json += R"(,"methods":)" + array(def.methods, method);
    json += R"(,"signature":)" + signature(def.signature);
    json += R"(,"vfptrs":)" + array(def.vfptrs, [](const TypeVfptr& ptr) {
                return std::format(R"({{"record":{},"type":{},"offset":{},"shape_id":{}}})",
                                   record(ptr.record), reference(ptr.type), number(ptr.offset),
                                   id(ptr.shape_id.value_or(0)));
            });
    json += R"(,"shapes":)" + array(def.shapes, [](const TypeShape& shape) {
                return std::format(
                    R"({{"type_id":{},"descriptors":{}}})", id(shape.type_id),
                    array(shape.descriptors, [](auto item) { return std::to_string(item); }));
            });
    json +=
        R"(,"underlying":)" + (def.underlying ? reference(*def.underlying) : std::string("null"));
    json += R"(,"enumerators":)" + array(def.enumerators, [](const TypeEnumerator& e) {
                return std::format(
                    R"({{"record":{},"name":{},"value":{}}})", record(e.record), value(e.name),
                    e.is_signed ? std::to_string(std::bit_cast<std::int64_t>(e.value))
                                : std::to_string(e.value));
            });
    json += R"(,"sources":)" + sources(db, pair, def, remaining);
    if (def.sources.empty())
        json += R"(,"source_needed":"IPI UDT line and file identity for this definition")";
    json += R"(,"image_layout":)" + type_tables(db, pair, reader, def, remaining, table_budget);
    return json + "}";
}

std::uint32_t tpi(std::string_view text) {
    if (!text.starts_with("tpi:"))
        throw std::invalid_argument("Expected a PDB-scoped tpi:<decimal> ID");
    text.remove_prefix(4);
    std::uint32_t result{};
    const auto end = text.data() + text.size();
    const auto parsed = std::from_chars(text.data(), end, result);
    if (!result || parsed.ec != std::errc{} || parsed.ptr != end)
        throw std::invalid_argument("Expected a nonzero TPI index");
    return result;
}
} // namespace

TypePage append_type_detail(std::string& json, sqlite3* db, CodeProvenance& owners,
                            const MatchedPdb& pair, const PdbTypeReader& reader,
                            std::string_view name, std::string_view type, std::string_view site,
                            std::int64_t offset, std::int64_t limit) {
    const auto facts = type.empty() ? reader.find(name) : reader.find(tpi(type));
    const auto count = static_cast<std::int64_t>(facts.definitions.size());
    if (offset && offset >= count)
        throw std::invalid_argument("Type continuation exceeds the search result");
    const auto size = std::min(count - offset, limit);
    const auto page =
        std::span(facts.definitions)
            .subspan(static_cast<std::size_t>(offset), static_cast<std::size_t>(size));
    json += R"(,"pdb_sha256":)" + quote(pair.digest);
    json += R"(,"requested_name":)" + value(name) + R"(,"requested_id":)" + value(type);
    json += R"(,"search_complete":)" + boolean(facts.search_complete);
    json += R"(,"sources_complete":)" + boolean(facts.sources_complete);
    json += R"(,"path":)" + array(facts.path, reference);
    std::size_t remaining = 4096, table_budget = 64;
    json += R"(,"declarations":)" + array(facts.declarations, [&](const TypeDefinition& decl) {
                return identity(decl) + R"(,"sources":)" + sources(db, pair, decl, remaining) + "}";
            });
    json += R"(,"definition_count":)" + std::to_string(count);
    json += R"(,"definitions":)" + array(page, [&](const TypeDefinition& def) {
                return definition(db, pair, reader, def, remaining, table_budget);
            });
    json +=
        R"(,"type_gaps":)" + array(facts.losses, [](const TypeLoss& loss) {
            return std::format(R"({{"scope":{},"owner_id":{},"record":{},"code":{},"needed":{}}})",
                               quote(loss.scope), id(loss.owner_id), record(loss.record, loss.ipi),
                               quote(loss.code), quote(loss.needed));
        });
    if (!count)
        json +=
            R"(,"needed":"A full definition in the matched PDB for this record or exact qualified name")";
    if (!site.empty()) {
        json += R"(,"dispatch":)";
        if (count == 1 && facts.search_complete &&
            std::ranges::all_of(facts.losses, [](const auto& loss) { return loss.ipi; }))
            json += type_dispatch(db, owners, pair, reader, site, &facts.definitions.front());
        else
            json += std::format(
                R"({{"site":{},"runtime_proof":false,"status":"unknown","needed":"One unambiguous static receiver type with complete layout and search"}})",
                quote(site));
    }
    TypePage result{count > 0, facts.search_complete, {}};
    if (offset + size < count)
        result.next = offset + size;
    return result;
}
} // namespace peelf::index
