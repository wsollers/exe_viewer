// SPDX-License-Identifier: BSD-2-Clause
#include "call_description.hpp"
#include "export.hpp"
#include "type_detail.hpp"

#include <peelf/analysis/graphs/receiver_flow.hpp>
#include <peelf/foundation/endian_reader.hpp>

#include <algorithm>
#include <format>
#include <ranges>

namespace peelf::index {
namespace {
using Address = std::uint64_t;
std::string text(std::string_view s) { return s.empty() ? "null" : quote(s); }
std::string integer(Statement& s, int col) {
    return sqlite3_column_type(s.get(), col) == SQLITE_NULL
               ? "null"
               : std::to_string(sqlite3_column_int64(s.get(), col));
}
void add(std::string& list, std::string item) {
    if (list.back() != '[')
        list += ',';
    list += item;
}

// Do not demangle to compare identities: the CodeView unique name and MSVC
// RTTI descriptor carry the same decorated name, including qualifications.
constexpr auto slots = R"sql(
    SELECT s.byte_offset,s.slot,s.raw_value,s.target,s.thunk,s.final_target,
           s.body_id,s.evidence_id,s.thunk_evidence_id,n.spelling,i.id,
           f.class_name,f.type_id,f.evidence_id
    FROM vtable_slot s LEFT JOIN instance i ON i.body_id=s.body_id AND i.kind='standalone'
    LEFT JOIN name n ON n.definition_id=i.definition_id AND n.kind='original'
    LEFT JOIN function_type f ON f.instance_id=i.id
    WHERE s.image_id=? AND s.address_point=? AND s.class_rva=?
)sql";

std::string slot_json(Statement& s, const TypeDefinition& owner, std::string_view endpoint = {}) {
    const auto name = s.text(9);
    std::string link = "null";
    if (s.text(11) == owner.name && name.starts_with(owner.name + "::")) {
        const auto method_name = name.substr(owner.name.size() + 2);
        for (const auto& m : owner.methods) {
            if (m.name != method_name || std::format("tpi:{}", m.type_id) != s.text(12))
                continue;
            if (link != "null") {
                link = "null";
                break;
            }
            link =
                std::format(R"({{"field_list_id":"tpi:{}","offset":{},"property":{},"role":{}}})",
                            m.record.id, m.record.offset, quote(m.property),
                            m.property == "virtual"       ? "\"override\""
                            : m.property == "introducing" ? "\"introducing\""
                                                          : "null");
        }
    }
    return std::format(
        R"({{"offset":{},"slot_rva":{},"raw_value":{},"raw_target":{},"thunk":{},"final_target":{},"body_id":{},"slot_evidence":{},"thunk_evidence":{},"name":{},"instance_id":{},"implementation_class":{},"method_type_id":{},"signature_evidence":{},"method_record":{}{},"needed":{}}})",
        integer(s, 0), text(s.text(1)), text(s.text(2)), text(s.text(3)), text(s.text(4)),
        text(s.text(5)), text(s.text(6)), text(s.text(7)), text(s.text(8)), text(name),
        text(s.text(10)), text(s.text(11)), text(s.text(12)), text(s.text(13)), link, endpoint,
        s.text(5).empty()                   ? "\"Resolved slot or thunk target\""
        : s.text(6).empty() || name.empty() ? "\"Named body at the exact entry RVA\""
        : link == "null" ? "\"Unique declaring method record; consult the implementation class for "
                           "inherited slots\""
                         : "null");
}

struct Body {
    std::string id, instance, locator, name, owner;
    Address entry{}, end{};
    std::span<const std::uint8_t> bytes;
};

Result<Body> procedure(sqlite3* db, const MatchedPdb& pair, std::string_view body) {
    Statement row(db, R"sql(
        SELECT i.id,e.locator,i.start,i.end,r.file_start,r.file_end,n.spelling,f.class_name
        FROM instance i JOIN evidence e ON e.id=i.evidence_id
        JOIN body_range r ON r.body_id=i.body_id AND i.start=r.start AND i.end=r.end
        JOIN name n ON n.definition_id=i.definition_id AND n.kind='original'
        LEFT JOIN function_type f ON f.instance_id=i.id AND f.member
        WHERE i.body_id=? AND i.kind='standalone' AND e.image_id=?
          AND e.digest=? AND e.format='pdb' LIMIT 2)sql");
    row.bind(1, body);
    row.bind(2, pair.scope);
    row.bind(3, pair.digest);
    if (!row.next() || row.text(4).empty() || row.text(5).empty())
        return make_error("File-backed PDB procedure with verified extent");
    Body proc;
    proc.id = body;
    proc.instance = row.text(0);
    proc.locator = row.text(1);
    proc.entry = address_value(row.text(2));
    proc.end = address_value(row.text(3));
    proc.name = row.text(6);
    proc.owner = row.text(7);
    const auto start = address_value(row.text(4)), end = address_value(row.text(5));
    const auto base = pair.image->image_base();
    if (row.next() || start >= end || end > pair.binary.size() || proc.entry >= proc.end ||
        proc.end > UINT32_MAX || proc.end > UINT64_MAX - base ||
        proc.end - proc.entry != end - start ||
        pair.image->va_to_file_offset(base + proc.entry) != start ||
        pair.image->va_to_file_offset(base + proc.end - 1) != end - 1)
        return make_error("Unique PDB owner and consistent file range");
    proc.bytes = pair.binary.bytes().subspan(static_cast<std::size_t>(start),
                                             static_cast<std::size_t>(end - start));
    return proc;
}

Result<Body> constructor(sqlite3* db, const MatchedPdb& pair, const Body& parent, Address site,
                         Address target) {
    Statement row(db, R"sql(
        SELECT target_body_id FROM call WHERE image_id=? AND site=? AND caller_body_id=?
        AND transfer_kind='direct_call' AND raw_target=? AND first_thunk IS NULL)sql");
    row.bind(1, pair.scope);
    row.bind(2, hex(site));
    row.bind(3, parent.id);
    row.bind(4, hex(target));
    if (!row.next() || row.text(0).empty())
        return make_error("Unambiguous direct constructor call with a recorded target");
    auto proc = procedure(db, pair, row.text(0));
    if (!proc)
        return proc;
    const auto pos = proc->owner.rfind("::");
    const auto simple = proc->owner.substr(pos == std::string::npos ? 0 : pos + 2);
    if (proc->entry != target || simple.empty() || proc->name != proc->owner + "::" + simple)
        return make_error("Constructor name, class signature and exact entry");
    return proc;
}

struct ReceiverStore {
    std::string body, table;
    Address constructor{}, store{};
    std::optional<Address> selector;
    bool taken{};
};

Result<std::string> resolve(sqlite3* db, const MatchedPdb& pair, const PdbTypeReader& reader,
                            const TypeDefinition& declared, const Body& caller,
                            const VariableRecords& vars, const ReceiverPath& path,
                            std::vector<ReceiverStore>* stores_out, CodeProvenance* owners) {
    auto ctor = constructor(db, pair, caller, path.constructor_site, path.constructor_target);
    if (!ctor)
        return std::unexpected(ctor.error());
    const VariableRecord* object = nullptr;
    for (const auto& v : vars.variables) {
        if (v.record_kind != 0x1111 || v.locations.size() != 1 ||
            v.locations[0].register_id != 335 || !v.locations[0].displacement ||
            v.scope != vars.scopes.front().offset ||
            static_cast<std::int64_t>(*v.locations[0].displacement) - *vars.rsp_frame !=
                path.entry_rsp_offset)
            continue;
        if (object)
            return make_error("Competing stack-object declarations at the receiver address");
        object = &v;
    }
    if (!object)
        return make_error("Stack object with a matching CodeView home");
    const auto facts = reader.find(object->type_id, false);
    if (!facts.search_complete || facts.definitions.size() != 1 || !facts.path.empty())
        return make_error("Unique complete local object type, not a pointer to another object");
    const auto& concrete = facts.definitions.front();
    if (!facts.losses.empty() || concrete.name != ctor->owner || concrete.unique_name.empty() ||
        !concrete.byte_size || *concrete.byte_size > path.object_capacity)
        return make_error("Concrete type, constructor and allocated storage must agree");
    auto stores = constructor_stores(ctor->bytes, ctor->entry);
    if (!stores)
        return std::unexpected(stores.error());
    const VfptrStore* selected = nullptr;
    for (const auto& store : *stores) {
        if (store.required_object_bytes > *concrete.byte_size)
            return make_error("Constructor writes must fit the recorded object");
        if (store.base_call_site && store.base_call_target) {
            const auto base =
                constructor(db, pair, *ctor, *store.base_call_site, *store.base_call_target);
            if (!base || !std::ranges::any_of(concrete.bases, [&](const TypeBase& b) {
                    return !b.is_virtual && b.offset == store.vfptr_offset &&
                           b.type.name == base->owner;
                }))
                return make_error("Direct base constructor at the recorded subobject offset");
        }
        if (store.vfptr_offset == path.vfptr_offset) {
            if (selected)
                return make_error("Competing vfptr stores");
            selected = &store;
        }
    }
    if (!selected || (concrete.unique_name != declared.unique_name &&
                      !std::ranges::any_of(concrete.bases, [&](const TypeBase& b) {
                          return !b.is_virtual && b.offset == path.vfptr_offset &&
                                 b.type.name == declared.name;
                      })))
        return make_error("Final vfptr store for this subobject");
    Statement table(db, R"sql(
        SELECT d.descriptor,v.evidence_id,d.evidence_id FROM class_descriptor d
        JOIN vtable v ON v.image_id=d.image_id AND v.class_rva=d.descriptor
        WHERE d.image_id=?1 AND d.raw_name=?2 AND v.address_point=?3 AND v.object_offset=?4
        AND ( (d.raw_name=?5 AND v.object_offset=0) OR EXISTS (
          SELECT 1 FROM class_base b JOIN class_descriptor p
          ON p.image_id=b.image_id AND p.descriptor=b.base_rva
          WHERE b.image_id=d.image_id AND b.class_rva=d.descriptor AND NOT b.virtual
          AND b.object_offset=v.object_offset AND p.raw_name=?5))
        LIMIT 2)sql");
    table.bind(1, pair.scope);
    table.bind(2, concrete.unique_name);
    table.bind(3, hex(selected->table_rva));
    table.bind(4, path.vfptr_offset);
    table.bind(5, declared.unique_name);
    if (!table.next())
        return make_error("Matching RTTI class, base displacement and installed vftable");
    const std::string descriptor(table.text(0)), evidence(table.text(1)), rtti(table.text(2));
    if (table.next())
        return make_error("Unambiguous vftable at this address point");
    Statement slot(db, std::string(slots) + " AND s.byte_offset=? LIMIT 2");
    slot.bind(1, pair.scope);
    slot.bind(2, hex(selected->table_rva));
    slot.bind(3, descriptor);
    slot.bind(4, path.slot_offset);
    if (!slot.next() || slot.text(5).empty() || slot.text(6).empty() || slot.text(9).empty())
        return make_error("Image slot, resolved thunk and named implementation body");
    std::string destination;
    if (owners) {
        ImageLocations locations(db);
        const auto endpoint =
            R"(,"dispatch_kind":"virtual","image_relation":"same_image","code_provenance":)" +
            owners->body(slot.text(6)).json() + R"(,"destination_location":)" +
            locations.location(pair.scope, slot.text(5)) + R"(,"raw_target_location":)" +
            locations.location(pair.scope, slot.text(3)) + R"(,"slot_location":)" +
            locations.location(pair.scope, slot.text(1)) + R"(,"thunk_location":)" +
            locations.location(pair.scope, slot.text(4));
        destination = slot_json(slot, concrete, endpoint);
    }
    if (slot.next())
        return make_error("Unique recorded implementation for this table slot");
    if (stores_out) {
        stores_out->push_back({ctor->id, evidence, path.constructor_site, selected->store_site,
                               path.selector_site, path.taken});
        return std::string{};
    }
    return std::format(
        R"({{"concrete_type":{},"type_id":"tpi:{}","object":{},"record":{},"entry_rsp_offset":{},"constructor_site":{},"constructor":{},"constructor_body":{},"vfptr_store":{},"table_rva":{},"table_evidence":{},"rtti_evidence":{},"object_offset":{},"vfptr_load":{},"slot_load":{},"spill":{},"this_load":{},"destination":{}}})",
        quote(concrete.name), concrete.type_id, quote(object->name), object->offset,
        path.entry_rsp_offset, quote(hex(path.constructor_site)), quote(ctor->name),
        quote(ctor->id), quote(hex(selected->store_site)), quote(hex(selected->table_rva)),
        quote(evidence), quote(rtti), path.vfptr_offset, quote(hex(path.vfptr_load)),
        quote(hex(path.slot_load)), quote(hex(path.spill_site)), quote(hex(path.rcx_load)),
        destination);
}
} // namespace

std::string type_tables(sqlite3* db, const MatchedPdb& pair, const PdbTypeReader& reader,
                        const TypeDefinition& def, std::size_t& remaining,
                        std::size_t& table_budget) {
    if (def.unique_name.empty())
        return R"({"tables":[],"needed":"Decorated class identity to match PE RTTI"})";
    Statement tables(db, R"sql(
        SELECT d.descriptor,d.evidence_id,v.address_point,v.object_offset,v.evidence_id,
               v.locator,v.symbol
        FROM class_descriptor d JOIN vtable v ON v.class_rva=d.descriptor AND v.image_id=d.image_id
        WHERE d.image_id=? AND d.raw_name=? ORDER BY v.object_offset,v.address_point,v.evidence_id
        LIMIT 65)sql");
    tables.bind(1, pair.scope);
    tables.bind(2, def.unique_name);
    std::string result = R"({"tables":[)";
    unsigned count = 0;
    bool limited = false;
    while (tables.next()) {
        if (!table_budget || !remaining) {
            limited = true;
            break;
        }
        ++count;
        --table_budget;
        --remaining;
        std::string item = std::format(
            R"({{"class_rva":{},"rtti_evidence":{},"address_point":{},"object_offset":{},"table_evidence":{},"locator":{},"symbol":{},"publics":[)",
            text(tables.text(0)), text(tables.text(1)), text(tables.text(2)), integer(tables, 3),
            text(tables.text(4)), text(tables.text(5)), text(tables.text(6)));
        const auto names = reader.table_publics(*pair.image, address_value(tables.text(2)));
        if (names)
            for (const auto& pub : *names)
                add(item, std::format(R"({{"stream":{},"offset":{},"name":{}}})", pub.stream,
                                      pub.offset, quote(pub.name)));
        item += ']';
        if (!names || names->empty())
            item += R"(,"public_needed":)" + quote(names ? "Decorated S_PUB32 at this address point"
                                                         : names.error().message);
        item += R"(,"bases_at_offset":[)";
        Statement bases(db, R"sql(
            SELECT d.raw_name,b.base_rva,b.evidence_id FROM class_base b
            JOIN class_descriptor d ON d.image_id=b.image_id AND d.descriptor=b.base_rva
            WHERE b.image_id=? AND b.class_rva=? AND NOT b.virtual AND b.object_offset=?
            ORDER BY b.entry_index,b.evidence_id,d.evidence_id LIMIT 65)sql");
        bases.bind(1, pair.scope);
        bases.bind(2, tables.text(0));
        bases.bind(3, static_cast<std::uint64_t>(sqlite3_column_int64(tables.get(), 3)));
        unsigned edges = 0;
        while (sqlite3_column_type(tables.get(), 3) != SQLITE_NULL && bases.next()) {
            if (++edges > 64 || !remaining) {
                limited = true;
                break;
            }
            --remaining;
            add(item, std::format(R"({{"unique_name":{},"descriptor":{},"evidence":{}}})",
                                  text(bases.text(0)), text(bases.text(1)), text(bases.text(2))));
        }
        item += R"(],"slots":[)";
        Statement rows(
            db, std::string(slots) +
                    " ORDER BY s.byte_offset,s.evidence_id,s.body_id,i.id,n.spelling,f.evidence_id "
                    "LIMIT ?");
        rows.bind(1, pair.scope);
        rows.bind(2, tables.text(2));
        rows.bind(3, tables.text(0));
        rows.bind(4, static_cast<std::uint64_t>(remaining + 1));
        while (rows.next()) {
            if (!remaining) {
                limited = true;
                break;
            }
            --remaining;
            auto slot = slot_json(rows, def);
            if (item.size() + result.size() + slot.size() > (8u << 20)) {
                limited = true;
                remaining = 0;
                break;
            }
            add(item, std::move(slot));
        }
        add(result, item + "]}");
    }
    result += R"(],"exhaustive":false,"needed":)";
    return result +
           quote(limited ? "Image-layout row budget reached"
                 : count ? "Exact table extents; slots are recorded image evidence only"
                         : "Matching RTTI and image vftable records") +
           "}";
}

namespace {
std::string dispatch(sqlite3* db, const MatchedPdb& pair, const PdbTypeReader& reader,
                     std::string_view site, const TypeDefinition* selected,
                     std::vector<ReceiverStore>* stores, CodeProvenance* owners = nullptr) {
    std::string result = R"({"site":)" + quote(site) + R"(,"runtime_proof":false)";
    const auto unknown = [&](std::string_view reason) {
        return result + R"(,"status":"unknown","needed":)" + quote(reason) + "}";
    };
    if (pair.image->architecture() != Architecture::X86_64 || !pair.image->is_64bit())
        return unknown("MSVC x64 receiver sequence");
    Statement row(db, R"sql(
        SELECT c.caller_body_id,c.evidence_id,t.evidence_id,t.class_name,t.instance_id,t.type_id
        FROM call c JOIN site_type t USING(image_id,site)
        WHERE c.image_id=? AND c.site=? AND c.transfer_kind='indirect_call' AND t.member LIMIT 2)sql");
    row.bind(1, pair.scope);
    row.bind(2, site);
    if (!row.next() || row.text(3).empty())
        return unknown("Exact indirect call site with a PDB member signature and receiver type");
    if (row.text(0).empty())
        return unknown("Single owner for the member call site");
    const std::string receiver(row.text(3));
    if (selected && (receiver != selected->name || selected->unique_name.empty()))
        return unknown("Matching PDB receiver type and decorated identity");
    result += std::format(R"(,"caller_body_id":{},"site_evidence":{},"signature_evidence":{})",
                          text(row.text(0)), text(row.text(1)), text(row.text(2)));
    const std::string signature(row.text(5));
    auto caller = procedure(db, pair, row.text(0));
    if (!caller || caller->instance != row.text(4) || row.next())
        return unknown("Unique file-backed caller, signature and recorded procedure");
    auto paths = receiver_dispatch(caller->bytes, caller->entry, address_value(site));
    if (!paths)
        return unknown(paths.error().message);
    if (owners)
        result += R"(,"caller_code_provenance":)" +
                  owners->caller(pair.scope, site, caller->id).json() + R"(,"source_location":)" +
                  ImageLocations(db).location(pair.scope, site);
    // In a census, reject unsupported code before doing any TPI name search.
    TypeDetails facts;
    if (!selected) {
        facts = reader.find(receiver, false);
        if (!facts.search_complete || facts.definitions.size() != 1 || !facts.losses.empty() ||
            facts.definitions.front().unique_name.empty())
            return unknown("Unique complete declared receiver layout and decorated identity");
        selected = &facts.definitions.front();
    }
    const auto& declared = *selected;
    auto records = procedure_variables(pair, caller->locator, {caller->entry, caller->end}, {});
    if (!records || !records->rsp_frame || records->scopes.empty() ||
        std::ranges::any_of(records->losses,
                            [](const auto& loss) { return loss.code != "unclassified-home"; }))
        return unknown("Procedure-scope stack object and fixed RSP frame");
    if (paths->empty() || paths->front().frame != records->rsp_frame)
        return unknown("Receiver path and matching S_FRAMEPROC stack allocation");
    const auto offset = paths->front().slot_offset;
    const TypeMethod* declared_method = nullptr;
    for (const auto& m : declared.methods) {
        if (!m.slot_offset || !std::cmp_equal(*m.slot_offset, offset))
            continue;
        if (declared_method || std::format("tpi:{}", m.type_id) != signature)
            return unknown("Unique declared virtual slot matching the exact call-site type ID");
        declared_method = &m;
    }
    if (!declared_method)
        return unknown("Recorded introducing method for the loaded slot");
    result += std::format(R"(,"declared_method":{},"site_type_id":{})",
                          quote(declared_method->name), quote(signature));
    bool complete = true;
    result += R"(,"alternatives":[)";
    for (const auto& path : *paths) {
        std::string item =
            std::format(R"({{"selector_site":{},"taken":{},"slot_offset":{})",
                        path.selector_site ? quote(hex(*path.selector_site)) : "null",
                        !path.selector_site ? "null"
                        : path.taken        ? "true"
                                            : "false",
                        path.slot_offset);
        const auto resolved =
            resolve(db, pair, reader, declared, *caller, *records, path, stores, owners);
        if (resolved)
            item += R"(,"evidence":)" + *resolved;
        else {
            complete = false;
            item += R"(,"needed":)" + quote(resolved.error().message);
        }
        add(result, item + "}");
    }
    result += ']';
    if (!complete) {
        if (stores)
            stores->clear();
        return unknown("Complete receiver, store and target evidence for each path");
    }
    if (paths->size() != 1 || paths->front().selector_site)
        return result +
               R"(,"status":"alternatives","needed":"Observed branch outcome or the selecting argument"})";
    return result + R"(,"status":"fixed_in_context"})";
}

void virtual_bases(Database& db, const MatchedPdb& pair) {
    // A PMD alone does not give a complete-object offset. Match the vbtable's
    // decorated owner and, for inherited vbptrs, its precise base path. The
    // name has no path when the class inherits its only vbptr.
    Statement rows(db.get(), R"sql(
        WITH RECURSIVE inherited AS (
          SELECT d.image_id,d.descriptor,d.descriptor AS parent,0 AS displacement,v.name AS symbol
          FROM class_descriptor d JOIN vbtable v ON v.image_id=d.image_id
            AND v.name='??_8'||substr(d.raw_name,5)||'7B@'
          WHERE d.image_id=?1 AND substr(d.raw_name,1,4) IN ('.?AU','.?AV')
            AND NOT EXISTS (SELECT 1 FROM class_base b WHERE b.image_id=d.image_id
                            AND b.class_rva=d.descriptor AND b.virtual)
          UNION
          SELECT i.image_id,i.descriptor,b.base_rva,i.displacement+b.object_offset,i.symbol
          FROM inherited i JOIN class_base b ON b.image_id=i.image_id AND b.class_rva=i.parent
          WHERE NOT b.virtual AND b.object_offset>=0
        ), sole AS (
          SELECT image_id,descriptor,min(parent) AS parent,min(displacement) AS displacement,symbol
          FROM inherited i WHERE EXISTS (SELECT 1 FROM class_base b WHERE b.image_id=i.image_id
                                         AND b.class_rva=i.parent AND b.virtual)
          GROUP BY image_id,descriptor,symbol HAVING count(*)=1
        ), owners AS (
          SELECT d.image_id,d.descriptor,d.descriptor AS parent,0 AS displacement,
                 '??_8'||substr(d.raw_name,5)||'7B@' AS symbol
          FROM class_descriptor d WHERE d.image_id=?1 AND substr(d.raw_name,1,4) IN ('.?AU','.?AV')
          UNION ALL
          SELECT d.image_id,d.descriptor,b.base_rva,b.object_offset,
                 '??_8'||substr(d.raw_name,5)||'7B'||substr(p.raw_name,5)||'@'
          FROM class_base b JOIN class_descriptor d ON d.image_id=b.image_id AND d.descriptor=b.class_rva
          JOIN class_descriptor p ON p.image_id=b.image_id AND p.descriptor=b.base_rva
          WHERE b.image_id=?1 AND NOT b.virtual AND b.object_offset>=0
            AND substr(d.raw_name,1,4) IN ('.?AU','.?AV') AND substr(p.raw_name,1,4) IN ('.?AU','.?AV')
          UNION ALL SELECT * FROM sole
        )
        SELECT o.descriptor,b.base_rva,v.address,o.displacement,b.abi_offset,b.pdisp,b.vdisp,
               v.evidence_id,b.evidence_id
        FROM owners o JOIN class_base b ON b.image_id=o.image_id AND b.class_rva=o.parent
        JOIN vbtable v ON v.image_id=o.image_id AND v.name=o.symbol
        WHERE b.virtual AND b.pdisp>=0 AND b.vdisp>=4 AND b.vdisp%4=0
          AND NOT EXISTS (SELECT 1 FROM vbtable v2 WHERE v2.image_id=v.image_id
                          AND v2.name=v.name AND v2.address<>v.address)
    )sql");
    rows.bind(1, pair.scope);
    const EndianReader file(pair.binary.bytes(), Endianness::Little);
    while (rows.next()) {
        const auto number = [&](int i) { return sqlite3_column_int64(rows.get(), i); };
        const auto table = address_value(rows.text(2));
        const auto index = static_cast<Address>(number(6));
        const auto va = checked_add_u64(pair.image->image_base(), table);
        if (!va || !checked_add_u64(*va, index + 3))
            continue;
        const auto start = pair.image->va_to_file_offset(*va);
        if (!start || pair.image->va_to_file_offset(*va + index + 3) != *start + index + 3)
            continue;
        const auto top = file.read_i32(*start);
        const auto delta = file.read_i32(*start + index);
        if (!top || !delta || *top != -number(5))
            continue;
        const auto offset = number(3) + number(4) + number(5) + *delta;
        if (offset >= 0)
            db.run("INSERT INTO virtual_base VALUES(?,?,?,?,?,?,?,?)", pair.scope, rows.text(0),
                   rows.text(1), static_cast<Address>(offset), hex(table + index),
                   std::optional<std::int64_t>(*delta), rows.text(7), rows.text(8));
    }
}
} // namespace

std::string type_dispatch(sqlite3* db, CodeProvenance& owners, const MatchedPdb& pair,
                          const PdbTypeReader& reader, std::string_view site,
                          const TypeDefinition* selected) {
    return dispatch(db, pair, reader, site, selected, nullptr, &owners);
}

void record_receivers(Database& db, const Plan& plan) {
    for (const auto& input : plan.images) {
        Statement eligible(db.get(), R"sql(
            SELECT 1 FROM image i JOIN companion c ON c.image_id=i.id
            WHERE i.id=?1 AND i.format='PE' AND i.machine='x86-64' AND i.status='matched'
              AND c.status='matched' AND c.kind='pdb' AND c.method='rsds_guid_age'
              AND (EXISTS(SELECT 1 FROM vbtable WHERE image_id=?1)
                OR EXISTS(SELECT 1 FROM call_operand WHERE image_id=?1 AND spill IS NOT NULL))
        )sql");
        eligible.bind(1, input.id);
        if (!eligible.next())
            continue;
        Options options;
        options.image = input.path;
        options.debug = input.debug;
        const auto pair = match_pdb(db.get(), input.id, options);
        virtual_bases(db, pair);
        Statement sites(db.get(), R"sql(
            SELECT DISTINCT s.site FROM site_type s JOIN call_operand o USING(image_id,site)
            WHERE s.image_id=?1 AND s.member AND s.class_unique_name IS NOT NULL
              AND o.spill IS NOT NULL AND o.slot_offset IS NOT NULL
        )sql");
        sites.bind(1, input.id);
        if (!sites.next())
            continue;
        const auto reader = PdbTypeReader::open(pair.debug.bytes());
        if (!reader) {
            db.run(
                "INSERT INTO gap SELECT id||':receiver',id,id,'call','receiver_types_unavailable',"
                "?,NULL,NULL,evidence_id FROM image WHERE id=?",
                reader.error().message, input.id);
            continue;
        }
        do {
            std::vector<ReceiverStore> stores;
            dispatch(db.get(), pair, *reader, sites.text(0), nullptr, &stores);
            for (const auto& row : stores)
                db.run("INSERT INTO receiver_store VALUES(?,?,?,?,?,?,?,?)", input.id,
                       sites.text(0), address(row.selector), row.taken, hex(row.constructor),
                       row.body, hex(row.store), row.table);
        } while (sites.next());
    }
}
} // namespace peelf::index
