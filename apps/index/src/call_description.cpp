// SPDX-License-Identifier: BSD-2-Clause
#include "call_description.hpp"
#include "export.hpp"
#include "symbol_detail.hpp"

#include <format>

namespace peelf::index {
namespace {
bool available(sqlite3* db, std::string_view name) {
    Statement row(db, "SELECT 1 FROM sqlite_schema WHERE name=?1");
    row.bind(1, name);
    return row.next();
}

std::string nullable(std::string_view value) { return value.empty() ? "null" : quote(value); }

std::string_view dispatch(std::string_view transfer, std::string_view kind,
                          std::string_view evidence, bool pointer, bool slot) {
    if (kind == "import" || kind == "delay_import")
        return kind;
    if (evidence == "virtual_slot")
        return "virtual";
    if (evidence == "dynamic_lookup")
        return "dynamic_lookup";
    if ((!evidence.empty() && evidence != "recorded") || pointer)
        return "pointer";
    if (transfer == "indirect_call" || transfer == "indirect_tail_candidate")
        return slot ? "pointer" : "indirect";
    if (transfer == "direct_call" || transfer == "tail_candidate")
        return "direct";
    return "unknown";
}

std::string destination_query(sqlite3* db, CallDescription::Selection selection) {
    using enum CallDescription::Selection;
    const bool current = available(db, "call_destination");
    // A graph candidate may represent multiple vtable slots. A path already
    // identifies the actual slot and entry, even when it isn't the representative.
    const auto source = selection == virtual_path
                            ? R"sql((SELECT ?1 AS image_id,?2 AS site,?3 AS body_id,
                                      ?4 AS evidence_id,?5 AS target,'virtual_slot' AS kind))sql"
                        : current ? "call_destination"
                                  : "call_target";
    // The witness can be in another image than the body: a table slot that jumps
    // through an import, or a store that hands a function to a different module.
    const bool files = Statement(db, "SELECT 1 FROM pragma_table_info('body_range') "
                                     "WHERE name='file_start'")
                           .next();
    return std::format(R"sql(
        SELECT DISTINCT d.body_id,b.image_id,{},d.kind,{},r.section,{},d.evidence_id
        FROM {} d CROSS JOIN body b ON b.id=d.body_id
        LEFT JOIN body_range r ON r.body_id=b.id {}
        {}
        WHERE d.image_id=?1 AND d.site=?2 {}
        ORDER BY 1,2,3,4,5,6,7,8,9,12)sql",
                       current ? "d.target" : "r.start", files ? "r.file_start" : "NULL",
                       current ? "x.target,coalesce(v.target,a.target),coalesce(v.slot,a.site),"
                                 "x.image_id,coalesce(v.image_id,a.image_id)"
                               : "NULL,NULL,NULL,NULL,NULL",
                       source, current ? "AND r.start=d.target" : R"sql(AND r.start=(
            SELECT min(start) FROM body_range WHERE body_id=b.id HAVING count(DISTINCT start)=1))sql",
                       current ? R"sql(
          LEFT JOIN root x ON d.kind IN ('import','dynamic_lookup') AND x.evidence_id=d.evidence_id
          LEFT JOIN slot_record v ON d.kind='virtual_slot' AND v.evidence_id=d.evidence_id
          LEFT JOIN address_use a ON a.evidence_id=d.evidence_id
                                  AND a.kind IN ('data_slot','relocation'))sql"
                               : "",
                       selection == pointer_path ? "AND d.body_id=?3 AND d.evidence_id=?4"
                       : selection == edge       ? "AND d.body_id=?3"
                                                 : "");
}
} // namespace

CallDescription::CallDescription(sqlite3* db, CodeProvenance& owners, Selection selection)
    : owners_(owners), selection_(selection),
      site_(db, std::format(
                    R"sql(
          SELECT c.kind,t.kind,t.target,c.first_thunk,c.slot,c.import_id,s.library,s.name,
                 s.ordinal,m.format,{}, {}, {}, {}
          FROM call_site c CROSS JOIN transfer t USING(image_id,site)
          CROSS JOIN image m ON m.id=c.image_id
          LEFT JOIN import_slot s ON s.evidence_id=c.import_id
          WHERE c.image_id=?1 AND c.site=?2)sql",
                    available(db, "call_answer")
                        ? "c.target_proof='import_binding' AND c.target_reason IS NULL"
                        : "0",
                    available(db, "pointer_fact")
                        ? "EXISTS(SELECT 1 FROM pointer_fact p WHERE p.image_id=c.image_id AND "
                          "p.site=c.site AND p.role='source')"
                        : "0",
                    available(db, "call_operand") ? "(SELECT guard_slot FROM call_operand o WHERE "
                                                    "o.image_id=c.image_id AND o.site=c.site)"
                                                  : "NULL",
                    Statement(
                        db, "SELECT 1 FROM pragma_table_info('transfer') WHERE name='file_offset'")
                            .next()
                        ? "t.file_offset"
                        : "NULL")),
      destinations_(db, destination_query(db, selection)), locations_(db) {
    if (available(db, "external_target"))
        externals_.emplace(db,
                           std::format(R"sql(
            SELECT DISTINCT CASE WHEN x.kind='virtual_slot' THEN 'virtual' ELSE 'pointer' END,
                   s.image_id,s.slot,s.library,s.name,s.ordinal,i.format,
                   EXISTS(SELECT 1 FROM import_body b WHERE b.import_id=x.import_id)
            FROM external_target x JOIN import_slot s ON s.evidence_id=x.import_id
            JOIN image i ON i.id=s.image_id
            WHERE x.image_id=?1 AND x.site=?2 {} ORDER BY 1,2,3)sql",
                                       selection == Selection::edge ? "AND x.import_id=?3" : ""));
    // A class without a table can be abstract, so its absence alone does not
    // make the known destination one of several.
    if (selection == Selection::site && available(db, "unresolved_receiver"))
        unresolved_.emplace(db, R"sql(
            SELECT 1 FROM unresolved_receiver WHERE image_id=?1 AND site=?2
              AND (reason<>'class_table_not_recorded' OR import_id IS NOT NULL) LIMIT 1)sql");
}

ImageLocations::ImageLocations(sqlite3* db)
    : images_(db, available(db, "image_layout")
                      ? "SELECT name,kind FROM image_layout WHERE image_id=?1"
                  : available(db, "module") ? "SELECT name,'unknown' FROM module WHERE image_id=?1"
                                            : "SELECT NULL,'unknown' WHERE ?1 IS NOT NULL") {
    if (available(db, "image_section"))
        sections_.emplace(db, R"sql(
            SELECT start,end,previous_end,file_start,backed,section FROM image_section
            WHERE image_id=?1 AND start<=?2 ORDER BY start DESC,ordinal DESC LIMIT 1)sql");
}

std::string ImageLocations::location(std::string_view image, std::string_view rva,
                                     std::string_view file, std::string_view section) {
    if (image.empty() || rva.empty())
        return "null";
    images_.restart(image);
    const bool known = images_.next();
    std::string offset(file);
    if (sections_) {
        auto& map = *sections_;
        map.restart(image);
        map.bind(2, rva);
        section = {};
        offset.clear();
        if (map.next() && rva < map.text(1) && map.text(2) <= rva) {
            section = map.text(5);
            const auto delta = address_value(rva) - address_value(map.text(0));
            const auto start = address_value(map.text(3));
            if (delta < address_value(map.text(4)) && delta <= UINT64_MAX - start)
                offset = hex(start + delta);
        }
    }
    return std::format(
        R"({{"image_id":{},"module":{},"image_kind":{},"rva":{},"file_offset":{},"section":{}}})",
        quote(image), known ? nullable(images_.text(0)) : "null",
        quote(known ? images_.text(1) : "unknown"), quote(rva), nullable(offset),
        nullable(section));
}

void CallDescription::append(std::string& json, std::string_view image, std::string_view site,
                             std::string_view caller, std::string_view callee,
                             std::string_view witness, std::string_view entry,
                             std::string_view external) {
    site_.restart(image);
    site_.bind(2, site);
    if (!site_.next())
        throw std::runtime_error("Missing indexed call site");
    const auto kind = site_.text(0), transfer = site_.text(1);
    const bool imported = !site_.text(5).empty();
    const bool pointer = site_.text(11) == "1";
    const auto slot = site_.text(4);
    const auto mechanism = [&](std::string_view evidence) {
        return dispatch(transfer, kind, evidence, pointer, !slot.empty());
    };
    const auto location = [&](std::string_view module, std::string_view rva,
                              std::string_view file = {}, std::string_view section = {}) {
        return locations_.location(module, rva, file, section);
    };
    json += R"(,"source_location":)" + location(image, site, site_.text(13));
    json += R"(,"raw_target_location":)" + location(image, site_.text(2));
    json += R"(,"thunk_location":)" + location(image, site_.text(3));
    json += R"(,"guard_location":)" + location(image, site_.text(12));
    json += R"(,"slot_location":)" + location(image, slot);
    json += std::format(R"(,"raw_dispatch":{},"tail_candidate":{},"via_thunk":{})", quote(transfer),
                        transfer == "tail_candidate" || transfer == "indirect_tail_candidate",
                        !site_.text(3).empty());

    json += R"(,"caller_code_provenance":)" + owners_.caller(image, site, caller).json();
    destinations_.restart(image);
    destinations_.bind(2, site);
    if (selection_ != Selection::site)
        destinations_.bind(3, callee);
    if (selection_ == Selection::pointer_path || selection_ == Selection::virtual_path)
        destinations_.bind(4, witness);
    if (selection_ == Selection::virtual_path)
        destinations_.bind(5, entry);
    std::string_view dispatch_kind = mechanism({});
    std::string relation = "unknown", destination = "null";
    std::optional<Ownership> target;
    bool binding = false;
    json += R"(,"destinations":[)";
    while (destinations_.next()) {
        const auto body = destinations_.text(0), module = destinations_.text(1);
        const auto evidence = destinations_.text(3);
        const auto owner = owners_.body(body);
        const auto endpoint =
            location(module, destinations_.text(2), destinations_.text(4), destinations_.text(5));
        const auto method = mechanism(evidence);
        const auto exporter = destinations_.text(9), holder = destinations_.text(10);
        const auto crossing = module == image ? "same_image" : "cross_image";
        binding |= evidence == "import";
        if (!target) {
            target = owner;
            dispatch_kind = method;
            relation = crossing;
            destination = endpoint;
        } else {
            json += ',';
            target->combine(owner);
            if (method != dispatch_kind)
                dispatch_kind = "mixed";
            if (relation != crossing)
                relation = "mixed";
            if (destination != endpoint)
                destination = "null";
        }
        json += std::format(
            R"({{"body_id":{},"evidence_kind":{},"evidence_id":{},"dispatch_kind":{},"image_relation":{},)"
            R"("destination_location":{},"export_location":{},"slot_target_location":{},"slot_location":{},"code_provenance":{}}})",
            quote(body), quote(evidence), quote(destinations_.text(11)), quote(method),
            quote(crossing), endpoint, location(exporter, destinations_.text(6)),
            location(holder, destinations_.text(7)), location(holder, destinations_.text(8)),
            owner.json());
    }
    json += R"(],"requested_import":)";
    const auto request = [&](Statement& row, int first, std::string_view module,
                             std::string_view iat, std::string_view status, bool pe) {
        const auto library = row.text(first);
        json += std::format(
            R"({{"module":{},"name":{},"ordinal":{},"binding":{},"iat_location":{},"code_provenance":{}}})",
            quote(library), nullable(row.text(first + 1)),
            row.text(first + 2).empty()
                ? "null"
                : std::to_string(sqlite3_column_int64(row.get(), first + 2)),
            quote(status), location(module, iat), (pe ? import_hint(library) : Ownership{}).json());
    };
    // An alternative without a known body counts too. The summary must not
    // present the bodies beside it as the only destinations.
    const auto withhold = [&] {
        destination = "null";
        relation = "unknown";
        if (target)
            target->combine({});
    };
    if (unresolved_) {
        unresolved_->restart(image);
        unresolved_->bind(2, site);
        if (unresolved_->next())
            withhold();
    }
    // Imported alternatives of a call through a pointer or a table. An edge
    // stands for one of them, and the site itself for all.
    bool requested = false;
    if (externals_ && !imported && (!external.empty() || selection_ == Selection::site)) {
        auto& row = *externals_;
        row.restart(image);
        row.bind(2, site);
        if (selection_ == Selection::edge)
            row.bind(3, external);
        while (row.next()) {
            const std::string_view method = row.text(0) == "virtual" ? "virtual" : "pointer";
            if (selection_ == Selection::site && row.text(7) == "0")
                withhold();
            if (!external.empty() && !requested) {
                request(row, 3, row.text(1), row.text(2), "unbound", row.text(6) == "PE");
                requested = true;
                dispatch_kind = method;
            } else if (!target && (dispatch_kind == "indirect" || dispatch_kind == "unknown")) {
                dispatch_kind = method;
            } else if (dispatch_kind != method) {
                dispatch_kind = "mixed";
            }
        }
    }
    if (imported)
        request(site_, 6, image, slot,
                !binding                ? "unbound"
                : site_.text(10) == "1" ? "bound"
                                        : "candidate",
                site_.text(9) == "PE");
    else if (!requested)
        json += "null";
    json += std::format(
        R"(,"dispatch_kind":{},"image_relation":{},"destination_location":{},"callee_code_provenance":{})",
        quote(dispatch_kind), quote(relation), destination, target.value_or(Ownership{}).json());
}
} // namespace peelf::index
