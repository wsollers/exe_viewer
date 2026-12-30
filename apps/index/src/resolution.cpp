// SPDX-License-Identifier: BSD-2-Clause
#include "export.hpp"
#include "type_detail.hpp"

#include <map>
#include <vector>

namespace peelf::index {
namespace {
using Text = std::optional<std::string>;
struct Stub {
    std::string kind, evidence;
    Text next, slot, target;
    bool visiting{}, done{}, conflict{};
};

Text nullable(const Statement& row, int column) {
    if (sqlite3_column_type(row.get(), column) == SQLITE_NULL)
        return {};
    return std::string(row.text(column));
}

void stubs(Database& db, std::string_view image) {
    std::map<std::string, Stub, std::less<>> nodes;
    Statement records(db.get(), R"sql(
        SELECT start,kind,evidence_id,target,NULL FROM debug_thunk WHERE image_id=?1
        UNION ALL
        -- An adjustor of an inherited import ends in a jump through its slot.
        SELECT d.start,d.kind,d.evidence_id,t.target,t.slot
        FROM debug_thunk d CROSS JOIN transfer t
          ON t.image_id=d.image_id AND t.site>d.start AND t.site<d.end
        WHERE d.image_id=?1 AND t.next_pc=d.end AND t.mnemonic='jmp'
          AND (t.target IS NOT NULL OR
               EXISTS(SELECT 1 FROM import_slot i WHERE i.image_id=t.image_id AND i.slot=t.slot))
          AND NOT EXISTS (SELECT 1 FROM transfer x WHERE x.image_id=d.image_id
                          AND x.site>=d.start AND x.site<t.site)
          AND EXISTS (SELECT 1 FROM decoded_range r WHERE r.image_id=d.image_id AND
                      r.start=(SELECT max(start) FROM decoded_range WHERE image_id=d.image_id
                               AND start<=d.start) AND r.end>=d.end)
        UNION ALL
        SELECT t.site,CASE WHEN t.slot IS NULL THEN 'jump_candidate' ELSE 'import_jump' END,
               t.evidence_id,t.target,t.slot FROM transfer t
        WHERE t.image_id=?1 AND t.mnemonic='jmp' AND (
          (t.kind='dispatch' AND t.slot IS NOT NULL AND
           EXISTS(SELECT 1 FROM import_slot i WHERE i.image_id=t.image_id AND i.slot=t.slot))
          OR (t.kind='unknown_jump' AND t.resolution='unowned' AND t.target IS NOT NULL AND (
              EXISTS(SELECT 1 FROM transfer r WHERE r.image_id=t.image_id AND r.target=t.site)
              OR EXISTS(SELECT 1 FROM address_use a WHERE a.image_id=t.image_id AND a.target=t.site)
              OR EXISTS(SELECT 1 FROM debug_thunk h WHERE h.image_id=t.image_id AND h.target=t.site)
              OR EXISTS(SELECT 1 FROM slot_record s WHERE s.image_id=t.image_id AND s.target=t.site)))
          OR EXISTS(SELECT 1 FROM debug_thunk d WHERE d.image_id=t.image_id AND d.start=t.site))
          AND (NOT EXISTS(SELECT 1 FROM transfer_body b WHERE b.image_id=t.image_id AND
                          b.site=t.site AND b.role='caller')
               OR EXISTS(SELECT 1 FROM debug_thunk d WHERE d.image_id=t.image_id AND d.start=t.site))
        ORDER BY 1,2,3
    )sql");
    records.bind(1, image);
    while (records.next()) {
        auto& node = nodes[std::string(records.text(0))];
        if (node.kind.empty() || node.kind == "jump_candidate" || node.kind == "import_jump") {
            node.kind = records.text(1);
            node.evidence = records.text(2);
        }
        const auto next = nullable(records, 3);
        const auto slot = nullable(records, 4);
        if (next) {
            node.conflict |= node.slot.has_value() || (node.next && node.next != next);
            node.next = next;
        }
        if (slot) {
            node.conflict |= node.next.has_value() || (node.slot && node.slot != slot);
            node.slot = slot;
        }
    }
    // Memoize each suffix, including cycles. Keep one next pointer rather than
    // copying the full chain to every caller and every intermediate thunk.
    std::vector<Stub*> path;
    for (auto& entry : nodes) {
        auto& first = entry.second;
        if (first.done)
            continue;
        auto* node = &first;
        while (!node->done && !node->visiting) {
            path.push_back(node);
            node->visiting = true;
            if (node->conflict || !node->next)
                break;
            const auto next = nodes.find(*node->next);
            if (next == nodes.end()) {
                node->target = node->next;
                break;
            }
            node = &next->second;
        }
        for (auto* step : path) {
            step->target = node->conflict ? Text{} : node->target;
            step->slot = node->conflict ? Text{} : node->slot;
            step->done = true;
            step->visiting = false;
        }
        path.clear();
    }
    for (const auto& [start, stub] : nodes) {
        const auto status = stub.conflict ? "conflict"
                            : stub.slot   ? "slot"
                            : stub.target ? "target"
                                          : "unresolved";
        db.run("INSERT INTO thunk VALUES(?,?,?,?,?,?,?,?)", image, start, stub.kind, stub.next,
               stub.target, stub.slot, std::string_view(status), stub.evidence);
    }
}

// The decoder leaves a formal that is still in its own register to abi_input.
// Publish such a forward only where a callee uses the value, or where the
// caller uses the returned one. Most forwarded objects never need a row.
void forwarded_inputs(Database& db) {
    db.exec(R"sql(
        CREATE TEMP VIEW unchanged_input AS
        SELECT a.image_id,a.site,a.location_index AS position,a.definition,
               (SELECT CASE WHEN count(*)=1 THEN min(b.entry) END
                FROM transfer_body p CROSS JOIN body_entry b USING(body_id)
                WHERE p.image_id=a.image_id AND p.site=a.site AND p.role='caller'
                  AND b.entry<=a.site AND a.site<b.end) AS entry
        FROM abi_input a WHERE a.bank='gpr' AND a.kind='incoming' AND a.source_bank='gpr'
          AND a.source_position=a.location_index AND a.width=8;

        CREATE TEMP TABLE forwarded AS
        WITH RECURSIVE wanted(image_id,entry,position) AS (
            SELECT p.image_id,p.entry,coalesce(p.source_position,p.position)
            FROM pointer_source p JOIN transfer t USING(image_id,site)
            WHERE p.entry_basis='decoder_entry' AND t.kind IN ('indirect_call','indirect_tail_candidate')
              AND (p.kind='parameter' OR (p.kind='selection' AND p.source_position IS NOT NULL))
            UNION
            SELECT image_id,entry,source_position FROM parameter_flow
            WHERE entry_basis='decoder_entry' AND use_kind IN ('written_through_parameter','stored_in_image')
            UNION
            SELECT a.image_id,a.entry,a.position
            FROM wanted w CROSS JOIN call_site c INDEXED BY calls_by_target
                 ON c.image_id=w.image_id AND c.target=w.entry
            CROSS JOIN unchanged_input a ON a.image_id=c.image_id AND a.site=c.site AND a.position=w.position
            WHERE c.import_id IS NULL AND a.entry IS NOT NULL
            UNION
            SELECT a.image_id,a.entry,a.source_position
            FROM wanted w CROSS JOIN call_site c INDEXED BY calls_by_target
                 ON c.image_id=w.image_id AND c.target=w.entry
            CROSS JOIN pointer_fact a ON a.image_id=c.image_id AND a.site=c.site
                 AND a.role='argument' AND a.position=w.position
            WHERE c.import_id IS NULL AND a.entry_basis='decoder_entry' AND a.source_position IS NOT NULL
        ), sites(image_id,site,position) AS (
            SELECT c.image_id,c.site,w.position
            FROM wanted w CROSS JOIN call_site c INDEXED BY calls_by_target
                 ON c.image_id=w.image_id AND c.target=w.entry WHERE c.import_id IS NULL
            UNION
            SELECT c.image_id,c.site,r.source_position
            FROM pointer_fact u CROSS JOIN call_site c ON c.image_id=u.image_id AND c.site=u.definition
            CROSS JOIN pointer_return r ON r.image_id=c.image_id AND r.entry=c.target
            WHERE u.kind='return_value' AND c.import_id IS NULL AND r.kind='parameter'
        )
        SELECT a.*,a.image_id||':e:forward:'||a.site||':'||a.position AS id,t.evidence_id AS source
        FROM sites s CROSS JOIN unchanged_input a USING(image_id,site,position)
        CROSS JOIN transfer t USING(image_id,site) WHERE a.entry IS NOT NULL;

        INSERT INTO evidence
        SELECT f.id,e.image_id,e.digest,e.format,'pointer:argument:'||f.site,'abi_input'
        FROM forwarded f JOIN evidence e ON e.id=f.source;
        INSERT INTO pointer_fact(image_id,site,role,kind,entry,definition,position,source_position,
                                 entry_basis,evidence_id)
        SELECT image_id,site,'argument','parameter',entry,definition,position,position,'decoder_entry',id
        FROM forwarded;
        DROP TABLE temp.forwarded;
        DROP VIEW temp.unchanged_input;
    )sql");
}

void pointer_flow(Database& db) {
    forwarded_inputs(db);
    // A return is a substitution at one call, not a shared slot connecting
    // all callers of an identity function. Keep the actual return witness.
    db.exec(R"sql(
        INSERT INTO pointer_flow
        SELECT u.evidence_id,CASE WHEN r.kind='address' THEN r.evidence_id ELSE a.evidence_id END,
               CASE WHEN r.pointer_result=1 THEN 'result' ELSE 'untyped_result' END,r.evidence_id
        FROM pointer_fact u CROSS JOIN call_site c ON c.image_id=u.image_id AND c.site=u.definition
        CROSS JOIN pointer_return r ON r.image_id=c.image_id AND r.entry=c.target
        LEFT JOIN pointer_fact a ON a.image_id=c.image_id AND a.site=c.site AND a.role='argument'
             AND a.position=r.source_position AND a.entry=u.entry
        WHERE u.kind='return_value' AND u.entry<=u.definition AND u.definition<u.site
          AND c.kind IN ('direct','indirect') AND c.import_id IS NULL AND r.pointer_result IS NOT 0
          AND ((r.kind='parameter' AND a.evidence_id IS NOT NULL)
               OR (r.kind='address' AND r.value IS NOT NULL));

        -- Never make a parameter of the callee out of an inferred containing
        -- range. Untyped results support open candidates, never summaries.
        WITH RECURSIVE inputs(id,position) AS (
            SELECT evidence_id,source_position FROM parameter_flow
            WHERE entry_basis='decoder_entry' AND use_kind<>'unknown' AND kind<>'return_value'
            UNION
            SELECT p.evidence_id,coalesce(p.source_position,p.position) FROM pointer_source p
            JOIN transfer t USING(image_id,site)
            WHERE p.entry_basis='decoder_entry'
              AND (p.kind='parameter' OR (p.kind='selection' AND p.source_position IS NOT NULL))
              AND t.kind IN ('indirect_call','indirect_tail_candidate')
            UNION
            SELECT e.use_id,i.position FROM inputs i CROSS JOIN pointer_flow e
              ON e.input_id=i.id AND e.kind='result'
        )
        INSERT INTO parameter_summary
        SELECT f.image_id,f.entry,i.position,
               CASE WHEN f.role='source' AND c.kind='tail' THEN 'tail_candidate'
                    WHEN f.role='source' THEN 'invoked'
                    WHEN f.role='return' THEN 'return_register'
                    WHEN f.role='argument' THEN 'passed_register'
                    WHEN f.kind='field' THEN 'written_through_parameter'
                    WHEN f.kind IN ('global','table') THEN 'stored_in_image' END,
               i.id,i.id
        FROM inputs i CROSS JOIN pointer_fact f ON f.evidence_id=i.id
        LEFT JOIN call_site c ON c.image_id=f.image_id AND c.site=f.site
        WHERE f.entry_basis='decoder_entry' AND f.entry IS NOT NULL
          AND ((f.role IN ('source','argument') AND c.site IS NOT NULL)
               OR (f.role='return' AND EXISTS(SELECT 1 FROM pointer_return r
                   WHERE r.evidence_id=i.id AND r.pointer_result=1))
               OR (f.role='write' AND f.kind IN ('global','table','field')));

        -- The reverse path from a parameter use to each recorded caller.
        -- Do not connect returns this way: the result edges above bind them.
        INSERT INTO pointer_flow
        SELECT f.evidence_id,a.evidence_id,'argument',f.evidence_id
        FROM parameter_summary s CROSS JOIN pointer_fact f ON f.evidence_id=s.via_id
        CROSS JOIN call_site c INDEXED BY calls_by_target ON c.image_id=s.image_id AND c.target=s.entry
        CROSS JOIN pointer_fact a ON a.image_id=c.image_id AND a.site=c.site
             AND a.role='argument' AND a.position=s.position
        WHERE s.effect<>'return_register' AND f.kind<>'return_value'
          AND c.import_id IS NULL AND a.kind IN ('address','selection','parameter','return_value');

        -- UNION visits each (entry,position,effect,terminal,first hop) once,
        -- even for recursive or convergent forwarding. A nested return or
        -- write to an unmapped output is not an effect on the caller's ABI.
        WITH RECURSIVE effects(image_id,entry,position,effect,witness_id,via_id) AS (
            SELECT * FROM parameter_summary WHERE effect IN ('stored_in_image','invoked')
            UNION
            SELECT e.image_id,a.entry,p.position,e.effect,e.witness_id,a.evidence_id
            FROM effects e CROSS JOIN call_site c INDEXED BY calls_by_target
                 ON c.image_id=e.image_id AND c.target=e.entry
            CROSS JOIN pointer_fact a ON a.image_id=c.image_id AND a.site=c.site
                 AND a.role='argument' AND a.position=e.position
            CROSS JOIN parameter_summary p ON p.image_id=a.image_id AND p.entry=a.entry
                 AND p.effect='passed_register' AND p.via_id=a.evidence_id
            WHERE c.kind IN ('direct','indirect') AND c.import_id IS NULL
        )
        INSERT INTO parameter_summary SELECT * FROM effects WHERE via_id<>witness_id;
    )sql");
}

void pointer_targets(Database& db) {
    pointer_flow(db);
    // Probe recorded data, never walk a potentially huge mask or assume that
    // adjacent pointer fields belong to the same column of a struct array.
    Statement slots(db.get(), R"sql(
        SELECT p.image_id,p.site,p.evidence_id,p.base,p.stride,u.site,u.evidence_id,
               u.target,b.entry,b.body_id,CASE WHEN p.kind='table' THEN 'table' ELSE u.kind END,i.import_id
        FROM pointer_fact p CROSS JOIN call_site c USING(image_id,site)
        CROSS JOIN address_use u ON u.image_id=p.image_id AND u.site BETWEEN p.base AND p.last
        LEFT JOIN thunk h ON h.image_id=u.image_id AND h.start=u.target
        LEFT JOIN body_entry b ON b.image_id=u.image_id AND b.entry=
            CASE WHEN h.start IS NULL THEN u.target ELSE h.target END
        LEFT JOIN import_stub i ON h.resolution='slot' AND i.image_id=u.image_id AND i.start=u.target
        WHERE p.role='source' AND p.kind IN ('global','table') AND c.resolution='unresolved'
          AND u.kind IN ('relocation','data_slot') AND (b.body_id IS NOT NULL OR i.import_id IS NOT NULL)
    )sql");
    while (slots.next()) {
        const auto stride = sqlite3_column_type(slots.get(), 4) == SQLITE_NULL
                                ? 8
                                : sqlite3_column_int64(slots.get(), 4);
        if (stride <= 0)
            throw std::runtime_error("invalid pointer table stride");
        if ((address_value(slots.text(5)) - address_value(slots.text(3))) %
            static_cast<std::uint64_t>(stride))
            continue;
        if (!slots.text(11).empty()) {
            db.run("INSERT INTO external_candidate VALUES(?,?,?,?,?,?,NULL,NULL)", slots.text(0),
                   slots.text(1), slots.text(11), slots.text(10), slots.text(2), slots.text(6));
            continue;
        }
        db.run("INSERT INTO pointer_target VALUES(?,?,?,?,NULL,NULL,NULL,NULL,?,?,?,?)",
               slots.text(0), slots.text(1), slots.text(2), slots.text(6), slots.text(7),
               slots.text(8), slots.text(9), slots.text(10));
    }
    // These are supporting paths, not a claim that every write was found. In
    // particular, a signature by itself cannot create a value path.
    follow_pointers(db);
    db.exec(R"sql(
        INSERT INTO pointer_target
        SELECT DISTINCT e.image_id,e.site,e.source_id,e.evidence_id,e.write_id,e.argument_id,NULL,NULL,
               b.raw_target,b.target,b.body_id,e.kind
        FROM external_candidate e CROSS JOIN import_body b ON b.import_id=e.import_id;

        INSERT INTO pointer_target
        SELECT d.image_id,d.site,d.source_id,d.export_id,NULL,d.name_id,NULL,NULL,
               d.raw_target,d.target,d.body_id,'dynamic_lookup'
        FROM dynamic_binding d;

        INSERT INTO candidate_record
        SELECT DISTINCT image_id,site,target,body_id,kind,origin_id,NULL FROM pointer_target;
    )sql");
}

// Classes that a receiver can have by its type, but without a table for that
// subobject in any image that the set admits. The same class in two images is
// one class, unless its name is local to a file.
void missing_receivers(Database& db) {
    db.exec(R"sql(
        CREATE TEMP TABLE receiver_absent AS
        WITH present AS MATERIALIZED (
          SELECT t.set_id,CASE WHEN instr(d.raw_name,'?A0x') THEN d.image_id ELSE '' END AS owner,
                 substr(d.raw_name,5) AS name,t.subobject
          FROM temp.receiver_table t CROSS JOIN class_descriptor d
            ON d.image_id=t.image_id AND d.descriptor=t.class_rva
          UNION
          SELECT t.set_id,CASE WHEN instr(c.unique_name,'?A0x') THEN c.image_id ELSE '' END,
                 substr(c.unique_name,5),t.subobject
          FROM temp.receiver_table t JOIN temp.pdb_layout p
            ON p.table_evidence_id=t.table_id AND p.displacement=t.subobject
          CROSS JOIN pdb_class c ON c.image_id=p.image_id AND c.type_id=p.complete_type_id
          WHERE t.class_rva IS NULL
        ), classes AS MATERIALIZED (
          SELECT r.set_id,CASE WHEN instr(d.raw_name,'?A0x') THEN d.image_id ELSE '' END AS owner,
                 substr(d.raw_name,5) AS name,r.subobject,d.raw_name,r.target_image_id,r.class_rva,
                 (SELECT min(u.address_point) FROM unlisted_vtable u WHERE u.image_id=r.target_image_id
                    AND u.class_rva=r.class_rva AND u.object_offset=r.subobject) AS address_point
          FROM temp.receiver_objects r CROSS JOIN class_descriptor d
            ON d.image_id=r.target_image_id AND d.descriptor=r.class_rva
          CROSS JOIN image i ON i.id=d.image_id AND i.format='PE'
          UNION ALL
          SELECT g.set_id,CASE WHEN instr(g.identity,'?A0x') THEN g.image_id ELSE '' END,
                 substr(g.identity,5),g.adjustment,g.identity,NULL,NULL,NULL
          FROM virtual_set g CROSS JOIN image i ON i.id=g.image_id AND i.format='PE'
          WHERE NOT EXISTS(SELECT 1 FROM temp.receiver_objects r WHERE r.set_id=g.set_id)
            AND NOT EXISTS(SELECT 1 FROM temp.receiver_unplaced r WHERE r.set_id=g.set_id)
        ), ranked AS (
          SELECT c.*,row_number() OVER (PARTITION BY set_id,owner,name,subobject
                                        ORDER BY address_point IS NULL,target_image_id,class_rva) AS place
          FROM classes c WHERE NOT EXISTS(SELECT 1 FROM present p WHERE p.set_id=c.set_id
            AND p.owner=c.owner AND p.name=c.name AND p.subobject=c.subobject)
        )
        SELECT set_id,raw_name,target_image_id AS image_id,class_rva,subobject,address_point
        FROM ranked WHERE place=1;
        CREATE INDEX temp.receiver_absences ON receiver_absent(set_id);
    )sql");
}

// Account for each selected table and class that gave no option and no import.
// Known alternatives stay as they are.
void unresolved_receivers(Database& db) {
    db.exec(R"sql(
        CREATE TEMP TABLE receiver_gap AS
        SELECT r.set_id,r.image_id,r.class_rva,r.subobject,r.address_point,r.table_id,
               s.evidence_id AS slot_id,s.target,s.symbol,t.start AS thunk,t.resolution,t.slot,
               t.evidence_id AS thunk_id,CASE WHEN t.start IS NULL THEN s.target ELSE t.target END AS final_target
        FROM temp.receiver_table r
        LEFT JOIN slot_record s ON s.image_id=r.image_id AND s.address_point=r.address_point
          AND s.byte_offset=r.offset
        LEFT JOIN thunk t ON t.image_id=s.image_id AND t.start=s.target
        WHERE NOT EXISTS(SELECT 1 FROM virtual_option o WHERE o.set_id=r.set_id AND o.table_evidence_id=r.table_id
                         AND o.slot_evidence_id=s.evidence_id AND o.receiver_offset=r.subobject)
          AND NOT EXISTS(SELECT 1 FROM virtual_import o WHERE o.set_id=r.set_id AND o.table_evidence_id=r.table_id
                         AND o.slot_evidence_id=s.evidence_id AND o.receiver_offset=r.subobject);

        -- The trap without an import: an ELF dynamic symbol, or a public name
        -- of an address that has no recorded body.
        CREATE TEMP TABLE pure_slot AS
        SELECT DISTINCT g.slot_id FROM temp.receiver_gap g CROSS JOIN image i ON i.id=g.image_id
        WHERE (i.format='ELF' AND (g.symbol='__cxa_pure_virtual' OR g.symbol GLOB '__cxa_pure_virtual@*'))
           OR (i.format='PE' AND (SELECT count(DISTINCT n.spelling)=1 AND min(n.spelling)='_purecall'
                 FROM instance p JOIN definition d ON d.id=p.definition_id
                 JOIN unit u ON u.id=d.unit_id AND u.image_id=g.image_id
                 JOIN name n ON n.definition_id=p.definition_id AND n.kind='linkage'
                 WHERE p.kind='public' AND p.body_id IS NULL AND p.start=g.final_target));
        INSERT INTO virtual_import
        SELECT DISTINCT set_id,image_id,class_rva,subobject,address_point,NULL,NULL,table_id,slot_id,1
        FROM temp.receiver_gap WHERE slot_id IN (SELECT slot_id FROM temp.pure_slot);

        INSERT INTO virtual_unresolved
        SELECT DISTINCT NULL,g.set_id,CASE WHEN g.slot_id IS NULL THEN 'slot_not_recorded'
                 WHEN g.target IS NULL THEN 'slot_target_not_recorded'
                 WHEN g.resolution='conflict' THEN 'thunk_conflict'
                 WHEN i.evidence_id IS NOT NULL THEN 'ambiguous_import'
                 WHEN g.thunk IS NOT NULL AND g.final_target IS NULL THEN 'thunk_target_not_identified'
                 ELSE 'target_body_not_identified' END,
               d.raw_name,g.image_id,g.class_rva,g.subobject,g.address_point,g.table_id,g.slot_id,
               g.target,g.final_target,g.thunk_id,i.evidence_id
        FROM temp.receiver_gap g
        LEFT JOIN class_descriptor d ON d.image_id=g.image_id AND d.descriptor=g.class_rva
        LEFT JOIN import_slot i ON g.resolution='slot' AND i.image_id=g.image_id AND i.slot=g.slot
        WHERE g.slot_id IS NULL OR g.slot_id NOT IN (SELECT slot_id FROM temp.pure_slot)
        ORDER BY g.set_id,g.table_id,g.subobject,g.slot_id,i.evidence_id;
        DROP TABLE temp.receiver_gap;
        DROP TABLE temp.pure_slot;

        -- A class that takes its constructor, destructor or table from a
        -- module that this build does not have comes from there. That is a
        -- lead: an abstract class can do it too. Only images that could give
        -- the set a table count, as an importer or as a supplied module.
        CREATE TEMP TABLE absent_import AS
        WITH members(prefix) AS (VALUES ('??0'),('??1'),('??_7'),('??_G'),('??_E')), wanted AS MATERIALIZED (
          SELECT DISTINCT g.image_id,a.raw_name FROM temp.receiver_absent a JOIN virtual_set g USING(set_id)
          WHERE instr(a.raw_name,'?A0x')=0 AND a.address_point IS NULL
        ), imports AS MATERIALIZED (
          SELECT c.raw_name,s.image_id,lower(s.library) AS library,min(s.evidence_id) AS import_id
          FROM (SELECT DISTINCT raw_name FROM wanted) c CROSS JOIN members m
          CROSS JOIN import_slot s ON s.name>=m.prefix||substr(c.raw_name,5)
            AND s.name<m.prefix||substr(c.raw_name,5)||'~'
          GROUP BY c.raw_name,s.image_id,lower(s.library)
        ), peers AS MATERIALIZED (
          SELECT g.id AS image_id,p.id AS peer_id FROM image g CROSS JOIN image p
            ON p.format=g.format AND p.machine=g.machine
          WHERE g.id IN (SELECT image_id FROM wanted)
            AND (p.id=g.id OR (g.status='matched' AND p.status='matched'))
        )
        SELECT w.image_id,w.raw_name,min(s.import_id) AS import_id
        FROM imports s CROSS JOIN wanted w ON w.raw_name=s.raw_name
        CROSS JOIN peers p ON p.image_id=w.image_id AND p.peer_id=s.image_id
        WHERE NOT EXISTS(SELECT 1 FROM module x JOIN peers q ON q.peer_id=x.image_id
                         WHERE x.name=s.library AND q.image_id=w.image_id)
        GROUP BY w.image_id,w.raw_name,s.library;
        INSERT INTO virtual_unresolved
        SELECT NULL,a.set_id,CASE WHEN a.address_point IS NULL THEN 'class_table_not_recorded' ELSE 'table_not_decoded' END,
               a.raw_name,a.image_id,a.class_rva,a.subobject,a.address_point,NULL,NULL,NULL,NULL,NULL,m.import_id
        FROM temp.receiver_absent a JOIN virtual_set g USING(set_id)
        LEFT JOIN temp.absent_import m ON m.image_id=g.image_id AND m.raw_name=a.raw_name
          AND a.address_point IS NULL
        ORDER BY a.set_id,a.raw_name,a.image_id,a.subobject,m.import_id;
        DROP TABLE temp.absent_import;
        DROP TABLE temp.receiver_absent;
        INSERT INTO virtual_unresolved(set_id,reason,class_name,table_image_id,class_rva)
        SELECT DISTINCT set_id,'subobject_not_identified',raw_name,image_id,class_rva
        FROM temp.receiver_unplaced ORDER BY set_id,raw_name,image_id,class_rva;
        DROP TABLE temp.receiver_unplaced;
    )sql");
}

void assess_receivers(Database& db) {
    if (!Statement(db.get(), "SELECT 1 FROM virtual_target LIMIT 1").next() ||
        Statement(db.get(), "SELECT 1 FROM receiver_inventory WHERE reason IS NOT NULL LIMIT 1")
            .next())
        return;
    // Keep the denominator independent of resolution: a missing slot, thunk
    // destination or body must not silently remove a table from the check.
    db.exec(R"sql(
        WITH sizes AS MATERIALIZED (
          SELECT set_id,count(*) AS paths FROM virtual_option GROUP BY set_id
        ), types AS MATERIALIZED (
          SELECT v.image_id,v.site,d.instance_id AS context_id,d.evidence_id AS type_id,
                 f.evidence_id AS parameter_id,v.set_id,z.paths
          FROM virtual_source v JOIN sizes z USING(set_id)
          JOIN debug_signature d ON d.evidence_id=v.type_evidence_id
          JOIN function_type f ON f.instance_id=d.instance_id
          JOIN call_operand o ON o.image_id=v.image_id AND o.site=v.site
          JOIN transfer_body b ON b.image_id=v.image_id AND b.site=v.site AND b.role='caller'
          JOIN instance i ON i.id=d.instance_id AND i.body_id=b.body_id
          JOIN call_site c ON c.image_id=v.image_id AND c.site=v.site
          WHERE i.kind='standalone' AND i.start=o.receiver_entry AND NOT f.member
            AND f.first_pointee_unique_name IS NOT NULL AND f.first_pointee_type_id IS NOT NULL
            AND ((d.kind='site' AND d.member AND d.class_unique_name=f.first_pointee_unique_name)
                 OR (d.evidence_id=f.evidence_id AND v.operand_site<>v.site))
            AND c.target IS NULL AND c.import_id IS NULL
            AND NOT EXISTS(SELECT 1 FROM call_inline x WHERE x.image_id=v.image_id AND x.site=v.site)
            AND NOT EXISTS(SELECT 1 FROM candidate_record x WHERE x.image_id=v.image_id
                           AND x.site=v.site AND x.kind<>'virtual_slot')
            AND NOT EXISTS(SELECT 1 FROM receiver_store x WHERE x.image_id=v.image_id AND x.site=v.site)
            AND NOT EXISTS(SELECT 1 FROM function_type x WHERE x.instance_id=i.id AND x.evidence_id<>f.evidence_id)
            AND NOT EXISTS(SELECT 1 FROM site_type x WHERE x.image_id=v.image_id AND x.site=v.site
                           AND (x.instance_id IS NULL OR (x.instance_id=i.id AND x.evidence_id<>d.evidence_id)))
          GROUP BY v.image_id,v.site,d.instance_id
          HAVING count(*)=1
        ), layouts AS MATERIALIZED (
          SELECT DISTINCT raw_name,image_id,complete_rva,displacement,table_evidence_id FROM receiver_layout
        ), complete AS MATERIALIZED (
          SELECT g.set_id FROM virtual_set g JOIN sizes z USING(set_id)
          JOIN layouts l ON l.raw_name=g.identity
            AND (l.image_id=g.image_id OR instr(g.identity,'?A0x')=0)
          LEFT JOIN virtual_option v ON v.set_id=g.set_id AND v.table_evidence_id=l.table_evidence_id
            AND v.receiver_offset=l.displacement
          LEFT JOIN slot_record s ON s.evidence_id=v.slot_evidence_id
          LEFT JOIN relocation r ON r.image_id=s.image_id AND r.site=s.slot
          WHERE g.set_id IN (SELECT set_id FROM types) AND g.adjustment=0
            AND NOT EXISTS(SELECT 1 FROM virtual_import x WHERE x.set_id=g.set_id)
            AND NOT EXISTS(SELECT 1 FROM virtual_unresolved x WHERE x.set_id=g.set_id AND x.import_id IS NOT NULL)
          GROUP BY g.set_id
          HAVING count(*)=z.paths AND count(*)=count(DISTINCT l.table_evidence_id)
             AND count(*)=count(v.body_id) AND count(*)=count(r.evidence_id)
             AND min(r.kind IS 10 AND r.target IS s.target AND s.target IS NOT NULL)
        )
        INSERT INTO receiver_proof
        SELECT t.image_id,t.site,t.context_id,t.type_id,t.parameter_id,t.paths
        FROM types t JOIN complete USING(set_id);

        -- Logical proof does not cross a fold. The physical union is closed
        -- only if every owner has a proof and every path belongs to one.
        WITH sizes AS MATERIALIZED (
          SELECT set_id,count(*) AS paths FROM virtual_option GROUP BY set_id
        ), proven AS (
          SELECT image_id,site,count(*) AS owners,sum(table_count) AS paths
          FROM receiver_proof GROUP BY image_id,site
        )
        UPDATE call_site AS c SET target_proof='receiver_tables' FROM proven p
        WHERE c.image_id=p.image_id AND c.site=p.site
          AND p.paths=(SELECT sum(z.paths) FROM virtual_source v JOIN sizes z USING(set_id)
                       WHERE v.image_id=p.image_id AND v.site=p.site)
          AND p.owners=(SELECT count(*) FROM transfer_body b LEFT JOIN instance i
                        ON i.body_id=b.body_id AND i.kind<>'inline'
                        WHERE b.image_id=p.image_id AND b.site=p.site AND b.role='caller')
          AND NOT EXISTS(SELECT 1 FROM temp.open_site o WHERE o.image_id=p.image_id AND o.site=p.site);
    )sql");
}

// Follow each export of a supplied module to a body. A forwarder leads to
// another module by name, which the build may not supply, may supply twice or
// may supply unpinned. Only the last export reached can name a body. A chain of
// more than 32 forwarders reaches none.
void bind_exports(Database& db) {
    db.exec(R"sql(
        CREATE TEMP TABLE provider(name TEXT COLLATE NOCASE, image_id TEXT, machine TEXT, pinned INTEGER,
                                   PRIMARY KEY(name,image_id)) WITHOUT ROWID;
        INSERT INTO provider
        SELECT m.name,m.image_id,i.machine,i.sha256 IS i.expected_sha256
               AND (SELECT count(*) FROM module x WHERE x.name=m.name)=1
               AND EXISTS(SELECT 1 FROM image_family f WHERE f.image_id=i.id AND f.family='exports'
                          AND f.status='complete')
               AND NOT EXISTS(SELECT 1 FROM gap g WHERE g.image_id=i.id AND g.family='remaining_records')
        FROM module m JOIN image i ON i.id=m.image_id WHERE i.status='matched' AND i.format='PE';

        CREATE TEMP VIEW exported_body AS
        SELECT r.image_id,r.kind,r.name,r.ordinal,r.evidence_id AS export_id,r.target AS raw_target,
               h.evidence_id AS thunk_id,b.entry AS target,b.body_id
        FROM root r LEFT JOIN thunk h ON h.image_id=r.image_id AND h.start=r.target
        JOIN body_entry b ON b.image_id=r.image_id
         AND b.entry=CASE WHEN h.start IS NULL THEN r.target ELSE h.target END
        WHERE r.kind='export';

        INSERT INTO export_binding
        SELECT p.image_id,e.export_id,e.name,e.ordinal,e.image_id,e.export_id,e.raw_target,e.thunk_id,
               e.target,e.body_id,1
        FROM temp.provider p CROSS JOIN temp.exported_body e ON e.image_id=p.image_id;

        -- Each arm of an OR repeats all indexed terms, also the condition of a
        -- partial index. Otherwise every forwarder reads the whole module.
        WITH RECURSIVE chain(module_image_id,source_id,name,ordinal,machine,library,target_name,
                             target_ordinal,verified,depth) AS (
          SELECT p.image_id,f.evidence_id,f.name,f.ordinal,p.machine,f.library,f.target_name,
                 f.target_ordinal,p.pinned,1
          FROM temp.provider p CROSS JOIN export_forward f ON f.image_id=p.image_id
          UNION
          SELECT c.module_image_id,c.source_id,c.name,c.ordinal,c.machine,f.library,f.target_name,
                 f.target_ordinal,c.verified AND p.pinned,c.depth+1
          FROM chain c CROSS JOIN temp.provider p ON p.name=c.library AND p.machine=c.machine
          CROSS JOIN export_forward f
            ON (f.image_id=p.image_id AND c.target_ordinal IS NULL AND f.name=c.target_name)
            OR (f.image_id=p.image_id AND f.ordinal=c.target_ordinal)
          WHERE c.depth<32
        )
        INSERT INTO export_binding
        SELECT c.module_image_id,c.source_id,c.name,c.ordinal,e.image_id,e.export_id,e.raw_target,
               e.thunk_id,e.target,e.body_id,min(c.verified AND p.pinned)
        FROM chain c CROSS JOIN temp.provider p ON p.name=c.library AND p.machine=c.machine
        CROSS JOIN temp.exported_body e
          ON (e.image_id=p.image_id AND e.kind='export' AND c.target_ordinal IS NULL AND e.name=c.target_name)
          OR (e.image_id=p.image_id AND e.kind='export' AND e.ordinal=c.target_ordinal)
        GROUP BY c.source_id,e.export_id,e.body_id;
        DROP VIEW temp.exported_body;
        DROP TABLE temp.provider;
    )sql");
}

void assess_calls(Database& db) {
    // Not every path into these sites is known. Values carried to one are
    // possible, but only an operand encoded in the instruction can be proven.
    db.exec(R"sql(
        CREATE TEMP TABLE open_site(image_id TEXT, site TEXT, PRIMARY KEY(image_id,site)) WITHOUT ROWID;
        INSERT INTO open_site SELECT c.image_id,c.site
        FROM open_flow o CROSS JOIN call_site c
          ON c.image_id=o.image_id AND c.site>=o.start AND c.site<o.end
        CROSS JOIN transfer t ON t.image_id=c.image_id AND t.site=c.site
        WHERE t.kind NOT IN ('direct_call','tail_candidate') AND t.target IS NULL
          AND (t.slot IS NULL OR EXISTS(SELECT 1 FROM call_operand p WHERE p.image_id=t.image_id
                                        AND p.site=t.site AND p.guard_slot IS NOT NULL));
    )sql");
    assess_receivers(db);
    // A unique entry is a physical destination even if several logical names
    // share it. Do not infer a unique entry from the first matching range.
    db.exec(R"sql(
        UPDATE call_site AS c SET target_proof=CASE
            WHEN resolution='direct_address' THEN 'direct_operand'
            WHEN EXISTS(SELECT 1 FROM call_operand o WHERE o.image_id=c.image_id AND o.site=c.site
                          AND o.address IS NOT NULL) THEN 'address_operand'
            ELSE 'thunk_chain' END
        WHERE resolution IN ('direct_address','address_operand','via_thunk') AND target IS NOT NULL
          AND (SELECT count(*) FROM body_entry b WHERE b.image_id=c.image_id AND b.entry=c.target)=1
          AND NOT EXISTS(SELECT 1 FROM call_candidate p WHERE p.image_id=c.image_id AND p.site=c.site)
          AND NOT EXISTS(SELECT 1 FROM temp.open_site x WHERE x.image_id=c.image_id AND x.site=c.site);

        -- Check the module inventory as well as the surviving candidates. A
        -- missing or mismatched second provider is still a naming collision.
        WITH bindings AS (
          SELECT i.image_id,i.site,i.target_image_id,i.export_id,i.verified,'import_binding' AS proof,
                 s.library AS module_name,CASE WHEN s.delay_load THEN 'delay_imports' ELSE 'imports' END AS family
          FROM import_binding i JOIN import_slot s ON s.evidence_id=i.import_id
          UNION ALL
          SELECT d.image_id,d.site,d.target_image_id,d.export_id,d.verified,'constant_lookup',m.name,'imports'
          FROM dynamic_binding d JOIN dynamic_lookup m ON m.image_id=d.image_id AND m.site=d.module_site
          JOIN dynamic_lookup l ON l.image_id=d.image_id AND l.site=d.lookup_site
          WHERE m.reason IS NULL AND l.reason IS NULL AND d.module_site<d.lookup_site AND d.lookup_site<d.site
        ), proven AS (
          SELECT b.image_id,b.site,b.proof FROM bindings b
          JOIN image i ON i.id=b.image_id AND i.status='matched' AND i.sha256=i.expected_sha256
          JOIN image p ON p.id=b.target_image_id AND p.status='matched' AND p.sha256=p.expected_sha256
          JOIN image_family s ON s.image_id=b.image_id AND s.family=b.family AND s.status='complete'
          JOIN image_family e ON e.image_id=b.target_image_id AND e.family='exports' AND e.status='complete'
          WHERE b.verified AND (SELECT count(*) FROM module m WHERE m.name=b.module_name)=1
            AND (SELECT count(*) FROM call_candidate t WHERE t.image_id=b.image_id AND t.site=b.site)=1
            AND NOT EXISTS(SELECT 1 FROM gap g WHERE g.family='remaining_records'
                            AND g.image_id IN (b.image_id,b.target_image_id))
          GROUP BY b.image_id,b.site HAVING count(*)=1
        )
        UPDATE call_site AS c SET target_proof=p.proof FROM proven p
        WHERE c.image_id=p.image_id AND c.site=p.site AND c.target IS NULL
          AND NOT EXISTS(SELECT 1 FROM temp.open_site x WHERE x.image_id=c.image_id AND x.site=c.site);

        -- An address merge retains each defining instruction. The decoder adds
        -- an unbound alternative for each path it could not follow. That, a
        -- skipped instruction or an open interval defeats this proof.
        WITH choices AS (
          SELECT p.image_id,p.site,p.entry FROM pointer_source p
          JOIN transfer_body o ON o.image_id=p.image_id AND o.site=p.site AND o.role='caller'
          JOIN body_range r ON r.body_id=o.body_id AND r.start=p.entry
          WHERE p.kind='selection' AND p.entry_basis='decoder_entry'
            AND EXISTS(SELECT 1 FROM image WHERE id=p.image_id AND format='PE')
            AND EXISTS(SELECT 1 FROM decoded_range d WHERE d.image_id=p.image_id
                       AND d.start=(SELECT max(start) FROM decoded_range WHERE image_id=p.image_id
                                    AND start<=p.entry) AND d.end>p.site)
            AND NOT EXISTS(SELECT 1 FROM temp.open_site x WHERE x.image_id=p.image_id AND x.site=p.site)
            AND NOT EXISTS(SELECT 1 FROM gap g WHERE g.image_id=p.image_id AND g.family='remaining_records')
          GROUP BY p.image_id,p.site
          HAVING count(*)>=2 AND count(*)=count(DISTINCT p.evidence_id)
            AND min(p.definition>=p.entry AND p.definition<r.end)
            AND min(EXISTS(SELECT 1 FROM address_use a WHERE a.image_id=p.image_id
                       AND a.site=p.definition AND a.target=p.value AND a.kind='lea'))
            AND min((SELECT count(*) FROM pointer_target t WHERE t.source_id=p.evidence_id
                     AND t.kind='selection' AND t.raw_target=p.value)=1)
            AND count(*)=(SELECT count(*) FROM call_candidate t WHERE t.image_id=p.image_id AND t.site=p.site)
        )
        UPDATE call_site AS c SET target_proof='address_selection' FROM choices p
        WHERE c.image_id=p.image_id AND c.site=p.site AND c.target IS NULL AND c.import_id IS NULL;

        -- Count cells, not origins. A DIR64 relocation and a data scan can both
        -- describe one word. A missing cell cannot be replaced by an alias.
        WITH cells AS (
          SELECT p.image_id,p.site,p.evidence_id,a.site AS cell,x.cell_count,
                 count(DISTINCT t.body_id)=1 AND count(DISTINCT t.raw_target)=1
                 AND count(DISTINCT r.evidence_id)=1 AND min(r.kind IS 10 AND r.target IS t.raw_target)
                 AND max(a.kind='data_slot') AND max(a.kind='relocation') AS verified
          FROM pointer_extent x CROSS JOIN pointer_fact p ON p.evidence_id=x.source_id
          CROSS JOIN pointer_target t ON t.source_id=x.source_id
          CROSS JOIN address_use a ON a.evidence_id=t.origin_id
          LEFT JOIN relocation r ON r.image_id=a.image_id AND r.site=a.site
          WHERE x.file_start IS NOT NULL AND x.reason IS NULL AND p.entry_basis='decoder_entry'
            AND EXISTS(SELECT 1 FROM image WHERE id=p.image_id AND format='PE')
            AND p.bound_site IS NOT NULL AND (p.step_site IS NULL)=(p.backedge IS NULL)
            AND a.kind IN ('data_slot','relocation')
          GROUP BY p.image_id,p.site,p.evidence_id,a.site
        ), complete AS (
          SELECT image_id,site,evidence_id FROM cells
          GROUP BY image_id,site,evidence_id HAVING min(verified) AND count(*)=cell_count
        )
        UPDATE call_site AS c SET target_proof='readonly_table' FROM complete x
        WHERE c.image_id=x.image_id AND c.site=x.site AND c.target IS NULL AND c.import_id IS NULL
          AND NOT EXISTS(SELECT 1 FROM temp.open_site o WHERE o.image_id=x.image_id AND o.site=x.site)
          AND NOT EXISTS(SELECT 1 FROM gap g WHERE g.image_id=x.image_id AND g.family='remaining_records')
          AND NOT EXISTS(SELECT 1 FROM call_candidate t WHERE t.image_id=x.image_id AND t.site=x.site
                         AND t.kind<>'table')
          AND NOT EXISTS(SELECT 1 FROM pointer_target t WHERE t.image_id=x.image_id AND t.site=x.site
                         AND (t.source_id<>x.evidence_id OR t.write_id IS NOT NULL));

        UPDATE call_site AS c SET target_reason=CASE
          WHEN resolution='ambiguous_import' THEN 'ambiguous_import'
          WHEN import_id IS NOT NULL THEN CASE WHEN EXISTS(
             SELECT 1 FROM temp.open_site x WHERE x.image_id=c.image_id AND x.site=c.site)
             THEN 'incoming_paths_incomplete' WHEN EXISTS(
             SELECT 1 FROM call_candidate t WHERE t.image_id=c.image_id AND t.site=c.site)
             THEN 'import_binding_not_unique_or_unverified' ELSE 'import_provider_not_identified' END
          WHEN target IS NOT NULL THEN CASE WHEN EXISTS(
             SELECT 1 FROM temp.open_site x WHERE x.image_id=c.image_id AND x.site=c.site)
             THEN 'incoming_paths_incomplete' WHEN EXISTS(
             SELECT 1 FROM body_entry b WHERE b.image_id=c.image_id AND b.entry=c.target)
             THEN 'ambiguous_target_body' ELSE 'target_body_not_identified' END
          WHEN EXISTS(SELECT 1 FROM virtual_target v WHERE v.image_id=c.image_id AND v.site=c.site)
            OR EXISTS(SELECT 1 FROM external_target v WHERE v.image_id=c.image_id AND v.site=c.site
                      AND v.kind='virtual_slot')
             THEN 'receiver_set_incomplete'
          WHEN first_thunk IS NOT NULL THEN 'thunk_target_not_identified'
          WHEN EXISTS(SELECT 1 FROM call_operand o WHERE o.image_id=c.image_id AND o.site=c.site
                      AND o.slot_offset IS NOT NULL) THEN CASE
             WHEN EXISTS(SELECT 1 FROM image WHERE id=c.image_id AND format='ELF')
               AND NOT EXISTS(SELECT 1 FROM virtual_source s WHERE s.image_id=c.image_id AND s.site=c.site)
               THEN 'receiver_type_link_unavailable'
             -- The class is known, but no image here has a table for it or
             -- for a recorded class derived from it.
             WHEN EXISTS(SELECT 1 FROM virtual_source s WHERE s.image_id=c.image_id AND s.site=c.site)
               AND NOT EXISTS(SELECT 1 FROM virtual_source s JOIN virtual_set g USING(set_id)
                              WHERE s.image_id=c.image_id AND s.site=c.site
                                AND (g.table_count OR g.missing_table)) THEN 'receiver_table_not_recorded'
             WHEN EXISTS(SELECT 1 FROM unresolved_receiver u WHERE u.image_id=c.image_id AND u.site=c.site
                         AND u.table_evidence_id IS NOT NULL) THEN 'receiver_slot_not_resolved'
             ELSE 'receiver_table_not_identified' END
          ELSE coalesce((SELECT CASE p.kind
                  WHEN 'parameter' THEN 'parameter_inputs_incomplete'
                  WHEN 'field' THEN 'field_writes_incomplete'
                  WHEN 'pointee' THEN 'field_writes_incomplete'
                  WHEN 'result_field' THEN 'field_writes_incomplete'
                  WHEN 'frame' THEN 'local_writes_incomplete'
                  WHEN 'global' THEN 'global_writes_incomplete'
                  WHEN 'table' THEN 'table_writes_incomplete'
                  WHEN 'selection' THEN 'selection_paths_incomplete'
                  WHEN 'address' THEN 'address_path_incomplete'
                  WHEN 'return_value' THEN 'return_value_not_proven' END
              FROM pointer_source p WHERE p.image_id=c.image_id AND p.site=c.site
              ORDER BY p.kind,p.evidence_id LIMIT 1),
              CASE WHEN slot IS NOT NULL THEN 'memory_writes_incomplete'
                   ELSE 'operand_value_not_identified' END) END
        WHERE target_proof IS NULL;

        -- Shared sites have no other candidate or recorded destination. Count
        -- their owners once per set, not once per table, body and site.
        WITH uses AS MATERIALIZED (
          SELECT set_id,count(*) AS n,sum(owner_id IS NULL) AS missing
          FROM shared_reference_site GROUP BY set_id
        ), totals AS (
          SELECT body_id,count(*) AS n,sum(owner_id IS NULL) AS missing
          FROM individual_reference GROUP BY body_id
          UNION ALL
          SELECT b.body_id,u.n,u.missing FROM virtual_body b JOIN uses u USING(set_id)
        )
        INSERT INTO caller_totals
        SELECT body_id,sum(n),sum(missing) FROM totals GROUP BY body_id;
        DROP TABLE temp.open_site;
    )sql");
}

void inventory_callers(Database& db) {
    // Never join the (potentially enormous) logical candidate sets here.
    // A target proof alone doesn't close a dispatch, a registration or an
    // unowned branch. Even a completely tiled image can have fall-through.
    db.exec(R"sql(
        WITH paths AS (
          SELECT image_id,count(*) AS n,
                 sum(kind IN ('indirect_call','indirect_tail_candidate')) AS indirect,
                 sum(CASE WHEN kind IN ('direct_call','tail_candidate','indirect_call',
                                        'indirect_tail_candidate','intra_body_jump')
                                 OR (kind='return' AND mnemonic='ret') THEN 0 ELSE 1 END) AS other
          FROM transfer GROUP BY image_id
        ), sites AS (
          SELECT image_id,count(*) AS n,sum(status='open') AS unresolved
          FROM call_answer GROUP BY image_id
        ), addresses AS (
          SELECT image_id,count(*) AS n FROM address_use GROUP BY image_id
        )
        INSERT INTO caller_scan
        SELECT i.id,coalesce(p.n,0),coalesce(s.n,0),coalesce(p.indirect,0),
               coalesce(s.unresolved,0),coalesce(p.other,0),coalesce(a.n,0),
               (SELECT count(*) FROM root WHERE image_id=i.id),
               CASE WHEN EXISTS(SELECT 1 FROM coverage WHERE image_id=i.id
                                AND family='caller_partition' AND complete=1)
                    THEN (SELECT count(*) FROM body_entry b WHERE b.image_id=i.id AND NOT EXISTS(
                        SELECT 1 FROM transfer t WHERE t.image_id=b.image_id
                        AND t.site>=b.entry AND t.site<b.end AND t.next_pc=b.end
                        AND (t.kind='tail_candidate' OR (t.kind='return' AND t.mnemonic='ret'))))
               END,i.evidence_id
        FROM image i LEFT JOIN paths p ON p.image_id=i.id
        LEFT JOIN sites s ON s.image_id=i.id LEFT JOIN addresses a ON a.image_id=i.id;

        WITH inventory AS MATERIALIZED (SELECT * FROM caller_inventory)
        INSERT INTO gap
        SELECT image_id||':caller-inventory',image_id,image_id,'caller_inventory',reason,
               CASE reason
                 WHEN 'function_scope_only' THEN 'Audit of all executable sections, relocations and general data slots'
                 WHEN 'unpinned_image' THEN 'Explicit image SHA-256 in the build manifest'
                 WHEN 'unsupported_caller_model' THEN 'Static entry coverage for this format and architecture'
                 WHEN 'provider_boundary' THEN 'Complete loader, binding and callback inventory across providers'
                 WHEN 'dependency_inventory_incomplete' THEN 'All PE import descriptors or ELF DT_NEEDED names'
                 WHEN 'open_call_targets' THEN 'Resolve all open call destinations'
                 WHEN 'indirect_paths' THEN 'Independent proof of every indirect path and its inputs'
                 WHEN 'unclassified_paths' THEN 'Classify all remaining branches, dispatches and system transfers'
                 WHEN 'possible_fallthrough' THEN 'Return or terminal direct tail at each physical boundary'
                 WHEN 'thunk_boundary' THEN 'Complete linker and thunk attribution'
                 ELSE 'Verified images with decoded bytes, disjoint bodies, loader, address and root records'
               END,NULL,NULL,evidence_id FROM inventory WHERE reason IS NOT NULL;

        INSERT INTO coverage
        SELECT image_id||':caller-inventory',image_id,image_id,'caller_inventory','images',
               'pinned static entries; target-specific exposure checked separately',1,1,1,0,0,0,0,
               NOT EXISTS(SELECT 1 FROM gap g WHERE g.id=s.image_id||':caller-inventory'),evidence_id
        FROM caller_scan s;
    )sql");
}
} // namespace

void resolve_calls(Database& db, const Plan& plan) {
    Statement images(db.get(), "SELECT id FROM image WHERE status='matched' ORDER BY id");
    while (images.next())
        stubs(db, images.text(0));
    db.exec(R"sql(
        UPDATE transfer AS t SET kind='indirect_tail_candidate'
        WHERE t.kind='dispatch' AND t.mnemonic='jmp' AND EXISTS(
           SELECT 1 FROM debug_signature s WHERE s.image_id=t.image_id AND s.site=t.site
             AND s.kind='site' AND s.instance_id IS NOT NULL);

        WITH operands AS (
           SELECT t.image_id,t.site,t.kind,t.evidence_id,coalesce(t.target,o.address) AS target,
                  CASE WHEN o.guard_slot IS NOT NULL THEN o.storage
                       ELSE coalesce(o.storage,t.slot,t.loaded_slot) END AS slot
           FROM transfer t LEFT JOIN call_operand o USING(image_id,site)
           WHERE t.kind IN ('direct_call','indirect_call','tail_candidate','indirect_tail_candidate')
             AND NOT (t.kind IN ('tail_candidate','indirect_tail_candidate') AND NOT EXISTS (
                 SELECT 1 FROM transfer_body p WHERE p.image_id=t.image_id AND p.site=t.site
                   AND p.role='caller'))
        ), bindings AS (
           SELECT image_id,slot,count(*) AS n,min(evidence_id) AS id,min(delay_load) AS delay
           FROM import_slot WHERE slot IS NOT NULL GROUP BY image_id,slot
        )
        INSERT INTO call_site(image_id,site,kind,target,slot,first_thunk,import_id,resolution,evidence_id)
        SELECT t.image_id,t.site,
          CASE WHEN b.n=1 THEN CASE WHEN b.delay THEN 'delay_import' ELSE 'import' END
               WHEN t.kind IN ('tail_candidate','indirect_tail_candidate') THEN 'tail'
               WHEN t.kind='direct_call' THEN 'direct' ELSE 'indirect' END,
          CASE WHEN h.start IS NULL THEN t.target ELSE h.target END,
          coalesce(h.slot,t.slot),h.start,CASE WHEN b.n=1 THEN b.id END,
          CASE WHEN b.n>1 THEN 'ambiguous_import' WHEN b.n=1 THEN 'import_slot'
               WHEN h.start IS NOT NULL AND h.target IS NULL THEN 'unresolved_thunk'
               WHEN h.start IS NOT NULL THEN 'via_thunk'
               WHEN t.target IS NOT NULL AND t.kind IN ('indirect_call','indirect_tail_candidate')
                  THEN 'address_operand'
               WHEN t.target IS NOT NULL THEN 'direct_address' ELSE 'unresolved' END,
          t.evidence_id
        FROM operands t LEFT JOIN thunk h ON h.image_id=t.image_id AND h.start=t.target
        LEFT JOIN bindings b ON b.image_id=t.image_id AND b.slot=coalesce(h.slot,t.slot);

        INSERT INTO call_signature
        SELECT c.image_id,c.site,s.evidence_id
        FROM debug_signature s CROSS JOIN call_site c USING(image_id,site)
        WHERE s.kind='site' AND s.site IS NOT NULL
        UNION ALL
        SELECT t.image_id,t.site,s.evidence_id
        FROM debug_signature s CROSS JOIN transfer t INDEXED BY transfer_return
          ON s.image_id=t.image_id AND s.return_site=t.next_pc
        WHERE s.kind='site' AND s.site IS NULL AND t.kind IN ('direct_call','indirect_call');

        INSERT INTO gap
        SELECT s.evidence_id,s.image_id,coalesce(s.instance_id,s.image_id),'call',
               'unmatched_debug_site','Matching decoded call PC or exact return PC',
               s.site,NULL,s.evidence_id
        FROM debug_signature s WHERE s.kind='site' AND NOT EXISTS(
            SELECT 1 FROM call_signature c WHERE c.evidence_id=s.evidence_id);
    )sql");
    record_lookups(db, plan);
    bind_exports(db);
    record_receivers(db, plan);
    pointer_targets(db);

    db.exec(R"sql(
        INSERT INTO candidate_record
        SELECT DISTINCT image_id,site,target,body_id,'import',export_id,NULL FROM import_binding;

        INSERT INTO candidate_record
        SELECT c.image_id,c.site,b.entry,b.body_id,a.kind,a.evidence_id,NULL
        FROM call_site c JOIN address_use a ON a.image_id=c.image_id AND a.site=c.slot
        LEFT JOIN thunk h ON h.image_id=a.image_id AND h.start=a.target
        JOIN body_entry b ON b.image_id=a.image_id AND b.entry=
            CASE WHEN h.start IS NULL THEN a.target ELSE h.target END
        WHERE c.resolution='unresolved' AND a.kind IN ('relocation','data_slot')
          AND NOT EXISTS(SELECT 1 FROM candidate_record p WHERE p.image_id=c.image_id AND p.site=c.site
                         AND p.body_id=b.body_id AND p.evidence_id=a.evidence_id);

        -- A compiler thunk can contain the two loads instead of its caller.
        -- Require both the recorded start and the terminal jump at the recorded end.
        CREATE TEMP TABLE receiver_inputs AS
        WITH RECURSIVE chain(image_id,site,start) AS (
          SELECT image_id,site,first_thunk FROM call_site WHERE first_thunk IS NOT NULL
            AND resolution='unresolved_thunk'
          UNION
          SELECT c.image_id,c.site,t.next_target FROM chain c JOIN thunk t USING(image_id,start)
          WHERE t.next_target IS NOT NULL AND t.resolution='unresolved'
        ), loads(image_id,site,operand_site,slot_offset) AS (
          SELECT o.image_id,o.site,o.site,o.slot_offset FROM call_operand o
          JOIN call_site c USING(image_id,site)
          WHERE o.slot_offset IS NOT NULL AND c.resolution='unresolved'
          UNION
          SELECT c.image_id,c.site,o.site,o.slot_offset FROM chain c JOIN debug_thunk h USING(image_id,start)
          JOIN call_operand o ON o.image_id=h.image_id AND o.site>=h.start AND o.site<h.end
          JOIN transfer t ON t.image_id=o.image_id AND t.site=o.site
          WHERE o.vfptr_load>=h.start AND o.slot_load>=h.start AND o.slot_offset IS NOT NULL
            AND t.mnemonic='jmp' AND t.next_pc=h.end
        ), types(image_id,site,operand_site,offset,type_id,identity,adjustment) AS (
          SELECT s.image_id,s.site,l.operand_site,l.slot_offset,s.evidence_id,s.class_unique_name,
                 coalesce(s.receiver_adjustment,0)
          FROM loads l CROSS JOIN site_type s USING(image_id,site)
          WHERE s.member=1 AND s.class_unique_name IS NOT NULL
            -- A CodeView record that gives no place for its receiver selects no
            -- table. DWARF has no such field, and always means the object itself.
            AND (s.receiver_adjustment IS NOT NULL OR coalesce(s.class_type_id,'') NOT GLOB 'tpi:*')
            -- Where the caller's own pointer to an object of the class leads
            -- elsewhere in that object, the call does not match its record.
            AND NOT EXISTS(
              SELECT 1 FROM function_type f JOIN instance i ON i.id=f.instance_id AND i.kind='standalone'
              JOIN abi_input n ON n.image_id=s.image_id AND n.site=s.site AND n.bank='gpr' AND n.location_index=0
              WHERE s.receiver_adjustment IS NOT NULL AND f.instance_id=s.instance_id AND f.image_id=s.image_id
                AND n.kind IN ('incoming','derived_address') AND n.source_bank='gpr' AND n.source_position=0
                AND ((f.member AND f.class_unique_name=s.class_unique_name AND f.receiver_adjustment IS NOT NULL)
                  OR (NOT f.member AND f.first_pointee_unique_name=s.class_unique_name AND EXISTS(
                      SELECT 1 FROM abi_formal a WHERE a.signature_id=f.evidence_id AND a.formal_position=0
                        AND a.bank='gpr' AND a.location_index=0 AND a.reason IS NULL)))
                AND coalesce(f.receiver_adjustment,0)+coalesce(n.displacement,0)<>s.receiver_adjustment
                AND coalesce(f.receiver_adjustment,0)+coalesce(n.displacement,0) BETWEEN 0
                    AND max(s.receiver_adjustment,coalesce((SELECT min(p.byte_size)
                      FROM pdb_class p INDEXED BY pdb_class_name
                      WHERE p.image_id=s.image_id AND p.unique_name=s.class_unique_name),0))-1)
          UNION ALL
          -- The decoder must independently show that the receiver still is
          -- the incoming ABI value, not merely that a stack slot was read.
          SELECT l.image_id,l.site,l.operand_site,l.slot_offset,f.evidence_id,
                 CASE WHEN f.member THEN f.class_unique_name ELSE f.first_pointee_unique_name END,0
          FROM loads l CROSS JOIN call_operand o USING(image_id,site)
          CROSS JOIN transfer_body p USING(image_id,site)
          CROSS JOIN instance i ON i.body_id=p.body_id AND i.start=o.receiver_entry
          CROSS JOIN function_type f ON f.instance_id=i.id AND f.image_id=l.image_id
          CROSS JOIN image m ON m.id=l.image_id
          WHERE p.role='caller' AND i.kind='standalone' AND m.machine='x86-64'
            AND ((f.member AND f.implicit_receiver AND f.class_unique_name IS NOT NULL)
              OR (NOT f.member AND f.first_pointee_unique_name IS NOT NULL))
            AND ((m.format='PE' AND f.convention IN ('__cdecl','__thiscall') AND f.return_type IN
                 ('void','int32_t','uint32_t','int64_t','uint64_t','bool'))
              OR (m.format='ELF' AND f.convention IN ('','DW_CC_normal') AND f.return_type IN
                 ('void','int','unsigned int','long int','long unsigned int','bool')))
            AND NOT EXISTS(SELECT 1 FROM call_signature c WHERE c.image_id=l.image_id AND c.site=l.site)
        )
        SELECT DISTINCT * FROM types;

        INSERT INTO virtual_set(image_id,identity,byte_offset,adjustment)
        SELECT DISTINCT image_id,identity,offset,adjustment FROM receiver_inputs
        ORDER BY image_id,identity,offset,adjustment;

        CREATE TEMP TABLE receiver_objects AS
        WITH RECURSIVE receivers(set_id,target_image_id,class_rva,offset,subobject,path,complete_only) AS (
          SELECT s.set_id,d.image_id,d.descriptor,s.byte_offset,0,','||d.descriptor||',',0
          FROM virtual_set s
          CROSS JOIN image i ON i.id=s.image_id
          CROSS JOIN class_descriptor d ON d.raw_name=s.identity
          CROSS JOIN image m ON m.id=d.image_id AND m.format=i.format AND m.machine=i.machine
          WHERE s.adjustment=0 AND (d.image_id=s.image_id OR (i.format='PE' AND instr(s.identity,'?A0x')=0
                AND i.status='matched' AND m.status='matched'))
          UNION ALL
          SELECT r.set_id,r.target_image_id,b.class_rva,r.offset,r.subobject+b.object_offset,
                 r.path||b.class_rva||',',0
          FROM receivers r CROSS JOIN class_base b ON b.image_id=r.target_image_id AND b.base_rva=r.class_rva
          WHERE NOT r.complete_only AND NOT b.virtual AND b.object_offset>=0
            AND instr(r.path,','||b.class_rva||',')=0
          UNION ALL
          SELECT r.set_id,r.target_image_id,b.class_rva,r.offset,r.subobject+b.object_offset,
                 r.path||b.class_rva||',',1
          FROM receivers r CROSS JOIN virtual_base b ON b.image_id=r.target_image_id AND b.base_rva=r.class_rva
          WHERE NOT r.complete_only AND instr(r.path,','||b.class_rva||',')=0
        )
        SELECT DISTINCT set_id,target_image_id,class_rva,offset,subobject FROM receivers;
        CREATE INDEX temp.receiver_classes ON receiver_objects(target_image_id,class_rva);
        CREATE TEMP TABLE pdb_layout AS SELECT * FROM pdb_receiver_layout;
    )sql");
    place_receivers(db);
    db.exec(R"sql(
        -- Apply exactly the same image, identity and subobject restrictions
        -- to the independent inventory witnesses as to the candidate tables.
        UPDATE virtual_set SET missing_table=1 WHERE set_id IN (
            SELECT r.set_id FROM unlisted_vtable u CROSS JOIN receiver_objects r
              ON u.image_id=r.target_image_id AND u.class_rva=r.class_rva AND u.object_offset=r.subobject
        );

        CREATE TEMP TABLE receiver_table AS
        WITH tables(set_id,image_id,class_rva,subobject,address_point,table_id,offset) AS (
          SELECT r.set_id,v.image_id,v.class_rva,r.subobject,v.address_point,v.evidence_id,r.offset
          FROM receiver_objects r CROSS JOIN vtable v ON v.image_id=r.target_image_id AND v.class_rva=r.class_rva
            AND v.object_offset=r.subobject
          UNION ALL
          SELECT g.set_id,v.image_id,v.class_rva,p.displacement,v.address_point,v.evidence_id,g.byte_offset
          FROM temp.pdb_layout p CROSS JOIN virtual_set g
            ON g.identity=p.unique_name AND g.byte_offset<p.slots*8 AND g.adjustment=0
          CROSS JOIN image i ON i.id=g.image_id AND i.format='PE' AND i.machine='x86-64'
          CROSS JOIN vtable v ON v.evidence_id=p.table_evidence_id
          WHERE g.image_id=p.image_id OR (i.status='matched' AND instr(g.identity,'?A0x')=0)
          UNION ALL
          SELECT g.set_id,v.image_id,v.class_rva,p.displacement,v.address_point,v.evidence_id,g.byte_offset
          FROM temp.pdb_object o CROSS JOIN virtual_set g USING(set_id)
          CROSS JOIN temp.pdb_layout p ON p.image_id=o.image_id AND p.complete_type_id=o.type_id
            AND p.displacement=o.subobject AND g.byte_offset<p.slots*8
          CROSS JOIN vtable v ON v.evidence_id=p.table_evidence_id AND v.class_rva IS NULL
        )
        SELECT DISTINCT * FROM tables;
        DROP TABLE temp.pdb_object;
    )sql");
    missing_receivers(db);
    limit_receivers(db);
    db.exec(R"sql(
        CREATE TEMP TABLE receiver_choice(image_id TEXT, site TEXT, type_id TEXT, operand_site TEXT,
                                          set_id INTEGER, wide_id INTEGER,
                                          PRIMARY KEY(image_id,site,type_id,operand_site)) WITHOUT ROWID;
        INSERT INTO temp.receiver_choice
        SELECT l.image_id,l.site,l.type_id,l.operand_site,g.set_id,l.set_id
        FROM temp.receiver_limit l CROSS JOIN virtual_set g ON g.image_id=l.image_id
          AND g.identity=l.identity AND g.byte_offset=l.byte_offset AND g.adjustment=0
          AND g.enclosing=l.enclosing;

        -- Only an unrestricted, single witness with no competing evidence can
        -- use a shared physical candidate list. Keep all logical witnesses.
        INSERT INTO virtual_source
        SELECT s.image_id,s.site,s.type_id,s.operand_site,coalesce(l.set_id,g.set_id),
               count(*) OVER (PARTITION BY s.image_id,s.site)=1 AND c.target IS NULL
               AND NOT EXISTS(SELECT 1 FROM receiver_store x WHERE x.image_id=s.image_id AND x.site=s.site)
               AND NOT EXISTS(SELECT 1 FROM candidate_record x WHERE x.image_id=s.image_id AND x.site=s.site)
        FROM receiver_inputs s CROSS JOIN virtual_set g ON g.image_id=s.image_id
          AND g.identity=s.identity AND g.byte_offset=s.offset AND g.adjustment=s.adjustment AND g.enclosing=''
        CROSS JOIN call_site c ON c.image_id=s.image_id AND c.site=s.site
        LEFT JOIN temp.receiver_choice l ON l.image_id=s.image_id AND l.site=s.site
          AND l.type_id=s.type_id AND l.operand_site=s.operand_site;
        UPDATE virtual_set AS g SET table_count=t.n
          FROM (SELECT set_id,count(DISTINCT table_id) AS n FROM temp.receiver_table GROUP BY set_id) t
          WHERE t.set_id=g.set_id;
        UPDATE virtual_set AS g SET excluded_tables=w.table_count-g.table_count FROM virtual_set w
          WHERE g.enclosing<>'' AND w.image_id=g.image_id AND w.identity=g.identity
            AND w.byte_offset=g.byte_offset AND w.adjustment=g.adjustment AND w.enclosing='';

        -- A set that every site has narrowed has no reader left.
        DELETE FROM virtual_set WHERE set_id IN (SELECT wide_id FROM temp.receiver_choice)
          AND set_id NOT IN (SELECT set_id FROM virtual_source);
        DELETE FROM temp.receiver_table WHERE set_id NOT IN (SELECT set_id FROM virtual_set);
        DROP TABLE temp.receiver_inputs;
        DROP TABLE temp.receiver_limit;
        DROP TABLE temp.receiver_choice;

        -- A derived class can inherit an imported function. Its table then
        -- holds a jump through the import slot, which is a possible target
        -- even when the build does not supply the module.
        INSERT INTO virtual_import
        SELECT DISTINCT r.set_id,r.image_id,r.class_rva,r.subobject,r.address_point,s.target,i.import_id,
               r.table_id,s.evidence_id,coalesce(m.name IN ('_purecall','__cxa_pure_virtual'),0)
        FROM temp.receiver_table r CROSS JOIN slot_record s ON s.image_id=r.image_id
          AND s.address_point=r.address_point AND s.byte_offset=r.offset
        CROSS JOIN import_stub i ON i.image_id=s.image_id AND i.start=s.target
        CROSS JOIN import_slot m ON m.evidence_id=i.import_id;

        WITH paths AS (
          SELECT DISTINCT r.set_id,r.image_id AS table_image_id,r.class_rva,r.subobject,r.address_point,
                 b.image_id AS target_image_id,b.entry,b.body_id,r.table_id,s.evidence_id AS slot_id,NULL AS import_id
          FROM temp.receiver_table r CROSS JOIN slot_record s ON s.image_id=r.image_id AND s.address_point=r.address_point
            AND s.byte_offset=r.offset
          LEFT JOIN thunk t ON t.image_id=s.image_id AND t.start=s.target
          CROSS JOIN body_entry b ON b.image_id=s.image_id AND b.entry=
            CASE WHEN t.start IS NULL THEN s.target ELSE t.target END
          UNION ALL
          SELECT DISTINCT v.set_id,v.table_image_id,v.class_rva,v.receiver_offset,v.address_point,
                 b.target_image_id,b.target,b.body_id,v.table_evidence_id,v.slot_evidence_id,v.import_id
          FROM virtual_import v CROSS JOIN import_body b ON b.import_id=v.import_id
          WHERE NOT v.pure_virtual
        )
        INSERT INTO virtual_option
        SELECT set_id,table_image_id,class_rva,subobject,address_point,target_image_id,entry,body_id,
               table_id,slot_id,
               row_number() OVER (PARTITION BY set_id,slot_id,body_id ORDER BY table_id,subobject)=1,import_id
        FROM paths;
    )sql");
    unresolved_receivers(db);
    db.exec(R"sql(
        DROP TABLE temp.receiver_table;
        DROP TABLE temp.receiver_objects;
        DROP TABLE temp.pdb_layout;

        INSERT INTO candidate_record
        SELECT image_id,site,target,body_id,'virtual_slot',slot_evidence_id,min(type_evidence_id)
        FROM virtual_path WHERE shared=0 GROUP BY image_id,site,target,body_id,slot_evidence_id;
        UPDATE call_site AS c SET resolution='candidates'
        WHERE resolution IN ('unresolved','unresolved_thunk') AND EXISTS (
            SELECT 1 FROM call_candidate a WHERE a.image_id=c.image_id AND a.site=c.site);
    )sql");
    associate_calls(db);
    assess_calls(db);
    predict_providers(db, plan.loaders);

    db.exec(R"sql(
        INSERT INTO gap
        SELECT i.id||':unavailable:'||f.name,i.id,i.id,f.name,'producer_unavailable',
               'Successful image metadata or class inventory',NULL,NULL,i.evidence_id
        FROM image i CROSS JOIN (
            SELECT 'guard_cf' AS name UNION ALL SELECT 'class' UNION ALL SELECT 'class_base'
            UNION ALL SELECT 'vtable' UNION ALL SELECT 'vtable_slot') f
        WHERE NOT EXISTS(SELECT 1 FROM build WHERE options LIKE 'mode=functions;%')
          AND NOT EXISTS(SELECT 1 FROM coverage c WHERE c.image_id=i.id AND c.family=f.name);

        INSERT INTO evidence
        SELECT i.id||':derived:'||f.name,i.id,i.sha256,'image',f.name,'normalized'
        FROM image i CROSS JOIN (
            SELECT 'call' AS name UNION ALL SELECT 'indirect_call' UNION ALL SELECT 'address_taken'
            UNION ALL SELECT 'thunk' UNION ALL SELECT 'root' UNION ALL SELECT 'function_type'
            UNION ALL SELECT 'unscanned' UNION ALL SELECT 'guard_target'
            UNION ALL SELECT 'compiler_relation' WHERE EXISTS(
                SELECT 1 FROM build WHERE options LIKE 'mode=functions;%')) f
        WHERE NOT EXISTS(SELECT 1 FROM build WHERE options LIKE 'mode=functions;%')
           OR f.name<>'guard_target' OR EXISTS(SELECT 1 FROM guard_table WHERE image_id=i.id);
        INSERT INTO gap
        SELECT e.id,e.image_id,e.image_id,e.locator,'unknown_guard_inventory',
               'Complete Guard CF table or verified absence',NULL,NULL,e.id
        FROM evidence e WHERE e.method='normalized' AND e.locator='guard_target'
          AND NOT EXISTS(SELECT 1 FROM coverage c JOIN guard_table t USING(image_id)
                         WHERE c.image_id=e.image_id AND c.family='guard_cf'
                           AND c.complete AND t.present IS NOT NULL);
        INSERT INTO gap
        SELECT e.id,e.image_id,e.image_id,e.locator,'incomplete_instruction_scan',
               CASE WHEN EXISTS(SELECT 1 FROM build WHERE options LIKE 'mode=functions;%')
                    THEN 'All recorded function ranges decoded in a supported mode'
                    ELSE 'All executable bytes decoded in a supported mode' END,NULL,NULL,e.id
        FROM evidence e WHERE e.method='normalized' AND e.locator IN ('call','indirect_call','unscanned')
            AND (EXISTS (SELECT 1 FROM unscanned u WHERE u.image_id=e.image_id)
                 OR NOT EXISTS(SELECT 1 FROM coverage c WHERE c.image_id=e.image_id
                               AND c.family IN ('executable_bytes','function_bytes') AND c.complete));
        INSERT INTO gap
        SELECT e.id,e.image_id,e.image_id,e.locator,'partial_evidence',
            CASE e.locator
                WHEN 'address_taken' THEN CASE WHEN EXISTS(SELECT 1 FROM build WHERE options LIKE 'mode=functions;%')
                    THEN 'Complete code and data pointer provenance; recorded functions, relocations and referenced slots only'
                    ELSE 'Complete code and data pointer provenance; static operands and recorded data slots only' END
                WHEN 'function_type' THEN 'Recorded signatures for all definitions, including missing or unsupported type records'
                WHEN 'compiler_relation' THEN 'Complete compiler caller and callee records; omission is not proof of no relationship'
                WHEN 'root' THEN 'Complete runtime initialization and exception registration records'
                WHEN 'thunk' THEN 'Authoritative linker stubs; recorded thunks and selected jump forms only'
            END,NULL,NULL,e.id
        FROM evidence e WHERE e.method='normalized' AND e.locator IN
          ('address_taken','function_type','compiler_relation','root','thunk');
        INSERT INTO gap
        SELECT e.id,e.image_id,e.image_id,e.locator,'unresolved_indirect_targets',
               'Complete target evidence for each indirect transfer',NULL,NULL,e.id
        FROM evidence e WHERE e.method='normalized' AND e.locator='indirect_call'
          AND NOT EXISTS(SELECT 1 FROM gap g WHERE g.id=e.id)
          AND EXISTS(SELECT 1 FROM call_site c JOIN transfer t USING(image_id,site)
                     WHERE c.image_id=e.image_id AND t.kind IN ('indirect_call','indirect_tail_candidate')
                     AND c.target_reason IS NOT NULL);
        WITH totals AS (
          SELECT image_id,'call' AS family,count(*) AS n FROM call_site GROUP BY image_id
          UNION ALL SELECT c.image_id,'indirect_call',count(*) FROM call_site c JOIN transfer t
              USING(image_id,site) WHERE t.kind IN ('indirect_call','indirect_tail_candidate') GROUP BY c.image_id
          UNION ALL SELECT image_id,'thunk',count(*) FROM thunk GROUP BY image_id
          UNION ALL SELECT image_id,'address_taken',count(*) FROM address_taken GROUP BY image_id
          UNION ALL SELECT image_id,'root',count(*) FROM root GROUP BY image_id
          UNION ALL SELECT image_id,'guard_target',count(*) FROM guard_target GROUP BY image_id
          UNION ALL SELECT image_id,'function_type',count(*) FROM function_type GROUP BY image_id
          UNION ALL SELECT image_id,'compiler_relation',count(*) FROM compiler_relation
              WHERE EXISTS(SELECT 1 FROM build WHERE options LIKE 'mode=functions;%') GROUP BY image_id
          UNION ALL SELECT image_id,'unscanned',count(*) FROM unscanned GROUP BY image_id
        )
        INSERT INTO coverage
        SELECT e.id,e.image_id,e.image_id,e.locator,'rows','normalized rows; see raw producer families',
               NULL,coalesce(t.n,0),coalesce(t.n,0),0,NULL,NULL,NULL,
               NOT EXISTS(SELECT 1 FROM gap g WHERE g.image_id=e.image_id AND g.family=e.locator),e.id
        FROM evidence e LEFT JOIN totals t ON t.image_id=e.image_id AND t.family=e.locator
        WHERE e.method='normalized';
    )sql");
    inventory_callers(db);
}
} // namespace peelf::index
