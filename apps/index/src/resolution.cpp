// SPDX-License-Identifier: BSD-2-Clause
#include "export.hpp"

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
        SELECT t.site,CASE WHEN t.slot IS NULL THEN 'jump_candidate' ELSE 'import_jump' END,
               t.evidence_id,t.target,t.slot FROM transfer t
        WHERE t.image_id=?1 AND t.mnemonic='jmp' AND (
          (t.kind='dispatch' AND t.slot IS NOT NULL AND
           EXISTS(SELECT 1 FROM import_slot i WHERE i.image_id=t.image_id AND i.slot=t.slot))
          OR (t.kind='unknown_jump' AND t.resolution='unowned' AND t.target IS NOT NULL AND
              EXISTS(SELECT 1 FROM transfer r WHERE r.image_id=t.image_id AND r.target=t.site))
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
} // namespace

void resolve_calls(Database& db) {
    Statement images(db.get(), "SELECT id FROM image WHERE status='matched' ORDER BY id");
    while (images.next())
        stubs(db, images.text(0));
    db.exec(R"sql(
        WITH bindings AS (
           SELECT image_id,slot,count(*) AS n,min(evidence_id) AS id,min(delay_load) AS delay
           FROM import_slot WHERE slot IS NOT NULL GROUP BY image_id,slot
        )
        INSERT INTO call_site
        SELECT t.image_id,t.site,
          CASE WHEN b.n=1 THEN CASE WHEN b.delay THEN 'delay_import' ELSE 'import' END
               WHEN t.kind IN ('tail_candidate','indirect_tail_candidate') THEN 'tail'
               WHEN t.kind='direct_call' THEN 'direct' ELSE 'indirect' END,
          CASE WHEN h.start IS NULL THEN t.target ELSE h.target END,
          coalesce(h.slot,t.slot,t.loaded_slot),h.start,CASE WHEN b.n=1 THEN b.id END,
          CASE WHEN b.n>1 THEN 'ambiguous_import' WHEN b.n=1 THEN 'import_slot'
               WHEN h.start IS NOT NULL AND h.target IS NULL THEN 'unresolved_thunk'
               WHEN h.start IS NOT NULL THEN 'via_thunk'
               WHEN t.target IS NOT NULL THEN 'direct_address' ELSE 'unresolved' END,
          t.evidence_id
        FROM transfer t LEFT JOIN thunk h ON h.image_id=t.image_id AND h.start=t.target
        LEFT JOIN bindings b ON b.image_id=t.image_id AND b.slot=coalesce(h.slot,t.slot,t.loaded_slot)
        WHERE t.kind IN ('direct_call','indirect_call','tail_candidate','indirect_tail_candidate');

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

        INSERT INTO call_candidate
        SELECT c.image_id,c.site,b.entry,b.body_id,a.kind,a.evidence_id,NULL
        FROM call_site c JOIN address_use a ON a.image_id=c.image_id AND a.site=c.slot
        LEFT JOIN thunk h ON h.image_id=a.image_id AND h.start=a.target
        JOIN body_entry b ON b.image_id=a.image_id AND b.entry=
            CASE WHEN h.start IS NULL THEN a.target ELSE h.target END
        WHERE c.resolution='unresolved' AND a.kind IN ('relocation','data_slot');

        WITH RECURSIVE receivers(image_id,site,class_rva,offset,type_id) AS (
          SELECT s.image_id,s.site,d.descriptor,t.displacement,s.evidence_id
          FROM site_type s CROSS JOIN transfer t USING(image_id,site)
          CROSS JOIN class_descriptor d INDEXED BY class_names ON d.image_id=s.image_id AND
              d.raw_name IN (s.class_name,'.?AU'||s.class_name||'@@','.?AV'||s.class_name||'@@')
          WHERE s.member=1 AND s.class_name<>'' AND t.displacement>=0
            AND t.index_register='' AND t.base_register<>'' AND t.slot IS NULL
            AND t.kind IN ('indirect_call','indirect_tail_candidate')
          UNION
          SELECT r.image_id,r.site,b.class_rva,r.offset,r.type_id
          FROM receivers r JOIN class_base b ON b.image_id=r.image_id AND b.base_rva=r.class_rva
        )
        INSERT INTO call_candidate
        SELECT r.image_id,r.site,s.final_target,s.body_id,'virtual_slot',s.evidence_id,min(r.type_id)
        FROM receivers r JOIN vtable_slot s ON s.image_id=r.image_id AND s.class_rva=r.class_rva
           AND s.byte_offset=r.offset
        WHERE s.body_id IS NOT NULL
        GROUP BY r.image_id,r.site,s.body_id,s.evidence_id;
        UPDATE call_site AS c SET resolution='candidates'
        WHERE resolution='unresolved' AND EXISTS (
            SELECT 1 FROM call_candidate a WHERE a.image_id=c.image_id AND a.site=c.site);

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
           OR (f.name NOT IN ('address_taken','root') AND
               (f.name<>'guard_target' OR EXISTS(SELECT 1 FROM guard_table WHERE image_id=i.id)));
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
                WHEN 'address_taken' THEN 'Complete code and data pointer provenance; static operands and recorded data slots only'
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
                     AND c.import_id IS NULL);
        WITH totals AS (
          SELECT image_id,'call' AS family,count(*) AS n FROM call_site GROUP BY image_id
          UNION ALL SELECT c.image_id,'indirect_call',count(*) FROM call_site c JOIN transfer t
              USING(image_id,site) WHERE t.kind IN ('indirect_call','indirect_tail_candidate') GROUP BY c.image_id
          UNION ALL SELECT image_id,'thunk',count(*) FROM thunk GROUP BY image_id
          UNION ALL SELECT image_id,'address_taken',count(*) FROM address_taken
            WHERE NOT EXISTS(SELECT 1 FROM build WHERE options LIKE 'mode=functions;%') GROUP BY image_id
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
}
} // namespace peelf::index
