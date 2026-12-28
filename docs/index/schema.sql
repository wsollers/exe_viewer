-- PEELF build index v2. All addresses are fixed-width, lower-case hexadecimal
-- image-relative byte offsets. An end address is exclusive; NULL means unknown.
PRAGMA user_version=2;
CREATE TABLE build(id TEXT PRIMARY KEY, variant TEXT, revision TEXT, manifest_sha256 TEXT,
                   version TEXT, commit_id TEXT, backend TEXT, options TEXT) WITHOUT ROWID;
CREATE TABLE image(id TEXT PRIMARY KEY, build_id TEXT REFERENCES build, format TEXT, machine TEXT,
                   sha256 TEXT, expected_sha256 TEXT, identity TEXT, expected_identity TEXT,
                   status TEXT, evidence_id TEXT REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE companion(image_id TEXT PRIMARY KEY REFERENCES image, kind TEXT, sha256 TEXT,
                       expected_sha256 TEXT, identity TEXT, method TEXT, status TEXT,
                       evidence_id TEXT REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE evidence(id TEXT PRIMARY KEY, image_id TEXT REFERENCES image, digest TEXT,
                      format TEXT, locator TEXT, method TEXT) WITHOUT ROWID;
CREATE TABLE unit(id TEXT PRIMARY KEY, image_id TEXT REFERENCES image, context TEXT,
                  object TEXT, library TEXT) WITHOUT ROWID;
CREATE TABLE source(id TEXT PRIMARY KEY, unit_id TEXT REFERENCES unit, path TEXT, mapped_path TEXT,
                    digest TEXT, compilation TEXT, evidence_id TEXT REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE remap(original TEXT PRIMARY KEY, replacement TEXT) WITHOUT ROWID;
CREATE TABLE definition(id TEXT PRIMARY KEY, unit_id TEXT REFERENCES unit, source_id TEXT REFERENCES source,
                        line INTEGER, col INTEGER, compiler_id TEXT, evidence_id TEXT REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE name(definition_id TEXT REFERENCES definition, kind TEXT, spelling TEXT,
                  PRIMARY KEY(definition_id,kind,spelling)) WITHOUT ROWID;
CREATE TABLE body(id TEXT PRIMARY KEY, image_id TEXT REFERENCES image, origin TEXT,
                  certainty TEXT, evidence_id TEXT REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE body_range(body_id TEXT REFERENCES body, section TEXT, start TEXT, end TEXT, size TEXT,
                        file_start TEXT, file_end TEXT,
                        PRIMARY KEY(body_id,start,end)) WITHOUT ROWID;
CREATE TABLE instance(id TEXT PRIMARY KEY, definition_id TEXT REFERENCES definition, body_id TEXT REFERENCES body,
                      start TEXT, end TEXT, kind TEXT, parent_id TEXT REFERENCES instance,
                      attribution TEXT, evidence_id TEXT REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE line_span(id TEXT PRIMARY KEY, source_id TEXT REFERENCES source, start TEXT, end TEXT,
                       line INTEGER, col INTEGER, end_line INTEGER, end_col INTEGER, discriminator INTEGER,
                       evidence_id TEXT REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE line_instance(line_id TEXT REFERENCES line_span, instance_id TEXT REFERENCES instance,
                          attribution TEXT, PRIMARY KEY(line_id,instance_id)) WITHOUT ROWID;
CREATE TABLE build_decision(id TEXT PRIMARY KEY, image_id TEXT REFERENCES image, unit_id TEXT REFERENCES unit,
                           definition_id TEXT REFERENCES definition, decision TEXT, reason TEXT,
                           evidence_id TEXT REFERENCES evidence, extent TEXT) WITHOUT ROWID;
CREATE TABLE coverage(id TEXT PRIMARY KEY, image_id TEXT REFERENCES image, scope TEXT, family TEXT,
                      units TEXT, basis TEXT, expected INTEGER, read INTEGER, emitted INTEGER, coalesced INTEGER,
                      skipped INTEGER, unsupported INTEGER, malformed INTEGER, complete INTEGER,
                      evidence_id TEXT REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE gap(id TEXT PRIMARY KEY, image_id TEXT REFERENCES image, scope TEXT, family TEXT, code TEXT,
                 needed TEXT, start TEXT, end TEXT, evidence_id TEXT REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE transfer(image_id TEXT REFERENCES image, site TEXT, target TEXT, kind TEXT, resolution TEXT,
                      mnemonic TEXT, evidence_id TEXT REFERENCES evidence, displacement INTEGER,
                      base_register TEXT, index_register TEXT, slot TEXT, loaded_slot TEXT, next_pc TEXT,
                      file_offset TEXT,
                      PRIMARY KEY(image_id,site)) WITHOUT ROWID;
CREATE TABLE transfer_body(image_id TEXT, site TEXT, role TEXT, body_id TEXT REFERENCES body,
                           PRIMARY KEY(image_id,site,role,body_id), FOREIGN KEY(image_id,site) REFERENCES transfer) WITHOUT ROWID;
CREATE TABLE decoded_range(image_id TEXT REFERENCES image, start TEXT, end TEXT, evidence_id TEXT REFERENCES evidence,
                           PRIMARY KEY(image_id,start)) WITHOUT ROWID;
CREATE TABLE root(image_id TEXT REFERENCES image, kind TEXT, target TEXT, name TEXT, ordinal INTEGER,
                  evidence_id TEXT PRIMARY KEY REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE import_slot(image_id TEXT REFERENCES image, slot TEXT, library TEXT, name TEXT,
                         ordinal INTEGER, delay_load INTEGER, evidence_id TEXT PRIMARY KEY REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE guard_table(image_id TEXT PRIMARY KEY REFERENCES image, present INTEGER, start TEXT,
                         declared_count TEXT, flags INTEGER, evidence_id TEXT REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE guard_target(image_id TEXT REFERENCES image, entry TEXT, target TEXT, flags TEXT,
                          evidence_id TEXT PRIMARY KEY REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE image_protection(image_id TEXT PRIMARY KEY REFERENCES image, cfg_declared TEXT,
                              cet_compat TEXT, shstk TEXT, ibt TEXT,
                              evidence_id TEXT REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE relocation(image_id TEXT REFERENCES image, site TEXT, kind INTEGER, symbol_index TEXT,
                        symbol_name TEXT, addend INTEGER, target TEXT, packed INTEGER,
                        evidence_id TEXT PRIMARY KEY REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE address_use(image_id TEXT REFERENCES image, site TEXT, target TEXT, kind TEXT,
                         evidence_id TEXT PRIMARY KEY REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE image_family(image_id TEXT REFERENCES image, family TEXT, status TEXT, units TEXT,
                          expected INTEGER, raw_records INTEGER, emitted INTEGER, affected INTEGER,
                          losses INTEGER, derivation TEXT, evidence_id TEXT REFERENCES evidence,
                          PRIMARY KEY(image_id,family)) WITHOUT ROWID;
CREATE TABLE class_descriptor(image_id TEXT REFERENCES image, descriptor TEXT, end TEXT, abi TEXT,
                              name_rva TEXT, raw_name TEXT, hierarchy TEXT, declared_bases INTEGER,
                              evidence_id TEXT PRIMARY KEY REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE class_base(image_id TEXT REFERENCES image, class_rva TEXT, base_rva TEXT, record TEXT,
                        entry TEXT, entry_index INTEGER, abi_offset INTEGER, object_offset INTEGER,
                        pdisp INTEGER, vdisp INTEGER, attributes INTEGER, virtual INTEGER, origin TEXT,
                        evidence_id TEXT PRIMARY KEY REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE vtable(image_id TEXT REFERENCES image, address_point TEXT, class_rva TEXT, abi TEXT,
                    header TEXT, locator TEXT, symbol TEXT, offset_to_top INTEGER, object_offset INTEGER,
                    cd_offset INTEGER, evidence_id TEXT PRIMARY KEY REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE slot_record(image_id TEXT REFERENCES image, address_point TEXT, slot_index INTEGER,
                         slot TEXT, byte_offset INTEGER, raw_value TEXT, target TEXT, relocation_type TEXT,
                         addend INTEGER, symbol TEXT, evidence_id TEXT PRIMARY KEY REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE debug_signature(image_id TEXT REFERENCES image, instance_id TEXT, kind TEXT, site TEXT,
                             return_site TEXT, origin TEXT, tail INTEGER, type_id TEXT, convention TEXT,
                             return_type TEXT, class_name TEXT, parameter_count INTEGER, parameters TEXT,
                             member INTEGER, pointer INTEGER, variadic INTEGER, parameter_names TEXT,
                             object_name TEXT, parameter_name_basis TEXT,
                             evidence_id TEXT PRIMARY KEY REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE compiler_relation(image_id TEXT REFERENCES image, instance_id TEXT REFERENCES instance,
                               owner_definition_id TEXT REFERENCES definition, kind TEXT, type_id TEXT,
                               name TEXT, invocations INTEGER, evidence_id TEXT PRIMARY KEY REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE debug_thunk(image_id TEXT REFERENCES image, start TEXT, size TEXT, kind TEXT,
                         name TEXT, target TEXT, evidence_id TEXT PRIMARY KEY REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE thunk(image_id TEXT REFERENCES image, start TEXT, kind TEXT, next_target TEXT, target TEXT,
                   slot TEXT, resolution TEXT, evidence_id TEXT REFERENCES evidence,
                   PRIMARY KEY(image_id,start)) WITHOUT ROWID;
CREATE TABLE call_site(image_id TEXT, site TEXT, kind TEXT, target TEXT, slot TEXT, first_thunk TEXT,
                       import_id TEXT REFERENCES import_slot, resolution TEXT, evidence_id TEXT REFERENCES evidence,
                       PRIMARY KEY(image_id,site), FOREIGN KEY(image_id,site) REFERENCES transfer) WITHOUT ROWID;
CREATE TABLE call_line(image_id TEXT, site TEXT, line_id TEXT REFERENCES line_span,
                       PRIMARY KEY(image_id,site,line_id), FOREIGN KEY(image_id,site) REFERENCES call_site) WITHOUT ROWID;
CREATE TABLE call_inline(image_id TEXT, site TEXT, instance_id TEXT REFERENCES instance,
                         PRIMARY KEY(image_id,site,instance_id), FOREIGN KEY(image_id,site) REFERENCES call_site) WITHOUT ROWID;
CREATE TABLE call_signature(image_id TEXT, site TEXT, evidence_id TEXT REFERENCES debug_signature,
                            PRIMARY KEY(image_id,site,evidence_id), FOREIGN KEY(image_id,site) REFERENCES call_site) WITHOUT ROWID;
CREATE TABLE call_candidate(image_id TEXT, site TEXT, target TEXT, body_id TEXT REFERENCES body,
                            kind TEXT, evidence_id TEXT REFERENCES evidence, type_evidence_id TEXT REFERENCES evidence,
                            PRIMARY KEY(image_id,site,body_id,evidence_id),
                            FOREIGN KEY(image_id,site) REFERENCES call_site) WITHOUT ROWID;
-- Secondary indexes are installed after merging the shards.
CREATE INDEX inst_parent ON instance(parent_id) WHERE parent_id IS NOT NULL;
-- Query indexes are built in bulk after associating sites and lines.
CREATE INDEX image_identity ON image(identity,sha256);
CREATE INDEX source_digest ON source(digest,unit_id);
CREATE INDEX source_path ON source(path);
CREATE INDEX source_mapped ON source(mapped_path);
CREATE INDEX line_source ON line_span(source_id,line,end_line);
CREATE INDEX def_source ON definition(source_id,line);
CREATE INDEX def_unit ON definition(unit_id,compiler_id);
CREATE INDEX unit_context ON unit(image_id,context);
CREATE INDEX decisions_by_definition ON build_decision(definition_id);
CREATE INDEX spelling ON name(spelling,definition_id);
CREATE INDEX extent ON body_range(start,end);
CREATE INDEX inst_body ON instance(body_id) WHERE body_id IS NOT NULL;
CREATE INDEX inst_definition ON instance(definition_id);
CREATE INDEX public_entry ON instance(start) WHERE kind='public' AND body_id IS NULL;
CREATE INDEX lines_by_instance ON line_instance(instance_id);
CREATE INDEX by_scope ON coverage(image_id,family,scope);
CREATE INDEX losses ON gap(image_id,family,scope);
CREATE INDEX normalized ON evidence(image_id,locator) WHERE method='normalized';
CREATE INDEX transfer_target ON transfer(image_id,target) WHERE target IS NOT NULL;
CREATE INDEX transfer_return ON transfer(image_id,next_pc) WHERE kind IN ('direct_call','indirect_call');
CREATE INDEX body_sites ON transfer_body(body_id,role);
CREATE INDEX imports_by_slot ON import_slot(image_id,slot) WHERE slot IS NOT NULL;
CREATE INDEX address_site ON address_use(image_id,site);
CREATE INDEX address_target ON address_use(image_id,target);
CREATE INDEX descriptors ON class_descriptor(image_id,descriptor);
CREATE INDEX class_names ON class_descriptor(image_id,raw_name);
CREATE INDEX hierarchy ON class_base(image_id,class_rva);
CREATE INDEX derived_classes ON class_base(image_id,base_rva);
CREATE INDEX debug_stub_entry ON debug_thunk(image_id,start);
CREATE INDEX vtables ON vtable(image_id,address_point);
CREATE INDEX class_vtables ON vtable(image_id,class_rva);
CREATE INDEX table_entries ON slot_record(image_id,address_point,byte_offset);
CREATE INDEX slot_target ON slot_record(image_id,target);
CREATE INDEX function_signature ON debug_signature(instance_id) WHERE kind='function';
CREATE INDEX site_signature ON debug_signature(image_id,site) WHERE kind='site';
CREATE INDEX linked_signature ON call_signature(evidence_id);
CREATE INDEX calls_by_target ON call_site(image_id,target) WHERE target IS NOT NULL;
CREATE INDEX calls_by_line ON call_line(line_id);
CREATE INDEX candidates_by_body ON call_candidate(body_id);
-- This is an affirmative, externally supplied certificate for one exact construct.
-- An absent symbol, an individual removal or a complete scan is never a certificate.
CREATE VIEW removal_proof AS
 SELECT m.id AS image_id,u.context,d.compiler_id,s.digest,d.id AS definition_id,x.evidence_id
 FROM build_decision x JOIN definition d ON d.id=x.definition_id
 JOIN source s ON s.id=d.source_id AND s.unit_id=x.unit_id
 JOIN unit u ON u.id=x.unit_id AND u.id=d.unit_id
 JOIN image m ON m.id=x.image_id AND m.id=u.image_id
 JOIN companion c ON c.image_id=m.id
 JOIN name n ON n.definition_id=d.id AND n.kind='original'
 WHERE x.extent='all_instances_in_image' AND x.decision IN ('linker_discarded','not_emitted')
   AND d.compiler_id<>'' AND s.compilation='compiled' AND s.digest<>''
   AND m.status='matched' AND m.sha256=m.expected_sha256 AND c.status='matched'
   AND NOT EXISTS(SELECT 1 FROM gap g WHERE g.image_id=m.id
                  AND g.family IN ('decisions','inventory','remaining_records'))
   AND NOT EXISTS(SELECT 1 FROM definition other WHERE other.unit_id=u.id
                  AND other.compiler_id=d.compiler_id AND other.id<>d.id)
   AND NOT EXISTS(SELECT 1 FROM name a JOIN definition other ON other.id=a.definition_id
                  JOIN unit owner ON owner.id=other.unit_id
                  WHERE a.spelling=n.spelling AND owner.image_id=m.id AND other.id<>d.id);
CREATE VIEW function_type AS SELECT * FROM debug_signature WHERE kind='function';
CREATE VIEW site_type AS
 SELECT c.image_id,c.site,s.instance_id,s.type_id,s.convention,s.return_type,s.class_name,
        s.parameter_count,s.parameters,s.member,s.pointer,s.variadic,s.origin,s.tail,
        s.return_site,s.evidence_id
 FROM call_signature c JOIN debug_signature s USING(evidence_id);
CREATE VIEW body_entry AS
 SELECT b.image_id,r.start AS entry,b.id AS body_id,r.end,b.evidence_id
 FROM body b JOIN body_range r ON b.id=r.body_id;
CREATE VIEW function_range AS
 SELECT r.body_id,b.image_id,r.section,r.start,r.end,r.size,r.file_start,r.file_end,
        b.evidence_id,b.origin,b.certainty
 FROM body b JOIN body_range r ON b.id=r.body_id;
-- These are image declarations and exact entry matches, not site instrumentation or
-- runtime enforcement. A negative lookup requires a complete, present function table.
CREATE VIEW function_protection AS
 WITH entries AS (
   SELECT image_id,body_id,entry FROM body_entry
   UNION ALL SELECT image_id,NULL,NULL FROM image_protection
 )
 SELECT b.body_id,b.image_id,p.cfg_declared,
   CASE WHEN p.cfg_declared='not_applicable' THEN 'not_applicable'
        WHEN g.flags IS NULL THEN 'unknown'
        WHEN g.flags & 256 THEN 'set' ELSE 'clear' END AS cfg_instrumented,
   CASE WHEN p.cfg_declared='not_applicable' THEN 'not_applicable'
        WHEN g.present IS NULL THEN 'unknown' WHEN g.present THEN 'present'
        ELSE 'absent' END AS guard_table_present,
   CASE WHEN p.cfg_declared='not_applicable' OR g.present=0 THEN 'not_applicable'
        WHEN g.present IS NULL THEN 'unknown'
        WHEN t.evidence_id IS NOT NULL THEN 'recorded'
        WHEN b.entry IS NOT NULL AND g.present=1 AND c.status IN ('complete','empty')
             AND c.losses=0 AND c.expected=c.raw_records THEN 'not_listed'
        ELSE 'unknown' END AS guard_membership,
   p.cet_compat,p.shstk,p.ibt,'unknown' AS runtime_enforcement,'image' AS scope,
   p.evidence_id,g.evidence_id AS guard_evidence_id,t.evidence_id AS entry_evidence_id,
   b.entry,g.flags AS guard_flags,t.flags AS entry_flags
 FROM entries b JOIN image_protection p USING(image_id)
 LEFT JOIN guard_table g USING(image_id)
 LEFT JOIN image_family c ON c.image_id=b.image_id AND c.family='guard_cf'
 LEFT JOIN guard_target t ON t.image_id=b.image_id AND t.target=b.entry;
-- A public has no extent. Keep all exact entry matches without inventing
-- a source definition or counting each linkage spelling as a measured owner.
CREATE VIEW entry_alias AS
 SELECT b.image_id,b.body_id,b.entry,p.id AS instance_id,p.definition_id,n.spelling,
        p.evidence_id,b.evidence_id AS body_evidence_id
 FROM instance p JOIN name n ON n.definition_id=p.definition_id AND n.kind='linkage'
 JOIN definition d ON d.id=p.definition_id JOIN unit u ON u.id=d.unit_id
 JOIN body_entry b ON b.image_id=u.image_id AND b.entry=p.start
 WHERE p.kind='public' AND p.body_id IS NULL;
CREATE VIEW vtable_slot AS
 SELECT s.*,v.class_rva,v.object_offset,c.raw_name,t.start AS thunk,
        CASE WHEN t.start IS NULL THEN s.target ELSE t.target END AS final_target,
        b.body_id,t.evidence_id AS thunk_evidence_id,v.evidence_id AS table_evidence_id
 FROM slot_record s LEFT JOIN vtable v USING(image_id,address_point)
 LEFT JOIN class_descriptor c ON c.image_id=s.image_id AND c.descriptor=v.class_rva
 LEFT JOIN thunk t ON t.image_id=s.image_id AND t.start=s.target
 LEFT JOIN body_entry b ON b.image_id=s.image_id AND b.entry=
   CASE WHEN t.start IS NULL THEN s.target ELSE t.target END;
CREATE VIEW address_taken AS
 SELECT a.*,b.body_id,b.evidence_id AS body_evidence_id
 FROM address_use a JOIN body_entry b ON b.image_id=a.image_id AND b.entry=a.target
 UNION ALL
 SELECT s.image_id,s.slot,s.target,'vtable',s.evidence_id,b.body_id,b.evidence_id
 FROM slot_record s JOIN body_entry b ON b.image_id=s.image_id AND b.entry=s.target;
CREATE VIEW call AS
 SELECT c.*,t.kind AS transfer_kind,t.target AS raw_target,i.library,i.name AS import_name,i.ordinal,
        (SELECT CASE WHEN count(*)=1 THEN min(body_id) END FROM transfer_body b
         WHERE b.image_id=c.image_id AND b.site=c.site AND b.role='caller') AS caller_body_id,
        (SELECT CASE WHEN count(*)=1 THEN min(body_id) END FROM body_entry b
         WHERE b.image_id=c.image_id AND b.entry=c.target) AS target_body_id,t.file_offset
 FROM call_site c JOIN transfer t USING(image_id,site) LEFT JOIN import_slot i ON i.evidence_id=c.import_id;
CREATE VIEW indirect_call AS
 SELECT c.*,t.base_register,t.index_register,t.displacement,t.loaded_slot,t.resolution AS operand
 FROM call c JOIN transfer t USING(image_id,site)
 WHERE t.kind IN ('indirect_call','indirect_tail_candidate');
CREATE VIEW call_target AS
 SELECT c.image_id,c.site,b.body_id,'recorded' AS kind,c.evidence_id,NULL AS type_evidence_id
 FROM call_site c JOIN body_entry b ON b.image_id=c.image_id AND b.entry=c.target
 UNION ALL SELECT image_id,site,body_id,kind,evidence_id,type_evidence_id FROM call_candidate;
CREATE VIEW call_source AS
 SELECT a.image_id,a.site,l.id AS line_id,s.id AS source_id,s.path,s.mapped_path,s.digest,
        l.line,l.end_line,l.col,l.end_col,l.discriminator,l.evidence_id
 FROM call_line a JOIN line_span l ON l.id=a.line_id JOIN source s ON s.id=l.source_id;
CREATE VIEW unscanned AS
 SELECT image_id,start,end,code AS reason,evidence_id FROM gap WHERE family='transfers';
CREATE VIEW family_status AS
 WITH totals AS (
   SELECT image_id,family,units,
          CASE WHEN count(expected)=count(*) THEN sum(expected) END AS expected,
          sum(read) AS read,sum(emitted) AS emitted,sum(coalesced) AS coalesced,
          sum(skipped) AS skipped,sum(unsupported) AS unsupported,sum(malformed) AS malformed,
          min(complete) AS processed
   FROM coverage GROUP BY image_id,family,units
 ), losses AS (
   SELECT image_id,family,count(*) AS gaps FROM gap GROUP BY image_id,family
 )
 SELECT image_id,family,units,expected,read,emitted,coalesced,skipped,unsupported,malformed,
        coalesce(gaps,0) AS gaps,coalesce(processed,0) AND gaps IS NULL AS complete
 FROM totals FULL OUTER JOIN losses USING(image_id,family);
CREATE VIEW source_instance AS
 SELECT s.id AS source_id, l.id AS line_id, l.line, l.end_line, l.col, l.end_col, l.discriminator,
        a.attribution, i.id AS instance_id, i.definition_id, i.body_id, i.kind, i.parent_id,
        i.start, i.end, l.evidence_id, i.evidence_id AS instance_evidence_id
 FROM source s JOIN line_span l ON l.source_id=s.id
 LEFT JOIN line_instance a ON a.line_id=l.id LEFT JOIN instance i ON i.id=a.instance_id;
-- Function indexes are not needed for the audit producer.
CREATE INDEX guard_by_target ON guard_target(image_id,target);
CREATE INDEX relation_instance ON compiler_relation(instance_id) WHERE instance_id IS NOT NULL;
CREATE INDEX relation_definition ON compiler_relation(owner_definition_id) WHERE owner_definition_id IS NOT NULL;
