-- PEELF build index v1. All addresses are fixed-width, lower-case hexadecimal
-- image-relative byte offsets. An end address is exclusive; NULL means unknown.
PRAGMA user_version=1;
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
                           evidence_id TEXT REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE coverage(id TEXT PRIMARY KEY, image_id TEXT REFERENCES image, scope TEXT, family TEXT,
                      units TEXT, basis TEXT, expected INTEGER, read INTEGER, emitted INTEGER, coalesced INTEGER,
                      skipped INTEGER, unsupported INTEGER, malformed INTEGER, complete INTEGER,
                      evidence_id TEXT REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE gap(id TEXT PRIMARY KEY, image_id TEXT REFERENCES image, scope TEXT, family TEXT, code TEXT,
                 needed TEXT, start TEXT, end TEXT, evidence_id TEXT REFERENCES evidence) WITHOUT ROWID;
CREATE TABLE transfer(image_id TEXT REFERENCES image, site TEXT, target TEXT, kind TEXT, resolution TEXT,
                      mnemonic TEXT, evidence_id TEXT REFERENCES evidence, displacement INTEGER,
                      base_register TEXT, index_register TEXT, slot TEXT, PRIMARY KEY(image_id,site)) WITHOUT ROWID;
CREATE TABLE transfer_body(image_id TEXT, site TEXT, role TEXT, body_id TEXT REFERENCES body,
                           PRIMARY KEY(image_id,site,role,body_id), FOREIGN KEY(image_id,site) REFERENCES transfer) WITHOUT ROWID;
CREATE TABLE decoded_range(image_id TEXT REFERENCES image, start TEXT, end TEXT, evidence_id TEXT REFERENCES evidence,
                           PRIMARY KEY(image_id,start)) WITHOUT ROWID;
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
CREATE INDEX decisions_by_definition ON build_decision(definition_id);
CREATE INDEX spelling ON name(spelling,definition_id);
CREATE INDEX extent ON body_range(start,end);
CREATE INDEX inst_body ON instance(body_id);
CREATE INDEX inst_definition ON instance(definition_id);
CREATE INDEX lines_by_instance ON line_instance(instance_id);
CREATE INDEX by_scope ON coverage(image_id,family,scope);
CREATE INDEX losses ON gap(image_id,family,scope);
CREATE INDEX transfer_target ON transfer(image_id,target);
CREATE INDEX body_sites ON transfer_body(body_id,role);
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
