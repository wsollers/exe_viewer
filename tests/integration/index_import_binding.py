"""Check import matching and bound the work of looking up a large provider."""

from collections import Counter
from contextlib import closing
from pathlib import Path
import sqlite3


ROOT = Path(__file__).resolve().parents[2]


def check_matches(db):
    db.executescript("""
        INSERT INTO image(id,format,machine,status,sha256,expected_sha256) VALUES
          ('app','PE','x64','matched','a','a'), ('elf','ELF','x64','matched','b','b'),
          ('bad','PE','x64','mismatch','c','d'), ('other','PE','x86','matched','e','e'),
          ('one','PE','x64','matched','f','f'), ('two','PE','x64','matched','g','g'),
          ('dest','PE','x64','matched','h','h');
        INSERT INTO module(image_id,name) VALUES
          ('one','One.DLL'), ('two','one.dll'), ('other','ONE.dll'), ('dest','dest.dll');
        INSERT INTO export_binding VALUES
          ('one','a','Open',1,'one','a','01',NULL,'01','first',1),
          ('one','a','Open',1,'one','a','01',NULL,'01','second',1),
          ('one','b','Alias',1,'one','b','01',NULL,'01','first',1),
          ('two','f','Open',2,'dest','d','02','thunk','03','third',0),
          ('two','g','Open',4,'dest','d','02','thunk','03','third',1),
          ('other','x','Open',1,'other','x','04',NULL,'04','wrong',1),
          ('dest','d','Target',NULL,'dest','d','02','thunk','03','third',1),
          ('dest','hop','Forward',5,'one','a','01',NULL,'01','first',0),
          ('dest','e','',3,'dest','e','05',NULL,'05','fourth',1);
        INSERT INTO root(image_id,kind,name,ordinal,evidence_id) VALUES
          ('dest','entry','Entry',6,'entry'), ('dest','export','NoBody',7,'root7');
        INSERT INTO export_forward VALUES ('dest','Lost',8,'missing.dll','Lost',NULL,'forward8');
        INSERT INTO import_slot(image_id,library,name,ordinal,evidence_id) VALUES
          ('app','oNe.dLl','Open',NULL,'name'), ('app','ONE.DLL',NULL,1,'ordinal'),
          ('app','one.dll','Open',2,'both'), ('app','one.dll','open',NULL,'case'),
          ('app','one.dll','Open',99,'miss'), ('app','missing.dll','Open',NULL,'absent'),
          ('app','dest.dll','',NULL,'empty'), ('app','dest.dll',NULL,NULL,'null'),
          ('app','dest.dll','',3,'unnamed'), ('app','dest.dll','Target',NULL,'direct'),
          ('app','dest.dll','Forward',NULL,'unverified'),
          ('app','dest.dll','Entry',6,'not-export'), ('app','dest.dll',NULL,7,'bodyless'),
          ('app','dest.dll','Lost',NULL,'lost'),
          ('app',NULL,'Open',NULL,'unknown'), ('elf','one.dll','Open',NULL,'format'),
          ('bad','one.dll','Open',NULL,'status');
        INSERT INTO call_site(image_id,site,import_id)
          SELECT image_id,evidence_id,evidence_id FROM import_slot WHERE evidence_id<>'direct';
        INSERT INTO call_site(image_id,site,import_id) VALUES ('app','again','name');
    """)
    # Compare the complete bags, not just the set of terminal bodies: source
    # exports, multiple bodies and unverified forwarders are independent evidence.
    matches = {"name": ("a", "f", "g"), "ordinal": ("a", "b"), "both": ("f",),
               "unnamed": ("e",), "direct": ("d",), "unverified": ("hop",)}
    bodies = [("app", key, *row) for key, sources in matches.items() for source in sources
              for row in db.execute("""
                  SELECT target_image_id,export_id,raw_target,thunk_id,target,body_id,
                         module_image_id,source_id,verified FROM export_binding WHERE source_id=?
              """, (source,))]
    assert Counter(db.execute("SELECT * FROM import_body")) == Counter(bodies)
    calls = [(image, site, key, *row) for image, key, *row in bodies if key != "direct"
             for site in ([key, "again"] if key == "name" else [key])]
    assert Counter(db.execute("SELECT * FROM import_binding")) == Counter(calls)
    providers = dict(db.execute("SELECT import_id,status FROM import_provider"))
    assert providers["name"] == "ambiguous" and providers["absent"] == "not_supplied"
    assert providers["direct"] == "bound" and providers["unverified"] == "candidate"
    assert providers["bodyless"] == "export_body_not_identified"
    assert providers["lost"] == "forwarder_not_resolved" and providers["not-export"] == "export_not_found"
    assert dict(db.execute("""SELECT import_id,export_recorded FROM loader_candidate
                              WHERE import_id IN ('bodyless','lost','not-export')""")) == {
        "bodyless": 1, "lost": 1, "not-export": 0}


def check_work(db, bind):
    db.executescript("""
        INSERT INTO image(id,format,machine,status) VALUES ('app','PE','x64','matched'),
          ('lib','PE','x64','matched'), ('mid','PE','x64','matched'), ('front','PE','x64','matched');
        INSERT INTO module(image_id,name) VALUES ('lib','lib.dll'), ('mid','mid.dll'), ('front','front.dll');
        INSERT INTO image_family(image_id,family,status) VALUES
          ('lib','exports','complete'), ('mid','exports','complete');
        WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<1024)
        INSERT INTO root(image_id,kind,target,name,ordinal,evidence_id)
          SELECT 'lib','export',printf('%016x',i),'Export'||i,i,'e'||i FROM n;
        INSERT INTO body(id,image_id) SELECT 'b'||ordinal,'lib' FROM root;
        INSERT INTO body_range(body_id,start,end) SELECT 'b'||ordinal,target,printf('%016x',ordinal+1) FROM root;
        INSERT INTO export_forward
          SELECT 'mid','Middle'||ordinal,ordinal,'LIB.dll',CASE WHEN ordinal%2=0 THEN name END,
                 CASE WHEN ordinal%2=1 THEN ordinal END,'m'||ordinal
          FROM root WHERE ordinal>512;
        INSERT INTO export_forward
          SELECT 'front','Front'||ordinal,ordinal,'Mid.dll',name,
                 CASE WHEN ordinal%2=0 THEN ordinal END,'f'||ordinal FROM export_forward;
        INSERT INTO export_forward VALUES ('front','Missing',1,'mid.dll','Middle514',9999,'miss');
        INSERT INTO import_slot(image_id,library,name,ordinal,evidence_id)
          SELECT 'app','LIB.DLL',CASE WHEN ordinal%2=0 THEN name END,
                 CASE WHEN ordinal%2=1 THEN ordinal END,'i'||ordinal
          FROM root WHERE ordinal>512;
        INSERT INTO call_site(image_id,site,import_id)
          SELECT 'app',evidence_id,evidence_id FROM import_slot;
    """)
    # Only lib and mid have complete inventories, so two-hop bindings stay unverified.
    db.set_progress_handler(lambda: 1, 2_000_000)
    db.executescript(bind)
    assert db.execute("""SELECT module_image_id,verified,count(*) FROM export_binding
                         GROUP BY module_image_id,verified ORDER BY module_image_id""").fetchall() == [
        ("front", 0, 512), ("lib", 1, 1024), ("mid", 1, 512)]
    assert not db.execute("""SELECT 1 FROM export_binding WHERE export_id<>'e'||ordinal
                             OR body_id<>'b'||ordinal OR target_image_id<>'lib'""").fetchone()
    # A scan of the provider's exports for each slot or site is quadratic.
    # Bound VM instructions, not elapsed time or a particular planner's wording.
    db.set_progress_handler(lambda: 1, 1_000_000)
    assert len(db.execute("""SELECT image_id,site,target_image_id,target FROM import_binding
                             WHERE body_id IS NOT NULL""").fetchall()) == 512
    assert len(db.execute("""SELECT DISTINCT image_id,site,target,body_id,'import',export_id,NULL
                             FROM import_binding""").fetchall()) == 512
    assert db.execute("""SELECT count(*) FROM call_site c WHERE NOT EXISTS(
                           SELECT 1 FROM import_binding b WHERE b.image_id=c.image_id AND b.site=c.site
                             AND b.export_id='missing')""").fetchone() == (512,)
    assert db.execute("""SELECT count(*) FROM import_slot s CROSS JOIN import_body b
                         ON b.import_id=s.evidence_id""").fetchone() == (512,)
    # Aggregating a correlated EXISTS can change its plan even if a row lookup is cheap.
    assert db.execute("SELECT sum(export_recorded) FROM loader_candidate").fetchone() == (512,)
    db.execute("DELETE FROM export_binding")
    assert db.execute("SELECT sum(status='export_body_not_identified') FROM import_provider").fetchone() == (512,)


if __name__ == "__main__":
    schema = (ROOT / "docs" / "index" / "schema.sql").read_text(encoding="utf-8")
    with closing(sqlite3.connect(":memory:")) as db:
        db.executescript(schema)
        check_matches(db)
    # Exercise the producer's actual recursive walk, not a copy of its joins.
    source = (ROOT / "apps" / "index" / "src" / "resolution.cpp").read_text(encoding="utf-8")
    bind = source.split("void bind_exports(", 1)[1].split('R"sql(', 1)[1].split(')sql"', 1)[0]
    with closing(sqlite3.connect(":memory:")) as db:
        db.executescript(schema)
        check_work(db, bind)
