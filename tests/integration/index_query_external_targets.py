# SPDX-License-Identifier: BSD-2-Clause
"""Regression checks for import_id-driven import_body lookups in query.cpp."""

from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile

# Published indexes keep the view that they were exported with.
OLD_IMPORT_BODY_VIEW = """
DROP VIEW import_body;
CREATE VIEW import_body AS
 SELECT s.image_id,s.evidence_id AS import_id,e.image_id AS target_image_id,e.export_id,e.raw_target,
        e.thunk_id,e.target,e.body_id,e.module_image_id,e.source_id,e.verified
 FROM import_slot s JOIN image i ON i.id=s.image_id AND i.format='PE' AND i.status='matched'
 JOIN linked_export e ON e.module_name=s.library AND e.machine=i.machine AND
      ((s.ordinal IS NULL AND s.name<>'' AND s.name=e.name) OR s.ordinal=e.ordinal);
"""

def _product_sql():
    """The statements that query.cpp runs, so this test cannot drift from them."""
    root = Path(__file__).resolve().parents[2]
    source = (root / "apps" / "index" / "src" / "query.cpp").read_text(encoding="utf-8")

    def literal(start):
        text = source.split(start, 1)[1]
        return text.split('R"sql(', 1)[1].split(')sql"', 1)
    arms, _ = literal("constexpr auto imported_arms =")
    externals, rest = literal("externals.emplace(")
    edge = rest.split('R"sql(', 1)[1].split(')sql"', 1)[0]
    return arms, externals.format(""), externals.format(edge)


def _schema_text():
    root = Path(__file__).resolve().parents[2]
    return (root / "docs" / "index" / "schema.sql").read_text(encoding="utf-8")


def _populate_fixture(db, n_imports=256, n_exports=512, old_view=False):
    db.executescript(_schema_text())
    if old_view:
        db.executescript(OLD_IMPORT_BODY_VIEW)

    db.execute(
        "INSERT INTO build(id,variant,revision,manifest_sha256,version,commit_id,backend,options) "
        "VALUES('b1','pe','r1',?,'1.0.0','c1','builtin:1','mode=functions;')",
        ("a" * 64,),
    )
    for img, ch in (("app", "0"), ("prov1", "1"), ("prov2", "2"), ("prov3", "3")):
        db.execute(
            "INSERT INTO image(id,build_id,format,machine,sha256,expected_sha256,status) "
            "VALUES(?,'b1','PE','x86-64',?,?,'matched')",
            (img, ch * 64, ch * 64),
        )
    db.execute("INSERT INTO module(image_id,name,path) VALUES('prov1','prov.dll','prov1.dll')")
    db.execute("INSERT INTO module(image_id,name,path) VALUES('prov2','dual.dll','dual1.dll')")
    db.execute("INSERT INTO module(image_id,name,path) VALUES('prov3','dual.dll','dual2.dll')")

    ev_ids = [
        "imp_bound",
        "imp_unbound",
        "imp_unbound_alias",
        "imp_dual",
        "imp_zlib",
        "src1",
        "src2",
        "src3",
        "src4",
        "ev1",
        "ev2",
        "ev3",
        "ev4a",
        "ev4b",
        "ev4c",
        "ev4d",
        "ev4z",
        "w1",
        "w2",
        "w3",
        "w4",
        "w5",
        "dexp1",
        "dexp2",
        "zexp1",
    ]
    ev_ids.extend(f"exp_{k}" for k in range(n_exports))
    ev_ids.extend(f"bg_imp_{j}" for j in range(n_imports))
    db.executemany(
        "INSERT INTO evidence(id,image_id,format,locator,method) VALUES(?,'app','pe','test','test')",
        [(eid,) for eid in ev_ids],
    )

    db.execute("INSERT INTO body(id,image_id,origin,certainty) VALUES('caller_body','app','code','exact')")
    db.execute("INSERT INTO body_range(body_id,section,start,end,size) VALUES('caller_body','.text','0000000000030000','0000000000030100',256)")
    db.execute("INSERT INTO body(id,image_id,origin,certainty) VALUES('local_callee','app','code','exact')")
    db.execute("INSERT INTO body_range(body_id,section,start,end,size) VALUES('local_callee','.text','0000000000040000','0000000000040010',16)")

    db.executemany(
        "INSERT INTO body(id,image_id,origin,certainty) VALUES(?, 'prov1','code','exact')",
        [(f"body_{k}",) for k in range(n_exports)],
    )
    db.executemany(
        "INSERT INTO root VALUES('prov1','export',?,?,?,?)",
        [
            (
                f"{0x1000 + k * 16:016x}",
                f"fn_{k}" if k % 5 != 0 else "",
                k + 1,
                f"exp_{k}",
            )
            for k in range(n_exports)
        ],
    )
    db.executemany(
        "INSERT INTO export_binding VALUES('prov1',?,?,?,'prov1',?,?,NULL,?,?,1)",
        [
            (
                f"exp_{k}",
                f"fn_{k}" if k % 5 != 0 else "",
                k + 1,
                f"exp_{k}",
                f"{0x1000 + k * 16:016x}",
                f"{0x1000 + k * 16:016x}",
                f"body_{k}",
            )
            for k in range(n_exports)
        ],
    )

    db.execute("INSERT INTO body(id,image_id,origin,certainty) VALUES('dual_b1','prov2','code','exact')")
    db.execute("INSERT INTO body(id,image_id,origin,certainty) VALUES('dual_b2','prov3','code','exact')")
    db.execute("INSERT INTO root VALUES('prov2','export','0000000000009000','dual_fn',9001,'dexp1')")
    db.execute("INSERT INTO root VALUES('prov3','export','0000000000009010','dual_fn',9001,'dexp2')")
    db.execute(
        "INSERT INTO export_binding VALUES('prov2','dexp1','dual_fn',9001,'prov2','dexp1',"
        "'0000000000009000',NULL,'0000000000009000','dual_b1',1)"
    )
    db.execute(
        "INSERT INTO export_binding VALUES('prov3','dexp2','dual_fn',9001,'prov3','dexp2',"
        "'0000000000009010',NULL,'0000000000009010','dual_b2',1)"
    )

    # Site 0: direct call with no external targets.
    s0 = "0000000000030000"
    db.execute(
        "INSERT INTO transfer(image_id,site,kind,target,resolution) "
        "VALUES('app',?,'direct_call','0000000000040000','direct')",
        (s0,),
    )
    db.execute(
        "INSERT INTO call_site(image_id,site,kind,target,resolution,target_proof) "
        "VALUES('app',?,'direct','0000000000040000','resolved','direct_operand')",
        (s0,),
    )
    db.execute("INSERT INTO transfer_body(image_id,site,role,body_id) VALUES('app',?,'caller','caller_body')", (s0,))

    # Site 1: single bound external target.
    s1 = "0000000000030010"
    db.execute("INSERT INTO import_slot VALUES('app','0000000000010000','PROV.DLL','fn_1',NULL,0,'imp_bound')")
    db.execute("INSERT INTO transfer(image_id,site,kind,resolution) VALUES('app',?,'indirect_call','indirect')", (s1,))
    db.execute(
        "INSERT INTO call_site(image_id,site,kind,resolution,target_proof) "
        "VALUES('app',?,'indirect','candidates','address_operand')",
        (s1,),
    )
    db.execute("INSERT INTO transfer_body(image_id,site,role,body_id) VALUES('app',?,'caller','caller_body')", (s1,))
    db.execute("INSERT INTO pointer_fact(image_id,site,role,kind,evidence_id) VALUES('app',?,'source','address','src1')", (s1,))
    db.execute(
        "INSERT INTO pointer_target VALUES('app',?,'src1','ev1',NULL,NULL,NULL,NULL,"
        "'0000000000001010','0000000000001010','body_1','import')",
        (s1,),
    )
    db.execute("INSERT INTO candidate_record VALUES('app',?,'0000000000001010','body_1','pointer_path','ev1',NULL)", (s1,))
    db.execute("INSERT INTO external_candidate VALUES('app',?,'imp_bound','address','src1','ev1',NULL,NULL)", (s1,))

    # Site 2: single unbound external target (NULL import_body columns kept).
    s2 = "0000000000030020"
    db.execute("INSERT INTO import_slot VALUES('app','0000000000010008','prov.dll','no_such_fn',NULL,0,'imp_unbound')")
    db.execute("INSERT INTO import_slot VALUES('app','0000000000010018','PROV.DLL','no_such_fn',NULL,0,'imp_unbound_alias')")
    db.execute("INSERT INTO transfer(image_id,site,kind,resolution) VALUES('app',?,'indirect_call','indirect')", (s2,))
    db.execute(
        "INSERT INTO call_site(image_id,site,kind,resolution,target_reason) "
        "VALUES('app',?,'indirect','unresolved','external_import')",
        (s2,),
    )
    db.execute("INSERT INTO transfer_body(image_id,site,role,body_id) VALUES('app',?,'caller','caller_body')", (s2,))
    db.execute("INSERT INTO pointer_fact(image_id,site,role,kind,evidence_id) VALUES('app',?,'source','address','src2')", (s2,))
    db.execute("INSERT INTO external_candidate VALUES('app',?,'imp_unbound','address','src2','ev2',NULL,NULL)", (s2,))

    # Site 3: one import resolving to two bodies across rival modules.
    s3 = "0000000000030030"
    db.execute("INSERT INTO import_slot VALUES('app','0000000000010010','dual.dll','dual_fn',NULL,0,'imp_dual')")
    db.execute("INSERT INTO transfer(image_id,site,kind,resolution) VALUES('app',?,'indirect_call','indirect')", (s3,))
    db.execute(
        "INSERT INTO call_site(image_id,site,kind,resolution,target_proof) "
        "VALUES('app',?,'indirect','candidates','address_operand')",
        (s3,),
    )
    db.execute("INSERT INTO transfer_body(image_id,site,role,body_id) VALUES('app',?,'caller','caller_body')", (s3,))
    db.execute("INSERT INTO pointer_fact(image_id,site,role,kind,evidence_id) VALUES('app',?,'source','address','src3')", (s3,))
    for bid, rva in (("dual_b1", "0000000000009000"), ("dual_b2", "0000000000009010")):
        db.execute(
            "INSERT INTO pointer_target VALUES('app',?,'src3','ev3',NULL,NULL,NULL,NULL,?,?,?,'import')",
            (s3, rva, rva, bid),
        )
        db.execute("INSERT INTO candidate_record VALUES('app',?,?,?,'pointer_path','ev3',NULL)", (s3, rva, bid))
    db.execute("INSERT INTO external_candidate VALUES('app',?,'imp_dual','address','src3','ev3',NULL,NULL)", (s3,))

    # Site 4: two external_target rows sharing imp_dual + unbound mixed-case imports (selection choice + edge filter).
    s4 = "0000000000030040"
    db.execute("INSERT INTO import_slot VALUES('app','0000000000010020','Zlib.dll','z_missing',NULL,0,'imp_zlib')")
    db.execute("INSERT INTO transfer(image_id,site,kind,resolution) VALUES('app',?,'indirect_call','indirect')", (s4,))
    db.execute(
        "INSERT INTO call_site(image_id,site,kind,resolution,target_reason) "
        "VALUES('app',?,'indirect','candidates','external_import')",
        (s4,),
    )
    db.execute("INSERT INTO transfer_body(image_id,site,role,body_id) VALUES('app',?,'caller','caller_body')", (s4,))
    db.execute("INSERT INTO pointer_fact(image_id,site,role,kind,value,evidence_id) VALUES('app',?,'source','selection','sel','src4')", (s4,))
    for wid, ev in (("w1", "ev4a"), ("w2", "ev4b"), ("w3", "ev4c"), ("w4", "ev4z"), ("w5", "ev4d")):
        db.execute("INSERT INTO pointer_fact(image_id,site,role,kind,evidence_id) VALUES('app',?,'write','store',?)", (s4, wid))
    for wid, ev in (("w1", "ev4a"), ("w2", "ev4b")):
        db.execute("INSERT INTO external_candidate VALUES('app',?,'imp_dual','selection','src4',?,?,NULL)", (s4, ev, wid))
        for bid, rva in (("dual_b1", "0000000000009000"), ("dual_b2", "0000000000009010")):
            db.execute(
                "INSERT INTO pointer_target VALUES('app',?,'src4',?,?,NULL,NULL,NULL,?,?,?,'import')",
                (s4, ev, wid, rva, rva, bid),
            )
            db.execute("INSERT INTO candidate_record VALUES('app',?,?,?,'pointer_path',?,NULL)", (s4, rva, bid, ev))
    db.execute("INSERT INTO external_candidate VALUES('app',?,'imp_unbound_alias','selection','src4','ev4c','w3',NULL)", (s4,))
    db.execute("INSERT INTO external_candidate VALUES('app',?,'imp_zlib','selection','src4','ev4z','w4',NULL)", (s4,))
    db.execute("INSERT INTO external_candidate VALUES('app',?,'imp_unbound','selection','src4','ev4d','w5',NULL)", (s4,))

    rows_imp = []
    for j in range(n_imports):
        slot = f"{0x20000 + j * 8:016x}"
        if j % 3 == 0:
            rows_imp.append(("app", slot, "PROV.DLL", "", (j % n_exports) + 1, 0, f"bg_imp_{j}"))
        elif j % 3 == 1:
            rows_imp.append(("app", slot, "prov.dll", f"missing_{j}", None, 0, f"bg_imp_{j}"))
        else:
            rows_imp.append(("app", slot, "prov.dll", f"fn_{j % n_exports}", None, 0, f"bg_imp_{j}"))
    db.executemany("INSERT INTO import_slot VALUES(?,?,?,?,?,?,?)", rows_imp)
    db.commit()
    assert not db.execute("PRAGMA foreign_key_check").fetchall()


def _write_published(directory, n_imports=512, n_exports=512, old_view=False):
    directory.mkdir(parents=True, exist_ok=True)
    db_path = directory / "index.sqlite"
    with closing(sqlite3.connect(db_path)) as db:
        _populate_fixture(db, n_imports=n_imports, n_exports=n_exports, old_view=old_view)
    sha = hashlib.sha256(db_path.read_bytes()).hexdigest()
    manifest = {
        "schema_version": 3,
        "mode": "functions",
        "function_graph_version": 1,
        "sha256": sha,
        "logical_digest": "b" * 64,
        "finished": True,
        "complete": True,
    }
    (directory / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")


def _send_queries(exe, directory, *requests):
    payload = b"\n".join(json.dumps(r).encode("utf-8") for r in requests) + b"\n"
    proc = subprocess.run(
        [exe, "query", "--output", str(directory)],
        input=payload,
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr.decode("utf-8", errors="replace")
    batches, current = [], []
    for raw in proc.stdout.splitlines():
        rec = json.loads(raw)
        if rec["type"] == "result":
            current.append(rec)
        else:
            assert rec["type"] == "summary" and rec["query_complete"], rec
            batches.append((current, rec))
            current = []
    assert not current and len(batches) == len(requests)
    return batches


def _count_steps(db, sql, params):
    steps = [0]

    def tick():
        steps[0] += 1
        return 0

    db.set_progress_handler(tick, 1)
    try:
        rows = db.execute(sql, params).fetchall()
    finally:
        db.set_progress_handler(None, 0)
    return steps[0], rows


def _check_work():
    arms, externals, edges = _product_sql()
    site = {"image_id": "app", "site": "0000000000030040"}
    both = {**site, "target_body_id": "dual_b1", "external_import_id": "imp_unbound"}
    for old_view in (False, True):
        with closing(sqlite3.connect(":memory:")) as small, closing(sqlite3.connect(":memory:")) as large:
            _populate_fixture(small, n_imports=64, old_view=old_view)
            _populate_fixture(large, n_imports=2048, old_view=old_view)
            for sql, params, count in ((arms, site, 7), (externals, site, 7), (edges, both, 4)):
                few, expected = _count_steps(small, sql, params)
                many, rows = _count_steps(large, sql, params)
                assert rows == expected and len(rows) == count
                # The work at one site does not depend on the other imports of the build.
                assert many <= few + 32, (old_view, few, many, sql)

            # An edge of a wide site classifies only the providers that it reports.
            wide = "0000000000030050"
            large.execute("PRAGMA foreign_keys=OFF")
            large.executemany(
                "INSERT INTO external_candidate VALUES('app',?,?,'selection','src4','ev1',?,NULL)",
                [(wide, f"bg_imp_{j}", f"write_{j}") for j in range(400)],
            )
            every, rows = _count_steps(large, externals, {"image_id": "app", "site": wide})
            one, edge = _count_steps(large, edges, {**both, "site": wide, "target_body_id": "body_2"})
            assert len(rows) == 400 and len(edge) == 1 and edge[0] in rows
            assert one < every / 2, (old_view, one, every)


def check_external_target_queries(exe):
    _check_work()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        new_dir = root / "new-view"
        old_dir = root / "old-view"
        _write_published(new_dir, n_imports=1024, n_exports=512, old_view=False)
        _write_published(old_dir, n_imports=1024, n_exports=512, old_view=True)

        requests = [
            {"request": "s0", "question": "call-targets", "scope": "app", "site": "0000000000030000"},
            {"request": "s1", "question": "call-targets", "scope": "app", "site": "0000000000030010"},
            {"request": "s2", "question": "call-targets", "scope": "app", "site": "0000000000030020"},
            {"request": "s3", "question": "call-targets", "scope": "app", "site": "0000000000030030"},
            {"request": "s4", "question": "call-targets", "scope": "app", "site": "0000000000030040"},
            {
                "request": "walk",
                "question": "walk-functions",
                "scope": "app",
                "body_id": "caller_body",
                "direction": "callees",
                "depth": 1,
            },
        ]
        new_batches = _send_queries(exe, new_dir, *requests)
        old_batches = _send_queries(exe, old_dir, *requests)
        assert new_batches == old_batches

        (r0,), (r1,), (r2,), (r3,), (r4,), walk_rows = [rows for rows, _ in new_batches]

        # 1. No external targets at all.
        assert r0["external_targets"] == [] and not r0["external_boundary"] and r0["external_target_count"] == 0

        # 2. Bound single import.
        assert [(t["import_id"], t["body_id"], t["target_image_id"]) for t in r1["external_targets"]] == [
            ("imp_bound", "body_1", "prov1")
        ]

        # 3. Unbound import preserves the LEFT JOIN row with NULL body fields.
        assert [(t["import_id"], t["body_id"], t["export_id"], t["provider_status"]) for t in r2["external_targets"]] == [
            ("imp_unbound", None, None, "export_not_found")
        ]
        assert r2["external_boundary"] and r2["external_target_count"] == 1

        # 4. One import resolving to two bodies.
        assert [(t["import_id"], t["body_id"], t["target_image_id"]) for t in r3["external_targets"]] == [
            ("imp_dual", "dual_b1", "prov2"),
            ("imp_dual", "dual_b2", "prov3"),
        ]
        assert r3["choices"] == []

        # 5. Two external_target rows sharing one import_id + mixed-case unbound imports.
        assert [(t["library"], t["import_id"], t["write_id"], t["body_id"]) for t in r4["external_targets"]] == [
            ("PROV.DLL", "imp_unbound_alias", "w3", None),
            ("Zlib.dll", "imp_zlib", "w4", None),
            ("dual.dll", "imp_dual", "w1", "dual_b1"),
            ("dual.dll", "imp_dual", "w1", "dual_b2"),
            ("dual.dll", "imp_dual", "w2", "dual_b1"),
            ("dual.dll", "imp_dual", "w2", "dual_b2"),
            ("prov.dll", "imp_unbound", "w5", None),
        ]
        assert [c["choice_basis"] for c in r4["choices"]] == ["address_selection"]

        # 6. The edge filter of walk-functions, which ignores the case of the library.
        edges = [e for e in walk_rows if e["site"] == "0000000000030040"]
        assert [(e["target_body_id"], e["external_import_id"]) for e in edges] == [
            (None, "imp_unbound"),
            (None, "imp_zlib"),
            ("dual_b1", None),
            ("dual_b2", None),
        ]
        s4_edges = {(e["target_body_id"], e["external_import_id"]): e["external_targets"] for e in edges}
        assert [(t["write_id"], t["body_id"]) for t in s4_edges[("dual_b1", None)]] == [
            ("w1", "dual_b1"),
            ("w2", "dual_b1"),
        ]
        assert [(t["write_id"], t["body_id"]) for t in s4_edges[("dual_b2", None)]] == [
            ("w1", "dual_b2"),
            ("w2", "dual_b2"),
        ]
        assert [(t["import_id"], t["body_id"]) for t in s4_edges[(None, "imp_unbound")]] == [
            ("imp_unbound_alias", None),
            ("imp_unbound", None),
        ]
        assert [(t["import_id"], t["body_id"]) for t in s4_edges[(None, "imp_zlib")]] == [
            ("imp_zlib", None)
        ]


if __name__ == "__main__":
    check_external_target_queries(Path(sys.argv[1]).resolve())
