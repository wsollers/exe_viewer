# SPDX-License-Identifier: BSD-2-Clause
"""MSVC source identity witnesses. Build and read the image; never execute it."""

from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import struct
import subprocess
import sys
import tempfile


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_source_identity(exe, work):
    # The two includes intentionally have the same bytes but different expansions.
    for name in ("left.h", "right.h"):
        (work / name).write_text("""extern "C" __declspec(noinline) int KEEP(int x) { return x + STEP; }
extern "C" __declspec(noinline) int DROP(int x) { return x * STEP; }
""", encoding="ascii")
    source = work / "identity.cpp"
    source.write_text("""#define KEEP left_keep
#define DROP left_drop
#define STEP 3
#include "left.h"
#undef KEEP
#undef DROP
#undef STEP
#define KEEP right_keep
#define DROP right_drop
#define STEP 5
#include "right.h"
extern "C" __declspec(noinline) int spare(int x) { return x * 7; }
__forceinline int plus_one(int x) { return x * 3 + 5; }
static int source_only(int x) { return x * 11; }
static __declspec(noinline) int alpha(int x) { return plus_one(x) ^ 17; }
static __declspec(noinline) int beta(int x) { return plus_one(x) ^ 17; }
extern "C" int main(int x, char**) {
    return plus_one(left_keep(x)) + right_keep(x) + alpha(x) + beta(x + 1);
}
""", encoding="ascii")
    subprocess.run(["cl", "/nologo", "/O2", "/Gy", "/Z7", "/GS-", "/Zl", source.name, "/link",
                    "/debug:full", "/incremental:no", "/entry:main", "/subsystem:console",
                    "/nodefaultlib", "/opt:ref,icf", "/map:identity.map"], cwd=work, check=True, timeout=60)
    obj = work / "identity.obj"
    original = obj.read_bytes()
    manifest = work / "identities.json"
    image = dict(id="app", path="identity.exe", debug="identity.pdb",
                 sha256=digest(work / "identity.exe"), debug_sha256=digest(work / "identity.pdb"),
                 link_map=dict(path="identity.map", sha256=digest(work / "identity.map")))

    def export(label, *, use_map=True, **inputs):
        entry = dict(image, objects=[dict(path=obj.name, sha256=digest(obj))])
        entry.update(inputs)
        if not use_map:
            del entry["link_map"]
        manifest.write_text(json.dumps(dict(id="test", variant="release", revision="1", images=[entry])))
        output = work / label
        assert subprocess.call([exe, "export", "--manifest", manifest, "--output", output,
                                "--threads", "2", "--shards", "2"], timeout=60) in (0, 3)
        return closing(sqlite3.connect((output / "index.sqlite").as_uri() + "?mode=ro", uri=True))

    with export("original") as db:
        offset, = db.execute("SELECT line_offset FROM object_procedure WHERE procedure_name='spare'").fetchone()
        left = db.execute("SELECT line_offset FROM object_entry WHERE linkage='left_keep'").fetchone()
        assert left and not db.execute("SELECT 1 FROM object_line WHERE linkage='left_keep'").fetchone()
        assert db.execute("SELECT line_offset FROM object_attribution WHERE linkage='left_keep'").fetchall() == [left]
        headers = db.execute("""SELECT p.procedure_name,p.source_path,s.path
            FROM object_procedure p JOIN definition d ON d.id=p.definition_id
            JOIN source s ON s.id=d.source_id JOIN removal_proof r ON r.definition_id=d.id
            WHERE p.procedure_name IN ('left_drop','right_drop') ORDER BY 1""").fetchall()
    invalid = []
    for marker in (0xFEEFEE, 0xF00F00):
        edited = bytearray(original)
        struct.pack_into("<I", edited, int(offset, 16) + 4, marker | 0x80000000)
        obj.write_bytes(edited)
        with export(f"marker-{marker}") as db:
            invalid.extend(db.execute("SELECT line FROM definition WHERE line=?", (marker,)))
    obj.write_bytes(original)
    assert not invalid, (invalid, headers)
    assert [(name, Path(path).name, path == actual) for name, path, actual in headers] == [
        ("left_drop", "left.h", True), ("right_drop", "right.h", True)], headers
    edited = bytearray(original)
    struct.pack_into("<I", edited, int(left[0], 16) + 4, 0xFEEFEE)
    obj.write_bytes(edited)
    with export("one-anchor") as db:
        assert db.execute("""SELECT procedure_name FROM object_procedure
            WHERE procedure_name LIKE '%_drop'""").fetchall() == [("right_drop",)]
    obj.write_bytes(original)

    # Local procedures have no PDB public. A static map spelling alone, or the
    # body common to both, is insufficient to assign either line.
    folded = """SELECT n.spelling,d.line,l.line,m.spelling,f.state,f.body_id
        FROM function_state f JOIN definition d ON d.id=f.definition_id
        JOIN name n ON n.definition_id=d.id AND n.kind='original'
        JOIN instance i ON i.definition_id=d.id
        JOIN line_instance a ON a.instance_id=i.id AND a.attribution='exact'
        JOIN line_span l ON l.id=a.line_id
        JOIN object_line o ON o.line_id=a.line_id AND o.instance_id=a.instance_id
        JOIN map_function m ON m.image_id=f.image_id AND m.line=o.map_line
        WHERE n.spelling IN ('alpha','beta') AND m.is_static AND m.entry=i.start
        ORDER BY 1"""
    with export("mapped") as db:
        rows = db.execute(folded).fetchall()
        assert [(n, line, pos, symbol.split("@")[0], state) for n, line, pos, symbol, state, _ in rows] == [
            ("alpha", 15, 15, "?alpha", "folded"), ("beta", 16, 16, "?beta", "folded")], rows
        assert rows[0][-1] == rows[1][-1]
        assert db.execute("""SELECT call_line, attribution FROM inline_invocation
            ORDER BY call_line""").fetchall() == [(15, "exact"), (16, "exact"), (18, "exact")]
        # A shared primary can also own a separated range. Model the native
        # fragment record in memory; do not guess a split from two names.
        with closing(sqlite3.connect(":memory:")) as split:
            db.backup(split)
            shared = """SELECT f.state,f.is_shared,f.is_split FROM function_state f
                JOIN name n USING(definition_id) WHERE n.spelling='alpha' ORDER BY f.state"""
            assert split.execute(shared).fetchall() == [("folded", 1, 0)]
            split.execute("""INSERT INTO body SELECT 'part-body',image_id,origin,certainty,evidence_id
                FROM body WHERE id=?""", (rows[0][-1],))
            split.execute("""INSERT INTO instance
                SELECT 'part',i.definition_id,'part-body','0000000000002000','0000000000002004',
                       'fragment',i.id,'exact',i.evidence_id,NULL FROM instance i
                JOIN name n USING(definition_id) WHERE n.spelling='alpha'""")
            assert split.execute(shared).fetchall() == [("code_part", 0, 1), ("folded", 1, 1)]
            split.execute("UPDATE instance SET parent_id=NULL WHERE id='part'")
            assert split.execute(shared).fetchall() == [("code_part", 0, 0), ("folded", 1, 0)]
        context, path, checksum, inline = db.execute("""SELECT u.context,s.path,s.digest,d.compiler_id
            FROM definition d JOIN unit u ON u.id=d.unit_id JOIN source s ON s.id=d.source_id
            JOIN name n ON n.definition_id=d.id WHERE n.spelling='plus_one' AND n.kind='original'""").fetchone()
        assert source.samefile(path) and checksum == "sha256:" + digest(source)
        assert db.execute("SELECT 1 FROM name WHERE spelling='source_only'").fetchone() is None
    with export("no-map", use_map=False) as db:
        assert not db.execute(folded).fetchall()
        assert db.execute("SELECT call_line FROM inline_invocation").fetchall() == [(18,)]
        assert db.execute("SELECT count(*) FROM object_removal").fetchone() == (3,)
    with export("unbound", debug_sha256="") as db:
        assert db.execute("SELECT status FROM link_map").fetchone() == ("map_unbound",)
        assert db.execute("SELECT call_line FROM inline_invocation").fetchall() == [(18,)]
    link_map = work / "identity.map"
    conflicting = work / "conflict.map"
    statics = link_map.read_bytes().split(b"Static symbols")[1]
    conflicting.write_bytes(link_map.read_bytes() + statics)
    with export("bad-map", link_map=dict(path=conflicting.name, sha256=digest(conflicting))) as db:
        assert not db.execute(folded).fetchall()
        assert db.execute("SELECT call_line FROM inline_invocation").fetchall() == [(18,)]

    missing = dict(definition="source_only", compiler_id="ast:internal:source_only", line=14, column=12)
    unit = dict(id=context, path=path, digest=checksum, compilation="compiled", object=obj.name,
                definitions=[missing, dict(definition="plus_one", compiler_id=inline, line=13),
                             dict(definition="spare", compiler_id="spare", line=12, column=37),
                             dict(definition="alpha", compiler_id=rows[0][3], line=15)])
    # An independently supplied, normalized disposition, not a conclusion
    # inferred by searching the input object or missing linker symbols.
    disposition = work / "output.json"
    record = dict(unit=context, definition=missing["definition"], compiler_id=missing["compiler_id"],
                  source=path, digest=checksum, decision="not_emitted", reason="unused internal definition",
                  extent="all_instances_in_image")
    disposition.write_text(json.dumps(record), encoding="utf-8")
    decision = dict(record, artifact=disposition.name, sha256=digest(disposition), locator="record:1")
    state = """SELECT f.state,d.line,d.col,d.compiler_id,f.reason FROM function_state f
        JOIN definition d ON d.id=f.definition_id JOIN name n ON n.definition_id=d.id
        WHERE n.kind='original' AND n.spelling=? AND d.compiler_id=? AND d.line>0"""

    def check(db, expected):
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
        found = db.execute(state, ("source_only", missing["compiler_id"])).fetchall()
        assert len(found) == 1 and found[0][:3] == (expected, 14, 12), found
        assert (found[0][-1] is None) == (expected == "not_in_binary"), found

    with export("inventory", units=[unit]) as db:
        check(db, "no_body_found")
        assert db.execute(state, ("alpha", rows[0][3])).fetchall() == [
            ("folded", 15, None, rows[0][3], None)]
        assert db.execute(state, ("plus_one", inline)).fetchall() == [
            ("inlined_only", 13, None, inline, None)]
        assert db.execute(state, ("spare", "spare")).fetchall() == [
            ("not_in_binary", 12, 37, "spare", None)]
        assert db.execute("""SELECT e.format FROM object_procedure p JOIN evidence e
            ON e.id=p.inventory_evidence_id WHERE p.procedure_name='spare'""").fetchall() == [("manifest",)]
        with closing(sqlite3.connect(":memory:")) as incomplete:
            db.backup(incomplete)
            incomplete.execute("UPDATE instance SET body_id=NULL WHERE kind='inline'")
            assert incomplete.execute(state, ("plus_one", inline)).fetchall() == [
                ("no_body_found", 13, None, inline, "unverified_standalone_absence")]
    with export("no-object", units=[unit], objects=[]) as db:
        check(db, "no_body_found")
        assert db.execute(state, ("alpha", rows[0][3])).fetchone()[0] == "no_body_found"
        assert db.execute(state, ("spare", "spare")).fetchone()[0] == "no_body_found"
    with export("discarded", units=[unit], decisions=[decision]) as db:
        check(db, "not_in_binary")
        assert db.execute("""SELECT e.format,proof.format FROM removal_proof r
            JOIN definition d ON d.id=r.definition_id JOIN evidence e ON e.id=d.evidence_id
            JOIN evidence proof ON proof.id=r.evidence_id WHERE d.compiler_id=?""",
                          (missing["compiler_id"],)).fetchall() == [("manifest", "link_record")]
    with export("source-only", use_map=False, objects=[], units=[unit], decisions=[decision]) as db:
        check(db, "not_in_binary")
        assert not db.execute("SELECT 1 FROM object_procedure").fetchone()
    legacy = {k: v for k, v in unit.items() if k != "definitions"}
    with export("legacy", use_map=False, objects=[], units=[legacy], decisions=[decision]) as db:
        assert db.execute("""SELECT f.state,f.evidence_id=x.evidence_id FROM function_state f
            JOIN build_decision x USING(definition_id)""").fetchall() == [("not_in_binary", 1)]
    query = dict(request="proof", question="explain-presence", scope="app", context=context,
                 compiler_id=missing["compiler_id"], digest=checksum)
    for label, expected in (("inventory", "unknown"), ("discarded", "absent_in_scope")):
        raw = subprocess.check_output([exe, "query", "--output", work / label],
                                      input=json.dumps(query).encode() + b"\n", timeout=30)
        row, summary = map(json.loads, raw.splitlines())
        assert row["definition_line"] == 14 and row["definition_col"] == 12
        assert row["presence"] == summary["status"] == expected
    for label, change in (("partial", dict(extent="")), ("bad-pin", dict(sha256="0" * 64)),
                          ("wrong-path", dict(source="elsewhere.cpp")),
                          ("wrong-compiler", dict(compiler_id="another"))):
        with export(label, units=[unit], decisions=[dict(decision, **change)]) as db:
            assert not db.execute("SELECT 1 FROM removal_proof WHERE compiler_id IN (?,?)",
                                  (missing["compiler_id"], "another")).fetchone()
            check(db, "no_body_found")
    retained = dict(decision, decision="retained", extent="")
    with export("two-decisions", units=[unit], decisions=[decision, retained]) as db:
        check(db, "no_body_found")
    with export("excluded", units=[dict(unit, compilation="excluded")], decisions=[decision]) as db:
        check(db, "no_body_found")
    for label, bad in (("duplicate", dict(unit, definitions=[missing, missing])),
                       ("zero", dict(unit, definitions=[dict(missing, line=0)])),
                       ("checksum", dict(unit, digest="sha256:bad"))):
        entry = dict(image, units=[bad])
        manifest.write_text(json.dumps(dict(id="test", variant="release", revision="1", images=[entry])))
        output = work / label
        result = subprocess.run([exe, "export", "--manifest", manifest, "--output", output],
                                capture_output=True, timeout=30)
        assert result.returncode == 1 and not (output / "manifest.json").exists(), result


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as root:
        check_source_identity(Path(sys.argv[1]).resolve(), Path(root))
