"""Check a generated call-facts oracle against the native CLI. Never run the target."""

from collections import defaultdict
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile


def rva(value):
    return f"{value:016x}"


def query(exe, output, requests):
    lines = "".join(json.dumps(dict(request=key, scope="image-1", question=q,
                                    gap_detail="grouped", **fields)) + "\n"
                    for key, (q, fields) in requests.items())
    result = subprocess.run([exe, "query", "--output", output], input=lines,
                            encoding="utf-8", capture_output=True, check=True, timeout=90)
    rows = defaultdict(list)
    summaries = {}
    for line in result.stdout.splitlines():
        row = json.loads(line)
        key = row["request"]
        assert key in requests and key not in summaries
        if row["type"] == "summary":
            assert row["status"] != "error" and row["query_complete"], row
            assert row["count"] == len(rows[key])
            summaries[key] = row
        else:
            assert row["type"] == "result" and row["evidence_id"]
            rows[key].append(row)
    assert summaries.keys() == requests.keys()
    return rows, summaries


def check(exe, root, fmt, scratch):
    bundle = root / fmt
    oracle = json.loads((bundle / "expected.json").read_bytes())
    image = bundle / oracle["image"]
    debug = root / ("work-" + fmt) / oracle["debug"]["name"]
    assert hashlib.sha256(debug.read_bytes()).hexdigest() == oracle["debug"]["sha256"]
    calls = {c["kind"]: c for c in oracle["calls"]}
    types = {t["rva"]: t for t in oracle["site_types"] if t["status"] == "verified"}
    requests = {k: ("candidates-for-site", dict(site=rva(c["rva"]))) for k, c in calls.items()}
    requests.update(incoming=("callers-of", dict(name="direct_target")),
                    outgoing=("callees-of", dict(name="far_call")),
                    uses=("address-uses-of", dict(name="table_only")),
                    empty=("callers-of", dict(name="table_only")))

    def export(label, threads, shards):
        output = scratch / label
        proc = subprocess.run([exe, "export", "--output", output, "--image", image, "--debug", debug,
                               "--threads", str(threads), "--shards", str(shards)], timeout=120)
        assert proc.returncode in (0, 3)
        manifest = json.loads((output / "manifest.json").read_bytes())
        assert manifest["finished"] and manifest["complete"] == (proc.returncode == 0)
        assert not manifest["caller_evidence_complete"]
        assert manifest["inputs"][0]["debug_sha256"] == oracle["debug"]["sha256"]
        return output, manifest

    output, manifest = export("serial", 1, 1)
    with closing(sqlite3.connect((output / "index.sqlite").as_uri() + "?mode=ro", uri=True)) as db:
        assert db.execute("SELECT status FROM companion").fetchone() == ("matched",)
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
        for item in oracle["address_taken"]:
            assert db.execute("SELECT 1 FROM address_taken WHERE target=? AND site=?",
                              (rva(item["rva"]), rva(item["data_rva"]))).fetchone(), item
        for slot in oracle["virtual_slots"]:
            found = db.execute("""
                SELECT class_rva,body_id FROM vtable_slot WHERE address_point=? AND slot=?
                AND byte_offset=? AND final_target=?""",
                (rva(slot["table_rva"]), rva(slot["slot_rva"]), slot["slot_offset"],
                 rva(slot["target_rva"]))).fetchall()
            assert len(found) == 1 and all(found[0]), slot
            requests[slot["owner"]] = ("slots-of-class", dict(class_rva=found[0][0]))
            if fmt == "pe":
                requests[slot["target"]] = ("callers-of", dict(name=slot["target"]))
        for item in oracle["roots"]:
            if item["kind"] != "guard_cf":
                assert db.execute("SELECT 1 FROM root WHERE kind=? AND target=?",
                                  (item["kind"], rva(item["rva"]))).fetchone(), item
        guard = sorted(rva(row["rva"]) for row in oracle["roots"] if row["kind"] == "guard_cf")
        if guard:
            family = next(c for c in manifest["coverage"] if c["family"] == "guard_target")
            assert family["complete"] and family["emitted"] == len(guard)
            assert db.execute("SELECT present,declared_count FROM guard_table").fetchone() == (
                1, str(len(guard)))
            assert sorted(r[0] for r in db.execute("SELECT target FROM guard_target")) == guard
            assert not db.execute("SELECT 1 FROM root WHERE kind='guard_cf'").fetchone()
        line = db.execute("SELECT path,line FROM call_source WHERE site=? ORDER BY line_id",
                          (rva(calls["direct"]["rva"]),)).fetchone()
        assert line
        requests["source"] = ("candidates-for-site", dict(path=line[0], line=line[1]))

    rows, summaries = query(exe, output, requests)
    for kind, call in calls.items():
        assert len(rows[kind]) == 1, kind
        row = rows[kind][0]
        assert row["caller_body_id"] and row["site"] == rva(call["rva"])
        if call["slot_rva"] is not None:
            assert row["slot"] == rva(call["slot_rva"]), kind
        if kind in ("direct", "tail"):
            assert row["kind"] == kind and row["target"] == rva(call["target_rva"])
            assert row["target_body_id"] and {n["spelling"] for n in row["targets"]} >= {call["target"]}
        elif kind in ("import", "delay_import", "stub"):
            assert row["kind"] == ("import" if kind == "stub" else kind)
            assert row["import_name"] == call["target"] and row["import_id"]
            if kind == "stub":
                assert row["thunks"][0]["start"] == rva(call["stub_rva"])
        elif kind == "unresolved":
            assert row["resolution"] == "unresolved" and row["status"] == "unknown"
            assert row["target"] is None and not row["targets"]
        elif kind == "pointer":
            assert row["resolution"] == "candidates" and row["target"] is None
            assert {t["spelling"] for t in row["targets"]} == {"pointer_target"}
        elif kind == "virtual":
            assert row["displacement"] == call["slot_offset"] and row["target"] is None
            if call["rva"] in types:
                assert {t["body_id"] for t in row["targets"]} == {
                    s["body_id"] for slot in oracle["virtual_slots"] for s in rows[slot["owner"]]
                    if s["slot"] == rva(slot["slot_rva"])}
                assert len({t["body_id"] for t in row["targets"]}) == 2
                if fmt == "pe":
                    for slot in oracle["virtual_slots"]:
                        assert any(a["role"] == "target" and a["spelling"] == slot["target"]
                                   and a["entry"] == rva(slot["target_rva"])
                                   for a in row["entry_aliases"])
                        assert row["site"] in {r["site"] for r in rows[slot["target"]]}
        else:
            raise AssertionError(kind)
        if call["rva"] in types:
            witness = types[call["rva"]]
            assert len(row["site_types"]) == 1
            signature = row["site_types"][0]
            assert signature["pointer"] == (witness["shape"] == "pointer")
            assert signature["member"] == (witness["owner"] == "member")
            assert signature["parameter_count"] + signature["member"] == witness["count"]
            assert signature["return_type"] == "uint32_t"
            assert json.loads(signature["parameters"]) == ["uint32_t"]
            assert signature["convention"] == "__cdecl" and witness["calling_convention"] == 0
    assert {r["site"] for r in rows["incoming"]} >= {rva(calls[k]["rva"]) for k in ("direct", "tail")}
    for selector in ("outgoing", "source"):
        assert rva(calls["direct"]["rva"]) in {r["site"] for r in rows[selector]}
    assert rows["uses"] and not rows["empty"] and summaries["empty"]["status"] == "unknown"
    parallel, other = export("parallel", 8, 4)
    assert manifest["logical_digest"] == other["logical_digest"]
    assert query(exe, parallel, requests) == (rows, summaries)
    print(f"{fmt}: {len(calls)} sites, {len(types)} verified types, {len(guard)} Guard targets")


if __name__ == "__main__":
    cli, fixtures = (Path(arg).resolve() for arg in sys.argv[1:3])
    script = Path(__file__).resolve().parents[1] / "fixtures" / "call_facts" / "build.py"
    subprocess.run([sys.executable, "-B", script, "--verify", fixtures], check=True)
    for kind in ("pe", "elf"):
        if (fixtures / kind).is_dir():
            with tempfile.TemporaryDirectory() as tmp:
                check(cli, fixtures, kind, Path(tmp))
