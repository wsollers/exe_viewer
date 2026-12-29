"""Check a generated call-facts oracle against the native CLI. Never run the target."""

from collections import defaultdict
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import struct
import subprocess
import sys
import tempfile


def rva(value):
    return f"{value:016x}"


def query(exe, output, requests, *, paged=False):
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
            assert row["status"] != "error" and (paged or row["query_complete"]), row
            assert row["count"] == len(rows[key])
            summaries[key] = row
        else:
            assert row["type"] == "result" and row["evidence_id"]
            rows[key].append(row)
    assert summaries.keys() == requests.keys()
    return rows, summaries


def check_functions(exe, output, parallel, oracle):
    ranges = {r["name"]: r for r in oracle["function_ranges"]}
    calls = {c["kind"]: c for c in oracle["calls"]}
    requests = {name: ("lookup-function", dict(name=name)) for name in ranges}
    for key, name, direction, depth in (
            ("forward", "main", "callees", 4), ("backward", "direct_target", "callers", 4),
            ("recursive-loop", "recursive", "callees", 100), ("cycle", "mutual_a", "callees", 100),
            ("one-hop", "main", "callees", 1), ("empty", "table_only", "callees", 1)):
        requests[key] = ("walk-functions", dict(name=name, direction=direction, depth=depth))
    for kind, site in calls.items():
        requests["edge-" + kind] = ("walk-functions",
                                   dict(name=site["source"], direction="callees", depth=1))
    rows, summaries = query(exe, output, requests)
    assert query(exe, parallel, requests) == (rows, summaries)
    guard = {rva(r["rva"]) for r in oracle["roots"] if r["kind"] == "guard_cf"}
    flags = oracle["mitigations"]
    bodies = {}
    for name, expected in ranges.items():
        start = rva(expected["start_rva"])
        matches = [r for row in rows[name] for r in row["ranges"] if r["start"] == start]
        assert matches, name
        actual = {(r["end"], r["size"], r["file_start"], r["file_end"], r["section"])
                  for r in matches if r["image_id"] == "image-1" and r["evidence_id"]}
        assert (rva(expected["end_rva"]), rva(expected["length"]), rva(expected["start_file_offset"]),
                rva(expected["end_file_offset"]), expected["section"]) in actual, (name, actual)
        bodies[name] = next(r["body_id"] for r in matches if r["end"] == rva(expected["end_rva"]))
        for row in rows[name]:
            if not any(r["body_id"] == bodies[name] for r in row["ranges"]):
                continue
            assert any(g["body_id"] == bodies[name] for g in row["graph"])
            facts = [p for p in row["protections"] if p["body_id"] == bodies[name]]
            assert facts
            for p in facts:
                assert p["scope"] == "image" and p["runtime_enforcement"] == "unknown"
                if flags["status"] == "verified":
                    assert p["cfg_declared"] == ("set" if flags["guard_cf"] else "clear")
                    assert p["cfg_instrumented"] == ("set" if flags["guard_flags"] & 256 else "clear")
                    assert p["guard_flags"] == flags["guard_flags"] and p["guard_evidence_id"]
                    assert p["guard_membership"] == ("recorded" if start in guard else "not_listed")
                    assert bool(p["entry_evidence_id"]) == (start in guard)
                    if flags["cet_compat"] is not None:
                        assert p["cet_compat"] == ("set" if flags["cet_compat"] else "clear")
                    assert p["shstk"] == p["ibt"] == "not_applicable"
                else:
                    assert p["cfg_declared"] == p["guard_membership"] == "not_applicable"
    for witness in oracle["function_parameters"]:
        if witness["status"] == "verified":
            signatures = [s for row in rows[witness["name"]] for s in row["signatures"]]
            assert any(s["parameters"] == ["uint32_t"] and s["parameter_names"] == ["x"]
                       and s["return_type"] == "uint32_t" and s["parameter_count"] == 1
                       and s["convention"] == "__cdecl" and not s["member"] and not s["variadic"]
                       for s in signatures), witness
    if oracle["format"] == "pe":
        assert any(s["parameters"] == [] and s["parameter_count"] == 0
                   for row in rows["main"] for s in row["signatures"])
        assert any(c["name"] == "direct_target" and "site" not in c
                   for row in rows["far_call"] for c in row["compiler_callees"])
        assert any(not row["signatures"] and i["end"] is None
                   for row in rows["far_call"] for i in row["instances"] if i["kind"] == "public")
    for edge in oracle["graph_edges"]:
        source, target = edge["source"], edge["target"]
        for key in (["forward", "backward"] if target in ("direct_target", "far_call", "repeated")
                    else ["forward"]):
            hits = [r for r in rows[key] if r["site"] == rva(edge["rva"])]
            assert len(hits) == 1, (key, edge)
            hit = hits[0]
            assert hit["source_body_id"] == bodies[source] and hit["target_body_id"] == bodies[target]
            assert hit["confidence"] == "definite"
            assert hit["file_offset"] == rva(ranges[source]["start_file_offset"] +
                                             edge["rva"] - edge["source_rva"])
            assert hit["source_location"]["rva"] == hit["site"]
            assert hit["source_location"]["file_offset"] == hit["file_offset"]
            assert hit["image_relation"] == "same_image"
            dest = hit["destination_location"]
            assert dest["rva"] == rva(ranges[target]["start_rva"])
            assert dest["file_offset"] == rva(ranges[target]["start_file_offset"])
            assert dest["section"] == ranges[target]["section"]
            assert dest["image_id"] == hit["image_id"] == "image-1"
            assert dest["module"] == oracle["image"]
            if oracle["format"] == "pe":
                assert hit["source_location"]["image_kind"] == dest["image_kind"] == "pe_exe"
            if key == "forward":
                assert hit["depth"] == {"main": 1, "mutual_b": 3}.get(source, 2), edge
            else:
                assert hit["depth"] == (1 if target == "direct_target" else 2), edge
    assert summaries["one-hop"]["depth_limit_reached"]
    assert not rows["empty"] and summaries["empty"]["status"] == "unknown"
    for key, count in (("recursive-loop", 1), ("cycle", 2)):
        assert len(rows[key]) == count and not summaries[key]["depth_limit_reached"]
    for kind, expected in calls.items():
        edges = [r for r in rows["edge-" + kind] if r["site"] == rva(expected["rva"])]
        assert edges, kind
        for edge in edges:
            assert edge["raw_dispatch"] == edge["transfer_kind"]
            assert edge["caller_code_provenance"]["category"] == "unknown"
            assert edge["callee_code_provenance"]["category"] == "unknown"
            for dest in edge["destinations"]:
                assert dest["body_id"] == edge["target_body_id"]
                assert dest["destination_location"] == edge["destination_location"]
                assert dest["code_provenance"] == edge["callee_code_provenance"]
        if kind == "unresolved":
            assert edges[0]["confidence"] == "unknown" and not edges[0]["target_body_id"]
            assert edges[0]["image_relation"] == "unknown" and not edges[0]["destinations"]
            assert edges[0]["destination_location"] is None
        elif kind == "pointer":
            assert {e["target_body_id"] for e in edges} == {bodies["pointer_target"]}
            assert all(e["confidence"] == "candidate" for e in edges)
            assert all(e["dispatch_kind"] == "pointer" for e in edges)
        elif kind == "virtual" and flags["status"] == "verified":
            assert {e["target_body_id"] for e in edges} == {bodies[s["target"]]
                                                          for s in oracle["virtual_slots"]}
            assert all(e["confidence"] == "candidate" for e in edges)
            assert all(e["dispatch_kind"] == "virtual" for e in edges)
        elif kind == "tail":
            assert edges[0]["kind"] == "tail" and edges[0]["confidence"] == "candidate"
            assert edges[0]["tail_candidate"] and edges[0]["dispatch_kind"] == "direct"
        elif kind in ("stub", "import", "delay_import"):
            assert edges[0]["import_name"] == expected["target"] and edges[0]["import_id"]
            assert edges[0]["flow_status"] == "external" and edges[0]["external_boundary"]
            assert not edges[0]["runtime_choice"]
            if oracle["format"] == "pe":
                edge = edges[0]
                assert edge["dispatch_kind"] == ("delay_import" if kind == "delay_import" else "import")
                request = edge["requested_import"]
                assert request["binding"] == "unbound" and request["name"] == expected["target"]
                assert request["code_provenance"]["category"] == "unknown"
                assert request["iat_location"] == edge["slot_location"]
                assert edge["slot_location"]["rva"] == rva(expected["slot_rva"])
                assert edge["destination_location"] is None and edge["image_relation"] == "unknown"
                if kind == "stub":
                    assert edge["via_thunk"] and edge["raw_dispatch"] == "direct_call"
                    assert edge["thunk_location"] == edge["raw_target_location"]
                    assert edge["thunk_location"]["rva"] == rva(expected["stub_rva"])
    selector = dict(body_id=bodies["mutual_a"], direction="callees", depth=100, limit=1)
    first, end = query(exe, output, {"cycle": ("walk-functions", selector)}, paged=True)
    selector["continuation"] = end["cycle"]["continuation"]
    last, _ = query(exe, output, {"cycle": ("walk-functions", selector)})
    assert first["cycle"] + last["cycle"] == rows["cycle"]
    with closing(sqlite3.connect((output / "index.sqlite").as_uri() + "?mode=ro", uri=True)) as db:
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
        assert not db.execute("SELECT 1 FROM transfer WHERE mnemonic IN ('int3','nop','ret')").fetchone()
        assert not db.execute("""SELECT 1 FROM address_use u WHERE kind IN ('lea','mov_immediate') AND NOT EXISTS(
            SELECT 1 FROM body_entry b WHERE b.entry=u.target UNION ALL SELECT 1 FROM thunk t WHERE t.start=u.target
            )""").fetchone()
        for table in ("line_span", "call_line", "line_instance", "relocation"):
            assert not db.execute(f"SELECT 1 FROM {table}").fetchone()
        recorded = {(r["kind"], rva(r["rva"])) for r in oracle["roots"] if r["kind"] != "guard_cf"}
        assert recorded <= set(db.execute("SELECT kind,target FROM root"))


def check_receiver_proof(exe, image, debug, site, scratch):
    record = dict(id="image-1", path=str(image), debug=str(debug),
                  sha256=hashlib.sha256(image.read_bytes()).hexdigest(),
                  debug_sha256=hashlib.sha256(debug.read_bytes()).hexdigest())
    inventory = scratch / "inventory.json"

    def publish(label, images):
        inventory.write_text(json.dumps(dict(id="build", revision="one", variant="pe", images=images)))
        output = scratch / label
        assert subprocess.call([exe, "export", "--manifest", inventory, "--output", output],
                               timeout=120) in (0, 3)
        results, _ = query(exe, output, {"virtual": ("call-targets", dict(site=site))})
        row, = results["virtual"]
        return output, row

    output, row = publish("receiver", [record])
    assert row["status"] == "closed" and row["proof_kind"] == "receiver_tables", row
    assert {"build_complete", "types_respected", "msvc_x64_relocatable_rtti"} <= set(row["assumptions"])
    context, = row["contexts"]
    assert context["status"] == "closed" and context["assumptions"] == row["assumptions"]
    assert len({d["body_id"] for d in row["context_destinations"]}) == 2
    with closing(sqlite3.connect((output / "index.sqlite").as_uri() + "?mode=ro", uri=True)) as db:
        assert db.execute("""SELECT p.table_count,d.class_unique_name=f.first_pointee_unique_name
            FROM receiver_proof p JOIN debug_signature d ON d.evidence_id=p.type_evidence_id
            JOIN function_type f ON f.evidence_id=p.parameter_id WHERE p.site=?""", (site,)).fetchall() == [(2, 1)]
        with closing(sqlite3.connect(":memory:")) as damaged:
            db.backup(damaged)
            damaged.execute("DELETE FROM relocation WHERE locator_candidate=1")
            assert damaged.execute("SELECT reason FROM receiver_inventory").fetchall() == [
                ("unmatched_receiver_header",)]

    _, partial = publish("missing-image", [record, dict(id="absent", path="missing.dll")])
    assert partial["status"] == "open" and partial["reason"] and not partial["proof_kind"]
    assert partial["flow_status"] == "inferred" and partial["runtime_choice"]
    assert partial["choices"] == [dict(choice_basis="receiver_slot", unknown_arms=None)]
    assert len({v["body_id"] for v in partial["receiver_paths"]}) == 2
    assert all(c["status"] == "open" and c["reason"] for c in partial["contexts"])
    assert len({d["body_id"] for d in partial["context_destinations"]}) == 2

    # Identical type names and RVAs in different images are not interchangeable
    # site evidence. Each caller must retain the alternatives from both images.
    paired, _ = publish("paired", [record, dict(record, id="image-2")])
    with closing(sqlite3.connect((paired / "index.sqlite").as_uri() + "?mode=ro", uri=True)) as db:
        paths = db.execute("""
            SELECT v.image_id,v.target_image_id,count(DISTINCT v.body_id)
            FROM virtual_target v JOIN debug_signature d ON d.evidence_id=v.type_evidence_id
            JOIN body b ON b.id=v.body_id
            WHERE v.site=? AND d.image_id=v.image_id AND b.image_id=v.target_image_id
            GROUP BY v.image_id,v.target_image_id""", (site,)).fetchall()
        assert set(paths) == {(a, b, 2) for a in ("image-1", "image-2")
                              for b in ("image-1", "image-2")}, paths
        assert db.execute("""
            SELECT count(DISTINCT set_id) FROM virtual_source WHERE site=? AND shared=1
        """, (site,)).fetchone() == (2,)
        check_candidate_counts(db, paired)


def check_candidate_counts(db, output):
    counts = json.loads((output / "manifest.json").read_bytes())["counts"]
    for name in ("virtual_target", "call_candidate"):
        assert db.execute(f"SELECT count(*) FROM {name}").fetchone() == (counts[name],)
    expected = db.execute("""
        WITH sites AS (
            SELECT DISTINCT body_id,image_id,site FROM call_destination
        )
        SELECT body_id,count(*),sum((SELECT count(*) FROM transfer_body t
            WHERE t.image_id=s.image_id AND t.site=s.site AND t.role='caller')<>1)
        FROM sites s GROUP BY body_id ORDER BY body_id""").fetchall()
    assert db.execute("SELECT * FROM caller_totals ORDER BY body_id").fetchall() == expected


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
                    empty=("callers-of", dict(name="table_only")),
                    answer=("call-targets", dict(site=rva(calls["direct"]["rva"]))),
                    unresolved_answer=("call-targets", dict(site=rva(calls["unresolved"]["rva"]))),
                    entry=("roots", dict(kind="entry")),
                    state=("function-state", dict(name="direct_target")),
                    census=("no-other-callers", dict(name="table_only")))
    if fmt == "pe":
        requests["writes"] = ("pointer-writes", dict(site=rva(calls["pointer"]["rva"])))

    def export(label, threads, shards, *options):
        output = scratch / label
        proc = subprocess.run([exe, "export", "--output", output, "--image", image, "--debug", debug,
                               "--threads", str(threads), "--shards", str(shards), *options], timeout=120)
        assert proc.returncode in (0, 3)
        manifest = json.loads((output / "manifest.json").read_bytes())
        assert manifest["finished"] and manifest["complete"] == (proc.returncode == 0)
        assert not manifest["caller_evidence_complete"]
        assert manifest["inputs"][0]["debug_sha256"] == oracle["debug"]["sha256"]
        return output, manifest

    output, manifest = export("serial", 1, 1)
    with closing(sqlite3.connect((output / "index.sqlite").as_uri() + "?mode=ro", uri=True)) as db:
        check_candidate_counts(db, output)
        assert db.execute("SELECT status FROM companion").fetchone() == ("matched",)
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
        assert not db.execute("""
            SELECT 1 FROM call_site c LEFT JOIN call_answer a USING(image_id,site)
            LEFT JOIN call_destination t USING(image_id,site) GROUP BY c.image_id,c.site
            HAVING a.status IS NULL OR (a.status='open')<>(a.reason IS NOT NULL)
            OR (a.status='exact' AND count(DISTINCT t.body_id)<>1)
            OR (a.status='closed' AND (a.assumptions='[]' OR count(t.body_id)=0))""").fetchone()
        with closing(sqlite3.connect(":memory:")) as future:
            db.backup(future)
            site = rva(calls["direct"]["rva"])
            future.execute("UPDATE call_site SET target_proof='future_proof' WHERE site=?", (site,))
            for view in ("call_answer", "context_answer"):
                answers = future.execute(f"""SELECT DISTINCT status,reason,proof_kind,assumptions
                    FROM {view} WHERE site=?""", (site,)).fetchall()
                assert answers == [("open", "unsupported_target_proof", None, "[]")], answers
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
    answer, = rows["answer"]
    assert answer["status"] == "exact" and answer["reason"] is None
    assert answer["flow_status"] == "exact" and not answer["runtime_choice"]
    assert answer["proof_kind"] == "direct_operand" and answer["assumptions"] == []
    assert answer["contexts"] and all(c["status"] == "exact" for c in answer["contexts"])
    assert {d["body_id"] for d in answer["context_destinations"]} == {answer["target_body_id"]}
    assert rows["entry"] and all(r["kind"] == "entry" for r in rows["entry"])
    assert any(r["state"] == "body" and r["body_id"] == answer["target_body_id"]
               for r in rows["state"])
    unresolved, = rows["unresolved_answer"]
    assert unresolved["status"] == "open" and unresolved["reason"] and not unresolved["targets"]
    assert unresolved["flow_status"] == "unresolved" and not unresolved["runtime_choice"]
    census, = rows["census"]
    assert not census["reference_count"] and not census["unknown_owner_count"]
    assert not census["no_other_callers"] and census["reason"] and census["status"] == "unknown"
    assert not any(g["family"] == "vtable" for g in summaries["state"]["gaps"])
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
            assert row["flow_status"] == "external" and row["external_boundary"]
            if kind == "stub":
                assert row["thunks"][0]["start"] == rva(call["stub_rva"])
        elif kind == "unresolved":
            assert row["resolution"] == "unresolved" and row["status"] == "unknown"
            assert row["target"] is None and not row["targets"]
        elif kind == "pointer":
            assert row["resolution"] == "candidates" and row["target"] is None
            assert row["flow_status"] == "inferred" and not row["runtime_choice"]
            assert {t["spelling"] for t in row["targets"]} == {"pointer_target"}
            if fmt == "pe":
                assert len(row["pointer_sources"]) == 1
                source = row["pointer_sources"][0]
                assert source["kind"] == "global" and source["base"] == row["slot"]
                assert rows["writes"] and all(
                    w["data_slot"] == row["slot"] and w["evidence_id"] == source["evidence_id"]
                    and w["body_id"] == row["targets"][0]["body_id"]
                    and w["reason"] == "other_writes_not_excluded" for w in rows["writes"])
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
    assert manifest["mode"] == "audit"
    functions, graph = export("functions", 1, 1, "--mode", "functions")
    workers, multi = export("workers", 8, 4, "--mode", "functions")
    assert graph["mode"] == "functions" and graph["function_graph_version"] == 1
    assert graph["plan"] != manifest["plan"] and "lines" not in graph["families"]
    relations = next(c for c in graph["coverage"] if c["family"] == "compiler_relation")
    assert relations["emitted"] == graph["counts"]["compiler_relation"] and not relations["complete"]
    assert graph["logical_digest"] == multi["logical_digest"] and graph["counts"] == multi["counts"]
    assert graph["coverage"] == multi["coverage"] and graph["counts"]["transfer"] < manifest["counts"]["transfer"]
    check_functions(exe, functions, workers, oracle)
    if fmt == "pe":
        check_receiver_proof(exe, image, debug, rva(calls["virtual"]["rva"]), scratch)
        # Test the image alone; never attach symbols to an edited copy.
        data = bytearray(image.read_bytes())
        optional = struct.unpack_from("<I", data, 60)[0] + 24
        for index in (6, 10):  # debug and load config
            struct.pack_into("<II", data, optional + 112 + index * 8, 0, 0)
        bare = scratch / "bare.exe"
        bare.write_bytes(data)
        missing = scratch / "bare"
        result = subprocess.run([exe, "export", "--output", missing, "--mode", "functions",
                                 "--image", bare], timeout=90)
        assert result.returncode == 3
        with closing(sqlite3.connect((missing / "index.sqlite").as_uri() + "?mode=ro", uri=True)) as db:
            assert db.execute("""SELECT DISTINCT cfg_declared,cfg_instrumented,guard_table_present,
                              guard_membership,cet_compat,runtime_enforcement FROM function_protection
                              """).fetchall() == [("set", "unknown", "absent", "not_applicable", "unknown", "unknown")]
    print(f"{fmt}: {len(calls)} sites, {len(types)} verified types, {len(guard)} Guard targets")


if __name__ == "__main__":
    cli, fixtures = (Path(arg).resolve() for arg in sys.argv[1:3])
    script = Path(__file__).resolve().parents[1] / "fixtures" / "call_facts" / "build.py"
    subprocess.run([sys.executable, "-B", script, "--verify", fixtures], check=True)
    for kind in ("pe", "elf"):
        if (fixtures / kind).is_dir():
            with tempfile.TemporaryDirectory() as tmp:
                check(cli, fixtures, kind, Path(tmp))
