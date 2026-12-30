# SPDX-License-Identifier: BSD-2-Clause
"""Check lazy CodeView, image and receiver evidence against the independent MSVC/DIA witness."""

from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import struct
import subprocess
import sys
import tempfile

from index_control_flow import check_control_flow
from index_loader import check_loader
from index_missing_targets import check_missing
from index_pointer_paths import check_evidence, check_forwarding, check_limits, check_stored, check_walk_limits
from index_providers import check_providers
from index_receiver_limits import check_receiver_limits
from index_receiver_places import check_receiver_places
from index_source_identity import check_source_identity
from index_spills import check_saved_targets, check_spills


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def rva(x):
    return f"{x:016x}"


def site_query(exe, output, scope, question, **selectors):
    request = dict(request="site", question=question, scope=scope, **selectors)
    raw = subprocess.check_output([exe, "query", "--output", output],
                                  input=json.dumps(request).encode() + b"\n", timeout=30)
    row, summary = map(json.loads, raw.splitlines())
    assert summary["count"] == 1 and summary["status"] != "error"
    return row, summary


def check_linked_calls(exe, work):
    (work / "provider.cpp").write_text("""
extern "C" __declspec(dllexport) int invoke(int (*f)(int), int i) { return f(i) + 1; }
extern "C" __declspec(dllexport) int late(int i) { return i + 2; }
extern "C" __declspec(noinline) int early(int i) { return i - 1; }
using Fn = int (*)(int);
Fn const fixed[] = {late, early};
Fn mutable_table[] = {late, early};
Fn const incomplete[] = {late, nullptr};
Fn const repeated[] = {early, early};
extern "C" __declspec(dllexport) int fixed_call(unsigned i) { return fixed[i & 1](i); }
extern "C" __declspec(dllexport) int mutable_call(unsigned i) { return mutable_table[i & 1](i); }
extern "C" __declspec(dllexport) int partial_call(unsigned i) { return incomplete[i & 1](i); }
extern "C" __declspec(dllexport) int repeated_call(unsigned i) { return repeated[i & 1](i); }
""", encoding="ascii")
    (work / "client.cpp").write_text("""
using Fn = int (*)(int);
extern "C" __declspec(dllimport) int invoke(Fn, int);
extern "C" __declspec(dllimport) void* GetModuleHandleA(const char*);
extern "C" __declspec(dllimport) Fn GetProcAddress(void*, const char*);
extern "C" __declspec(noinline) int picked(int i) { return i + PICK; }
extern "C" int main() {
    int a = invoke(picked, 1);
    Fn b = GetProcAddress(GetModuleHandleA("PROVIDER.dll"), "late");
    return b(a) + 4;
}
""", encoding="ascii")
    build = ["cl", "/nologo", "/Od", "/Z7", "/GS-", "/Zl"]
    link = ["/link", "/debug:full", "/incremental:no", "/nodefaultlib", "/opt:noicf"]
    subprocess.run([*build, "/Feprovider.dll", "provider.cpp", *link, "/dll", "/noentry"],
                   cwd=work, check=True, timeout=60)
    def client(name, value):
        subprocess.run([*build, f"/Fe{name}.exe", f"/DPICK={value}", "client.cpp",
                        "provider.lib", "kernel32.lib", *link, "/entry:main", "/subsystem:console"],
                       cwd=work, check=True, timeout=60)

    client("client", 3)
    images = [dict(id=p.stem, path=p.name, debug=p.with_suffix(".pdb").name, sha256=digest(p),
                   debug_sha256=digest(p.with_suffix(".pdb")))
              for p in (work / "client.exe", work / "provider.dll")]
    images[0]["code_owner"] = "application"
    images[1]["code_owners"] = [dict(selector="object", pattern="PROVIDER.obj", owner="third_party")]
    manifest = work / "linked.json"

    def export(label):
        manifest.write_text(json.dumps(dict(id="test", variant="linked", revision="one", images=images)))
        output = work / label
        assert subprocess.call([exe, "export", "--manifest", manifest, "--output", output],
                               timeout=60) in (0, 3)
        return output

    output = export("linked")
    with closing(sqlite3.connect((output / "index.sqlite").as_uri() + "?mode=ro", uri=True)) as db:
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
        assert db.execute("""SELECT c.image_id,b.image_id,c.kind,n.spelling
            FROM call_candidate c JOIN body b ON b.id=c.body_id JOIN instance i ON i.body_id=b.id
            JOIN name n ON n.definition_id=i.definition_id
            WHERE n.kind='original' AND c.image_id<>b.image_id ORDER BY c.kind""").fetchall() == [
                ("provider", "client", "callback", "picked"),
                ("client", "provider", "dynamic_lookup", "late"),
                ("client", "provider", "import", "invoke")]
        assert db.execute("""SELECT a.image_id,a.callee_image_id,a.position,a.basis,f.escape_status
            FROM callback_argument a JOIN call_argument f ON f.evidence_id=a.argument_id""").fetchall() == [
                ("client", "provider", 0, "parameter_call", "unknown")]
        assert db.execute("""SELECT registration_image_id,image_id,position,basis
            FROM callback_invocation WHERE registration_image_id<>image_id""").fetchall() == [
                ("client", "provider", 0, "parameter_call")]
        site, registration = db.execute("""SELECT site,registration_site FROM callback_invocation
            WHERE registration_image_id<>image_id""").fetchone()
        invoked, _ = site_query(exe, output, "provider", "callback-invocations", site=site)
        registered, _ = site_query(exe, output, "client", "callback-invocations",
                                   registration_site=registration)
        assert invoked["confidence"] == "candidate"
        assert invoked["source_id"] == registered["source_id"] and invoked["argument_id"] == registered["argument_id"]
        assert (registered["image_id"], registered["site"]) == ("provider", site)
        args, _ = site_query(exe, output, "client", "call-targets", site=registration)
        assert args["flow_status"] == "exact" and args["external_boundary"] and not args["runtime_choice"]
        assert args["caller_code_provenance"]["category"] == "application"
        assert args["callee_code_provenance"]["category"] == "third_party"
        assert args["callee_code_provenance"]["basis"] == "manifest_object"
        assert args["dispatch_kind"] == "import" and args["image_relation"] == "cross_image"
        assert args["source_location"]["image_kind"] == "pe_exe"
        assert args["source_location"]["rva"] == registration
        request = args["requested_import"]
        assert request["module"].lower() == "provider.dll" and request["binding"] == "bound"
        assert request["name"] == "invoke" and request["ordinal"] is None
        assert request["iat_location"]["image_id"] == "client"
        dest, = args["destinations"]
        body = dest["destination_location"]
        assert body["image_kind"] == "pe_dll" and body["module"] == "provider.dll"
        assert body["rva"] == db.execute("SELECT target FROM import_binding").fetchone()[0]
        assert body == dest["export_location"] and body["section"] == ".text" and body["file_offset"]
        assert all(t["code_provenance"] == dest["code_provenance"] for t in args["targets"])
        assert registered["source_location"]["image_id"] == "provider"
        assert registered["caller_code_provenance"] == dest["code_provenance"]
        assert registered["destination_location"]["image_id"] == "client"
        assert registered["dispatch_kind"] == "pointer" and registered["requested_import"] is None
        assert registered["destinations"][0]["evidence_id"] == registered["origin_id"]
        assert registered["callee_code_provenance"]["category"] == "application"
        # A known DLL request does not supply a provider or a physical destination.
        win_site, = db.execute("SELECT site FROM call WHERE import_name='GetModuleHandleA'").fetchone()
        win, _ = site_query(exe, output, "client", "call-targets", site=win_site)
        hint = win["requested_import"]["code_provenance"]
        assert hint["category"] == "windows_os" and hint["certainty"] == "hint"
        assert win["requested_import"]["binding"] == "unbound" and not win["destinations"]
        assert win["destination_location"] is None and win["callee_code_provenance"]["category"] == "unknown"
        lookup, = db.execute("SELECT site FROM dynamic_binding").fetchone()
        dynamic, _ = site_query(exe, output, "client", "candidates-for-site", site=lookup)
        assert dynamic["dispatch_kind"] == "dynamic_lookup" and dynamic["requested_import"] is None
        assert dynamic["destination_location"]["image_id"] == "provider"
        assert any(a["argument_id"] == invoked["argument_id"] and a["effect"] == "unknown"
                   for a in args["argument_escapes"])
        assert db.execute("""SELECT m.name,d.name FROM dynamic_binding b
            JOIN dynamic_lookup d ON d.image_id=b.image_id AND d.site=b.lookup_site
            JOIN dynamic_lookup m ON m.image_id=b.image_id AND m.site=b.module_site""").fetchall() == [
                ("PROVIDER.dll", "late")]
        assert db.execute("""SELECT t.kind,a.status,a.reason,a.proof_kind
            FROM call_answer a JOIN call_destination t USING(image_id,site)
            WHERE a.image_id<>t.target_image_id ORDER BY t.kind""").fetchall() == [
                ("callback", "open", "parameter_inputs_incomplete", None),
                ("dynamic_lookup", "closed", None, "constant_lookup"),
                ("import", "exact", None, "import_binding")]
        assert db.execute("""SELECT c.reference_count,c.unknown_owner_count,c.no_other_callers
            FROM caller_census c JOIN instance i USING(body_id) JOIN name n USING(definition_id)
            WHERE n.kind='original' AND n.spelling='picked'""").fetchall() == [(1, 0, 0)]
        tables = db.execute("""SELECT n.spelling,a.status,a.proof_kind,x.cell_count,x.reason,
                                     count(DISTINCT t.body_id)
            FROM pointer_extent x JOIN pointer_source p ON p.evidence_id=x.source_id
            JOIN call_answer a ON a.image_id=p.image_id AND a.site=p.site
            JOIN body_entry b ON b.image_id=p.image_id AND b.entry=p.entry
            JOIN instance i ON i.body_id=b.body_id JOIN name n USING(definition_id)
            LEFT JOIN pointer_target t ON t.source_id=x.source_id
            WHERE n.kind='original' AND p.image_id='provider' GROUP BY n.spelling ORDER BY 1""").fetchall()
        assert tables == [("fixed_call", "closed", "readonly_table", 2, None, 2),
                          ("mutable_call", "open", None, 2, "readonly_extent_not_verified", 2),
                          ("partial_call", "open", None, 2, None, 1),
                          ("repeated_call", "closed", "readonly_table", 2, None, 1)], tables
        for site, count in db.execute("""SELECT p.site,count(DISTINCT u.site)
                FROM pointer_source p JOIN pointer_target t ON p.evidence_id=t.source_id
                JOIN address_use u ON u.evidence_id=t.origin_id WHERE p.kind='table' GROUP BY p.site"""):
            table, _ = site_query(exe, output, "provider", "call-targets", site=site)
            assert table["flow_status"] == "inferred"
            assert len({p["data_slot"] for p in table["pointer_paths"]}) == count
            if count == 2 and len({p["body_id"] for p in table["pointer_paths"]}) == 1:
                # Two cells with the same body still have distinct physical witnesses.
                assert not table["runtime_choice"] and table["choices"] == []
                first, page = site_query(exe, output, "provider", "pointer-writes", site=site, limit=1)
                last, _ = site_query(exe, output, "provider", "pointer-writes", site=site, limit=1,
                                     continuation=page["continuation"])
                assert first["data_slot"] != last["data_slot"]
                for path in (first, last):
                    dest, = path["destinations"]
                    assert dest["slot_location"]["rva"] == path["data_slot"]
                    assert dest["evidence_id"] == path["origin_id"]
            else:
                assert table["runtime_choice"]
                assert table["choices"] == [dict(choice_basis="indexed_table", unknown_arms=2-count)]
        # Model a second logical owner of the lookup instruction without changing
        # the executable, fixture, publication, or physical answer.
        with closing(sqlite3.connect(":memory:")) as folded:
            db.backup(folded)
            folded.execute("""INSERT INTO instance
                SELECT i.id||':other',i.definition_id,i.body_id,i.start,i.end,i.kind,i.parent_id,
                       i.attribution,i.evidence_id,i.inline_copy_id
                FROM instance i JOIN name n USING(definition_id)
                WHERE n.spelling='main' AND n.kind='original' AND i.kind='standalone'""")
            assert folded.execute("""SELECT c.status,c.reason,c.proof_kind,count(t.body_id)
                FROM context_answer c JOIN call_answer a USING(image_id,site)
                LEFT JOIN context_destination t USING(image_id,site,context_id)
                WHERE a.proof_kind='constant_lookup' GROUP BY c.context_id""").fetchall() == [
                    ("open", "ambiguous_context_destination", None, 0)] * 2
    request = dict(request="incoming", question="callers-of", scope="client", name="picked")
    result = subprocess.check_output([exe, "query", "--output", output],
                                     input=json.dumps(request).encode() + b"\n", timeout=30)
    row, summary = map(json.loads, result.splitlines())
    assert summary["count"] == 1 and row["image_id"] == "provider"
    assert {t["target_image_id"] for t in row["targets"]} == {"client"}
    assert row["source_location"] == registered["source_location"]
    assert row["destination_location"] == registered["destination_location"]
    assert not row["runtime_choice"]

    # Different clients can have identical registration and callback RVAs.
    client("other", 4)
    images.append(dict(id="other", path="other.exe", debug="other.pdb",
                       sha256=digest(work / "other.exe"), debug_sha256=digest(work / "other.pdb")))
    linked = export("two-clients")
    images.pop()
    called, _ = site_query(exe, linked, "provider", "call-targets", site=invoked["site"])
    assert called["status"] == "open" and called["flow_status"] == "inferred"
    assert called["choices"] == [dict(choice_basis="caller_input", unknown_arms=None)]
    paths = called["pointer_paths"]
    assert called["callee_code_provenance"]["certainty"] == "conflicting"
    assert called["destination_location"] is None
    assert {(d["destination_location"]["image_id"], d["code_provenance"]["category"])
            for d in called["destinations"]} == {("client", "application"), ("other", "unknown")}
    assert {p["argument_image_id"] for p in paths} == {"client", "other"}
    assert len({(p["argument_site"], p["target"]) for p in paths}) == 1

    images[1]["sha256"] = "0" * 64
    rejected = export("wrong-provider")
    unbound, _ = site_query(exe, rejected, "client", "call-targets", site=registration)
    assert unbound["requested_import"]["binding"] == "unbound"
    assert unbound["destination_location"] is None and unbound["image_relation"] == "unknown"
    with closing(sqlite3.connect((rejected / "index.sqlite").as_uri() + "?mode=ro", uri=True)) as db:
        assert not db.execute("SELECT 1 FROM import_binding").fetchone()
        assert not db.execute("SELECT 1 FROM dynamic_binding").fetchone()
        assert not db.execute("SELECT 1 FROM callback_argument").fetchone()
        assert not db.execute("""SELECT 1 FROM call_answer a JOIN call_site c USING(image_id,site)
            WHERE c.import_id IS NOT NULL AND (a.status<>'open' OR a.reason IS NULL)""").fetchone()


def check_return_gaps(exe, work, names):
    # Re-merge copies of the synthetic shard with the same row inventory.
    # Model both a lone untyped identity and folded owners with incomplete
    # signatures. The second identity in the chain stays fully typed.
    original = work / "pointers-1" / "shard-0.sqlite"
    receipt = json.loads(original.with_suffix(".sqlite.json").read_bytes())
    for case in ("untyped", "missing-owner-type", "empty-owner-type", "conflicting-owner-type"):
        output = work / case
        output.mkdir()
        shard = output / original.name
        shard.write_bytes(original.read_bytes())
        with closing(sqlite3.connect(shard)) as db:
            owner, = db.execute("""SELECT id FROM instance WHERE kind='standalone' AND start=?""",
                                (names["identity" if case == "untyped" else "unused"],)).fetchone()
            if case != "untyped":
                db.execute("""UPDATE instance SET (body_id,start,end)=(SELECT body_id,start,end
                    FROM instance WHERE kind='standalone' AND start=?) WHERE id=?""", (names["identity"], owner))
            if case == "missing-owner-type":
                db.execute("UPDATE debug_signature SET instance_id=NULL WHERE instance_id=?", (owner,))
            else:
                result = {"untyped": None, "empty-owner-type": "", "conflicting-owner-type": "void*"}[case]
                db.execute("UPDATE debug_signature SET return_type=? WHERE instance_id=?", (result, owner))
            db.commit()
        shard.with_suffix(".sqlite.json").write_text(json.dumps(dict(receipt, sha256=digest(shard))))
        assert subprocess.call([exe, "merge", "--mode", "functions", "--image", work / "pointers.exe",
                                "--debug", work / "pointers.pdb", "--output", output, "--shards", "1"],
                               timeout=60) in (0, 3)
        with closing(sqlite3.connect((output / "index.sqlite").as_uri() + "?mode=ro", uri=True)) as db:
            assert db.execute("SELECT pointer_result FROM pointer_return WHERE entry=?",
                              (names["identity"],)).fetchall() == [(None,)], case
            assert db.execute("""SELECT DISTINCT e.kind FROM pointer_flow e
                JOIN pointer_return r ON r.evidence_id=e.witness_id WHERE r.entry=?""",
                              (names["identity"],)).fetchall() == [("untyped_result",)], case
            statuses = db.execute("""SELECT DISTINCT callee,escape_status FROM call_argument
                WHERE callee IN (?,?)""", (names["identity"], names["store_result"])).fetchall()
            assert set(statuses) == {(names["identity"], "unknown"), (names["store_result"], "unknown")}, case
            assert db.execute("""SELECT t.target,x.status FROM pointer_target t
                JOIN pointer_fact p ON p.evidence_id=t.source_id JOIN call_answer x ON x.image_id=t.image_id
                AND x.site=t.site WHERE p.entry=?""", (names["first_result"],)).fetchall() == [
                    (names["first_cb"], "open")], case


def check_pointer_flow(exe, work):
    # Keep copies and two mutually recursive forwarding sites visible. The
    # image is only indexed, never run. Distinct callers share one identity().
    (work / "pointers.cpp").write_text("""
using Fn = int (*)();
Fn saved;
Fn volatile local_slot;
struct Box { int pad; Fn callback; };
extern "C" {
int first_cb() { return 1; }
int second_cb() { return 2; }
void five(int, int, int, int, int) {}
void variadic(int, ...) {}
int after_zero() { Fn f = first_cb; second_cb(); return f(); }
int after_five() { Fn f = first_cb; five(0, 1, 2, 3, 4); return f(); }
int after_variadic() { Fn f = first_cb; variadic(0); return f(); }
Fn identity(Fn f) { return f; }
Fn typed_identity(Fn f) { return f; }
Fn held;
void remember(Fn f) { held = f; }
void store_result(int, Fn f) { remember(typed_identity(identity(f))); }
void register_store() { store_result(0, first_cb); }
int first_result() { return identity(first_cb)(); }
int second_result() { return identity(second_cb)(); }
int invoke(int, Fn f) { return f(); }
int relay(Fn f) { return invoke(0, f); }
int via_result() { return relay(identity(second_cb)); }
int through_identity(int, Fn f) { return identity(f)(); }
int register_identity() { return through_identity(0, first_cb); }
void install(int, Fn f) { saved = f; }
void again(int depth, Fn f);
void route(Fn f, int depth) {
    install(0, f);
    install(1, f);
    if (depth > 0) again(depth - 1, f);
}
void again(int depth, Fn f) { route(f, depth); }
int fire() { return saved(); }
int local_dispatch() {
    local_slot = first_cb;
    int result = local_slot();
    local_slot = second_cb;
    return result;
}
void put(Box *out, Fn f) { out->callback = f; }
int read_box(Box *in) { return in->callback(); }
int boxed() {
    Box a, b;
    put(&a, first_cb);
    put(&b, second_cb);
    return read_box(&a);
}
void unused(int, Fn) {}
void forward_only(Fn f) { unused(0, f); }
int main() {
    route(first_cb, 1);
    forward_only(second_cb);
    return fire() + first_result() + second_result() + via_result() + boxed();
}
}
""", encoding="ascii")
    subprocess.run(["cl", "/nologo", "/Od", "/Z7", "/GS-", "/Zl", "pointers.cpp", "/link",
                    "/debug:full", "/incremental:no", "/entry:main", "/subsystem:console",
                    "/nodefaultlib", "/opt:noref,noicf"], cwd=work, check=True, timeout=60)
    digests = set()
    for lanes in (1, 2):
        output = work / f"pointers-{lanes}"
        assert subprocess.call([exe, "export", "--mode", "functions", "--image", work / "pointers.exe",
                                "--debug", work / "pointers.pdb", "--output", output, "--threads", str(lanes),
                                "--shards", str(lanes)], timeout=60) in (0, 3)
        manifest = json.loads((output / "manifest.json").read_bytes())
        digests.add(manifest["logical_digest"])
        with closing(sqlite3.connect((output / "index.sqlite").as_uri() + "?mode=ro", uri=True)) as db:
            assert not db.execute("PRAGMA foreign_key_check").fetchall()
            for table in ("pointer_flow", "parameter_summary"):
                assert manifest["counts"][table] == db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] > 0
            names = dict(db.execute("""SELECT n.spelling,i.start FROM instance i JOIN name n USING(definition_id)
                                      WHERE i.kind='standalone' AND n.kind='original'"""))
            for caller in ("after_zero", "after_five", "after_variadic"):
                local = db.execute("""SELECT o.address FROM indirect_call c JOIN call_operand o USING(image_id,site)
                    JOIN instance i ON i.body_id=c.caller_body_id WHERE i.start=?""", (names[caller],)).fetchall()
                assert local == [(names["first_cb"] if caller == "after_zero" else None,)], (caller, local)
            targets = db.execute("""SELECT p.entry,t.target,x.status,x.proof_kind
                FROM pointer_source p JOIN pointer_target t ON t.source_id=p.evidence_id
                JOIN call_answer x ON x.image_id=t.image_id AND x.site=t.site
                WHERE p.entry<>?""", (names["local_dispatch"],)).fetchall()
            expected = {"first_result": "first_cb", "second_result": "second_cb", "invoke": "second_cb",
                        "through_identity": "first_cb", "fire": "first_cb", "read_box": "first_cb",
                        # The call in between has stack arguments, so the local's value
                        # is no longer proven. The store before it is still a candidate.
                        "after_five": "first_cb", "after_variadic": "first_cb"}
            assert sorted(targets) == sorted((names[src], names[dst], "open", None)
                                             for src, dst in expected.items()), (targets, names)
            effects = db.execute("""SELECT a.callee,e.effect,e.escape_status FROM call_argument a
                JOIN argument_escape e ON e.argument_id=a.evidence_id
                WHERE a.entry=? AND a.kind='address' ORDER BY 1,2""", (names["main"],)).fetchall()
            assert set(effects) == {(names["route"], "passed_register", "stored_in_image"),
                                    (names["route"], "stored_in_image", "stored_in_image"),
                                    (names["forward_only"], "passed_register", "unknown")}, effects
            other = db.execute("""SELECT DISTINCT callee,effect,escape_status,destination_position
                FROM argument_escape WHERE callee IN (?,?,?) AND position=1""",
                               (names["put"], names["invoke"], names["unused"])).fetchall()
            assert set(other) == {(names["put"], "written_through_parameter", "written_through_parameter", 0),
                                  (names["invoke"], "invoked", "unknown", 1),
                                  (names["unused"], "unknown", "unknown", None)}, other
            assert db.execute("""SELECT count(*) FROM argument_escape WHERE callee=? AND
                effect='return_register' AND escape_status='returned'""", (names["identity"],)).fetchone() == (5,)
            assert db.execute("SELECT escape_status FROM call_argument WHERE callee=? AND position=1",
                              (names["store_result"],)).fetchall() == [("stored_in_image",)]
            # Both void procedures can leave an input in RAX at RET under /Od.
            assert not db.execute("""SELECT 1 FROM parameter_summary
                WHERE entry IN (?,?) AND effect='return_register'""", (names["put"], names["install"])).fetchone()
            assert db.execute("""SELECT count(DISTINCT via_id),count(DISTINCT witness_id)
                FROM parameter_summary WHERE entry=? AND effect='stored_in_image'""",
                              (names["route"],)).fetchone() == (3, 1)
            links = db.execute("""SELECT p.entry,a.entry,v.basis,v.write_id IS NOT NULL
                FROM callback_invocation v JOIN pointer_fact p ON p.evidence_id=v.source_id
                JOIN pointer_fact a ON a.evidence_id=v.argument_id""").fetchall()
            assert sorted(links) == sorted([(names["fire"], names["main"], "shared_storage", 1),
                                            (names["read_box"], names["boxed"], "shared_storage", 1),
                                            (names["through_identity"], names["register_identity"],
                                             "parameter_call", 0),
                                            (names["invoke"], names["via_result"], "parameter_call", 0)]), links
            # Only the earlier store is a preceding local registration. The
            # general open set of writers is not a last-writer proof.
            assert db.execute("""SELECT v.target,v.basis,v.confidence,v.write_site<v.definition
                FROM callback_invocation v JOIN pointer_fact p ON p.evidence_id=v.source_id
                WHERE p.entry=?""", (names["local_dispatch"],)).fetchall() == [
                    (names["first_cb"], "prior_store", "candidate", 1)]
            shared, _ = site_query(exe, output, "image-1", "callees-of", name="local_dispatch")
            assert not shared["runtime_choice"] and shared["proof_status"] == "open"
    assert len(digests) == 1
    check_return_gaps(exe, work, names)


def check_choices(exe, work):
    (work / "choices.cpp").write_text("""
using Fn = int (*)();
extern "C" {
int left_arm() { return 1; }
int right_arm() { return 2; }
int choose(int n) { Fn p; if (n) p = left_arm; else p = right_arm; return p(); }
int mixed(int n, Fn f) { Fn p; if (n) p = left_arm; else p = f; return p(); }
int same(int n) { Fn p; if (n) p = left_arm; else p = left_arm; return p(); }
int main() { return 0; }
}
""", encoding="ascii")
    subprocess.run(["cl", "/nologo", "/Od", "/Z7", "/GS-", "/Zl", "choices.cpp", "/link",
                    "/debug:full", "/incremental:no", "/entry:main", "/subsystem:console",
                    "/nodefaultlib", "/opt:noref,noicf"], cwd=work, check=True, timeout=60)
    for mode in ("audit", "functions"):
        output = work / f"choice-{mode}"
        assert subprocess.call([exe, "export", "--mode", mode, "--image", work / "choices.exe",
                                "--debug", work / "choices.pdb", "--output", output,
                                "--threads", "2", "--shards", "2"], timeout=60) in (0, 3)
        with closing(sqlite3.connect((output / "index.sqlite").as_uri() + "?mode=ro", uri=True)) as db:
            assert not db.execute("PRAGMA foreign_key_check").fetchall()
            assert db.execute("SELECT count(*) FROM pointer_arm").fetchone() == (6,)
        for name in ("choose", "mixed", "same"):
            out, _ = site_query(exe, output, "image-1", "callees-of", name=name)
            row, _ = site_query(exe, output, "image-1", "call-targets", site=out["site"])
            assert row["runtime_choice"] == out["runtime_choice"] == (name != "same")
            assert row["flow_status"] == "inferred" and not row["external_boundary"]
            assert {p["spelling"] for p in row["targets"]} == (
                {"left_arm", "right_arm"} if name == "choose" else {"left_arm"})
            paths = row["pointer_paths"]
            assert paths == out["pointer_paths"] and len(paths) == 2
            assert {p["taken"] for p in paths} == {0, 1}
            assert len({p["selector_site"] for p in paths}) == 1
            assert all(p["selector_site"] and p["operation"].startswith("j") for p in paths)
            assert {p["source_id"] for p in paths} == {s["evidence_id"] for s in row["pointer_sources"]}
            if name == "mixed":
                assert row["status"] == "open" and row["reason"] == "selection_paths_incomplete"
                assert row["choices"] == [dict(choice_basis="address_selection", unknown_arms=1)]
                missing, = [p for p in paths if not p["body_id"]]
                assert missing["path_gap"] == "unknown_arm" and missing["value"] is None
            elif mode == "audit":
                assert row["status"] == "closed" and row["proof_kind"] == "address_selection"
            if mode != "functions":
                continue
            walk = dict(name=name, direction="callees", depth=1, limit=1)
            first, page = site_query(exe, output, "image-1", "walk-functions", **walk)
            edges = [first]
            if name == "choose":
                assert not page["query_complete"]
                last, page = site_query(exe, output, "image-1", "walk-functions", **walk,
                                        continuation=page["continuation"])
                edges.append(last)
            assert page["query_complete"]
            assert [e["target_body_id"] for e in edges] == sorted({p["body_id"] for p in paths if p["body_id"]})
            for edge in edges:
                assert edge["runtime_choice"] == row["runtime_choice"] and edge["choices"] == row["choices"]
                assert edge["dispatch_kind"] == "pointer" and edge["image_relation"] == "same_image"
                assert edge["destination_location"]["rva"] in {
                    p["target"] for p in paths if p["body_id"] == edge["target_body_id"]}
                assert edge["confidence"] == "candidate" and edge["proof_status"] == row["status"]
                assert edge["pointer_paths"] == [p for p in paths if p["body_id"] in (None, edge["target_body_id"])]
        if mode == "functions":
            back, _ = site_query(exe, output, "image-1", "walk-functions",
                                 name="right_arm", direction="callers", depth=1)
            assert back["runtime_choice"] and len(back["pointer_paths"]) == 1
            assert back["source_location"]["rva"] == back["site"]
            assert back["destination_location"]["rva"] == back["pointer_paths"][0]["target"]
            assert back["pointer_paths"][0]["body_id"] == back["target_body_id"]


def check_virtual_stubs(exe, work):
    # These jump entries have no procedure record and are reached only via the
    # vftable. Neither their aliases nor the intermediate jump are method bodies.
    (work / "stubs.asm").write_text("""
extern destination:proc
public ?run@Concrete@@UEAAHXZ
public ?cycle@Concrete@@UEAAHXZ
.code
?run@Concrete@@UEAAHXZ:
    jmp intermediate
intermediate:
    jmp destination
?cycle@Concrete@@UEAAHXZ:
    jmp ?cycle@Concrete@@UEAAHXZ
end
""", encoding="ascii")
    (work / "stubs.cpp").write_text("""
struct Interface { virtual int run() = 0; virtual int cycle() = 0; };
struct Concrete : Interface { int run() override; int cycle() override; };
extern "C" __declspec(dllexport) int destination() { return 17; }
extern "C" __declspec(dllexport) int invoke(Interface* p) { return p->run() + 1; }
extern "C" __declspec(dllexport) int make() { Concrete c; return invoke(&c); }
""", encoding="ascii")
    subprocess.run(["ml64", "/nologo", "/c", "/Fojumps.obj", "stubs.asm"],
                   cwd=work, check=True, timeout=60)
    subprocess.run(["cl", "/nologo", "/Od", "/Z7", "/GS-", "/MD", "/Festubs.dll",
                    "stubs.cpp", "jumps.obj", "vcruntime.lib", "ucrt.lib",
                    "/link", "/dll", "/noentry", "/debug:full",
                    "/incremental:no", "/opt:noicf"], cwd=work, check=True, timeout=60)
    output = work / "stub-index"
    assert subprocess.call([exe, "export", "--mode", "functions", "--image", work / "stubs.dll",
                            "--debug", work / "stubs.pdb", "--output", output, "--threads", "1"],
                           timeout=60) in (0, 3)
    with closing(sqlite3.connect((output / "index.sqlite").as_uri() + "?mode=ro", uri=True)) as db:
        paths = db.execute("""SELECT v.byte_offset,n.spelling,t.next_target<>s.target,
                                      h.next_target=s.final_target
            FROM virtual_target v JOIN vtable_slot s ON s.evidence_id=v.slot_evidence_id
            JOIN thunk t ON t.image_id=s.image_id AND t.start=s.target
            JOIN thunk h ON h.image_id=t.image_id AND h.start=t.next_target
            JOIN instance i ON i.body_id=v.body_id JOIN name n USING(definition_id)
            WHERE n.kind='original' AND s.raw_name='.?AUConcrete@@'""").fetchall()
        assert paths == [(0, "destination", 1, 1)], paths
        assert db.execute("""SELECT final_target,body_id FROM vtable_slot
            WHERE raw_name='.?AUConcrete@@' AND byte_offset=8 AND thunk=target""").fetchall() == [
                (None, None)]


def check_local_dispatch(exe, work):
    (work / "local.cpp").write_text("""
volatile int sink;
struct Named { virtual int go(int x) { sink = 1; return x + 1; } };
struct NamedImpl : Named { int go(int x) override { sink = 2; return x + 2; } };
struct Loc { virtual int go(int x) { sink = 3; return x + 3; } };
struct Lam { virtual int go(int x) { sink = 4; return x + 4; } };
struct Ano { virtual int go(int x) { sink = 5; return x + 5; } };
namespace { struct Hidden : Ano { int go(int x) override { sink = 6; return x + 6; } }; }
struct Multi { virtual int go(int x) { sink = 9; return x + 9; } };
namespace { namespace {
struct Nested : Multi { int go(int x) override { sink = 10; return x + 10; } };
} }
template<class F> struct Holder : Lam {
    F f; Holder(F x) : f(x) {} int go(int x) override { return f(x); }
};
__declspec(noinline) int call_named(Named* p, int x) { return p->go(x) + 1; }
__declspec(noinline) int call_local(Loc* p, int x) { return p->go(x) + 2; }
__declspec(noinline) int call_lambda(Lam* p, int x) { return p->go(x) + 3; }
__declspec(noinline) int call_anon(Ano* p, int x) { return p->go(x) + 4; }
__declspec(noinline) int call_nested(Multi* p, int x) { return p->go(x) + 5; }
template<class F> int with(F f) { Holder<F> h(f); return call_lambda(&h, 1); }
int local_user() {
    struct Inner : Loc { int go(int x) override { sink = 7; return x + 7; } };
    Inner i; return call_local(&i, 1);
}
int main() {
    Named n; NamedImpl m; Loc l; Lam a; Ano o; Hidden h; Multi u; Nested v;
    int s = call_named(&n, 1) + call_named(&m, 1) + call_local(&l, 1) + local_user();
    return s + call_lambda(&a, 1) + with([](int x) { sink = 8; return x + 8; })
             + call_anon(&o, 1) + call_anon(&h, 1) + call_nested(&u, 1) + call_nested(&v, 1);
}
""", encoding="ascii")
    subprocess.run(["cl", "/nologo", "/Od", "/MTd", "/Z7", "/GS-", "local.cpp",
                    "/link", "/debug:full", "/incremental:no", "/opt:noref,noicf"],
                   cwd=work, check=True, timeout=60)
    original = (work / "local.pdb").read_bytes()
    # Keep the PE and record sizes fixed. Hide one local address point and
    # retain the named control through the alternate public spelling alone.
    partial = original.replace(b"Hidden::`vftable'", b"Hidden::`ignored'")
    assert partial != original and b"??_7NamedImpl@@6B@" in partial
    (work / "partial.pdb").write_bytes(partial.replace(b"??_7NamedImpl@@6B@", b"??_SNamedImpl@@6B@"))
    for label in ("local", "partial"):
        output = work / f"{label}-index"
        assert subprocess.call([exe, "export", "--mode", "functions", "--image", work / "local.exe",
                                "--debug", work / f"{label}.pdb", "--output", output, "--threads", "1"],
                               timeout=60) in (0, 3)
        for caller, base, derived in (("call_named", "Named", "NamedImpl"),
                                      ("call_lambda", "Lam", "Holder<"),
                                      ("call_anon", "Ano", "Hidden"),
                                      ("call_nested", "Multi", "Nested"),
                                      ("call_local", "Loc", "Inner")):
            row, _ = site_query(exe, output, "image-1", "callees-of", name=caller, gap_detail="grouped")
            missing = label == "partial" and caller == "call_anon"
            assert row["receiver_table_missing"] is missing, (label, caller)
            assert row["proof_status"] == "open" and row["proof_reason"] == "receiver_set_incomplete"
            assert row["flow_status"] == "inferred" and row["runtime_choice"] is not missing
            names = {n["spelling"] for n in row["targets"] if n["name_kind"] == "original"}
            assert f"{base}::go" in names and len(names) == (1 if missing else 2), names
            assert any(derived in n and n.endswith("::go") for n in names) is not missing, names
            assert len({v["table_evidence_id"] for v in row["receiver_paths"]}) == len(names)
            edge, _ = site_query(exe, output, "image-1", "walk-functions", name=caller,
                                 direction="callees", depth=1, limit=1, gap_detail="grouped")
            assert edge["site"] == row["site"] and edge["receiver_table_missing"] is missing
            if missing:
                answer, _ = site_query(exe, output, "image-1", "call-targets", site=row["site"])
                assert answer["receiver_table_missing"] and answer["status"] == "open"
                assert answer["choices"] == [] and len(answer["receiver_paths"]) == 1
                # The table is known to exist, so the other body is not the only destination.
                assert [(g["reason"], g["table_evidence_id"]) for g in answer["unresolved_receivers"]] == [
                    ("table_not_decoded", None)] and answer["unresolved_receivers"][0]["address_point"], answer
                assert answer["unresolved_slot_count"] == 0 and answer["unrecorded_class_count"] == 1, answer
                assert not answer["destination_location"], answer


def check_pdb_only_dispatch(exe, work):
    interface = "namespace api { template<class T> struct Base { virtual int run() = 0; }; }\n"
    (work / "layout.cpp").write_text(interface + """
namespace other { template<class T> struct Base { virtual int run() = 0; }; }
struct Front { virtual int first() { return 1; } };
struct One : Front, api::Base<int> { int run() override { return 2; } };
struct Two : api::Base<int> { int run() override { return TWO_RESULT; } };
struct WrongType : api::Base<long> { int run() override { return 4; } };
struct WrongScope : other::Base<int> { int run() override { return 5; } };
extern "C" __declspec(dllexport) int dispatch(api::Base<int>* p) { return p->run() + 1; }
extern "C" __declspec(dllexport) int missing(api::Base<char>* p) { return p->run() + 1; }
extern "C" __declspec(dllexport) int create() {
    One one; Two two; WrongType a; WrongScope b;
    return dispatch(&one) + dispatch(&two) + a.run() + b.run();
}
""", encoding="ascii")
    (work / "observer.cpp").write_text(interface + """
extern "C" __declspec(dllexport) int observe(api::Base<int>& p) { return p.run() + 1; }
""", encoding="ascii")
    images = []
    def build(name, source, folded=False):
        subprocess.run(["cl", "/nologo", "/Od", "/GR-", "/Z7", "/GS-", "/MD", f"/Fe{name}.dll",
                        "/Gy", "/Gw", "/DTWO_RESULT=2" if folded else "/DTWO_RESULT=3",
                        f"{source}.cpp", "vcruntime.lib", "ucrt.lib",
                        "/link", "/dll", "/noentry", "/debug:full", "/incremental:no",
                        "/opt:noref,icf" if folded else "/opt:noref,noicf"], cwd=work, check=True, timeout=60)

    for name in ("layout", "observer"):
        build(name, name)
        path = work / f"{name}.dll"
        images.append(dict(id=name, path=path.name, debug=path.with_suffix(".pdb").name,
                           sha256=digest(path), debug_sha256=digest(path.with_suffix(".pdb"))))
    manifest = work / "layout.json"
    manifest.write_text(json.dumps(dict(id="layout", variant="pe", revision="one", images=images)))
    output = work / "layout-index"
    assert subprocess.call([exe, "export", "--mode", "functions", "--manifest", manifest,
                            "--output", output, "--threads", "1"],
                           timeout=60) in (0, 3)
    with closing(sqlite3.connect((output / "index.sqlite").as_uri() + "?mode=ro", uri=True)) as db:
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
        rows = db.execute("""SELECT s.image_id,s.identity,v.target_image_id,v.receiver_offset,
                                   n.spelling,a.status,a.reason
            FROM virtual_source x JOIN virtual_set s USING(set_id)
            JOIN call_answer a ON a.image_id=x.image_id AND a.site=x.site
            LEFT JOIN virtual_target v ON v.image_id=x.image_id AND v.site=x.site
            LEFT JOIN instance i ON i.body_id=v.body_id AND i.kind='standalone'
            LEFT JOIN name n ON n.definition_id=i.definition_id AND n.kind='original'
            WHERE s.identity LIKE '.?AU?$Base@%@api@@' ORDER BY s.image_id,s.identity,n.spelling""").fetchall()
        assert rows == [
            ("layout", ".?AU?$Base@D@api@@", None, None, None, "open", "receiver_table_not_recorded"),
            *((image, ".?AU?$Base@H@api@@", "layout", offset, method, "open", "receiver_set_incomplete")
              for image in ("layout", "observer") for offset, method in ((8, "One::run"), (0, "Two::run")))], rows
        # Class/struct tags are not carried by the same vftable public. A
        # competing definition must not be chosen based on its display name.
        with closing(sqlite3.connect(":memory:")) as conflict:
            db.backup(conflict)
            conflict.execute("UPDATE pdb_vftable SET name='??_STwo@@6B@' WHERE name='??_7Two@@6B@'")
            assert conflict.execute("""SELECT r.unique_name FROM pdb_receiver_layout r JOIN pdb_vftable p
                ON p.evidence_id=r.public_id WHERE p.name='??_STwo@@6B@' AND r.displacement=0
                ORDER BY r.unique_name""").fetchall() == [(".?AU?$Base@H@api@@",), (".?AUTwo@@",)]
            conflict.execute("""INSERT INTO pdb_class SELECT image_id,0x7000,'.?AVTwo@@',
                byte_size,field_list,shape,slots,evidence_id FROM pdb_class
                WHERE image_id='layout' AND unique_name='.?AUTwo@@'""")
            assert not conflict.execute("""SELECT 1 FROM pdb_receiver_layout r JOIN pdb_vftable p
                ON p.evidence_id=r.public_id WHERE p.name='??_STwo@@6B@'""").fetchone()

    # Identical overrides can fold the two tables too. Both subobjects
    # survive, but there is only one physical slot/body candidate.
    build("merged", "layout", folded=True)
    output = work / "merged-index"
    assert subprocess.call([exe, "export", "--mode", "functions", "--image", work / "merged.dll",
                            "--debug", work / "merged.pdb", "--output", output, "--threads", "1"],
                           timeout=60) in (0, 3)
    with closing(sqlite3.connect((output / "index.sqlite").as_uri() + "?mode=ro", uri=True)) as db:
        paths = db.execute("""SELECT receiver_offset,address_point,body_id FROM virtual_target
                            ORDER BY receiver_offset""").fetchall()
        assert [r[0] for r in paths] == [0, 8] and paths[0][1:] == paths[1][1:], paths
        assert db.execute("SELECT count(*) FROM call_candidate WHERE kind='virtual_slot'").fetchone() == (1,)
        site, = db.execute("SELECT DISTINCT site FROM virtual_target").fetchone()
        first, page = site_query(exe, output, "image-1", "virtual-paths", site=site, limit=1)
        last, end = site_query(exe, output, "image-1", "virtual-paths", site=site, limit=1,
                               continuation=page["continuation"])
        assert not page["query_complete"] and end["query_complete"]
        assert [first["receiver_offset"], last["receiver_offset"]] == [0, 8]
        for path in (first, last):
            dest, = path["destinations"]
            assert dest["evidence_id"] == path["slot_evidence_id"]
            assert dest["destination_location"]["rva"] == path["target"]
            assert dest["dispatch_kind"] == "virtual" and dest["slot_location"]
        assert first["class_rva"] is last["class_rva"] is None
        folded, _ = site_query(exe, output, "image-1", "call-targets", site=site)
        # The abstract class's own table holds the imported pure-call trap,
        # which is reported but is not an implementation to choose.
        assert not folded["runtime_choice"] and folded["flow_status"] == "inferred"
        assert folded["pure_virtual_slot"] and not folded["external_targets"], folded
        assert not folded["external_boundary"] and not folded["external_target_count"], folded
        assert [v["receiver_offset"] for v in folded["receiver_paths"]] == [0, 8]


def check_lexical_owners(exe, work):
    (work / "vendor.h").write_text("""
extern "C" int vendor(int x);
__forceinline int wrap_vendor(int value) {
    volatile int incremented = value + 1;
    return vendor(incremented) + 2;
}
""", encoding="ascii")
    (work / "vendor.cpp").write_text("""
extern "C" __declspec(noinline) int vendor(int x) { return x * 3; }
""", encoding="ascii")
    (work / "app.cpp").write_text("""
#include "vendor.h"
extern "C" __declspec(noinline) int own(int x) { return x * 3; }
extern "C" int main(int n) { return wrap_vendor(n) + own(n); }
""", encoding="ascii")
    subprocess.run(["cl", "/nologo", "/O2", "/Gy", "/Z7", "/GS-", "/Zl", "app.cpp", "vendor.cpp",
                    "/link", "/debug:full", "/incremental:no", "/entry:main", "/subsystem:console",
                    "/nodefaultlib", "/opt:icf"], cwd=work, check=True, timeout=60)
    rules = [dict(selector="object", pattern="vendor.obj", owner="third_party"),
             dict(selector="source_prefix", pattern=str((work / "vendor.h").resolve()), owner="third_party")]
    entry = dict(id="app", path="app.exe", debug="app.pdb", code_owner="application", code_owners=rules)
    inventory = work / "ownership.json"

    def ask(mode, question, **fields):
        request = dict(request="owners", question=question, scope="app", **fields)
        out = subprocess.check_output([exe, "query", "--output", work / mode, "--image", work / "app.exe",
                                       "--debug", work / "app.pdb"], input=json.dumps(request).encode() + b"\n")
        *results, summary = map(json.loads, out.splitlines())
        assert results and summary["status"] != "error", summary
        return results

    for mode in ("functions", "audit"):
        inventory.write_text(json.dumps(dict(id="owners", variant="pe", revision="one", images=[entry])))
        assert subprocess.call([exe, "export", "--mode", mode, "--manifest", inventory,
                                "--output", work / mode], timeout=60) in (0, 3)
        lookup = "lookup-function" if mode == "functions" else "lookup-definition"
        for name, owner in (("own", "application"), ("vendor", "third_party")):
            hits = ask(mode, lookup, name=name)
            assert any(r["code_provenance"]["category"] == owner for r in hits)
            assert any(r["body_code_provenance"]["certainty"] == "conflicting" for r in hits)
        calls = ask(mode, "callees-of", name="main")
        folded = [r for r in calls if {t["spelling"] for t in r["targets"]} >= {"own", "vendor"}]
        assert folded and all(r["callee_code_provenance"]["category"] == "unknown" for r in folded)
        assert {r["caller_code_provenance"]["category"] for r in folded} == {"application", "third_party"}
        if mode == "functions":
            copies = [r for r in ask(mode, "symbol-detail", name="wrap_vendor", local="incremented")
                      if r["kind"] == "inline"]
            assert copies and all(r["variables"] for r in copies)
            for inline in copies:
                assert inline["code_provenance"]["basis"] == "manifest_source_prefix"
                assert inline["body_code_provenance"]["category"] == "application"
                for var in inline["variables"]:
                    assert var["code_provenance"] == inline["code_provenance"]
                    assert var["procedure_code_provenance"] == inline["body_code_provenance"]


def check_folded_lines(exe, work):
    source = """extern "C" __declspec(noinline) int first(int x) { return x + 8; }
extern "C" __declspec(noinline) int second(int x) { return x + 8; }
__forceinline int folded_inline(int x) { return x * 3 + 5; }
__declspec(noinline) int unused_definition(int x) { return x * 7; }
extern "C" int main() { return folded_inline(first(3)) + second(4); }
"""
    (work / "fold.cpp").write_text(source, encoding="ascii")
    subprocess.run(["cl", "/nologo", "/O2", "/Gy", "/Z7", "/GS-", "/Zl", "fold.cpp", "/link",
                    "/debug:full", "/incremental:no", "/entry:main", "/subsystem:console",
                    "/nodefaultlib", "/opt:ref,icf", "/map:fold.map"], cwd=work, check=True, timeout=60)
    obj = work / "fold.obj"
    original = obj.read_bytes()
    link_map = work / "fold.map"
    manifest = work / "objects.json"

    def lines(label, sha, map_status="matched", unit=None):
        entry = dict(id="fold", path="fold.exe", debug="fold.pdb", sha256=digest(work / "fold.exe"),
                     debug_sha256=digest(work / "fold.pdb"),
                     link_map=dict(path=link_map.name, sha256=digest(link_map)),
                     objects=[dict(path=obj.name, sha256=sha)])
        if unit:
            entry.update(units=[unit])
            entry["objects"][0]["path"] = unit["object"]
        manifest.write_text(json.dumps(dict(id="test", variant="icf", revision="one", images=[entry])))
        output = work / label
        assert subprocess.call([exe, "export", "--manifest", manifest, "--output", output]) in (0, 3)
        with closing(sqlite3.connect((output / "index.sqlite").as_uri() + "?mode=ro", uri=True)) as db:
            assert not db.execute("PRAGMA foreign_key_check").fetchall()
            status, = db.execute("SELECT status FROM link_map").fetchone()
            assert status == map_status, (status, map_status)
            if status != "matched":
                assert not db.execute("SELECT 1 FROM map_function").fetchone()
                assert db.execute("SELECT code FROM gap WHERE family='link_map'").fetchall() == [(status,)]
                assert not db.execute("SELECT 1 FROM removal_proof").fetchone()
                return
            assert db.execute("""SELECT count(DISTINCT spelling),count(DISTINCT entry)
                FROM map_function WHERE spelling IN ('first','second') AND NOT is_static""").fetchone() == (2, 1)
            assert db.execute("""SELECT count(DISTINCT body_id) FROM instance i JOIN name n
                USING(definition_id) WHERE n.spelling IN ('first','second') AND i.kind='standalone'
                """).fetchone() == (1,)
            assert db.execute("""SELECT count(DISTINCT f.definition_id),count(DISTINCT f.body_id)
                FROM function_state f JOIN name n USING(definition_id)
                WHERE n.spelling IN ('first','second') AND f.state='folded'""").fetchone() == (2, 1)
            absent = """SELECT n.spelling,d.line,f.state,f.body_id,e.method,p.symbol_index<>p.anchor_symbol
                FROM function_state f JOIN name n USING(definition_id)
                JOIN definition d ON d.id=f.definition_id JOIN evidence e ON e.id=f.evidence_id
                JOIN object_procedure p ON p.definition_id=d.id WHERE n.kind='original'"""
            if label == "correlated":
                assert db.execute(absent).fetchall() == [
                    ("unused_definition", 4, "not_in_binary", None, "coff_procedure", 1)]
                # main's entry line is already exact without its COFF corroboration.
                assert db.execute("""SELECT DISTINCT c.object_id FROM context_source c
                    JOIN object_entry o ON o.line_id=c.line_id AND o.instance_id=c.context_id
                    WHERE o.linkage='main'""").fetchall() == [(None,)]
                inline = """SELECT f.state,f.reason FROM function_state f JOIN name n USING(definition_id)
                            WHERE n.kind='original' AND n.spelling='folded_inline'"""
                assert db.execute(inline).fetchall() == [("inlined_only", None)]
                census_losses = ("DELETE FROM coverage WHERE family='pdb.ipi'",
                                 "UPDATE coverage SET complete=0 WHERE family='pdb.ipi'",
                                 "UPDATE coverage SET read=0,emitted=0 WHERE family='pdb.inline' AND read>0",
                                 "UPDATE coverage SET read=0,emitted=0 WHERE family='pdb.symbol' AND emitted>0",
                                 "UPDATE definition SET compiler_id='ipi:0' WHERE compiler_id LIKE 'ipi:%'",
                                 "UPDATE instance SET inline_copy_id='other' WHERE kind='inline'",
                                 "DELETE FROM instance WHERE kind='public' AND definition_id IN "
                                 "(SELECT definition_id FROM name WHERE spelling='first')")
                for loss in ("UPDATE companion SET status='stripped'",
                             "UPDATE companion SET expected_sha256=NULL",
                             "UPDATE companion SET identity='rsds:other:7'",
                             "UPDATE source SET digest='sha256:'||lower(hex(zeroblob(32)))",
                             "UPDATE source SET path='other.cpp'",
                             "UPDATE unit SET object='other.obj'",
                             "UPDATE object_input SET name='other.obj'",
                             "UPDATE definition SET line=line+1 WHERE id IN (SELECT definition_id FROM object_procedure)",
                             "UPDATE name SET spelling='other' WHERE spelling='unused_definition' AND kind='original'",
                             "UPDATE line_span SET line=line+1 WHERE id IN (SELECT anchor_line FROM object_procedure)",
                             "UPDATE instance SET end=start WHERE id IN (SELECT anchor_instance FROM object_procedure)",
                             "DELETE FROM coverage WHERE family='pdb.line'",
                             "DELETE FROM line_span WHERE id IN (SELECT line_id FROM object_line LIMIT 1)",
                             "UPDATE object_procedure SET procedure_offset='0000000000000001'",
                             "UPDATE object_procedure SET line_offset=anchor_offset",
                             "UPDATE object_procedure SET anchor_offset=procedure_offset",
                             "UPDATE object_procedure SET anchor_linkage='other'",
                             *census_losses,
                             """UPDATE coverage SET scope='bogus' WHERE scope IN
                                (SELECT unit_id FROM definition d JOIN object_procedure p
                                 ON p.definition_id=d.id)""",
                             "DELETE FROM coverage WHERE family='pdb.proc' AND read>0",
                             "UPDATE coverage SET complete=0 WHERE family='pdb.inline'",
                             "UPDATE line_instance SET attribution='ambiguous'",
                             """INSERT INTO name SELECT i.definition_id,'original','unused_definition'
                                FROM object_procedure p JOIN instance i ON i.id=p.anchor_instance""",
                             """INSERT INTO map_function SELECT image_id,0,entry,'unused_definition',
                                object,1,section,section_offset FROM map_function LIMIT 1"""):
                    with closing(sqlite3.connect(":memory:")) as partial:
                        db.backup(partial)
                        assert partial.execute(loss).rowcount > 0, loss
                        assert not partial.execute("SELECT 1 FROM object_removal").fetchone(), loss
                        assert not partial.execute("SELECT 1 FROM removal_proof").fetchone(), loss
                        assert partial.execute("""SELECT f.state,f.reason FROM function_state f
                            JOIN object_procedure p USING(definition_id)""").fetchall() == [
                                ("no_body_found", "unverified_object_removal")], loss
                        if loss in census_losses:
                            assert partial.execute(inline).fetchall() == [
                                ("no_body_found", "unverified_standalone_absence")], loss
            else:
                assert not db.execute("SELECT 1 FROM object_procedure").fetchone()
                if unit:
                    assert db.execute("SELECT 1 FROM gap WHERE code='object_unit_conflict'").fetchone()
            rows = db.execute("""SELECT n.spelling,d.line,l.line,o.linkage,e.digest FROM instance i
                JOIN definition d ON d.id=i.definition_id JOIN name n ON n.definition_id=d.id
                JOIN line_instance a ON a.instance_id=i.id JOIN line_span l ON l.id=a.line_id
                LEFT JOIN object_line o ON o.line_id=l.id AND o.instance_id=i.id
                LEFT JOIN evidence e ON e.id=o.object_id
                WHERE n.kind='original' AND n.spelling IN ('first','second') AND a.attribution='exact'
                ORDER BY n.spelling""").fetchall()
            return rows, db.execute("SELECT code FROM gap WHERE code='object_mismatch'").fetchall()

    sha = digest(obj)
    assert lines("correlated", sha) == ([("first", 1, 1, "first", sha),
                                         ("second", 2, 2, "second", sha)], [])
    database = work / "correlated" / "index.sqlite"
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
        context, path, checksum, compiler = db.execute("""SELECT u.context,s.path,s.digest,d.compiler_id
            FROM object_procedure p JOIN definition d ON d.id=p.definition_id
            JOIN source s ON s.id=d.source_id JOIN unit u ON u.id=s.unit_id""").fetchone()
    request = dict(request="presence", question="explain-presence", scope="fold", context=context,
                   compiler_id=compiler, digest=checksum)
    result = subprocess.check_output([exe, "query", "--output", database.parent],
                                     input=json.dumps(request).encode() + b"\n", timeout=30)
    row, summary = map(json.loads, result.splitlines())
    assert row["presence"] == summary["status"] == "absent_in_scope"
    (work / "other.obj").write_bytes(original)
    override = dict(id=context, path=path, digest=checksum, compilation="compiled", object="other.obj")
    assert lines("conflict", sha, unit=override)[0] == []
    request = dict(request="missing", question="function-state", scope="fold",
                   name="unused_definition", gap_detail="grouped")
    result = subprocess.check_output([exe, "query", "--output", work / "conflict"],
                                     input=json.dumps(request).encode() + b"\n", timeout=30)
    summary = json.loads(result)
    assert summary["status"] == "unknown" and summary["count"] == 0
    assert any(g["code"] == "object_unit_conflict" for g in summary["gaps"])
    assert lines("wrong-hash", "0" * 64) == ([], [("object_mismatch",)])
    original_map = link_map.read_bytes()
    link_map.write_bytes(original_map.replace(b" first ", b" other ", 1))
    lines("wrong-public", sha, "map_publics_mismatch")
    link_map.write_bytes(original_map.split(b"entry point at")[0])
    lines("truncated-map", sha, "map_entry_missing")
    link_map.write_bytes(original_map)

    # A SECREL relocation without its matching SECTION is not proof of association.
    changed = bytearray(original)
    for i in range(struct.unpack_from("<H", changed, 2)[0]):
        header = 20 + 40 * i
        if changed[header:header + 8] == b".debug$S":
            pos, = struct.unpack_from("<I", changed, header + 24)
            for j in range(struct.unpack_from("<H", changed, header + 32)[0]):
                if struct.unpack_from("<H", changed, pos + 10 * j + 8)[0] == 10:
                    struct.pack_into("<H", changed, pos + 10 * j + 8, 0)
    obj.write_bytes(changed)
    assert lines("no-section", digest(obj))[0] == []


def check_pages(exe, work):
    check_linked_calls(exe, work)
    check_choices(exe, work)
    check_pointer_flow(exe, work)
    check_virtual_stubs(exe, work)
    check_local_dispatch(exe, work)
    check_pdb_only_dispatch(exe, work)
    check_lexical_owners(exe, work)
    check_folded_lines(exe, work)
    check_source_identity(exe, work)
    check_spills(exe, work)
    check_saved_targets(exe, work)
    check_control_flow(exe, work)
    check_forwarding(exe, work)
    check_evidence(exe, work)
    check_stored(exe, work)
    check_limits(exe, work)
    check_walk_limits(exe, work)
    check_providers(exe, work)
    check_loader(exe, work)
    check_missing(exe, work)
    check_receiver_limits(exe, work)
    check_receiver_places(exe, work)
    # Two unrelated, internal types have the same display spelling, not the same identity.
    for unit, count in (("left", 2), ("right", 4)):
        src = ("namespace { struct Duplicate { int data[" + str(count) + "]; }; }\n"
               f'extern "C" int {unit}() {{ Duplicate value={{}}; return value.data[0]; }}')
        if unit == "left":
            src += '\nextern "C" int main() { return 0; }'
        (work / (unit + ".cpp")).write_text(src, encoding="ascii")
    subprocess.run(["cl", "/nologo", "/Od", "/Z7", "/GS-", "/Zl", "left.cpp", "right.cpp",
                    "/link", "/debug:full", "/incremental:no", "/entry:main", "/subsystem:console",
                    "/nodefaultlib", "/opt:noref,noicf"], cwd=work, check=True, timeout=60)
    opts = ["--image", work / "left.exe", "--debug", work / "left.pdb", "--output", work / "pages"]
    assert subprocess.call([exe, "export", "--mode", "functions", *opts]) in (0, 3)

    def ask(name, **fields):
        q = dict(request="test", question="type-detail", name=name, limit=1,
                 scope="image-1", gap_detail="grouped", **fields)
        data = subprocess.check_output([exe, "query", *opts], input=json.dumps(q).encode() + b"\n", timeout=45)
        return list(map(json.loads, data.splitlines()))

    name = "`anonymous-namespace'::Duplicate"
    first, summary = ask(name)
    assert first["definition_count"] == 2 and not summary["query_complete"]
    second, end = ask(name, continuation=summary["continuation"])
    definitions = first["definitions"] + second["definitions"]
    assert end["query_complete"] and sorted(d["size"] for d in definitions) == [8, 16]
    assert len({d["unique_name"] for d in definitions}) == 2
    assert ask("Other", continuation=summary["continuation"])[0]["status"] == "error"


def check(exe, root, work):
    expected = json.loads((root / "pe" / "expected.json").read_bytes())
    image = root / "pe" / "types.exe"
    pdb = root / "work-pe" / "types.pdb"
    assert digest(image) == expected["sha256"]["types.exe"]
    assert digest(pdb) == expected["debug"]["sha256"]
    pair = ["--image", image, "--debug", pdb]
    graph = work / "graph"
    cap = json.loads(subprocess.check_output([exe, "--capabilities"]))
    assert cap["type-detail"]["version"] == 1 and b"type-detail" in subprocess.check_output([exe, "--help"])
    rc = subprocess.call([exe, "export", "--mode", "functions", "--output", graph, *pair])
    assert rc in (0, 3)

    def snapshot():
        return {p.name: digest(p) for p in graph.iterdir() if p.is_file()}

    def batch(requests, inputs=pair):
        ask = [dict(request=str(i), scope="image-1", question="type-detail", gap_detail="grouped") | q
               for i, q in enumerate(requests)]
        raw = subprocess.check_output([exe, "query", "--output", graph, *inputs],
                                      input=b"".join(json.dumps(q).encode() + b"\n" for q in ask),
                                      timeout=45)
        rows, results = [], []
        for row in map(json.loads, raw.splitlines()):
            assert row["request"] == str(len(results))
            if row["type"] == "result":
                rows.append(row)
            else:
                assert row["type"] == "summary" and row["count"] == len(rows)
                if row["status"] == "error":
                    assert not rows and not row["query_complete"]
                    results.append(None)
                else:
                    assert row["query_complete"], row
                    if row["question"] in ("lookup-function", "unresolved-sites"):
                        results.append(rows)
                    else:
                        item, = rows
                        results.append(item)
                rows = []
        assert len(results) == len(ask) and not rows
        return results

    before = snapshot()
    with closing(sqlite3.connect((graph / "index.sqlite").resolve().as_uri() + "?mode=ro", uri=True)) as db:
        cohort = db.execute("SELECT site,resolution FROM call_site WHERE resolution IN "
                            "('unresolved','unresolved_thunk') ORDER BY site").fetchall()
        sets = set()
        for dispatch in expected["dispatch"]:
            assert dispatch["form"] == "indirect"
            site = rva(dispatch["rva"])
            assert db.execute("SELECT transfer_kind,target FROM call WHERE site=?", (site,)).fetchall() == [
                ("indirect_call", None)]
            stored = db.execute("""
                SELECT n.spelling,v.byte_offset,v.receiver_offset,o.slot_offset,o.spill,
                       x.store_site,x.constructor_site,s.class_unique_name
                FROM context_virtual_target v JOIN receiver_store x USING(image_id,site,table_evidence_id)
                JOIN call_operand o USING(image_id,site)
                JOIN debug_signature s ON s.evidence_id=v.type_evidence_id AND s.instance_id=v.context_id
                JOIN instance i ON i.body_id=v.body_id JOIN name n USING(definition_id)
                WHERE v.site=? AND n.kind='original' ORDER BY n.spelling""", (site,)).fetchall()
            assert [row[0] for row in stored] == sorted(dispatch["targets"]), stored
            selected, _ = site_query(exe, graph, "image-1", "call-targets", site=site)
            assert selected["runtime_choice"] == (len(dispatch["targets"]) > 1)
            if selected["runtime_choice"]:
                paths = selected["receiver_paths"]
                assert {v["taken"] for v in paths} == {0, 1}
                assert all(v["selector_site"] and v["constructor_site"] and v["store_site"]
                           and v["slot_load"] and v["vfptr_load"] for v in paths)
            else:
                fixed, = selected["receiver_paths"]
                assert fixed["selector_site"] is fixed["taken"] is None
            assert all(byte == loaded == dispatch["slot_offset"] and subobject == 0
                       and spill and store and ctor and unique_name
                       for _, byte, subobject, loaded, spill, store, ctor, unique_name in stored)
            assert db.execute("SELECT count(*) FROM call_candidate WHERE site=?", (site,)).fetchone() == (
                len(dispatch["targets"]),)
            source, = db.execute("SELECT set_id,shared FROM virtual_source WHERE site=?", (site,))
            assert not source[1]  # The constructor restricts the shared layout at this site.
            sets.add(source[0])
        assert len(sets) == 1
    symbols = expected["symbols"]
    locals_ = batch([dict(question="symbol-detail", name=s["function"], local=s["name"]) for s in symbols])
    requests = []
    for row, symbol in zip(locals_, symbols, strict=True):
        var, = row["variables"]
        assert var["type_name"] == symbol["type"] and var["pointer"]
        requests.append(dict(type_id=var["type_id"]))
    followed = batch(requests)
    for row, symbol in zip(followed, symbols, strict=True):
        assert row["path"][0]["name"] == symbol["type"]
        assert row["pdb_sha256"] == expected["debug"]["sha256"]
        definition, = row["definitions"]
        assert definition["name"] == symbol["type"][:-1]

    types = expected["types"]
    answers = batch([dict(name=t["name"]) for t in types])
    definitions = {}
    for row, oracle in zip(answers, types, strict=True):
        name = oracle["name"]
        assert row["search_complete"] and row["requested_name"] == name, row
        if oracle["size"] is None:
            assert row["declarations"] and not row["definitions"] and row["status"] == "unknown"
            assert all(d["size"] is None for d in row["declarations"]) and row["type_gaps"]
            continue
        actual, = row["definitions"]
        definitions[name] = actual
        assert actual["size"] == oracle["size"] and actual["name"] == name
        fields = {f["name"]: f for f in actual["fields"]}
        for field in oracle["fields"]:
            f = fields[field["name"]]
            assert f["offset"] == field["offset"] and f["type"]["type_id"]
            assert f["type"]["name"] == field["type"].replace("unsigned int", "uint32_t")
        bases = {b["type"]["name"]: b for b in actual["bases"]}
        for base in oracle["bases"]:
            b = bases[base["name"]]
            assert b["offset"] == base["offset"] and b["virtual"] == base["virtual"]
            if b["virtual"]:
                assert b["vbptr_offset"] == base["vbptr_offset"]
                assert b["vbtable_displacement"] == base["vbtable_index"]
        for method in oracle["methods"]:
            m, = [m for m in actual["methods"] if m["name"] == method["name"]]
            assert m["property"] in ("virtual", "introducing")
            assert m["signature"]["return_type"] == "uint32_t"
            assert m["signature"]["parameters"] == ["uint32_t"] and m["signature"]["member"]
        if "<" in name:
            spec = actual["specialization"]
            assert spec["basis"] == "spelling_only" and spec["recorded_arguments"] is None
        if not actual["sources"]:
            assert actual["source_needed"]
    node = definitions["Node"]
    recursive, = batch([dict(type_id=next(f["type"]["type_id"] for f in node["fields"] if f["name"] == "next"))])
    assert recursive["definitions"] == [node]
    assert definitions["Primary"]["shapes"]
    source, = definitions["Combined"]["sources"]
    assert source["line"] > 0 and source["record"]["id"].startswith("ipi:")
    assert source["path"].endswith("types.cpp") and source["path_matches"][0]["digest"]
    for table in expected["vftables"]:
        item, = [t for t in definitions[table["owner"]]["image_layout"]["tables"]
                 if t["address_point"] == rva(table["rva"])]
        assert item["object_offset"] == table["offset"] and item["table_evidence"] and item["rtti_evidence"]
        pub, = item["publics"]
        assert pub["name"].startswith("??_7" + table["owner"] + "@@") and pub["stream"]
        if table["owner"] == "Combined":
            assert any(b["unique_name"] == definitions[table["base"]]["unique_name"]
                       for b in item["bases_at_offset"])
        for slot in table["slots"]:
            s, = [s for s in item["slots"] if s["offset"] == slot["offset"]]
            assert s["name"] == slot["target"] and s["raw_target"] == rva(slot["rva"])
            assert s["body_id"] and s["final_target"] == rva(slot["rva"]) and not s["thunk"]
            if slot["target"].startswith(table["owner"] + "::"):
                assert s["method_record"]["property"] in ("introducing", "virtual")
                if slot["target"] in ("Combined::transform", "Combined::adjust", "Alternative::transform"):
                    assert s["method_record"]["role"] == "override"

    asks = [dict(name="Primary", site=rva(d["rva"])) for d in expected["dispatch"]]
    answers = batch(asks)
    assert answers == batch(asks)
    census = dict(question="unresolved-sites")
    rows, = batch([census])
    assert [(r["site"], r["resolution"]) for r in rows] == cohort
    assert all(r["flow_gaps"] and not r["paths"] and not r["runtime_proof"] for r in rows)
    by_site = {r["site"]: r["dispatch"] for r in rows}
    assert len(by_site) == len(cohort) > 1
    page = dict(census, request="page", scope="image-1", gap_detail="grouped", limit=1)
    for i, expected_row in enumerate(rows):
        raw = subprocess.check_output([exe, "query", "--output", graph, *pair],
                                      input=json.dumps(page).encode() + b"\n", timeout=45)
        item, summary = map(json.loads, raw.splitlines())
        assert item == dict(expected_row, request="page")
        assert summary["query_complete"] == (i == len(rows) - 1)
        if not summary["query_complete"]:
            page["continuation"] = summary["continuation"]
    for row, oracle in zip(answers, expected["dispatch"], strict=True):
        dispatch = row["dispatch"]
        assert rva(oracle["rva"]) not in by_site
        assert not dispatch["runtime_proof"] and dispatch["site"] == rva(oracle["rva"])
        assert dispatch["declared_method"] == "transform"
        fixed = len(oracle["targets"]) == 1
        assert dispatch["status"] == ("fixed_in_context" if fixed else "alternatives"), dispatch
        targets = []
        for alternative in dispatch["alternatives"]:
            evidence = alternative["evidence"]
            destination = evidence["destination"]
            targets.append(destination["name"])
            assert alternative["slot_offset"] == oracle["slot_offset"] and evidence["vfptr_store"]
            assert destination["body_id"] and destination["slot_evidence"] and destination["instance_id"]
            assert destination["dispatch_kind"] == "virtual"
            assert destination["destination_location"]["rva"] == destination["final_target"]
            assert destination["raw_target_location"]["rva"] == destination["raw_target"]
            assert dispatch["source_location"]["rva"] == dispatch["site"]
            lookup, = batch([dict(question="lookup-function", body_id=destination["body_id"])], inputs=[])
            assert all(hit["body_id"] == destination["body_id"] for hit in lookup)
            assert destination["name"] in {n["spelling"] for hit in lookup for n in hit["names"]}
            assert destination["final_target"] == next(rva(s["rva"]) for t in expected["vftables"]
                                                       for s in t["slots"] if s["target"] == destination["name"])
            if not fixed:
                assert dispatch["needed"] and alternative["selector_site"]
        assert sorted(targets) == sorted(oracle["targets"])
    wrong, absent, unknown = batch([dict(asks[0], name="Secondary"), dict(name="AbsentClass"),
                                   dict(type_id="tpi:4294967295")])
    assert wrong["dispatch"]["status"] == "unknown"
    assert all(not r["definitions"] and r["needed"] for r in (absent, unknown))
    invalid = [dict(name="Node", type_id="tpi:42"), dict(name="Node", scope="build"),
               dict(type_id="ipi:0"), dict(type_id="tpi:4294967296"), dict(name="Node", site="1"),
               dict(name="Node", limit=0), dict(name="Node", continuation="bogus")]
    assert batch(invalid) == [None] * len(invalid)
    assert batch([asks[0]], []) == [None]
    for index in (1, 3):
        changed = work / ("modified" + pair[index].suffix)
        changed.write_bytes(pair[index].read_bytes() + b"\0")
        wrong = pair.copy()
        wrong[index] = changed
        assert batch([asks[0]], wrong) == [None]
    assert snapshot() == before
    check_pages(exe, work)
    print("x64: pointer types, recursion, incomplete declaration, layouts, fixed and selected dispatch verified")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        check(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), Path(folder))
