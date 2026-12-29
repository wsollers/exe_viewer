# SPDX-License-Identifier: BSD-2-Clause
"""Native MSVC calls that cross an EXE and its DLLs, with and without the DLLs. The images are never run."""

from contextlib import closing
import hashlib
import json
import sqlite3
import subprocess

from index_control_flow import query, spellings

SHARED_H = """
using Fn = int (*)(int);
extern volatile int sink;
#define KEEP __declspec(noinline)
struct Ops { int tag; Fn op; };
struct API Shared {
    virtual int write(int x);
    virtual int close(int x);
};
extern "C" {
API int named(int x);
int numbered(int x);
API int run(Fn f, int x);
API int run_ops(Ops* ops, int x);
API void install(Fn f);
API int fire(int x);
API Fn choose(int x);
}
"""

BACKEND = """
volatile int sink;
extern "C" {
__declspec(noinline) int work(int x) { return x + 50; }
__declspec(noinline) int delayed(int x) { return x + 51; }
__declspec(noinline) int run_far(int (*f)(int), int x) { return f(x) + 1; }
}
int __stdcall DllMain(void*, unsigned long, void*) { return 1; }
"""

SHARED = """
#define API __declspec(dllexport)
#include "shared.h"
volatile int sink;
Fn installed;
KEEP int Shared::write(int x) { return x + 1; }
KEEP int Shared::close(int x) { return x + 2; }
extern "C" {
KEEP int named(int x) { return x + 3; }
KEEP int numbered(int x) { return x + 4; }
KEEP int inner(Fn f, int x) { return f(x) + 1; }
KEEP int run(Fn f, int x) { sink = x; return inner(f, x) + 1; }
KEEP int run_ops(Ops* ops, int x) { return ops->op(x) + 1; }
KEEP void install(Fn f) { installed = f; }
KEEP int fire(int x) { return installed(x) + 1; }
KEEP int chosen(int x) { return x + 5; }
KEEP Fn choose(int x) { sink = x; return chosen; }
}
int __stdcall DllMain(void*, unsigned long, void*) { return 1; }
"""

APP = """
#define API __declspec(dllimport)
#include "shared.h"
volatile int sink;
extern "C" {
__declspec(dllimport) int forwarded(int x);
__declspec(dllimport) int run_far(Fn f, int x);
__declspec(dllimport) int hop0(int x);
__declspec(dllimport) int hop20(int x);
__declspec(dllimport) int circle(int x);
int delayed(int x);
}
struct Local : Shared { KEEP int write(int x) override { return x + 20; } };
struct Inherit : Shared { int own; };
extern "C" {
KEEP int cb_run(int x) { return x + 30; }
KEEP int cb_ops(int x) { return x + 31; }
KEEP int cb_install(int x) { return x + 32; }
KEEP int cb_unused(int x) { return x + 33; }
KEEP int cb_far(int x) { return x + 34; }
KEEP int by_name(int x) { return named(x) + 1; }
KEEP int by_ordinal(int x) { return numbered(x) + 1; }
KEEP int by_forward(int x) { return forwarded(x) + 1; }
KEEP int by_chain(int x) { return hop20(x) + 1; }
KEEP int by_long_chain(int x) { return hop0(x) + 1; }
KEEP int by_circle(int x) { return circle(x) + 1; }
KEEP int by_delay(int x) { return delayed(x) + 1; }
KEEP int mixed(Shared* s, int x) { return s->write(x) + 1; }
KEEP int only_import(Shared* s, int x) { return s->close(x) + 1; }
KEEP int through(Fn f, int x) { return f(x) + 1; }
KEEP int passes(int x) { return through(named, x) + 1; }
KEEP int gives(int x) { return run(cb_run, x) + 1; }
KEEP int gives_far(int x) { return run_far(cb_far, x) + 1; }
KEEP int gives_ops(int x) { Ops ops; ops.tag = x; ops.op = cb_ops; return run_ops(&ops, x) + 1; }
KEEP void installs() { install(cb_install); sink = 1; }
KEEP int from_dll(int x) { return choose(x)(x) + 1; }
KEEP int keeps(Fn f) { sink = f != nullptr; return 1; }
}
Local local;
Inherit inherit;
int main(int argc, char**) {
    installs();
    keeps(cb_unused);
    return by_name(argc) + by_ordinal(argc) + by_forward(argc) + by_delay(argc) + mixed(&local, argc) +
           mixed(&inherit, argc) + only_import(&local, argc) + passes(argc) + gives(argc) + gives_ops(argc) +
           from_dll(argc) + fire(argc) + gives_far(argc) + by_chain(argc) + by_long_chain(argc) + by_circle(argc);
}
"""


def build(work, opt):
    (work / "shared.h").write_text(SHARED_H, encoding="ascii")
    common = ["cl", "/nologo", "/std:c++20", "/" + opt, "/Z7", "/GS-", "/MD", "/EHsc", "/w"]
    debug = ["/debug:full", "/opt:noref,noicf"]
    # hop0 needs 40 forwarders to reach a body, hop20 needs 20.
    hops = [f"/export:hop{i}=" + (f"shared.hop{i + 1}" if i < 39 else "backend.work") for i in range(40)]
    # The linker wants an import library for each forwarded name, also for those of the DLL it is about to write.
    exports = "\n".join(["circle", *(f"hop{i}" for i in range(40))])
    (work / "hops.def").write_text(f"LIBRARY shared.dll\nEXPORTS\n{exports}\n", encoding="ascii")
    subprocess.run(["lib", "/nologo", "/machine:x64", "/def:hops.def", "/out:hops.lib"],
                   cwd=work, check=True, timeout=90)
    for stem, source, link in (
            ("backend", BACKEND, ["/dll", "/out:backend.dll", "/export:work", "/export:delayed",
                                  "/export:run_far"]),
            ("shared", SHARED, ["/dll", "/out:shared.dll", "/export:numbered,@77,NONAME",
                                "/export:forwarded=backend.work", "/export:run_far=backend.run_far",
                                "/export:circle=shared.circle", *hops, "backend.lib", "hops.lib"]),
            ("app", APP, ["shared.lib", "backend.lib", "delayimp.lib", "/delayload:backend.dll"])):
        (work / (stem + ".cpp")).write_text(source, encoding="ascii")
        subprocess.run([*common, stem + ".cpp", "/link", *debug, *link], cwd=work, check=True, timeout=90)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


# providers: name -> "pinned", "listed" (no digest), "wrong" (another digest) or "missing".
# files: provider name -> its DLL, where that is not <name>.dll in the work directory.
def export(exe, work, name, providers, mode="functions", files={}):
    images = []
    for stem, how in {"app": "pinned", **providers}.items():
        path = files.get(stem, work / (stem + (".exe" if stem == "app" else ".dll")))
        row = dict(id=stem, path=str(work / "absent" / path.name if how == "missing" else path),
                   debug=str(path.with_suffix(".pdb")))
        if how in ("pinned", "wrong"):
            row |= dict(sha256=digest(path) if how == "pinned" else "0" * 64,
                        debug_sha256=digest(path.with_suffix(".pdb")))
        images.append(row)
    manifest = work / (name + ".json")
    manifest.write_text(json.dumps(dict(id="providers", variant="pe", revision="one", images=images)))
    same = []
    for threads in ("1", "4"):
        out = work / f"{name}-{threads}"
        code = subprocess.call([exe, "export", "--mode", mode, "--manifest", manifest, "--output", out,
                                "--threads", threads, "--shards", threads], stdout=subprocess.DEVNULL, timeout=300)
        assert code in (0, 3), code
        with closing(sqlite3.connect(out / "index.sqlite")) as db:
            assert not db.execute("PRAGMA foreign_key_check").fetchall()
            same.append([db.execute(sql).fetchall() for sql in (
                "SELECT image_id,site,status,reason FROM call_answer ORDER BY 1,2",
                "SELECT image_id,site,raw_target,target,kind FROM pointer_target ORDER BY 1,2,3,4,5",
                "SELECT x.image_id,x.site,x.kind,s.library,s.name,s.ordinal FROM external_target x "
                "JOIN import_slot s ON s.evidence_id=x.import_id ORDER BY 1,2,3,4,5,6",
                "SELECT image_id,start,kind,resolution FROM thunk ORDER BY 1,2,3,4",
                "SELECT * FROM virtual_unresolved ORDER BY id")])
    assert same[0] == same[1]
    return out


NAMES = """SELECT i.body_id,n.spelling FROM instance i JOIN name n USING(definition_id)
           WHERE i.kind='standalone' AND n.kind='original'"""


# Each function of the fixture has one call besides the ones named in "ignore".
def answers(exe, out):
    with closing(sqlite3.connect(out / "index.sqlite")) as db:
        names = dict(db.execute(NAMES))
        sites = db.execute("""SELECT DISTINCT c.image_id,c.site,t.body_id FROM call_site c
            JOIN transfer_body t USING(image_id,site) WHERE t.role='caller' ORDER BY 1,2""").fetchall()
    result = {}
    for image, site, body in sites:
        if names.get(body) not in WANTED | INSIDE.keys():
            continue
        row = query(exe, out, dict(question="call-targets", scope=image, site=site))[0][0]
        if names[body] == "from_dll" and row["requested_import"]:
            continue
        result[names[body]] = row
    return result, names, sites


WANTED = {"by_name", "by_ordinal", "by_forward", "by_chain", "by_delay", "mixed", "only_import", "through", "from_dll"}
# Calls in a DLL of functions that app.exe hands over: as an argument, in an object, through a global and as an
# argument of a function that shared.dll forwards to backend.dll.
INSIDE = {"inner": {"cb_run"}, "run_ops": {"cb_ops"}, "fire": {"cb_install"}, "run_far": {"cb_far"}}
# Forwarders that reach no body: too many of them, or a circle.
ENDLESS = {"by_long_chain", "by_circle"}
BODIES = {"by_name": {"named"}, "by_ordinal": {"numbered"}, "by_forward": {"work"}, "by_chain": {"work"}, "by_delay": {"delayed"},
          "mixed": {"Local::write", "Shared::write"}, "only_import": {"Shared::close"},
          "through": {"named"}, "from_dll": {"chosen"}, **INSIDE}


def check_images(exe, work, mode):
    states = {"pinned": "bound", "listed": "candidate", "wrong": "unverified", "missing": "unverified", None: "not_supplied"}
    for how, status in states.items():
        out = export(exe, work, f"{mode}-{how}", dict(shared=how, backend=how) if how else {}, mode)
        rows, names, sites = answers(exe, out)
        supplied = how in ("pinned", "listed")
        assert rows.keys() == (WANTED | INSIDE.keys() if supplied else WANTED), rows.keys()
        for name, row in rows.items():
            bodies = {names[t["body_id"]] for t in row["targets"]}
            local = {b for b in BODIES[name] if b.startswith("Local::")}
            outside = row["external_targets"]
            assert bodies == (BODIES[name] if supplied else local), (how, name, bodies)
            if name in INSIDE or name == "from_dll":
                # The value crossed a file, not the call. A pinned digest does not close what else may write it.
                assert not outside and not row["external_boundary"] and not row["runtime_choice"], (how, name, row)
                assert row["proof_status"] == "open", (how, name, row)
                assert row["flow_status"] == ("inferred" if supplied else "unresolved"), (how, name, row)
                continue
            assert row["external_boundary"], (how, name)
            assert {x["provider_status"] for x in outside} <= {status}, (how, name, outside)
            # An unbound import never gets an invented address in the requested module.
            assert all(x["library"] and (x["target"] is None) == (x["body_id"] is None) == (not supplied)
                       for x in outside), outside
            virtual = name in ("mixed", "only_import")
            carried = virtual or name == "through"
            assert len({x["import_id"] for x in outside}) == carried, (how, name, outside)
            assert row["runtime_choice"] == (name == "mixed"), (how, name)
            if carried:
                assert row["proof_status"] == "open" and row["proof_reason"] == (
                    "receiver_set_incomplete" if virtual else "parameter_inputs_incomplete"), row
                assert outside[0]["library"] == "shared.dll" and outside[0]["iat_slot"], outside
                assert bool(outside[0]["stub"]) or not virtual, outside
            else:
                asked = row["requested_import"]
                assert asked["module"] == ("shared.dll" if name != "by_delay" else "backend.dll"), asked
                assert (asked["ordinal"] == 77) == (name == "by_ordinal"), asked
                assert row["proof_status"] == ("exact" if how == "pinned" else "open"), (how, name, row)
            assert row["flow_status"] == ("exact" if how == "pinned" and not carried else "inferred" if bodies
                                          else "external"), (how, name, row["flow_status"])
        check_locations(exe, out, rows, supplied)
        for name in ENDLESS:
            [site] = [s for s in sites if names.get(s[2]) == name]
            row = query(exe, out, dict(question="call-targets", scope="app", site=site[1]))[0][0]
            assert not row["targets"] and row["proof_status"] == "open" and row["requested_import"], (how, name, row)
        # A walk reaches each function once: a body where it is known, the import where it is not.
        if mode == "audit":
            continue
        edges = query(exe, out, dict(question="walk-functions", name="mixed", direction="callees", depth=1))[0]
        ends = sorted(names[e["target_body_id"]] if e["target_body_id"] else e["requested_import"]["module"]
                      for e in edges if e["type"] == "result")
        assert ends == (["Local::write", "Shared::write"] if supplied else ["Local::write", "shared.dll"]), (how, ends)
        # An edge stands for one alternative and keeps its own destination.
        for edge in edges:
            if edge["type"] == "result" and edge["target_body_id"]:
                image = edge["target_body_id"].split(":")[0]
                assert edge["destination_location"]["image_id"] == image, edge
                assert edge["image_relation"] == ("same_image" if image == "app" else "cross_image"), edge
                assert all(e["slot_location"]["image_id"] in e["evidence_id"].split(":") for e in edge["destinations"]), edge


# Each witness address belongs to its own file: the table, its slot and the jump to the import to one, the body to another.
def check_locations(exe, out, rows, supplied):
    text = lambda place: place and (place["image_id"], place["rva"], place["section"])
    with closing(sqlite3.connect(out / "index.sqlite")) as db:
        views = ("virtual_option", "virtual_path", "virtual_target", "context_virtual_target")
        for view in views:
            assert not db.execute(f"""SELECT * FROM {view} v WHERE NOT EXISTS(SELECT 1 FROM body_entry b
                WHERE b.body_id=v.body_id AND b.image_id=v.target_image_id AND b.entry=v.target)""").fetchall(), view
        for view in views:
            assert not db.execute(f"""SELECT * FROM {view} v WHERE NOT EXISTS(SELECT 1 FROM vtable t
                WHERE t.evidence_id=v.table_evidence_id AND t.image_id=v.table_image_id
                AND t.address_point=v.address_point)""").fetchall(), view
        assert not db.execute("""SELECT * FROM context_destination d JOIN body b ON b.id=d.body_id
            WHERE d.target_image_id<>b.image_id""").fetchall()
        split = db.execute("""SELECT table_image_id,target_image_id FROM virtual_target WHERE image_id='app'
            AND table_image_id<>target_image_id""").fetchall()
        assert set(split) == ({("app", "shared")} if supplied else set())
        slots = {row[0]: row[1:] for row in db.execute("SELECT evidence_id,image_id,slot,target FROM slot_record")}
    for name in ("mixed", "only_import"):
        row = rows[name]
        assert len(row["destinations"]) == (3 if supplied else name == "mixed"), (name, row["destinations"])
        bound = 0
        for end in row["destinations"]:
            image, slot, stub = slots[end["evidence_id"]]
            place = end["destination_location"]
            assert place["image_id"] == end["body_id"].split(":")[0] and place["section"] == ".text", end
            assert text(end["slot_location"]) == (image, slot, ".rdata"), end
            assert text(end["slot_target_location"]) == (image, stub, ".text"), end
            assert end["image_relation"] == ("same_image" if place["image_id"] == "app" else "cross_image"), end
            bound += image != place["image_id"]
        assert bound == (supplied and (1 if name == "mixed" else 2)), (name, row["destinations"])
        # The tables of the receiver paths are those of the destinations, each with the image it is in.
        assert {(p["slot_evidence_id"], p["table_image_id"], p["target_image_id"], p["target"])
                for p in row["receiver_paths"]} == {
            (e["evidence_id"], e["slot_location"]["image_id"], e["destination_location"]["image_id"],
             e["destination_location"]["rva"]) for e in row["destinations"]}, (name, row["receiver_paths"])
        paths = query(exe, out, dict(question="virtual-paths", scope="app", site=row["site"]))[0]
        assert len(paths) == len(row["destinations"]), (name, paths)
        for path in paths:
            [end] = path["destinations"]
            assert end in row["destinations"] and path["destination_location"] == end["destination_location"], path
            assert (path["table_image_id"], path["target_image_id"]) == (
                end["slot_location"]["image_id"], end["destination_location"]["image_id"]), path
        # The summary names a destination only if it is the only alternative.
        if name == "mixed":
            assert row["destination_location"] is None, row["destination_location"]
            assert row["image_relation"] == ("mixed" if supplied else "unknown"), row["image_relation"]
            assert row["callee_code_provenance"]["category"] == "unknown", row["callee_code_provenance"]
        elif supplied:
            assert row["destination_location"] == row["destinations"][0]["destination_location"], row
            assert row["image_relation"] == "cross_image", row
        else:
            assert row["destination_location"] is None and row["image_relation"] == "unknown", row


SAME_ENTRY = """
using Fn = int (*)(int);
struct Ops { int tag; Fn op; };
volatile int sink;
#define KEEP __declspec(noinline)
#define PAD sink = 1; sink = 2; sink = 3; sink = 4; sink = 5; sink = 6; sink = 7; sink = 8;
extern "C" {
#ifdef DLL
__declspec(dllexport) KEEP int reads(Ops* ops, int x) { PAD return ops->op(x) + 1; }
#else
__declspec(dllimport) int reads(Ops* ops, int x);
KEEP int hands_over(int x) { return x + 2; }
// The store of one build is at a lower address than the call in the DLL, the other at a higher one.
KEEP int writes(int x) {
#ifdef LATE
    PAD PAD PAD
#endif
    Ops ops; ops.tag = x; ops.op = hands_over; return reads(&ops, x) + 1;
}
int main(int argc, char**) { return writes(argc); }
#endif
}
#ifdef DLL
int __stdcall DllMain(void*, unsigned long, void*) { return 1; }
#endif
"""


# The order of two addresses means nothing if they are in different files, also when both functions start at the same RVA.
def check_same_entry(exe, work, opt):
    (work / "same.cpp").write_text(SAME_ENTRY, encoding="ascii")
    for late in (False, True):
        for stem, first, define, link in (
                ("shared", "reads", ["/DDLL"], ["/dll", "/out:shared.dll", "/implib:same.lib"]),
                ("app", "writes", ["/DLATE"] * late, ["/out:app.exe", "same.lib"])):
            (work / "order.txt").write_text(first + "\n", encoding="ascii")
            subprocess.run(["cl", "/nologo", "/std:c++20", "/" + opt, "/Gy", "/Z7", "/GS-", "/MD", "/EHsc", "/w", *define,
                            "same.cpp", f"/Fo{stem}.obj", "/link", "/debug:full", "/incremental:no", "/opt:noref,noicf",
                            "/order:@order.txt", f"/pdb:{stem}.pdb", *link], cwd=work, check=True, timeout=90)
        out = export(exe, work, f"same-{late}", dict(shared="pinned"))
        with closing(sqlite3.connect(out / "index.sqlite")) as db:
            names = dict(db.execute(NAMES))
            entry = {names[body]: rva for body, rva in db.execute("SELECT body_id,entry FROM body_entry") if body in names}
            assert entry["reads"] == entry["writes"], entry
            [(site, write)] = db.execute("""SELECT DISTINCT p.site,w.site FROM pointer_target t
                JOIN pointer_fact p ON p.evidence_id=t.source_id JOIN pointer_fact w ON w.evidence_id=t.write_id
                WHERE p.image_id='shared' AND w.image_id='app'""").fetchall()
            assert (write > site) == late, (late, write, site)
        rows = query(exe, out, dict(question="callback-invocations", scope="shared", site=site),
                     dict(question="callback-invocations", scope="app", registration_site=write),
                     dict(question="call-targets", scope="shared", site=site),
                     dict(question="pointer-writes", scope="shared", site=site))
        # Both ends of the link find the same rows.
        assert rows[0] and [r | dict(request="1", scope="app") for r in rows[0]] == rows[1], (late, rows)
        for row in rows[0]:
            assert (names[row["body_id"]], row["basis"], row["write_image_id"], row["write_site"]) == (
                "hands_over", "shared_storage", "app", write), (late, row)
        for row in (*rows[2][0]["pointer_paths"], *rows[3]):
            assert (row["write_image_id"], row["write_site"]) == ("app", write), row
        assert spellings(rows[2][0]) == {"hands_over"} and rows[2][0]["proof_status"] == "open", rows[2]


COPIES_H = """
#define KEEP __declspec(noinline)
struct API Plain { virtual int g(int x); int tag; };
struct API Changed { virtual int g(int x); int tag; };
struct Root { virtual int g(int x) = 0; int tag; };
struct API Left : Root { int g(int x) override; };
struct API Right : Root { int g(int x) override; };
extern "C" { int one(int x); int two(int x); API int three(int x); }
"""

COPIES_DLL = """
#define API __declspec(dllexport)
#include "copies.h"
KEEP int Plain::g(int x) { return x + 1; }
KEEP int Changed::g(int x) { return x + 2; }
KEEP int Left::g(int x) { return x + 3; }
KEEP int Right::g(int x) { return x + 4; }
extern "C" {
KEEP int one(int x) { return x + 5; }
KEEP int two(int x) { return x + 6; }
KEEP int three(int x) { return x + 7; }
}
int __stdcall DllMain(void*, unsigned long, void*) { return 1; }
"""

COPIES_APP = """
#define API __declspec(dllimport)
#include "copies.h"
using Fn = int (*)(int);
struct Ops { int tag; Fn op; };
volatile int sink;
struct PlainA : Plain {}; struct PlainB : Plain {};
struct ChangedA : Changed {}; struct ChangedB : Changed { KEEP int g(int x) override { return x + 20; } };
struct LeftA : Left {}; struct RightA : Right {};
extern "C" {
KEEP int own(int x) { return x + 30; }
extern const Fn cells_same[2] = {one, one};
extern const Fn cells_two[2] = {one, two};
extern const Fn cells_own[2] = {one, own};
KEEP int slot_same(Plain* p, int x) { return p->g(x) + 1; }
KEEP int slot_own(Changed* p, int x) { return p->g(x) + 2; }
KEEP int slot_two(Root* p, int x) { return p->g(x) + 3; }
KEEP int table_same(int x) { return cells_same[x & 1](x) + 4; }
KEEP int table_two(int x) { return cells_two[x & 1](x) + 5; }
KEEP int table_own(int x) { return cells_own[x & 1](x) + 6; }
KEEP int input_same(Fn f, int x) { return f(x) + 7; }
KEEP int input_two(Fn f, int x) { return f(x) + 8; }
KEEP int input_own(Fn f, int x) { return f(x) + 9; }
KEEP int input_load(Fn f, int x) { return f(x) + 11; }
KEEP int field_same(Ops* p, int x) { return p->op(x) + 10; }
KEEP int first(int x) {
    Ops ops; ops.tag = x; ops.op = one;
    return input_same(one, x) + input_two(one, x) + input_own(one, x) + input_load(three, x) + field_same(&ops, x);
}
KEEP int second(int x) {
    Ops ops; ops.tag = x; ops.op = one;
    return input_same(one, x) + input_two(two, x) + input_own(own, x) + input_load(own, x) + field_same(&ops, x);
}
}
PlainA plain_a; PlainB plain_b; ChangedA changed_a; ChangedB changed_b; LeftA left; RightA right;
int main(int c, char**) {
    return slot_same(c > 1 ? static_cast<Plain*>(&plain_a) : &plain_b, c) + first(c) + second(c) +
           slot_own(c > 1 ? static_cast<Changed*>(&changed_a) : &changed_b, c) + table_same(c) + table_two(c) +
           slot_two(c > 1 ? static_cast<Root*>(&left) : &right, c) + table_own(c);
}
"""

# Site -> what selects the arm, the imported functions among the arms and whether the program has a choice.
COPIES = {"slot_same": ("receiver_slot", {"Plain::g"}, False), "slot_own": ("receiver_slot", {"Changed::g"}, True),
          "slot_two": ("receiver_slot", {"Left::g", "Right::g"}, True),
          "table_same": ("indexed_table", {"one"}, False), "table_two": ("indexed_table", {"one", "two"}, True),
          "table_own": ("indexed_table", {"one"}, True),
          "input_same": ("caller_input", {"one"}, False), "input_two": ("caller_input", {"one", "two"}, True),
          "input_own": ("caller_input", {"one"}, True),
          "input_load": ("caller_input", {"three"}, True), "field_same": ("caller_input", {"one"}, False)}


# Two listed files of one name are two possible providers. The loader takes one of them, so they are not a choice that the
# program makes. Files of different names can both be loaded.
def check_copies(exe, work, opt):
    (work / "copies.h").write_text(COPIES_H, encoding="ascii")
    (work / "lib.cpp").write_text(COPIES_DLL, encoding="ascii")
    (work / "app.cpp").write_text(COPIES_APP, encoding="ascii")
    common = ["cl", "/nologo", "/std:c++20", "/" + opt, "/Z7", "/GS-", "/MD", "/EHsc", "/w"]
    debug = ["/debug:full", "/incremental:no", "/opt:noref,noicf"]
    subprocess.run([*common, "lib.cpp", "/link", *debug, "/dll", "/out:lib.dll", "/export:one", "/export:two"],
                   cwd=work, check=True, timeout=90)
    subprocess.run([*common, "app.cpp", "/link", *debug, "/out:app.exe", "lib.lib"], cwd=work, check=True, timeout=90)
    files = {"first": work / "first" / "lib.dll", "second": work / "second" / "lib.dll", "other": work / "other" / "other.dll"}
    for path in files.values():
        path.parent.mkdir()
        for suffix in (".dll", ".pdb"):
            path.with_suffix(suffix).write_bytes((work / "lib").with_suffix(suffix).read_bytes())
    for name, supplied in (("none", ()), ("one", ("first",)), ("two", ("first", "second")), ("other", ("first", "other"))):
        out = export(exe, work, "copies-" + name, dict.fromkeys(supplied, "pinned"), files=files)
        with closing(sqlite3.connect(out / "index.sqlite")) as db:
            names = dict(db.execute(NAMES))
            sites = {names.get(body): site for site, body in db.execute(
                """SELECT c.site,t.body_id FROM call_site c JOIN transfer_body t USING(image_id,site)
                   WHERE t.role='caller' AND c.image_id='app' AND c.kind IN ('indirect','tail_indirect')""")}
        providers = {i for i in supplied if i != "other"}
        status = {"none": "not_supplied", "two": "ambiguous"}.get(name, "bound")
        for caller, (basis, imported, choice) in COPIES.items():
            row = query(exe, out, dict(question="call-targets", scope="app", site=sites[caller]))[0][0]
            where = (name, opt, caller, row)
            # Two differently named files can both be loaded, each with its own objects of the class.
            choice = choice or (name == "other" and basis == "receiver_slot")
            assert row["runtime_choice"] == choice, where
            assert row["choices"] == [dict(choice_basis=basis, unknown_arms=0 if basis == "indexed_table" else None)] * choice, where
            assert row["proof_status"] == "open" and row["external_boundary"], where
            # What is no choice still shows every candidate and says that the provider is not known.
            outside = row["external_targets"]
            assert {x["provider_status"] for x in outside} == {status}, where
            assert {(x["target_image_id"], names.get(x["body_id"])) for x in outside} == (
                {(i, n) for i in providers for n in imported} if providers else {(None, None)}), where
            assert {t["target_image_id"] for t in row["targets"]} >= providers, where


def check_providers(exe, work):
    for opt in ("Od", "O2"):
        path = work / ("providers-" + opt)
        path.mkdir()
        build(path, opt)
        for mode in ("functions", "audit"):
            check_images(exe, path, mode)
        same = path / "same"
        same.mkdir()
        check_same_entry(exe, same, opt)
        copies = path / "copies"
        copies.mkdir()
        check_copies(exe, copies, opt)
