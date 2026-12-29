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
def export(exe, work, name, providers, mode="functions"):
    images = []
    for stem, how in {"app": "pinned", **providers}.items():
        path = work / (stem + (".exe" if stem == "app" else ".dll"))
        row = dict(id=stem, path=str(work / "absent" / path.name if how == "missing" else path),
                   debug=str(work / (stem + ".pdb")))
        if how in ("pinned", "wrong"):
            row |= dict(sha256=digest(path) if how == "pinned" else "0" * 64,
                        debug_sha256=digest(work / (stem + ".pdb")))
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
                "SELECT image_id,start,kind,resolution FROM thunk ORDER BY 1,2,3,4")])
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


def check_providers(exe, work):
    for opt in ("Od", "O2"):
        path = work / ("providers-" + opt)
        path.mkdir()
        build(path, opt)
        for mode in ("functions", "audit"):
            check_images(exe, path, mode)
