"""Which supplied DLL provides an import on a declared Windows target. The images are never run."""

from contextlib import closing
import json
import re
import sqlite3
import struct
import subprocess

from index_control_flow import query
from index_providers import NAMES, digest

PLUG_H = """
#define KEEP __declspec(noinline)
struct API Plug {
    virtual int write(int x);
    virtual int close(int x);
};
"""

PLUG = """
#define API __declspec(dllexport)
#include "plug.h"
KEEP int Plug::write(int x) { return x + BASE + 1; }
KEEP int Plug::close(int x) { return x + BASE + 2; }
extern "C" {
KEEP int work(int x) { return x + BASE + 3; }
KEEP int numbered(int x) { return x + BASE + 4; }
#if BASE == 100
KEEP int only_a(int x) { return x + BASE + 5; }
#endif
}
"""

CORE = """
extern "C" {
__declspec(noinline) int deep(int x) { return x + BASE + 1; }
__declspec(noinline) int contract(int x) { return x + BASE + 2; }
}
"""

LATE = """
extern "C" __declspec(noinline) int late(int x) { return x + BASE; }
"""

# The loader looks for the imports of this image in the system directory only.
STRICT = """
#include <windows.h>
extern "C" {
extern const IMAGE_LOAD_CONFIG_DIRECTORY64 _load_config_used = [] {
    IMAGE_LOAD_CONFIG_DIRECTORY64 c{};
    c.Size = sizeof(c);
    c.DependentLoadFlags = LOAD_LIBRARY_SEARCH_SYSTEM32;
    return c;
}();
__declspec(dllimport) int work(int x);
__declspec(noinline) int strict(int x) { return work(x) + 1; }
}
"""

APP = """
#define API __declspec(dllimport)
#include "plug.h"
extern "C" {
__declspec(dllimport) int work(int x);
__declspec(dllimport) int only_a(int x);
__declspec(dllimport) int numbered(int x);
__declspec(dllimport) int fwd(int x);
__declspec(dllimport) int contract(int x);
__declspec(dllimport) int strict(int x);
int late(int x);
void* __stdcall __delayLoadHelper2(const void*, void**) { return nullptr; }
}
struct Local : Plug { KEEP int write(int x) override { return x + 20; } };
struct Inherit : Plug { int own; };
extern "C" {
KEEP int by_work(int x) { return work(x) + 1; }
KEEP int by_only_a(int x) { return only_a(x) + 1; }
KEEP int by_ordinal(int x) { return numbered(x) + 1; }
KEEP int by_forward(int x) { return fwd(x) + 1; }
KEEP int by_contract(int x) { return contract(x) + 1; }
KEEP int by_strict(int x) { return strict(x) + 1; }
KEEP int by_delay(int x) { return late(x) + 1; }
KEEP int mixed(Plug* p, int x) { return p->write(x) + 1; }
KEEP int only_import(Plug* p, int x) { return p->close(x) + 1; }
int entry(int x) {
    Local local;
    Inherit inherit;
    return by_work(x) + by_only_a(x) + by_ordinal(x) + by_forward(x) + by_contract(x) + by_strict(x) +
           by_delay(x) + mixed(&local, x) + mixed(&inherit, x) + only_import(&local, x) + only_import(&inherit, x);
}
}
"""

CONTRACT = "api-ms-win-peelf-l1-1-0.dll"
CALLS = {"by_work": "work", "by_only_a": "only_a", "by_ordinal": None, "by_forward": "fwd", "by_contract": "contract",
         "by_strict": "strict", "by_delay": "late"}


def build(work):
    (work / "plug.h").write_text(PLUG_H, encoding="ascii")
    (work / "contract.def").write_text(f"LIBRARY {CONTRACT}\nEXPORTS\ncontract\n", encoding="ascii")
    (work / "other.def").write_text("LIBRARY other.dll\nEXPORTS\nwork\n", encoding="ascii")
    (work / "gone.def").write_text("LIBRARY gone.dll\nEXPORTS\nfwd\n", encoding="ascii")
    for stem in ("contract", "other", "gone"):
        subprocess.run(["lib", "/nologo", "/machine:x64", f"/def:{stem}.def", f"/out:{stem}.lib"], cwd=work, check=True,
                       timeout=90)
    plug = ["/export:work", "/export:numbered,@7,NONAME", "/export:fwd=core.deep", "core/core.lib"]
    for image, source, base, name, link in (
            ("core", CORE, 300, "core.dll", ["/export:deep", "/export:contract"]),
            ("core2", CORE, 400, "core.dll", ["/export:deep", "/export:contract"]),
            ("a", PLUG, 100, "plug.dll", ["/export:only_a", *plug]),
            ("b", PLUG, 200, "plug.dll", plug),
            ("late", LATE, 500, "late.dll", ["/export:late"]),
            ("late2", LATE, 600, "late.dll", ["/export:late"]),
            # work leads back to itself, and fwd leads to a module that no context lists.
            ("ring", LATE, 700, "other.dll", ["/export:work=other.work", "/export:fwd=gone.fwd", "other.lib", "gone.lib"]),
            ("strict", STRICT, 0, "strict.dll", ["/export:strict", "a/plug.lib"]),
            ("app", APP, 0, "app.exe", ["a/plug.lib", "strict/strict.lib", "late/late.lib", "contract.lib",
                                        "/delayload:late.dll"])):
        out = work / image
        out.mkdir()
        (out / "code.cpp").write_text(source, encoding="ascii")
        kind = ["/entry:entry", "/subsystem:console"] if image == "app" else ["/dll", "/noentry"]
        subprocess.run(["cl", "/nologo", "/std:c++20", "/O2", "/Z7", "/GS-", "/GR-", "/Zl", "/w", f"/DBASE={base}", "/I.",
                        f"/Fo{image}/code.obj", f"{image}/code.cpp", "/link", "/debug:full", "/opt:noref,noicf",
                        "/incremental:no", "/nodefaultlib", f"/out:{image}/{name}", f"/pdb:{image}/code.pdb", *kind, *link],
                       cwd=work, check=True, timeout=90)
    # The same file for another processor.
    data = bytearray((work / "a/plug.dll").read_bytes())
    struct.pack_into("<H", data, struct.unpack_from("<I", data, 0x3c)[0] + 4, 0xaa64)
    (work / "arm").mkdir()
    (work / "arm/plug.dll").write_bytes(data)
    (work / "arm/code.pdb").write_bytes((work / "a/code.pdb").read_bytes())


FILES = dict(app="app.exe", a="plug.dll", b="plug.dll", loose="plug.dll", arm="plug.dll", core="core.dll", core2="core.dll",
             late="late.dll", late2="late.dll", ring="other.dll", strict="strict.dll")


def image(work, name):
    where = work / ("a" if name == "loose" else name)
    row = dict(id=name, path=str(where / FILES[name]), debug=str(where / "code.pdb"))
    if name != "loose":
        row |= dict(sha256=digest(where / FILES[name]), debug_sha256=digest(where / "code.pdb"))
    return row


def listing(complete=True, path=None, requesters=None, **files):
    row = dict(complete=complete, files={k + ".dll": v for k, v in files.items()})
    return row | ({"path": path} if path else {}) | ({"requesters": requesters} if requesters else {})


SINGLE = ("dll_redirection", "api_sets", "sxs", "loaded_modules", "known_dlls", "application_directory",
          "system_directory", "system16_directory", "windows_directory", "current_directory")
PACKAGED = ("safe_search", "dll_directory", "system16_directory", "windows_directory", "current_directory", "path")


# A target on which every place is known and empty, apart from the given ones. None removes a setting.
def context(name, app=None, system=None, drop=(), **settings):
    row = dict(id=name, application="app", app_type="unpackaged", windows_build=19045, safe_search=True,
               dll_directory=None, path=[],
               delay_load=dict(standard_helper=True, search_changes=False, loaded_modules=listing()),
               **{stage: listing() for stage in SINGLE})
    row |= dict(application_directory=listing(path="C:\\app", **(app or {})),
                system_directory=listing(path="C:\\windows\\system32", **(system or {})))
    row |= settings
    if row["app_type"] != "unpackaged":
        drop = (*drop, *PACKAGED)
    return {k: v for k, v in row.items() if k not in drop}


def manifest(work, name, images, contexts=None):
    row = dict(id="loader", variant="pe", revision="one", images=[image(work, i) for i in images])
    if contexts is not None:
        row["loader_contexts"] = contexts
    path = work / (name + ".json")
    path.write_text(json.dumps(row))
    return path


TABLES = ("loader_context", "loader_location", "loader_file", "loader_hop", "loader_prediction", "image_load_policy")


def export(exe, work, name, images, contexts=None):
    same = []
    # The order of images and contexts, the threads and the shards never select a provider.
    for threads, step in (("1", 1), ("4", -1)):
        out = work / f"{name}-{threads}"
        code = subprocess.call(
            [exe, "export", "--mode", "functions", "--manifest",
             manifest(work, name, images[::step], contexts and contexts[::step]), "--output", out, "--threads", threads,
             "--shards", threads], stdout=subprocess.DEVNULL, timeout=300)
        assert code in (0, 3), code
        with closing(sqlite3.connect(out / "index.sqlite")) as db:
            assert not db.execute("PRAGMA foreign_key_check").fetchall()
            same.append([sorted(db.execute(f"SELECT * FROM {t}").fetchall(), key=repr) for t in (*TABLES, "call_answer")])
    assert same[0] == same[1]
    assert contexts or not any(same[0][:len(TABLES)])
    return out


def providers(exe, out, **fields):
    return query(exe, out, dict(question="import-providers", **fields))[0]


def calls(exe, out):
    with closing(sqlite3.connect(out / "index.sqlite")) as db:
        names = dict(db.execute(NAMES))
        sites = db.execute("""SELECT DISTINCT c.site,t.body_id FROM call_site c JOIN transfer_body t USING(image_id,site)
                              WHERE t.role='caller' AND c.image_id='app' ORDER BY 1""").fetchall()
    wanted = [(names[body], site) for site, body in sites if names.get(body) in {*CALLS, "mixed", "only_import"}]
    assert len(wanted) == len(CALLS) + 2, wanted
    rows = query(exe, out, *(dict(question="call-targets", scope="app", site=site) for _, site in wanted))
    return {name: row for (name, _), [row] in zip(wanted, rows)}


# context, requested name, reason or None, stage, provider and final image
BOTH = dict(app=dict(plug="a"), system=dict(plug="b"))
CORES = dict(plug="a", core="core2")
PRECEDENCE = [
    (context("application", **BOTH), "work", None, "application_directory", "a", "a"),
    (context("system", system=dict(plug="b")), "work", None, "system_directory", "b", "b"),
    (context("safe", system=dict(plug="b"), current_directory=listing(plug="a")), "work", None, "system_directory", "b", "b"),
    (context("unsafe", system=dict(plug="b"), current_directory=listing(plug="a"), safe_search=False), "work", None,
     "current_directory", "a", "a"),
    (context("set-directory", system=dict(plug="b"), dll_directory=listing(plug="a")), "work", None, "dll_directory", "a", "a"),
    (context("no-current", current_directory=listing(plug="a"), path=[listing(), listing(plug="b")], dll_directory="",
             drop=("safe_search",)), "work", None, "path", "b", "b"),
    (context("path-order", path=[listing(path="C:\\1"), listing(path="C:\\2", plug="b"), listing(path="C:\\3", plug="a")]), "work",
     None, "path", "b", "b"),
    (context("known", known_dlls=listing(plug="b"), app=dict(plug="a")), "work", None, "known_dlls", "b", "b"),
    (context("loaded", loaded_modules=listing(plug="b"), known_dlls=listing(plug="a")), "work", None, "loaded_modules", "b", "b"),
    (context("sxs", sxs=listing(plug="b", requesters=dict(app={"PLUG.DLL": "a"})), app=dict(plug="b")), "work", None, "sxs",
     "a", "a"),
    (context("redirected", dll_redirection=listing(plug="a"), sxs=listing(plug="b")), "work", None, "dll_redirection", "a", "a"),
    (context("redirected-known", dll_redirection=listing(plug="a"), known_dlls=listing(plug="b")), "work",
     "redirection_of_known_dll", "dll_redirection", None, None),
    (context("graph", package_graph=[listing(plug="b")], app=dict(plug="a"), windows_build=22631), "work", None,
     "package_graph", "b", "b"),
    (context("graph-old", package_graph=[listing(plug="b")], app=dict(plug="a")), "work", None, "application_directory", "a", "a"),
    (context("graph-unknown", package_graph=[listing(plug="b")], app=dict(plug="a"), drop=("windows_build",)), "work",
     "windows_build_not_declared", "package_graph", None, None),
    (context("packaged", package_graph=[listing()], app_type="packaged_desktop", **BOTH), "work", None,
     "application_directory", "a", "a"),
    (context("uwp", package_graph=[listing(plug="b")], app_type="uwp", app=dict(plug="a"), drop=("sxs",)), "work", None,
     "package_graph", "b", "b"),
    # What is not declared stays unknown, but only where the search gets that far.
    (context("no-sxs", drop=("sxs",), **BOTH), "work", "sxs_not_declared", "sxs", None, None),
    (context("late-gap", drop=("system_directory", "path", "current_directory"), app=dict(plug="a")), "work", None,
     "application_directory", "a", "a"),
    (context("no-system", drop=("system_directory",), path=[listing(plug="b")]), "work", "system_directory_not_declared",
     "system_directory", None, None),
    (context("part", system_directory=listing(False), path=[listing(plug="b")]), "work", "system_directory_incomplete",
     "system_directory", None, None),
    (context("no-safe", drop=("safe_search",), system=dict(plug="b")), "work", "safe_search_not_declared",
     "current_directory", None, None),
    (context("nothing"), "work", "module_not_found", None, None, None),
    # The first file is final, also if it cannot be used.
    (context("unsupplied", app=dict(plug=None), system=dict(plug="b")), "work", "selected_image_not_supplied",
     "application_directory", None, None),
    (context("unpinned", app=dict(plug="loose"), system=dict(plug="b")), "work", "selected_image_unverified",
     "application_directory", "loose", None),
    (context("other-machine", app=dict(plug="arm"), system=dict(plug="b")), "work", "selected_image_incompatible",
     "application_directory", "arm", None),
    (context("no-export", app=dict(plug="b"), system=dict(plug="a")), "only_a", "export_not_recorded",
     "application_directory", "b", None),
    (context("ordinal", **BOTH), 7, None, "application_directory", "a", "a"),
    # The module of a forwarder has its own search.
    (context("forward", app=dict(plug="a"), system=dict(core="core")), "fwd", None, "application_directory", "a", "core"),
    (context("forward-2", app=CORES, system=dict(core="core")), "fwd", None, "application_directory", "a", "core2"),
    (context("forward-open", app=dict(plug="a"), system=dict(core=None)), "fwd", "selected_image_not_supplied",
     "application_directory", "a", None),
    (context("cycle", app=dict(plug="ring", other="ring")), "work", "forwarder_cycle", "application_directory", "ring", None),
    (context("contract", api_sets=dict(complete=True, files={CONTRACT: "core2"}), app=dict(core="core")), "contract", None,
     "api_sets", "core2", "core2"),
    (context("contract-minor", api_sets=dict(complete=True, files={CONTRACT.replace("-0.dll", "-1.dll"): "core"})), "contract",
     "api_set_version_not_listed", "api_sets", None, None),
    (context("contract-none", drop=("api_sets",)), "contract", "api_sets_not_declared", "api_sets", None, None),
    # A delay load happens later, so it needs its own facts.
    (context("delay", app=dict(late="late"), system=dict(late="late2")), "late", None, "application_directory", "late", "late"),
    (context("delay-loaded", app=dict(late="late"), delay_load=dict(standard_helper=True, search_changes=False,
             loaded_modules=listing(late="late2"))), "late", None, "delay_loaded_modules", "late2", "late2"),
    (context("delay-none", drop=("delay_load",), app=dict(late="late")), "late", "delay_load_not_declared", "delay_load",
     None, None),
    (context("delay-hook", app=dict(late="late"), delay_load=dict(standard_helper=False, search_changes=False)), "late",
     "delay_helper_not_standard", "delay_load", None, None),
    (context("delay-search", app=dict(late="late"), delay_load=dict(standard_helper=True, search_changes=True)), "late",
     "delay_search_state_changes", "delay_load", None, None),
    (context("delay-modules", app=dict(late="late"), delay_load=dict(standard_helper=True, search_changes=False)), "late",
     "delay_loaded_modules_not_declared", "delay_loaded_modules", None, None),
    # app.exe and strict.dll search different places, so the first of them decides for both.
    (context("order", app=dict(plug="a", strict="strict"), system=dict(plug="b")), "work", "load_order_dependent",
     "loaded_modules", None, None),
    (context("same", app=dict(strict="strict"), system=dict(plug="b")), "work", None, "system_directory", "b", "b"),
]


def check_precedence(exe, work):
    images = ["a", "app", "arm", "b", "core", "core2", "late", "late2", "loose", "ring", "strict"]
    out = export(exe, work, "precedence", images, [row[0] for row in PRECEDENCE])
    for target, symbol, reason, stage, provider, final in PRECEDENCE:
        key = dict(ordinal=symbol) if isinstance(symbol, int) else dict(name=symbol)
        [row] = providers(exe, out, scope="app", context=target["id"], **key)
        got = (row["reason"], row["stage"], row["provider_image_id"], row["target_image_id"])
        assert got == (reason, stage, provider, final), (target["id"], got)
        assert row["runtime_proof"] is False and row["exhaustive"] is False
        assert row["status"] == ("open" if reason else "predicted"), row
        assert row["confidence"] == (None if reason else "inferred") and bool(row["assumptions"]) == (not reason), row
        assert (row["export_id"] is None) == (row["body_id"] is None) == bool(reason), row
        assert row["phase"] == ("delay" if symbol == "late" else "startup"), row
        assert ("delay_helper_not_hooked" in row["assumptions"]) == (symbol == "late" and not reason), row
        assert row["hops"][0]["image_id"] == provider and row["hops"][-1]["reason"] == reason, row
        named = {c["image_id"] for c in row["candidates"] if c["basis"] == "module_name"}
        assert named == {i for i in images if FILES[i] == row["library"].lower()}, (target["id"], named)
    # The hops keep the identity of each module on the way.
    [row] = providers(exe, out, scope="app", context="forward", name="fwd")
    assert [(h["requester_image_id"], h["module_name"], h["name"], h["image_id"]) for h in row["hops"]] == [
        ("app", "plug.dll", "fwd", "a"), ("a", "core.dll", "deep", "core")], row["hops"]
    # Each candidate keeps its own place, wherever the search stops.
    declared = [("a", "application_directory", 0, "C:\\app", 1), ("b", "system_directory", 0, "C:\\windows\\system32", 1)]
    for target, status, expected in (
            ("path-order", "predicted", [("b", "path", 1, "C:\\2", 1), ("a", "path", 2, "C:\\3", 1)]),
            ("no-sxs", "open", declared), ("application", "predicted", declared)):
        [row] = providers(exe, out, scope="app", context=target, name="work")
        assert row["status"] == status and expected == [
            (c["image_id"], c["stage"], c["position"], c["path"], c["export_recorded"])
            for c in row["candidates"] if c["context_id"]], (target, row)
    assert row["path"] == "C:\\app" and row["basis"] == "declared_loader_context", row
    # An image that the declared process does not reach has no predicted imports.
    [row] = providers(exe, out, scope="strict", context="application")
    assert row["reason"] == "importing_image_load_not_established" and row["phase"] is None, row
    [row] = providers(exe, out, scope="strict", context="same")
    assert (row["status"], row["provider_image_id"]) == ("predicted", "b"), row
    # Pages add up to one row for each import and context.
    everything = providers(exe, out, library="PLUG.dll", name="work", limit=1000)
    assert len(everything) == 2 * len(PRECEDENCE)
    pages, token = [], {}
    while token is not None:
        lines = subprocess.check_output([exe, "query", "--output", out], input=json.dumps(dict(
            request="0", scope="build", question="import-providers", library="PLUG.dll", name="work", limit=7,
            **token)).encode(), timeout=60).splitlines()
        rows = [json.loads(line) for line in lines]
        pages += [r for r in rows if r["type"] == "result"]
        assert not [r for r in rows if r.get("status") == "error"], rows
        after = [r["continuation"] for r in rows if r.get("continuation")]
        token = dict(continuation=after[0]) if after else None
    assert [(r["import_id"], r["context_id"]) for r in pages] == [(r["import_id"], r["context_id"]) for r in everything]


# The declared policy of an image has its own evidence, which shifts the numbers of the rest and the digest.
def meaning(row):
    return re.sub(r":e:\d+", "", json.dumps(row | dict(logical_digest=None), sort_keys=True))


def check_dispatch(exe, work):
    images = ["app", "a", "b", "core", "late"]
    rest = dict(core="core", late="late", strict=None)
    plain = calls(exe, export(exe, work, "undeclared", images))
    declared = calls(exe, export(exe, work, "declared", images, [
        context("one", app=dict(plug="a", **rest), system=dict(plug="b")),
        context("two", app=dict(plug="b", **rest))]))
    for name, before in plain.items():
        after = declared[name]
        assert "loader_predictions" not in before
        predictions = after.pop("loader_predictions")
        # Two providers are not a choice that the program makes. A context does not change that, or hide a candidate.
        assert before["runtime_choice"] == after["runtime_choice"] == (name == "mixed"), (name, before)
        assert meaning(before) == meaning(after), name
        if name in ("mixed", "only_import", "by_work", "by_ordinal"):
            assert [(p["context_id"], p["provider_image_id"], p["status"]) for p in predictions] == [
                ("one", "a", "predicted"), ("two", "b", "predicted")], (name, predictions)
            assert {x["target_image_id"] for x in after["external_targets"]} <= {"a", "b"}, after
    # Without a context there is no order to choose by.
    [row] = providers(exe, work / "undeclared-1", scope="app", name="work")
    assert (row["status"], row["reason"], row["context_id"], row["provider_image_id"]) == (
        "open", "loader_context_not_declared", None, None), row
    assert [c["image_id"] for c in row["candidates"]] == ["a", "b"] and row["hops"] == [], row


def check_proofs(exe, work):
    images = ["app", "a", "core", "late", "ring", "strict"]
    whole = dict(plug="a", core="core", late="late")
    exact = {"by_work", "by_only_a", "by_ordinal", "by_forward", "by_delay"}
    # Only a declared fact that contradicts the unique file name withdraws a proof.
    for name, target, lost in (
            ("none", None, set()),
            ("agrees", context("t", app=whole), set()),
            ("silent", context("t", app=whole, drop=("sxs",)), set()),
            ("partial", context("t", application_directory=listing(False)), set()),
            ("replaced", context("t", app=whole | dict(plug=None)), exact - {"by_delay"}),
            ("forwarder", context("t", app=whole | dict(core=None)), {"by_forward"}),
            # The other module is a known contradiction, although its own forwarders stay open.
            ("diverted", context("t", app=whole | dict(plug="ring", other="ring"), path=[listing(False)]),
             exact - {"by_delay"})):
        rows = calls(exe, export(exe, work, "proof-" + name, images, target and [target]))
        for call in exact:
            proof = (rows[call]["proof_status"], rows[call]["proof_reason"])
            assert proof == (("open", "loader_context_conflict") if call in lost else ("exact", None)), (name, call, proof)
        if name == "diverted":
            reasons = {call: rows[call]["loader_predictions"][0]["reason"] for call in ("by_work", "by_forward")}
            assert reasons == dict(by_work="forwarder_cycle", by_forward="path_incomplete"), reasons


def check_invalid(exe, work):
    good = context("t")
    for number, contexts in enumerate((
            {}, [good, good], [good | dict(application="nobody")], [good | dict(app_type="service")],
            [good | dict(search_order=[])], [good | dict(safe_search="yes")], [good | dict(windows_build=0)],
            [good | dict(system_directory=listing(plug="nobody"))], [good | dict(path=listing())],
            [good | dict(system_directory=dict(files={"C:\\plug.dll": "a"}))],
            [good | dict(system_directory=dict(files={"plug": "a", "PLUG.DLL": "a"}))],
            [good | dict(system_directory=listing(requesters=dict(app={"plug.dll": "a"})))],
            [good | dict(delay_load=dict(hook=True))], [good | dict(app_type="uwp")],
            [context("t", app_type="uwp")])):
        out = work / f"invalid-{number}"
        run = subprocess.run([exe, "export", "--manifest", manifest(work, f"invalid-{number}", ["app", "a"], contexts),
                              "--output", out], capture_output=True, timeout=60)
        assert run.returncode not in (0, 3) and b"loader context" in run.stderr, (number, run)
        assert not (out / "index.sqlite").exists(), number
    out = work / "undeclared-1"
    for fields in (dict(ordinal="7"), dict(site="0"), dict(name="")):
        lines = subprocess.run([exe, "query", "--output", out], input=json.dumps(dict(
            request="0", scope="build", question="import-providers", **fields)).encode(), capture_output=True, timeout=60)
        assert b'"status":"error"' in lines.stdout, (fields, lines)


def check_loader(exe, work):
    path = work / "loader"
    path.mkdir()
    build(path)
    check_precedence(exe, path)
    check_dispatch(exe, path)
    check_proofs(exe, path)
    check_invalid(exe, path)
