# SPDX-License-Identifier: BSD-2-Clause
"""Virtual calls with alternatives that have no recorded body, on native MSVC images. The images are never run."""

from contextlib import closing
import shutil
import sqlite3
import struct
import subprocess

from index_control_flow import file_offset, query, spellings
from index_providers import NAMES, export

HEADER = """
#define KEEP __declspec(noinline)
struct Base { virtual int f(int x); int tag; };
struct A : Base { int f(int x) override; };
struct B : Base { int f(int x) override; };
struct Two { virtual int f(int x); int tag; };
struct Quiet : Two { int f(int x) override; };
struct API Imp { virtual int g(int x); int tag; };
struct API Imp2 { virtual int h(int x); int tag; };
struct API Imp3 { virtual int g(int x); int tag; };
struct __declspec(novtable) Shape { virtual int k(int x) = 0; int tag; };
struct Pad { virtual int pad(int x); virtual int send(int x); long long p; };
struct API Port { virtual int send(int x); int t; };
struct API Mix : Pad, Port { int send(int x) override; };
"""

LIBRARY = """
#define API __declspec(dllexport)
#include "missing.h"
KEEP int Imp::g(int x) { return x + 1; }
KEEP int Imp2::h(int x) { return x + 2; }
KEEP int Imp3::g(int x) { return x + 3; }
KEEP int Pad::pad(int x) { return x + 4; }
KEEP int Pad::send(int x) { return x + 5; }
KEEP int Port::send(int x) { return x + 6; }
KEEP int Mix::send(int x) { return x + 7; }
int __stdcall DllMain(void*, unsigned long, void*) { return 1; }
"""

# Leaf functions without debug information have no unwind data either, so nothing records their bodies.
QUIET = """
#define API __declspec(dllimport)
#include "missing.h"
int B::f(int x) { return x + 8; }
int Quiet::f(int x) { return x + 9; }
"""

APP = """
#define API __declspec(dllimport)
#include "missing.h"
volatile int sink;
KEEP int Base::f(int x) { return x + 10; }
KEEP int A::f(int x) { return x + 11; }
KEEP int Two::f(int x) { return x + 12; }
KEEP int Pad::pad(int x) { return x + 13; }
KEEP int Pad::send(int x) { return x + 14; }
struct Loc : Imp { KEEP int g(int x) override { return x + 15; } };
struct Inh : Imp { int own; };
struct Loc2 : Imp2 { KEEP int h(int x) override { return x + 16; } };
struct Inh3 : Imp3 { int own; };
struct Circle : Shape { KEEP int k(int x) override { return x + 17; } };
struct Leaf : Mix { int own; };
extern "C" {
KEEP int no_body(Base* p, int x) { return p->f(x) + 1; }
KEEP int only_quiet(B* p, int x) { return p->f(x) + 2; }
KEEP int one_body(Two* p, int x) { return p->f(x) + 3; }
KEEP int base_elsewhere(Imp* p, int x) { return p->g(x) + 4; }
KEEP int base_only(Imp2* p, int x) { return p->h(x) + 5; }
KEEP int inherited(Inh3* p, int x) { return p->g(x) + 6; }
KEEP int abstract_base(Shape* p, int x) { return p->k(x) + 7; }
KEEP int adjusted(Port* p, int x) { return p->send(x) + 8; }
KEEP int all_known(A* p, int x) { return p->f(x) + 9; }
}
int main(int argc, char**) {
    Base base; A a; B b; Two two; Quiet quiet; Loc loc; Inh inh; Loc2 loc2; Inh3 inh3; Circle circle; Leaf leaf;
    Base* p = argc > 3 ? static_cast<Base*>(&b) : argc > 1 ? static_cast<Base*>(&a) : &base;
    Imp* q = argc > 3 ? new Imp : argc > 2 ? static_cast<Imp*>(&inh) : &loc;
    Imp2* r = argc > 2 ? new Imp2 : &loc2;
    sink = no_body(p, argc) + only_quiet(&b, argc) + one_body(argc > 1 ? &quiet : &two, argc) + base_elsewhere(q, argc) +
           base_only(r, argc) + inherited(&inh3, argc) + abstract_base(&circle, argc) + adjusted(&leaf, argc) +
           all_known(&a, argc);
    return sink;
}
"""

# A class with the name of the program's Shape, whose constructor is in a third module. Neither module has a table for it.
SHAPE = """
struct __declspec(novtable) API Shape { Shape(); virtual int k(int x) = 0; int tag; };
int __stdcall DllMain(void*, unsigned long, void*) { return 1; }
"""
PEER = SHAPE + """
struct Square : Shape { int k(int x) override { return x + 18; } };
extern "C" __declspec(dllexport) int use(int x) { return (new Square)->tag + x; }
"""

LEAD = """
struct __declspec(novtable) Shape { virtual int k(int x) = 0; int tag; };
struct Circle : Shape { __declspec(noinline) int k(int x) override { return x + 17; } };
extern "C" __declspec(noinline) int abstract_base(Shape* p, int x) { return p->k(x) + 7; }
int main(int argc, char**) { Circle circle; return abstract_base(&circle, argc); }
"""

CALLERS = {"no_body", "only_quiet", "one_body", "base_elsewhere", "base_only", "inherited", "abstract_base", "adjusted",
           "all_known"}


def answers(exe, out, callers=CALLERS):
    with closing(sqlite3.connect(out / "index.sqlite")) as db:
        names = dict(db.execute(NAMES))
        sites = {names.get(body): site for site, body in db.execute(
            """SELECT c.site,t.body_id FROM call_site c JOIN transfer_body t USING(image_id,site)
               WHERE t.role='caller' AND c.image_id='app' AND c.kind IN ('indirect','tail_indirect')""")}
        # Each selected slot is known, imported or the runtime's trap, or it is unresolved. A bound import is both of
        # the first two.
        assert not db.execute("""SELECT 1 FROM virtual_unresolved u JOIN (
            SELECT set_id,table_evidence_id,slot_evidence_id,receiver_offset FROM virtual_option UNION ALL
            SELECT set_id,table_evidence_id,slot_evidence_id,receiver_offset FROM virtual_import) o
            USING(set_id,table_evidence_id,slot_evidence_id,receiver_offset)""").fetchall()
        assert not db.execute("""SELECT set_id FROM virtual_set g WHERE table_count<>(SELECT count(*) FROM (
            SELECT table_evidence_id FROM virtual_option WHERE set_id=g.set_id UNION
            SELECT table_evidence_id FROM virtual_import WHERE set_id=g.set_id UNION
            SELECT table_evidence_id FROM virtual_unresolved WHERE set_id=g.set_id AND table_evidence_id IS NOT NULL))
            """).fetchall()
    assert callers <= sites.keys(), sites
    return {name: query(exe, out, dict(question="call-targets", scope="app", site=sites[name]))[0][0] for name in callers}


# Known bodies, imports, open slots as (reason, class), classes without a table as (class, module), choice.
def outcome(row):
    gaps = row["unresolved_receivers"]
    slots = {(g["reason"], g["class_name"]) for g in gaps if g["table_evidence_id"]}
    classes = {(g["class_name"], g["library"]) for g in gaps if not g["table_evidence_id"]}
    assert row["unresolved_slot_count"] == len({g["slot_evidence_id"] for g in gaps if g["table_evidence_id"]}), row
    assert row["unrecorded_class_count"] == len({g["class_name"] for g in gaps if not g["table_evidence_id"]}), row
    assert all(g["reason"] == "class_table_not_recorded" for g in gaps if not g["table_evidence_id"]), row
    return (spellings(row), {x["import_name"] for x in row["external_targets"]}, slots, classes, row["runtime_choice"])


def check_answers(exe, out, supplied):
    rows = answers(exe, out)
    # The program takes no member of Shape or Port from another module, so nothing says where their tables are.
    quiet = "target_body_not_identified"
    lib = None if supplied else "lib.dll"
    away = lambda *names: set() if supplied else {(f".?AU{name}@@", lib) for name in names}
    bodies = lambda *names: set(names) if supplied else set()
    expected = {
        "no_body": ({"Base::f", "A::f"}, set(), {(quiet, ".?AUB@@")}, set(), True),
        "only_quiet": (set(), set(), {(quiet, ".?AUB@@")}, set(), False),
        "one_body": ({"Two::f"}, set(), {(quiet, ".?AUQuiet@@")}, set(), False),
        "base_elsewhere": ({"Loc::g"} | bodies("Imp::g"), {"?g@Imp@@UEAAHH@Z"}, set(), away("Imp"), True),
        "base_only": ({"Loc2::h"} | bodies("Imp2::h"), set(), set(), away("Imp2"), supplied),
        "inherited": (bodies("Imp3::g"), {"?g@Imp3@@UEAAHH@Z"}, set(), away("Imp3"), False),
        "abstract_base": ({"Circle::k"}, set(), set(), {(".?AUShape@@", None)}, False),
        "adjusted": (bodies("Port::send", "Mix::send"), {"?send@Mix@@UEAAHH@Z"}, set(),
                     set() if supplied else away("Mix") | {(".?AUPort@@", None)}, supplied),
        "all_known": ({"A::f"}, set(), set(), set(), False)}
    for name, row in rows.items():
        assert outcome(row) == expected[name], (name, outcome(row), expected[name])
        assert row["proof_status"] == "open" and not row["receiver_table_missing"], (name, row)
        known, outside, slots, classes, _ = expected[name]
        assert row["flow_status"] == ("inferred" if known else "external" if outside else "unresolved"), (name, row)
        # One known body is the destination only when nothing shows another alternative.
        alone = name in ("abstract_base", "all_known") or supplied and name == "inherited"
        assert bool(row["destination_location"]) == alone, (name, row["destination_location"])
        assert len({e["body_id"] for e in row["destinations"]}) == len(known), (name, row["destinations"])
        assert row["proof_reason"] == ("receiver_set_incomplete" if known or outside else "receiver_slot_not_resolved"), row
        for gap in row["unresolved_receivers"]:
            assert gap["receiver_offset"] in (0, 16), gap
            if gap["table_evidence_id"]:
                assert gap["target"] and gap["final_target"] and gap["slot"] and gap["table_image_id"] == "app", gap
                assert gap["target_names"] == [f"?f@{gap['class_name'][4:-2]}@@UEAAHH@Z"], gap
            else:
                assert not gap["slot_evidence_id"] and not gap["target"] and not gap["address_point"], gap
                assert (gap["import_id"] is None) == (gap["class_name"] in (".?AUShape@@", ".?AUPort@@")), gap
    return rows


# A walk reports each known body with its own destination and says on the edge what else the call can reach.
def check_walk(exe, out):
    edges = [e for e in query(exe, out, dict(question="walk-functions", name="one_body", direction="callees", depth=1))[0]
             if e["type"] == "result"]
    assert len(edges) == 1 and edges[0]["destination_location"], edges
    assert edges[0]["unresolved_slot_count"] == 1 and "unresolved_receivers" not in edges[0], edges


# Point the descriptor of another module at the slot that Inh3 inherits its function through. The slot then has two
# import records, and neither is the function's.
def check_conflict(exe, work):
    path = work / "app.exe"
    kept = path.read_bytes()
    pe = bytearray(kept)
    word = lambda at: struct.unpack_from("<I", pe, at)[0]
    text = lambda rva: pe[(at := file_offset(pe, rva)):pe.index(b"\0", at)]
    at = file_offset(pe, word(word(0x3C) + 24 + 120))
    found, spare = None, None
    while word(at + 12):
        lookup, slots, count = file_offset(pe, word(at)), word(at + 16), 0
        while entry := struct.unpack_from("<Q", pe, lookup + 8 * count)[0]:
            if not entry >> 63 and text(entry + 2) == b"?g@Imp3@@UEAAHH@Z":
                found = slots + 8 * count
            count += 1
        if count == 1 and text(word(at + 12)) != b"lib.dll":
            spare = at
        at += 20
    assert found and spare, (found, spare)
    struct.pack_into("<I", pe, spare + 16, found)
    try:
        path.write_bytes(pe)
        out = export(exe, work, "missing-conflict", {})
        row = answers(exe, out)["inherited"]
    finally:
        path.write_bytes(kept)
    gaps = [g for g in row["unresolved_receivers"] if g["table_evidence_id"]]
    assert {g["reason"] for g in gaps} == {"ambiguous_import"} and len(gaps) == 2 and row["unresolved_slot_count"] == 1, row
    assert "?g@Imp3@@UEAAHH@Z" in {g["import_name"] for g in gaps} and len({g["library"] for g in gaps}) == 2, gaps
    assert not row["targets"] and not row["external_targets"] and not row["destination_location"] and not row["runtime_choice"], row
    assert row["flow_status"] == "unresolved" and row["proof_status"] == "open", row
    assert row["proof_reason"] == "receiver_slot_not_resolved", row


# Copy a module and change only the machine in its header. Its names, imports and debug identity stay.
def other_machine(path, folder):
    pe = bytearray(path.read_bytes())
    struct.pack_into("<H", pe, struct.unpack_from("<I", pe, 0x3C)[0] + 4, 0xAA64)
    folder.mkdir(exist_ok=True)
    (folder / path.name).write_bytes(pe)
    shutil.copy(path.with_suffix(".pdb"), folder)
    return folder / path.name


# The import of a class says something about a call only if its image, or the module it names, can take part in it.
def check_import_leads(exe, work):
    for name, api, source in (("shape", "dllexport", SHAPE + "Shape::Shape() : tag(1) {}"), ("peer", "dllimport", PEER),
                              ("app", "", LEAD)):
        (work / (name + ".cpp")).write_text((f"#define API __declspec({api})\n" if api else "") + source, encoding="ascii")
        target = ["/out:app.exe"] if name == "app" else ["/dll", f"/out:{name}.dll"]
        subprocess.run(["cl", "/nologo", "/std:c++20", "/Od", "/GS-", "/MD", "/w", "/Z7", name + ".cpp", "/link",
                        "/debug:full", "/incremental:no", "/opt:noref,noicf", *target,
                        *(["shape.lib"] if name == "peer" else [])], cwd=work, check=True, timeout=90)
    peer = dict(peer=other_machine(work / "peer.dll", work / "other"))
    shape = dict(shape=other_machine(work / "shape.dll", work / "other"))
    listed, both = dict(peer="pinned"), dict(peer="pinned", shape="pinned")
    for label, providers, files, library, square in (
            ("alone", {}, {}, None, False), ("same", listed, {}, "shape.dll", True), ("machine", listed, peer, None, False),
            ("digest", dict(peer="wrong"), {}, None, False), ("supplied", both, {}, None, True),
            ("supplied-machine", both, shape, "shape.dll", True)):
        out = export(exe, work, "lead-" + label, providers, "audit", files)
        row = answers(exe, out, {"abstract_base"})["abstract_base"]
        bodies = {"Circle::k"} | ({"Square::k"} if square else set())
        assert outcome(row) == (bodies, set(), set(), {(".?AUShape@@", library)}, square), (label, outcome(row))
        assert bool(row["destination_location"]) == (not square), (label, row["destination_location"])
        # A class without a table does not prevent a proof that assumes a complete build. A lead to a missing module
        # does, and so does an image without verified, complete class records.
        proven = label == "alone"
        assert row["proof_status"] == ("closed" if proven else "open"), (label, row)
        assert row["proof_kind"] == ("receiver_tables" if proven else None), (label, row)
        assert ("build_complete" in row["assumptions"]) == proven, (label, row)


def check_missing(exe, work):
    leads = work / "leads"
    leads.mkdir()
    check_import_leads(exe, leads)
    for opt in ("Od", "O2"):
        path = work / ("missing-" + opt)
        path.mkdir()
        for name, source in (("missing.h", HEADER), ("lib.cpp", LIBRARY), ("quiet.cpp", QUIET), ("app.cpp", APP)):
            (path / name).write_text(source, encoding="ascii")
        common = ["cl", "/nologo", "/std:c++20", "/" + opt, "/GS-", "/MD", "/EHsc", "/w"]
        debug = ["/debug:full", "/incremental:no", "/opt:noref,noicf"]
        for command in ([*common, "/Z7", "lib.cpp", "/link", *debug, "/dll", "/out:lib.dll"],
                        [*common, "/c", "quiet.cpp"],
                        [*common, "/Z7", "app.cpp", "quiet.obj", "/link", *debug, "/out:app.exe", "lib.lib"]):
            subprocess.run(command, cwd=path, check=True, timeout=90)
        for supplied in (False, True):
            out = export(exe, path, f"missing-{supplied}", dict(lib="pinned") if supplied else {})
            check_answers(exe, out, supplied)
            check_walk(exe, out)
        check_conflict(exe, path)
