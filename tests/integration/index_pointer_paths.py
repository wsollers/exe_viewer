# SPDX-License-Identifier: BSD-2-Clause
"""Native MSVC pointer paths, from an address to the call that uses it. The images are never run."""

from contextlib import closing
import hashlib
import json
import shutil
import sqlite3
import subprocess

from index_control_flow import query, spellings

FORWARD = """
using Fn = int (*)(int);
using Raw = unsigned long long;
volatile int sink;
#define KEEP __declspec(noinline)
extern "C" {
KEEP int f0(int x) { return x + 10; }
KEEP int f1(int x) { return x + 11; }
KEEP int f2(int x) { return x + 12; }
KEEP int f3(int x) { return x + 13; }
KEEP int f4(int x) { return x + 14; }
KEEP int f5(int x) { return x + 15; }
KEEP int f6(int x) { return x + 16; }
KEEP int quiet(int x) { sink = x; return x; }
// Three functions pass the pointer on in the register it came in.
KEEP int invoked(Fn f, int x) { return f(x) + 1; }
KEEP int hop1(Fn f, int x) { return invoked(f, x + 1) + 1; }
KEEP int hop2(Fn f, int x) { return hop1(f, x + 1); }
KEEP int hop3(Fn f, int x) { if (x > 3) x = quiet(x); return hop2(f, x) + 1; }
KEEP int first() { return hop3(f0, 1) + 1; }
KEEP int second() { return hop1(f1, 1) + 1; }
// Only the assigned value reaches the call.
KEEP int replaced(Fn f, int x) { quiet(x); f = f2; return only_new(f, x) + 1; }
KEEP int third() { return replaced(f3, 1) + 1; }
// A narrowed value is another value.
KEEP int narrow_use(Fn f, int x) { return f(x) + 1; }
KEEP int narrows(Fn f, int x) { return narrow_use((Fn)(Raw)(unsigned)(Raw)f, x) + 1; }
KEEP int fourth() { return narrows(f4, 1) + 1; }
// Given a function, but never calling it.
KEEP int unused(Fn, int x) { return quiet(x) + 1; }
KEEP int passes(Fn f, int x) { return unused(f, x) + 1; }
KEEP int fifth() { return passes(f5, 1) + 1; }
// The other argument is the one that is called.
KEEP int calls_second(int x, Fn f) { return f(x) + 1; }
KEEP int swaps(Fn f, int x) { return calls_second(x, f) + 1; }
KEEP int sixth() { return swaps(f6, 1) + 1; }
// The address comes back in a register.
KEEP Fn same(Fn f, int x) { quiet(x); return f; }
KEEP int returned(Fn f, int x) { return same(f, x)(x) + 1; }
KEEP int seventh() { return returned(f3, 1) + 1; }
struct Object { int value; KEEP int read() { return quiet(value); } KEEP int again() { return read() + 1; } };
Object object;
int main(int argc, char**) {
    return first() + second() + third() + fourth() + fifth() + sixth() + seventh() + object.again() + argc;
}
}
""".replace("KEEP int replaced", "KEEP int only_new(Fn f, int x) { return f(x) + 1; }\nKEEP int replaced")

# None means that the value was not followed, which is not a claim of absence.
FORWARDED = {"invoked": {"f0", "f1"}, "only_new": {"f2"}, "narrow_use": set(), "calls_second": {"f6"},
             "returned": {"f3"}}


def build(work, stem, source, opt, *link):
    (work / (stem + ".cpp")).write_text(source, encoding="ascii")
    subprocess.run(["cl", "/nologo", "/std:c++20", "/" + opt, "/Z7", "/GS-", "/MD", "/EHsc", "/w", stem + ".cpp",
                    "/link", "/debug:full", "/opt:noref,noicf", *link], cwd=work, check=True, timeout=90)


# The same rows whatever the number of workers.
def export(exe, work, stem, name, mode="functions"):
    same = []
    for threads in ("1", "4"):
        out = work / f"{name}-{threads}"
        assert subprocess.call([exe, "export", "--mode", mode, "--image", work / (stem + ".exe"), "--debug",
                                work / (stem + ".pdb"), "--output", out, "--threads", threads, "--shards", threads],
                               timeout=180) in (0, 3)
        with closing(connect(out)) as db:
            assert not db.execute("PRAGMA foreign_key_check").fetchone()
            same.append([db.execute(q).fetchall() for q in (
                "SELECT site,status,reason,proof_kind FROM call_answer ORDER BY 1",
                "SELECT site,target,kind FROM pointer_target ORDER BY 1,2,3",
                "SELECT entry,position,effect FROM parameter_summary ORDER BY 1,2,3",
                "SELECT s.site,s.shared,g.identity,g.enclosing,g.table_count,g.excluded_tables,p.target "
                "FROM virtual_source s JOIN virtual_set g USING(set_id) LEFT JOIN virtual_path p "
                "USING(image_id,site) ORDER BY 1,2,3,4,5,6,7")])
    assert same[0] == same[1], name
    return out


def connect(out):
    return sqlite3.connect((out / "index.sqlite").as_uri() + "?mode=ro", uri=True)


# One answer for each indirect call, by the name of the function that holds it.
def answers(exe, out, names):
    with closing(connect(out)) as db:
        sites = [row for row in db.execute("""SELECT DISTINCT n.spelling,c.site FROM call c
            JOIN instance i ON i.body_id=c.caller_body_id JOIN name n USING(definition_id)
            WHERE n.kind='original' AND c.transfer_kind LIKE 'indirect%' ORDER BY 2""") if row[0] in names]
    rows = query(exe, out, *(dict(question="call-targets", site=site) for _, site in sites))
    result = {}
    for (name, _), (row,) in zip(sites, rows):
        result.setdefault(name, []).append(row)
    assert set(result) == set(names), set(names) - set(result)
    return result


def check_forwarding(exe, work):
    for opt, link in (("O2", "/incremental:no"), ("Od", "/incremental:no"), ("Od", "/incremental")):
        build(work, "forward", FORWARD, opt, link)
        label = (opt, link)
        out = export(exe, work, "forward", f"forward-{opt}-{link[1:].replace(':', '-')}")
        for name, rows in answers(exe, out, FORWARDED).items():
            for row in rows:
                assert spellings(row) == FORWARDED[name], (label, name, row)
                assert row["proof_status"] == "open", (label, name, row)
                assert row["runtime_choice"] == (name == "invoked"), (label, name, row)
        with closing(connect(out)) as db:
            # An object or a pointer that no callee uses gets no row of its own.
            assert not db.execute("""SELECT 1 FROM pointer_fact f JOIN evidence e ON e.id=f.evidence_id
                JOIN instance i ON i.start=f.entry JOIN name n USING(definition_id)
                WHERE e.method='abi_input' AND n.spelling IN ('passes','Object::again')""").fetchone(), label
            called = {name for name, in db.execute("""SELECT n.spelling FROM callback_invocation v
                JOIN instance i ON i.body_id=v.body_id JOIN name n USING(definition_id) WHERE n.kind='original'""")}
            assert "f5" not in called and {"f0", "f1", "f2"} <= called, (label, called)


EVIDENCE = """
#include <windows.h>
using Fn = int (*)(int);
volatile int sink;
#define KEEP __declspec(noinline)
extern "C" {
KEEP int quiet(int x) { sink = x; return x; }
KEEP int leaf0(int x) { return x + 10; }
KEEP int leaf1(int x) { return x + 11; }
KEEP int leaf2(int x) { return x + 12; }
KEEP int in_unread(int x) { return x + 13; }
KEEP int only_called(int x) { return x + 14; }
KEEP int called_too(int x) { return x + 15; }
KEEP int pushed(Fn f) { return sink = f != nullptr; }
// An address in an instruction, in a table that is indexed and in one that is not read.
KEEP int takes() { return pushed(leaf0) + 1; }
extern Fn const indexed[];
Fn const indexed[] = {leaf1, leaf2};
KEEP int picks(unsigned n) { return indexed[n & 1](3) + 1; }
struct Ops { int id; Fn run; };
extern Ops unread[];
Ops unread[] = {{1, in_unread}, {2, called_too}};
__declspec(dllexport) int exported(int x) { return quiet(x) + 1; }
void NTAPI on_thread(void*, DWORD, void*) { quiet(7); }
KEEP int early() { return quiet(9); }
KEEP int with_handler(int n) { __try { quiet(100 / n); } __except (1) { quiet(2); } return n; }
KEEP const int* data_address() { static const int text[] = {1, 2}; return text + (sink & 1); }
int main(int argc, char**) { return takes() + picks(argc) + with_handler(argc) + *data_address() + only_called(argc) + called_too(argc); }
}
int started = early();
#pragma comment(linker, "/include:_tls_used")
#pragma comment(linker, "/include:unread")
#pragma comment(linker, "/include:on_thread_entry")
#pragma const_seg(".CRT$XLB")
extern "C" const PIMAGE_TLS_CALLBACK on_thread_entry = on_thread;
#pragma const_seg()
"""


# Functions mode reads what audit mode does about recorded functions, except for
# data that no instruction or relocation leads to.
def check_evidence(exe, work):
    facts = """SELECT u.site,u.kind,b.entry FROM address_use u
        LEFT JOIN thunk t ON t.image_id=u.image_id AND t.start=u.target
        JOIN body_entry b ON b.entry=coalesce(t.target,u.target)
        WHERE u.kind IN ('lea','mov_immediate','relocation')"""
    taken = {"exported": {"export"}, "leaf0": {"lea"}, "leaf1": {"relocation"}, "leaf2": {"relocation"},
             "in_unread": {"relocation"}, "called_too": {"relocation"}, "on_thread": {"relocation"}}
    for opt, link in (("O2", "/incremental:no"), ("Od", "/incremental")):
        build(work, "evidence", EVIDENCE, opt, link)
        outs = {m: export(exe, work, "evidence", f"evidence-{opt}-{m}", m) for m in ("functions", "audit")}
        rows = {}
        for mode, out in outs.items():
            with closing(connect(out)) as db:
                rows[mode] = [set(db.execute(q)) for q in (
                    facts, "SELECT kind,target FROM root", "SELECT kind,name,body_id FROM function_root")]
                known = {rva for rva, in db.execute("SELECT entry FROM body_entry UNION SELECT start FROM thunk")}
                targets = {rva for rva, in db.execute("SELECT target FROM address_use WHERE kind<>'data_slot'")}
                # A data address or a label inside a function says nothing about a function.
                assert mode == "audit" or targets <= known, (opt, targets - known)
        assert rows["functions"] == rows["audit"], (opt, [f ^ a for f, a in zip(rows["functions"], rows["audit"])])
        assert {"entry", "export", "initializer"} <= {r[0] for r in rows["functions"][2]}, (opt, rows["functions"][2])
        names = [*taken, "only_called", "data_address"]
        found = query(exe, outs["functions"], *(dict(question="address-uses-of", name=n) for n in names))
        for name, uses in zip(names, found):
            kinds = {r["kind"] for r in uses if r["type"] == "result"}
            assert taken.get(name, set()) <= kinds and (name in taken) == bool(kinds), (opt, name, uses)
            assert all(r["evidence_scope"] == "recorded_functions" for r in uses if r["type"] == "result")
        census, = query(exe, outs["functions"], dict(question="no-other-callers", name="only_called"))
        assert not census[0]["no_other_callers"] and census[0]["reason"] == "function_scope_only", census


STORED = """
#include <stdlib.h>
using Fn = int (*)(int);
volatile int sink;
#define KEEP __declspec(noinline)
struct Box { int tag; Fn fn; };
extern "C" {
KEEP int f0(int x) { return x + 10; }
KEEP int f1(int x) { return x + 11; }
KEEP int f2(int x) { return x + 12; }
KEEP int f3(int x) { return x + 13; }
KEEP int f4(int x) { return x + 14; }
KEEP int f5(int x) { return x + 15; }
KEEP int f6(int x) { return x + 16; }
KEEP int quiet(int x) { sink = x; return x; }
// A callee can replace what the caller stored.
KEEP void refill(Box* b, int x) { if (x) b->fn = f1; }
KEEP int overwritten(int x) { Box b; b.tag = x; b.fn = f0; refill(&b, x); return b.fn(x) + 1; }
// The second store replaces the first. The third comes too late.
KEEP int late_use(Box* b, int x) { return b->fn(x) + 1; }
KEEP int late(int x) { Box b; b.fn = f5; quiet(x); b.fn = f6; b.tag = late_use(&b, x); b.fn = f4; return b.tag + quiet(x) + (b.fn != 0); }
// Two objects of one type: only one of them reaches the call.
KEEP int one_box(Box* b, int x) { return b->fn(x) + 1; }
KEEP int no_call(Box* b, int x) { return quiet(b->tag + x) + 1; }
KEEP int apart(int x) { Box a, b; a.tag = b.tag = x; a.fn = f2; b.fn = f3; return one_box(&a, x) + no_call(&b, x); }
// Two callers that each hold their own object.
KEEP int any_box(Box* b, int x) { return b->fn(x) + 1; }
KEEP int box0(int x) { Box b; b.tag = x; b.fn = f0; return any_box(&b, x) + 1; }
KEEP int box1(int x) { Box b; b.tag = x; b.fn = f1; return any_box(&b, x) + 1; }
// Two stores to one place say that either value may be there, not that both are used.
Fn hook;
KEEP void set_hook(Fn f) { hook = f; }
KEEP int fire_hook(int x) { return hook(x) + 1; }
KEEP void hooks(int x) { set_hook(f0); if (x) set_hook(f1); sink = x; }
// A fixed read can see every indexed write covering its word, including the last word.
Fn slots[5];
KEEP void put_wide(unsigned i) { slots[i & 3] = f2; }
KEEP void put_narrow(unsigned i) { slots[i & 1] = f3; }
KEEP int fire_both(int x) { return slots[1](x) + 1; }
KEEP int fire_last(int x) { return slots[3](x) + 1; }
KEEP int fire_outside(int x) { return slots[4](x) + 1; }
// Stored, and never called.
Box forgotten;
KEEP void remember(Fn f) { forgotten.fn = f; }
KEEP int forget(int x) { remember(f5); return forgotten.fn != 0; }
// The object comes from a call.
Box shared_box;
KEEP Box* find_box(int x) { quiet(x); return &shared_box; }
KEEP void fill_box(Fn f, int x) { shared_box.fn = f; sink = x; }
KEEP int found(int x) { return find_box(x)->fn(x) + 1; }
KEEP Box* make_box(Fn f) { Box* b = (Box*)malloc(sizeof(Box)); b->tag = 1; b->fn = f; return b; }
KEEP int made(int x) { Box* b = make_box(f3); int r = b->fn(x); free(b); return r; }
// The pointer comes back from a call that was given it in an object.
KEEP Fn content(Box* b) { quiet(b->tag); return b->fn; }
KEEP int fetched(int x) { Box b; b.tag = x; b.fn = f4; return content(&b)(x) + 1; }
}
// The classes differ and the offsets agree.
struct Widget { int tag; Fn fn; KEEP void set(Fn f) { fn = f; } KEEP int fire(int x) { return fn(x) + 1; } };
struct Gadget { int tag; Fn fn; KEEP void set(Fn f) { fn = f; } KEEP int fire(int x) { return fn(x) + 1; } };
Widget* widgets[2]; Gadget* gadgets[2];
struct Base { virtual int go(int x) { return x + 1; } virtual int stop(int x) { return x + 2; } };
struct Derived : Base { int go(int x) override { return x + 3; } int stop(int x) override { return x + 4; } };
// The table is read before the branch and the call comes after it.
KEEP int branch_arg(Base* b, int x) { return b->stop(x > 3 ? x : quiet(x)) + 1; }
int main(int argc, char**) {
    Base base; Derived derived;
    for (int i = 0; i < 2; ++i) { widgets[i] = new Widget; gadgets[i] = new Gadget; }
    widgets[argc & 1]->set(f4); gadgets[argc & 1]->set(f5);
    hooks(argc); fill_box(f2, argc);
    return overwritten(argc) + late(argc) + apart(argc) + box0(argc) + box1(argc) + fire_hook(argc) + forget(argc) +
           found(argc) + made(argc) + fetched(argc) + widgets[1]->fire(argc) + gadgets[1]->fire(argc) +
           branch_arg(&base, argc) + branch_arg(&derived, argc);
}
"""


# The bodies, whether they are alternatives of the caller, and how the value arrived.
TRACKED = {"overwritten": ({"f0", "f1"}, False, "frame"), "late_use": ({"f6"}, False, "field"),
           "one_box": ({"f2"}, False, "field"), "any_box": ({"f0", "f1"}, True, "field"),
           "fire_hook": ({"f0", "f1"}, False, "global"), "found": ({"f2"}, False, "result_field"),
           "made": ({"f3"}, False, "result_field"), "fetched": ({"f4"}, False, "return_value"),
           "Widget::fire": ({"f4"}, False, "field_writer"), "Gadget::fire": ({"f5"}, False, "field_writer")}


def check_stored(exe, work):
    for opt in ("O2", "Od"):
        build(work, "stored", STORED, opt, "/incremental:no")
        out = export(exe, work, "stored", f"stored-{opt}")
        tracked = TRACKED.copy()
        # Only /O2 emits direct global reads for the constant array indices.
        if opt == "O2":
            tracked["fire_both"] = ({"f2", "f3"}, False, "global")
            tracked["fire_last"] = ({"f2"}, False, "global")
        found = answers(exe, out, [*tracked, "branch_arg", "fire_outside"])
        for name, (bodies, choice, kind) in tracked.items():
            row, = [r for r in found[name] if not r["requested_import"]]
            assert spellings(row) == bodies, (opt, name, row)
            assert row["proof_status"] == "open" and row["runtime_choice"] == choice, (opt, name, row)
            assert {p["kind"] for p in row["pointer_paths"]} == {kind}, (opt, name, row["pointer_paths"])
        row, = found["fire_outside"]
        assert not row["targets"] and not row["pointer_paths"], (opt, row)
        if opt == "O2":
            assert row["reason"] == "global_writes_incomplete", row
        row, = found["branch_arg"]
        assert spellings(row) == {"Base::stop", "Derived::stop"} and row["proof_status"] == "open", (opt, row)
        # Storing a function is not calling it, and neither is knowing who writes to such a field.
        with closing(connect(out)) as db:
            called = {name for name, in db.execute("""SELECT n.spelling FROM callback_invocation v
                JOIN instance i ON i.body_id=v.body_id JOIN name n USING(definition_id) WHERE n.kind='original'""")}
        assert {"f0", "f1", "f2", "f3", "f6"} <= called and "f5" not in called, (opt, called)


DEEP = """
using Fn = int (*)(int);
volatile int sink;
#define KEEP __declspec(noinline)
struct Node { Node* next; Fn fn; };
extern "C" {
KEEP int f0(int x) { return x + 10; }
KEEP int f1(int x) { return x + 11; }
KEEP int quiet(int x) { sink = x; return x; }
// The value for the far call is five loads away from the start, one more than the search follows.
KEEP int far_call(Fn f, int x) { return f(x) + 1; }
KEEP int far1(Node* n, int x) { return far_call(n->fn, x) + 1; }
KEEP int far2(Node* n, int x) { return far1(n->next, x) + 1; }
KEEP int far3(Node* n, int x) { return far2(n->next, x) + 1; }
KEEP int far4(Node* n, int x) { return far3(n->next, x) + 1; }
KEEP int far5(Node* n, int x) { return far4(n->next, x) + 1; }
KEEP int near_call(Fn f, int x) { return f(x) + 1; }
KEEP int near1(Node* n, int x) { return near_call(n->fn, x) + 1; }
KEEP int near2(Node* n, int x) { return near1(n->next, x) + 1; }
}
Node nodes[6];
int main(int argc, char**) {
    for (int i = 0; i < 5; ++i) { nodes[i].next = &nodes[i + 1]; nodes[i].fn = f1; }
    nodes[5].fn = f1; quiet(argc);
    return far_call(f0, argc) + far5(nodes, argc) + near_call(f0, argc) + near2(nodes, argc);
}
"""


# A search that stops at its limit says so wherever its answer is shown.
def check_limits(exe, work):
    for opt in ("O2", "Od"):
        build(work, "deep", DEEP, opt, "/incremental:no")
        out = export(exe, work, "deep", f"deep-{opt}")
        rows = answers(exe, out, ["far_call", "near_call"])
        (far,), (near,) = rows["far_call"], rows["near_call"]
        for row in (far, near):
            assert "f0" in spellings(row) and row["proof_status"] == "open", (opt, row)
        with closing(connect(out)) as db:
            image, = db.execute("SELECT id FROM image").fetchone()
        limit = ("pointer_paths", "pointer_path_limit")
        at = {far["site"]: True, near["site"]: False}
        asked = [(dict(question=q, site=site), shown) for q in ("call-targets", "pointer-writes")
                 for site, shown in at.items()]
        asked += [(dict(question="callback-invocations", scope=image, site=far["site"]), True),
                  (dict(question="callers-of", scope=image, name="f1"), True),
                  (dict(question="no-other-callers", scope=image, name="f1"), True),
                  (dict(question="caller-inventory"), True),
                  (dict(question="walk-functions", scope=image, name="f1", direction="callers", depth=2,
                        limit=9), True)]
        for request, shown in asked:
            for detail in ({}, {"gap_detail": "grouped"}):
                summary = summarize(exe, out, {**request, **detail})
                found = [g for g in summary["gaps"] if (g["family"], g["code"]) == limit]
                assert bool(found) == shown, (opt, request, detail, summary["gaps"])
                assert detail or {g["start"] for g in found} <= {far["site"]}, (opt, request, found)
                assert not detail or [g["occurrences"] for g in found] == [1] * shown, (opt, request, found)


# The callee lives in a DLL, and a search that stops at its limit in either image.
CORE = """
#define API extern "C" __declspec(dllexport) __declspec(noinline)
using Fn = int (*)(int);
struct Node { Node* next; Fn fn; };
volatile int sink;
API int f1(int x) { sink = x; return x + 11; }
API int leaf(int x) { sink = x; return x + 12; }
API int far_call(Fn f, int x) { return f(x) + 1; }
API int far1(Node* n, int x) { return far_call(n->fn, x) + 1; }
API int far2(Node* n, int x) { return far1(n->next, x) + 1; }
API int far3(Node* n, int x) { return far2(n->next, x) + 1; }
API int far4(Node* n, int x) { return far3(n->next, x) + 1; }
API int far5(Node* n, int x) { return far4(n->next, x) + 1; }
API int run_core(Node* n, int x) { return far5(n, x) + far_call(leaf, x) + 1; }
"""
OUTER = """
#define API extern "C" __declspec(dllimport)
#define KEEP extern "C" __declspec(noinline)
using Fn = int (*)(int);
struct Node { Node* next; Fn fn; };
API int f1(int); API int leaf(int); API int run_core(Node*, int);
Node nodes[6];
volatile int sink;
KEEP int own(int x) { sink = x; return x + 1; }
KEEP int uses_leaf(int x) { return leaf(x) + 1; }
KEEP int deep_call(Fn f, int x) { return f(x) + 1; }
KEEP int deep1(Node* n, int x) { return deep_call(n->fn, x) + 1; }
KEEP int deep2(Node* n, int x) { return deep1(n->next, x) + 1; }
KEEP int deep3(Node* n, int x) { return deep2(n->next, x) + 1; }
KEEP int deep4(Node* n, int x) { return deep3(n->next, x) + 1; }
KEEP int deep5(Node* n, int x) { return deep4(n->next, x) + 1; }
KEEP int into_core(int x) { return run_core(nodes, x) + 1; }
KEEP int near_only(int x) { return own(x) + 1; }
int main(int argc, char**) {
    for (int i = 0; i < 5; ++i) { nodes[i].next = &nodes[i + 1]; nodes[i].fn = f1; }
    nodes[5].fn = f1;
    return uses_leaf(argc) + deep5(nodes, argc) + deep_call(own, argc) + into_core(argc) + near_only(argc);
}
"""


# A walk crosses images, so it also says what was lost in the images where it can miss a call.
def check_walk_limits(exe, work):
    for opt in ("O2", "Od"):
        build(work, "core", CORE, opt, "/dll", "/out:core.dll", "/incremental:no")
        build(work, "outer", OUTER, opt, "/incremental:no", "core.lib")
        manifest = work / f"walk-{opt}.json"
        manifest.write_text(json.dumps(dict(id="walk", variant="pe", revision="one", images=[
            dict(id=stem, path=str(path), sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
                 debug=str(path.with_suffix(".pdb")))
            for stem, path in (("core", work / "core.dll"), ("outer", work / "outer.exe"))])))
        out = work / f"walk-{opt}"
        assert subprocess.call([exe, "export", "--mode", "functions", "--manifest", manifest, "--output", out],
                               stdout=subprocess.DEVNULL, timeout=180) in (0, 3)
        limit = ("pointer_paths", "pointer_path_limit")
        with closing(connect(out)) as db:
            lost = dict(db.execute("SELECT image_id,start FROM gap WHERE family=? AND code=?", limit))
        assert set(lost) == {"core", "outer"}, (opt, lost)

        def walk(scope, name, direction, depth):
            return dict(question="walk-functions", scope=scope, name=name, direction=direction, depth=depth)
        both = {"core", "outer"}
        for request, images in (
                (walk("core", "f1", "callers", 1), both),
                (walk("core", "leaf", "callers", 2), both),
                (dict(question="callers-of", scope="core", name="f1"), both),
                # The first call leaves the image. The bodies behind it are not opened at that depth.
                (walk("outer", "into_core", "callees", 1), {"outer"}),
                (walk("outer", "into_core", "callees", 2), both),
                (walk("outer", "near_only", "callees", 3), {"outer"}),
                (walk("core", "run_core", "callees", 3), {"core"}),
                (dict(question="call-targets", scope="outer", site=lost["outer"]), {"outer"}),
                (dict(question="call-targets", scope="core", site=lost["core"]), {"core"})):
            for detail in ({}, {"gap_detail": "grouped"}):
                summary = summarize(exe, out, {**request, **detail})
                assert {g["image_id"] for g in summary["gaps"]
                        if (g["family"], g["code"]) == limit} == images, (opt, request, detail, summary["gaps"])
        # The calls beside a symbol are the first step of the same walk.
        row = json.dumps(dict(request="symbol", scope="core", question="symbol-detail", name="leaf"))
        raw = subprocess.check_output([exe, "query", "--output", out, "--image", work / "core.dll", "--debug",
                                       work / "core.pdb"], input=row.encode(), timeout=60)
        result, summary = map(json.loads, raw.splitlines())
        assert "outer" in {c["image_id"] for c in result["structural_calls"]["incoming"]}, (opt, result)
        assert {g["image_id"] for g in summary["gaps"] if (g["family"], g["code"]) == limit} == both, (opt, summary)
        # Only the losses that can hide a call are taken from the other image.
        summary = summarize(exe, out, walk("core", "f1", "callers", 1))
        own = [g for g in summarize(exe, out, walk("core", "f1", "callees", 1))["gaps"] if g["image_id"] == "core"]
        assert [g for g in summary["gaps"] if g["image_id"] == "core"] == own, (opt, own)

        # An earlier version stored these gaps beside a view that does not name them.
        incoming = [walk("core", "f1", "callers", 1), dict(question="callers-of", scope="core", name="f1"),
                    dict(question="caller-inventory", scope="core", name="f1"),
                    dict(question="no-other-callers", scope="core", name="f1"),
                    dict(question="symbol-detail", scope="core", name="leaf"),
                    dict(question="call-targets", scope="outer", site=lost["outer"]),
                    dict(question="call-targets", scope="outer", site="0x1")]
        requests = [{**request, **detail} for request in incoming for detail in ({}, {"gap_detail": "grouped"})]
        def losses(index):
            inputs = ["--image", work / "core.dll", "--debug", work / "core.pdb"]
            lines = "".join(json.dumps(dict(request="old", **request)) + "\n" for request in requests)
            raw = subprocess.check_output([exe, "query", "--output", index, *inputs], input=lines.encode(), timeout=60)
            return [row["gaps"] for row in map(json.loads, raw.splitlines()) if "gaps" in row]
        old = work / f"walk-old-{opt}"
        shutil.copytree(out, old)
        with closing(sqlite3.connect(old / "index.sqlite")) as db:
            view = db.execute("SELECT sql FROM sqlite_schema WHERE name='caller_gap'").fetchone()[0]
            assert view.count(",'pointer_paths'") == 1, view
            db.execute("DROP VIEW caller_gap")
            db.execute(view.replace(",'pointer_paths'", ""))
            db.commit()
        manifest = json.loads((old / "manifest.json").read_bytes())
        manifest["sha256"] = hashlib.sha256((old / "index.sqlite").read_bytes()).hexdigest()
        (old / "manifest.json").write_text(json.dumps(manifest))
        now, then = losses(out), losses(old)
        assert len(now) == len(requests) and now == then, (opt, now, then)
        for request, gaps in zip(requests, then):
            found = sorted(g["image_id"] for g in gaps if (g["family"], g["code"]) == limit)
            assert found == ([] if request.get("site") == "0x1" else ["outer"] if "site" in request
                             else ["core", "outer"]), (opt, request, found)


def summarize(exe, out, request):
    line = json.dumps({"request": "limit", "scope": "build", **request}) + "\n"
    raw = subprocess.check_output([exe, "query", "--output", out], input=line.encode(), timeout=60)
    summary = json.loads(raw.splitlines()[-1])
    assert summary["type"] == "summary" and summary["status"] != "error", summary
    return summary
