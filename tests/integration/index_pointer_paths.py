# SPDX-License-Identifier: BSD-2-Clause
"""Native MSVC pointer paths, from an address to the call that uses it. The images are never run."""

from contextlib import closing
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
                "SELECT entry,position,effect FROM parameter_summary ORDER BY 1,2,3")])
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
