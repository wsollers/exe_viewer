# SPDX-License-Identifier: BSD-2-Clause
"""Native MSVC transfer witnesses. Compile and read the images, never run them."""

from contextlib import closing
import json
import sqlite3
import subprocess

from index_control_flow import query, spellings
from index_pointer_paths import build, connect, export


def check_spills(exe, work):
    (work / "spill.cpp").write_text("""
struct Base { virtual int pick(int x) { return x + 1; } };
struct Other : Base { int pick(int x) override { return x + 2; } };
struct Box { int a; Base* field; };
using Method = int (*)(Base*, int);
struct Table { Method pick; };
struct Record { long long tag; Method action; long long count; };
volatile int sink;
Base base;
Other other;
Base* active = &base;
using Fn = int (*)();
extern "C" {
__declspec(noinline) int left() { return 1; }
__declspec(noinline) int right() { return 2; }
__declspec(noinline) int replacement(Base*, int x) { return x + 5; }
__declspec(noinline) void overwrite(Record* r) { r->action = replacement; }
__declspec(noinline) void touch(int x) { sink = x; }
__declspec(noinline) int change_home(Base** p) { *p = &other; return 7; }
__declspec(noinline) int change_global() { active = &other; return 8; }
__declspec(noinline) int changed_home(Base* p) {
    Method action = (*(Table**)p)->pick;
    change_home(&p);
    return action(p, 4) + 1;
}
__declspec(noinline) int changed_global() {
    Method action = (*(Table**)active)->pick;
    change_global();
    return action(active, 4) + 1;
}
__declspec(noinline) int typed_global() { return active->pick(change_global()); }
__declspec(noinline) int escaped(Base* p) {
    Record r;
    r.action = (*(Table**)p)->pick;
    overwrite(&r);
    return r.action(p, 4) + 1;
}
__declspec(noinline) int unexposed(Base* p) {
    Method action = (*(Table**)p)->pick;
    touch(1);
    return action(p, 4) + 1;
}
__declspec(noinline) int by_global(int x) { return active->pick(x); }
__declspec(noinline) int by_call(Base* p) { return p->pick(left()); }
__declspec(noinline) int by_field(Box* p, int x) { return p->field->pick(x); }
__declspec(noinline) int apply(Fn f) { return f(); }
__declspec(noinline) int both(bool n) { return apply(n ? left : right); }
__declspec(noinline) int partial(bool n, Fn f) { return apply(n ? left : f); }
__declspec(noinline) int fifth(int, int, int, int, Fn f) { return f(); }
__declspec(noinline) int stacked(bool n) { return fifth(1, 2, 3, 4, n ? left : right); }
int main() {
    Box b{1, &other};
    return by_global(1)+by_call(&other)+by_field(&b,1)+both(true)+partial(false,right)+stacked(true)
        + escaped(&other) + unexposed(&other) + changed_home(&base) + changed_global() + typed_global();
}
}
""", encoding="ascii")
    for opt in ("O2", "Od"):
        subprocess.run(["cl", "/nologo", "/std:c++20", "/" + opt, "/Z7", "/GS-", "/EHsc", "/MD",
                        "spill.cpp", "/link", "/debug:full", "/incremental:no", "/opt:noref,noicf"],
                       cwd=work, check=True, timeout=60)
        out = work / ("spill-index-" + opt)
        assert subprocess.call([exe, "export", "--mode", "functions", "--image", work / "spill.exe",
                                "--debug", work / "spill.pdb", "--output", out, "--threads", "2",
                                "--shards", "2"], timeout=120) in (0, 3)
        with closing(sqlite3.connect((out / "index.sqlite").as_uri() + "?mode=ro", uri=True)) as db:
            rows = db.execute("""SELECT n.spelling,o.vfptr_load,o.slot_load,o.slot_offset
                FROM call c JOIN instance i ON i.body_id=c.caller_body_id JOIN name n USING(definition_id)
                JOIN call_operand o ON o.image_id=c.image_id AND o.site=c.site
                WHERE n.kind='original' AND n.spelling IN ('escaped','unexposed')
                AND c.transfer_kind='indirect_call' ORDER BY n.spelling""").fetchall()
            escaped, private = rows
            assert escaped == ("escaped", None, None, None), (opt, escaped)
            assert private[0] == "unexposed" and private[1] < private[2] and private[3] == 0, (opt, private)

    out = work / "spill-index-Od"
    with closing(sqlite3.connect((out / "index.sqlite").as_uri() + "?mode=ro", uri=True)) as db:
        changed = db.execute("""SELECT n.spelling,o.receiver_entry,o.slot_offset,c.target_proof,
                a.kind FROM call c JOIN instance i ON i.body_id=c.caller_body_id
                JOIN name n USING(definition_id) JOIN call_operand o ON o.image_id=c.image_id AND o.site=c.site
                JOIN abi_input a ON a.image_id=c.image_id AND a.site=c.site
                WHERE n.kind='original' AND n.spelling IN ('changed_home','changed_global','typed_global')
                AND c.transfer_kind='indirect_call' AND a.bank='gpr' AND a.location_index=0
                ORDER BY n.spelling""").fetchall()
        assert changed == [("changed_global", None, None, None, "global_load"),
                           ("changed_home", None, None, None, "stack_load"),
                           ("typed_global", None, 0, None, "global_load")], changed
        sites = dict(db.execute("""SELECT n.spelling,c.site FROM call c
            JOIN instance i ON i.body_id=c.caller_body_id JOIN name n USING(definition_id)
            WHERE n.kind='original' AND ((n.spelling IN ('by_global','by_call','by_field','apply','typed_global')
                AND c.transfer_kind='indirect_call') OR n.spelling IN ('both','partial','stacked'))"""))
        assert set(sites) == {"by_global", "by_call", "by_field", "apply", "both", "partial", "stacked",
                              "typed_global"}
        assert not db.execute("PRAGMA foreign_key_check").fetchone()
        requests = "".join(json.dumps(dict(request=name, scope="image-1", site=site,
                            question="call-targets", gap_detail="grouped")) + "\n"
                           for name, site in sites.items())
        raw = subprocess.check_output([exe, "query", "--output", out], input=requests.encode(), timeout=60)
        rows = {r["request"]: r for r in map(json.loads, raw.splitlines()) if r["type"] == "result"}
        assert sites.keys() == rows.keys()
        for name in ("by_global", "by_call", "by_field", "typed_global"):
            row = rows[name]
            assert row["flow_status"] == "inferred" and row["proof_status"] == "open", name
            assert {t["spelling"] for t in row["targets"] if t["name_kind"] == "original"} == {
                "Base::pick", "Other::pick"}
            assert row["runtime_choice"] and not row["receiver_table_missing"]
            assert row["receiver_paths"] and all(p["vfptr_load"] < p["slot_load"] < p["spill"] < row["site"]
                                                 for p in row["receiver_paths"])
            if name in ("by_call", "typed_global"):
                assert db.execute("""SELECT count(*) FROM call_operand o JOIN call_site c
                    ON c.image_id=o.image_id AND c.site>o.spill AND c.site<o.site
                    WHERE o.site=? AND o.receiver_entry IS NULL""", (sites[name],)).fetchone() == (1,)
        addresses = dict(db.execute("""SELECT n.spelling,i.start FROM instance i JOIN name n USING(definition_id)
            WHERE n.kind='original' AND n.spelling IN ('left','right')"""))
        assert len(addresses) == 2
        for name in ("both", "partial", "stacked"):
            row = rows[name]
            if name == "stacked":
                args = [a for a in row["stack_argument_paths"] if a["location_index"] == 0]
                actual, = (a for a in row["actual_arguments"] if a["formal_position"] == 4)
                assert actual["bank"] == "stack" and actual["stack_offset"] == 32 and actual["spill"]
            else:
                args = [a for a in row["argument_registers"] if a["position"] == 0]
                assert all(a["kind"] == "selection" for a in args)
                actual, = row["actual_arguments"]
            assert len(args) == 2 and {a["taken"] for a in args} == {0, 1}
            assert args[0]["selector_site"] == args[1]["selector_site"] < actual["definition"]
            assert all(a["operation"].startswith("j") for a in args)
            assert {a["value"] for a in args} == {
                addresses["left"], None if name == "partial" else addresses["right"]}
            assert actual["kind"] == "stack_load" and actual["definition"] and actual["value"] is None
            assert row["flow_status"] == "exact" and not row["runtime_choice"]
        assert {t["spelling"] for t in rows["apply"]["targets"] if t["name_kind"] == "original"} == {
            "left", "right"}
        assert rows["apply"]["runtime_choice"] and rows["apply"]["proof_status"] == "open"


SHARED = """
#define KEEP __declspec(noinline)
struct API Task { virtual ~Task(); virtual int one(int); virtual int three(int, int, int); int v; };
struct API Plan : Task { int one(int) override; int three(int, int, int) override; };
"""

LIBRARY = "#define API __declspec(dllexport)" + SHARED + """
Task::~Task() {}
int Task::one(int x) { return x + 1; }
int Task::three(int a, int b, int c) { return a + b + c; }
int Plan::one(int x) { return x + 2; }
int Plan::three(int a, int b, int c) { return a * b + c; }
"""

# A call saves its target while it evaluates its arguments. In the loop, other
# code passes the address of an array element, at an offset that nobody knows.
LOOPS = "#define API __declspec(dllimport)" + SHARED + """
struct FromTask : Task { int own; };
struct FromPlan : Plan { int own; };
struct Local : Task { int one(int) override; int three(int, int, int) override; };
KEEP int Local::one(int x) { return x * 3 + v; }
KEEP int Local::three(int a, int b, int c) { return a * b + c + v; }
KEEP int help(int x) { return x + 7; }
KEEP int fill(char* p, int n) { p[0] = (char)n; return n; }
Task* shared;
struct Runner {
    Task* task; int kept;
    int none(int); int single(int); int several(int); int field(int); int global(int); int plain(int);
};
#define LOOP(name, call, more) \\
    KEEP int Runner::name(int x) { \\
        char b[64]; int r = 0; \\
        for (int i = 0; i < x; i++) { r += call; r += fill(&b[i], i); more; } \\
        return r; \\
    }
LOOP(none, task->three(i, i + 1, x), )
LOOP(single, task->one(help(i)), )
LOOP(several, task->one(help(help(help(i)))), )
LOOP(field, task->one(help(i)), kept = i)
LOOP(global, shared->one(help(i)), )
KEEP int Runner::plain(int x) { int r = 0; for (int i = 0; i < x; i++) r += task->one(help(i)); return r; }
int main(int n, char**) {
    FromTask a; FromPlan b; Local c;
    Task* all[] = {&a, &b, &c};
    shared = all[(n + 1) % 3];
    Runner r{all[n % 3], 0};
    return r.none(n) + r.single(n) + r.several(n) + r.field(n) + r.global(n) + r.plain(n);
}
"""


def check_saved_targets(exe, work):
    (work / "tasks.cpp").write_text(LIBRARY, encoding="ascii")
    subprocess.run(["cl", "/nologo", "/LD", "/O2", "/MD", "/GS-", "/w", "tasks.cpp"], cwd=work, check=True, timeout=90)
    for opt in ("Od", "O1", "O2"):
        build(work, "saved", LOOPS, opt, "/incremental:no", "tasks.lib")
        out = export(exe, work, "saved", "saved-" + opt)
        with closing(connect(out)) as db:
            sites = dict(db.execute("""SELECT n.spelling,c.site FROM call c
                JOIN instance i ON i.body_id=c.caller_body_id JOIN name n USING(definition_id)
                WHERE n.kind='original' AND n.spelling LIKE 'Runner::%' AND c.transfer_kind='indirect_call'"""))
            assert len(sites) == 6, (opt, sites)
            # The saved word can have changed, so no site has a proof.
            assert not db.execute("SELECT 1 FROM call_answer JOIN virtual_source USING(image_id,site) "
                                  "WHERE status IN ('exact','closed')").fetchone()
        for name, site in sites.items():
            row, = query(exe, out, dict(question="call-targets", site=site))[0]
            method = "three" if name == "Runner::none" else "one"
            suffix = "UEAAHHHH@Z" if method == "three" else "UEAAHH@Z"
            assert spellings(row) == {"Local::" + method}, (opt, name, row)
            assert {x["import_name"] for x in row["external_targets"]} == {
                f"?{method}@{owner}@@{suffix}" for owner in ("Task", "Plan")}, (opt, name, row["external_targets"])
            assert row["runtime_choice"] and row["proof_status"] == "open", (opt, name, row)
            assert not row["destination_location"] and not row.get("receiver_limits"), (opt, name, row)
