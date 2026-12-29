# SPDX-License-Identifier: BSD-2-Clause
"""Native MSVC transfer witnesses. Compile and read the images, never run them."""

from contextlib import closing
import json
import sqlite3
import subprocess


def check_spills(exe, work):
    (work / "spill.cpp").write_text("""
struct Base { virtual int pick(int x) { return x + 1; } };
struct Other : Base { int pick(int x) override { return x + 2; } };
struct Box { int a; Base* field; };
Base base;
Other other;
Base* active = &base;
using Fn = int (*)();
extern "C" {
__declspec(noinline) int left() { return 1; }
__declspec(noinline) int right() { return 2; }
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
    return by_global(1)+by_call(&other)+by_field(&b,1)+both(true)+partial(false,right)+stacked(true);
}
}
""", encoding="ascii")
    subprocess.run(["cl", "/nologo", "/std:c++20", "/Od", "/Z7", "/GS-", "/EHsc", "/MD", "spill.cpp",
                    "/link", "/debug:full", "/incremental:no", "/opt:noref,noicf"], cwd=work,
                   check=True, timeout=60)
    out = work / "spill-index"
    assert subprocess.call([exe, "export", "--mode", "functions", "--image", work / "spill.exe",
                            "--debug", work / "spill.pdb", "--output", out, "--threads", "2",
                            "--shards", "2"], timeout=120) in (0, 3)
    with closing(sqlite3.connect((out / "index.sqlite").as_uri() + "?mode=ro", uri=True)) as db:
        sites = dict(db.execute("""SELECT n.spelling,c.site FROM call c
            JOIN instance i ON i.body_id=c.caller_body_id JOIN name n USING(definition_id)
            WHERE n.kind='original' AND ((n.spelling IN ('by_global','by_call','by_field','apply')
                AND c.transfer_kind='indirect_call') OR n.spelling IN ('both','partial','stacked'))"""))
        assert set(sites) == {"by_global", "by_call", "by_field", "apply", "both", "partial", "stacked"}
        assert not db.execute("PRAGMA foreign_key_check").fetchone()
        requests = "".join(json.dumps(dict(request=name, scope="image-1", site=site,
                            question="call-targets", gap_detail="grouped")) + "\n"
                           for name, site in sites.items())
        raw = subprocess.check_output([exe, "query", "--output", out], input=requests.encode(), timeout=60)
        rows = {r["request"]: r for r in map(json.loads, raw.splitlines()) if r["type"] == "result"}
        assert sites.keys() == rows.keys()
        for name in ("by_global", "by_call", "by_field"):
            row = rows[name]
            assert row["flow_status"] == "inferred" and row["proof_status"] == "open", name
            assert {t["spelling"] for t in row["targets"] if t["name_kind"] == "original"} == {
                "Base::pick", "Other::pick"}
            assert row["runtime_choice"] and not row["receiver_table_missing"]
            assert row["receiver_paths"] and all(p["vfptr_load"] < p["slot_load"] < p["spill"] < row["site"]
                                                 for p in row["receiver_paths"])
            if name == "by_call":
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
