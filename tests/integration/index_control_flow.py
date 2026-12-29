# SPDX-License-Identifier: BSD-2-Clause
"""Native MSVC control-flow witnesses. Compile and read the images, never run them."""

from contextlib import closing
import json
import sqlite3
import struct
import subprocess

SOURCE = """
using Fn = int (*)();
volatile int sink;
extern "C" {
__declspec(noinline) int f0() { return 10; }
__declspec(noinline) int f1() { return 11; }
__declspec(noinline) int f2() { return 12; }
__declspec(noinline) void quiet(int x) { sink = x; }
__declspec(noinline) void may_throw(int n) { if (n > 1) throw n; }
__declspec(noinline) int recover(int n) { return n * 3; }
// A case label is a second way into the code after it.
__declspec(noinline) int fallthrough(int k) {
    Fn fn = f0;
    switch (k) {
    case 1: fn = f1;
    case 2: return fn();
    case 3: return 5; case 4: return 9; case 5: return 11; case 6: return 13; case 7: return 17;
    }
    return 0;
}
// Every path passes the last assignment.
__declspec(noinline) int settled(int k) {
    Fn fn = f0;
    switch (k) {
    case 1: quiet(3);
    case 2: fn = f2; return fn() + 1;
    case 3: return 5; case 4: return 9; case 5: return 11; case 6: return 13; case 7: return 17;
    }
    return 0;
}
__declspec(noinline) int after_catch(int n) {
    Fn fn = f1;
    try { may_throw(n); } catch (...) { fn = f0; }
    return fn();
}
__declspec(noinline) int after_reassign(int n) {
    Fn fn = f1;
    try { may_throw(n); fn = f2; may_throw(n + 1); } catch (int) { }
    return fn();
}
__declspec(noinline) int after_filter(int n) {
    Fn fn = f1;
    __try { may_throw(n); } __except (1) { fn = f0; }
    return fn();
}
__declspec(noinline) int guarded(int n) {
    try { may_throw(n); } catch (int e) { return recover(e); }
    return 0;
}
__declspec(noinline) int rotates(int n) {
    Fn fn = f0;
    int s = 0;
    while (n--) { s += fn(); fn = f1; }
    return s;
}
int main(int argc, char**) {
    return fallthrough(argc) + settled(argc) + after_catch(argc) + after_reassign(argc) + after_filter(argc)
        + guarded(argc) + rotates(argc);
}
}
"""

# An empty set means that no claim is made there.
PATHS = {"fallthrough": {"f0", "f1"}, "after_catch": {"f0", "f1"}, "after_reassign": {"f1", "f2"},
         "after_filter": {"f0", "f1"}, "rotates": {"f0", "f1"}}


# Every way into these calls is decoded, so the two functions are all there is.
CLOSED = {"fallthrough", "after_filter", "rotates"}


def query(exe, out, *requests):
    lines = "".join(json.dumps({"request": str(i), "scope": "build", **r}) + "\n" for i, r in enumerate(requests))
    raw = subprocess.check_output([exe, "query", "--output", out], input=lines.encode(), timeout=60)
    rows = [json.loads(line) for line in raw.splitlines()]
    assert not [r for r in rows if r.get("status") == "error"], rows
    return [[r for r in rows if r["type"] == "result" and r["request"] == str(i)] for i in range(len(requests))]


def spellings(row):
    return {t["spelling"] for t in row["targets"] if t["name_kind"] == "original"}


def file_offset(pe, rva):
    header = struct.unpack_from("<I", pe, 0x3c)[0]
    count, optional = struct.unpack_from("<H12xH", pe, header + 6)
    for i in range(count):
        size, start, raw, offset = struct.unpack_from("<4I", pe, header + 24 + optional + 40 * i + 8)
        if start <= rva < start + min(size, raw):
            return offset + rva - start
    raise AssertionError(hex(rva))


# A function whose handler data cannot be read keeps no exact register target.
def check_damaged(exe, work, index):
    with closing(sqlite3.connect((index / "index.sqlite").as_uri() + "?mode=ro", uri=True)) as db:
        (function, metadata, site), = db.execute("""SELECT DISTINCT e.function,e.metadata,c.site FROM exception_flow e
            JOIN instance i ON i.start=e.function JOIN name n USING(definition_id)
            JOIN call c ON c.caller_body_id=i.body_id AND c.transfer_kind LIKE 'indirect%'
            WHERE n.kind='original' AND n.spelling='after_catch' AND e.kind='catch'""").fetchall()
    pe = bytearray((work / "paths.exe").read_bytes())
    at = file_offset(pe, int(metadata, 16))
    pe[at:at + 8] = b"\xff" * 8
    (work / "damaged.exe").write_bytes(pe)
    out = work / ("damaged-" + index.name)
    assert subprocess.call([exe, "export", "--mode", "functions", "--image", work / "damaged.exe",
                            "--debug", work / "paths.pdb", "--output", out], timeout=120) in (0, 3)
    with closing(sqlite3.connect((out / "index.sqlite").as_uri() + "?mode=ro", uri=True)) as db:
        assert db.execute("SELECT reason FROM open_flow WHERE start=?", (function,)).fetchall() == [
            ("exception_handler",)]
        assert db.execute("SELECT count(*) FROM gap WHERE family='exception_flow' AND start=?",
                          (function,)).fetchone()[0] == 1
        assert db.execute("SELECT status FROM call_answer WHERE site=?", (site,)).fetchall() == [("open",)]


# Unreadable unwind data is a loss of its own. It must show in an image where no function has a known handler.
def check_unread_unwind(exe, work):
    (work / "flat.c").write_text("""
        __declspec(noinline) int f0(void) { return 10; }
        int entry(int (*fn)(void)) { fn = f0; return fn() + 1; }""", encoding="ascii")
    subprocess.run(["cl", "/nologo", "/Od", "/Z7", "/GS-", "flat.c", "/link", "/debug:full", "/incremental:no",
                    "/nodefaultlib", "/entry:entry", "/subsystem:console"], cwd=work, check=True, timeout=60)
    pe = (work / "flat.exe").read_bytes()
    optional = struct.unpack_from("<I", pe, 0x3c)[0] + 24
    table, size = struct.unpack_from("<II", pe, optional + 112 + 3 * 8)
    assert size == 12
    start, end, info = struct.unpack_from("<III", pe, file_offset(pe, table))
    at = file_offset(pe, info)
    codes = (pe[at + 2] + 1) // 2 * 4
    chained = bytes([pe[at] | 4 << 3]) + pe[at + 1:at + 4 + codes] + b"\xff" * 12
    for name, data, code in (("read", b"", None), ("version", bytes([pe[at] & 0xf8 | 7]), "unsupported_unwind_data"),
                             ("chain", chained, "invalid_chained_unwind")):
        (work / f"flat-{name}.exe").write_bytes(pe[:at] + data + pe[at + len(data):])
        out = work / ("flat-" + name)
        assert subprocess.call([exe, "export", "--mode", "functions", "--image", work / f"flat-{name}.exe",
                                "--debug", work / "flat.pdb", "--output", out], timeout=120) in (0, 3)
        with closing(sqlite3.connect((out / "index.sqlite").as_uri() + "?mode=ro", uri=True)) as db:
            place = f"{start:016x}"
            assert db.execute("SELECT code,start FROM gap WHERE family='exception_flow'").fetchall() == (
                [(code, place)] if code else []), name
            # How many functions have a handler is not known then, and the family is not complete.
            assert db.execute("""SELECT expected,read,emitted,skipped,complete FROM coverage
                WHERE family='exception_flow'""").fetchall() == ([(None, 0, 0, 1, 0)] if code else []), name
            assert db.execute("SELECT start,reason FROM open_flow").fetchall() == (
                [(place, "exception_handler")] if code else []), name
            assert db.execute("SELECT status FROM call_answer").fetchall() == [("open" if code else "exact",)], name


def check_control_flow(exe, work):
    check_unread_unwind(exe, work)
    (work / "paths.cpp").write_text(SOURCE, encoding="ascii")
    # The last build uses the older C++ handler format.
    for opt, extra in (("O2", ()), ("Od", ()), ("Od", ("/d2FH4-",))):
        provider = "fh3" if extra else "fh4"
        subprocess.run(["cl", "/nologo", "/std:c++20", "/" + opt, *extra, "/Z7", "/GS-", "/EHs", "/MD", "/wd4530",
                        "paths.cpp", "/link", "/debug:full", "/incremental:no", "/opt:noref,noicf"],
                       cwd=work, check=True, timeout=60)
        stable = []
        for threads in ("1", "4"):
            out = work / f"paths-{opt}-{provider}-{threads}"
            assert subprocess.call([exe, "export", "--mode", "functions", "--image", work / "paths.exe",
                                    "--debug", work / "paths.pdb", "--output", out, "--threads", threads,
                                    "--shards", threads], timeout=120) in (0, 3)
            with closing(sqlite3.connect((out / "index.sqlite").as_uri() + "?mode=ro", uri=True)) as db:
                assert not db.execute("PRAGMA foreign_key_check").fetchone()
                stable.append([db.execute(q).fetchall() for q in (
                    "SELECT start,end,reason FROM open_flow ORDER BY 1",
                    "SELECT function,handler,kind,provider,metadata,start,end FROM exception_flow ORDER BY 1,2,3,5",
                    "SELECT site,status,reason,proof_kind FROM call_answer ORDER BY 1",
                    "SELECT site,target,kind FROM pointer_target ORDER BY 1,2,3")])
                sites = db.execute("""SELECT n.spelling,c.site FROM call c
                    JOIN instance i ON i.body_id=c.caller_body_id JOIN name n USING(definition_id)
                    WHERE n.kind='original' AND c.transfer_kind LIKE 'indirect%' ORDER BY 2""").fetchall()
                edges = db.execute("""SELECT n.spelling,e.kind,e.provider FROM exception_flow e
                    JOIN instance i ON i.start=e.function JOIN name n USING(definition_id)
                    WHERE n.kind='original' AND n.spelling IN ('after_catch','after_reassign','after_filter','guarded',
                    'fallthrough') ORDER BY 1""").fetchall()
        assert stable[0] == stable[1], opt
        # An unoptimized filter is a function of its own.
        assert {(name, kind) for name, kind, _ in edges if kind != "filter"} == {
            ("after_catch", "catch"), ("after_reassign", "catch"), ("guarded", "catch"),
            ("after_filter", "except")}, (opt, edges)
        assert {p for name, _, p in edges if name != "after_filter"} == {provider}, (opt, edges)

        sites = [(name, site) for name, site in sites if name in PATHS or name == "settled"]
        answers = query(exe, out, *(dict(question="call-targets", site=site) for _, site in sites))
        found = {}
        for (name, _), (row,) in zip(sites, answers):
            targets = spellings(row)
            found.setdefault(name, set()).update(targets)
            # Optimized code may have a call of its own on each path.
            if name == "settled":
                assert targets == {"f2"} and row["proof_status"] == "exact", (opt, row)
            elif opt == "Od":
                proof = "closed" if name in CLOSED else "open"
                assert row["flow_status"] == "inferred" and row["proof_status"] == proof, (opt, name, row)
                assert row["runtime_choice"], (opt, name)
        assert {n: t for n, t in found.items() if n != "settled"} == PATHS or opt == "O2", (opt, found)
        for name, targets in found.items():
            assert name == "settled" or targets <= PATHS[name], (opt, name, targets)

        down, up = query(exe, out, dict(question="walk-functions", name="guarded", direction="callees", depth=2),
                         dict(question="walk-functions", name="recover", direction="callers", depth=2))
        assert any(r["entity"] == "exception_transfer" and r["kind"] == "catch" for r in down), (opt, down)
        assert "recover" in json.dumps(down) and "guarded" in json.dumps(up), opt
        if opt == "Od":
            check_damaged(exe, work, out)
