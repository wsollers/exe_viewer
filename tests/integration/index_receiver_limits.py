# SPDX-License-Identifier: BSD-2-Clause
"""Native MSVC virtual calls whose receiver is the caller's own this. The images are never run."""

from contextlib import closing
import hashlib
import json
import subprocess

from index_control_flow import query, spellings
from index_pointer_paths import build, connect, export

LIMITS = """
volatile int sink;
#define KEEP __declspec(noinline)
#define STEP(type, n) KEEP int type::step(int x) { return x + n; }
struct Base { virtual int step(int); virtual int spare(int); int seen = 0; };
STEP(Base, 10)
KEEP int Base::spare(int x) { return x + 1; }
struct Big { int v[12]; };
struct Left : Base {
    int run(int); int twice(int); int other(Base*, int); Big big(int); int inlined(int);
    Base* next = nullptr;
};
struct LeftA : Left { int step(int) override; };
struct LeftB : Left { int step(int) override; };
struct Right : Base { int step(int) override; int late(int); };
struct RightA : Right { int spare(int) override; };
STEP(LeftA, 11)
STEP(LeftB, 12)
STEP(Right, 13)
KEEP int RightA::spare(int x) { return x + 2; }
KEEP int Left::run(int x) { return step(x) + 1; }
KEEP int Left::twice(int x) { x = step(x + 2); return step(x) + 2; }
// The receiver is a value from memory, or another parameter.
KEEP int Left::other(Base* b, int x) { return b->step(x) + 3; }
KEEP Big Left::big(int x) { Big b{}; b.v[x & 7] = step(x); return b; }
__forceinline int through(Base* b, int x) { return b->step(x) + 4; }
KEEP int Left::inlined(int x) { return through(this, x) + 5; }
KEEP int Right::late(int x) { return spare(x) + 6; }
KEEP int free_left(Left* l, int x) { return l->step(x) + 7; }
KEEP int free_base(Base* b, int x) { return b->step(x) + 8; }
KEEP int free_next(Left* l, int x) { return l->next->step(x) + 9; }
KEEP Big free_big(Left* l, int x) { Big b{}; b.v[x & 7] = l->step(x); return b; }

// Left is a second base. Base occurs twice, and only one of them is Left's.
struct Tick { virtual int tick(int); int t = 0; };
KEEP int Tick::tick(int x) { return x + 20; }
struct Behind : Tick, Left { int step(int) override; };
STEP(Behind, 21)
struct Twin : RightA, Left { int own = 0; };

// The override of near_by() receives a this that is already at Near, not at Pair.
struct Near : Base { virtual int near_by(int); int step(int) override; int n = 0; };
struct Pair : Left, Near { int near_by(int) override; };
struct PairA : Pair { int near_by(int) override; };
STEP(Near, 33)
KEEP int Near::near_by(int x) { return x + 34; }
KEEP int Pair::near_by(int x) { return static_cast<Base*>(static_cast<Near*>(this))->step(x) + 15; }
KEEP int PairA::near_by(int x) { return x + 35; }

// Neither place is known from Left's own record.
struct Far : virtual Left { int step(int) override; int far = 0; };
STEP(Far, 22)
struct Wide : virtual Base { int wide(int); int w = 0; };
struct WideA : Wide { int step(int) override; };
struct Tall : virtual Base { int step(int) override; int t = 0; };
struct Peak : Wide, Tall { int p = 0; };
STEP(WideA, 23)
STEP(Tall, 24)
KEEP int Wide::wide(int x) { return step(x) + 11; }

// No object is ever a complete Part, so only derived tables exist.
struct Part : Base { virtual int need(int) = 0; int part(int); };
struct PartA : Part { int need(int) override; int step(int) override; };
struct PartB : Part { int need(int) override; };
STEP(PartA, 25)
KEEP int PartA::need(int x) { return x + 26; }
KEEP int PartB::need(int x) { return x + 27; }
KEEP int Part::part(int x) { return step(x) + 12; }

// The call names a class further down than the function that makes it.
struct Leaf;
struct Root : Base { int down(int); };
struct Leaf : Root { virtual int leafy(int); };
struct LeafA : Leaf { int leafy(int) override; };
KEEP int Leaf::leafy(int x) { return x + 28; }
KEEP int LeafA::leafy(int x) { return x + 29; }
KEEP int Root::down(int x) { return static_cast<Leaf*>(this)->leafy(x) + 13; }

// While First is under construction, the object still has First's table.
struct First {
    __forceinline First() { sink = 1; poke(); }
    __forceinline ~First() { poke(); }
    __forceinline void poke() { through(3); }
    __forceinline void through(int x) { sink = step(x); }
    virtual int step(int); int f = 0;
};
struct Second : First { Second(); ~Second(); int again(int); int s = 0; };
struct Third : Second { int step(int) override; };
struct Aside : First { int step(int) override; };
STEP(First, 30)
STEP(Third, 31)
STEP(Aside, 32)
KEEP Second::Second() { s = 2; }
KEEP Second::~Second() { s = 3; }
KEEP int Second::again(int x) { return step(x) + 14; }

template <class T> KEEP int use(T* t) { sink = *reinterpret_cast<volatile int*>(t); return sink; }
template <class T> KEEP int made() { T t; return use(&t); }
int main() {
    int n = made<Base>() + made<Left>() + made<LeftA>() + made<LeftB>() + made<Right>() + made<RightA>();
    n += made<Tick>() + made<Behind>() + made<Twin>() + made<Far>() + made<Wide>() + made<WideA>();
    n += made<Tall>() + made<Peak>() + made<PartA>() + made<PartB>() + made<Root>() + made<Leaf>();
    n += made<LeafA>() + made<First>() + made<Second>() + made<Third>() + made<Aside>() + made<Near>() + made<Pair>() + made<PairA>();
    Left l;
    LeftA a;
    n += free_left(&a, n) + free_base(&l, n) + free_next(&l, n) + free_big(&l, n).v[1] + l.run(n) + l.twice(n);
    return n + l.other(&a, n) + l.big(n).v[2] + l.inlined(n);
}
"""


# The two identical bodies become one. Left owns one of them, Right the other.
FOLDED = LIMITS.split("struct Big")[0] + """
struct Left : Base { int fold(int); };
struct LeftA : Left { int step(int) override; };
struct Right : Base { int fold(int); };
struct RightA : Right { int step(int) override; };
struct Other : Base { int step(int) override; };
STEP(LeftA, 11)
STEP(RightA, 12)
STEP(Other, 13)
KEEP int Left::fold(int x) { return step(x) + 40; }
#ifdef SPLIT
int hidden(Right*, int);
#else
KEEP int Right::fold(int x) { return step(x) + 40; }
#endif
KEEP int run(Base* b, int x) { return b->step(x) + 1; }
int main(int n, char**) {
    LeftA a; RightA b; Other c; Left l; Right r;
#ifdef SPLIT
    return l.fold(n) + a.fold(n) + hidden(&b, n) + hidden(&r, n) + run(&c, n);
#else
    return l.fold(n) + a.fold(n) + b.fold(n) + r.fold(n) + run(&c, n);
#endif
}
"""

HIDDEN = """
struct Base { virtual int step(int); virtual int spare(int); int seen; };
struct Right : Base { int fold(int); };
__declspec(noinline) int hidden(Right* r, int x) { return r->step(x) + 40; }
"""

PLAIN = LIMITS.split("STEP(Base")[0].replace("volatile int sink;", "") + """
struct Left : Base { int fold(int); };
struct Right : Base { int fold(int); };
struct PlainLeft : Left { int step(int) override; };
struct PlainRight : Right { int step(int) override; };
STEP(PlainLeft, 51)
STEP(PlainRight, 52)
int run(Base*, int);
int plain(int x) { PlainLeft l; PlainRight r; return run(&l, x) + run(&r, x); }
"""

OTHER = LIMITS.split("struct Big")[0] + """
struct Left : Base { int fold(int); };
struct FarLeft : Left { int step(int) override; };
struct FarOther : Base { int step(int) override; };
STEP(FarLeft, 61)
STEP(FarOther, 62)
extern "C" __declspec(dllexport) Base* make(int n) { return n ? static_cast<Base*>(new FarLeft) : new FarOther; }
"""

CL = ["cl", "/nologo", "/std:c++20", "/O2", "/GS-", "/MD", "/EHsc", "/w"]


def compile_only(work, stem, source, *opt):
    (work / (stem + ".cpp")).write_text(source, encoding="ascii")
    subprocess.run([*CL, *opt, "/c", stem + ".cpp"], cwd=work, check=True, timeout=90)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


STEPS = {f"{name}::step" for name in ("Base", "LeftA", "LeftB", "Right", "PartA", "Behind", "Far", "Tall", "WideA",
                                    "Near")}
OF_LEFT = {f"{name}::step" for name in ("Base", "LeftA", "LeftB", "Behind", "Far")}


def possible(exe, out, names):
    """Each named function's virtual calls: possible bodies and the limits behind them."""
    with closing(connect(out)) as db:
        sites = {name: [row[0] for row in db.execute(
            """SELECT DISTINCT c.site FROM call c JOIN instance i ON i.body_id=c.caller_body_id
               JOIN name n USING(definition_id) JOIN virtual_source s USING(image_id,site)
               WHERE n.kind='original' AND n.spelling=? AND i.kind='standalone' ORDER BY c.site""",
            (name,))] for name in names}
    result = {}
    for name, found in sites.items():
        assert found, (name, "no virtual call")
        for site in found:
            row, = query(exe, out, dict(question="call-targets", site=site))[0]
            assert row["resolution"] == "candidates", (name, row)
            result.setdefault(name, []).append((spellings(row), row.get("receiver_limits", [])))
    return result


def check_receiver_limits(exe, work):
    for opt in ("O2", "Od"):
        build(work, "limits", LIMITS, opt, "/incremental:no")
        out = export(exe, work, "limits", f"limits-{opt}")
        limited = {
            "Left::run": ("Left", OF_LEFT), "Left::twice": ("Left", OF_LEFT),
            "Left::big": ("Left", OF_LEFT), "free_left": ("Left", OF_LEFT),
            "Right::late": ("Right", {"Base::spare", "RightA::spare"}),
            "Part::part": ("Part", {"Base::step", "PartA::step"}),
            "Second::again": ("Second", {"First::step", "Third::step"}),
        }
        # Another object, an unproven position or a declared class that the
        # enclosing class does not contain leaves every declared alternative.
        whole = {name: STEPS for name in ("free_base", "Left::other", "free_next", "free_big",
                                         "Pair::near_by")}
        whole["Root::down"] = {"Leaf::leafy", "LeafA::leafy"}
        if opt == "O2":
            limited["Left::inlined"] = ("Left", OF_LEFT)
            # The inlined constructor of First runs on First's own table.
            limited["Second::Second"] = ("Second", {"First::step", "Third::step"})
            whole["Wide::wide"] = STEPS
        rows = possible(exe, out, [*limited, *whole])
        assert len(rows["Left::twice"]) == 2, rows["Left::twice"]
        for name, (enclosing, bodies) in limited.items():
            for found, limits in rows[name]:
                assert found == bodies, (opt, name, found)
                assert limits and all(
                    x["enclosing_class"] == f".?AU{enclosing}@@" and x["excluded_tables"] > 0 for x in limits
                ), (opt, name, limits)
        for name, bodies in whole.items():
            for found, limits in rows[name]:
                assert found == bodies and not limits, (opt, name, found, limits)
        with closing(connect(out)) as db:
            assert not db.execute("SELECT 1 FROM call_answer WHERE status IN ('exact','closed') AND site IN "
                                  "(SELECT site FROM virtual_source)").fetchone()

    # One body, two owners: the union of both, and still not Other's override.
    build(work, "folded", FOLDED, "O2", "/incremental:no", "/opt:ref,icf")
    out = export(exe, work, "folded", "folded")
    rows = possible(exe, out, ["Left::fold", "Right::fold", "run"])
    assert rows["Left::fold"] == rows["Right::fold"], rows
    (found, limits), = rows["Left::fold"]
    assert found == {"Base::step", "LeftA::step", "RightA::step"}, found
    assert {x["enclosing_class"] for x in limits} == {".?AULeft@@", ".?AURight@@"}, limits
    assert rows["run"][0][0] == found | {"Other::step"}, rows["run"]

    # A folded owner without debug information leaves only its linkage name.
    # That name still shows that Left is not the only owner. This linker does
    # not fold such a pair, so the test moves the name to the shared address.
    compile_only(work, "hidden", HIDDEN)
    build(work, "split", "#define SPLIT\n" + FOLDED, "O2", "/incremental:no", "hidden.obj")
    pdb = bytearray((work / "split.pdb").read_bytes())
    names = [pdb.index(b"?hidden@@YAHPEAURight@@H@Z\0"), pdb.index(b"?fold@Left@@QEAAHH@Z\0")]
    # The name follows the record kind, flags, offset and section.
    assert all(pdb[at - 12:at - 10] == b"\x0e\x11" for at in names), names
    pdb[names[0] - 6:names[0]] = pdb[names[1] - 6:names[1]]
    (work / "split.pdb").write_bytes(pdb)
    out = export(exe, work, "split", "split")
    with closing(connect(out)) as db:
        assert db.execute("SELECT count(DISTINCT spelling) FROM entry_alias WHERE entry=(SELECT entry FROM "
                          "entry_alias WHERE spelling LIKE '?fold@Left@@%')").fetchone()[0] == 2
    (found, limits), = possible(exe, out, ["Left::fold"])["Left::fold"]
    assert found == {"Base::step", "LeftA::step", "RightA::step", "Other::step"} and not limits, (found, limits)

    # Tables without run-time type information have no layout to contradict
    # Left. Those with it are still excluded.
    compile_only(work, "plain", PLAIN, "/Z7", "/GR-")
    build(work, "mixed", FOLDED + "int plain(int); int keep = plain(1);", "O2", "/incremental:no", "plain.obj")
    out = export(exe, work, "mixed", "mixed")
    rows = possible(exe, out, ["Left::fold", "run"])
    (found, limits), = rows["Left::fold"]
    assert found == {"Base::step", "LeftA::step", "PlainLeft::step", "PlainRight::step"}, found
    assert limits and "RightA::step" in rows["run"][0][0], rows

    # The same rule applies to the classes of another supplied image.
    (work / "other.cpp").write_text(OTHER, encoding="ascii")
    subprocess.run([*CL, "/Z7", "other.cpp", "/link", "/dll", "/out:other.dll", "/debug:full", "/opt:noref,noicf",
                    "/incremental:no"], cwd=work, check=True, timeout=90)
    images = [dict(id=stem, path=str(work / name), debug=str(work / (stem + ".pdb")),
                   sha256=digest(work / name), debug_sha256=digest(work / (stem + ".pdb")))
              for stem, name in (("folded", "folded.exe"), ("other", "other.dll"))]
    (work / "pair.json").write_text(json.dumps(dict(id="pair", variant="pe", revision="one", images=images)))
    out = work / "pair"
    assert subprocess.call([exe, "export", "--mode", "functions", "--manifest", work / "pair.json", "--output", out],
                           timeout=300) in (0, 3)
    rows = possible(exe, out, ["Left::fold", "run"])
    (found, limits), = rows["Left::fold"]
    assert found == {"Base::step", "LeftA::step", "RightA::step", "FarLeft::step"} and limits, (found, limits)
    assert rows["run"][0][0] == found | {"Other::step", "FarOther::step"}, rows["run"]
