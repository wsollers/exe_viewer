# SPDX-License-Identifier: BSD-2-Clause
"""Native MSVC virtual calls through a secondary base. The images are never run."""

from contextlib import closing
import hashlib
import json
import shutil
import sqlite3
import struct
import subprocess

from index_control_flow import file_offset, query, spellings
from index_pointer_paths import build, connect, export
from index_receiver_limits import compile_only

BASES = """
#define KEEP __declspec(noinline)
#define BODY(name, n) KEEP int name(int k) { return k * n; }
struct A { virtual int a0(int); virtual int a1(int); virtual int a2(int); int va = 0; };
struct A1 { virtual int s0(int); int vs = 0; };
struct B { virtual int b0(int); virtual int b1(int); virtual int b2(int); int vb = 0; };
struct C { virtual int c0(int); virtual int c1(int); int vc = 0; };
BODY(A::a0, 2) BODY(A::a1, 3) BODY(A::a2, 5) BODY(A1::s0, 7) BODY(B::b0, 11) BODY(B::b1, 13) BODY(B::b2, 17)
BODY(C::c0, 19) BODY(C::c1, 23)
"""

# A method that overrides a virtual of B is entered with a pointer to B. The
# same byte offset in the primary table is one of A's methods.
PLACES = BASES + """
KEEP int help(int x) { return x + 7; }
KEEP int fill(char* p, int n) { p[0] = (char)n; return n; }
struct D : A, B { int a1(int) override; int b0(int) override; int b1(int) override; int x = 0; };
struct D2 : D { int b1(int) override; int y = 0; };
struct X { virtual int x0(int); int vx = 0; };
struct D3 : X, D { int b1(int) override; int z = 0; };
BODY(X::x0, 29) BODY(D::a1, 107) BODY(D::b1, 31) BODY(D2::b1, 37) BODY(D3::b1, 41)
KEEP int D::b0(int k) { return b1(k) + x; }
// D occurs twice, so its B has two places.
struct Y1 : D { int b1(int) override; }; struct Y2 : D { int own = 0; }; struct YY : Y1, Y2 { int both = 0; };
BODY(Y1::b1, 43)
// The primary table is shorter than the slot.
struct S : A1, B { int b0(int) override; int b2(int) override; int x = 0; };
BODY(S::b2, 47)
KEEP int S::b0(int k) { return b2(k) + x; }
// A third base.
struct Q : A, B, C { int c0(int) override; int c1(int) override; int x = 0; };
BODY(Q::c1, 53)
KEEP int Q::c0(int k) { return c1(k) + x; }
// The first base has no table, which moves B to the start.
struct N { int n[3] = {}; };
struct ND : N, B { int b0(int) override; int b1(int) override; int x = 0; };
BODY(ND::b1, 59)
KEEP int ND::b0(int k) { return b1(k) + x; }
// The caller overrides a virtual of A and calls one of B.
struct E : A, B { int a0(int) override; int b1(int) override; int x = 0; };
BODY(E::b1, 61)
KEEP int E::a0(int k) { int r = 0; for (int i = 0; i < k; i++) r += b1(i); return r + x; }
// The target is on the stack while a helper gets an address at an unknown
// distance from another local. The saved target must not bring A back.
struct L : A, B { int b0(int) override; int b1(int) override; int x = 0; };
BODY(L::b1, 67)
KEEP int L::b0(int n) { char b[64]; int r = 0; for (int i = 0; i < n; i++) { r += b1(help(i)); r += fill(&b[i], i); } return r; }
// A virtual base is further away in a class with more members.
struct V : virtual B { int b0(int) override; int b1(int) override; int x = 0; };
BODY(V::b1, 71)
KEEP int V::b0(int k) { return b1(k) + x; }
struct VO : virtual B {
    virtual int o0(int); virtual int o1(int); int b0(int) override; int b1(int) override; int x = 0;
};
struct VP : VO { int b1(int) override; long long more[2] = {}; };
struct VQ : VO { long long more[4] = {}; };
BODY(VO::o0, 73) BODY(VO::o1, 79) BODY(VO::b1, 83) BODY(VP::b1, 89)
KEEP int VO::b0(int k) { return b1(k) + x; }
// B is part of a virtual base, but not at its start.
struct AB : A, B { int ab = 0; };
struct VI : virtual AB { int b0(int) override; int b1(int) override; int x = 0; };
struct VJ : VI { int b1(int) override; long long more[2] = {}; };
BODY(VI::b1, 97) BODY(VJ::b1, 101)
KEEP int VI::b0(int k) { return b1(k) + x; }
// No object of this class exists, so nothing records its tables.
struct U : A, B { int b0(int) override; int b1(int) override; int x = 0; };
BODY(U::b1, 103)
KEEP int U::b0(int k) { return b1(k) + x; }
// Through a pointer to the derived class, or to the base itself.
KEEP int by_derived(D* p, int k) { return p->b1(k) + 1; }
KEEP int by_loop(D* p, int n) { int r = 0; for (int i = 0; i < n; i++) r += p->b1(i); return r; }
KEEP int by_two(D* p, int n) { return p->b1(n) + p->b1(n + 1); }
KEEP int by_element(D* p, int k) { return p[1].b1(k) + 2; }
KEEP int by_third(Q* p, int k) { return p->c1(k) + 3; }
KEEP int by_virtual(VO* p, int k) { return p->b1(k) + 4; }
KEEP int by_primary(D* p, int k) { return p->a1(k) + 5; }
KEEP int by_base(B* p, int k) { return p->b1(k) + 6; }
template <class T> KEEP int use(T* t) { return *reinterpret_cast<volatile int*>(t); }
template <class T> KEEP int made() { T t; return use(&t); }
int main(int n, char**) {
    n += made<D>() + made<D2>() + made<D3>() + made<Y1>() + made<Y2>() + made<YY>() + made<S>() + made<Q>() + made<ND>();
    n += made<E>() + made<L>() + made<V>() + made<VO>() + made<VP>() + made<VQ>() + made<VI>() + made<VJ>();
    D d[3]; Q q; VO v;
    n += by_derived(d, n) + by_loop(d, n) + by_two(d, n) + by_element(d, n) + by_third(&q, n) + by_virtual(&v, n);
    return n + by_primary(d, n) + by_base(d, n);
}
"""

OF_D = {"D::b1", "D2::b1", "D3::b1", "Y1::b1"}
CALLS = {"D::b0": OF_D, "S::b0": {"S::b2"}, "Q::c0": {"Q::c1"}, "ND::b0": {"ND::b1"}, "E::a0": {"E::b1"},
         "L::b0": {"L::b1"}, "V::b0": {"V::b1"}, "VO::b0": {"VO::b1", "VP::b1"}, "VI::b0": {"VI::b1", "VJ::b1"},
         "U::b0": set(), "by_derived": OF_D, "by_loop": OF_D, "by_two": OF_D, "by_element": OF_D,
         "by_third": {"Q::c1"}, "by_virtual": {"VO::b1", "VP::b1"}, "by_primary": {"D::a1"},
         "by_base": OF_D | {"B::b1", "ND::b1", "E::b1", "L::b1", "V::b1", "VO::b1", "VP::b1", "VI::b1", "VJ::b1"}}
# These calls have to show their slot. The others can reach the base with an
# index or an addition, which is not followed. Without a slot, a constructor's
# stores can still name some of the bodies, and the call has to stay open.
WRITTEN = {"D::b0", "S::b0", "Q::c0", "ND::b0", "L::b0", "U::b0", "by_base", "by_primary"}
OPTIMIZED = WRITTEN | {"E::a0", "V::b0", "VO::b0", "VI::b0", "by_loop", "by_two"}


def answers(exe, out, names):
    with closing(connect(out)) as db:
        sites = db.execute("""SELECT DISTINCT n.spelling,c.site FROM call c
            JOIN instance i ON i.body_id=c.caller_body_id JOIN name n USING(definition_id)
            WHERE n.kind='original' AND i.kind='standalone' AND c.transfer_kind='indirect_call'
            ORDER BY 1,2""").fetchall()
        # A receiver inside the object is no basis for a proof.
        assert not db.execute("""SELECT 1 FROM call_answer JOIN virtual_source USING(image_id,site)
            JOIN virtual_set USING(set_id) WHERE adjustment<>0 AND status IN ('exact','closed')""").fetchone()
    result = {}
    for name, site in sites:
        if name in names:
            result.setdefault(name, []).append(query(exe, out, dict(question="call-targets", site=site))[0][0])
    assert result.keys() == set(names), (names, result.keys())
    return result


def gaps(row):
    return {(gap["reason"], gap["class_name"]) for gap in row.get("unresolved_receivers", ())}


def check_open(rows):
    for row in rows:
        assert not row["targets"] and not row["external_targets"] and not row["destination_location"], row
        assert row["flow_status"] == "unresolved" and row["proof_status"] == "open", row


# Two methods with the same code, one entered at a primary and one at a
# secondary base. The one address then has both types.
FOLDED = BASES + """
struct F : B { int b0(int) override; int b1(int) override; };
struct G : A, B { int b0(int) override; int b1(int) override; };
BODY(F::b1, 31) BODY(G::b1, 37)
KEEP int F::b0(int k) { return b1(k) + 1; }
KEEP int G::b0(int k) { return b1(k) + 1; }
template <class T> KEEP int use(T* t) { return *reinterpret_cast<volatile int*>(t); }
int main(int n, char**) { F f; G g; A a; B b; B* all[] = {&f, &g, &b}; return all[n % 3]->b0(n) + use(&a); }
"""

# B is 48 bytes into Odd, a number that no other record holds.
ODD = BASES + """
struct Wide { virtual int w0(int); virtual int w1(int); long long w[3] = {}; };
struct Odd : A, Wide, B { int b1(int) override; int x = 0; };
BODY(Wide::w0, 29) BODY(Wide::w1, 31) BODY(Odd::b1, 37)
KEEP int by_pointer(Odd* p, int n) { int r = 0; for (int i = 0; i < n; i++) r += p->b1(i); return r; }
Odd* volatile object;
KEEP void make() { object = new Odd; }
int main(int n, char**) { make(); return by_pointer(object, n); }
"""


# Another record gives the call another base of the class than the code does,
# the start of the object included, or no object at all.
def check_contradiction(exe, work):
    build(work, "odd", ODD, "O2", "/incremental:no")
    out = export(exe, work, "odd", "odd")
    row, = answers(exe, out, {"by_pointer"})["by_pointer"]
    assert spellings(row) == {"Odd::b1"} and not gaps(row), row
    path = work / "odd.pdb"
    kept = path.read_bytes()
    found, at = [], kept.find(b"\x09\x10")
    while at >= 0:
        if struct.unpack_from("<I", kept, at + 2)[0] == 0x74 and struct.unpack_from("<i", kept, at + 22)[0] == 48:
            found.append(at)
        at = kept.find(b"\x09\x10", at + 2)
    at, = found
    for name, field, value, recorded in (("base", 22, 16, 16), ("start", 22, 0, 0), ("object", 10, 0, None)):
        pdb = bytearray(kept)
        struct.pack_into("<i", pdb, at + field, value)
        path.write_bytes(pdb)
        out = export(exe, work, "odd", "odd-" + name)
        row, = answers(exe, out, {"by_pointer"})["by_pointer"]
        check_open([row])
        assert [t["receiver_adjustment"] for t in row["site_types"]] == [recorded], (name, row)
    path.write_bytes(kept)

    # The run-time type information puts B elsewhere than the record does.
    with closing(connect(work / "odd-1")) as db:
        place, = db.execute("SELECT DISTINCT b.object_offset FROM class_base b JOIN class_descriptor d "
                            "ON d.image_id=b.image_id AND d.descriptor=b.base_rva "
                            "WHERE d.raw_name='.?AUB@@'").fetchone()
        descriptor, = db.execute("SELECT descriptor FROM class_descriptor WHERE raw_name='.?AUB@@'").fetchone()
    assert place == 48, place
    path = work / "odd.exe"
    kept = path.read_bytes()
    pe, changed = bytearray(kept), 0
    entry = struct.pack("<IIi", int(descriptor, 16), 0, 48)
    at = pe.find(entry)
    while at >= 0:
        struct.pack_into("<i", pe, at + 8, 56)
        changed += 1
        at = pe.find(entry, at + 4)
    assert changed == 1, changed
    path.write_bytes(pe)
    out = export(exe, work, "odd", "odd-layout")
    rows = answers(exe, out, {"by_pointer"})["by_pointer"]
    check_open(rows)
    assert gaps(rows[0]) == {("subobject_not_identified", ".?AUOdd@@")}, rows
    path.write_bytes(kept)


# An index from before the adjustment was recorded still answers.
def check_older(exe, out, work):
    older = work / "older"
    shutil.copytree(out, older)
    with closing(sqlite3.connect(older / "index.sqlite")) as db:
        site, = db.execute("SELECT min(site) FROM argument_signature JOIN site_type USING(image_id,site)").fetchone()
        views = db.execute("SELECT name,sql FROM sqlite_schema WHERE type='view' AND sql LIKE "
                           "'%receiver_adjustment%'").fetchall()
        for name, _ in views:
            db.execute(f"DROP VIEW {name}")
        db.execute("ALTER TABLE debug_signature DROP COLUMN receiver_adjustment")
        for _, sql in views:
            db.execute(sql.replace(",s.receiver_adjustment", ""))
        db.commit()
    manifest = json.loads((older / "manifest.json").read_bytes())
    manifest["sha256"] = hashlib.sha256((older / "index.sqlite").read_bytes()).hexdigest()
    (older / "manifest.json").write_text(json.dumps(manifest))
    ask = dict(question="call-targets", site=site)
    new, old = (query(exe, x, ask)[0][0] for x in (out, older))
    assert new["site_types"] and new["argument_signatures"], new
    for field in ("site_types", "argument_signatures"):
        for record in new[field]:
            del record["receiver_adjustment"]
    assert new == old, (new, old)


# A PDB can describe classes that cannot exist. Such a layout places nothing.
def check_recorded_layouts(exe, work, valid):
    path = work / "typeless.pdb"
    kept = path.read_bytes()
    with closing(connect(valid)) as db:
        types = dict(db.execute("SELECT unique_name,type_id FROM pdb_class"))
        bases = {(types_of, base): type_id for types_of, base, type_id in db.execute(
            "SELECT c.unique_name,b.base_name,b.base_type_id FROM pdb_base b JOIN pdb_class c USING(image_id,type_id)")}

    def base(holder, name, offset):
        record = struct.pack("<HHIH", 0x1400, 3, bases[f".?AU{holder}@@", f".?AU{name}@@"], offset)
        return record + b"\xf2\xf1"  # Padding.

    # D is the only class with these two bases that overrides a1.
    first, second, found = base("D", "A", 0), base("D", "B", 16), []
    at = kept.find(first + second)
    while at >= 0:
        size, kind = struct.unpack_from("<HH", kept, at - 4)
        if kind == 0x1203 and b"a1\0" in kept[at:at + size - 2]:
            found.append(at)
        at = kept.find(first + second, at + 1)
    at_a, = found
    at_b = at_a + len(first)
    assert kept.count(base("D3", "D", 16)) == 1
    at_d3 = kept.index(base("D3", "D", 16))
    names = {"D::b0", "by_loop", "Q::c0", "by_primary"}
    for name, wrong in (("cycle", "D"), ("level", "D"), ("same", "D"), ("outside", "D"), ("derived", "D3")):
        pdb = bytearray(kept)
        if name == "cycle":  # D3 has D at 16, and D has D3 at 16.
            struct.pack_into("<IH", pdb, at_a + 4, types[".?AUD3@@"], 16)
        elif name == "level":  # Y1 is as large as D, and each starts with the other.
            struct.pack_into("<I", pdb, at_a + 4, types[".?AUY1@@"])
        elif name == "same":  # Two classes are called D.
            pdb = pdb.replace(b".?AUL@@\0", b".?AUD@@\0")
            assert pdb != kept
        else:  # The base starts inside the class and ends behind it.
            struct.pack_into("<H", pdb, (at_b if name == "outside" else at_d3) + 8, 32)
        path.write_bytes(pdb)
        out = export(exe, work, "typeless", "typeless-" + name)
        rows = answers(exe, out, names)
        for site in ("D::b0", "by_loop"):
            row, = rows[site]
            assert ("subobject_not_identified", f".?AU{wrong}@@") in gaps(row), (name, row)
            if name == "derived":
                assert "D::b1" in spellings(row) and "D3::b1" not in spellings(row), (name, row)
            else:
                check_open([row])
        assert spellings(rows["Q::c0"][0]) == {"Q::c1"}, (name, rows)
        assert spellings(rows["by_primary"][0]) <= {"D::a1"}, (name, rows)
    path.write_bytes(kept)


def check_receiver_places(exe, work):
    for opt in ("Od", "O1", "O2"):
        build(work, "places", PLACES, opt, "/incremental:no")
        out = export(exe, work, "places", "places-" + opt)
        rows = answers(exe, out, CALLS)
        assert len(rows["by_two"]) == 2, rows["by_two"]
        with closing(connect(out)) as db:
            slots = {site for site, in db.execute("SELECT site FROM call_operand WHERE slot_offset IS NOT NULL")}
        for name, bodies in CALLS.items():
            if name in (WRITTEN if opt == "Od" else OPTIMIZED):
                assert any(row["site"] in slots for row in rows[name]), (opt, name, rows[name])
            for row in rows[name]:
                found = spellings(row)
                assert not row["external_targets"], (opt, name, row)
                if row["site"] in slots:
                    assert found == bodies and row["runtime_choice"] == (len(bodies) > 1), (opt, name, row)
                else:
                    assert found <= bodies and row["proof_status"] == "open", (opt, name, row)
        check_open(rows["U::b0"])
        assert gaps(rows["U::b0"][0]) == {("class_table_not_recorded", ".?AUU@@")}, rows["U::b0"]
        # One virtual slot, and a table for each place of its receiver.
        with closing(connect(out)) as db:
            keys = db.execute("SELECT identity,byte_offset,adjustment FROM virtual_set").fetchall()
            assert len(keys) == len(set(keys)) and {
                (".?AUD@@", 8, 0), (".?AUD@@", 8, 16), (".?AUQ@@", 8, 32)} <= set(keys), keys
            if opt == "Od":
                continue
            moved = db.execute("""SELECT DISTINCT n.spelling,v.receiver_offset FROM virtual_option v
                JOIN virtual_set USING(set_id) JOIN instance i ON i.body_id=v.body_id JOIN name n USING(definition_id)
                WHERE identity='.?AUVO@@' AND adjustment<>0 AND n.kind='original'""").fetchall()
            places = {body: {at for name, at in moved if name == body} for body in ("VO::b1", "VP::b1")}
            assert len(places["VO::b1"]) == 2 and len(places["VP::b1"]) == 1, moved
            assert not places["VO::b1"] & places["VP::b1"], moved
    check_older(exe, out, work)

    build(work, "same", FOLDED, "O2", "/incremental:no", "/opt:ref,icf")
    out = export(exe, work, "same", "same")
    rows = answers(exe, out, {"F::b0", "G::b0"})
    assert rows["F::b0"] == rows["G::b0"] and spellings(rows["F::b0"][0]) == {"F::b1", "G::b1"}, rows
    check_contradiction(exe, work)

    # Without run-time type information, only the PDB says which table is
    # whose, and it gives no place for a virtual base. That layout also
    # misses D2, whose only base has several tables: its override can be absent.
    compile_only(work, "raw", PLACES, "/Z7", "/GR-", "/Dmain=raw_main")
    build(work, "typeless", "int raw_main(int, char**); int main(int n, char** v) { return raw_main(n, v); }", "O2",
          "/incremental:no", "raw.obj")
    out = export(exe, work, "typeless", "typeless")
    rows = answers(exe, out, {"D::b0", "Q::c0", "by_loop", "V::b0", "VO::b0", "by_virtual", "by_primary"})
    for name in ("D::b0", "by_loop"):
        assert {"D::b1"} <= spellings(rows[name][0]) <= OF_D, (name, rows[name])
    assert spellings(rows["Q::c0"][0]) == {"Q::c1"} and spellings(rows["by_primary"][0]) == {"D::a1"}, rows
    for name in ("V::b0", "VO::b0", "by_virtual"):
        check_open(rows[name])
    check_recorded_layouts(exe, work, out)
