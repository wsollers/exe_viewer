# SPDX-License-Identifier: BSD-2-Clause
"""Check lazy CodeView, image and receiver evidence against the independent MSVC/DIA witness."""

from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def rva(x):
    return f"{x:016x}"


def check_pages(exe, work):
    # Two unrelated, internal types have the same display spelling, not the same identity.
    for unit, count in (("left", 2), ("right", 4)):
        src = ("namespace { struct Duplicate { int data[" + str(count) + "]; }; }\n"
               f'extern "C" int {unit}() {{ Duplicate value={{}}; return value.data[0]; }}')
        if unit == "left":
            src += '\nextern "C" int main() { return 0; }'
        (work / (unit + ".cpp")).write_text(src, encoding="ascii")
    subprocess.run(["cl", "/nologo", "/Od", "/Z7", "/GS-", "/Zl", "left.cpp", "right.cpp",
                    "/link", "/debug:full", "/incremental:no", "/entry:main", "/subsystem:console",
                    "/nodefaultlib", "/opt:noref,noicf"], cwd=work, check=True, timeout=60)
    opts = ["--image", work / "left.exe", "--debug", work / "left.pdb", "--output", work / "pages"]
    assert subprocess.call([exe, "export", "--mode", "functions", *opts]) in (0, 3)

    def ask(name, **fields):
        q = dict(request="test", question="type-detail", name=name, limit=1,
                 scope="image-1", gap_detail="grouped", **fields)
        data = subprocess.check_output([exe, "query", *opts], input=json.dumps(q).encode() + b"\n", timeout=45)
        return list(map(json.loads, data.splitlines()))

    name = "`anonymous-namespace'::Duplicate"
    first, summary = ask(name)
    assert first["definition_count"] == 2 and not summary["query_complete"]
    second, end = ask(name, continuation=summary["continuation"])
    definitions = first["definitions"] + second["definitions"]
    assert end["query_complete"] and sorted(d["size"] for d in definitions) == [8, 16]
    assert len({d["unique_name"] for d in definitions}) == 2
    assert ask("Other", continuation=summary["continuation"])[0]["status"] == "error"


def check(exe, root, work):
    expected = json.loads((root / "pe" / "expected.json").read_bytes())
    image = root / "pe" / "types.exe"
    pdb = root / "work-pe" / "types.pdb"
    assert digest(image) == expected["sha256"]["types.exe"]
    assert digest(pdb) == expected["debug"]["sha256"]
    pair = ["--image", image, "--debug", pdb]
    graph = work / "graph"
    cap = json.loads(subprocess.check_output([exe, "--capabilities"]))
    assert cap["type-detail"]["version"] == 1 and b"type-detail" in subprocess.check_output([exe, "--help"])
    rc = subprocess.call([exe, "export", "--mode", "functions", "--output", graph, *pair])
    assert rc in (0, 3)

    def snapshot():
        return {p.name: digest(p) for p in graph.iterdir() if p.is_file()}

    def batch(requests, inputs=pair):
        ask = [dict(request=str(i), scope="image-1", question="type-detail", gap_detail="grouped") | q
               for i, q in enumerate(requests)]
        raw = subprocess.check_output([exe, "query", "--output", graph, *inputs],
                                      input=b"".join(json.dumps(q).encode() + b"\n" for q in ask),
                                      timeout=45)
        rows, results = [], []
        for row in map(json.loads, raw.splitlines()):
            assert row["request"] == str(len(results))
            if row["type"] == "result":
                rows.append(row)
            else:
                assert row["type"] == "summary" and row["count"] == len(rows)
                if row["status"] == "error":
                    assert not rows and not row["query_complete"]
                    results.append(None)
                else:
                    assert row["query_complete"], row
                    if row["question"] in ("lookup-function", "unresolved-sites"):
                        results.append(rows)
                    else:
                        item, = rows
                        results.append(item)
                rows = []
        assert len(results) == len(ask) and not rows
        return results

    before = snapshot()
    with closing(sqlite3.connect((graph / "index.sqlite").resolve().as_uri() + "?mode=ro", uri=True)) as db:
        cohort = db.execute("SELECT site,resolution FROM call_site WHERE resolution IN "
                            "('unresolved','unresolved_thunk') ORDER BY site").fetchall()
        for dispatch in expected["dispatch"]:
            assert dispatch["form"] == "indirect"
            site = rva(dispatch["rva"])
            assert db.execute("SELECT transfer_kind,target FROM call WHERE site=?", (site,)).fetchall() == [
                ("indirect_call", None)]
            assert db.execute("SELECT count(*) FROM call_candidate WHERE site=?", (site,)).fetchone() == (0,)
    symbols = expected["symbols"]
    locals_ = batch([dict(question="symbol-detail", name=s["function"], local=s["name"]) for s in symbols])
    requests = []
    for row, symbol in zip(locals_, symbols, strict=True):
        var, = row["variables"]
        assert var["type_name"] == symbol["type"] and var["pointer"]
        requests.append(dict(type_id=var["type_id"]))
    followed = batch(requests)
    for row, symbol in zip(followed, symbols, strict=True):
        assert row["path"][0]["name"] == symbol["type"]
        assert row["pdb_sha256"] == expected["debug"]["sha256"]
        definition, = row["definitions"]
        assert definition["name"] == symbol["type"][:-1]

    types = expected["types"]
    answers = batch([dict(name=t["name"]) for t in types])
    definitions = {}
    for row, oracle in zip(answers, types, strict=True):
        name = oracle["name"]
        assert row["search_complete"] and row["requested_name"] == name, row
        if oracle["size"] is None:
            assert row["declarations"] and not row["definitions"] and row["status"] == "unknown"
            assert all(d["size"] is None for d in row["declarations"]) and row["type_gaps"]
            continue
        actual, = row["definitions"]
        definitions[name] = actual
        assert actual["size"] == oracle["size"] and actual["name"] == name
        fields = {f["name"]: f for f in actual["fields"]}
        for field in oracle["fields"]:
            f = fields[field["name"]]
            assert f["offset"] == field["offset"] and f["type"]["type_id"]
            assert f["type"]["name"] == field["type"].replace("unsigned int", "uint32_t")
        bases = {b["type"]["name"]: b for b in actual["bases"]}
        for base in oracle["bases"]:
            b = bases[base["name"]]
            assert b["offset"] == base["offset"] and b["virtual"] == base["virtual"]
            if b["virtual"]:
                assert b["vbptr_offset"] == base["vbptr_offset"]
                assert b["vbtable_displacement"] == base["vbtable_index"]
        for method in oracle["methods"]:
            m, = [m for m in actual["methods"] if m["name"] == method["name"]]
            assert m["property"] in ("virtual", "introducing")
            assert m["signature"]["return_type"] == "uint32_t"
            assert m["signature"]["parameters"] == ["uint32_t"] and m["signature"]["member"]
        if "<" in name:
            spec = actual["specialization"]
            assert spec["basis"] == "spelling_only" and spec["recorded_arguments"] is None
        if not actual["sources"]:
            assert actual["source_needed"]
    node = definitions["Node"]
    recursive, = batch([dict(type_id=next(f["type"]["type_id"] for f in node["fields"] if f["name"] == "next"))])
    assert recursive["definitions"] == [node]
    assert definitions["Primary"]["shapes"]
    source, = definitions["Combined"]["sources"]
    assert source["line"] > 0 and source["record"]["id"].startswith("ipi:")
    assert source["path"].endswith("types.cpp") and source["path_matches"][0]["digest"]
    for table in expected["vftables"]:
        item, = [t for t in definitions[table["owner"]]["image_layout"]["tables"]
                 if t["address_point"] == rva(table["rva"])]
        assert item["object_offset"] == table["offset"] and item["table_evidence"] and item["rtti_evidence"]
        pub, = item["publics"]
        assert pub["name"].startswith("??_7" + table["owner"] + "@@") and pub["stream"]
        if table["owner"] == "Combined":
            assert any(b["unique_name"] == definitions[table["base"]]["unique_name"]
                       for b in item["bases_at_offset"])
        for slot in table["slots"]:
            s, = [s for s in item["slots"] if s["offset"] == slot["offset"]]
            assert s["name"] == slot["target"] and s["raw_target"] == rva(slot["rva"])
            assert s["body_id"] and s["final_target"] == rva(slot["rva"]) and not s["thunk"]
            if slot["target"].startswith(table["owner"] + "::"):
                assert s["method_record"]["property"] in ("introducing", "virtual")
                if slot["target"] in ("Combined::transform", "Combined::adjust", "Alternative::transform"):
                    assert s["method_record"]["role"] == "override"

    asks = [dict(name="Primary", site=rva(d["rva"])) for d in expected["dispatch"]]
    answers = batch(asks)
    assert answers == batch(asks)
    census = dict(question="unresolved-sites")
    rows, = batch([census])
    assert [(r["site"], r["resolution"]) for r in rows] == cohort
    assert all(r["flow_gaps"] and not r["paths"] and not r["runtime_proof"] for r in rows)
    by_site = {r["site"]: r["dispatch"] for r in rows}
    assert len(by_site) == len(cohort) > 1
    page = dict(census, request="page", scope="image-1", gap_detail="grouped", limit=1)
    for i, expected_row in enumerate(rows):
        raw = subprocess.check_output([exe, "query", "--output", graph, *pair],
                                      input=json.dumps(page).encode() + b"\n", timeout=45)
        item, summary = map(json.loads, raw.splitlines())
        assert item == dict(expected_row, request="page")
        assert summary["query_complete"] == (i == len(rows) - 1)
        if not summary["query_complete"]:
            page["continuation"] = summary["continuation"]
    for row, oracle in zip(answers, expected["dispatch"], strict=True):
        dispatch = row["dispatch"]
        assert by_site[rva(oracle["rva"])] == dispatch
        assert not dispatch["runtime_proof"] and dispatch["site"] == rva(oracle["rva"])
        assert dispatch["declared_method"] == "transform"
        fixed = len(oracle["targets"]) == 1
        assert dispatch["status"] == ("fixed_in_context" if fixed else "alternatives"), dispatch
        targets = []
        for alternative in dispatch["alternatives"]:
            evidence = alternative["evidence"]
            destination = evidence["destination"]
            targets.append(destination["name"])
            assert alternative["slot_offset"] == oracle["slot_offset"] and evidence["vfptr_store"]
            assert destination["body_id"] and destination["slot_evidence"] and destination["instance_id"]
            lookup, = batch([dict(question="lookup-function", body_id=destination["body_id"])], inputs=[])
            assert all(hit["body_id"] == destination["body_id"] for hit in lookup)
            assert destination["name"] in {n["spelling"] for hit in lookup for n in hit["names"]}
            assert destination["final_target"] == next(rva(s["rva"]) for t in expected["vftables"]
                                                       for s in t["slots"] if s["target"] == destination["name"])
            if not fixed:
                assert dispatch["needed"] and alternative["selector_site"]
        assert sorted(targets) == sorted(oracle["targets"])
    wrong, absent, unknown = batch([dict(asks[0], name="Secondary"), dict(name="AbsentClass"),
                                   dict(type_id="tpi:4294967295")])
    assert wrong["dispatch"]["status"] == "unknown"
    assert all(not r["definitions"] and r["needed"] for r in (absent, unknown))
    invalid = [dict(name="Node", type_id="tpi:42"), dict(name="Node", scope="build"),
               dict(type_id="ipi:0"), dict(type_id="tpi:4294967296"), dict(name="Node", site="1"),
               dict(name="Node", limit=0), dict(name="Node", continuation="bogus")]
    assert batch(invalid) == [None] * len(invalid)
    assert batch([asks[0]], []) == [None]
    for index in (1, 3):
        changed = work / ("modified" + pair[index].suffix)
        changed.write_bytes(pair[index].read_bytes() + b"\0")
        wrong = pair.copy()
        wrong[index] = changed
        assert batch([asks[0]], wrong) == [None]
    assert snapshot() == before
    check_pages(exe, work)
    print("x64: pointer types, recursion, incomplete declaration, layouts, fixed and selected dispatch verified")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        check(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), Path(folder))
