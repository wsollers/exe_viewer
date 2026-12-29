# SPDX-License-Identifier: BSD-2-Clause
"""Compare opt-in x64 argument copies with independent listing, MAP and linked-byte evidence."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def rva(value):
    return f"{value:016x}"


def check(exe, root, work):
    image = root / "pe" / "flow.exe"
    debug = root / "work-pe" / "flow.pdb"
    data = json.loads((root / "pe" / "expected.json").read_bytes())
    assert digest(image) == data["sha256"] and digest(debug) == data["debug"]["sha256"]
    calls = {c["source"]: c for c in data["calls"]}
    cases = {c["caller"]: c for c in data["cases"]}
    functions = {f["name"]: f for f in data["function_ranges"]}
    pair = ["--image", image, "--debug", debug]
    graph = work / "graph"
    capabilities = json.loads(subprocess.check_output([exe, "--capabilities"]))
    assert capabilities["value-flow"]["version"] == 1 and not capabilities["symbol-detail"]["value_flow"]
    assert capabilities["unresolved-sites"]["resolutions"] == ["unresolved", "unresolved_thunk"]
    assert b"value-flow" in subprocess.check_output([exe, "--help"])
    rc = subprocess.call([exe, "export", "--mode", "functions", "--output", graph, *pair])
    assert rc in (0, 3)

    def snapshot():
        return {p.name: digest(p) for p in graph.iterdir() if p.is_file()}

    def query(fields, inputs=pair, error=False, graph=graph, empty=False):
        request = dict(request="check", scope="image-1", question="value-flow",
                       gap_detail="grouped") | fields
        raw = subprocess.check_output([exe, "query", "--output", graph, *inputs],
                                      input=json.dumps(request).encode() + b"\n", timeout=30)
        *rows, end = map(json.loads, raw.splitlines())
        assert end["type"] == "summary" and end["count"] == len(rows)
        if error:
            assert not rows and end["status"] == "error" and not end["query_complete"], end
            return
        assert end["query_complete"] and end["status"] != "error", end
        if empty:
            assert not rows, rows
            return
        result, = rows
        return result

    before = snapshot()
    saved = dict(name="flow_receive", local="saved")
    ordinary = query(dict(saved, question="symbol-detail"))
    edges = ordinary["structural_calls"]["outgoing"]
    site = rva(calls["flow_receive"]["rva"])
    # flow_forward passes RCX on unchanged. The site has both functions its known callers supply.
    assert {(e["site"], e["resolution"], e["confidence"]) for e in edges} == {(site, "candidates", "candidate")}
    assert [e["destination_location"]["rva"] for e in edges] == [
        rva(functions[name]["start_rva"]) for name in ("flow_alpha", "flow_beta")]
    assert ordinary["provenance"]["assignment"]["status"] == "unknown"
    landing = query(saved)
    assert landing == query(saved)
    assert not landing["runtime_proof"] and not landing["exhaustive"]
    assert landing["pointee"] == "not_tracked" and landing["status"] == "unknown"
    assert landing["flow_gaps"], landing

    def paths(result):
        mapped = {p["hops"][0]["name"]: p for p in result["paths"]}
        assert len(mapped) == len(result["paths"]) and mapped.keys() == cases.keys(), result
        for caller, path in mapped.items():
            names = [caller, "flow_forward", "flow_receive"]
            assert [h["name"] for h in path["hops"]] == names
            for hop, name in zip(path["hops"], names):
                assert hop["site"] == rva(calls[name]["rva"])
                assert hop["entry"] == rva(functions[name]["start_rva"])
                assert hop["body_id"] and hop["site_evidence"] and hop["signature_evidence"]
                assert hop["source_location"]["rva"] == hop["site"]
                if calls[name]["kind"] == "direct":
                    assert hop["direct_target"] == rva(calls[name]["target_rva"])
                    assert hop["dispatch_kind"] == "direct"
                    assert hop["destination_location"]["rva"] == hop["direct_target"]
        return mapped

    pointers = paths(landing)
    census = dict(question="unresolved-sites")
    query(census, empty=True)  # Candidate-only sites are not unresolved.
    # Without the callers that supply an address, the same site has no candidate.
    subprocess.run(["link", "/nologo", "/WX", "/Brepro", "/debug:full", "/incremental:no",
                    "/opt:ref,noicf", "/entry:flow_unknown", "/subsystem:console", "/nodefaultlib",
                    f"/out:{work / 'open.exe'}", root / "work-pe" / "flow.obj"], check=True)
    alone, opened = ["--image", work / "open.exe", "--debug", work / "open.pdb"], work / "open"
    rc = subprocess.call([exe, "export", "--mode", "functions", "--output", opened, *alone])
    assert rc in (0, 3)
    operand = query(census, alone, graph=opened)
    known = query(saved, alone, graph=opened)
    assert operand["local"] == "saved" and operand["dispatch"]["status"] == "unknown"
    assert operand["paths"] == known["paths"] and len(known["paths"]) == 1
    assert [h["name"] for h in known["paths"][0]["hops"]] == ["flow_unknown", "flow_forward", "flow_receive"]
    assert known["paths"][0]["target_status"] == "unknown"
    assert operand["resolution"] == "unresolved" and operand["status"] == "unknown"
    query(dict(census, local="saved"), error=True)
    query(dict(census, scope="build"), error=True)
    query(census, [], error=True)
    integers = paths(query(dict(name="flow_forward", local="value")))
    assert paths(query(dict(name="flow_forward", local="action"))) == pointers
    assert paths(query(dict(instance_id=ordinary["instance_id"], local="saved"))) == pointers
    for caller, case in cases.items():
        path = pointers[caller]
        assert [h["argument"] for h in path["hops"]] == [1, 1, None]
        assert path["hops"][-1]["use"] == "indirect_operand"
        assert path["hops"][-1]["steps"][-1]["operation"] == "reload"
        assert path["hops"][-1]["steps"][-1]["site"] == site
        if case["status"] == "known":
            fixed = query(dict(name=caller, local="local"))
            assert fixed["paths"] == [path] and fixed["status"] == "matched", fixed
            assert path["target_status"] == "fixed_in_context" and path["target_body_id"]
            assert path["target_names"] == [case["action"]]
            assert path["address_rva"] == rva(case["action_rva"])
            assert path["hops"][-1]["dispatch_kind"] == "pointer"
            assert path["hops"][-1]["destination_location"]["rva"] == path["address_rva"]
            loads = [m for m in data["materializations"] if m["source"] == caller]
            steps = path["hops"][0]["steps"]
            assert steps[0]["site"] == rva(loads[-1]["rva"])
            assert ("overwrite" in [s["operation"] for s in steps]) == bool(case["overwritten"])
        else:
            assert path["target_status"] == "unknown" and path["target_body_id"] is None
            assert path["address_rva"] is None and not path["target_names"]
            assert path["hops"][-1]["destination_location"] is None
        value = integers[caller]
        assert value["integer"] == case["value"]
        assert [h["argument"] for h in value["hops"]] == [2, 2, 1]
        assert value["target_status"] == "not_traced"

    partial = query(dict(saved, depth=2))
    assert partial["status"] == "unknown" and partial["flow_gaps"]
    assert all(len(p["hops"]) <= 2 and not p["target_body_id"] for p in partial["paths"])
    assert query(dict(saved, depth=2)) == partial
    absent = query(dict(saved, local="missing"))
    assert absent["status"] == "unknown" and not absent["paths"] and absent["flow_gaps"]
    for invalid in (dict(name="flow_first"), dict(saved, depth=9), dict(saved, depth=0),
                    dict(saved, scope="build"), dict(saved, rva=site)):
        query(invalid, error=True)
    query(saved, [], error=True)
    for index in (1, 3):
        changed = work / ("modified" + pair[index].suffix)
        changed.write_bytes(pair[index].read_bytes() + b"\0")
        wrong = pair.copy()
        wrong[index] = changed
        query(saved, wrong, error=True)
        query(census, wrong, error=True)
    assert query(dict(saved, question="symbol-detail")) == ordinary and snapshot() == before
    print("x64: unresolved site, 3 fixed contexts / 2 targets, 1 runtime input, 4 integer paths")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        check(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), Path(tmp))
