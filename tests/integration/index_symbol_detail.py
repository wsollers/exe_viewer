# SPDX-License-Identifier: BSD-2-Clause
"""Compare selected CodeView records with the independent x64 DIA witness."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def rva(n):
    return f"{n:016x}"


def check(exe, root, output):
    image = root / "pe" / "detail.exe"
    pdb = root / "work-pe" / "detail.pdb"
    witness = json.loads((root / "pe" / "expected.json").read_bytes())
    assert digest(image) == witness["sha256"]["detail.exe"]
    assert digest(pdb) == witness["debug"]["sha256"]
    pair = ["--image", image, "--debug", pdb]
    capabilities = json.loads(subprocess.check_output([exe, "--capabilities"]))
    assert capabilities["symbol-detail"]["version"] == 1
    assert b"symbol-detail" in subprocess.check_output([exe, "--help"])
    result = subprocess.run([exe, "export", "--mode", "functions", "--output", output, *pair])
    assert result.returncode in (0, 3)
    before = {p.name: digest(p) for p in output.iterdir() if p.is_file()}

    def query(fields, inputs=pair, question="symbol-detail", error=False):
        request = dict(request="a", scope="image-1", question=question, gap_detail="grouped") | fields
        raw = subprocess.check_output([exe, "query", "--output", output, *inputs],
                                      input=json.dumps(request).encode() + b"\n", timeout=30)
        *rows, summary = map(json.loads, raw.splitlines())
        assert summary["type"] == "summary" and summary["count"] == len(rows)
        if error:
            assert not rows and summary["status"] == "error" and not summary["query_complete"], summary
        else:
            assert summary["status"] != "error" and summary["query_complete"], summary
        return rows

    selected = dict(name="inspect_message", local="header")
    query(selected, [], error=True)
    query(dict(selected, rva="102c"), error=True)
    query(dict(selected, scope="build"), error=True)
    query(dict(selected, instance_id="conflict"), error=True)
    missing = ["--image", image, "--debug", root / "absent.pdb"]
    query(selected, missing, error=True)
    assert query(dict(name="inspect_message"), missing, "lookup-function")
    for index, path in [(1, image), (3, pdb)]:
        changed = output.parent / ("modified" + path.suffix)
        changed.write_bytes(path.read_bytes() + b"\0")
        bad_pair = pair.copy()
        bad_pair[index] = changed
        query(selected, bad_pair, error=True)

    proc, = query(selected)
    header, = proc["variables"]
    assert header["name"] == "header" and header["role"] == "parameter"
    assert header["type_name"] == "MessageHeader*" and header["pointer"] is True
    location, = header["locations"]
    assert (location["register_id"], location["offset"]) == (335, 64)
    assert location["ranges"] is None and header["location_status"] == "legacy"
    assert header["optimized_out"] is None and proc["home_signature_evidence"]
    assert proc["origin_evidence"] == "debug_declarations_only"
    for field in ("assignment", "uses", "argument_mapping", "pointee"):
        assert proc["provenance"][field]["status"] == "unknown"
        assert proc["provenance"][field]["needed"]
    for key in ("body_id", "definition_id", "instance_id"):
        assert query({key: proc[key], "local": "header"}) == [proc]

    for name, edge in zip(("incoming", "outgoing"), witness["graph_edges"]):
        assert any(e["site"] == rva(edge["rva"]) and e["confidence"] == "definite"
                   for e in proc["structural_calls"][name])
    main, = query(dict(name="main"))
    for row, direction in ((main, "outgoing"), (proc, "incoming")):
        preview = row["structural_calls"]
        rest = query(preview[direction + "_next"], [])
        assert [e["site"] for e in preview[direction] + rest] == [
            rva(site) for site in witness["graph_edges"][0]["sites"]]
    block, = witness["blocks"]
    stamps = dict(name="inspect_message", local="stamp")
    both, = query(dict(stamps, rva=rva(block["start_rva"])))
    first, second = both["variables"]
    assert first["record"] != second["record"] and first["scope"] != second["scope"]
    assert [v["locations"][0]["offset"] for v in (first, second)] == [32, 36]
    outside, = query(dict(stamps, rva=rva(block["end_rva"])))
    assert [v["record"] for v in outside["variables"]] == [first["record"]]

    tag = dict(name="read_kind", local="tag")
    optimized, = query(tag)
    variable, = optimized["variables"]
    location, = variable["locations"]
    expected = sorted((rva(v["live_start_rva"]), rva(v["live_end_rva"]))
                      for v in witness["variables"] if v["name"] == "tag")
    assert location["register_id"] == 17
    assert variable["role"] == "local" and variable["optimized_out"] is False
    params, = query(dict(name="read_kind", local="header"))
    assert any(v["role"] == "parameter" and v["type_name"] == "MessageHeader*" and
               v["locations"][0]["register_id"] == 330 for v in params["variables"])
    assert [(r["start"], r["end"]) for r in location["ranges"]] == expected
    assert location["gaps"] == [{"start": expected[0][1], "end": expected[1][0]}]
    for pc, status in ((expected[0][1], "gap"), (expected[1][0], "recorded")):
        row, = query(dict(tag, rva=pc))
        assert row["variables"][0]["location_status"] == status
    missing_local, = query(dict(name="read_kind", local="unused_code"))
    assert missing_local["status"] == "unknown" and not missing_local["variables"]
    assert missing_local["detail_gaps"]
    assert {p.name: digest(p) for p in output.iterdir() if p.is_file()} == before


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        check(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), Path(work) / "graph")
