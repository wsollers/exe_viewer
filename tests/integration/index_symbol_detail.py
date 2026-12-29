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


def unknown(fact):
    assert fact["status"] == "unknown" and fact["needed"], fact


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
    inventory = output.parent / "detail.json"
    entry = dict(id="image-1", path=str(image), debug=str(pdb), code_owner="application",
                 sha256=digest(image), debug_sha256=digest(pdb))
    inventory.write_text(json.dumps(dict(id="detail", variant="pe", revision="one", images=[entry])))
    result = subprocess.run([exe, "export", "--mode", "functions", "--output", output,
                             "--manifest", inventory])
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
    assert proc["code_provenance"]["category"] == "application"
    assert header["code_provenance"] == header["procedure_code_provenance"] == proc["code_provenance"]
    assert header["name"] == "header" and header["role"] == "parameter"
    assert header["type_name"] == "MessageHeader*" and header["pointer"] is True
    location, = header["locations"]
    assert (location["register_id"], location["offset"]) == (335, 64)
    assert location["ranges"] is None and header["location_status"] == "legacy"
    assert header["optimized_out"] is None and proc["home_signature_evidence"]
    protection = proc["protection"]
    assert protection["image"]["cet_compat"] == "set" and protection["image"]["evidence_id"]
    assert protection["image"]["locator"].startswith("PE:")
    unknown(protection["site_checks"])
    unknown(protection["runtime_enforcement"])
    unknown(protection["cookie"])
    assert not protection["cookie"]["records"]
    frame, = protection["frame"]["records"]
    assert frame["security_checks"] is False
    assert location["frame_association"] == dict(status="layout_only", frame_record=frame["record"],
                                                  base_register_id=335, offset_in_fixed_frame=False,
                                                  same_base_cookie_record=None)
    unknown(header["protection_coverage"])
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
        for e in preview[direction] + rest:
            assert e["caller_code_provenance"] == main["code_provenance"]
            assert e["callee_code_provenance"] == proc["code_provenance"]
            assert e["source_location"]["rva"] == e["site"]
            assert e["destination_location"]["rva"] == proc["start"]
            assert e["dispatch_kind"] == "direct" and e["image_relation"] == "same_image"
    block, = witness["blocks"]
    stamps = dict(name="inspect_message", local="stamp")
    both, = query(dict(stamps, rva=rva(block["start_rva"])))
    first, second = both["variables"]
    assert first["record"] != second["record"] and first["scope"] != second["scope"]
    assert [v["locations"][0]["offset"] for v in (first, second)] == [32, 36]
    for variable in (first, second):
        assert variable["code_provenance"] == proc["code_provenance"]
        unknown(variable["locations"][0]["frame_association"])  # No range at this PC.
    data = query(dict(name="observed"), [], "lookup-variable")
    assert data and all(v["code_provenance"] == proc["code_provenance"] for v in data)
    assert any(v["role"] == "static" and v["rva"] and v["locator"] for v in data)
    assert data[0] in query(dict(rva=data[0]["rva"]), [], "lookup-variable")
    query(dict(name="observed", rva=data[0]["rva"]), [], "lookup-variable", error=True)
    outside, = query(dict(stamps, rva=rva(block["end_rva"])))
    assert [v["record"] for v in outside["variables"]] == [first["record"]]

    tag = dict(name="read_kind", local="tag")
    optimized, = query(tag)
    variable, = optimized["variables"]
    location, = variable["locations"]
    expected = sorted((rva(v["live_start_rva"]), rva(v["live_end_rva"]))
                      for v in witness["variables"] if v["name"] == "tag")
    assert location["register_id"] == 17
    unknown(location["frame_association"])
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

    framed, = query(dict(name="record_frame"))
    facts = framed["protection"]
    assert facts["image"] == protection["image"]
    for part, kind in (("frame", "S_FRAMEPROC"), ("cookie", "S_FRAMECOOKIE")):
        assert facts[part]["scope"] == "physical_procedure" and facts[part]["source"] == kind
        assert facts[part]["status"] == "recorded"
    frame, = facts["frame"]["records"]
    cookie, = facts["cookie"]["records"]
    expected_frame = next(f for f in witness["function_ranges"] if f["name"] == "record_frame")
    assert all(frame[k] == v for k, v in expected_frame["frame"].items())
    assert frame["frame_bytes"] == witness["frame_layout"]["frame_bytes"]
    assert cookie["offset"] == witness["frame_layout"]["cookie_offset"]
    assert cookie["register_id"] == 335 and cookie["kind"] == 1
    assert frame["record"] != cookie["record"]
    unknown(facts["site_checks"])
    unknown(facts["runtime_enforcement"])
    for variable in framed["variables"]:
        unknown(variable["protection_coverage"])
    array, = [v for v in framed["variables"] if v["name"] == "bytes" and v["role"] == "local"]
    home, = array["locations"]
    assert home["offset"] == witness["frame_layout"]["array_offset"]
    assert home["ranges"] == [dict(start=rva(expected_frame["start_rva"]), end=rva(expected_frame["end_rva"]))]
    assert home["frame_association"] == dict(status="recorded", frame_record=frame["record"],
                                             base_register_id=335, offset_in_fixed_frame=True,
                                             same_base_cookie_record=cookie["record"])
    selected = dict(name="record_frame", local="bytes")
    at_start, = query(dict(selected, rva=rva(expected_frame["start_rva"])))
    assert array in at_start["variables"]
    for v in at_start["variables"]:
        if v["location_status"] == "legacy":
            unknown(v["locations"][0]["frame_association"])
    assert not query(dict(selected, rva=rva(expected_frame["end_rva"])))
    assert {p.name: digest(p) for p in output.iterdir() if p.is_file()} == before


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        check(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), Path(work) / "graph")
