# SPDX-License-Identifier: BSD-2-Clause
"""Build MSVC x64 variable witnesses or verify a bundle without running the target."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess


HERE = Path(__file__).resolve().parent
CHAIN = ("main", "inspect_message", "read_kind")
FUNCTIONS = (*CHAIN, "record_frame")
FILES = ("detail.exe", "detail.map", "LICENSE")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def run(work, *args):
    result = subprocess.run(args, cwd=work, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            env=dict(os.environ, VSLANG="1033", TEMP=str(work), TMP=str(work),
                                     _NT_SYMBOL_PATH="", _NT_ALT_SYMBOL_PATH=""))
    text = result.stdout.decode("utf-8", errors="replace").replace("\r\n", "\n")
    require(result.returncode == 0, f"{args[0]} failed:\n{text}")
    return text


def match(pattern, text):
    result = re.search(pattern, text, re.M)
    require(result, f"missing compiler evidence: {pattern}")
    return result


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def symbols(path):
    text = path.read_text(encoding="utf-8")
    base = int(match(r"Preferred load address is (\w+)", text)[1], 16)
    return {name: int(match(rf"^\s*0001:\w+\s+{name}\s+(\w+) f\s+detail.obj", text)[1], 16) - base
            for name in FUNCTIONS}


def inspect(work, starts):
    headers = run(work, "dumpbin", "/nologo", "/nopdb", "/headers", "detail.exe")
    require("8664 machine (x64)" in headers, "expected x64 target")
    guid, age = match(r"RSDS, \{([\w-]+)\}, (\d+), detail\.pdb", headers).groups()
    debug = dict(name="detail.pdb", identity=f"{guid}:{age}", sha256=digest(work / "detail.pdb"))
    section = match(r"\.text name\n\s*(\w+) virtual size\n\s*(\w+) virtual address .*\n"
                    r"\s*(\w+) size of raw data\n\s*(\w+) file pointer to raw data", headers)
    size, base, raw, offset = (int(value, 16) for value in section.groups())
    sdk = Path(os.environ["VSINSTALLDIR"]) / "DIA SDK"
    run(work, "cl", "/nologo", "/EHsc", "/W4", "/WX", "/std:c++latest", f"/I{sdk / 'include'}",
        "read_detail.cpp", "/link", f"/libpath:{sdk / 'lib' / 'amd64'}", "diaguids.lib",
        "ole32.lib", "oleaut32.lib", "advapi32.lib")
    text = run(work, work / "read_detail.exe", sdk / "bin" / "amd64" / "msdia140.dll",
               "detail.pdb", "{" + guid + "}", age, *(str(starts[name]) for name in FUNCTIONS))
    (work / "dia.txt").write_text(text, encoding="utf-8")
    functions, blocks, variables = [], [], []
    for line in text.splitlines():
        record, owner, *fields = line.split()
        if record == "frame":
            checks, local, parameter = map(int, fields)
            require(functions[-1]["name"] == owner, "frame owner mismatch")
            functions[-1]["frame"] = dict(security_checks=bool(checks),
                                          local_base_register_id=local or None,
                                          parameter_base_register_id=parameter or None)
        elif record == "data":
            scope, name, kind, shape, *numbers = fields
            location, reg, displacement, start, length, count = [
                None if n == "-" else int(n) for n in numbers]
            variables.append(dict(function=owner, scope=scope, name=name, data_kind=int(kind),
                                  type=shape, location_type=location, register_id=reg,
                                  offset=displacement, live_start_rva=start,
                                  live_end_rva=None if start is None else start + length,
                                  live_range_count=count))
        else:
            start, length = map(int, fields)
            require(base <= start < start + length <= base + min(size, raw), "scope outside .text")
            if record == "function":
                functions.append(dict(name=owner, start_rva=start, end_rva=start + length,
                                      start_file_offset=offset + start - base))
            else:
                require(record == "block", "unexpected DIA row")
                blocks.append(dict(function=owner, start_rva=start, end_rva=start + length))
    return debug, functions, blocks, variables


def graph(work, starts):
    listing = (work / "detail.cod").read_text(encoding="utf-8", errors="replace")
    edges = []
    for owner, target in zip(CHAIN, CHAIN[1:]):
        body = match(rf"^{owner}\s+PROC\b([\s\S]*?)^{owner}\s+ENDP", listing)[1]
        sites = re.findall(rf"^\s*(\w+)\s+e8 00 00 00 00\s+call\s+{target}\b", body, re.M)
        require(len(sites) == (65 if owner == "main" else 1), "unexpected compiler call count")
        relative = sites[0]
        edges.append(dict(source=owner, source_rva=starts[owner], kind="direct",
                          rva=starts[owner] + int(relative, 16), target=target, target_rva=starts[target],
                          sites=[starts[owner] + int(site, 16) for site in sites]))
    return edges


def frame_layout(work):
    listing = (work / "detail.cod").read_text(encoding="utf-8", errors="replace")
    frame = match(r";\s*COMDAT record_frame\n([\s\S]*?)^record_frame\s+ENDP", listing)[1]
    return dict(frame_bytes=int(match(r"\bsub\s+rsp,\s*(\d+)", frame)[1]),
                cookie_offset=int(match(r"^__\$ArrayPad\$\s*=\s*(\d+)", frame)[1]),
                array_offset=int(match(r"^bytes\$\s*=\s*(\d+)", frame)[1]))


def verify(bundle):
    m = json.loads((bundle / "expected.json").read_text(encoding="utf-8"))
    require(m["schema"] == "symbol-detail-fixture-v1" and m["format"] == "pe"
            and m["image"] == "detail.exe" and m["map"] == "detail.map", "wrong fixture")
    require(m["sha256"] == {name: digest(bundle / name) for name in FILES}, "bundle digest mismatch")
    pdb = bundle.parent / "work-pe" / "detail.pdb"
    require(m["debug"]["name"] == "detail.pdb" and m["debug"]["sha256"] == digest(pdb),
            "missing or wrong private debug companion")
    image = (bundle / "detail.exe").read_bytes()
    starts = symbols(bundle / "detail.map")
    ranges = m["function_ranges"]
    require([f["name"] for f in ranges] == list(FUNCTIONS), "wrong functions")
    for f in ranges:
        require(f["start_rva"] == starts[f["name"]] < f["end_rva"], "map and DIA disagree")
    edges = m["graph_edges"]
    require(len(edges) == 2, "expected two direct calls")
    for edge, owner, target in zip(edges, ranges, CHAIN[1:]):
        pc = edge["rva"]
        require(edge["kind"] == "direct" and edge["source"] == owner["name"]
                and edge["target"] == target and edge["target_rva"] == starts[target]
                and edge["source_rva"] == owner["start_rva"] <= pc <= owner["end_rva"] - 5,
                "wrong call chain")
        require(edge["sites"][0] == pc and len(set(edge["sites"])) ==
                (65 if edge["source"] == "main" else 1), "unexpected linked call count")
        for site in edge["sites"]:
            require(owner["start_rva"] <= site <= owner["end_rva"] - 5, "site outside function")
            off = owner["start_file_offset"] + site - owner["start_rva"]
            rel = int.from_bytes(image[off + 1:off + 5], "little", signed=True)
            require(image[off] == 0xE8 and site + 5 + rel == starts[target], "wrong linked call")
    block, = m["blocks"]
    require(block["function"] == "inspect_message" and ranges[1]["start_rva"] <= block["start_rva"]
            < block["end_rva"] <= ranges[1]["end_rva"], "wrong lexical scope")
    rows = m["variables"]
    framed = ranges[-1]
    require([f["name"] for f in ranges if f["frame"]["security_checks"]] == ["record_frame"],
            "expected one DIA function with security checks")
    array, = [r for r in rows if r["function"] == "record_frame" and r["name"] == "bytes"]
    layout = m["frame_layout"]
    require(array["location_type"] == 3 and array["register_id"] == framed["frame"]["local_base_register_id"] == 335
            and array["live_range_count"] == 1 and array["live_start_rva"] == framed["start_rva"]
            and array["live_end_rva"] == framed["end_rva"]
            and array["offset"] == layout["array_offset"] < layout["cookie_offset"] < layout["frame_bytes"],
            "DIA and compiler frame layout disagree")
    require(len([r for r in rows if r["function"] in CHAIN]) == 6, "unexpected DIA data rows")
    stack = [r for r in rows if r["function"] == "inspect_message"]
    require({(r["scope"], r["name"], r["data_kind"], r["type"], r["offset"]) for r in stack}
            == {("function", "header", 3, "MessageHeader*", 64),
                ("function", "stamp", 1, "u32", 32), ("block", "stamp", 1, "u32", 36)}
            and all(r["location_type"] == 3 and r["register_id"] == 335 and r["live_start_rva"] is None
                    and r["live_end_rva"] is None and r["live_range_count"] is None for r in stack),
            "expected RSP-relative parameter and two scoped locals, without recorded live ranges")
    live = [r for r in rows if r["function"] == "read_kind"]
    require(all(r["scope"] == "function" and r["location_type"] == 5 and r["offset"] is None
                and ranges[2]["start_rva"] <= r["live_start_rva"] < r["live_end_rva"] <= ranges[2]["end_rva"]
                for r in live), "invalid register locations")
    require(sorted((r["name"], r["data_kind"], r["type"], r["register_id"], r["live_range_count"])
                   for r in live) == [("header", 3, "MessageHeader*", 330, 1), ("tag", 1, "u32", 17, 2),
                                      ("tag", 1, "u32", 17, 2)], "missing optimized DIA records")
    first, second = sorted((r["live_start_rva"], r["live_end_rva"]) for r in live if r["name"] == "tag")
    require(first[1] < second[0], "no interior gap between the tag live ranges")
    require(m["missing"]["function"] == "read_kind" and m["missing"]["name"] == "unused_code"
            and m["missing"]["status"] == "unsupported", "no explicit missing-name result")
    print(f"verified: 66 sites, 2 scoped stamps, tag gap [{first[1]:#x}, {second[0]:#x}), unused_code missing")


def generate(root):
    require(os.environ.get("VSCMD_ARG_TGT_ARCH") == "x64" and os.environ.get("VSINSTALLDIR"),
            "use a VS 2026 x64 Native Tools command prompt")
    work, bundle = root / "work-pe", root / "pe"
    require(not bundle.exists() and not work.exists(), "use a fresh output root")
    work.mkdir(parents=True)
    for name in ("detail.cpp", "read_detail.cpp"):
        shutil.copyfile(HERE / name, work / name)
    run(work, "cl", "/nologo", "/c", "/O2", "/W4", "/WX", "/MD", "/std:c++latest", "/Z7", "/Zo", "/GS",
        "/FAsc", "/Gy", "/experimental:deterministic", f"/pathmap:{work}=X:\\fixture", "detail.cpp")
    run(work, "link", "/nologo", "/WX", "/Brepro", "/debug:full", "/incremental:no", "/opt:ref,noicf",
        "/map:detail.map", "/pdbaltpath:detail.pdb", "/entry:main", "/subsystem:console",
        "/include:record_frame", "/cetcompat", "/out:detail.exe", "detail.obj")
    starts = symbols(work / "detail.map")
    debug, functions, blocks, variables = inspect(work, starts)
    edges = graph(work, starts)
    require(not any(r["name"] == "unused_code" for r in variables), "unused_code is not missing")
    missing = dict(function="read_kind", name="unused_code", status="unsupported",
                   reason="No such data name reported by DIA; no location established")
    bundle.mkdir()
    for name in FILES[:2]:
        shutil.copyfile(work / name, bundle / name)
    shutil.copyfile(HERE.parents[2] / "LICENSE", bundle / "LICENSE")
    manifest = dict(schema="symbol-detail-fixture-v1", format="pe", image="detail.exe", map="detail.map",
                    sha256={name: digest(bundle / name) for name in FILES}, debug=debug,
                    function_ranges=functions, graph_edges=edges, blocks=blocks, frame_layout=frame_layout(work),
                    variables=variables, missing=missing)
    (bundle / "expected.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                                          encoding="utf-8", newline="\n")
    verify(bundle)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    options = parser.add_mutually_exclusive_group(required=True)
    options.add_argument("--out", type=Path, help="fresh private output root")
    options.add_argument("--verify", type=Path, help="verify bundle and matching private PDB, no SDK required")
    args = parser.parse_args()
    if args.out:
        generate(args.out.resolve())
    else:
        verify(args.verify / "pe")
