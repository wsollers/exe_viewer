# SPDX-License-Identifier: BSD-2-Clause
"""Build or verify a tiny MSVC x64 call-flow witness without loading the executable."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
from uuid import UUID


# Ordered assignments to the same local, followed by the unsigned argument.
CASES = {
    "flow_first": (("flow_alpha",), 17),
    "flow_second": (("flow_beta",), 34),
    "flow_unknown": ((), 51),
    "flow_replace": (("flow_alpha", "flow_beta"), 68),
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def build(root):
    require(os.environ.get("VSCMD_ARG_TGT_ARCH") == "x64", "use VS 2026 x64 Native Tools")
    work, bundle = root / "work-pe", root / "pe"
    require(not work.exists() and not bundle.exists(), "use a fresh output root")
    work.mkdir(parents=True)
    shutil.copyfile(Path(__file__).with_name("flow.cpp"), work / "flow.cpp")

    # /pathmap alone leaves absolute object names in the linker's PDB records.
    subst = Path(os.environ["SystemRoot"]) / "System32" / "subst.exe"
    env = dict(os.environ, TEMP="X:\\", TMP="X:\\", VSLANG="1033", CL="", _CL_="", LINK="", _LINK_="")
    subprocess.run([subst, "X:", work], check=True)
    try:
        subprocess.run(["cl", "/nologo", "/c", "/Od", "/Ob0", "/GS-", "/W4", "/WX", "/Zl",
                        "/Z7", "/FAsc", "/Gy", "/experimental:deterministic", "flow.cpp"],
                       cwd="X:\\", env=env, check=True)
        subprocess.run(["link", "/nologo", "/WX", "/Brepro", "/debug:full", "/incremental:no",
                        "/opt:ref,noicf", "/entry:flow_first", "/subsystem:console", "/nodefaultlib",
                        "/export:flow_second", "/export:flow_unknown", "/export:flow_replace",
                        "/map:flow.map", "/pdbaltpath:flow.pdb", "/out:flow.exe", "flow.obj"],
                       cwd="X:\\", env=env, check=True)
    finally:
        subprocess.run([subst, "X:", "/d"], check=True)
    bundle.mkdir()
    shutil.copyfile(work / "flow.exe", bundle / "flow.exe")
    (bundle / "expected.json").write_text(json.dumps(inspect(root), indent=2) + "\n",
                                          encoding="utf-8", newline="\n")


def text_section(image):
    pe, = struct.unpack_from("<I", image, 0x3C)
    sig, machine, count, optional = struct.unpack_from("<4sHH12xH", image, pe)
    require(sig == b"PE\0\0" and machine == 0x8664, "not x64 PE")
    base, = struct.unpack_from("<Q", image, pe + 24 + 24)
    for i in range(count):
        section = pe + 24 + optional + i * 40
        name, size, rva, raw, offset = struct.unpack_from("<8sIIII", image, section)
        if name == b".text\0\0\0":
            require(0 < size <= raw <= len(image) - offset, "invalid .text")
            return base, rva, offset, image[offset:offset + size]
    raise ValueError("missing .text")


def debug_info(image, pdb):
    # MSVC may reorder PDB streams between builds. Compare the stable GUID and age.
    guid, age, name = struct.unpack_from("<16sI9s", image, image.index(b"RSDS") + 4)
    require(name == b"flow.pdb\0" and pdb.startswith(b"Microsoft C/C++ MSF 7.00"), "wrong PDB")
    page, _, pages = struct.unpack_from("<III", pdb, 32)
    require(page * pages == len(pdb) and page > 0, "invalid PDB size")
    identity = struct.pack("<I", age) + guid
    require(any(pdb[p + 8:p + 28] == identity for p in range(0, len(pdb), page)), "PDB identity mismatch")
    return dict(name="flow.pdb", identity=f"{UUID(bytes_le=guid)}:{age}", sha256=hashlib.sha256(pdb).hexdigest())


def shape(name):
    """Required RSP homes after allocation and exact instruction sequence, except rel32."""
    if name in ("flow_alpha", "flow_beta"):
        add = "83c003" if name == "flow_alpha" else "83c007"
        return {"value": 8}, ["894c2408", "8b442408", add, "c3"]
    home = ["89542410", "48894c2408"]
    if name == "flow_forward":
        return {"action": 48, "value": 56}, home + [
            "4883ec28", "8b542438", "488b4c2430", "call flow_receive", "4883c428", "c3"]
    if name == "flow_receive":
        return {"saved": 32, "action": 64, "value": 72}, home + [
            "4883ec38", "488b442440", "4889442420", "8b4c2448", "ff542420", "ffc0", "4883c438", "c3"]
    targets, value = CASES[name]
    arg = "ba" + struct.pack("<I", value).hex()
    if not targets:
        return {"runtime": 48}, [
            "48894c2408", "4883ec28", arg, "488b4c2430", "call flow_forward", "4883c428", "c3"]
    code = ["4883ec38"]
    for target in targets:
        code.extend(["lea " + target, "4889442420"])
    return {"local": 32}, code + [arg, "488b4c2420", "call flow_forward", "4883c438", "c3"]


def inspect(root):
    work, bundle = root / "work-pe", root / "pe"
    image = (bundle / "flow.exe").read_bytes()
    pdb = (work / "flow.pdb").read_bytes()
    listing = (work / "flow.cod").read_text(encoding="utf-8")
    link_map = (work / "flow.map").read_text(encoding="utf-8")
    base, text_rva, raw, text = text_section(image)
    starts = {name: int(va, 16) - base for name, va in re.findall(
        r"^\s*0001:\w+\s+(\w+)\s+(\w+) f\s+flow\.obj", link_map, re.M)}
    require(starts.keys() == CASES.keys() | {"flow_alpha", "flow_beta", "flow_forward", "flow_receive"},
            "unexpected map functions")
    functions, calls, addresses = [], [], []
    for name, start in sorted(starts.items(), key=lambda p: p[1]):
        prefix, body = re.search(rf"^((?:\w+\$ = \d+\n)+){name} PROC\b(.*?)^{name} ENDP",
                                 listing, re.M | re.S).groups()
        homes = {key: int(n) for key, n in re.findall(r"(\w+)\$ = (\d+)", prefix)}
        expected_homes, code = shape(name)
        require(homes == expected_homes, f"{name}: stack homes changed")
        # /FAsc wraps seven-byte LEAs onto two lines.
        rows = re.findall(r"^ +(\w{5})\s+((?:[\da-f]{2}\s+)+)(\w+)\s+([^;\n]*)", body, re.M)
        pc = start
        for (offset, data, op, operands), expected in zip(rows, code, strict=True):
            require(pc == start + int(offset, 16) and pc >= text_rva, f"{name}: bad listing offset")
            encoded = bytes.fromhex(data)
            if expected.startswith(("lea ", "call ")):
                kind, target = expected.split()
                lea = kind == "lea"
                opcode = b"\x48\x8d\x05" if lea else b"\xe8"
                require(op == kind and operands.strip() == ("rax, OFFSET FLAT:" if lea else "") + target
                        and encoded == opcode + bytes(4), f"{name}: wrong relocation at {pc:#x}")
                encoded = opcode + struct.pack("<i", starts[target] - pc - len(encoded))
                site = dict(source=name, rva=pc, target=target, target_rva=starts[target])
                if lea:
                    addresses.append(site)
                else:
                    calls.append(dict(site, kind="direct"))
            else:
                require(encoded.hex() == expected, f"{name}: unexpected instruction at {pc:#x}")
                if expected == "ff542420":
                    require(op == "call" and operands.strip() == "QWORD PTR saved$[rsp]", "wrong receiver")
                    calls.append(dict(source=name, rva=pc, target=None, target_rva=None,
                                      kind="indirect", rsp_offset=homes["saved"]))
            pos = pc - text_rva
            require(text[pos:pos + len(encoded)] == encoded, f"{name}: linked bytes differ at {pc:#x}")
            pc += len(encoded)
        functions.append(dict(name=name, start_rva=start, end_rva=pc,
                              start_file_offset=raw + start - text_rva, rsp_homes=homes))
    cases = []
    for caller, (targets, value) in CASES.items():
        target = targets[-1] if targets else None
        cases.append(dict(caller=caller, value=value, action=target, action_rva=starts.get(target),
                          status="known" if target else "unknown", overwritten=list(targets[:-1])))
    return dict(schema="symbol-flow-fixture-v1", format="pe", image="flow.exe",
                sha256=hashlib.sha256(image).hexdigest(), debug=debug_info(image, pdb),
                function_ranges=functions, calls=calls, materializations=addresses,
                arguments=dict(action=dict(position=0, register="rcx"), value=dict(position=1, register="edx"),
                               indirect_value=dict(position=0, register="ecx")), cases=cases)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    options = parser.add_mutually_exclusive_group(required=True)
    options.add_argument("--out", type=Path, help="fresh root; build needs a free X: for the private work path")
    options.add_argument("--verify", type=Path, help="verify existing outputs, no SDK required")
    args = parser.parse_args()
    root = (args.out or args.verify).resolve()
    if args.out:
        build(root)
    manifest = json.loads((root / "pe" / "expected.json").read_text(encoding="utf-8"))
    require(manifest == inspect(root), "expected.json does not match the fixture")
    print("verified: 8 functions, 4 address loads, 5 direct calls, 1 indirect call, 4 cases")
