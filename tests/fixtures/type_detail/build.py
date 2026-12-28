"""Generate independent MSVC type evidence, or check a copied bundle without an SDK."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess


HERE = Path(__file__).resolve().parent
FILES = ("types.exe", "types.map", "LICENSE")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def match(pattern, text, what):
    result = re.search(pattern, text, re.M)
    require(result, f"missing {what}")
    return result


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(work, *args):
    process = subprocess.run(args, cwd=work, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             env=dict(os.environ, VSLANG="1033", _NT_SYMBOL_PATH="", _NT_ALT_SYMBOL_PATH=""))
    text = process.stdout.decode("utf-8", errors="replace").replace("\r\n", "\n")
    require(process.returncode == 0, f"{args[0]} failed:\n{text}")
    return text


def linked_data(work, words, assembly):
    link_map = (work / "types.map").read_text(encoding="utf-8")
    base = int(match(r"Preferred load address is (\w+)", link_map, "image base")[1], 16)
    addresses = {name: int(va, 16) - base for name, va in re.findall(
        r"^\s*\w+:\w+\s+(\S+)\s+([0-9a-fA-F]{16})\s+.*types\.obj$", link_map, re.M)}
    data = {}
    for va, low, high in re.findall(r"^  (\w{16}): (\w{16}) (\w{16})", words, re.M):
        rva = int(va, 16) - base
        data[rva], data[rva + 8] = int(low, 16), int(high, 16)
    code = {int(va, 16) - base: " ".join(text.split()) for va, text in
            re.findall(r"^  ([0-9A-F]{16}): (.+)$", assembly, re.M)}
    return base, addresses, data, code


def instructions(code, start):
    require(start in code, f"missing function at RVA {start}")
    body = []
    for pc, text in code.items():
        if pc < start:
            continue
        if text == "ret":
            return body
        body.append((pc, text))
    raise ValueError(f"missing return at RVA {start}")


def vftables(layout, addresses, data, base, code):
    tables = []
    for owner, parent, rows in re.findall(r"^(\w+)::\$vftable@(\w*)@?:\n((?:[^\n]+\n)+)", layout, re.M):
        if owner not in ("Primary", "Secondary", "Combined", "Alternative"):
            continue
        name = f"??_7{owner}@@6B" + (parent + "@@@" if parent else "@")
        table = addresses[name]
        offset = -int(match(r"^\s*\|\s+(-?\d+)\s*$", rows, "vfptr adjustment")[1])
        slots = []
        for index, cls, method in re.findall(r"^ *(\d+)\s+\| &(\w+)::(\w+)", rows, re.M):
            displacement = int(index) * 8
            rva = addresses[f"?{method}@{cls}@@UEAAII@Z"]
            require(data[table + displacement] == base + rva and rva in code, "wrong linked slot target")
            slots.append(dict(offset=displacement, target=f"{cls}::{method}", rva=rva))
        require(slots, f"no slots for {name}")
        ctor = addresses[f"??0{owner}@@QEAA@XZ"]
        body = "\n".join(text for _, text in instructions(code, ctor))
        field = f"rax+{offset:X}h" if offset else "rax"
        require(f"lea rcx,[{base + table:016X}h]\nmov qword ptr [{field}],rcx" in body,
                f"missing constructor store of {name} at {offset}")
        tables.append(dict(owner=owner, base=parent or ("Primary" if owner == "Alternative" else owner),
                           offset=offset, rva=table, slots=slots))
    return tables


def dispatch(source, tables, addresses, code, base, listing):
    """Verify the /Od constructor, receiver choice, vfptr load and actual call operand."""
    start = addresses[source]
    body = instructions(code, start)
    ops = [text for _, text in body]
    calls = [i for i, text in enumerate(ops) if text.startswith("call ")]
    owners = ["Combined"] if source == "known_dispatch" else ["Combined", "Alternative"]
    require(len(calls) == len(owners) + 1, f"unexpected calls in {source}")
    site = calls[-1]
    rva, call = body[site]
    proc = match(rf"^{source}\s+PROC([\s\S]*?)^{source}\s+ENDP", listing, source)[1]
    operand = match(rf"^ +{rva - start:05x}\s+.*\bcall\s+(.+)$", proc, "listing call site")[1]
    objects = []
    targets = []
    for owner, i in zip(owners, calls[:-1]):
        ctor = addresses[f"??0{owner}@@QEAA@XZ"]
        require(i > 0 and ops[i] == f"call {base + ctor:016X}", f"wrong constructor: {owner}")
        obj = match(r"^lea rcx,(\[rsp\+\w+\])$", ops[i - 1], "object address")[1]
        objects.append(obj)
        table = next(t for t in tables if t["owner"] == owner and t["offset"] == 0)
        slot = next(s for s in table["slots"] if s["offset"] == 8)
        require(slot["target"] == owner + "::transform", "wrong implementation in primary slot")
        targets.append(slot["target"])
    if re.fullmatch(r"call [0-9A-F]+", call):
        require(owners == ["Combined"] and "?transform@Combined@@" in operand
                and int(call[5:], 16) - base == addresses["?transform@Combined@@UEAAII@Z"],
                "unexpected direct target")
        return dict(source=source, rva=rva, form="devirtualized", slot_offset=None, targets=targets)

    # MSVC /Od spills the selected method address before the indirect call.
    require("QWORD PTR" in operand and "[rsp]" in operand, "not an indirect call in the listing")
    spill = match(r"^call (qword ptr \[rsp\+\w+\])$", call, "indirect spill call")[1]
    between = body[calls[-2] + 1:site]
    require(len(between) >= 8, "missing receiver setup")
    setup, loads = between[:-6], [text for _, text in between[-6:]]
    receiver = match(r"^mov rcx,(qword ptr \[rsp\+\w+\])$", loads[-1], "receiver argument")[1]
    require(loads[:4] == [f"mov rax,{receiver}", "mov rax,qword ptr [rax]",
                          "mov rax,qword ptr [rax+8]", f"mov {spill},rax"] and loads[4].startswith("mov edx,"),
            "unverified vfptr, slot or spill flow")
    path = [text for _, text in setup]
    if len(objects) == 1:
        require(path == [f"lea rax,{objects[0]}", f"mov {receiver},rax"],
                "unverified concrete receiver")
    else:
        require(len(path) == 11 and path[0].startswith("mov eax,dword ptr [rsp+")
                and path[1:3] == ["and eax,1", "test eax,eax"], "missing runtime selector")
        branch = setup[3:]
        choice = match(r"^mov rax,(qword ptr \[rsp\+\w+\])$", path[-2], "selected object")[1]
        require(objects[0] != objects[1] and path[3:] == [
            f"je {base + branch[4][0]:016X}", f"lea rax,{objects[0]}", f"mov {choice},rax",
            f"jmp {base + branch[6][0]:016X}", f"lea rax,{objects[1]}", f"mov {choice},rax",
            f"mov rax,{choice}", f"mov {receiver},rax"], "unverified two-way receiver selection")
    return dict(source=source, rva=rva, form="indirect", slot_offset=8, targets=targets)


def type_records(dia, layout, addresses, data):
    reports = {name.replace("struct ", ""): (int(size), body) for name, size, body in
               re.findall(r"^class (.*?)\tsize\((\d+)\):\n((?:[^\n]+\n)+)", layout, re.M)}
    types = {}
    symbols = []
    # DIA can enumerate the same UDT more than once. Only collapse byte-identical facts.
    for line in dict.fromkeys(dia.splitlines()):
        kind, owner, *args = line.split("\t")
        if kind == "symbol":
            rva, name, role, spelling = args
            require(int(rva) == addresses[owner], f"DIA and map disagree on {owner}")
            symbols.append(dict(function=owner, rva=int(rva), name=name, kind=role, type=spelling))
            continue
        if kind == "type":
            require(owner not in types, f"conflicting type sizes: {owner}")
            size = int(args[0])
            if owner == "Opaque":
                require(size == 0 and owner not in reports, "expected only an incomplete Opaque")
            else:
                require(size > 0 and reports[owner][0] == size, f"layout size mismatch: {owner}")
            types[owner] = dict(name=owner, size=size or None, fields=[], bases=[], methods=[])
            continue
        record = types[owner]
        body = reports[owner][1]
        name = args[0]
        if kind == "field":
            offset = int(args[1])
            match(rf"^ *{offset}\t\| (?:\S+ )?{name}$", body, f"{owner}.{name} at {offset}")
            record["fields"].append(dict(name=name, offset=offset, type=args[2]))
        elif kind == "base":
            offset = int(args[1])
            match(rf"^ *{offset}\t\| \+--- \(base class {name}\)", body, f"{owner} base {name}")
            record["bases"].append(dict(name=name, virtual=False, offset=offset))
        elif kind == "vbase":
            vbptr, index = map(int, args[1:])
            require(owner == "VirtualChild" and name == "Anchor", "unexpected virtual base")
            match(rf"^ *{vbptr}\t\| \{{vbptr\}}", body, "vbptr layout")
            row = match(r"^\s*Anchor\s+(\d+)\s+(\d+)\s+(\d+)\s+0$", layout, "virtual base report")
            offset = int(row[1])
            table = addresses["??_8VirtualChild@@7B@"]
            require(vbptr == int(row[2]) and index == 1 and index * 4 == int(row[3])
                    and data[table] >> 32 == offset - vbptr, "inconsistent vbtable entry")
            record["bases"].append(dict(name=name, virtual=True, offset=None, vbptr_offset=vbptr,
                                        vbtable_index=index, vbtable_rva=table, complete_offset=offset))
        elif kind == "method":
            require(args[1] == "unsigned int(unsigned int)", f"unexpected signature: {owner}::{name}")
            record["methods"].append(dict(name=name, signature=args[1], virtual=True))
        else:
            raise ValueError(f"unexpected DIA row: {kind}")
    return list(types.values()), symbols


def templates(types):
    # DIA records these arguments in UDT names, not as independently typed argument records.
    result = []
    for record in types:
        if not record["name"].startswith("Packet<"):
            continue
        spelling = match(r"^Packet<(.+),(\d+)>$", record["name"], "specialization spelling")
        payload = next(field["type"] for field in record["fields"] if field["name"] == "payload")
        require(spelling[1].replace(" *", "*") == payload.replace(" *", "*"), "payload differs from T")
        result.append(dict(name=record["name"], template="Packet", type_argument=spelling[1],
                           integral_argument=int(spelling[2]), evidence="specialization_name"))
    return result


def verify(bundle, work):
    doc = json.loads((bundle / "expected.json").read_text(encoding="utf-8"))
    require(doc["schema"] == "type-detail-fixture-v1" and doc["format"] == "pe"
            and doc["image"] == "types.exe" and doc["map"] == "types.map", "wrong fixture identity")
    require(doc["sha256"] == {name: digest(bundle / name) for name in FILES}, "bundle digest mismatch")
    if (work / "types.pdb").is_file():
        require(digest(work / "types.pdb") == doc["debug"]["sha256"], "wrong private PDB")
    types = {t["name"]: t for t in doc["types"]}
    require(len(types) == len(doc["types"]) and types["Opaque"]["size"] is None, "bad forward type")
    fields = {f["name"]: f["type"] for f in types["Node"]["fields"]}
    require(fields["next"] == "Node*" and fields["token"] == "Opaque*", "broken recursive type")
    require(doc["templates"] == templates(doc["types"])
            and {t["integral_argument"] for t in doc["templates"]} == {3, 7}
            and "Packet<Packet<Node *,3>,7>" in types, "missing nested template evidence")
    require({(s["function"], s["name"], s["kind"], s["type"]) for s in doc["symbols"]} == {
        ("inspect_node", "object", "parameter", "Combined*"), ("inspect_node", "node", "parameter", "Node*"),
        ("inspect_node", "current", "local", "Node*"), ("known_dispatch", "receiver", "local", "Primary*"),
        ("selected_dispatch", "receiver", "local", "Primary*")}, "missing pointer symbol")
    bases = {b["name"]: b["offset"] for b in types["Combined"]["bases"]}
    require(bases == {"Primary": 0, "Secondary": 16}, "missing secondary base")
    anchor, = types["VirtualChild"]["bases"]
    require(anchor["name"] == "Anchor" and anchor["virtual"] and anchor["offset"] is None and
            anchor["vbptr_offset"] == 0 and anchor["vbtable_index"] == 1 and anchor["complete_offset"] == 16,
            "missing virtual inheritance evidence")
    tables = {(t["owner"], t["base"]): t for t in doc["vftables"]}
    require(len(tables) == 5, "missing vfptr")
    for (owner, parent), table in tables.items():
        if owner == "Combined":
            require(table["offset"] == bases[parent], "vfptr disagrees with base")
        for i, slot in enumerate(table["slots"]):
            cls, name = slot["target"].split("::")
            require(slot["offset"] == 8 * i and any(m["name"] == name for m in types[cls]["methods"]),
                    "invalid virtual slot")
    require(tables["Combined", "Primary"]["slots"][0] == tables["Primary", "Primary"]["slots"][0]
            and tables["Combined", "Secondary"]["slots"][0]["target"] == "Combined::adjust",
            "missing inherited or secondary override")
    known, selected = doc["dispatch"]
    require(known["source"] == "known_dispatch" and selected["source"] == "selected_dispatch",
            "missing dispatch witness")
    for row, owners in ((known, ["Combined"]), (selected, ["Combined", "Alternative"])):
        require(row["targets"] == [tables[o, "Primary"]["slots"][1]["target"] for o in owners],
                "wrong dispatch targets")
        require((row["form"] == "indirect" and row["slot_offset"] == 8) or
                (row is known and row["form"] == "devirtualized" and row["slot_offset"] is None),
                "wrong dispatch form")
    print(f"{len(types)} types, {len(doc['symbols'])} pointer symbols, {len(tables)} vftables; "
          f"known: {known['form']}, selected: {selected['form']}")


def generate(root):
    require(os.environ.get("VSCMD_ARG_TGT_ARCH") == "x64", "use an x64 VS developer shell")
    sdk = Path(os.environ["VSINSTALLDIR"]) / "DIA SDK"
    work, bundle = root / "work-pe", root / "pe"
    require(not work.exists() and not bundle.exists(), "use a fresh output root")
    work.mkdir(parents=True)
    for name in ("types.cpp", "read_types.cpp"):
        shutil.copyfile(HERE / name, work / name)
    cl = ("cl", "/nologo", "/std:c++latest", "/W4", "/WX")
    layout = run(work, *cl, "/c", "/MD", "/Od", "/Ob0", "/Z7", "/Gy", "/FAsc", "/d1reportAllClassLayout",
                 "/experimental:deterministic", f"/pathmap:{work}=X:\\fixture", "types.cpp")
    run(work, "link", "/nologo", "/WX", "/Brepro", "/debug:full", "/incremental:no", "/opt:ref,noicf",
        "/map:types.map", "/pdbaltpath:types.pdb", "/subsystem:console", "/out:types.exe", "types.obj")
    dump = ("dumpbin", "/nologo", "/nopdb")
    headers = run(work, *dump, "/headers", "types.exe")
    rsds = match(r"RSDS, \{([\w-]+)\}, (\d+), types\.pdb", headers, "RSDS GUID:age")
    found = run(work, "dumpbin", "/nologo", "/pdbpath:verbose", "types.exe")
    require(f"PDB file found at '{work / 'types.pdb'}'".lower() in found.lower(), "no matching PDB")
    debug = dict(name="types.pdb", identity=":".join(rsds.groups()), sha256=digest(work / "types.pdb"))
    assembly = run(work, *dump, "/disasm:nobytes", "types.exe")
    words = run(work, *dump, "/section:.rdata", "/rawdata:8", "types.exe")
    run(work, *cl, "/EHsc", f"/I{sdk / 'include'}", "read_types.cpp", "/link",
        f"/libpath:{sdk / 'lib' / 'amd64'}", "diaguids.lib", "ole32.lib", "oleaut32.lib", "advapi32.lib")
    dia = run(work, str(work / "read_types.exe"), str(sdk / "bin" / "amd64" / "msdia140.dll"), "types.pdb")
    for name, text in (("layout", layout), ("disassembly", assembly), ("words", words), ("dia", dia)):
        (work / (name + ".txt")).write_text(text, encoding="utf-8")
    listing = (work / "types.cod").read_text(encoding="utf-8", errors="replace")
    base, addresses, data, code = linked_data(work, words, assembly)
    types, symbols = type_records(dia, layout, addresses, data)
    tables = vftables(layout, addresses, data, base, code)
    calls = [dispatch(source, tables, addresses, code, base, listing)
             for source in ("known_dispatch", "selected_dispatch")]
    scenarios = {
        "layout": dict(status="verified", reason="DIA and MSVC class layout"),
        "virtual_base": dict(status="verified", reason="DIA index and linked vbtable"),
        "virtual_slots": dict(status="verified", reason="layout, constructor stores and linked targets"),
        "dispatch": dict(status="verified", reason="listing and linked receiver paths"),
        "opaque_definition": dict(status="unsupported", reason="forward declaration only"),
        "template_argument_records": dict(status="unsupported", reason="name-derived only"),
    }
    staging = work / "pe"
    staging.mkdir()
    for name in ("types.exe", "types.map"):
        require(not re.search(rb"[A-Za-z]:\\", (work / name).read_bytes()), f"private path in {name}")
        shutil.copyfile(work / name, staging / name)
    shutil.copyfile(HERE.parents[2] / "LICENSE", staging / "LICENSE")
    doc = dict(schema="type-detail-fixture-v1", format="pe", image="types.exe", map="types.map",
               sha256={name: digest(staging / name) for name in FILES}, image_base=base, debug=debug,
               symbols=symbols, types=types, templates=templates(types), vftables=tables, dispatch=calls,
               scenarios=scenarios)
    (staging / "expected.json").write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n",
                                           encoding="utf-8", newline="\n")
    verify(staging, work)
    staging.rename(bundle)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--out", type=Path, help="build in a fresh private root")
    mode.add_argument("--verify", type=Path, help="verify a generated root offline")
    args = parser.parse_args()
    if args.out:
        generate(args.out.resolve())
    else:
        verify(args.verify / "pe", args.verify / "work-pe")
