"""Compile and inspect call witnesses, or verify copied bundles. Never run a target."""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys


HERE = Path(__file__).resolve().parent
IMAGES = {"pe": "calls.exe", "elf": "calls.elf"}
SITES = {"far_call": "direct", "tail_call": "tail", "imported": "import", "delayed": "delay_import",
         "stubbed": "stub", "by_pointer": "pointer", "by_virtual": "virtual", "no_evidence": "unresolved"}
APIS = {"import": "normal_api", "delay_import": "late_api", "stub": "stub_api"}
CLASSES = ("First", "Second")
GRAPH = {"main": ("far_call", "recursive", "mutual_a", "repeated"), "far_call": ("direct_target",),
         "recursive": ("recursive",), "mutual_a": ("mutual_b",), "mutual_b": ("mutual_a",),
         "repeated": ("direct_target", "direct_target")}
PARAMETERS = ("far_call", "direct_target", "recursive", "mutual_a", "mutual_b", "repeated")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def match(pattern, text, reason):
    result = re.search(pattern, text, re.M)
    require(result, reason)
    return result


def run(work, *args):
    result = subprocess.run(args, cwd=work, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            env=dict(os.environ, LC_ALL="C", VSLANG="1033", DEBUGINFOD_URLS="",
                                     _NT_SYMBOL_PATH="", _NT_ALT_SYMBOL_PATH=""))
    output = result.stdout.decode("utf-8", errors="replace").replace("\r\n", "\n")
    require(result.returncode == 0, f"{args[0]} failed:\n{output}")
    return output


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def status(reason, verified=True):
    return dict(status="verified" if verified else "unsupported", reason=reason)


def build_pe(work):
    cl = ("cl", "/nologo", "/c", "/O2", "/W4", "/WX", "/MD", "/std:c++latest")
    for lib in ("normal", "late"):
        flags = ["/DLATE_PROVIDER"] if lib == "late" else []
        run(work, *cl, *flags, f"/Fo{lib}.obj", "provider.cpp")
        run(work, "link", "/nologo", "/dll", "/noentry", "/nodefaultlib", f"/out:{lib}.dll", lib + ".obj")
    run(work, *cl, "/Z7", "/Zo", "/FAsc", "/Gy", "/experimental:deterministic",
        f"/pathmap:{work}=X:\\fixture", "calls.cpp")
    run(work, "link", "/nologo", "/WX", "/Brepro", "/debug:full", "/incremental:no", "/opt:ref,noicf",
        "/map:calls.map", "/pdbaltpath:calls.pdb", "/delayload:late.dll", "/guard:cf", "/cetcompat",
        "/include:_load_config_used", "/entry:main", "/subsystem:console", "/out:calls.exe",
        "calls.obj", "normal.lib", "late.lib", "delayimp.lib", "kernel32.lib", "ucrt.lib", "vcruntime.lib")
    headers = run(work, "dumpbin", "/nologo", "/nopdb", "/headers", "/imports", "/exports",
                  "/loadconfig", "calls.exe")
    rsds = match(r"RSDS, \{([\w-]+)\}, (\d+), calls\.pdb", headers, "missing RSDS GUID/age")
    found = run(work, "dumpbin", "/nologo", "/pdbpath:verbose", "calls.exe")
    require(f"PDB file found at '{work / 'calls.pdb'}'".lower() in found.lower(), "PDB mismatch")
    debug = dict(name="calls.pdb", sha256=digest(work / "calls.pdb"), identity=":".join(rsds.groups()))
    listing = (work / "calls.cod").read_text(encoding="utf-8", errors="replace")
    link_map = (work / "calls.map").read_text(encoding="utf-8")
    base = int(match(r"Preferred load address is (\w+)", link_map, "missing PE base")[1], 16)
    symbols = {name: int(value, 16) - base for name, value in
               re.findall(r"^\s*\w+:\w+\s+(\S+)\s+([0-9a-fA-F]{16})\s", link_map, re.M)}
    sections = re.findall(r"(\S+) name\n\s*(\w+) virtual size\n\s*(\w+) virtual address \([^\n]+\n"
                          r"\s*(\w+) size of raw data\n\s*(\w+) file pointer to raw data", headers)
    segments = [(int(rva, 16), min(int(size, 16), int(raw, 16)), int(offset, 16), name)
                for name, size, rva, raw, offset in sections]
    assembly = run(work, "dumpbin", "/nologo", "/nopdb", "/disasm:nobytes", "calls.exe")
    return base, symbols, segments, listing, assembly, headers, debug


def build_elf(work):
    cxx = ("g++", "-std=c++23", "-Werror", "-Wall", "-Wextra", "-O2")
    run(work, *cxx, "-fPIC", "-shared", "provider.cpp", "-o", "libnormal.so")
    run(work, *cxx, "-gdwarf-5", "-fPIE", "-fno-ipa-cp", "-fno-devirtualize",
        "-fno-devirtualize-speculatively", f"-ffile-prefix-map={work}=.", "-S", "-fverbose-asm", "calls.cpp")
    run(work, "g++", "-c", "calls.s")
    run(work, "g++", "-pie", "-rdynamic", "calls.o", "-L.", "-lnormal", "-o", "calls.full",
        "-Wl,--build-id=sha1,--no-demangle,-Map=full.map")
    run(work, "objcopy", "--only-keep-debug", "calls.full", "calls.debug")
    run(work, "objcopy", "--strip-debug", "--add-gnu-debuglink=calls.debug", "calls.full", "calls.elf")
    ids = [match(r"Build ID: ([0-9a-f]+)", run(work, "readelf", "-n", file), "no build ID")[1]
           for file in ("calls.elf", "calls.debug")]
    require(ids[0] == ids[1], "ELF companion mismatch")
    debug = dict(name="calls.debug", sha256=digest(work / "calls.debug"), identity=ids[0])
    listing = (work / "calls.s").read_text(encoding="utf-8")
    # GNU ld also lists absolute paths to startup objects. Keep only actual symbol rows.
    full = (work / "full.map").read_text(encoding="utf-8")
    rows = re.findall(r"^[ \t]*0x[0-9a-f]+[ \t]+\w+[ \t]*$", full, re.M)
    (work / "calls.map").write_text("\n".join(rows) + "\n", encoding="utf-8")
    symbols = {name: int(value, 16) for value, name in (row.split() for row in rows)}
    headers = run(work, "readelf", "-hlWrdSs", "calls.elf")
    require("Shared library: [libnormal.so]" in headers, "missing normal import provider")
    loads = re.findall(r"^\s*LOAD\s+(\S+)\s+(\S+)\s+\S+\s+(\S+)", headers, re.M)
    loads = [(int(va, 16), int(size, 16), int(offset, 16)) for offset, va, size in loads]
    require(min(va for va, _, _ in loads) == 0, "expected a zero-based PIE")
    sections = re.findall(r"^\s*\[\s*\d+\]\s+(\S+)\s+PROGBITS\s+(\w+)\s+(\w+)\s+(\w+)\s+\w+\s+\w*A",
                          headers, re.M)
    segments = [(int(va, 16), int(size, 16), int(offset, 16), name) for name, va, offset, size in sections]
    for start, size, offset, name in segments:
        require(any(va <= start and start + size <= va + length and raw + start - va == offset
                    for va, length, raw in loads), f"section and LOAD disagree for {name}")
    assembly = run(work, "objdump", "-d", "-M", "intel", "--no-show-raw-insn", "calls.elf")
    return 0, symbols, segments, listing, assembly, headers, debug


def read_dia(work, functions, symbols):
    sdk = Path(os.environ["VSINSTALLDIR"]) / "DIA SDK"
    run(work, "cl", "/nologo", "/EHsc", "/W4", "/WX", "/std:c++latest", f"/I{sdk / 'include'}",
        "read_sites.cpp", "/link", f"/libpath:{sdk / 'lib' / 'amd64'}", "diaguids.lib",
        "ole32.lib", "oleaut32.lib", "advapi32.lib")
    text = run(work, str(work / "read_sites.exe"), str(sdk / "bin" / "amd64" / "msdia140.dll"),
               "calls.pdb", *(str(symbols[name]) for name in functions))
    (work / "sites.txt").write_text(text, encoding="utf-8")
    return text


def site_types(fmt, calls, symbols, text):
    if fmt == "elf":
        return [dict(source=c["source"], rva=c["rva"], **status("DWARF site type not checked", False))
                for c in calls]
    results = []
    for call in calls:
        source, rva = call["source"], call["rva"]
        records = [line.split()[2:] for line in text.splitlines()
                   if line.startswith(f"{symbols[source]} {rva} ")]
        require(len(records) <= 1, f"ambiguous DIA evidence for {source}")
        row = dict(source=source, rva=rva)
        if not records:
            row.update(status("no SymTagCallSite at this instruction", False))
        elif len(records[0]) != 5 or records[0][-1] != "u32(u32)":
            row.update(status("no verified u32(u32) site signature", False))
        else:
            shape, count, convention, owner, signature = records[0]
            row.update(status("DIA SymTagCallSite at instruction RVA"), shape=shape, owner=owner,
                       count=int(count), calling_convention=int(convention), signature=signature)
        results.append(row)
    return results


def file_location(segments, rva, width):
    matches = [(name, offset + rva - start) for start, size, offset, name in segments
               if start <= rva and rva + width <= start + size]
    require(len(matches) == 1, f"missing or ambiguous file mapping at RVA {rva}")
    return matches[0]


def read_pointer(image, segments, rva):
    _, at = file_location(segments, rva, 8)
    require(at + 8 <= len(image), "truncated pointer")
    return int.from_bytes(image[at:at + 8], "little")


def code_rows(assembly, base):
    rows = re.findall(r"^\s*([0-9a-fA-F]+):[ \t]+(\w+)[ \t]*([^\r\n]*)", assembly, re.M)
    return {int(pc, 16) - base: (op, arg.strip()) for pc, op, arg in rows}


def memory_slot(arg, fmt, base):
    if fmt == "pe":
        return int(match(r"qword ptr \[([0-9a-fA-F]+)h\]", arg, f"missing slot: {arg}")[1], 16) - base
    return int(match(r"\[rip[^]]*\]\s*#\s*([0-9a-f]+)", arg, f"missing GOT slot: {arg}")[1], 16)


def direct(arg, base):
    return int(match(r"^([0-9a-fA-F]+)\b", arg, f"not a fixed destination: {arg}")[1], 16) - base


def import_slot(fmt, symbols, headers, base, kind, name):
    if fmt == "elf":
        relocation = "JUMP_SLOT" if kind == "stub" else "GLOB_DAT"
        value = match(rf"^([0-9a-f]+)\s+\w+\s+R_X86_64_{relocation}\s+\w+\s+{name}\b",
                      headers, f"missing {relocation} for {name}")
        return int(value[1], 16)
    normal, delay = headers.split("Section contains the following delay load imports:")
    group, dll = (delay, "late.dll") if kind == "delay_import" else (normal, "normal.dll")
    block = group.split("    " + dll, 1)[1]
    block = re.split(r"\n    \S+\.dll|\n  Section contains", block, maxsplit=1)[0]
    start = int(match(r"(\w+) Import Address Table", block, f"missing IAT for {dll}")[1], 16) - base
    names = re.findall(r"^\s*(?:[0-9A-F]{16}\s+)?[0-9A-F]+\s+(\w+_api)\s*$", block, re.M)
    require(name in names and start + 8 * names.index(name) == symbols["__imp_" + name],
            f"{dll} descriptor and map disagree for {name}")
    return symbols["__imp_" + name]


def listing_sites(fmt, source, mnemonic, listing):
    if fmt == "pe":
        proc = match(rf"^{source}\s+PROC([\s\S]*?)^{source}\s+ENDP", listing, f"no listing for {source}")[1]
        rows = re.findall(rf"^ +([0-9a-f]+)\s+(?:[0-9a-f]{{2}}\s+)+{mnemonic}\s+([^\r\n]+)", proc, re.M)
        return [(int(offset, 16), operand) for offset, operand in rows]
    proc = match(rf"^{source}:([\s\S]*?)^\s*\.size\s+{source},", listing, f"no listing for {source}")[1]
    return [(None, arg) for arg in re.findall(rf"^\s*{mnemonic}\s+([^\r\n]+)", proc, re.M)]


def find_site(fmt, source, kind, start, code, listing, assembly):
    mnemonic = "jmp" if kind == "tail" else "call"
    rows = listing_sites(fmt, source, mnemonic, listing)
    require(len(rows) == 1, f"unexpected {source} listing")
    if fmt == "pe":
        pc = start + rows[0][0]
        if kind in APIS:
            require(APIS[kind] in rows[0][1], f"wrong API in listing: {source}")
    else:
        linked = match(rf"^([0-9a-f]+) <{source}>:\n((?:[ \t]+[^\n]+\n)+)", assembly,
                       f"no disassembly for {source}")
        require(int(linked[1], 16) == start, f"map and ELF address disagree for {source}")
        sites = [pc for pc, (op, _) in code_rows(linked[2], 0).items() if op == mnemonic]
        require(len(sites) == 1, f"unexpected {mnemonic} count at {source}")
        pc = sites[0]
    op, arg = code[pc]
    require(op == mnemonic, f"listing and image disagree at {source}")
    return pc, arg


def call_records(fmt, base, symbols, code, listing, assembly, headers):
    calls = []
    for source, kind in SITES.items():
        if fmt == "elf" and kind == "delay_import":
            continue
        start = symbols[source]
        pc, arg = find_site(fmt, source, kind, start, code, listing, assembly)
        target = target_rva = slot = offset = stub = None
        if kind in ("direct", "tail"):
            target = "direct_target"
            target_rva = direct(arg, base)
            require(target_rva == symbols[target], f"wrong {kind} destination")
            if kind == "direct":
                require(pc - start > 4096, "direct site is not beyond 4 KiB")
        elif kind in APIS:
            target = APIS[kind]
            slot = import_slot(fmt, symbols, headers, base, kind, target)
            if kind == "stub":
                stub = direct(arg, base)
                if fmt == "pe":
                    require(stub == symbols[target], "wrong import thunk")
                else:
                    require("<stub_api@plt>" in arg, "not a PLT entry")
                op, arg = code[stub]
                if op == "endbr64":
                    op, arg = code[stub + 4]
                require(op == "jmp", "stub does not jump through an import slot")
            require(memory_slot(arg, fmt, base) == slot, f"wrong {kind} slot")
        elif kind == "virtual":
            value = match(r"\[(r\w+)\+(?:0x)?([0-9a-f]+)\]", arg, "expected vtable displacement")
            offset = int(value[2], 16)
            require(offset == 8, "wrong virtual slot")
            receiver = "rcx" if fmt == "pe" else "rdi"
            require(any(start <= at < pc and op == "mov" and operand.startswith(value[1] + ",")
                        and f"[{receiver}]" in operand for at, (op, operand) in code.items()),
                    "no receiver vptr load")
        else:
            require(re.fullmatch(r"r\w+", arg), f"expected register call in {source}")
            if kind == "pointer":
                loads = [operand for at, (op, operand) in code.items() if start <= at < pc
                         and op == "mov" and operand.startswith(arg + ",") and "[" in operand]
                require(len(loads) == 1, "missing pointer load")
                slot = memory_slot(loads[0], fmt, base)
                require(slot == symbols["pointer_slot"], "wrong pointer slot")
            else:
                param = "rcx" if fmt == "pe" else "rdi"
                require(arg == param or any(start <= at < pc and op == "mov" and operand == f"{arg},{param}"
                                            for at, (op, operand) in code.items()), "not an incoming pointer")
        calls.append(dict(source=source, kind=kind, rva=pc, target=target, target_rva=target_rva,
                          slot_rva=slot, slot_offset=offset, stub_rva=stub))
    return calls


def function_ranges(fmt, functions, symbols, segments, headers, dia):
    if fmt == "pe":
        lengths = {int(start): int(size) for start, size in re.findall(r"^range (\d+) (\d+)$", dia, re.M)}
        reason = "map RVA, DIA SymTagFunction length and dumpbin section"
    else:
        rows = re.findall(r"^\s*\d+:\s+(\w+)\s+(\w+)\s+FUNC\s+\S+\s+\S+\s+\d+\s+(\S+)", headers, re.M)
        reason = "map RVA, readelf FUNC size and section/LOAD"
    ranges = []
    for name in functions:
        start = symbols[name]
        if fmt == "pe":
            length = lengths[start]
        else:
            matches = {(int(va, 16), int(size, 0)) for va, size, symbol in rows if symbol == name}
            require(len(matches) == 1, f"missing or conflicting ELF function: {name}")
            va, length = matches.pop()
            require(va == start, f"map and ELF symbol disagree for {name}")
        require(length > 0, f"empty function: {name}")
        end = start + length
        section, begin = file_location(segments, start, length)
        last_section, last = file_location(segments, end - 1, 1)
        require(section == last_section, f"split function: {name}")
        ranges.append(dict(name=name, start_rva=start, end_rva=end, length=length, section=section,
                           start_file_offset=begin, end_file_offset=last + 1, **status(reason)))
    return ranges


def graph_edges(fmt, base, symbols, ranges, code, listing):
    edges = []
    for source, targets in GRAPH.items():
        start = symbols[source]
        end = next(r["end_rva"] for r in ranges if r["name"] == source)
        rows = listing_sites(fmt, source, "call", listing)
        for target in dict.fromkeys(targets):
            offsets = [offset for offset, arg in rows if re.match(rf"^{target}\b", arg)]
            pcs = sorted(pc for pc, (op, arg) in code.items() if start <= pc < end and op == "call"
                         and re.match(r"^[0-9a-fA-F]+\b", arg) and direct(arg, base) == symbols[target])
            require(len(pcs) == len(offsets) == targets.count(target), f"missing calls: {source} -> {target}")
            if fmt == "pe":
                require(pcs == [start + offset for offset in offsets], f"wrong call offsets in {source}")
            for pc in pcs:
                edges.append(dict(source=source, source_rva=start, rva=pc, kind="direct", target=target,
                                  target_rva=symbols[target], **status("listing and linked direct call")))
    return edges


def function_parameters(fmt, symbols, dia):
    results = []
    for name in PARAMETERS:
        start = symbols[name]
        row = dict(name=name, rva=start)
        params = re.findall(rf"^parameter {start} (\d+) (\w+) (\w+)$", dia, re.M)
        if fmt == "elf":
            row.update(status("DWARF function parameters not checked", False))
        elif not params:
            row.update(status("no verified DIA parameter and calling convention", False))
        else:
            require(len(params) == 1 and params[0][1:] == ("x", "u32"), f"unexpected parameter in {name}")
            convention, param, kind = params[0]
            row.update(status("DIA DataIsParam and function type"), calling_convention=int(convention),
                       parameters=[dict(name=param, type=kind)])
        results.append(row)
    return results


def mitigations(fmt, headers):
    if fmt == "elf":
        return status("PE build metadata is not applicable to ELF", False)
    dll = int(match(r"^\s*(\w+) DLL characteristics$", headers, "missing DLL characteristics")[1], 16)
    flags = int(match(r"^\s*(\w+) Guard Flags$", headers, "missing Guard Flags")[1], 16)
    extended = re.search(r"^\s*(\w+) extended DLL characteristics$", headers, re.M)
    bits = int(extended[1], 16) if extended else None
    return dict(dll_characteristics=dll, guard_cf=bool(dll & 0x4000), guard_flags=flags,
                extended_dll_characteristics=bits, cet_compat=None if bits is None else bool(bits & 1),
                **status("dumpbin optional header, load config and available debug directories"))


def data_records(fmt, base, symbols, code, image, segments, listing):
    taken = []
    slots = []

    def check_pointer(name, slot):
        require(read_pointer(image, segments, slot) == base + symbols[name], f"wrong data pointer: {name}")
        taken.append(dict(name=name, rva=symbols[name], data_rva=slot))

    check_pointer("table_only", symbols["address_table"] + 8)
    require(re.search(r"(?:DQ\s+FLAT:|\.quad\s+)table_only\b", listing), "missing compiler table reference")
    check_pointer("pointer_target", symbols["pointer_slot"])
    for cls in CLASSES:
        if fmt == "pe":
            table = symbols[f"??_7{cls}@@6B@"]
            method = f"?apply@{cls}@@UEAAII@Z"
        else:
            table = symbols[f"_ZTV{len(cls)}{cls}"] + 16
            method = f"_ZN{len(cls)}{cls}5applyEj"
        check_pointer(method, table + 8)
        slots.append(dict(owner=cls, table_rva=table, slot_offset=8, slot_rva=table + 8,
                          target=method, target_rva=symbols[method]))
    require(slots[0]["target_rva"] != slots[1]["target_rva"], "overrides collapsed")
    for op, arg in code.values():
        if op in ("call", "jmp") and re.match(r"^[0-9a-fA-F]+\b", arg):
            require(direct(arg, base) not in (symbols["table_only"], symbols["no_evidence"]),
                    "unexpected direct reference to table-only or unbound witness")
    return taken, slots


def root_records(fmt, base, symbols, headers):
    if fmt == "elf":
        entry = int(match(r"Entry point address:\s+(\w+)", headers, "no ELF entry")[1], 16)
        return [dict(kind="entry", rva=entry)]
    entry = int(match(r"(\w+) entry point", headers, "no PE entry")[1], 16)
    exported = int(match(r"^\s*\d+\s+\w+\s+(\w+) no_evidence\b", headers, "no exported root")[1], 16)
    require(entry == symbols["main"] and exported == symbols["no_evidence"], "unexpected PE roots")
    roots = [dict(kind="entry", rva=entry), dict(kind="export", rva=exported)]
    if "Guard CF Function Table" in headers:
        table = headers.split("Guard CF Function Table", 1)[1].split("\n\n    Volatile Metadata")[0]
        values = [int(va, 16) - base for va in re.findall(r"^[ \tE]+([0-9A-F]{16})\s*$", table, re.M)]
        count = int(match(r"(\w+) Guard CF function count", headers, "no Guard CF count")[1], 16)
        require(len(values) == count and symbols["table_only"] in values, "inconsistent Guard CF table")
        roots.extend(dict(kind="guard_cf", rva=value) for value in values)
    return roots


def verify_functions(manifest, symbols, image):
    ranges = {r["name"]: r for r in manifest["function_ranges"]}
    require(len(ranges) == len(manifest["function_ranges"])
            and set(ranges) == symbols.keys() - {"pointer_slot", "address_table"}, "wrong function set")
    translations = {}
    for name, row in ranges.items():
        start, end = row["start_rva"], row["end_rva"]
        begin, limit = row["start_file_offset"], row["end_file_offset"]
        require(row["status"] == "verified" and start == symbols[name] and 0 <= begin < limit <= len(image)
                and end - start == row["length"] == limit - begin, f"invalid function range: {name}")
        require(row["section"] and translations.setdefault(row["section"], start - begin) == start - begin,
                f"inconsistent section mapping: {name}")
    for call in manifest["calls"]:
        owner = ranges[call["source"]]
        require(owner["start_rva"] <= call["rva"] < owner["end_rva"], "call outside function")
    edges = manifest["graph_edges"]
    expected = Counter((s, t) for s, targets in GRAPH.items() for t in targets)
    require(Counter((e["source"], e["target"]) for e in edges) == expected
            and len({e["rva"] for e in edges}) == len(edges), "missing or duplicate graph calls")
    for edge in edges:
        owner = ranges[edge["source"]]
        start, pc, target = edge["source_rva"], edge["rva"], edge["target_rva"]
        require(edge["status"] == "verified" and edge["kind"] == "direct" and start == owner["start_rva"]
                and target == symbols[edge["target"]] and start <= pc and pc + 5 <= owner["end_rva"],
                "invalid graph edge")
        offset = owner["start_file_offset"] + pc - start
        displacement = int.from_bytes(image[offset + 1:offset + 5], "little", signed=True)
        require(image[offset] == 0xE8 and pc + 5 + displacement == target, "wrong linked call bytes")
    params = manifest["function_parameters"]
    require([p["name"] for p in params] == list(PARAMETERS), "missing function parameter status")
    for row in params:
        require(row["rva"] == symbols[row["name"]] and row["status"] in ("verified", "unsupported"),
                "wrong function parameter identity")
        if row["status"] == "verified":
            require(manifest["format"] == "pe" and type(row["calling_convention"]) is int
                    and row["parameters"] == [dict(name="x", type="u32")], "wrong function parameter")
    metadata = manifest["mitigations"]
    if manifest["format"] == "pe":
        require(metadata["status"] == "verified" and metadata["guard_cf"] is True
                and metadata["dll_characteristics"] & 0x4000 and metadata["guard_flags"] & 0x500 == 0x500,
                "missing Guard CF build flags")
        bits = metadata["extended_dll_characteristics"]
        require((bits is None and metadata["cet_compat"] is None)
                or (bits is not None and bits & 1 and metadata["cet_compat"] is True), "wrong CET metadata")
    else:
        require(metadata["status"] == "unsupported", "PE flags reported for ELF")


def verify(bundle):
    fmt = bundle.name
    manifest = json.loads((bundle / "expected.json").read_text(encoding="utf-8"))
    require(manifest["schema"] == "call-facts-fixture-v1" and manifest["format"] == fmt, "wrong schema")
    image = IMAGES[fmt]
    require(manifest["image"] == image and manifest["map"] == "calls.map", "wrong bundle path")
    require(manifest["sha256"] == {name: digest(bundle / name) for name in (image, "calls.map", "LICENSE")},
            "bundle digest mismatch")
    symbols = {s["name"]: s["rva"] for s in manifest["symbols"]}
    verify_functions(manifest, symbols, (bundle / image).read_bytes())
    calls = {c["source"]: c for c in manifest["calls"]}
    required = {name: kind for name, kind in SITES.items() if fmt == "pe" or name != "delayed"}
    require(len(calls) == len(manifest["calls"]) and {k: c["kind"] for k, c in calls.items()} == required,
            "missing, duplicate or mistyped call site")
    require(calls["far_call"]["rva"] - symbols["far_call"] > 4096, "short direct witness")
    for source in ("far_call", "tail_call"):
        require(calls[source]["target"] == "direct_target"
                and calls[source]["target_rva"] == symbols["direct_target"], "wrong final destination")
    for site in calls.values():
        if site["kind"] in APIS:
            require(site["target"] == APIS[site["kind"]] and type(site["slot_rva"]) is int
                    and site["target_rva"] is None, "missing final import or slot")
    require(type(calls["stubbed"]["stub_rva"]) is int, "missing intermediate thunk")
    require(calls["by_pointer"]["slot_rva"] == symbols["pointer_slot"], "wrong pointer slot")
    slots = manifest["virtual_slots"]
    require(calls["by_virtual"]["slot_offset"] == 8 and [s["owner"] for s in slots] == list(CLASSES)
            and len({s["target_rva"] for s in slots}) == 2, "missing virtual dispatch evidence")
    for slot in slots:
        require(slot["slot_offset"] == 8 and slot["slot_rva"] == slot["table_rva"] + 8
                and slot["target_rva"] == symbols[slot["target"]], "inconsistent override slot")
    require([(t["source"], t["rva"]) for t in manifest["site_types"]] ==
            [(c["source"], c["rva"]) for c in manifest["calls"]], "missing site type status")
    require(calls["no_evidence"]["target"] is None and calls["no_evidence"]["target_rva"] is None,
            "unbound site has a concrete target")
    require(any(row["name"] == "table_only" and row["data_rva"] == symbols["address_table"] + 8
                for row in manifest["address_taken"]), "missing table-only witness")
    companion = "calls.pdb" if fmt == "pe" else "calls.debug"
    require(manifest["debug"]["name"] == companion, "wrong debug path")
    private = bundle.parent / ("work-" + fmt) / companion
    if private.is_file():
        require(digest(private) == manifest["debug"]["sha256"], "wrong private debug companion")
    print(f"{fmt}: {len(calls)} calls; far_call +{calls['far_call']['rva'] - symbols['far_call']}; "
          f"{len(manifest['virtual_slots'])} virtual slots; {len(manifest['roots'])} roots; "
          f"{len(manifest['function_ranges'])} ranges; {len(manifest['graph_edges'])} graph calls")


def generate(root):
    require(platform.machine().lower() in ("amd64", "x86_64") and sys.platform in ("win32", "linux"),
            "use native Windows x64 or Linux x86-64")
    fmt = "pe" if sys.platform == "win32" else "elf"
    work = root / ("work-" + fmt)
    bundle = root / fmt
    require(not bundle.exists() and not work.exists(), "use a fresh output root")
    work.mkdir(parents=True)
    for name in ("calls.cpp", "provider.cpp", "read_sites.cpp"):
        shutil.copyfile(HERE / name, work / name)
    build = build_pe if fmt == "pe" else build_elf
    base, symbols, segments, listing, assembly, headers, debug = build(work)
    (work / "disassembly.txt").write_text(assembly, encoding="utf-8")
    (work / "headers.txt").write_text(headers, encoding="utf-8")
    code = code_rows(assembly, base)
    calls = call_records(fmt, base, symbols, code, listing, assembly, headers)
    image = IMAGES[fmt]
    taken, slots = data_records(fmt, base, symbols, code, (work / image).read_bytes(), segments, listing)
    roots = root_records(fmt, base, symbols, headers)
    names = [c["source"] for c in calls] + ["main", "direct_target", "pointer_target", "pointer_slot",
                                          "address_table", "table_only"] + [s["target"] for s in slots]
    names.extend(name for name in GRAPH if name not in names)
    functions = [name for name in names if name not in ("pointer_slot", "address_table")]
    dia = read_dia(work, functions, symbols) if fmt == "pe" else ""
    types = site_types(fmt, calls, symbols, dia)
    ranges = function_ranges(fmt, functions, symbols, segments, headers, dia)
    edges = graph_edges(fmt, base, symbols, ranges, code, listing)
    params = function_parameters(fmt, symbols, dia)
    metadata = mitigations(fmt, headers)
    scenarios = {c["kind"]: status("listing and linked instruction") for c in calls}
    if fmt == "elf":
        scenarios["delay_import"] = status("PE delay loading is not ELF lazy binding", False)
    guard = any(root["kind"] == "guard_cf" for root in roots)
    scenarios["guard_cf"] = status("load-config FIDs" if guard else "no Guard CF table", guard)
    scenarios["address_taken"] = status("linked data entries and distinct override slots")
    cet = metadata.get("cet_compat") is not None
    scenarios["cet_compat"] = status("extended DLL characteristics" if cet else "no PE CET metadata", cet)
    staging = work / fmt
    staging.mkdir()
    for name in (image, "calls.map"):
        data = (work / name).read_bytes()
        require(not re.search(rb"[A-Za-z]:\\|/(?:home|Users|tmp)/", data), f"non-portable path in {name}")
        shutil.copyfile(work / name, staging / name)
    shutil.copyfile(HERE.parents[2] / "LICENSE", staging / "LICENSE")
    manifest = dict(schema="call-facts-fixture-v1", format=fmt, image=image, image_base=base,
                    map="calls.map", sha256={p.name: digest(p) for p in staging.iterdir()},
                    symbols=[dict(name=name, rva=symbols[name]) for name in names], calls=calls,
                    debug=debug, site_types=types, virtual_slots=slots, address_taken=taken,
                    roots=roots, scenarios=scenarios, function_ranges=ranges, graph_edges=edges,
                    function_parameters=params, mitigations=metadata)
    (staging / "expected.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                                           encoding="utf-8", newline="\n")
    verify(staging)
    staging.rename(bundle)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    options = parser.add_mutually_exclusive_group(required=True)
    options.add_argument("--out", type=Path, help="fresh native output root")
    options.add_argument("--verify", type=Path, help="read-only bundle check, no compiler required")
    args = parser.parse_args()
    if args.out:
        generate(args.out.resolve())
    else:
        bundles = [args.verify / fmt for fmt in IMAGES if (args.verify / fmt).is_dir()]
        require(bundles, "no pe or elf bundle")
        for bundle in bundles:
            verify(bundle)
