"""Build and check the x64 transfer examples without running or loading them."""

import argparse
from collections import defaultdict
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess


HERE = Path(__file__).resolve().parent
IMAGES = {"transfers.exe": ("pointers.c", "dispatch.cpp"), "relay.dll": ("relay.c",)}
CONFIGS = ("Debug", "Release")
MARK = re.compile(r"// @(\w+)\s*$", re.M)
REGISTER = r"r(?:[abcd]x|[sb]p|[sd]i|[89]|1[0-5])"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def expectations():
    labels = [site for units in IMAGES.values() for unit in units
              for site in MARK.findall((HERE / unit).read_text())]
    rows = re.findall(r"^\| `(\w+)` \| [^|\n]+ \| [^|\n]+ \| ([^|\n]+) \|$",
                      (HERE / "cases.md").read_text(), re.M)
    cases = dict(rows)
    require(cases and len(rows) == len(cases) and sorted(labels) == sorted(cases),
            f"duplicate or unmatched source/table labels: {set(labels) ^ cases.keys()}")
    return cases


def dump(image, *flags):
    return subprocess.check_output(["dumpbin", "/nologo", *flags, image], text=True,
                                   errors="replace")


def inventory(work):
    sources = ["CMakeLists.txt", "cases.h", *(unit for units in IMAGES.values() for unit in units)]
    revision = hashlib.sha256(b"\0".join((HERE / name).read_bytes() for name in sources))
    images = []
    for name in IMAGES:
        image = work / name
        pdb = image.with_suffix(".pdb")
        images.append(dict(id=image.stem, path=name, debug=pdb.name,
                           sha256=hashlib.sha256(image.read_bytes()).hexdigest(),
                           debug_sha256=hashlib.sha256(pdb.read_bytes()).hexdigest()))
    return dict(id="transfers-" + work.name, variant=work.name, revision=revision.hexdigest(),
                images=images)


def check_tables(image, symbols):
    data = dump(image, "/nopdb", "/section:.rdata", "/section:.data", "/rawdata:8")
    words = {}
    for address, values in re.findall(r"^  (\w{16}): ((?:[0-9A-F]{16} ){1,2})", data, re.M):
        for i, value in enumerate(values.split()):
            words[int(address, 16) + 8 * i] = int(value, 16)
    for table, entries in {
        "table": ("increment", "twice"),
        "global_slot": ("twice",),
        "??_7Both@@6BPrimary@@@": ("?act@Both@@UEBAII@Z",),
        "??_7Both@@6BSecondary@@@": ("?adjust@Both@@UEBAII@Z",),
        "??_7Other@@6B@": ("?act@Other@@UEBAII@Z",),
    }.items():
        for i, target in enumerate(entries):
            require(words.get(symbols[table] + 8 * i) == symbols[target],
                    f"{image}: wrong {table}[{i}], expected {target}")


def listing(text, symbols):
    # /FAcs wraps long instructions after the fifth byte.
    text = re.sub(r"\n\t(?=[0-9a-f]{2}\b)", " ", text)
    owner = site = None
    for line in text.splitlines():
        if proc := re.match(r"(\S+)\s+PROC\b", line):
            owner = proc[1]
            site = "startup" if owner.startswith("??__Einitial@") else None
            if owner.startswith("?dtor$") and "??cleanup@@" in owner:
                site = "unwind"
            if owner.startswith("?catch$") and "??cleanup@@" in owner:
                yield "catch", symbols[owner], "handler", owner
        elif re.match(r"; \d+\s*:", line):
            label = MARK.search(line)
            site = label[1] if label else None
            if site == "catch":
                # Funclets can share listing offsets. The map gives the actual handler entry.
                site = None
        elif owner and (ins := re.match(r"  ([0-9a-f]+)\t[0-9a-f ]+\t+\s*(\w+)\s*(.*)", line)):
            op = ins[2].removeprefix("rex_")
            if owner == "flow" and op == "ret":
                site = "return"  # MSVC can attribute the epilogue to the closing brace.
            if site and (op in ("call", "ret", "lea", "mov") or op.startswith("j")):
                yield site, symbols[owner] + int(ins[1], 16), op, ins[3]


def check_instruction(site, pc, op, arg, symbols, code):
    require(pc in code, f"{site}: no linked instruction at {pc:x}")
    if op == "handler":
        return
    actual, operand = code[pc]
    require(actual == op, f"{site}: listing {op} vs linked {actual} at {pc:x}")
    if op not in ("call", "jmp"):
        return
    name = arg.split(";")[0].strip()
    if name.startswith("QWORD PTR __imp_"):
        slot = name.split()[-1]
        require(operand == f"qword ptr [{symbols[slot]:016X}h]", f"{site}: wrong IAT slot")
        register, callback = {"__imp_relay": ("rcx", "on_result"),
                              "__imp_qsort": ("r9", "compare_words")}[slot]
        # Argument setup can move above the source comment, but not across another call.
        for address in reversed(code):
            if address >= pc:
                continue
            previous, args = code[address]
            if previous in ("call", "ret") or previous.startswith("j"):
                break
            if previous == "lea" and args == f"{register},[{symbols[callback]:016X}h]":
                return
        raise ValueError(f"{site}: missing argument address {callback}")
    if re.fullmatch(REGISTER, name):
        require(operand == name, f"{site}: wrong register")
    elif name.startswith("QWORD PTR "):
        require(operand.startswith("qword ptr ["), f"{site}: expected memory operand")
    elif op == "call" or name in symbols:
        require(operand == f"{symbols[name]:016X}", f"{site}: wrong target {name}")


def check_image(image, found):
    link_map = image.with_suffix(".map").read_text(errors="replace")
    preferred = re.search(r"Preferred load address is (\w+)", link_map)
    require(preferred, f"{image}: missing preferred load address")
    base = int(preferred[1], 16)
    symbols = {name: int(address, 16) for name, address in
               re.findall(r"^\s*\w+:\w+\s+(\S+)\s+(\w{16})\s", link_map, re.M)}
    pdb = image.with_suffix(".pdb")
    require(f"PDB file found at '{pdb}'".lower() in dump(image, "/pdbpath:verbose").lower(),
            f"missing or mismatched {pdb}")
    asm = dump(image, "/nopdb", "/disasm:nobytes")
    code = {int(pc, 16): (op, arg.strip()) for pc, op, arg in
            re.findall(r"^  (\w+):[ \t]+(\w+)[ \t]*(.*)", asm, re.M)}
    if image.suffix == ".exe":
        check_tables(image, symbols)
        imports = dump(image, "/nopdb", "/imports")
        require("relay.dll" in imports and re.search(r"\s+qsort$", imports, re.M),
                f"{image}: missing imports")
        require(not any(op in ("call", "jmp") and arg == f"{symbols['decoy']:016X}"
                        for op, arg in code.values()), "unexpected direct edge to decoy")
    else:
        require(re.search(r"^\s+\d+\s+\w+\s+\w+ relay$", dump(image, "/nopdb", "/exports"), re.M),
                f"{image}: missing relay export")

    obj_dir = image.parent.parent / (image.stem + ".dir") / image.parent.name
    for unit in IMAGES[image.name]:
        path = obj_dir / (Path(unit).stem + ".cod")
        for site, pc, op, arg in listing(path.read_text(errors="replace"), symbols):
            check_instruction(site, pc, op, arg, symbols, code)
            found[site].append((pc - base, op, arg))


def matches(check, rows, transfer="call"):
    for rva, op, arg in rows:
        if check == "indirect":
            ok = op == "call" and re.fullmatch(rf"{REGISTER}|QWORD PTR (?!__imp_).+", arg)
        elif check == "condition":
            ok = op.startswith("j") and op != "jmp"
        elif check in ("jump", "return", "handler"):
            ok = op == {"jump": "jmp", "return": "ret", "handler": "handler"}[check]
        elif check == "store":
            ok = op == "mov" and "registered," in arg
        elif check in ("choice", "address"):
            ok = op == "lea" and ("decoy" if check == "address" else "increment") in arg
        elif check in ("switch", "indirect-jump"):
            ok = op == "jmp" and re.fullmatch(REGISTER, arg)
        else:
            ok = op == transfer and check in arg
        if ok:
            return f"+0x{rva:04x} {op} {arg.split(';')[0].strip()}"
    return None


def verify(work, cases):
    found = defaultdict(list)
    for image in IMAGES:
        check_image(work / image, found)
    require(any(matches("Guard::~Guard", found["unwind"], op) for op in ("call", "jmp")),
            "missing unwind destructor")
    require(any(op == "lea" and "twice" in arg for _, op, arg in found["factory"]),
            "missing second return choice")
    for site, check in cases.items():
        rows = found[site]
        transfer = "call"
        if check in ("choice", "address", "store", "condition", "switch", "jump", "return"):
            require(all(op != "call" for _, op, _ in rows), f"unexpected call at {site}")
        if work.name == "Release":
            if site == "indirect_tail":
                check = "indirect-jump"
            if site == "direct_tail":
                transfer = "jmp"
            if site == "local" and matches("increment", rows):
                check = "increment"
        match = matches(check, rows, transfer)
        optional = work.name == "Release" and site in ("capture", "converted", "erased", "goto",
                                                       "continue", "break")
        require(match or optional, f"{work.name} {site}: expected {check}, got {rows}")
        target = "relay.dll" if site == "callback" else "transfers.exe"
        print(f"{work.name:7} {site:17} {target}{match or ': no matching site witness'}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--out", type=Path, help="build into a new private directory")
    mode.add_argument("--verify", type=Path, help="recheck an existing build with dumpbin")
    args = parser.parse_args()
    cases = expectations()
    root = (args.out or args.verify).resolve()
    os.environ.update(VSLANG="1033", _NT_SYMBOL_PATH="", _NT_ALT_SYMBOL_PATH="",
                      CMAKE_BUILD_PARALLEL_LEVEL="1")
    if args.out:
        root.mkdir(parents=True)
        subprocess.run(["cmake", "-S", HERE, "-B", root, "-G", "Visual Studio 18 2026",
                        "-A", "x64"], check=True)
    for config in CONFIGS:
        work = root / config
        if args.out:
            subprocess.run(["cmake", "--build", root, "--config", config, "--target", "transfers",
                            "--parallel", "1", "--", "/p:CL_MPCount=1", "/p:UseMultiToolTask=false"],
                           check=True)
        manifest = work / "build.json"
        inputs = inventory(work)
        if args.verify:
            require(inputs == json.loads(manifest.read_text()), f"changed inputs: {manifest}")
        verify(work, cases)
        if args.out:
            manifest.write_text(json.dumps(inputs, indent=2) + "\n")


if __name__ == "__main__":
    main()
