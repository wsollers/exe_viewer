"""Build native x86-64 oracle inputs, or check copied bundles without running them."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import zlib


HERE = Path(__file__).resolve().parent
CASES = json.loads((HERE / "cases.json").read_text(encoding="utf-8"))
FILES = {"pe": ("fixture.exe", "fixture.pdb"), "elf": ("fixture.elf", "fixture.debug")}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run(work, *cmd):
    result = subprocess.run(cmd, cwd=work, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            env=dict(os.environ, LC_ALL="C", VSLANG="1033",
                                     _NT_SYMBOL_PATH="", _NT_ALT_SYMBOL_PATH="", DEBUGINFOD_URLS=""))
    text = result.stdout.decode("utf-8", errors="replace")
    require(not result.returncode, f"{cmd} failed:\n{text}")
    return text


def save(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_pe(work, seed):
    names = [Path(unit).stem for unit in CASES["definitions"]]
    output = run(work, "cl", "/nologo", "/c", "/TC", "/O2", "/Ob2", "/Gy", "/Z7", "/Zo",
                 "/W4", "/WX", "/FAsc", "/experimental:deterministic", f"/pathmap:{work}=X:\\fixture",
                 f"/DSEED={seed}", *CASES["definitions"])
    require("warning" not in output, output)
    log = run(work, "link", "/nologo", "/WX", "/Brepro", "/nodefaultlib", "/entry:main",
              "/subsystem:console", "/debug:full", "/incremental:no", "/opt:ref,icf",
              "/map:fixture.map", "/pdbaltpath:fixture.pdb", "/verbose:ref", "/verbose:icf",
              "/out:fixture.exe", *(name + ".obj" for name in names), "kernel32.lib")
    (work / "linker.log").write_text(log, encoding="utf-8", newline="")
    headers = run(work, "dumpbin", "/nologo", "/headers", "fixture.exe")
    identity = re.search(r"RSDS, \{([\w-]+)\}, (\d+), fixture\.pdb", headers)
    require(identity, "missing RSDS GUID/age or non-relocatable PDB path")
    match = run(work, "dumpbin", "/nologo", "/pdbpath:verbose", "fixture.exe")
    require(f"PDB file found at '{work / 'fixture.pdb'}'".lower() in match.lower(), match)
    return ":".join(identity.groups())


def build_elf(work, seed):
    objects = []
    for unit in CASES["definitions"]:
        name = Path(unit).stem
        run(work, "gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-gdwarf-5",
            "-ffunction-sections", "-fdata-sections", "-fno-ipa-icf", "-fno-ipa-cp", "-fPIE",
            "-freorder-blocks-and-partition", f"-ffile-prefix-map={work}=.", f"-DSEED={seed}",
            "-S", "-fverbose-asm", unit)
        run(work, "gcc", "-c", name + ".s")
        objects.append(name + ".o")
    # Request space between the entry part and any cold fragment; check the final layout below.
    (work / "order.txt").write_text("split_code\nleaf\n", encoding="ascii")
    log = run(work, "gcc", "-pie", "-fuse-ld=lld", *objects, "-o", "fixture.full",
              "-Wl,--gc-sections,--icf=all,--print-gc-sections,--print-icf-sections",
              "-Wl,--build-id=sha1,--symbol-ordering-file=order.txt,-Map=fixture.map")
    (work / "linker.log").write_text(log, encoding="utf-8")
    run(work, "objcopy", "--only-keep-debug", "fixture.full", "fixture.debug")
    run(work, "objcopy", "--strip-debug", "--add-gnu-debuglink=fixture.debug", "fixture.full", "fixture.elf")
    ids = []
    for path in FILES["elf"]:
        note = re.search(r"Build ID: ([0-9a-f]+)", run(work, "readelf", "-n", path))
        require(note, f"missing build ID: {path}")
        ids.append(note[1])
    require(ids[0] == ids[1], "ELF and debug companion build IDs differ")
    return ids[0]


def verify_identity(work, other, fmt, identity, mismatch):
    require(identity != mismatch, "the two builds have the same identity")
    if fmt == "pe":
        probe = work / "substitution"
        probe.mkdir()
        shutil.copyfile(work / "fixture.exe", probe / "fixture.exe")
        shutil.copyfile(other / "fixture.pdb", probe / "fixture.pdb")
        check = run(probe, "dumpbin", "/nologo", "/pdbpath:verbose", "fixture.exe")
        require("PDB signature mismatch" in check and "PDB file found at" not in check, check)
    else:
        run(work, "objcopy", "--dump-section", ".gnu_debuglink=debuglink", "fixture.elf", "copy.elf")
        link = (work / "debuglink").read_bytes()
        require(link.startswith(b"fixture.debug\0"), "unexpected debuglink filename")
        crc = int.from_bytes(link[-4:], "little")
        for directory in (work, other):
            matches = zlib.crc32((directory / "fixture.debug").read_bytes()) == crc
            require(matches == (directory == work), "unexpected debuglink CRC match result")


def read_symbols(work, fmt, link_map, log):
    entries = {}
    sizes = {}
    if fmt == "pe":
        preferred = re.search(r"Preferred load address is (\w+)", link_map)
        require(preferred, "missing PE image base")
        base = int(preferred[1], 16)
        for name, address, obj in re.findall(r"\s(\w+)\s+([0-9a-fA-F]{16}) f\s+(\w+)\.obj", link_map):
            entries[name, obj + ".c"] = int(address, 16) - base
        require("Discarded discarded from right.obj" in log, "missing /VERBOSE:REF evidence")
        require(re.search(r"Selected symbol:\s+folded_[ab] from fixture.obj\s+"
                          r"Replaced symbol\(s\):\s+folded_[ab] from fixture.obj", log),
                "missing /VERBOSE:ICF evidence")
    else:
        loads = re.findall(r"^\s*LOAD\s+\S+\s+(\S+)", run(work, "readelf", "-lW", "fixture.elf"), re.M)
        base = min(int(value, 16) for value in loads)
        require(base == 0, "expected a zero-based PIE")
        # LLD's input rows disambiguate the two same-name local symbols.
        inputs = re.findall(r"^\s*([0-9a-f]+)\s+\S+\s+\S+\s+\d+\s+(\w+)\.o:\(\.text[^)]*\)",
                            link_map, re.M)
        units = {int(addr, 16): obj + ".c" for addr, obj in inputs}
        table = run(work, "nm", "-nS", "--defined-only", "fixture.elf")
        for address, size, name in re.findall(r"^(\w+) (\w+) [tT] ([\w.]+)$", table, re.M):
            rva = int(address, 16)
            if rva in units:
                entries[name, units[rva]] = rva
                sizes[rva] = int(size, 16)
        require("removing unused section right.o:(.text.discarded)" in log, "missing LLD GC evidence")
        require(re.search(r"selected section fixture.o:\(\.text.folded_[ab]\)\s+"
                          r"removing identical section fixture.o:\(\.text.folded_[ab]\)", log),
                "missing LLD ICF evidence")
    require(not any(name in ("discarded", "inline_parent", "inline_leaf") for name, _ in entries),
            "an absent or inline-only definition still has a body")
    symbols = []
    for unit, names in CASES["definitions"].items():
        for name in names:
            require((name, unit) in entries, f"missing {unit}:{name}")
            symbols.append(dict(name=name, unit=unit, rva=entries[name, unit]))
    return base, symbols, sizes


def address(symbols, name, unit=None):
    matches = [s["rva"] for s in symbols if s["name"] == name and (not unit or s["unit"] == unit)]
    require(len(matches) == 1, f"missing or ambiguous symbol {unit}:{name}")
    return matches[0]


def instructions(work, fmt, base, symbols, sizes):
    if fmt == "pe":
        text = run(work, "dumpbin", "/nologo", "/nopdb", "/disasm:nobytes", "fixture.exe")
    else:
        text = run(work, "objdump", "-d", "-M", "intel", "--no-show-raw-insn", "fixture.elf")
    (work / "disassembly.txt").write_text(text, encoding="utf-8")
    rows = re.findall(r"^\s*([0-9a-fA-F]+):[ \t]+(\w+)[ \t]*([^\r\n]*)", text, re.M)
    code = [(int(pc, 16) - base, op, operand.strip()) for pc, op, operand in rows]
    require(code, "empty linked disassembly")
    blocks = {}
    for start in {s["rva"] for s in symbols}:
        if start in sizes:
            stop = start + sizes[start]
        else:
            stop = min((s["rva"] for s in symbols if s["rva"] > start), default=code[-1][0] + 1)
        blocks[start] = [(pc, op, arg) for pc, op, arg in code if start <= pc < stop]
        require(blocks[start] and blocks[start][0][0] == start, f"no instruction at RVA {start}")
    return blocks


def transfers(symbols, blocks, base):
    records = []
    for case in CASES["transfers"]:
        source, kind = case["source"], case["kind"]
        block = blocks[address(symbols, source)]
        sites = {pc for pc, _, _ in block}
        expected = address(symbols, case["target"], case.get("unit")) if "target" in case else None
        matches = []
        for pc, op, arg in block:
            first = arg.split(" ")[0]
            target = int(first, 16) - base if re.fullmatch(r"[0-9a-fA-F]+", first) else None
            if kind in ("direct_tail", "direct_call"):
                valid = op == ("jmp" if kind == "direct_tail" else "call") and target == expected
            elif kind in ("indirect_tail", "indirect_call"):
                valid = op == ("jmp" if kind == "indirect_tail" else "call") and re.fullmatch(r"r\w+", arg)
            elif kind == "return":
                valid = op == "ret"
                target = None
            else:
                valid = op.startswith("j") and (op == "jmp") == (kind == "local_jump") and target in sites
            if valid:
                matches.append(dict(source=source, kind=kind, rva=pc, mnemonic=op, target_rva=target))
        require(matches, f"missing {kind} in {source}")
        if kind.endswith("_tail"):
            require(len(matches) == 1 and not any(op in ("call", "ret") for _, op, _ in block),
                    f"{source} did not compile to a terminal jump")
        records.extend(matches)
    return records


def inline_sites(work, fmt, symbols, blocks):
    listing = (work / ("fixture.cod" if fmt == "pe" else "fixture.s")).read_text(
        encoding="utf-8", errors="replace")
    sites = []
    for chain in CASES["inline_chains"]:
        owner = chain[0]
        block = blocks[address(symbols, owner)]
        require(not any(op in ("call", "jmp") for _, op, _ in block), f"out-of-line call in {owner}")
        if fmt == "pe":
            proc = listing.split(owner + " PROC", 1)[1].split(owner + " ENDP", 1)[0]
            # /FAsc places source lines immediately before their instruction offsets.
            offsets = re.findall(r";\s*\d+\s*:\s*return ([^;]+);\s+([0-9a-fA-F]+)\s", proc)
            lines = ["x * 67 + seed", "inline_leaf(x) ^ 71", "inline_parent(x) + 73"]
            if owner == "another_owner":
                lines = [lines[0], "inline_leaf(x) ^ 127"]
            require([line for line, _ in offsets] == lines, f"unexpected inline listing for {owner}")
            pc = address(symbols, owner) + int(offsets[0][1], 16)
        else:
            proc = listing.split(owner + ":", 1)[1].split(".size", 1)[0]
            require("x * 67 + seed" in proc, f"missing GCC inline listing for {owner}")
            for pc, _, _ in block:
                trace = run(work, "addr2line", "-f", "-i", "-e", "fixture.debug", hex(pc))
                if trace.splitlines()[::2] == list(reversed(chain)):
                    break
            else:
                raise ValueError(f"missing DWARF inline stack for {owner}")
        require(any(site == pc for site, _, _ in block), f"invalid inline site in {owner}")
        sites.append(dict(chain=chain, rva=pc))
    return sites


def split_ranges(work, fmt, symbols, blocks):
    if fmt == "pe":
        return dict(status="unsupported", reason="MSVC /O2 emitted no verified hot/cold partition")
    table = run(work, "nm", "-nS", "--defined-only", "fixture.elf")
    parts = re.findall(r"^(\w+) (\w+) [tT] (split_code(?:\.cold)?)$", table, re.M)
    if len(parts) != 2:
        return dict(status="unsupported", reason="GCC did not emit a named cold fragment")
    ranges = [dict(rva=int(pc, 16), size=int(size, 16), name=name) for pc, size, name in parts]
    hot, cold = sorted(ranges, key=lambda part: part["name"])
    require(hot["rva"] == address(symbols, "split_code"), "hot fragment disagrees with map")
    if ranges[0]["rva"] + ranges[0]["size"] >= ranges[1]["rva"]:
        return dict(status="unsupported", reason="no gap between split_code fragments")
    listing = (work / "fixture.s").read_text(encoding="utf-8")
    require("split_code.cold:" in listing and ".text.unlikely.split_code" in listing,
            "missing GCC hot/cold partition evidence")
    require(any(op.startswith("j") and arg.split(" ")[0] == f"{cold['rva']:x}"
                for _, op, arg in blocks[hot["rva"]]),
            "missing transfer from hot to cold fragment")
    return dict(status="verified", reason="disjoint hot/cold symbols and branch", ranges=ranges)


def coverage(fmt, digest, symbols, report):
    require(report == CASES["counter_report"], f"unexpected fixture counters: {report!r}")
    hit, zero, shared, lost = map(int, report)

    def row(names, status, count=None):
        return dict(names=names, rva=address(symbols, names[0]), status=status, count=count,
                    complete=count is not None, definition_attribution=count is not None and len(names) == 1)

    return dict(schema="build-index-counters-v1", variant=fmt, image_sha256=digest,
                run_id=f"{fmt}-{digest[:16]}-seed3", scope="one fixture main, seed=3",
                granularity="body_entry", method="fixture source counters", raw_report=report,
                completeness="partial", synthetic_loss=True, lost_events=lost, observations=[
                    row(["measured_hit"], "measured_hit", hit),
                    row(["measured_zero"], "measured_zero", zero),
                    row(["uninstrumented"], "uninstrumented"),
                    row(["cold_path"], "excluded"),
                    row(["dropped"], "loss"),
                    row(["folded_a", "folded_b"], "shared_body", shared)])


def paths(fmt):
    image, companion = FILES[fmt]
    return dict(image=image, companion=companion, mismatch="mismatch/" + companion,
                map="fixture.map", linker_log="linker.log", coverage="coverage.json", license="LICENSE")


def verify(bundle):
    fmt = bundle.name
    manifest = json.loads((bundle / "expected.json").read_text(encoding="utf-8"))
    require(manifest["schema"] == "build-index-fixture-v1" and manifest["format"] == fmt, "wrong schema/format")
    names = paths(fmt)
    require(all(manifest[k] == v for k, v in names.items()), "unexpected bundle path")
    hashes = {name: sha(bundle / name) for name in names.values()}
    require(hashes == manifest["sha256"], f"{fmt}: file digest mismatch")
    symbols = manifest["symbols"]
    expected_symbols = [(name, unit) for unit, names in CASES["definitions"].items() for name in names]
    require(sorted((s["name"], s["unit"]) for s in symbols) == sorted(expected_symbols),
            "missing or unexpected definition")
    require(all(type(s["rva"]) is int and s["rva"] >= 0 for s in symbols), "bad symbol RVA")
    require(address(symbols, "folded_a") == address(symbols, "folded_b"), "fold not observed")
    require(address(symbols, "local_case", "left.c") != address(symbols, "local_case", "right.c"),
            "local definitions collapsed")
    for case in CASES["transfers"]:
        sites = [t for t in manifest["transfers"] if (t["source"], t["kind"]) == (case["source"], case["kind"])]
        require(sites, f"missing transfer: {case}")
        for site in sites:
            require(type(site["rva"]) is int and site["rva"] >= address(symbols, case["source"]), "bad site")
            if "target" in case:
                require(site["target_rva"] == address(symbols, case["target"], case.get("unit")), "bad target")
            elif case["kind"] in ("local_jump", "conditional_jump"):
                require(type(site["target_rva"]) is int, "missing local destination")
            else:
                require(site["target_rva"] is None, "unexpected resolved indirect/return destination")
    scenarios = manifest["scenarios"]
    require([s["chain"] for s in scenarios["inlining"]["sites"]] == CASES["inline_chains"],
            "missing inline chain")
    require(all(scenarios["discard"][k] == v for k, v in CASES["absence"].items()), "bad absence policy")
    require(scenarios["identity"]["match"] != scenarios["identity"]["mismatch"]
            and not scenarios["identity"]["mismatch_attribution"], "bad identity expectation")
    expected = coverage(fmt, hashes[names["image"]], symbols, CASES["counter_report"])
    require(json.loads((bundle / names["coverage"]).read_text(encoding="utf-8")) == expected,
            "counter report does not describe this image")
    print(f"{fmt}: verified {len(symbols)} symbols, {len(manifest['transfers'])} transfer sites; "
          f"split_code: {manifest['scenarios']['split_code']['status']}")


def generate(root):
    require(platform.machine().lower() in ("amd64", "x86_64") and sys.platform in ("win32", "linux"),
            "use native Windows x64 or Linux x86-64")
    fmt = "pe" if sys.platform == "win32" else "elf"
    build = build_pe if fmt == "pe" else build_elf
    work = root / ("work-" + fmt)
    other = work / "other"
    bundle = root / fmt
    require(not bundle.exists() and not work.exists(), "use a fresh output directory")
    work.mkdir(parents=True)
    other.mkdir()
    for directory in (work, other):
        for name in (*CASES["definitions"], "fixture.h"):
            shutil.copyfile(HERE / name, directory / name)
    identity, mismatch = build(work, 3), build(other, 5)
    verify_identity(work, other, fmt, identity, mismatch)
    names = paths(fmt)
    link_map = (work / names["map"]).read_text(encoding="utf-8", errors="replace")
    log = (work / names["linker_log"]).read_text(encoding="utf-8")
    base, symbols, sizes = read_symbols(work, fmt, link_map, log)
    blocks = instructions(work, fmt, base, symbols, sizes)
    sites = inline_sites(work, fmt, symbols, blocks)
    records = transfers(symbols, blocks, base)
    split = split_ranges(work, fmt, symbols, blocks)
    report = run(work, str(work / names["image"]))
    save(work / names["coverage"], coverage(fmt, sha(work / names["image"]), symbols, report))
    staging = work / fmt
    (staging / "mismatch").mkdir(parents=True)
    for key in ("image", "companion", "map", "linker_log", "coverage"):
        shutil.copyfile(work / names[key], staging / names[key])
    shutil.copyfile(other / names["companion"], staging / names["mismatch"])
    shutil.copyfile(HERE.parents[2] / "LICENSE", staging / "LICENSE")
    scenarios = dict(
        identity=dict(status="verified", reason="matching companion and distinct second build",
                      match=identity, mismatch=mismatch, mismatch_attribution=False),
        inlining=dict(status="verified", reason="inline-only listing and linked body", sites=sites),
        folding=dict(status="verified", reason="ICF log and common RVA", names=["folded_a", "folded_b"]),
        locals=dict(status="verified", reason="distinct local_case RVAs and callers"),
        discard=dict(status="verified", reason="explicit linker removal", **CASES["absence"]),
        split_code=split)
    save(staging / "expected.json", dict(schema="build-index-fixture-v1", format=fmt, **names,
         sha256={name: sha(staging / name) for name in names.values()}, image_base=base,
         symbols=symbols, transfers=records, scenarios=scenarios))
    verify(staging)
    staging.rename(bundle)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--out", type=Path, help="build a native bundle and private work directory")
    mode.add_argument("--verify", type=Path, help="check copied bundles offline (no execution)")
    args = parser.parse_args()
    if args.out:
        generate(args.out.resolve())
    else:
        bundles = [args.verify / fmt for fmt in FILES if (args.verify / fmt).is_dir()]
        require(bundles, "no pe or elf bundle")
        for bundle in bundles:
            verify(bundle)
