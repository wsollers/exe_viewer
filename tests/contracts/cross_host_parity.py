"""Compare portable inspection results from two hosts using the same fixture set."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess


ROOT = Path(__file__).resolve().parents[2]
IMAGES = ("hello.elf", "known-win-x64.exe", "known-win-x86.exe")
SPLIT = ("elf-linux-x86_64-64-le-callgraph.elf", "pe-windows-x86_64-64-le-callgraph.dll")


def inspect(viewer, name, provider=None):
    options = ["--symbol-root", Path(name).parent] if provider else []
    run = subprocess.run(
        [viewer, "--headless", name, "--format", "json", *options],
        cwd=ROOT, capture_output=True, timeout=90, check=False,
    )
    if run.returncode:
        raise RuntimeError(f"{name} exited with {run.returncode}: {run.stderr[:500]!r}")
    report = json.loads(run.stdout)
    if "basis" not in report["target_profile"] or not report["dependencies"]["predictions"]:
        raise ValueError(f"{name}: missing target basis or dependency predictions")
    result = {key: report[key] for key in ("target_profile", "dependencies", "symbols")}
    if provider:
        debug = report["debug_info"]
        if provider not in debug["providers"] or debug["line_entry_count"] <= 0:
            raise ValueError(f"{name}: missing debug data from {provider}")
        # The same files have different host-local prefixes on each machine.
        result["debug_info"] = {**debug, "files": [Path(f).name for f in debug["files"]]}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("viewer", type=Path)
    parser.add_argument("--pdb-image", type=Path,
                        help="same PE image on each host with its matching PDB alongside")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", type=Path, help="save the first host's results")
    mode.add_argument("--compare", type=Path, help="compare against the first host's results")
    args = parser.parse_args()
    viewer = args.viewer.resolve(strict=True)
    results = {name: inspect(viewer, f"tests/fixtures/{name}") for name in IMAGES}
    for name in SPLIT:
        results[name] = inspect(viewer, f"bin-matrix/{name}", "symbols.dwarf/1")
    if args.pdb_image:
        image = args.pdb_image.resolve(strict=True)
        results["pdb/" + image.name] = inspect(viewer, image, "symbols.pdb.native/1")
    payload = json.dumps(results, sort_keys=True).encode("utf-8")
    if args.write:
        args.write.write_bytes(payload)
    else:
        expected = json.loads(args.compare.read_bytes())
        differences = sorted(key for key in expected.keys() | results.keys()
                             if expected.get(key) != results.get(key))
        if differences:
            raise SystemExit(f"Cross-host differences in {', '.join(differences)}")
    print(f"{len(results)} fixtures, SHA-256 {hashlib.sha256(payload).hexdigest()}")


if __name__ == "__main__":
    main()
