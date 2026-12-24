"""Check that the WU-51A packages agree with each other.

    python -B docs/architecture/wu-51a-integration/validate.py
    python -B docs/architecture/wu-51a-integration/validate.py --self-test

Runs each package's own validator, then compares the shared example across the
three fixture files: same recording, same module, same missing page, and no use
of the same-named file on the viewer. Standard library only. Writes nothing.
"""

import copy
import json
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
DOCS = HERE.parent
UNITS = ("file-services", "cross-host", "process-sampling")
WALKS = ("windows-on-linux", "elf-on-windows")


def number(value):
    return int(value, 0) if isinstance(value, str) else value


def walk_cases(document, walk):
    return [c for c in document["cases"] if c.get("walkthrough") == walk]


def file_services_view(cases):
    case, = cases
    context, results = case["context"], case["expect"]["results"]
    holes = [number(s["offset"]) for r in results for s in r.get("segments", []) if "hole" in s]
    return {"capture": context["capture"], "pid": context["pid"], "base": context["base"],
            "file": context["artifact"], "missing": holes,
            "identity": context["identity"].lower(), "decoy": context["decoy"],
            "opened": set(case["expect"]["opened"]),
            "memory_is_file": context["memory"] == context["artifact"]}


def cross_host_view(cases):
    module = next(c for c in cases if c["request"]["kind"] == "observed_module")
    pages = [c for c in cases if c["request"]["kind"] == "memory"]
    request, expect = module["request"], module["expect"]
    identity = request["identity"]
    decoys = {f["artifact"] for f in module["host_files"]}
    return {"capture": module["capture"]["id"], "pid": request["pid"], "base": request["base"],
            "file": expect["selected"],
            "missing": sorted({r["rva"] for c in pages for r in c["expect"]["observed"]
                               if r["origin"] == "unavailable"}),
            "identity": (identity.get("codeview_guid") or identity["build_id"]).lower(),
            "decoy": next(d for d in sorted(decoys)),
            "opened": {a for c in cases for a in c["expect"]["opened"]},
            "file_bytes": {r["artifact"] for c in pages for r in c["expect"]["file_backed"]}}


def sampling_view(cases):
    case, = cases
    records = case["expect"]["records"]
    module = records[-1]["modules"][0]
    recorded = case["events"][-1]["modules"][0]["recorded_identity"]
    capture, _, rest = records[-1]["instance"].partition("/pid ")
    return {"capture": capture, "pid": int(rest.split("@")[0]), "base": module["base"],
            "file": module["artifact"],
            "missing": sorted({number(p["offset"]) for r in records for p in r["pages"]
                               if p["validity"] == "unavailable"}),
            "identity": (recorded.get("codeview_guid") or recorded["gnu_build_id"]).lower(),
            "decoy": case["viewer"]["decoy_artifact"],
            "opened": {m["artifact"] for r in records for m in r["modules"]}}


VIEWS = dict(zip(UNITS, (file_services_view, cross_host_view, sampling_view)))


def compare(documents):
    errors = []
    if len({d["baseline"] for d in documents.values()}) != 1:
        errors.append("baselines differ")
    for walk in WALKS:
        try:
            views = {u: VIEWS[u](walk_cases(documents[u], walk)) for u in UNITS}
        except (KeyError, ValueError, IndexError, StopIteration) as error:
            errors.append(f"{walk}: incomplete example: {type(error).__name__}: {error}")
            continue
        for key in ("capture", "pid", "base", "file", "missing", "identity", "decoy"):
            values = {u: v[key] for u, v in views.items()}
            if any(v != values["cross-host"] for v in values.values()):
                errors.append(f"{walk}: {key} differs: {values}")
        for unit, view in views.items():
            if any("host-decoy" in a for a in view["opened"]):
                errors.append(f"{walk}: {unit} opens a file of the viewer")
            if len(view["missing"]) != 1:
                errors.append(f"{walk}: {unit} needs exactly one missing page")
        if views["file-services"]["memory_is_file"]:
            errors.append(f"{walk}: captured memory and file copy share an ID")
        if views["cross-host"]["file_bytes"] != {views["cross-host"]["file"]}:
            errors.append(f"{walk}: file bytes do not come from the verified file")
    return errors


def check_tasks():
    """Every task named in the README must exist in a handoff, and links must resolve."""
    errors = []
    readme = (HERE / "README.md").read_text(encoding="utf-8")
    known = set()
    for unit in (*UNITS, "operations"):
        handoff = (DOCS / unit / "handoff.md").read_text(encoding="utf-8")
        known |= set(re.findall(r"^(?:\| \*\*|### )([MRST]\d+)\b", handoff, re.M))
    known.add("M4")  # described in a paragraph of the file services handoff
    for task in sorted(set(re.findall(r"\b[MRST]\d+\b", readme)) - known):
        errors.append(f"README.md: no task {task} in any handoff")
    for target in re.findall(r"\]\(([^)#\s]+)", readme):
        if not (HERE / target).exists():
            errors.append(f"README.md: broken link {target}")
    return errors


def run_packages(self_test):
    jobs = {u: subprocess.Popen(
        [sys.executable, "-B", str(DOCS / u / "validate.py"), *(["--self-test"] if self_test else [])],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) for u in (*UNITS, "operations")}
    errors = []
    for unit, job in jobs.items():
        output, _ = job.communicate()
        if job.returncode:
            errors.append(f"{unit}/validate.py failed:\n{output[-2000:]}")
    return errors


def broken_combinations(documents):
    """Yield (expected message, documents) with one fault each."""
    def edit(change):
        changed = copy.deepcopy(documents)
        change(changed)
        return changed

    def first(d, unit):
        return walk_cases(d[unit], WALKS[0])[0]

    def share_id(d):
        context = first(d, "file-services")["context"]
        context["memory"] = context["artifact"]

    def fill_hole(d):
        for result in first(d, "file-services")["expect"]["results"]:
            for segment in result.get("segments", []):
                segment.pop("hole", None)

    def wrong_overlay(d):
        for case in walk_cases(d["cross-host"], WALKS[0]):
            for item in case["expect"].get("file_backed", []):
                item["artifact"] = "artifact:host-decoy-ledger"

    yield "baselines differ", edit(lambda d: d["cross-host"].update(baseline="0" * 40))
    yield "pid differs", edit(lambda d: first(d, "file-services")["context"].update(pid=1))
    yield "file differs", edit(lambda d: first(d, "cross-host")["expect"].update(selected="artifact:other"))
    yield "opens a file of the viewer", edit(
        lambda d: first(d, "cross-host")["expect"]["opened"].append("artifact:host-decoy-ledger"))
    yield "share an ID", edit(share_id)
    yield "exactly one missing page", edit(fill_hole)
    yield "do not come from the verified file", edit(wrong_overlay)
    yield "incomplete example", edit(
        lambda d: first(d, "process-sampling").pop("walkthrough"))


def main(argv):
    if argv not in ([], ["--self-test"]):
        print("usage: validate.py [--self-test]", file=sys.stderr)
        return 2
    documents = {u: json.loads((DOCS / u / "cases.json").read_text(encoding="utf-8")) for u in UNITS}
    errors = compare(documents) + check_tasks() + run_packages(bool(argv))
    count = 0
    if argv and not errors:
        for expected, changed in broken_combinations(documents):
            count += 1
            if not any(expected in e for e in compare(changed)):
                errors.append(f"self-test: not rejected: {expected}")
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    note = f", {count} broken combinations rejected" if argv else ""
    print(f"integration: 4 packages pass, {len(WALKS)} shared examples agree{note}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
