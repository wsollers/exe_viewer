"""Time one existing launcher per trial against fixed repository fixtures."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import statistics
import subprocess
import time

from compare import normalize

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FIXTURES = Path("tests/fixtures")


def corpus_digest():
    # Ignore checkout-specific line endings.
    content = (HERE / "corpus.json").read_text(encoding="utf-8")
    return sha256(content.encode()).hexdigest()


def load_corpus():
    data = json.loads((HERE / "corpus.json").read_text(encoding="utf-8"))
    ids = [case["id"] for case in data["cases"]]
    if data["version"] != 1 or not ids or len(ids) != len(set(ids)):
        raise ValueError("invalid manifest version or duplicate workload")
    for name, item in data["fixtures"].items():
        if Path(name).name != name or sha256((ROOT / FIXTURES / name).read_bytes()).hexdigest() != item["sha256"]:
            raise ValueError(f"fixture mismatch: {name}")
    for case in data["cases"]:
        for name in ("image", "peer"):
            if name in case and case[name] not in data["fixtures"]:
                raise ValueError(f"unknown fixture in {case['id']}")
        if not case["required"]:
            raise ValueError("empty validation contract")
    return data


def checked(case, payload, fixtures):
    canonical = normalize(payload)
    result = json.loads(canonical)
    if result.get("errors"):
        raise ValueError(f"{case['id']} reported errors")
    for path in case["required"]:
        node = result
        for key in path.split("."):
            node = node[int(key)] if isinstance(node, list) else node[key]
        if node is None or node == "" or node == []:
            raise ValueError(f"missing result: {path}")
    if case["id"] == "decompile-batch":
        if [item["query"] for item in result["functions"]] != ["main", "_start"]:
            raise ValueError("wrong batch order")
    if case["id"] in ("compare", "inspect-symbols"):
        if result["binary"]["sha256"] != fixtures[case["image"]]["sha256"]:
            raise ValueError("unexpected image")
    if "peer" in case:
        pair = result["comparison"]
        if (pair["lhs_sha256"] != fixtures[case["image"]]["sha256"] or
                pair["rhs_sha256"] != fixtures[case["peer"]]["sha256"]):
            raise ValueError("unexpected comparison pair")
    return canonical


def measure(viewer, case, repeat, fixtures):
    args = [str(viewer), "--headless", (FIXTURES / case["image"]).as_posix(), *case["args"]]
    if "peer" in case:
        args += ["--compare", (FIXTURES / case["peer"]).as_posix()]
    samples = []
    for trial in range(repeat + 1):
        before = time.perf_counter_ns()
        run = subprocess.run(args, cwd=ROOT, capture_output=True, timeout=60, check=True)
        elapsed = (time.perf_counter_ns() - before) / 1e6
        canonical = checked(case, run.stdout, fixtures)
        if trial == 0:
            first = elapsed
            reference = canonical
        elif canonical != reference:
            raise ValueError(f"{case['id']} changed on trial {trial}")
        else:
            samples.append(round(elapsed, 3))
    output = {"id": case["id"], "first_ms": round(first, 3), "repeat_ms": samples,
              "median_ms": statistics.median(samples),
              "normalized_sha256": sha256(reference).hexdigest()}
    if case["id"] == "decompile-batch":
        output["providers"] = [record["provider"] for record in json.loads(reference)["functions"]]
    if case["id"] in ("inspect-symbols", "compare"):
        # Retain the strict digest above. Also isolate the two host-dependent sections.
        parts = json.loads(reference)
        groups = {key: parts.pop(key) for key in ("capabilities", "dependencies")}
        groups["remaining_fields"] = parts
        output["section_sha256"] = {
            key: sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            for key, value in groups.items()
        }
    return output


def startup(viewer, repeat):
    samples = []
    version = None
    for trial in range(repeat + 1):
        before = time.perf_counter_ns()
        value = subprocess.check_output([str(viewer), "--version"], cwd=ROOT,
                                        text=True, timeout=10).strip()
        elapsed = round((time.perf_counter_ns() - before) / 1e6, 3)
        if not trial:
            first, version = elapsed, value
        else:
            if not value or value != version:
                raise ValueError("inconsistent --version")
            samples.append(elapsed)
    return version, {"first_ms": first, "repeat_ms": samples, "median_ms": statistics.median(samples)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--viewer", type=Path, required=True)
    parser.add_argument("--build", required=True, help="compiler, configuration and GUI setting")
    parser.add_argument("--repeat", type=int, default=5)
    args = parser.parse_args()
    if not 3 <= args.repeat <= 100:
        parser.error("--repeat must be in 3..100")
    viewer = args.viewer.resolve(strict=True)
    corpus = load_corpus()
    version, launch = startup(viewer, args.repeat)
    result = {
        "version": 1,
        "revision": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        "build": args.build, "platform": platform.platform(), "machine": platform.machine(),
        "logical_cpus_visible": os.cpu_count(), "launcher_sha256": sha256(viewer.read_bytes()).hexdigest(),
        "launcher_version": version, "version_probe": launch,
        "corpus_sha256": corpus_digest(),
        "cache": "fresh process per trial, OS cache uncontrolled, first excluded",
        "mode": "stock CLI, sequential invocations, internal parallelism unspecified",
        "cases": [measure(viewer, case, args.repeat, corpus["fixtures"]) for case in corpus["cases"]]
    }
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
