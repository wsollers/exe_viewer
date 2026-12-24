"""Verify the stored WU-51A reference runs without launching the viewer."""
import argparse
from copy import deepcopy
import json
import math
import re
import statistics

from benchmark import HERE, load_corpus, corpus_digest
from compare import normalize, unique


def require(ok, message):
    if not ok:
        raise ValueError(message)


def verify(run, corpus):
    require(run["version"] == 1 and run["corpus_sha256"] == corpus_digest(), "manifest drift")
    require(re.fullmatch("[0-9a-f]{40}", run["revision"]), "bad revision")
    require(all(run[k] for k in ("build", "platform", "machine", "logical_cpus_visible",
                                 "launcher_version", "cache", "mode")), "missing environment")
    require(re.fullmatch("[0-9a-f]{64}", run["launcher_sha256"]), "bad launcher hash")
    require([c["id"] for c in run["cases"]] == [c["id"] for c in corpus["cases"]],
            "workload inventory or order changed")
    repeat = len(run["version_probe"]["repeat_ms"])
    require(3 <= repeat <= 100, "sample count")
    for result in [run["version_probe"], *run["cases"]]:
        samples = result["repeat_ms"]
        require(len(samples) == repeat and all(type(x) in (int, float) and math.isfinite(x) and x > 0
                                              for x in [result["first_ms"], *samples]), "invalid time")
        require(statistics.median(samples) == result["median_ms"], "median mismatch")
        if "id" in result:
            require(re.fullmatch("[0-9a-f]{64}", result["normalized_sha256"]), "bad report hash")
        if result.get("id") == "decompile-batch":
            require(len(result["providers"]) == 2 and all(result["providers"]), "missing providers")
        if result.get("id") in {"inspect-symbols", "compare"}:
            groups = result["section_sha256"]
            require(set(groups) == {"capabilities", "dependencies", "remaining_fields"} and
                    all(re.fullmatch("[0-9a-f]{64}", v) for v in groups.values()), "bad section hashes")


def self_test(run, corpus):
    example = {"provenance": {"captured_at_utc": "2026-01-02T03:04:05Z", "primary_source": "DiskFile"},
               "functions": [{"virtual_address": 4096}, {"virtual_address": 4100}]}
    reference = normalize(json.dumps(example))
    changed = deepcopy(example)
    changed["provenance"]["captured_at_utc"] = "2026-01-02T03:04:06Z"
    require(normalize(json.dumps(changed, sort_keys=True)) == reference, "clock tolerance")
    for defect in ("address", "missing", "order", "source", "clock"):
        changed = deepcopy(example)
        if defect == "address":
            changed["functions"][0]["virtual_address"] += 1
        elif defect == "missing":
            changed["functions"].pop()
        elif defect == "order":
            changed["functions"].reverse()
        elif defect == "source":
            changed["provenance"]["primary_source"] = "LiveProcess"
        else:
            del changed["provenance"]["captured_at_utc"]
        require(normalize(json.dumps(changed)) != reference, f"missed {defect}")
    for bad in ('{"a":0,"a":1}', '{"a":NaN}', '{"provenance":{"captured_at_utc":"unknown"}}'):
        try:
            normalize(bad)
        except ValueError:
            continue
        raise RuntimeError("invalid report accepted")
    for defect in ("timing", "workload", "manifest"):
        changed = deepcopy(run)
        if defect == "timing":
            changed["cases"][0]["median_ms"] += 1
        elif defect == "workload":
            changed["cases"].pop()
        else:
            changed["corpus_sha256"] = "0" * 64
        try:
            verify(changed, corpus)
        except ValueError:
            continue
        raise RuntimeError(f"accepted changed {defect}")
    print("clock tolerance passed and 11 comparison or baseline mutations rejected")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    corpus = load_corpus()
    runs = [json.loads((HERE / name).read_text(encoding="utf-8"), object_pairs_hook=unique)
            for name in ("windows.json", "linux.json")]
    for run in runs:
        verify(run, corpus)
    win, linux = runs
    require(win["revision"] == linux["revision"], "different source revisions")
    require(win["platform"].startswith("Windows") and linux["platform"].startswith("Linux"),
            "platform labels")
    print("workload: Windows ms / Linux ms / equal normalized output")
    for left, right in zip(win["cases"], linux["cases"]):
        equal = left["normalized_sha256"] == right["normalized_sha256"]
        print(f"{left['id']}: {left['median_ms']} / {right['median_ms']} / {equal}")
        if "section_sha256" in left:
            lhs, rhs = left["section_sha256"], right["section_sha256"]
            require(lhs["remaining_fields"] == rhs["remaining_fields"], "unexpected field drift")
            require(equal == (lhs == rhs), "inconsistent section hashes")
            print("  differing sections:", [k for k in lhs if lhs[k] != rhs[k]])
        else:
            require(equal, "unexpected cross-host drift")
    if args.self_test:
        self_test(win, corpus)


if __name__ == "__main__":
    main()
