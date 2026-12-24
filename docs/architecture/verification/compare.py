"""Strict comparison of two current headless JSON reports. Exit 1 on drift."""
import argparse
from datetime import datetime
import json
from pathlib import Path


CLOCKS = (("provenance", "captured_at_utc"),
          ("executable_settings", "declared_in_file", "stamp", "captured_at_utc"))


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON key")
    return result


def normalize(report):
    # Parse a private copy. Preserve key presence, all list order and numeric types.
    data = json.loads(report, object_pairs_hook=unique)
    if not isinstance(data, dict):
        raise ValueError("a JSON report object is required")
    for path in CLOCKS:
        parent = data
        for key in path[:-1]:
            parent = parent.get(key, {}) if isinstance(parent, dict) else {}
        if isinstance(parent, dict) and path[-1] in parent:
            stamp = parent[path[-1]]
            if not isinstance(stamp, str) or not stamp.endswith("Z"):
                raise ValueError("expected UTC capture time")
            datetime.fromisoformat(stamp[:-1] + "+00:00")
            parent[path[-1]] = "<capture time>"
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()
    if normalize(args.reference.read_bytes()) != normalize(args.candidate.read_bytes()):
        raise SystemExit("normalized reports differ")
    print("normalized reports match")


if __name__ == "__main__":
    main()
