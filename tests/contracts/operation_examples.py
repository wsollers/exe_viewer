"""Round-trip the example projections through public C++ values using stdlib JSON.

Only the executable under test knows the C++ types. Flattening each record lets
the test send primitive fields as argv without a C++ JSON dependency. Expect
every field back with its original type, including each requested ordinal.
"""
import json
from pathlib import Path
import subprocess
import sys


def fields(value, prefix=""):
    if isinstance(value, (list, dict)):
        entries = enumerate(value) if isinstance(value, list) else value.items()
        for key, child in entries:
            yield from fields(child, f"{prefix}.{key}" if prefix else str(key))
    else:
        yield prefix, value


def round_trip(executable, name, kind, operation, record):
    projection = dict(fields(record))
    arguments = [executable, kind, operation]
    for key, value in projection.items():
        arguments.extend([key, value if isinstance(value, str) else json.dumps(value)])
    process = subprocess.run(arguments, capture_output=True, text=True, timeout=10, check=False)
    if process.returncode:
        raise ValueError(f"{name}: {record!r}: {process.stderr}")
    actual = json.loads(process.stdout)
    if json.dumps(actual, sort_keys=True) != json.dumps(projection, sort_keys=True):
        raise ValueError(f"{name}: {actual!r} differs from {projection!r}")


def main():
    root = Path(__file__).resolve().parents[2]
    fixture = root / "docs/architecture/operations/examples.json"
    examples = json.loads(fixture.read_text(encoding="utf-8"))["examples"]
    if not examples:
        raise ValueError("empty operation fixture")
    count = 0
    for example in examples:
        requests = {}
        for request in example["requests"]:
            requests[request["request_id"]] = request
            round_trip(sys.argv[1], example["id"], "request", request["operation"], request)
            count += 1
        for result in example["expected"]["results"]:
            operation = requests[result["request_id"]]["operation"]
            # 'note' explains a fixture and is not part of the operation result.
            record = {key: value for key, value in result.items() if key != "note"}
            round_trip(sys.argv[1], example["id"], "result", operation, record)
            count += 1
    print(f"{count} operation records from {len(examples)} examples round-tripped")


if __name__ == "__main__":
    main()
