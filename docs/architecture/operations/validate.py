#!/usr/bin/env python3
"""Check the WU-51A operation inventory and its examples.

Usage, from the repository root:
    python -B docs/architecture/operations/validate.py
    python -B docs/architecture/operations/validate.py --self-test

Only the standard library is used and nothing is written. Paths in the JSON
files are relative to the repository root, found from this file's location.
"""

from __future__ import annotations

import argparse
import copy
import json
import re
import sys
from collections import Counter
from pathlib import Path, PurePosixPath

OPERATIONS_DIR = Path(__file__).resolve().parent
REPO_ROOT = OPERATIONS_DIR.parents[2]

INTERFACES = ("cli", "gui", "lua", "tui")
STATUSES = ("available", "partial", "missing", "presentation-only", "unverified")
BASES = ("observed", "source", "unverified")
EXAMPLE_STATUSES = ("runs-today", "proposed")
REQUIRED_CASES = (
    "symbolized-function",
    "stripped-image",
    "mismatched-symbol-file",
    "unsupported-provider",
    "mixed-success-batch",
    "cancellation",
    "result-after-reload",
)
OPERATION_ID = re.compile(r"[a-z]+\.[a-z]+(?:_[a-z]+)*\Z")
TEST_NAME = re.compile(r"(\w+)\.(\w+)\Z")


class Checker:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.errors: list[str] = []
        self._text: dict[str, str] = {}

    def fail(self, where: str, message: str) -> None:
        self.errors.append(f"{where}: {message}")

    def text_of(self, where: str, relative: object) -> str | None:
        """Return the file's text, or record why the path is not usable."""
        if not isinstance(relative, str) or not relative:
            self.fail(where, "path is missing")
            return None
        if relative in self._text:
            return self._text[relative]
        pure = PurePosixPath(relative)
        if pure.is_absolute() or ".." in pure.parts or "\\" in relative or ":" in relative:
            self.fail(where, f"path is not repository relative: {relative}")
            return None
        path = self.root / pure
        if not path.is_file():
            self.fail(where, f"path does not exist: {relative}")
            return None
        self._text[relative] = path.read_text(encoding="utf-8", errors="replace")
        return self._text[relative]

    def symbol(self, where: str, relative: object, symbol: object) -> None:
        text = self.text_of(where, relative)
        if text is None:
            return
        if not isinstance(symbol, str) or not symbol:
            self.fail(where, f"no symbol given for {relative}")
        elif symbol not in text:
            self.fail(where, f"symbol not found in {relative}: {symbol}")

    def test(self, where: str, relative: object, name: object) -> None:
        text = self.text_of(where, relative)
        match = TEST_NAME.match(name) if isinstance(name, str) else None
        if match is None:
            self.fail(where, f"test name is not Suite.Name: {name}")
        elif text is not None:
            pattern = rf"TEST(?:_F|_P)?\(\s*{match[1]}\s*,\s*{match[2]}\s*\)"
            if re.search(pattern, text) is None:
                self.fail(where, f"test not found in {relative}: {name}")

    def evidence(self, where: str, items: object, observations: set[str]) -> int:
        """Check evidence entries and return how many support the claim."""
        if not isinstance(items, list):
            self.fail(where, "evidence must be a list")
            return 0
        supporting = 0
        for index, item in enumerate(items):
            at = f"{where}.evidence[{index}]"
            if not isinstance(item, dict):
                self.fail(at, "entry must be an object")
                continue
            basis = item.get("basis")
            if basis not in BASES:
                self.fail(at, f"unknown basis: {basis}")
                continue
            if "observation" in item:
                if item["observation"] not in observations:
                    self.fail(at, f"unknown observation: {item['observation']}")
                    continue
                if basis != "observed":
                    self.fail(at, "an observation must have basis observed")
                    continue
            else:
                self.symbol(at, item.get("path"), item.get("symbol"))
                if basis == "observed":
                    self.fail(at, "basis observed needs an observation")
                    continue
            supporting += basis != "unverified"
        return supporting

    def route(self, where: str, route: object, observations: set[str]) -> None:
        if not isinstance(route, dict):
            self.fail(where, "route must be an object")
            return
        status = route.get("status")
        if status not in STATUSES:
            self.fail(where, f"unknown status: {status}")
            return
        supporting = self.evidence(where, route.get("evidence"), observations)
        if status == "available":
            if not route.get("entry"):
                self.fail(where, "available route names no flag, binding or action")
            if supporting == 0:
                self.fail(where, "available route has no evidence")
        elif not route.get("note"):
            self.fail(where, f"{status} route has no explanation")

    def inventory(self, data: object) -> set[str]:
        if not isinstance(data, dict) or not isinstance(data.get("operations"), list):
            self.fail("inventory", "operations must be a list")
            return set()
        if data.get("schema") != "peelf_operation_inventory/1":
            self.fail("inventory", f"unknown schema: {data.get('schema')}")
        if not re.fullmatch(r"[0-9a-f]{40}", str(data.get("baseline_revision"))):
            self.fail("inventory", "baseline_revision must be a full commit ID")
        observations: set[str] = set()
        for item in data.get("observations", []):
            if item.get("id") in observations:
                self.fail("inventory", f"duplicate observation: {item.get('id')}")
            observations.add(item.get("id"))
            if not item.get("command") or not item.get("result"):
                self.fail(f"inventory.{item.get('id')}", "observation needs a command and a result")

        ids: set[str] = set()
        for operation in data["operations"]:
            name = operation.get("id") if isinstance(operation, dict) else None
            if not isinstance(name, str) or OPERATION_ID.match(name) is None:
                self.fail("inventory", f"invalid operation id: {name}")
                continue
            if name in ids:
                self.fail(name, "duplicate operation id")
            ids.add(name)
            version = operation.get("version")
            if type(version) is not int or version < 1:
                self.fail(name, "version must be a positive integer")
            for field in ("title", "owner", "provider", "side_effects"):
                if not operation.get(field):
                    self.fail(name, f"{field} is missing")
            for field in ("prerequisites", "tests"):
                if not isinstance(operation.get(field), list):
                    self.fail(name, f"{field} must be a list")
            if not operation.get("sources"):
                self.fail(name, "sources is missing")
            for source in operation.get("sources", []):
                for symbol in source.get("symbols") or [None]:
                    self.symbol(f"{name}.sources", source.get("path"), symbol)
            for test in operation.get("tests") or []:
                self.test(f"{name}.tests", test.get("path"), test.get("test"))
            routes = operation.get("routes")
            routes = routes if isinstance(routes, dict) else {}
            for interface in INTERFACES:
                if interface in routes:
                    self.route(f"{name}.{interface}", routes[interface], observations)
                else:
                    self.fail(name, f"missing interface entry: {interface}")
            for extra in sorted(set(routes) - set(INTERFACES)):
                self.fail(name, f"unknown interface: {extra}")
        return ids

    def operation_references(self, where: str, value: object, ids: set[str]) -> int:
        """Check every "operation" field at any depth and return how many exist."""
        count = 0
        if isinstance(value, dict):
            for key, child in value.items():
                if key == "operation":
                    count += 1
                    if child not in ids:
                        self.fail(where, f"unrecognized operation: {child}")
                else:
                    count += self.operation_references(where, child, ids)
        elif isinstance(value, list):
            for child in value:
                count += self.operation_references(where, child, ids)
        return count

    def examples(self, data: object, ids: set[str]) -> None:
        if not isinstance(data, dict) or not isinstance(data.get("examples"), list):
            self.fail("examples", "examples must be a list")
            return
        if data.get("schema") != "peelf_operation_examples/1":
            self.fail("examples", f"unknown schema: {data.get('schema')}")
        seen: set[str] = set()
        cases: set[str] = set()
        formats: set[str] = set()
        for example in data["examples"]:
            name = example.get("id") if isinstance(example, dict) else None
            if not isinstance(name, str) or not name:
                self.fail("examples", "example has no id")
                continue
            where = f"example {name}"
            if name in seen:
                self.fail(where, "duplicate example id")
            seen.add(name)
            cases.add(example.get("case"))
            status = example.get("status")
            if status not in EXAMPLE_STATUSES:
                self.fail(where, f"unknown example status: {status}")
            if status == "runs-today" and not example.get("today", {}).get("argv"):
                self.fail(where, "an example that runs today needs today.argv")
            if not example.get("requests") or not example.get("expected"):
                self.fail(where, "requests and expected are required")
            if not example.get("fixtures"):
                self.fail(where, "fixtures is missing")
            for fixture in example.get("fixtures", []):
                formats.add(fixture.get("format"))
                self.text_of(where, fixture.get("path"))
            if self.operation_references(where, example, ids) == 0:
                self.fail(where, "names no operation")
        for case in REQUIRED_CASES:
            if case not in cases:
                self.fail("examples", f"missing required case: {case}")
        for binary_format in ("PE", "ELF"):
            if binary_format not in formats:
                self.fail("examples", f"no {binary_format} fixture")


def check(inventory: object, examples: object, root: Path = REPO_ROOT) -> list[str]:
    checker = Checker(root)
    checker.examples(examples, checker.inventory(inventory))
    return checker.errors


def coverage(inventory: dict) -> str:
    lines = ["interface  " + "  ".join(STATUSES)]
    for interface in INTERFACES:
        counts = Counter(op["routes"][interface]["status"] for op in inventory["operations"])
        cells = (str(counts[status]).rjust(len(status)) for status in STATUSES)
        lines.append(interface.ljust(11) + "  ".join(cells))
    return "\n".join(lines)


def valid_sample() -> tuple[dict, dict]:
    """Build a small valid pair whose only file dependency is this script."""
    this_file = Path(__file__).resolve().relative_to(REPO_ROOT).as_posix()
    source = {"path": this_file, "symbol": "class Checker", "basis": "source"}
    missing = {"status": "missing", "note": "Not built.", "evidence": []}
    operation = {
        "id": "sample.read",
        "version": 1,
        "title": "Sample",
        "owner": "Sample owner",
        "provider": ["sample"],
        "side_effects": ["none"],
        "prerequisites": [],
        "sources": [{"path": this_file, "symbols": ["class Checker"]}],
        "tests": [],
        "routes": {
            "cli": {"status": "available", "entry": "--sample", "evidence": [source]},
            "gui": dict(missing),
            "lua": dict(missing),
            "tui": dict(missing),
        },
    }
    inventory = {
        "schema": "peelf_operation_inventory/1",
        "baseline_revision": "0" * 40,
        "observations": [],
        "operations": [operation],
    }
    examples = {
        "schema": "peelf_operation_examples/1",
        "examples": [
            {
                "id": case,
                "case": case,
                "status": "proposed",
                "fixtures": [{"path": this_file, "format": ("PE", "ELF")[index % 2]}],
                "requests": [{"operation": "sample.read"}],
                "expected": {"status": "complete"},
            }
            for index, case in enumerate(REQUIRED_CASES)
        ],
    }
    return inventory, examples


def self_test() -> list[str]:
    """Return a message for each invalid sample that is not rejected as expected."""

    def first(inventory: dict) -> dict:
        return inventory["operations"][0]

    def cli(inventory: dict) -> dict:
        return first(inventory)["routes"]["cli"]

    def duplicate(inventory: dict, _: dict) -> None:
        inventory["operations"].append(copy.deepcopy(first(inventory)))

    cases = {
        "duplicate operation id": duplicate,
        "unknown status": lambda i, e: cli(i).update(status="mostly"),
        "missing interface entry: tui": lambda i, e: first(i)["routes"].pop("tui"),
        "path does not exist": lambda i, e: first(i)["sources"][0].update(path="no/such/file.cpp"),
        "path is not repository relative": lambda i, e: first(i)["sources"][0].update(path="../x"),
        "symbol not found": lambda i, e: first(i)["sources"][0].update(symbols=["absent" + "_symbol"]),
        "test not found": lambda i, e: first(i)["tests"].append(
            {"path": first(i)["sources"][0]["path"], "test": "No.Such"}
        ),
        "unrecognized operation": lambda i, e: e["examples"][0]["requests"][0].update(
            operation="sample.unknown"
        ),
        "available route has no evidence": lambda i, e: cli(i).update(evidence=[]),
        "available route names no": lambda i, e: cli(i).pop("entry"),
        "missing route has no explanation": lambda i, e: first(i)["routes"]["lua"].pop("note"),
        "unknown observation": lambda i, e: cli(i)["evidence"].append(
            {"observation": "OBS-99", "basis": "observed"}
        ),
        "missing required case: cancellation": lambda i, e: e["examples"].pop(
            REQUIRED_CASES.index("cancellation")
        ),
    }

    problems = [f"valid sample was rejected: {error}" for error in check(*valid_sample())]
    unverified_inventory, unverified_examples = valid_sample()
    cli(unverified_inventory)["evidence"][0]["basis"] = "unverified"
    if not any("no evidence" in e for e in check(unverified_inventory, unverified_examples)):
        problems.append("unverified evidence was accepted for an available route")
    for expected, damage in cases.items():
        inventory, examples = valid_sample()
        damage(inventory, examples)
        errors = check(inventory, examples)
        if not any(expected in error for error in errors):
            problems.append(f"not detected: {expected} (got {errors})")
    if not problems:
        print(f"self-test passed: {len(cases) + 1} invalid samples rejected, 1 valid sample accepted")
    return problems


def load(name: str) -> object:
    with (OPERATIONS_DIR / name).open(encoding="utf-8") as stream:
        return json.load(stream)


def main() -> int:
    parser = argparse.ArgumentParser(description="Check the operation inventory and examples.")
    parser.add_argument("--self-test", action="store_true", help="check that invalid input is rejected")
    if parser.parse_args().self_test:
        errors = self_test()
    else:
        try:
            inventory, examples = load("inventory.json"), load("examples.json")
        except (OSError, ValueError) as error:
            errors = [str(error)]
        else:
            errors = check(inventory, examples)
            if not errors:
                print(
                    f"validated {len(inventory['operations'])} operations "
                    f"and {len(examples['examples'])} examples"
                )
                print(coverage(inventory))
    for error in errors:
        print(f"error: {error}", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
