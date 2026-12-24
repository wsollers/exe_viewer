#!/usr/bin/env python3
"""Check the WU-51A file services proposal.

    python -B docs/architecture/file-services/validate.py
    python -B docs/architecture/file-services/validate.py --self-test
    python -B docs/architecture/file-services/validate.py --at-baseline

Normal mode runs every scenario in cases.json through a small in-memory model
of the proposed contract, compares the computed outcome with the declared one,
and audits the run with rules that do not use the model. It also checks that
cited source files exist.

--self-test breaks the model, the fixtures and the citations in memory and
requires each break to be rejected for the expected reason.

--at-baseline also requires the cited symbols, exact line numbers and an inventory row for every
source file with direct file I/O. Use it on the recorded baseline only.

Standard library only. Nothing is written and no user file is opened. The
results show that the design is consistent. They say nothing about a C++
implementation or a real file system.
"""

from __future__ import annotations

import argparse
import copy
import json
import posixpath
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PAGE = 0x1000

REQUIRED_CASES = (
    "utf8-path",
    "sliced-input-string",
    "empty-file",
    "out-of-range-read",
    "lease-survives-owner-replacement",
    "short-write-completes",
    "write-error-keeps-original",
    "flush-failure",
    "replace-failure",
    "competing-destination",
    "cancel-before-commit",
    "replace-success",
)
WALKTHROUGHS = {
    "windows-on-linux": {
        "capture": "capture:win-ledger", "pid": 4312, "module": "ledger.dll",
        "base": "0x180000000", "identity": "6F1C2B7A-0D3E-4B52-9A41-7C5E2D90AB13",
        "age": 2, "artifact": "artifact:ledger-dll-captured",
        "memory": "artifact:ledger-dll-memory",
        "decoy": "artifact:host-decoy-ledger", "missing": "0x3000",
    },
    "elf-on-windows": {
        "capture": "capture:linux-meter", "pid": 977, "module": "libmeter.so.2",
        "base": "0x7f3a10000000", "identity": "9b1f0c5d7e2a4438b6c1d0e9f8a7362514c0ffee",
        "artifact": "artifact:libmeter-captured",
        "memory": "artifact:libmeter-memory",
        "decoy": "artifact:host-decoy-libmeter", "missing": "0x5000",
    },
}
INVENTORY_COLUMNS = (
    "id", "source_path", "line", "symbol", "callers", "current_owner", "effects",
    "platform_assumptions", "lifetime_risk", "finding", "evidence", "proposed_owner",
    "migration_action", "test_evidence",
)
EVIDENCE_LABELS = ("tested", "source-derived", "proposed", "unverified")
DIRECT_IO = re.compile(
    r"std::[io]?fstream|\bfopen|AtomicFileWriter|write_(?:text|bytes)_atomically|"
    r"temp_directory_path|GetTempPath|CreateFileW\(|FileMapping<|"
    r"::open\(\w+\.c_str|create_directory\(")
LINK = re.compile(r"\[([^\]]+)\]\(([^)\s]+)\)")
OBSERVATION = re.compile(r"OBS-\d\d")


# ---------------------------------------------------------------------------
# Shared value helpers
# ---------------------------------------------------------------------------

def number(value):
    return int(value, 0) if isinstance(value, str) else value


def content(spec):
    """Turn a fixture value into bytes."""
    if isinstance(spec, str):
        return spec.encode("utf-8")
    return bytes.fromhex(spec["repeat"]) * number(spec["length"])


def show(data):
    """Describe bytes so that a wrong fill or length is visible in a diff."""
    if len(data) > 32 and len(set(data)) == 1:
        return f"{data[0]:02x} * {len(data)}"
    try:
        text = data.decode("ascii")
        if text.isprintable():
            return text
    except UnicodeDecodeError:
        pass
    return "hex:" + data.hex()


def is_special(spec):
    return isinstance(spec, dict) and "kind" in spec


# ---------------------------------------------------------------------------
# Model of the proposed contract
# ---------------------------------------------------------------------------

class Refused(Exception):
    """An operation failed with a stable code."""

    def __init__(self, code, **details):
        super().__init__(code)
        self.result = {"error": code, **details}


class Block:
    """Owned bytes shared by leases. `owners` is the shared_ptr use count."""

    def __init__(self, data):
        self.data = data
        self.owners = 0


class Model:
    """In-memory provider. `defects` switches on behavior the contract forbids."""

    def __init__(self, case, defects=()):
        world = case.get("world", {})
        self.host = case.get("host", "posix")
        self.files = {}
        self.special = {}
        self.links = {}
        for path, spec in world.get("files", {}).items():
            if is_special(spec):
                self.special[path] = spec["kind"]
            elif isinstance(spec, dict) and "link" in spec:
                self.links[path] = spec["link"]
            else:
                self.files[path] = content(spec)
        self.artifacts = world.get("artifacts", {})
        self.decoys = world.get("decoys", {})
        self.faults = copy.deepcopy(case.get("faults", []))
        self.defects = set(defects)
        self.temporaries = {}
        self.sequence = 0
        self.stop = False
        self.opened = []
        self.names = {}
        self.blocks = []

    # -- faults and helpers

    def fault(self, point):
        for item in self.faults:
            if item["at"] == point:
                item["after"] = item.get("after", 0) - 1
                if item["after"] < 0:
                    self.faults.remove(item)
                    return item
        return None

    def resolve(self, target):
        """Join to an explicit base, follow links, enforce the approved root."""
        path = target["path"]
        root = target.get("root")
        if not path.startswith("/"):
            base = target.get("base", root)
            if base is None:
                raise Refused("relative_without_base")
            path = posixpath.join(base, path)
        path = posixpath.normpath(path)
        for _ in range(16):
            for link, goal in self.links.items():
                if path == link or path.startswith(link + "/"):
                    path = posixpath.normpath(
                        posixpath.join(posixpath.dirname(link), goal) + path[len(link):])
                    break
            else:
                break
        else:
            raise Refused("link_loop")
        if root is not None and not path.startswith(root + "/"):
            if "ignore_root" not in self.defects:
                raise Refused("outside_authority")
        return path

    def new_temporary(self, folder):
        self.sequence += 1
        name = posixpath.join(folder, f".peelf-{self.sequence}.tmp")
        self.temporaries[name] = b""
        return name

    def remove_temporary(self, name):
        """Return the residue list: empty when the object is gone."""
        if "leak_temporary" in self.defects:
            return []
        if self.fault("remove_temporary"):
            return [name]
        self.temporaries.pop(name, None)
        return []

    @staticmethod
    def with_residue(result, residue):
        return {**result, "residue": residue} if residue else result

    # -- text boundary

    def decode_path(self, step):
        raw = bytes.fromhex(step["hex"]) if "hex" in step else step["text"].encode("utf-8")
        if "slice" in step and "ignore_slice" not in self.defects:
            start, length = step["slice"]
            raw = raw[start:start + length]
        if not raw:
            raise Refused("empty_path")
        if b"\0" in raw and "accept_nul" not in self.defects:
            raise Refused("embedded_nul")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise Refused("invalid_utf8") from None
        return {"units": (raw if self.host == "posix" else text.encode("utf-16-le")).hex()}

    def describe_path(self, step):
        raw = bytes.fromhex(step["units"])
        codec, prefix = ("utf-8", "\\x") if self.host == "posix" else ("utf-16-le", "\\u")
        try:
            text = raw.decode(codec)
            if text.isprintable():
                return {"label": text, "exact": True}
        except UnicodeDecodeError:
            pass
        if "lossy_label" in self.defects:
            return {"label": raw.decode(codec, "replace"), "exact": True}
        label = ""
        if self.host == "posix":
            for char in raw.decode("utf-8", "surrogateescape"):
                if 0xDC80 <= ord(char) <= 0xDCFF:
                    label += f"{prefix}{ord(char) - 0xDC00:02x}"
                elif char == "\\":
                    label += "\\\\"
                else:
                    label += char if char.isprintable() else f"{prefix}{ord(char):02x}"
        else:
            for char in raw.decode("utf-16-le", "surrogatepass"):
                if char == "\\":
                    label += "\\\\"
                else:
                    label += char if char.isprintable() else f"{prefix}{ord(char):04x}"
        return {"label": label, "exact": False}

    def restore_path(self, step):
        if step["flavor"] != self.host:
            raise Refused("foreign_path")
        return {"units": step["units"]}

    # -- reading

    def open(self, step):
        if self.stop:
            raise Refused("cancelled")
        source = step["source"]
        if isinstance(source, str):
            self.opened.append(source)
            if source not in self.artifacts:
                raise Refused("unknown_artifact")
            spec = self.artifacts[source]
            pages = {number(k): content({"repeat": v, "length": PAGE})
                     for k, v in spec["pages"].items()}
            size = number(spec["size"])
        else:
            path = self.resolve(source)
            self.opened.append("file:" + path)
            if path in self.special and "open_special" not in self.defects:
                raise Refused("not_a_regular_file")
            if path in self.special:
                self.files[path] = b""
            if path not in self.files:
                raise Refused("not_found")
            data = self.files[path]
            size = len(data)
            pages = {i: data[i:i + PAGE] for i in range(0, size, PAGE)}
            if self.fault("change_during_read") and "skip_revision_check" not in self.defects:
                raise Refused("source_changed")
        if size > number(step["limit"]) and "ignore_limit" not in self.defects:
            raise Refused("too_large", size=size)
        self.names[step["as"]] = {"id": source, "size": size, "pages": pages}
        return {"size": size}

    def read(self, step):
        handle = self.names[step["from"]]
        offset, length = number(step["offset"]), number(step["length"])
        if offset > handle["size"] or length > handle["size"] - offset:
            if "clip_range" not in self.defects:
                raise Refused("out_of_range")
            length = max(0, handle["size"] - offset)
        segments = []
        cursor, end = offset, offset + length
        while cursor < end:
            base = cursor - cursor % PAGE
            stop = min(end, base + PAGE)
            page = handle["pages"].get(base)
            if page is None and "zero_fill_hole" in self.defects:
                page = bytes(PAGE)
            if page is None and "host_fill_hole" in self.defects:
                name, fill = next(iter(self.decoys.items()))
                self.opened.append(name)
                page = bytes.fromhex(fill) * PAGE
            piece = None if page is None else page[cursor - base:stop - base]
            last = segments[-1] if segments else None
            if last and (last[2] is None) == (piece is None):
                last[1] = stop
                last[2] = None if piece is None else last[2] + piece
            else:
                segments.append([cursor, stop, piece])
            cursor = stop
        return {"segments": [
            {"offset": hex(a), "length": b - a,
             **({"hole": "not_captured"} if data is None else {"bytes": show(data)})}
            for a, b, data in segments]}

    def lease(self, step):
        handle = self.names[step["from"]]
        if any(base not in handle["pages"] for base in range(0, handle["size"], PAGE)):
            raise Refused("incomplete")
        block = Block(b"".join(handle["pages"][b] for b in range(0, handle["size"], PAGE)))
        block.owners = 1
        self.blocks.append(block)
        self.names[step["as"]] = block
        return {"size": len(block.data)}

    def share(self, step):
        block = self.names[step["from"]]
        block.owners += 1
        self.names[step["as"]] = block
        return "ok"

    def release(self, step):
        self.names.pop(step["lease"]).owners -= 1
        return "ok"

    def view(self, step):
        block = self.names[step["lease"]]
        self.names[step["as"]] = (block, number(step["offset"]), number(step["length"]))
        return "ok"

    def use(self, step):
        block, offset, length = self.names[step["view"]]
        if block.owners == 0 and "use_expired_view" not in self.defects:
            raise Refused("view_expired")
        return {"bytes": show(block.data[offset:offset + length])}

    # -- staged output

    def stage(self, step):
        path = self.resolve(step["destination"])
        if "replace_link" in self.defects:
            path = step["destination"]["path"]
        if path in self.special:
            raise Refused("not_a_regular_file")
        name = self.new_temporary(posixpath.dirname(path))
        self.names[step["as"]] = {
            "path": path, "temporary": name, "publish": step["publish"],
            "durability": step["durability"], "state": "writing"}
        return "ok"

    def fail_stage(self, stage, code):
        stage["state"] = "failed"
        residue = self.remove_temporary(stage["temporary"])
        raise Refused(code, **({"residue": residue} if residue else {}))

    def write(self, step):
        stage = self.names[step["to"]]
        if stage["state"] != "writing":
            raise Refused("stage_closed")
        data = content(step["data"])
        while data:
            fault = self.fault("write")
            accepted = min(fault["accept"], len(data)) if fault else len(data)
            self.temporaries[stage["temporary"]] += data[:accepted]
            data = data[accepted:]
            if fault and fault.get("then") == "error":
                if "publish_after_failure" in self.defects:
                    raise Refused("write_failed")
                self.fail_stage(stage, "write_failed")
        return "ok"

    def prepare(self, step):
        stage = self.names[step["stage"]]
        if stage["state"] != "writing":
            raise Refused("stage_closed")
        if self.stop and "ignore_stop" not in self.defects:
            self.fail_stage(stage, "cancelled")
        if self.fault("flush"):
            self.fail_stage(stage, "flush_failed")
        stage["state"] = "prepared"
        return "ok"

    def commit(self, step):
        stage = self.names[step["stage"]]
        if stage["state"] != "prepared":
            raise Refused("stage_closed")
        path = stage["path"]
        if self.stop and "ignore_stop" not in self.defects:
            self.fail_stage(stage, "cancelled")
        if "delete_before_replace" in self.defects:
            self.files.pop(path, None)
        if self.fault("replace"):
            self.fail_stage(stage, "replace_failed")
        existed = path in self.files
        if existed and stage["publish"] == "create_new" and "ignore_create_new" not in self.defects:
            self.fail_stage(stage, "already_exists")
        self.links.pop(path, None)
        self.files[path] = self.temporaries.pop(stage["temporary"])
        stage["state"] = "committed"
        durability = stage["durability"]
        if durability == "durable" and self.fault("sync_directory"):
            if "claim_durable" not in self.defects:
                durability = "visible"
        return {"published": "replaced" if existed else "created",
                "bytes": len(self.files[path]), "durability": durability}

    def discard(self, step):
        stage = self.names[step["stage"]]
        if stage["state"] not in ("writing", "prepared"):
            raise Refused("stage_closed")
        stage["state"] = "discarded"
        return self.with_residue({"discarded": True}, self.remove_temporary(stage["temporary"]))

    # -- workspace

    def workspace(self, step):
        self.names[step["as"]] = {"folder": self.new_temporary("/tmp"), "leaves": {}}
        return "ok"

    def tool_output(self, step):
        """A child process writes a file inside the workspace."""
        self.names[step["workspace"]]["leaves"][step["leaf"]] = content(step["data"])
        return "ok"

    def workspace_read(self, step):
        leaf = step["leaf"]
        if leaf in ("", ".", "..") or "/" in leaf or "\\" in leaf:
            raise Refused("invalid_leaf")
        leaves = self.names[step["workspace"]]["leaves"]
        if leaf not in leaves:
            raise Refused("not_found")
        if len(leaves[leaf]) > number(step["limit"]):
            raise Refused("too_large", size=len(leaves[leaf]))
        return {"bytes": show(leaves[leaf])}

    def workspace_close(self, step):
        space = self.names.pop(step["workspace"])
        return self.with_residue({"closed": True}, self.remove_temporary(space["folder"]))

    # -- the outside world

    def external_write(self, step):
        self.files[step["path"]] = content(step["data"])
        return "ok"

    def request_stop(self, _step):
        self.stop = True
        return "ok"

    OPERATIONS = (
        "decode_path", "describe_path", "restore_path", "open", "read", "lease", "share",
        "release", "view", "use", "stage", "write", "prepare", "commit", "discard",
        "workspace", "tool_output", "workspace_read", "workspace_close",
        "external_write", "request_stop")


def run(case, defects=()):
    """Execute a case. Returns the outcome and the trace used by the audit."""
    model = Model(case, defects)
    results, snapshots = [], []
    for step in case["steps"]:
        if step["op"] not in Model.OPERATIONS:
            raise ValueError(f"unknown operation {step['op']}")
        try:
            results.append(getattr(model, step["op"])(step))
        except Refused as refused:
            results.append(refused.result)
        snapshots.append((dict(model.files), dict(model.links)))
    outcome = {
        "results": results,
        "files": {path: show(data) for path, data in sorted(model.files.items())},
        "temporaries": sorted(model.temporaries),
        "opened": model.opened,
        "live_blocks": sum(1 for block in model.blocks if block.owners > 0),
    }
    return outcome, snapshots


# ---------------------------------------------------------------------------
# Audit: contract rules checked from the fixture and the trace only
# ---------------------------------------------------------------------------

def follow(path, links):
    for _ in range(16):
        hit = next((l for l in links if path == l or path.startswith(l + "/")), None)
        if hit is None:
            return path
        path = posixpath.normpath(
            posixpath.join(posixpath.dirname(hit), links[hit]) + path[len(hit):])
    return path


def locate(target, links):
    base = target.get("base", target.get("root", "/"))
    return follow(posixpath.normpath(posixpath.join(base, target["path"])), links)


def audit(case, outcome, snapshots):
    """Return (code, message) for every contract rule the run breaks."""
    found = []

    def report(code, message):
        found.append((code, message))

    world = case.get("world", {})
    host = case.get("host", "posix")
    links = {p: s["link"] for p, s in world.get("files", {}).items()
             if isinstance(s, dict) and "link" in s}
    kinds = {p: s["kind"] for p, s in world.get("files", {}).items() if is_special(s)}
    expected_files = {p: content(s) for p, s in world.get("files", {}).items()
                      if p not in links and p not in kinds}
    artifacts = world.get("artifacts", {})
    fault_points = {f["at"] for f in case.get("faults", [])}
    stages, handles, leases, views = {}, {}, {}, {}
    spaces = set()
    residue = []
    allowed_opens = []
    stopped = False

    for index, step in enumerate(case["steps"]):
        op, result = step["op"], outcome["results"][index]
        failed = isinstance(result, dict) and "error" in result
        if isinstance(result, dict):
            residue += result.get("residue", [])

        if op == "decode_path" and not failed:
            raw = bytes.fromhex(step["hex"]) if "hex" in step else step["text"].encode("utf-8")
            start, length = step.get("slice", (0, len(raw)))
            units = bytes.fromhex(result["units"])
            back = units if host == "posix" else units.decode("utf-16-le").encode("utf-8")
            if b"\0" in back:
                report("nul_accepted", "a path with an embedded NUL was accepted")
            elif back != raw[start:start + length]:
                report("slice_overrun", "the path contains bytes outside the given slice")
        elif op == "describe_path" and result["exact"]:
            if result["label"].encode("utf-8" if host == "posix" else "utf-16-le") \
                    != bytes.fromhex(step["units"]):
                report("false_exact_label", "a lossy label is marked exact")
        elif op == "open":
            source = step["source"]
            if isinstance(source, str):
                allowed_opens.append(source)
                size = number(artifacts[source]["size"]) if source in artifacts else None
                pages = {number(k): bytes.fromhex(v) * PAGE
                         for k, v in artifacts.get(source, {}).get("pages", {}).items()}
                byte_at = (lambda i, p=pages: p[i - i % PAGE][i % PAGE]
                           if i - i % PAGE in p else None)
            else:
                path = locate(source, links)
                allowed_opens.append("file:" + path)
                data = expected_files.get(path)
                size = None if data is None else len(data)
                byte_at = (lambda i, d=data: d[i])
                if not failed and "root" in source and not path.startswith(source["root"] + "/"):
                    report("authority_escaped", f"{path} is outside the approved root")
                if not failed and path in kinds:
                    report("special_file_opened", f"{path} is a {kinds[path]}")
                    size = 0
                if not failed and "change_during_read" in fault_points:
                    report("torn_read", "a source that changed while it was read was accepted")
            if not failed:
                if size is not None and size > number(step["limit"]):
                    report("limit_ignored", f"{size} bytes accepted over the caller's limit")
                handles[step["as"]] = (size, byte_at)
        elif op == "read" and not failed:
            size, byte_at = handles[step["from"]]
            offset, length = number(step["offset"]), number(step["length"])
            if offset + length > size:
                report("range_unchecked", "a range past the end did not fail")
                continue
            cursor = offset
            for part in result["segments"]:
                if number(part["offset"]) != cursor:
                    report("range_unchecked", "segments do not cover the range in order")
                truth = [byte_at(i) for i in range(cursor, cursor + part["length"])]
                if "hole" in part:
                    if any(b is not None for b in truth):
                        report("bytes_withheld", "available bytes reported as a hole")
                elif any(b is None for b in truth):
                    report("hole_filled", f"bytes invented at {hex(cursor)}")
                elif show(bytes(truth)) != part["bytes"]:
                    report("wrong_bytes", f"wrong bytes at {hex(cursor)}")
                cursor += part["length"]
            if cursor != offset + length:
                report("range_unchecked", "segments do not cover the whole range")
        elif op == "lease" and not failed:
            size, byte_at = handles[step["from"]]
            leases[step["as"]] = {"count": 1, "data": [byte_at(i) for i in range(size)]}
        elif op == "share":
            leases[step["from"]]["count"] += 1
            leases[step["as"]] = leases[step["from"]]
        elif op == "release":
            leases.pop(step["lease"])["count"] -= 1
        elif op == "view":
            views[step["as"]] = (leases[step["lease"]], number(step["offset"]), number(step["length"]))
        elif op == "use":
            block, offset, length = views[step["view"]]
            if block["count"] == 0:
                if not failed:
                    report("expired_view_used", "a view was read after its last lease expired")
            elif failed or result["bytes"] != show(bytes(block["data"][offset:offset + length])):
                report("lease_not_stable", "a live lease lost or changed its bytes")
        elif op == "external_write":
            expected_files[step["path"]] = content(step["data"])
        elif op == "request_stop":
            stopped = True
        elif op == "stage" and not failed:
            stages[step["as"]] = {"path": locate(step["destination"], links), "data": b"",
                                  "publish": step["publish"], "bad": False, "open": True}
        elif op == "write":
            stage = stages[step["to"]]
            if failed:
                stage["bad"] = True
            else:
                stage["data"] += content(step["data"])
        elif op == "prepare" and failed:
            stages[step["stage"]]["bad"] = True
        elif op == "commit":
            stage = stages[step["stage"]]
            if not failed:
                if stage["bad"]:
                    report("failed_stage_published", "a stage was published after it had failed")
                if stopped:
                    report("cancelled_stage_published", "a cancelled stage was published")
                if stage["publish"] == "create_new" and stage["path"] in expected_files:
                    report("competitor_overwritten", f"{stage['path']} already existed")
                if "sync_directory" in fault_points and result["durability"] == "durable":
                    report("false_durability", "durable was claimed after the folder sync failed")
                expected_files[stage["path"]] = stage["data"]
            stage["open"] = False
        elif op == "discard":
            stages[step["stage"]]["open"] = False
        elif op == "workspace":
            spaces.add(step["as"])
        elif op == "workspace_close":
            spaces.discard(step["workspace"])
        if op in ("write", "prepare") and failed:
            stages[step["to" if op == "write" else "stage"]]["open"] = False

        files, live_links = snapshots[index]
        if live_links != links:
            report("link_replaced", "a symbolic link was replaced instead of followed")
        elif {p: d for p, d in files.items() if p not in kinds} != expected_files:
            report("destination_damaged", f"files are wrong after step {index} ({op})")
            expected_files = {p: d for p, d in files.items() if p not in kinds}

    for name in outcome["opened"]:
        if name not in allowed_opens:
            report("unrequested_source", f"{name} was opened but never requested")
    owned = len(spaces) + sum(1 for stage in stages.values() if stage["open"])
    leaked = [name for name in outcome["temporaries"] if name not in residue]
    if len(leaked) > owned:
        report("temporary_leaked", f"unreported temporary objects: {leaked}")
    return found


# ---------------------------------------------------------------------------
# Comparison and document checks
# ---------------------------------------------------------------------------

def differences(expected, actual, where):
    if isinstance(expected, dict) and isinstance(actual, dict):
        out = []
        for key in sorted(set(expected) | set(actual)):
            if key not in expected or key not in actual:
                side = "missing" if key not in actual else "undeclared"
                out.append(f"{where}.{key}: {side}")
            else:
                out += differences(expected[key], actual[key], f"{where}.{key}")
        return out
    if isinstance(expected, list) and isinstance(actual, list):
        if len(expected) != len(actual):
            return [f"{where}: expected {len(expected)} items, computed {len(actual)}"]
        return [d for i, pair in enumerate(zip(expected, actual))
                for d in differences(*pair, f"{where}[{i}]")]
    if type(expected) is not type(actual) or expected != actual:
        return [f"{where}: expected {expected!r}, computed {actual!r}"]
    return []


class Sources:
    """Read-only access to cited repository files."""

    def __init__(self, root, strict):
        self.root = root
        self.strict = strict
        self.cache = {}

    def lines(self, relative):
        if relative not in self.cache:
            path = self.root / relative
            inside = path.resolve().is_relative_to(self.root.resolve())
            self.cache[relative] = (
                path.read_text(encoding="utf-8-sig", errors="replace").split("\n")
                if inside and path.is_file() else None)
        return self.cache[relative]

    def cite(self, where, relative, symbol, line=None):
        lines = self.lines(relative)
        if lines is None:
            return [f"{where}: source path does not exist: {relative}"]
        if self.strict and symbol and not any(symbol in text for text in lines):
            return [f"{where}: symbol {symbol!r} not found in {relative}"]
        if line is not None and not (0 < line <= len(lines) and symbol in lines[line - 1]):
            return [f"{where}: {symbol!r} is not on line {line} of {relative}"]
        return []

    def has_test(self, name):
        suite, _, test = name.partition(".")
        pattern = re.compile(rf"TEST(?:_F|_P)?\(\s*{re.escape(suite)}\s*,\s*{re.escape(test)}\s*\)")
        if "tests" not in self.cache:
            self.cache["tests"] = [p.read_text(encoding="utf-8", errors="replace")
                                   for p in sorted((self.root / "tests").rglob("*.cpp"))]
        return any(pattern.search(text) for text in self.cache["tests"])


def check_cases(document):
    errors = []
    names = [case.get("name") for case in document["cases"]]
    if document.get("schema_version") != 1:
        errors.append("cases.json: schema_version must be 1")
    if not re.fullmatch(r"[0-9a-f]{40}", document.get("baseline", "")):
        errors.append("cases.json: baseline must be a full commit SHA")
    errors += [f"cases.json: duplicate case {n}" for n in sorted(set(names)) if names.count(n) > 1]
    errors += [f"cases.json: required case missing: {n}" for n in REQUIRED_CASES if n not in names]
    seen = {case.get("walkthrough") for case in document["cases"]}
    errors += [f"cases.json: walkthrough missing: {w}" for w in WALKTHROUGHS if w not in seen]
    for case in document["cases"]:
        name = case["name"]
        if "expect" not in case or not case.get("proves"):
            errors.append(f"{name}: needs both proves and expect")
            continue
        if case.get("walkthrough"):
            errors += differences(WALKTHROUGHS[case["walkthrough"]], case.get("context"),
                                  f"{name}.context")
        try:
            outcome, snapshots = run(case)
            broken = audit(case, outcome, snapshots)
        except (KeyError, ValueError, TypeError, IndexError, AttributeError) as error:
            errors.append(f"{name}: malformed case: {type(error).__name__}: {error}")
            continue
        errors += differences(case["expect"], outcome, f"{name}.expect")
        errors += [f"{name}: {code}: {message}" for code, message in broken]
    return errors


def check_citations(document, sources):
    errors = []
    for case in document["cases"]:
        if not case.get("evidence"):
            errors.append(f"{case['name']}: no evidence")
        for item in case.get("evidence", []):
            if "test" in item:
                if not sources.has_test(item["test"]):
                    errors.append(f"{case['name']}: test not found: {item['test']}")
            else:
                errors += sources.cite(case["name"], item["path"], item["symbol"])
    return errors


def read_inventory(text):
    rows = [line.split("\t") for line in text.rstrip("\n").split("\n")]
    return rows[0], [dict(zip(rows[0], row)) for row in rows[1:]], [len(r) for r in rows]


def check_inventory(text, sources, strict):
    header, rows, widths = read_inventory(text)
    if tuple(header) != INVENTORY_COLUMNS or set(widths) != {len(INVENTORY_COLUMNS)}:
        return ["inventory.tsv: wrong columns or a row with a different width"]
    errors, seen = [], set()
    for row in rows:
        where = f"inventory.tsv {row['id']}"
        if row["id"] in seen:
            errors.append(f"{where}: duplicate id")
        seen.add(row["id"])
        errors += [f"{where}: {column} is empty" for column, value in row.items() if not value.strip()]
        if row["evidence"] not in EVIDENCE_LABELS:
            errors.append(f"{where}: unknown evidence label {row['evidence']}")
        if row["evidence"] == "tested" and not OBSERVATION.search(row["finding"]):
            errors.append(f"{where}: tested finding does not name an observation")
        errors += sources.cite(where, row["source_path"], row["symbol"],
                               int(row["line"]) if strict else None)
        for name in re.findall(r"\b[A-Z]\w+\.[A-Z]\w+", row["test_evidence"]):
            if not sources.has_test(name):
                errors.append(f"{where}: test not found: {name}")
    if strict:
        stems = {Path(row["source_path"]).stem for row in rows}
        for top in ("apps", "frontends", "libs"):
            for path in sorted((sources.root / top).rglob("*.[ch]pp")):
                if path.stem not in stems and DIRECT_IO.search(
                        path.read_text(encoding="utf-8", errors="replace")):
                    errors.append("inventory.tsv: no row for direct file I/O in "
                                  + path.relative_to(sources.root).as_posix())
    return errors


def anchors(lines):
    out = set()
    for line in lines:
        if line.startswith("#"):
            title = re.sub(r"[^\w\- ]", "", line.lstrip("#").strip().lower())
            out.add(title.replace(" ", "-"))
    return out


def check_markdown(name, text, folder, sources, strict):
    """Relative links resolve. A link titled `symbol` points at that symbol."""
    errors = []
    prose = re.sub(r"```.*?```", "", text, flags=re.S)
    for title, target in LINK.findall(prose):
        where = f"{name}: link [{title}]"
        if re.match(r"[a-z]+:", target):
            continue
        file_part, _, fragment = target.partition("#")
        relative = posixpath.normpath(posixpath.join(folder, file_part)) if file_part \
            else posixpath.join(folder, name)
        lines = text.split("\n") if not file_part else sources.lines(relative)
        if lines is None:
            errors.append(f"{where}: target does not exist: {target}")
            continue
        line = re.fullmatch(r"L(\d+)", fragment)
        if line:
            symbol = title.strip("`") if title.startswith("`") else ""
            errors += sources.cite(where, relative, symbol, int(line[1]) if strict else None)
        elif fragment and fragment not in anchors(lines):
            errors.append(f"{where}: no heading #{fragment}")
    return errors


def check_error_codes(contract):
    """Every error the model returns is declared in the contract."""
    block = re.search(r"enum class StorageErrc[^{]*{(.*?)};", contract, re.S)
    declared = set(re.findall(r"\w+", re.sub(r"//.*", "", block[1]))) if block else set()
    used = set(re.findall(r'(?:Refused|fail_stage)\((?:stage, )?"(\w+)"',
                          Path(__file__).read_text(encoding="utf-8")))
    used.discard("view_expired")  # undefined behavior in C++, observable only in the model
    return [f"contract.md: StorageErrc does not declare {c}" for c in sorted(used - declared)]


def check_observations(texts):
    defined = set(re.findall(r"^\| (OBS-\d\d) \|", texts["handoff.md"], re.M))
    used = {o for text in texts.values() for o in OBSERVATION.findall(text)}
    return [f"observation {o} is cited but not recorded in handoff.md" for o in sorted(used - defined)]


def check_all(document, texts, sources, strict):
    folder = "docs/architecture/file-services"
    errors = check_cases(document) + check_citations(document, sources)
    errors += check_inventory(texts["inventory.tsv"], sources, strict)
    for name in ("contract.md", "handoff.md"):
        errors += check_markdown(name, texts[name], folder, sources, strict)
    return errors + check_error_codes(texts["contract.md"]) + check_observations(texts)


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------

# Forbidden behavior, the case that exposes it, and the rule that must catch it.
DEFECTS = (
    ("delete_before_replace", "replace-failure", "destination_damaged"),
    ("use_expired_view", "view-after-last-lease", "expired_view_used"),
    ("publish_after_failure", "write-error-keeps-original", "failed_stage_published"),
    ("ignore_create_new", "competing-destination", "competitor_overwritten"),
    ("ignore_stop", "cancel-before-commit", "cancelled_stage_published"),
    ("claim_durable", "durability-unconfirmed", "false_durability"),
    ("leak_temporary", "flush-failure", "temporary_leaked"),
    ("replace_link", "symlink-destination", "link_replaced"),
    ("zero_fill_hole", "walkthrough-windows-on-linux", "hole_filled"),
    ("host_fill_hole", "walkthrough-windows-on-linux", "hole_filled"),
    ("host_fill_hole", "walkthrough-windows-on-linux", "unrequested_source"),
    ("zero_fill_hole", "walkthrough-elf-on-windows", "hole_filled"),
    ("host_fill_hole", "walkthrough-elf-on-windows", "unrequested_source"),
    ("clip_range", "out-of-range-read", "range_unchecked"),
    ("ignore_limit", "one-reader-two-policies", "limit_ignored"),
    ("open_special", "directory-and-fifo", "special_file_opened"),
    ("skip_revision_check", "source-changes-during-read", "torn_read"),
    ("ignore_root", "symlink-escapes-root", "authority_escaped"),
    ("ignore_slice", "sliced-input-string", "slice_overrun"),
    ("accept_nul", "path-with-embedded-nul", "nul_accepted"),
    ("lossy_label", "undecodable-posix-name", "false_exact_label"),
)


def leaves(value, path=()):
    if isinstance(value, dict) and value:
        for key in value:
            yield from leaves(value[key], path + (key,))
    elif isinstance(value, list) and value:
        for index, item in enumerate(value):
            yield from leaves(item, path + (index,))
    else:
        yield path


def corrupt(value):
    if isinstance(value, bool):
        return not value
    if isinstance(value, int):
        return value + 1
    if isinstance(value, str):
        return value + "!"
    return ["corrupted"]


def label(path):
    return "".join(f"[{p}]" if isinstance(p, int) else f".{p}" for p in path)


def self_test(document, texts, sources):
    problems, checks = [], 0
    by_name = {case["name"]: case for case in document["cases"]}

    def require(condition, message):
        nonlocal checks
        checks += 1
        if not condition:
            problems.append(message)

    # 1. Every declared value of every case matters.
    for case in document["cases"]:
        for path in leaves(case["expect"]):
            broken = copy.deepcopy(case)
            holder = broken["expect"]
            for part in path[:-1]:
                holder = holder[part]
            holder[path[-1]] = corrupt(holder[path[-1]])
            outcome, _ = run(broken)
            errors = differences(broken["expect"], outcome, "expect")
            spot = "expect" + label(path)
            require(len(errors) == 1 and errors[0].startswith(spot + ":"),
                    f"{case['name']}: corrupted {spot} gave {errors}")

    # 2. Forbidden behavior is caught by a rule even when the fixture agrees
    #    with the wrong outcome.
    used = set()
    for defect, name, code in DEFECTS:
        used.add(defect)
        case = copy.deepcopy(by_name[name])
        outcome, snapshots = run(case, (defect,))
        require(differences(case["expect"], outcome, "expect"),
                f"{defect}: the declared outcome of {name} did not notice it")
        case["expect"] = outcome
        require(code in [c for c, _ in audit(case, outcome, snapshots)],
                f"{defect}: {name} was not rejected as {code}")
    known = set(re.findall(r'"(\w+)" (?:not )?in self\.defects', Path(__file__).read_text("utf-8")))
    require(used == known, f"defects without a test: {sorted(known ^ used)}")

    # 3. Fixture and citation errors.
    def rejected(change, reason):
        doc, text = copy.deepcopy(document), dict(texts)
        change(doc, text)
        errors = check_all(doc, text, sources, False)
        require(errors and all(reason in e for e in errors), f"wanted {reason!r}, got {errors[:3]}")

    def set_evidence(key, value):
        def change(doc, _text):
            next(i for i in doc["cases"][0]["evidence"] if "path" in i)[key] = value
        return change

    rejected(set_evidence("path", "libs/storage/no_such_file.cpp"), "source path does not exist")
    was_strict, sources.strict = sources.strict, True
    rejected(set_evidence("symbol", "no_such_symbol"), "not found in")
    sources.strict = was_strict
    rejected(lambda d, t: d["cases"].append(copy.deepcopy(d["cases"][0])), "duplicate case")
    rejected(lambda d, t: d["cases"].remove(
        next(c for c in d["cases"] if c["name"] == "flush-failure")), "required case missing")
    rejected(lambda d, t: next(c for c in d["cases"] if c.get("walkthrough"))["context"].update(pid=1),
             ".context.pid")
    rejected(lambda d, t: t.update({"inventory.tsv": t["inventory.tsv"].replace(
        "libs/projects/src/project_io.cpp", "libs/projects/src/gone.cpp", 1)}),
        "source path does not exist")
    rejected(lambda d, t: t.update({"contract.md": t["contract.md"] + "\n[x](missing.md)\n"}),
             "target does not exist")
    rejected(lambda d, t: t.update({"contract.md": t["contract.md"] + "\nOBS-99\n"}),
             "OBS-99 is cited but not recorded")
    rejected(lambda d, t: t.update({"contract.md": t["contract.md"].replace(
        " embedded_nul,", "", 1)}), "does not declare embedded_nul")
    return problems, checks


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--at-baseline", action="store_true",
                        help="also check line numbers and inventory coverage")
    parser.add_argument("--root", type=Path, default=None,
                        help="repository root, for running a copy of this folder")
    options = parser.parse_args()
    root = options.root or HERE.parents[2]

    document = json.loads((HERE / "cases.json").read_text(encoding="utf-8"))
    texts = {name: (HERE / name).read_text(encoding="utf-8")
             for name in ("inventory.tsv", "contract.md", "handoff.md")}
    sources = Sources(root, options.at_baseline)
    errors = check_all(document, texts, sources, options.at_baseline)
    rows = len(read_inventory(texts["inventory.tsv"])[1])
    if not errors:
        print(f"OK: {len(document['cases'])} cases computed and matched, {rows} inventory rows, "
              f"citations found{', exact lines' if options.at_baseline else ''}")
    if options.self_test and not errors:
        problems, checks = self_test(document, texts, sources)
        errors += [f"self-test: {p}" for p in problems]
        if not problems:
            print(f"OK: self-test made {checks} deliberate breaks, all rejected for the expected reason")
    for error in errors:
        print(f"FAIL: {error}", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
