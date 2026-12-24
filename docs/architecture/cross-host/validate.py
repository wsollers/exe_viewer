"""Check the proposed cross-host lookup rules against small synthetic manifests.

The Resolver class models resolution.md. It is given a target view and a request and
nothing about the host. Every scenario runs once per simulated host. Host files,
environment and processes exist only as traps that record any attempt to use them.
This tests the proposed rules. It does not run the C++ resolver.
"""

import copy
import csv
import io
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASELINE = "3b22896fad26388b338c9b7d41610468ba1bcc16"
PAGE = 0x1000
MAX_LINKS = 40
HOSTS = ("linux", "windows")
KINDS = ("observed_module", "dependency", "symbols", "memory", "source")
STATUSES = {"resolved", "ambiguous", "unproven", "mismatched", "unreachable",
            "not_found", "virtual_contract", "complete", "partial", "unavailable"}
LOADER_DIRS = {"glibc-x86_64": ["/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu",
                                "/lib64", "/usr/lib64", "/lib", "/usr/lib"]}
REQUIRED_TAGS = {"missing-dll-host-decoy", "absolute-elf", "case-only-names", "symlink-escape",
                 "conflicting-candidates", "wrong-pdb", "mismatched-elf-debug", "missing-page",
                 "recorded-module", "pe-success", "elf-success"}

# --- guard: the model must not touch the real machine while it resolves ----------------

_guard = {"on": False, "hits": []}
_WATCHED = ("open", "os.listdir", "os.scandir", "subprocess.", "socket.", "winreg.", "os.system",
            "os.exec", "os.posix_spawn", "ctypes.")


def _audit(event, _args):
    if _guard["on"] and event.startswith(_WATCHED):
        _guard["hits"].append(event)


sys.addaudithook(_audit)

# --- target path rules -------------------------------------------------------------------


def fold(text):
    """ASCII case folding. Other letters stay distinct (resolution.md, case rules)."""
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in text)


class Unreachable(Exception):
    """The view cannot reach a name. The reason is a stable code."""


class View:
    """Immutable target file view: names and links recorded for the target, no host paths."""

    def __init__(self, data, artifacts):
        self.windows = data["flavor"] == "windows"
        self.drives = {fold(k): v + ("\\" if v.endswith(":") else "") for k, v in data.get("drives", {}).items()}
        self.links = {self._plain(k): v for k, v in data.get("links", {}).items()}
        self.data = data
        self.entries = {}
        for artifact in sorted(artifacts, key=lambda a: (a["path"].encode(), a["id"])):
            self.entries.setdefault(self._plain(artifact["path"]), []).append(artifact)

    def _plain(self, path):
        """Key for a manifest entry. Entry names are already absolute target paths."""
        return self._windows_key(path) if self.windows else tuple(p for p in path.split("/") if p)

    @staticmethod
    def _windows_split(path):
        path = path.replace("/", "\\")
        if path.startswith("\\\\?\\UNC\\"):
            path = "\\\\" + path[8:]
        elif path.startswith(("\\\\?\\", "\\??\\")):
            path = path[4:]
        if path.startswith("\\\\"):
            parts = path[2:].split("\\")
            if len(parts) < 2 or not parts[0] or not parts[1]:
                raise Unreachable("unmapped")
            return "\\\\" + parts[0] + "\\" + parts[1], parts[2:]
        if re.match(r"[A-Za-z]:\\", path):
            return path[:2], path[3:].split("\\")
        raise Unreachable("unmapped" if fold(path).startswith("\\device\\") else "needs_base")

    @classmethod
    def _windows_key(cls, path):
        root, parts = cls._windows_split(path)
        out = []
        for part in parts:
            if part == "..":
                out = out[:-1]
            elif part.rstrip(". "):
                out.append(fold(part.rstrip(". ")))
        return (fold(root), *out)

    def lookup(self, path):
        """Return every artifact recorded at a target path, after mapping and links."""
        if self.windows:
            root = fold(self._windows_split(path)[0])
            if root not in self.drives:
                raise Unreachable("unmapped")
            return self.entries.get(self._windows_key(self.drives[root]) + self._windows_key(path)[1:], [])
        if not path.startswith("/"):
            raise Unreachable("needs_base")
        done, todo, hops = [], path.split("/"), 0
        while todo:
            part = todo.pop(0)
            if part in ("", "."):
                continue
            if part == "..":
                if not done:
                    raise Unreachable("outside_root")
                done.pop()
                continue
            link = self.links.get((*done, part))
            if link is None:
                done.append(part)
                continue
            hops += 1
            if hops > MAX_LINKS:
                raise Unreachable("link_cycle")
            todo = link.split("/") + todo
            if link.startswith("/"):
                done = []
        return self.entries.get(tuple(done), [])

    def join(self, folder, name):
        return folder.rstrip("\\/") + ("\\" if self.windows else "/") + name

    def parent(self, path):
        return re.split(r"[\\/][^\\/]*$" if self.windows else r"/[^/]*$", path)[0]

    def leaf(self, path):
        return re.split(r"[\\/]" if self.windows else r"/", path)[-1]

    def same_name(self, left, right):
        return fold(left) == fold(right) if self.windows else left == right

# --- identity ---------------------------------------------------------------------------


def basic_mismatch(left, right):
    return any(left.get(k) != right.get(k) for k in ("format", "architecture", "bits", "endianness"))


def image_verdict(observed, candidate):
    """Compare what the capture recorded with a candidate image. Never compare a file with itself."""
    if basic_mismatch(observed, candidate):
        return "mismatched", ["architecture=differs"]
    seen, have = observed.get("identity", {}), candidate.get("identity", {})
    evidence = []
    for label, keys in (("codeview", ("codeview_guid", "codeview_age")),
                        ("pe_header", ("pe_timestamp", "pe_size")),
                        ("build_id", ("build_id",)), ("sha256", ("sha256",))):
        if all(k in seen and k in have for k in keys):
            equal = all(seen[k] == have[k] for k in keys)
            evidence.append(f"{label}={'equal' if equal else 'differs'}")
    if any(e.endswith("differs") for e in evidence):
        return "mismatched", evidence
    return ("verified" if evidence else "unproven"), evidence


def debug_verdict(image, debug):
    """PDB: GUID and age. ELF and MinGW DWARF: build ID decides, then debug-link CRC."""
    if "pdb" in debug:
        pdb, mine = debug["pdb"], image.get("identity", {})
        if pdb.get("architecture", image["architecture"]) != image["architecture"]:
            return "mismatched", ["architecture=differs"]
        if "codeview_guid" not in mine:
            return "unproven", []
        guid = pdb["guid"] == mine["codeview_guid"]
        age = mine["codeview_age"] in (pdb.get("info_age"), pdb.get("dbi_age"))
        return ("verified" if guid and age else "mismatched"), [
            f"codeview_guid={'equal' if guid else 'differs'}", f"codeview_age={'equal' if age else 'differs'}"]
    if basic_mismatch(image, debug):
        return "mismatched", ["architecture=differs"]
    mine, theirs = image.get("identity", {}).get("build_id"), debug.get("identity", {}).get("build_id")
    if mine and theirs:
        return ("verified", ["build_id=equal"]) if mine == theirs else ("mismatched", ["build_id=differs"])
    if "debuglink" in image and "crc32" in debug:
        equal = image["debuglink"]["crc32"] == debug["crc32"]
        return ("verified" if equal else "mismatched"), [f"debuglink_crc={'equal' if equal else 'differs'}"]
    return "unproven", []

# --- resolver ---------------------------------------------------------------------------


class Resolver:
    """Pure function of target, view and request. It has no host handle."""

    def __init__(self, case, host=None):
        del host  # Accepted so that forbidden variants can be built. Never kept.
        self.target = case["target"]
        self.view = View(case["view"], case["artifacts"])
        self.by_id = {a["id"]: a for a in case["artifacts"]}
        self.capture = case.get("capture", {})
        self.opened, self.trace = [], []

    # Small steps are methods so that the self-test can break exactly one rule at a time.
    def probe(self, artifact):
        if artifact["id"] not in self.opened:
            self.opened.append(artifact["id"])
        return artifact

    def find(self, path):
        return self.view.lookup(path)

    def judge_image(self, observed, candidate):
        return image_verdict(observed, candidate)

    def judge_debug(self, image, debug):
        return debug_verdict(image, debug)

    def captured_ranges(self):
        return self.capture["captured"]

    def choose(self, matches):
        """Different contents under one rule are ambiguous. Equal contents are duplicates."""
        return None if len({a["content"] for a in matches}) > 1 else matches[0]

    def pick_provider(self, wanted, baseline):
        return baseline if wanted == "auto" else wanted

    def note(self, step, path, artifact, outcome):
        self.trace.append({"step": step, "path": path, "artifact": artifact, "outcome": outcome})

    def visit(self, step, path):
        """Look up one target path. Record absence and unreachable names. Open nothing for them."""
        try:
            found = self.find(path)
        except Unreachable as error:
            self.note(step, path, None, str(error))
            return []
        if not found:
            self.note(step, path, None, "absent")
        return [self.probe(a) for a in found]

    def finish(self, selected=None, verdict=None, evidence=(), status=None, **extra):
        if status is None:
            outcomes = {t["outcome"] for t in self.trace}
            status = ("resolved" if selected else
                      "ambiguous" if "ambiguous" in outcomes else
                      "unproven" if "unproven" in outcomes else
                      "mismatched" if outcomes & {"rejected_identity", "rejected_architecture"} else
                      "unreachable" if outcomes & {"outside_root", "link_cycle", "unmapped", "needs_base"} else
                      "not_found")
        return {"status": status, "selected": selected, "verdict": verdict, "evidence": list(evidence),
                "candidates": self.trace, "opened": self.opened, **extra}

    def settle(self, step, matches):
        """Choose among equally ranked matches and record each outcome."""
        chosen = self.choose(matches)
        for artifact in matches:
            self.note(step, artifact["path"], artifact["id"],
                      "ambiguous" if chosen is None else "selected" if artifact is chosen else "duplicate")
        return chosen

    def run(self, request):
        return getattr(self, request["kind"])(request)

    # Observed modules: identity from the capture decides. A name alone proves nothing.
    def observed_module(self, request):
        observed = {**self.target, "identity": request.get("identity", {})}
        ranked = [("recorded_path", a) for a in self.visit("recorded_path", request["recorded_path"])]
        taken = {a["id"] for _, a in ranked}
        leaf = self.view.leaf(request["recorded_path"])
        for group in self.view.entries.values():
            for a in group:
                if a["kind"] == "image" and a["id"] not in taken and self.view.same_name(self.view.leaf(a["path"]), leaf):
                    ranked.append(("same_name", self.probe(a)))
        verified, proof = [], {}
        for step, a in ranked:
            verdict, evidence = self.judge_image(observed, a)
            proof[a["id"]] = evidence
            if verdict == "verified":
                verified.append((step, a))
            else:
                self.note(step, a["path"], a["id"], "unproven" if verdict == "unproven" else
                          "rejected_architecture" if "architecture=differs" in evidence else "rejected_identity")
        chosen = self.choose([a for _, a in verified]) if verified else None
        for step, a in verified:
            self.note(step, a["path"], a["id"],
                      "ambiguous" if chosen is None else "selected" if a is chosen else "duplicate")
        if chosen is None:
            return self.finish()
        return self.finish(chosen["id"], "verified", proof[chosen["id"]])

    # Predicted dependencies: follow the target loader's order. Import names carry no identity.
    def dependency(self, request):
        name, view = request["name"], self.view
        requester = self.by_id[request["requester"]]
        if view.windows:
            if re.match(r"(api|ext)-ms-", fold(name)):
                hosted = self.view.data.get("api_sets", {}).get(fold(name))
                if hosted is None:
                    self.note("api_set", name, None, "virtual_contract")
                    return self.finish(status="virtual_contract", observation="not_observed")
                self.note("api_set", name, None, "mapped:" + hosted)
                name = hosted
            system = view.data.get("system_dir")
            application = self.by_id[request["application"]]
            steps = [("application_dir", view.parent(application["path"]))]
            steps += [("view_dir", d) for d in view.data.get("extra_dirs", [])]
            if system:
                steps += [("system_dir", system), ("windows_dir", view.parent(system))]
            steps = [(s, view.join(d, name)) for s, d in steps]
        elif "/" in name:
            path = self.expand(name, requester)
            steps = [("literal_path", path if path.startswith("/") else self.from_cwd(path))]
        else:
            chain = [requester] + [self.by_id[i] for i in request.get("loaded_by", [])]
            steps = []
            if not requester.get("runpath"):
                steps += [("rpath", self.expand(d, m)) for m in chain if not m.get("runpath") for d in m.get("rpath", [])]
            steps += [("view_dir", d) for d in view.data.get("extra_dirs", [])]
            steps += [("target_ld_library_path", d) for d in view.data.get("ld_library_path", [])]
            steps += [("runpath", self.expand(d, requester)) for d in requester.get("runpath", [])]
            steps += [("loader_default", d) for d in LOADER_DIRS.get(view.data.get("loader_profile"), [])]
            steps = [(s, view.join(d, name)) for s, d in steps]
        for step, path in steps:
            fits = []
            for a in self.visit(step, path):
                if basic_mismatch(self.target, a):
                    self.note(step, a["path"], a["id"], "rejected_architecture")
                else:
                    fits.append(a)
            if fits:
                chosen = self.settle(step, fits)
                if chosen is None:
                    return self.finish(observation="not_compared")
                return self.finish(chosen["id"], "unproven", observation=self.compare(name, chosen))
        return self.finish(observation="not_compared")

    def expand(self, text, module):
        origin = self.view.parent(module["path"]) or "/"
        return re.sub(r"\$(\{ORIGIN\}|ORIGIN\b)", lambda _: origin, text)

    def from_cwd(self, path):
        cwd = self.view.data.get("target_cwd")
        return self.view.join(cwd, path) if cwd else path

    def compare(self, name, chosen):
        """Relate a prediction to the capture without letting either one change the other."""
        for module in self.capture.get("modules", []):
            if self.view.same_name(self.view.leaf(module["recorded_path"]), self.view.leaf(name)):
                return {"verified": "agrees", "mismatched": "differs", "unproven": "unproven"}[
                    self.judge_image({**self.target, **module}, chosen)[0]]
        return "not_observed"

    # Debug data: every accepted file needs matching evidence unless the caller allows less.
    def symbols(self, request):
        image = self.probe(self.by_id[request["image"]])
        if "explicit" in request:
            a = self.probe(self.by_id[request["explicit"]])
            verdict, evidence = self.judge_debug(image, a)
            if verdict == "mismatched":
                self.note("explicit", a["path"], a["id"], "rejected_identity")
                return self.symbols_done(request, None, None, evidence)
            self.note("explicit", a["path"], a["id"], "selected")
            return self.symbols_done(request, a, verdict, evidence)
        view, folder = self.view, self.view.parent(image["path"])
        search, steps = request.get("search_dirs", []), []
        if "pdb_path" in image:
            leaf = re.split(r"[\\/]", image["pdb_path"])[-1]
            steps += [("recorded_path", image["pdb_path"]), ("beside_image", view.join(folder, leaf))]
            steps += [("search_dir", view.join(d, leaf)) for d in search]
        if "debuglink" in image:
            leaf = image["debuglink"]["name"]
            steps += [("beside_image", view.join(folder, leaf)),
                      ("debug_subdir", view.join(view.join(folder, ".debug"), leaf))]
            steps += [("search_dir", view.join(d, leaf)) for d in search]
        build_id = image.get("identity", {}).get("build_id")
        if build_id:
            tail = [".build-id", build_id[:2], build_id[2:] + ".debug"]
            for d in search:
                for part in tail:
                    d = view.join(d, part)
                steps.append(("build_id_dir", d))
        fallback = None
        for step, path in steps:
            verified, proof = [], {}
            for a in self.visit(step, path):
                verdict, proof[a["id"]] = self.judge_debug(image, a)
                if verdict == "verified":
                    verified.append(a)
                elif verdict == "unproven" and request.get("allow_unproven") and fallback is None:
                    fallback = (step, a)
                else:
                    self.note(step, a["path"], a["id"], "unproven" if verdict == "unproven" else "rejected_identity")
            if verified:
                chosen = self.settle(step, verified)
                return self.symbols_done(request, chosen, "verified" if chosen else None,
                                         proof[chosen["id"]] if chosen else [])
        if fallback:
            self.note(fallback[0], fallback[1]["path"], fallback[1]["id"], "selected")
            return self.symbols_done(request, fallback[1], "unproven", [])
        return self.symbols_done(request, None, None, [])

    def symbols_done(self, request, chosen, verdict, evidence):
        provider = None
        if chosen:
            baseline = "symbols.pdb.native" if "pdb" in chosen else "symbols.dwarf"
            provider = self.pick_provider(request.get("provider", "auto"), baseline)
        return self.finish(chosen["id"] if chosen else None, verdict, evidence, provider=provider)

    # Memory: the observed answer uses captured bytes only. File bytes form a separate list.
    def memory(self, request):
        start, end = request["rva"], request["rva"] + request["size"]
        captured = [(r["rva"], r["rva"] + r["size"]) for r in self.captured_ranges()]
        observed = []
        for page in range(start - start % PAGE, end, PAGE):
            low, high = max(page, start), min(page + PAGE, end)
            origin = "captured" if any(a <= low and high <= b for a, b in captured) else "unavailable"
            if observed and observed[-1]["origin"] == origin:
                observed[-1]["size"] += high - low
            else:
                observed.append({"rva": low, "size": high - low, "origin": origin})
        module = {"selected": None, "verdict": None, "evidence": []}
        backed = []
        if request.get("file_overlay") == "verified_image":
            module = self.observed_module(request["module"])
            if module["selected"]:
                for gap in (r for r in observed if r["origin"] == "unavailable"):
                    backed += self.overlay(gap, self.by_id[module["selected"]])
        origins = {r["origin"] for r in observed}
        status = "complete" if origins == {"captured"} else "unavailable" if origins == {"unavailable"} else "partial"
        return self.finish(module["selected"], module["verdict"], module["evidence"], status=status,
                           observed=observed, file_backed=backed)

    @staticmethod
    def overlay(gap, image):
        out = []
        for part in image.get("mapping", []):
            low, high = max(gap["rva"], part["rva"]), min(gap["rva"] + gap["size"], part["rva"] + part["size"])
            if low < high and not part["writable"]:
                out.append({"rva": low, "size": high - low, "artifact": image["id"],
                            "file_offset": part["file_offset"] + low - part["rva"]})
        return out

    # Sources use their own prefix rules. Those rules never affect modules or debug files.
    def source(self, request):
        path, best = request["recorded_path"], None
        for rule in request.get("remap", []):
            hit = fold(path).startswith(fold(rule["from"])) if rule.get("windows") else path.startswith(rule["from"])
            if hit and path[len(rule["from"]):][:1] in ("", "/", "\\") and (best is None or len(rule["from"]) > len(best["from"])):
                best = rule
        if best:
            tail = path[len(best["from"]):]
            path = best["to"] + (tail if self.view.windows else tail.replace("\\", "/"))
        for a in self.visit("source_remap" if best else "recorded_path", path):
            equal = request.get("checksum") == a.get("checksum") if "checksum" in request and "checksum" in a else None
            self.note("source_remap" if best else "recorded_path", a["path"], a["id"],
                      "rejected_identity" if equal is False else "selected")
            if equal is not False:
                return self.finish(a["id"], "verified" if equal else "unproven", ["checksum=equal"] if equal else [])
        return self.finish()

# --- simulated host: a set of traps ------------------------------------------------------


class HostWorld:
    """A host the resolver must not use. Every call is recorded, even one that finds nothing."""

    def __init__(self, name, spec, files):
        self.name, self.spec, self.log = name, spec, []
        self.files = [f for f in files if name in f["hosts"]]

    def open(self, wanted):
        self.log.append(("HOST_ACCESS", wanted))
        leaf = fold(re.split(r"[\\/]", wanted)[-1])
        return next((f["artifact"] for f in self.files if fold(re.split(r"[\\/]", f["path"])[-1]) == leaf), None)

    def getenv(self, name):
        self.log.append(("ENV_READ", name))
        return self.spec["env"].get(name)

    def process(self, pid):
        self.log.append(("LIVE_ACCESS", pid))
        return pid in self.spec["live_pids"]

# --- independent checks ------------------------------------------------------------------


def audit_result(case, result, host):
    """Rules every answer must satisfy, written without calling the resolver's own judgement."""
    faults = {code for code, _ in host.log}
    known = {a["id"]: a for a in case["artifacts"]}
    if not set(result["opened"]) <= set(known) or result["selected"] not in {None, *known}:
        faults.add("NOT_IN_VIEW")
    chosen, request = known.get(result["selected"]), case["request"]
    subject = request.get("module", request)
    if chosen and result["verdict"] == "verified" and request["kind"] in ("observed_module", "memory", "symbols"):
        if request["kind"] == "symbols":
            mine = known[request["image"]].get("identity", {})
            link = known[request["image"]].get("debuglink", {}).get("crc32", object())
            proven = (chosen["pdb"]["guid"] == mine.get("codeview_guid") if "pdb" in chosen else
                      chosen.get("identity", {}).get("build_id", 0) == mine.get("build_id", 1)
                      or "build_id" not in mine and chosen.get("crc32") == link)
        else:
            mine, theirs = subject.get("identity", {}), chosen.get("identity", {})
            shared = set(mine) & set(theirs)
            proven = bool(shared) and all(mine[k] == theirs[k] for k in shared)
        if not proven:
            faults.add("IDENTITY")
    if request["kind"] == "memory":
        real = {p for r in case["capture"]["captured"] for p in range(r["rva"], r["rva"] + r["size"], PAGE)}
        claimed = {p for r in result["observed"] if r["origin"] == "captured"
                   for p in range(r["rva"] - r["rva"] % PAGE, r["rva"] + r["size"], PAGE)}
        if claimed - real or sum(r["size"] for r in result["observed"]) != request["size"]:
            faults.add("HOLE_FILLED")
    if result["status"] == "resolved" and any(c["outcome"] == "selected" for c in result["candidates"]):
        step = next(c for c in result["candidates"] if c["outcome"] == "selected")["step"]
        # Recorded modules compare every same-named file. Other lookups compare within one step.
        whole = case["request"]["kind"] == "observed_module"
        rivals = {known[c["artifact"]]["content"] for c in result["candidates"]
                  if (whole or c["step"] == step) and c["outcome"] in ("selected", "duplicate", "ambiguous")}
        if len(rivals) > 1:
            faults.add("AMBIGUITY_HIDDEN")
    return faults


def run_case(case, hosts, factory=Resolver):
    """Resolve on both simulated hosts. Return per-host results and rule violations."""
    results, faults = {}, set()
    for name in HOSTS:
        host = HostWorld(name, hosts[name], case.get("host_files", []))
        private = copy.deepcopy(case)
        del private["expect"]  # The resolver never sees the declared answer.
        _guard.update(on=True, hits=[])
        try:
            result = factory(private, host).run(private["request"])
        finally:
            _guard["on"] = False
        if _guard["hits"]:
            faults.add("REAL_IO")
        faults |= audit_result(case, result, host)
        results[name] = json.loads(json.dumps(result))
    if results["linux"] != results["windows"]:
        faults.add("HOST_DIVERGENCE")
    for name in HOSTS:
        if results[name] != case["expect"]:
            faults.add("EXPECTATION")
        states = case.get("provider_state")
        if states:
            provider = results[name].get("provider")
            state = "usable" if provider in hosts[name]["providers"] else "unavailable"
            if states[name] != state:
                faults.add("PROVIDER_STATE")
    return results, faults

# --- fixture and document checks ----------------------------------------------------------


def read(path):
    return path.read_text(encoding="utf-8-sig")


def check_shape(data):
    errors = []
    if data.get("schema_version") != 1 or data.get("baseline") != BASELINE:
        errors.append("schema_version or baseline is wrong")
    if set(data["hosts"]) != set(HOSTS):
        errors.append("both hosts are required")
    names = [c["name"] for c in data["cases"]]
    if len(names) != len(set(names)):
        errors.append("case names repeat")
    allowed = {"name", "walkthrough", "tags", "why", "sources", "target", "view", "artifacts", "capture",
               "host_files", "request", "expect", "provider_state"}
    for case in data["cases"]:
        where = case["name"]
        missing = {"name", "why", "sources", "target", "view", "artifacts", "request", "expect"} - set(case)
        if missing or set(case) - allowed:
            errors.append(f"{where}: missing {sorted(missing)} or unknown {sorted(set(case) - allowed)}")
            continue
        ids = [a["id"] for a in case["artifacts"]] + [f["artifact"] for f in case.get("host_files", [])]
        if len(ids) != len(set(ids)) or not all(i.startswith("artifact:") for i in ids):
            errors.append(f"{where}: artifact IDs must be unique and use the artifact: prefix")
        if case["request"]["kind"] not in KINDS or case["expect"].get("status") not in STATUSES:
            errors.append(f"{where}: unknown request kind or status")
        if "capture" in case and not case["capture"]["id"].startswith("capture:"):
            errors.append(f"{where}: capture ID needs the capture: prefix")
        if not isinstance(case["target"]["os"], dict) or "basis" not in case["target"]["os"]:
            errors.append(f"{where}: the target OS needs a basis")
        if case["view"].get("loader_profile") and case["target"]["os"]["value"] != "linux":
            errors.append(f"{where}: a glibc profile needs a Linux target")
    tags = {t for c in data["cases"] for t in c.get("tags", [])}
    if REQUIRED_TAGS - tags:
        errors.append(f"required scenarios missing: {sorted(REQUIRED_TAGS - tags)}")
    if {"windows-on-linux", "elf-on-windows"} - {c.get("walkthrough") for c in data["cases"]}:
        errors.append("a walkthrough is missing")
    return errors


def check_source(path, symbol, at_baseline=False):
    """The file must exist. Its code may change after the baseline, so symbols are checked only there."""
    file = ROOT / path
    if not file.is_file():
        return [f"cited file does not exist: {path}"]
    return [] if not at_baseline or symbol in read(file) else [f"{symbol!r} does not appear in {path}"]


LINK = re.compile(r"\[([^\]]+)\]\(([^)\s]+)\)")


def check_links(name, text, at_baseline=False):
    """Links must resolve. At the baseline, a line link must show the cited code on that line."""
    errors = []
    for label, target in LINK.findall(re.sub(r"```.*?```", "", text, flags=re.S)):
        if re.match(r"[a-z]+:", target):
            continue
        path, _, anchor = target.partition("#")
        file = (HERE / path).resolve() if path else HERE / name
        if not file.exists():
            errors.append(f"{name}: broken link {target}")
        elif re.fullmatch(r"L\d+", anchor):
            lines, number = read(file).splitlines(), int(anchor[1:])
            code = re.findall(r"`([^`]+)`", label)
            if not code:
                errors.append(f"{name}: line link {target} needs a `symbol` label")
            elif at_baseline and (number > len(lines) or code[0] not in lines[number - 1]):
                errors.append(f"{name}: {code[0]!r} is not at {target}")
        elif anchor and file.suffix == ".md":
            slugs = {re.sub(r"[^\w\- ]", "", h.lower()).strip().replace(" ", "-")
                     for h in re.findall(r"^#+ (.+)$", read(file), re.M)}
            if anchor not in slugs:
                errors.append(f"{name}: no heading for {target}")
    return errors


COLUMNS = ["host", "target", "artifact", "mode", "operation", "provider", "expected_normalized_fields",
           "evidence_kind", "existing_evidence", "test", "remaining_gap"]
EVIDENCE = {"actual-run", "simulated-policy", "source-reading", "none"}


def check_matrix(text, case_names, test_text):
    rows = list(csv.DictReader(io.StringIO(text), delimiter="\t"))
    errors = []
    if not rows or list(rows[0]) != COLUMNS:
        return ["matrix.tsv: wrong columns"]
    for number, row in enumerate(rows, 2):
        if None in row or not all(row.values()):
            errors.append(f"matrix.tsv:{number}: empty or extra field")
            continue
        kinds = set(row["evidence_kind"].split("+"))
        if kinds - EVIDENCE:
            errors.append(f"matrix.tsv:{number}: unknown evidence kind")
        if row["host"] == "Windows" and "actual-run" in kinds:
            errors.append(f"matrix.tsv:{number}: nothing was run on Windows")
        for item in row["test"].split("; "):
            kind, _, name = item.partition(":")
            if kind == "ctest":
                suite, _, test = name.partition(".")
                if not re.search(rf"TEST(?:_F)?\({suite},\s*{test}\)", test_text):
                    errors.append(f"matrix.tsv:{number}: no test {name}")
            elif kind == "case":
                if name not in case_names:
                    errors.append(f"matrix.tsv:{number}: no case {name}")
            elif item != "needed":
                errors.append(f"matrix.tsv:{number}: unknown test reference {item}")
    pairs = {(r["host"], r["target"]) for r in rows}
    for pair in ((h, t) for h in ("Windows", "Linux") for t in ("Windows", "Linux")):
        if pair not in pairs:
            errors.append(f"matrix.tsv: pairing {pair} is missing")
    return errors


def all_tests():
    return "\n".join(read(p) for p in sorted((ROOT / "tests").rglob("*.cpp")))


def validate(data, at_baseline=False):
    errors = check_shape(data)
    if errors:
        return errors
    for case in data["cases"]:
        results, faults = run_case(case, data["hosts"])
        if faults:
            errors.append(f"{case['name']}: {sorted(faults)}\n  computed {json.dumps(results['linux'])}")
        for source in case["sources"]:
            errors += [f"{case['name']}: {e}" for e in check_source(source["path"], source["symbol"], at_baseline)]
    errors += check_matrix(read(HERE / "matrix.tsv"), {c["name"] for c in data["cases"]}, all_tests())
    for name in ("resolution.md", "handoff.md"):
        errors += check_links(name, read(HERE / name), at_baseline)
    return errors

# --- self-test: break one rule at a time ----------------------------------------------------


class WithHost(Resolver):
    """Base for forbidden variants. Only these keep a host handle."""

    def __init__(self, case, host=None):
        super().__init__(case)
        self.host = host


class ProbesHostThenDiscards(WithHost):
    def visit(self, step, path):
        self.host.open(path)
        return super().visit(step, path)


class FollowsLinkOutside(WithHost):
    def find(self, path):
        try:
            return super().find(path)
        except Unreachable:
            self.host.open(path)
            raise


class ReadsEnvironment(WithHost):
    def dependency(self, request):
        self.host.getenv("SystemRoot" if self.view.windows else "LD_LIBRARY_PATH")
        return super().dependency(request)


class AsksLiveProcess(WithHost):
    def memory(self, request):
        self.host.process(self.capture["pid"])
        return super().memory(request)


class UsesHostCaseRules(WithHost):
    def find(self, path):
        if self.host.spec["case_insensitive"]:
            return [a for key, group in self.view.entries.items() for a in group
                    if fold("/".join(key)) == fold(path.strip("/"))]
        return super().find(path)


class PrefersInstalledProvider(WithHost):
    def pick_provider(self, wanted, baseline):
        dia = "symbols.pdb.dia"
        return dia if baseline == "symbols.pdb.native" and dia in self.host.spec["providers"] else baseline


class ListsRealFolder(Resolver):
    def visit(self, step, path):
        import os
        os.listdir(".")
        return super().visit(step, path)


class AcceptsAnyIdentity(Resolver):
    def judge_image(self, observed, candidate):
        return "verified", ["name=equal"]

    def judge_debug(self, image, debug):
        return "verified", ["name=equal"]


class ComparesFileWithItself(Resolver):
    """The candidate supplies the missing capture bytes, then is checked against them."""

    def judge_image(self, observed, candidate):
        return image_verdict({**observed, "identity": observed["identity"] or candidate["identity"]}, candidate)


class FillsHoles(Resolver):
    def captured_ranges(self):
        return [{"rva": 0, "size": 1 << 32}]


class TakesFirst(Resolver):
    def choose(self, matches):
        return matches[0]


FORBIDDEN = [
    (ProbesHostThenDiscards, "missing-target-dll-with-host-decoy", "HOST_ACCESS"),
    (ProbesHostThenDiscards, "windows-on-linux-observed-module", "HOST_ACCESS"),
    (ProbesHostThenDiscards, "elf-on-windows-observed-module", "HOST_ACCESS"),
    (ProbesHostThenDiscards, "elf-absolute-dependency-missing", "HOST_ACCESS"),
    (FollowsLinkOutside, "elf-symlink-escape", "HOST_ACCESS"),
    (ReadsEnvironment, "missing-target-dll-with-host-decoy", "ENV_READ"),
    (ReadsEnvironment, "elf-runpath-origin-resolved", "ENV_READ"),
    (AsksLiveProcess, "windows-on-linux-missing-page", "LIVE_ACCESS"),
    (UsesHostCaseRules, "elf-names-differ-only-in-case", "HOST_DIVERGENCE"),
    (PrefersInstalledProvider, "pdb-discovery-skips-wrong-identity", "HOST_DIVERGENCE"),
    (ListsRealFolder, "pe-application-dir-resolved", "REAL_IO"),
    (AcceptsAnyIdentity, "wrong-pdb-explicit", "IDENTITY"),
    (AcceptsAnyIdentity, "mismatched-elf-debug-explicit", "IDENTITY"),
    (AcceptsAnyIdentity, "recorded-module-wrong-build", "IDENTITY"),
    (ComparesFileWithItself, "recorded-module-without-identity", "IDENTITY"),
    (FillsHoles, "windows-on-linux-missing-page", "HOLE_FILLED"),
    (FillsHoles, "elf-on-windows-file-overlay", "HOLE_FILLED"),
    (TakesFirst, "pe-names-differ-only-in-case", "AMBIGUITY_HIDDEN"),
    (TakesFirst, "conflicting-verified-candidates", "AMBIGUITY_HIDDEN"),
]


def self_test(data):
    cases, hosts = {c["name"]: c for c in data["cases"]}, data["hosts"]
    errors, count = [], 0

    def expect(ok, label):
        nonlocal count
        count += 1
        if not ok:
            errors.append(f"not rejected as intended: {label}")

    for variant, name, code in FORBIDDEN:
        expect(not run_case(cases[name], hosts)[1], f"{name} must pass before it is broken")
        faults = run_case(cases[name], hosts, variant)[1]
        expect(code in faults, f"{variant.__name__} on {name}: wanted {code}, got {sorted(faults)}")
    # The discarded host probe changes no answer, so only the lookup log can reveal it.
    expect(run_case(cases["missing-target-dll-with-host-decoy"], hosts, ProbesHostThenDiscards)[1] == {"HOST_ACCESS"},
           "a discarded host probe is caught by the log alone")

    for case in data["cases"]:
        for field in case["expect"]:
            broken = copy.deepcopy(case)
            broken["expect"][field] = "corrupted"
            expect(run_case(broken, hosts)[1] == {"EXPECTATION"}, f"{case['name']}: expected {field}")
    # Changing an input must change the computed answer. This shows that answers are not echoed.
    for name, key, value in (("windows-on-linux-observed-module", "codeview_guid", "0" * 8),
                             ("elf-on-windows-observed-module", "build_id", "0" * 40)):
        broken = copy.deepcopy(cases[name])
        broken["request"]["identity"][key] = value
        results, faults = run_case(broken, hosts)
        expect("EXPECTATION" in faults and results["linux"]["status"] == "mismatched", f"{name}: changed {key}")
    broken = copy.deepcopy(cases["windows-on-linux-missing-page"])
    broken["capture"]["captured"].append({"rva": 0x3000, "size": PAGE})
    expect(run_case(broken, hosts)[0]["linux"]["status"] == "complete", "captured page becomes available")
    states = copy.deepcopy(cases["explicit-dia-provider"])
    states["provider_state"]["linux"] = "usable"
    expect(run_case(states, hosts)[1] == {"PROVIDER_STATE"}, "DIA claimed on Linux")

    for label, change in (("baseline", lambda d: d.update(baseline="0" * 40)),
                          ("duplicate name", lambda d: d["cases"].append(d["cases"][0])),
                          ("missing scenario", lambda d: d["cases"][:] == [] or [c.pop("tags", 0) for c in d["cases"]]),
                          ("missing walkthrough", lambda d: [c.pop("walkthrough", 0) for c in d["cases"]]),
                          ("unknown field", lambda d: d["cases"][0].update(shim=True)),
                          ("OS without basis", lambda d: d["cases"][0]["target"].update(os="windows"))):
        broken = copy.deepcopy(data)
        change(broken)
        expect(check_shape(broken), f"fixture: {label}")
    expect(check_source("libs/none.cpp", "x"), "missing source file")
    expect(check_source("libs/images/src/dependencies/dependency_tree.cpp", "no_such_symbol", True), "missing symbol")
    expect(check_links("resolution.md", "[x](nowhere.md)"), "broken link")
    expect(check_links("resolution.md", "[`GraphBuilder`](../../../libs/images/src/dependencies/dependency_tree.cpp#L1)", True),
           "link to the wrong line")
    matrix, names, tests = read(HERE / "matrix.tsv"), set(cases), all_tests()
    expect(not check_matrix(matrix, names, tests), "matrix must pass before it is broken")
    first = matrix.splitlines()[1].split("\t")
    for column, value, label in ((7, "actual-run", "a run claimed on Windows"), (9, "ctest:No.Such", "unknown test"),
                                 (9, "case:none", "unknown case"), (10, "", "empty gap")):
        row = ["Windows", *first[1:]]
        row[column] = value
        expect(check_matrix(matrix.splitlines()[0] + "\n" + "\t".join(row) + "\n" + matrix.split("\n", 1)[1], names, tests),
               f"matrix: {label}")
    return errors, count


def main(argv):
    if argv not in ([], ["--self-test"], ["--at-baseline"]):
        print("usage: validate.py [--self-test | --at-baseline]", file=sys.stderr)
        return 2
    data = json.loads(read(HERE / "cases.json"))
    errors, note = validate(data, argv == ["--at-baseline"]), ""
    if argv == ["--self-test"] and not errors:
        errors, count = self_test(data)
        note = f", self-test {count} checks"
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(f"cross-host: {len(data['cases'])} cases on {len(HOSTS)} simulated hosts{note}: pass")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
