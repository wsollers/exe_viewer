#!/usr/bin/env python3
"""Replay checker for the proposed process sampling contract.

All fixture data is synthetic. Nothing here reads a live process.

  python -B validate.py              compute every case and compare with cases.json
  python -B validate.py --self-test  prove that forbidden behaviour is rejected

Options: --repo PATH    repository root, found from this file by default
         --at-baseline also require cited symbols on the exact cited line
"""

import argparse
import copy
import csv
import json
import re
import sys
from fractions import Fraction
from pathlib import Path

HERE = Path(__file__).resolve().parent
VALIDITY = {"complete", "partial", "stale", "unavailable", "redacted"}
REASONS = {
    "none", "first_sample", "instance_changed", "identity_unproven", "counter_decreased",
    "nonpositive_interval", "missing_interval", "capacity_changed", "denied", "exited",
    "unsupported", "not_requested", "not_captured", "source_capped", "source_failed",
    "previously_observed", "redacted",
}
# How a native read outcome maps to validity. Anything but "ok" has no value.
OUTCOMES = {"ok", "denied", "exited", "unsupported", "not_requested", "not_captured",
            "source_failed", "redacted"}
RATES = {
    "cpu.one_core_percent": ("cpu.user_time", "cpu.kernel_time"),
    "cpu.host_percent": ("cpu.user_time", "cpu.kernel_time"),
    "thread.one_core_percent": ("thread.user_time", "thread.kernel_time"),
    "io.read_rate": ("io.read_bytes",),
    "io.write_rate": ("io.write_bytes",),
}
FIELD_COLUMNS = (
    "metric_id host status source_path source_symbol source_id native_source required_rights "
    "scope unit precision refresh cost_class fallback availability_reasons verification "
    "sensitivity non_equivalence").split()


class Rejected(Exception):
    """A contract rule was broken. `code` names the rule."""

    def __init__(self, code, detail):
        super().__init__(f"{code}: {detail}")
        self.code = code


class SyntheticClock:
    def __init__(self):
        self.now = 0

    def advance_to(self, t):
        if t < self.now:
            raise Rejected("clock_backwards", f"{t} is before {self.now}")
        self.now = t


class LocalAccessStub:
    """Stands in for every local OS query. Replay must never reach it."""

    def query(self, what):
        raise Rejected("local_access", f"replay asked the viewer host for {what}")


def round_decimal(value, places):
    """Exact fraction to a fixed-point string, half to even."""
    scaled = value * 10 ** places
    whole = scaled.numerator // scaled.denominator
    rest = scaled - whole
    if rest > Fraction(1, 2) or (rest == Fraction(1, 2) and whole % 2):
        whole += 1
    digits = str(whole).rjust(places + 1, "0")
    return f"{digits[:-places]}.{digits[-places:]}" if places else digits


def load_fields(path):
    with open(path, encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))
    if not rows or list(rows[0]) != FIELD_COLUMNS:
        raise Rejected("fields_header", "unexpected columns")
    table = {}
    for row in rows:
        key = (row["metric_id"], row["host"])
        if key in table:
            raise Rejected("fields_duplicate", str(key))
        if any(v in (None, "") for v in row.values()) or None in row:
            raise Rejected("fields_blank", str(key))
        if row["status"] not in {"current", "defective", "proposed", "unsupported"}:
            raise Rejected("fields_status", str(key))
        reasons = set(row["availability_reasons"].split(";"))
        if not reasons <= REASONS:
            raise Rejected("fields_reason", f"{key} {reasons - REASONS}")
        if row["status"] == "unsupported" and "unsupported" not in reasons:
            raise Rejected("fields_reason", f"{key} is unsupported without that reason")
        if row["status"] != "unsupported" and row["source_path"] == "-":
            raise Rejected("fields_source", f"{key} has no source anchor")
        table[key] = row
    for metric in {m for m, _ in table}:
        for host in ("linux", "windows"):
            if (metric, host) not in table:
                raise Rejected("fields_host", f"{metric} has no {host} row")
    return table


class Engine:
    """Reference model: one collector, one publisher, immutable frames.

    The small hook methods hold the rules. Self-test replaces one at a time.
    """

    def __init__(self, case, fields, policy, local):
        self.case, self.fields, self.policy, self.local = case, fields, policy, local
        self.host = case["target_os"]
        self.clock = SyntheticClock()
        self.generation = 1
        self.seq = 0
        self.collections = 0
        self.baselines = {}          # slot -> last accepted sample
        self.history = {}            # slot -> last published frame
        self.records, self.dropped, self.views, self.deliveries = [], [], [], []
        self.subscribers = {}
        self.missed = 0

    # ---- rules -------------------------------------------------------------
    def key(self, ev):
        s = ev["subject"]
        if s.get("creation") is None:
            return None
        scope = self.case["scopes"][ev.get("scope", "default")]
        if "capture" in scope:
            head = scope["capture"]
        else:
            head = f"{scope['host']}/{scope['boot']}/{scope.get('pid_ns') or 'no-pid-ns'}"
        out = f"{head}/pid {s['pid']}@{s['creation']}"
        if "tid" in s:
            if s.get("tid_creation") is None:
                return None
            out += f"/tid {s['tid']}@{s['tid_creation']}"
        return out

    def slot(self, ev):
        return (ev["subject"]["pid"], ev["subject"].get("tid"))

    def same_instance(self, prev, cur):
        return prev["key"] is not None and prev["key"] == cur["key"]

    def read(self, ev, metric):
        """Returns (raw or None, validity, reason, read record)."""
        r = ev["reads"].get(metric, {"outcome": "not_requested"})
        outcome = r["outcome"]
        if outcome not in OUTCOMES:
            raise Rejected("bad_fixture", f"unknown outcome {outcome}")
        after = ev.get("identity_after", "same")
        if after not in ("same", "exited"):
            return None, "unavailable", "instance_changed", r
        if outcome == "redacted":
            return None, "redacted", "redacted", r
        if outcome != "ok":
            return None, "unavailable", outcome, r
        if self.incomplete(r):
            return r["raw"], "partial", "source_capped", r
        return r["raw"], "complete", "none", r

    def incomplete(self, r):
        return "covered" in r and r["covered"] < r["total"]

    def first_sample(self):
        return None, "first_sample"

    def decreased(self):
        return None, "counter_decreased"

    def nonpositive(self):
        return None, "nonpositive_interval"

    def gap(self, elapsed):
        return elapsed * 2 > self.case["interval_ns"] * 5      # more than 2.5 intervals

    def is_stale(self, age):
        return age * 2 > self.case["interval_ns"] * 5

    def accepts_generation(self, ev):
        return ev["generation"] == self.generation

    def fill_missing(self, metric, subject):
        return None                                            # never ask anyone else

    def module_ref(self, ref):
        return ref["artifact"]

    def collections_for(self, _event):
        return 1                                               # shared by all subscribers

    # ---- arithmetic --------------------------------------------------------
    def rate(self, metric, prev, ev):
        """Returns (value, validity, reason, baseline sequence)."""
        now, before = [], []
        for name in RATES[metric]:
            raw, validity, reason, _ = self.read(ev, name)
            if raw is None:
                return None, validity, reason, None
            now.append(int(raw))
        if ev["key"] is None:
            return None, "unavailable", "identity_unproven", None
        if prev is None:
            value, reason = self.first_sample()
            return value, "complete" if value else "unavailable", reason, None
        if not self.same_instance(prev, ev):
            why = "identity_unproven" if prev["key"] is None else "instance_changed"
            return None, "unavailable", why, None
        for name in RATES[metric]:
            raw = self.read(prev["event"], name)[0]
            if raw is None:                                    # first readable value
                return None, "unavailable", "first_sample", None
            before.append(int(raw))
        elapsed = ev["end_ns"] - prev["event"]["end_ns"]
        if elapsed <= 0:
            value, reason = self.nonpositive()
            return value, "complete" if value else "unavailable", reason, None
        if self.gap(elapsed):
            return None, "unavailable", "missing_interval", None
        steps = [b - a for a, b in zip(before, now)]           # native units, exact integers
        if min(steps) < 0:
            value, reason = self.decreased()
            return value, "complete" if value else "unavailable", reason, None
        delta = sum(steps)
        if metric.startswith("io."):
            value = Fraction(delta * 10 ** 9, elapsed)
        else:
            per_second = self.case["cpu_units_per_second"]
            value = Fraction(delta * 10 ** 9 * 100, per_second * elapsed)
        if metric == "cpu.host_percent":
            if ev["logical_cpus"] != prev["event"]["logical_cpus"]:
                return None, "unavailable", "capacity_changed", None
            value /= ev["logical_cpus"]
        return round_decimal(value, self.policy["rate_decimals"]), "complete", "none", \
            prev["seq"]

    # ---- timeline ----------------------------------------------------------
    def metric_record(self, metric, prev, ev):
        row = self.fields.get((metric, self.host))
        if row is None:
            raise Rejected("unknown_metric", f"{metric} on {self.host}")
        out = {"unit": row["unit"], "source": row["source_id"]}
        if metric in RATES:
            value, validity, reason, base = self.rate(metric, prev, ev)
            if base is not None:
                out["baseline_seq"] = base
        else:
            raw, validity, reason, r = self.read(ev, metric)
            value = raw
            if validity == "partial":
                out["coverage"] = f"{r['covered']}/{r['total']}"
            if raw is None:
                borrowed = self.fill_missing(metric, ev["subject"])
                if borrowed is not None:
                    value, validity, reason = borrowed, "complete", "none"
        out.update(value=value, validity=validity, reason=reason)
        return out

    def on_sample(self, ev):
        self.clock.advance_to(ev["at_ns"])
        ev = dict(ev)
        self.collections += self.collections_for(ev)
        self.seq += 1
        if ev["begin_ns"] > ev["end_ns"] or ev["end_ns"] > ev["at_ns"]:
            raise Rejected("bad_fixture", "read interval is not inside the collection")
        if not self.accepts_generation(ev):
            self.dropped.append({"seq": self.seq, "why": "late_generation"})
            return
        if ev.get("cancelled"):
            self.dropped.append({"seq": self.seq, "why": "cancelled"})
            self.missed += 1
            return
        ev["key"] = self.key(ev)
        slot = self.slot(ev)
        prev = self.baselines.get(slot)
        frame = {
            "seq": self.seq,
            "generation": ev["generation"],
            "instance": ev["key"],
            "lifecycle": "exited" if ev.get("identity_after") == "exited" else "running",
            "interval_ns": [ev["begin_ns"], ev["end_ns"]],
            "missed_before": self.missed,
            "metrics": {m: self.metric_record(m, prev, ev) for m in self.case["metrics"]},
        }
        if "modules" in ev:
            frame["modules"] = [
                {"name": m["name"], "base": m["base"], "artifact": self.module_ref(m)}
                for m in ev["modules"]]
        if "pages" in ev:
            frame["pages"] = [
                {"module": p["module"], "offset": p["offset"],
                 "validity": "complete" if p["captured"] else "unavailable",
                 "reason": "none" if p["captured"] else "not_captured"} for p in ev["pages"]]
        self.missed = 0
        # A sample that did not move the clock forward cannot become a baseline.
        if prev is None or ev["end_ns"] > prev["event"]["end_ns"] or prev["key"] != ev["key"]:
            if ev.get("identity_after", "same") == "same":
                self.baselines[slot] = {"seq": self.seq, "key": ev["key"], "event": ev}
            else:
                self.baselines.pop(slot, None)
        self.history[slot] = frame
        self.records.append(frame)
        for sub in self.subscribers.values():
            if len(sub["queue"]) == sub["capacity"]:
                sub["queue"].pop(0)
                sub["coalesced"] += 1
            sub["queue"].append(frame)

    def on_skip(self, ev):
        """The collector missed whole intervals, for example because it was over budget."""
        self.clock.advance_to(ev["at_ns"])
        self.seq += ev["count"]
        self.missed += ev["count"]

    def on_change_plan(self, ev):
        self.clock.advance_to(ev["at_ns"])
        self.generation += 1

    def on_subscribe(self, ev):
        self.subscribers[ev["id"]] = {"capacity": ev["capacity"], "queue": [], "coalesced": 0}

    def on_take(self, ev):
        self.clock.advance_to(ev["at_ns"])
        sub = self.subscribers[ev["id"]]
        shared = all(any(f is r for r in self.records) for f in sub["queue"])
        self.deliveries.append({"subscriber": ev["id"], "seqs": [f["seq"] for f in sub["queue"]],
                                "coalesced": sub["coalesced"], "same_record": shared})
        sub["queue"], sub["coalesced"] = [], 0

    def on_present(self, ev):
        """What a consumer may show at a later moment on the same clock."""
        self.clock.advance_to(ev["at_ns"])
        frame = self.history[(ev["pid"], None)]
        age = ev["at_ns"] - frame["interval_ns"][1]
        shown = {}
        for name, m in frame["metrics"].items():
            m = dict(m)
            if m["value"] is not None and self.is_stale(age):
                m["validity"], m["reason"] = "stale", "previously_observed"
            shown[name] = {k: m[k] for k in ("value", "validity", "reason")}
        self.views.append({"seq": frame["seq"], "age_ns": age, "metrics": shown})

    def run(self):
        for ev in self.case["events"]:
            getattr(self, "on_" + ev["op"])(ev)
        out = {"records": self.records, "collections": self.collections}
        for name in ("dropped", "views", "deliveries"):
            if getattr(self, name):
                out[name] = getattr(self, name)
        return out


def audit(case, result):
    """Checks a result against the inputs alone, without using Engine rules."""
    samples = {}
    seq = 0
    generation = 1
    for ev in case["events"]:
        if ev["op"] == "sample":
            seq += 1
            samples[seq] = (ev, generation)
        elif ev["op"] == "skip":
            seq += ev["count"]
        elif ev["op"] == "change_plan":
            generation += 1

    def ident(ev):
        s = ev["subject"]
        return (json.dumps(case["scopes"][ev.get("scope", "default")], sort_keys=True),
                s["pid"], s.get("creation"), s.get("tid"), s.get("tid_creation"))

    limit = Fraction(5, 2) * case["interval_ns"]
    if result["collections"] != len(samples):
        raise Rejected("duplicate_collection", f"{result['collections']} for {len(samples)} ticks")
    for frame in result["records"]:
        ev, wanted = samples[frame["seq"]]
        if ev["generation"] != wanted:
            raise Rejected("late_generation", f"seq {frame['seq']}")
        for ref, src in zip(frame.get("modules", []), ev.get("modules", [])):
            if ref["artifact"] != src["artifact"]:
                raise Rejected("artifact_substituted", ref["artifact"])
        for page, src in zip(frame.get("pages", []), ev.get("pages", [])):
            if page["validity"] == "complete" and not src["captured"]:
                raise Rejected("missing_page_filled", page["offset"])
        for name, m in frame["metrics"].items():
            where = f"seq {frame['seq']} {name}"
            if m["validity"] not in VALIDITY or m["reason"] not in REASONS:
                raise Rejected("vocabulary", where)
            if (m["value"] is None) != (m["validity"] in ("unavailable", "redacted")):
                raise Rejected("value_validity", where)
            if name not in RATES:
                read = ev["reads"].get(name, {"outcome": "not_requested"})
                if read["outcome"] != "ok" and m["value"] is not None:
                    raise Rejected("invented_value", f"{where} was {read['outcome']}")
                if "covered" in read and read["covered"] < read["total"] \
                        and m["validity"] == "complete":
                    raise Rejected("partial_as_complete", where)
                continue
            if m["value"] is None:
                continue
            missing = [n for n in RATES[name] if ev["reads"].get(n, {}).get("outcome") != "ok"]
            if missing:
                raise Rejected("invented_value", f"{where} from {missing}")
            if "baseline_seq" not in m:
                earlier = [s for s, (e, _) in samples.items()
                           if s < frame["seq"] and ident(e) == ident(ev)]
                raise Rejected("rate_without_baseline" if not earlier else "invalid_delta", where)
            base = samples[m["baseline_seq"]][0]
            if ident(base) != ident(ev) or ev["subject"].get("creation") is None:
                raise Rejected("cross_instance_delta", where)
            elapsed = ev["end_ns"] - base["end_ns"]
            steps = [int(ev["reads"][n]["raw"]) - int(base["reads"][n]["raw"])
                     for n in RATES[name]]
            if elapsed <= 0 or min(steps) < 0:
                raise Rejected("invalid_delta", where)
            if elapsed > limit:
                raise Rejected("rate_across_gap", where)
    for view in result.get("views", []):
        for name, m in view["metrics"].items():
            if view["age_ns"] > limit and m["validity"] in ("complete", "partial"):
                raise Rejected("stale_as_current", f"{name} is {view['age_ns']} ns old")


def compare(want, got, path=""):
    """First difference as a path, or None."""
    if isinstance(want, dict) and isinstance(got, dict):
        for k in sorted(set(want) | set(got)):
            if k not in want or k not in got:
                return f"{path}/{k}"
            hit = compare(want[k], got[k], f"{path}/{k}")
            if hit:
                return hit
        return None
    if isinstance(want, list) and isinstance(got, list):
        for i in range(max(len(want), len(got))):
            if i >= len(want) or i >= len(got):
                return f"{path}/{i}"
            hit = compare(want[i], got[i], f"{path}/{i}")
            if hit:
                return hit
        return None
    return None if type(want) is type(got) and want == got else path


def run_case(case, fields, policy, engine=Engine):
    result = engine(copy.deepcopy(case), fields, policy, LocalAccessStub()).run()
    audit(case, result)
    hit = compare(case["expect"], result)
    if hit:
        raise Rejected("expectation", hit)
    return result


def check_document(doc):
    if doc.get("schema_version") != 1 or not re.fullmatch(r"[0-9a-f]{40}", doc.get("baseline", "")):
        raise Rejected("header", "schema_version or baseline")
    names = [c["name"] for c in doc["cases"]]
    if len(names) != len(set(names)):
        raise Rejected("header", "case names are not unique")
    walks = {c.get("walkthrough") for c in doc["cases"]}
    for need in ("windows-on-linux", "elf-on-windows"):
        if need not in walks:
            raise Rejected("header", f"no {need} walkthrough")
    for case in doc["cases"]:
        if "records" not in case.get("expect", {}):
            raise Rejected("header", f"{case['name']} has no expectation")


def find_repo(start):
    for p in (start, *start.parents):
        if (p / "libs" / "runtime").is_dir() and (p / "ToDo.md").is_file():
            return p
    return None


LINK = re.compile(r"\[([^\]]*)\]\(([^)\s]+)\)")


def check_sources(repo, fields, strict):
    """Cited paths exist. At the baseline, cited symbols occur in them. Returns a count and problems."""
    count = 0
    cache = {}

    def text(path):
        if path not in cache:
            if not path.is_file():
                raise Rejected("source_missing", str(path))
            cache[path] = path.read_text(encoding="utf-8", errors="replace")
        return cache[path]

    def cited(where, path, symbol, line=None):
        nonlocal count
        count += 1
        body = text(path)
        if strict and symbol not in body:
            raise Rejected("symbol_missing", f"{where}: {symbol}")
        lines = body.splitlines()
        if strict and line and (line > len(lines) or symbol not in lines[line - 1]):
            raise Rejected("line_moved", f"{where}: {symbol} is not on line {line}")

    problems = []
    for key, row in fields.items():
        if row["source_path"] != "-":
            try:
                cited(key, repo / row["source_path"], row["source_symbol"])
            except Rejected as e:
                problems.append(str(e))
    for md in sorted(HERE.glob("*.md")):
        for label, target in LINK.findall(md.read_text(encoding="utf-8")):
            if "://" in target or target.startswith("#"):
                continue
            name, _, anchor = target.partition("#")
            path = (repo / "docs/architecture/process-sampling" / name).resolve()
            line = re.fullmatch(r"L(\d+)", anchor)
            symbol = re.search(r"`([^`]+)`", label)
            try:
                if not path.exists():
                    raise Rejected("source_missing", f"{md.name}: {target}")
                if line and not symbol:
                    raise Rejected("citation_symbol", f"{md.name}: {label} names no symbol")
                if line:
                    cited(f"{md.name} {name}", path, symbol.group(1), int(line.group(1)))
            except Rejected as e:
                problems.append(str(e))
    return count, problems


# --------------------------------------------------------------------------
# Self-test: each class breaks exactly one rule.
# --------------------------------------------------------------------------
class KeysByPid(Engine):
    def same_instance(self, prev, cur):
        return True


class IgnoresBoot(Engine):
    def same_instance(self, prev, cur):
        return prev["key"].split("/pid ")[1] == cur["key"].split("/pid ")[1]


class DeniedIsZero(Engine):
    def read(self, ev, metric):
        raw, validity, reason, r = super().read(ev, metric)
        return ("0", "complete", "none", r) if reason == "denied" else (raw, validity, reason, r)


class NeverStale(Engine):
    def is_stale(self, age):
        return False


class FirstSampleIsZero(Engine):
    def first_sample(self):
        return "0.000", "none"


class DecreaseIsZero(Engine):
    def decreased(self):
        return "0.000", "none"


class EqualTimeIsZero(Engine):
    def nonpositive(self):
        return "0.000", "none"


class BridgesGaps(Engine):
    def gap(self, elapsed):
        return False


class PublishesLate(Engine):
    def accepts_generation(self, ev):
        return True


class HidesPartial(Engine):
    def incomplete(self, r):
        return False


class AsksLocalHost(Engine):
    def fill_missing(self, metric, subject):
        return self.local.query(f"{metric} of local PID {subject['pid']}")


class UsesDecoy(Engine):
    def module_ref(self, ref):
        return self.case["viewer"]["decoy_artifact"]


class PollsPerSubscriber(Engine):
    def collections_for(self, _event):
        return len(self.subscribers)


class GuessesRunning(Engine):
    def read(self, ev, metric):
        raw, validity, reason, r = super().read(ev, metric)
        if metric == "thread.state" and reason == "unsupported":
            return "running", "complete", "none", r
        return raw, validity, reason, r


FAULTS = [
    (KeysByPid, "pid-reuse", "cross_instance_delta"),
    (KeysByPid, "thread-id-reuse", "cross_instance_delta"),
    (IgnoresBoot, "same-pid-and-start-tick-after-reboot", "cross_instance_delta"),
    (DeniedIsZero, "denied-reads", "invented_value"),
    (NeverStale, "stale-view-keeps-its-age", "stale_as_current"),
    (FirstSampleIsZero, "first-sample", "rate_without_baseline"),
    (DecreaseIsZero, "counter-decrease", "invalid_delta"),
    (EqualTimeIsZero, "equal-timestamps", "invalid_delta"),
    (BridgesGaps, "missing-interval", "rate_across_gap"),
    (PublishesLate, "late-generation", "late_generation"),
    (HidesPartial, "partial-memory", "partial_as_complete"),
    (AsksLocalHost, "replay-windows-recording-on-linux", "local_access"),
    (AsksLocalHost, "replay-linux-recording-on-windows", "local_access"),
    (UsesDecoy, "replay-windows-recording-on-linux", "artifact_substituted"),
    (PollsPerSubscriber, "slow-subscriber", "duplicate_collection"),
    (GuessesRunning, "windows-thread-state-unknown", "invented_value"),
]


def leaves(node, path=""):
    if isinstance(node, dict):
        for k, v in node.items():
            yield from leaves(v, f"{path}/{k}")
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from leaves(v, f"{path}/{i}")
    else:
        yield path


def corrupt(node, path):
    parts = path.strip("/").split("/")
    for i, part in enumerate(parts):
        part = int(part) if isinstance(node, list) else part
        # Metric IDs contain no slash, so splitting on "/" is safe.
        if i == len(parts) - 1:
            old = node[part]
            if isinstance(old, bool):
                node[part] = not old
            elif isinstance(old, int):
                node[part] = old + 1
            else:
                node[part] = "0" if old is None else old + "?"
        else:
            node = node[part]


def expect_rejection(label, code, detail, fn, failures):
    try:
        fn()
    except Rejected as e:
        if e.code == code and (detail is None or str(e) == f"{code}: {detail}"):
            return True
        failures.append(f"{label}: rejected for another reason, {e}")
        return False
    failures.append(f"{label}: accepted")
    return False


def self_test(doc, fields):
    failures = []
    policy = doc["policy"]
    cases = {c["name"]: c for c in doc["cases"]}
    faults = 0
    for engine, name, code in FAULTS:
        label = f"{engine.__name__} on {name}"
        ok = expect_rejection(label, code, None,
                              lambda: run_case(cases[name], fields, policy, engine), failures)
        faults += ok
        print(f"{'rejected' if ok else 'FAILED  '}  {label}: {code}")
        # The declared expectation alone must catch it too, even if the audit did not exist.
        try:
            wrong = engine(copy.deepcopy(cases[name]), fields, policy, LocalAccessStub()).run()
            if compare(cases[name]["expect"], wrong) is None:
                failures.append(f"{label}: expectation does not notice")
        except Rejected as e:
            if e.code != "local_access":
                failures.append(f"{label}: {e}")
    corrupted = 0
    for case in doc["cases"]:
        for path in list(leaves(case["expect"])):
            bad = copy.deepcopy(case)
            corrupt(bad["expect"], path)
            corrupted += expect_rejection(f"{case['name']}{path}", "expectation", path,
                                          lambda: run_case(bad, fields, policy), failures)
    print(f"rejected  {corrupted} corrupted expected values across {len(doc['cases'])} cases, "
          "each at its own path")
    unknown = copy.deepcopy(doc["cases"][0])
    unknown["metrics"].append("cpu.invented")
    expect_rejection("metric missing from fields.tsv", "unknown_metric", None,
                     lambda: run_case(unknown, fields, policy), failures)
    return failures, faults


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--at-baseline", action="store_true")
    ap.add_argument("--repo", type=Path)
    args = ap.parse_args()
    failures = []
    try:
        fields = load_fields(HERE / "fields.tsv")
        doc = json.loads((HERE / "cases.json").read_text(encoding="utf-8"))
        check_document(doc)
    except (Rejected, OSError, ValueError, KeyError) as e:
        print(f"FAILED  {e}")
        return 1
    for case in doc["cases"]:
        try:
            run_case(case, fields, doc["policy"])
            print(f"ok        {case['name']}")
        except Rejected as e:
            failures.append(f"{case['name']}: {e}")
    repo = args.repo.resolve() if args.repo else find_repo(HERE)
    if repo is None:
        print("SKIPPED   source citations, no repository above this file. Use --repo.")
    else:
        count, problems = check_sources(repo, fields, args.at_baseline)
        failures += problems
        print(f"{'FAILED  ' if problems else 'ok      '}  {count} source citations")
    print(f"ok        {len(fields)} field rows")
    if args.self_test:
        more, faults = self_test(doc, fields)
        failures += more
        print(f"{faults} of {len(FAULTS)} faulty engines rejected for the intended reason")
    for f in failures:
        print(f"FAILED  {f}")
    print("Synthetic fixtures only. No kernel measurement is made or implied.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
