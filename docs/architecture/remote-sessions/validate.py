"""Synthetic authorization and loss decisions. No transport or native calls."""
import argparse
from collections import deque
from copy import deepcopy
import json
from pathlib import Path

SERVICES = {"monitor", "inspect", "debug"}
IDENTITY = ("session", "host", "boot", "agent", "instance")
STALE = {"old-session": "session", "old-host": "host", "old-agent": "agent",
         "old-boot": "boot", "reused-pid": "instance"}


class Model:
    def __init__(self, config):
        self.config = config
        self.active = self.leased = self.pending = self.blocked = self.cancelled = False
        self.holds = {"external"}
        self.queue = deque(maxlen=2)
        self.sequence = self.delivered = 0
        self.identity = dict.fromkeys(IDENTITY, "current")

    def open(self):
        if not self.config.get("enabled", True):
            return "disabled"
        if not self.config.get("trusted", True):
            return "untrusted"
        if self.config.get("major", 1) != 1:
            return "incompatible"
        self.active = True
        return f"ready.{min(1, self.config.get('minor', 1))}"

    def close(self):
        self.active = False
        self.queue.clear()
        self.blocked = self.leased and not self.config.get("cleanup", True)
        self.leased = self.blocked
        if not self.blocked:
            self.holds.discard("session")
        if self.blocked:
            return "blocked"
        return "unknown" if self.pending else "closed"

    def authorized(self, service):
        return service in self.config.get("grant", []) and all(
            service in self.config.get(key, SERVICES)
            for key in ("requested", "supported", "policy", "rights")
        )

    def step(self, event):
        if not self.active:
            return "blocked" if self.blocked else "closed"
        if event in {"disconnect", "revoke", "expire", "exit", "overflow"}:
            return self.close()
        evidence = dict(self.identity)
        if event in STALE:
            evidence[STALE[event]] = "previous"
        if evidence != self.identity:
            return "stale"
        if event == "cancel":
            self.queue.clear()
            self.cancelled = True
            return "cancelled"
        service = event
        if event in {"frame", "late", "deliver"}:
            service = "monitor"
        if event in {"pending", "duplicate"}:
            service = "debug"
        if service not in SERVICES:
            raise ValueError("unknown fixture event")
        if not self.authorized(service):
            return "denied"
        if event == "debug":
            if self.leased or self.config.get("occupied"):
                return "busy"
            self.leased = True
            self.holds.add("session")
            return "leased"
        if event in {"pending", "duplicate"}:
            if not self.leased:
                return "denied"
            if self.pending:
                return "duplicate"
            self.pending = True
            return "accepted"
        if event == "deliver":
            if not self.queue:
                return "empty"
            current = self.queue.popleft()
            lost = current - self.delivered - 1
            self.delivered = current
            return f"{current}/lost={lost}"
        if event in {"frame", "late"}:
            if self.cancelled:
                return "cancelled"
            incoming = self.sequence + (1 if event == "frame" else 0)
            if incoming <= self.sequence:
                return "stale"
            self.sequence = incoming
            full = len(self.queue) == self.queue.maxlen
            self.queue.append(incoming)
            return "coalesced" if full else "queued"
        return "ok"


def verify(case):
    model = Model(case["config"])
    if model.open() != case["open"]:
        raise ValueError(f"{case['name']} handshake")
    for event, expected in case["steps"]:
        actual = model.step(event)
        if actual != expected:
            raise ValueError(f"{case['name']} {event}: expected {expected}, got {actual}")
        if model.holds != ({"external", "session"} if model.leased else {"external"}):
            raise ValueError("ownership invariant")
        if not model.active and (model.queue or model.leased != model.blocked):
            raise ValueError("cleanup invariant")
    if model.active:
        model.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    cases = json.loads(Path(__file__).with_name("scenarios.json").read_text(encoding="utf-8"))
    if not cases or len({c["name"] for c in cases}) != len(cases):
        raise ValueError("empty or duplicate cases")
    for case in cases:
        verify(case)
    print(f"{len(cases)} offline session traces passed")
    if args.self_test:
        for case in cases:
            bad = deepcopy(case)
            if bad["steps"]:
                bad["steps"][-1][1] = "incorrect"
            else:
                bad["open"] = "ready.1"
            try:
                verify(bad)
            except ValueError:
                continue
            raise RuntimeError(f"accepted changed outcome in {case['name']}")
        print(f"{len(cases)} altered traces rejected")


if __name__ == "__main__":
    main()
