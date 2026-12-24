"""Check proposed coordinator examples offline. No threads or processes are launched."""

import json
from dataclasses import dataclass, field
from pathlib import Path


class Violation(ValueError):
    """A trace violates one of the modeled contract rules."""


def require(condition, reason):
    if not condition:
        raise Violation(reason)


def capacity(case):
    # Synthetic fixture costs in MiB. Each listed task holds one reservation.
    tasks = case["local"] + case["managed"] + case["external"]
    for count in tasks + [case["jobs"], case["memory_mib"]]:
        require(type(count) is int and count > 0, "invalid positive limit")
    for key in ("workers", "queued", "pending", "snapshot_mib"):
        require(type(case[key]) is int and case[key] >= 0, "invalid count")
    if len(case["managed"]) > case["workers"]:
        return "workers"
    if sum(tasks) > case["jobs"]:
        return "cpu"
    reservations = len(tasks) + case["queued"] + case["pending"]
    metadata_and_output = (1 + 8) * reservations
    scratch = 16 * sum(case["local"]) + 48 * sum(case["managed"] + case["external"])
    resident = 16 * len(case["managed"])
    charged = case["snapshot_mib"] + metadata_and_output + scratch + resident
    if "expected_mib" in case:
        require(case["expected_mib"] == charged, "unexpected memory charge")
    return "fits" if charged <= case["memory_mib"] else "memory"


@dataclass
class Job:
    phase: str = "queued"
    attempt: int = 1
    outcome: str = ""
    chunks: list = field(default_factory=list)
    subscribers: set = field(default_factory=set)


def trace(case):
    requests = case["requests"]
    jobs = {key: Job() for key in requests}
    for ordinal, key in enumerate(requests):
        jobs[key].subscribers.add(ordinal)
    replay_safe = set(case.get("replay_safe", []))
    require(replay_safe <= jobs.keys(), "unknown replay key")
    delivered = []
    stale = False
    for action, *args in case["events"]:
        if action == "invalidate":
            require(not args, "invalid generation change")
            stale = True
            for job in jobs.values():
                if job.phase == "queued":
                    job.phase = "stale"
            continue

        if action in ("cancel", "deliver"):
            ordinal, = args
            require(type(ordinal) is int and len(delivered) <= ordinal < len(requests),
                    "invalid ordinal")
            job = jobs[requests[ordinal]]
            if action == "cancel":
                require(ordinal in job.subscribers, "duplicate cancellation")
                job.subscribers.remove(ordinal)
                if not job.subscribers and job.phase == "queued":
                    job.phase = "cancelled"
                continue
            require(ordinal == len(delivered), "out of order")
            if ordinal not in job.subscribers:
                status = "cancelled"
            else:
                require(job.phase in ("succeeded", "failed", "timed_out", "cancelled", "stale"),
                        "premature delivery")
                status = "stale" if stale else job.phase
                job.subscribers.remove(ordinal)
            delivered.append([status, "".join(job.chunks) if status == "succeeded" else ""])
            continue

        key, *args = args
        require(key in jobs, "unknown job")
        job = jobs[key]
        if action == "clean":
            require(not args and job.phase == "draining", "invalid cleanup")
            if stale:
                job.phase = "stale"
            elif not job.subscribers:
                job.phase = "cancelled"
            elif job.outcome == "worker_lost":
                if key in replay_safe and job.attempt == 1:
                    job.attempt += 1
                    job.phase = "queued"
                else:
                    job.phase = "failed"
            else:
                job.phase = job.outcome
            if job.phase != "succeeded":
                job.chunks.clear()
            continue

        if action == "start":
            require(job.phase == "queued" and not stale and job.subscribers, "invalid start")
            require(args == [job.attempt], "invalid attempt")
            job.phase = "running"
        elif action == "chunk":
            attempt, seq, payload = args
            require(job.phase == "running" and attempt == job.attempt, "invalid attempt")
            require(not stale and job.subscribers, "abandoned attempt")
            require(seq == len(job.chunks), "invalid sequence")
            job.chunks.append(payload)
        elif action == "end":
            attempt, result = args
            require(job.phase == "running" and attempt == job.attempt, "invalid end")
            require(result in ("succeeded", "failed", "cancelled", "timed_out", "worker_lost"),
                    "invalid outcome")
            job.phase, job.outcome = "draining", result
        else:
            raise Violation("unknown action")

    require(all(job.phase not in ("queued", "running", "draining") for job in jobs.values()),
            "unfinished jobs")
    require(len(delivered) == len(requests), "missing deliveries")
    return delivered


def main():
    data = json.loads(Path(__file__).with_name("scenarios.json").read_text(encoding="utf-8"))
    names = set()
    for group, check in (("capacity", capacity), ("traces", trace)):
        require(data[group], "empty scenario group")
        for case in data[group]:
            name = case["name"]
            require(name not in names, "duplicate scenario name")
            names.add(name)
            require(("expect" in case) != ("reject" in case), "ambiguous expected outcome")
            try:
                actual = check(case)
            except Violation as exc:
                if str(exc) != case.get("reject"):
                    raise SystemExit(f"{name}: {exc}") from exc
            else:
                if "reject" in case or actual != case["expect"]:
                    raise SystemExit(f"{name}: unexpected acceptance or result {actual!r}")
    print(f"{len(names)} coordinator scenarios passed")


if __name__ == "__main__":
    main()
