"""Offline monitor example. All clock and identity inputs come from a fixture."""
import argparse
from collections import defaultdict, deque
from copy import deepcopy
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
KEY = ("source", "scope", "generation", "privacy", "interval_ms")


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def check_catalog(widgets):
    ids = {w["id"] for w in widgets}
    require(len(ids) == len(widgets) and ids == {
        "cpu", "cores", "memory", "pressure", "storage", "volumes", "network", "processes",
        "services", "threads", "growth", "changes", "resources"
    }, "catalog")
    for w in widgets:
        require(w["version"] == 1 and w["fallback"] == "table" and
                all(w[k] for k in ("unit", "query", "dimension", "detail", "display")) and
                w["requires"] == f"read.{w['scope']}.{w['query']}", "widget")


def rank(rows, descending=True, user=None, limit=100):
    def key(row):
        value = row["rss_bytes"]
        return (value is None, (value or 0) * (-1 if descending else 1), row["instance"])
    selected = [r for r in rows if user is None or r["user"] == user]
    return [r["instance"] for r in sorted(selected, key=key)[:limit]]


def totals(rows):
    groups = defaultdict(list)
    for row in rows:
        groups[row["user"]].append(row["rss_bytes"])
    result = {}
    for user, values in groups.items():
        known = [v for v in values if v is not None]
        total = sum(known) if known else None
        require(total is None or total < 2**64, "sum overflow")
        result[user] = [total, len(known), len(values)]
    return result


def replay(recording):
    require(recording["version"] == 1 and recording["frames"], "version or empty")
    previous = clock = 0
    history = deque(maxlen=2)
    gaps, pins = [], []
    for frame in recording["frames"]:
        seq = frame["seq"]
        require(previous < seq <= previous + 1024 and frame["at_ms"] > clock, "sequence")
        gaps.extend(range(previous + 1, seq))
        previous, clock = seq, frame["at_ms"]
        ids = set()
        for row in frame["rows"]:
            value = row["rss_bytes"]
            require(row["quality"] in ("measured", "unsupported", "denied", "stale") and
                    ((row["quality"] == "measured" and type(value) is int and 0 <= value < 2**64)
                     or (row["quality"] != "measured" and value is None)), "quality")
            require(row["instance"] and row["instance"] not in ids, "duplicate instance")
            ids.add(row["instance"])
        pins.append("old" if "old" in ids else None)
        history.append(seq)
    first = recording["frames"][0]["rows"]
    return dict(rank=rank(first), ascending=rank(first, False),
                filtered=rank(first, user="art", limit=1), groups=totals(first),
                retained=list(history), lost=gaps, pinned=pins)


def subscriptions(rec):
    # Each list is a one-element latest-frame mailbox for one subscriber.
    streams = defaultdict(list)

    def subscribe(request):
        inbox = deque(maxlen=1)
        key = tuple(request[k] for k in KEY)
        streams[key].append(inbox)
        return key, inbox

    _, fast = subscribe(rec)
    _, slow = subscribe(rec)
    for field in KEY:
        key, _ = subscribe({**rec, field: "different"})
        require(len(streams) == 2, "mixed scopes")
        del streams[key]
    reads = 0
    for frame in rec["frames"]:
        for boxes in streams.values():
            reads += 1
            for inbox in boxes:
                inbox.append(frame)
        require(fast.popleft() is slow[0], "frame identity")
    newest = slow.pop()["seq"]
    return dict(reads=reads, slow=[newest, newest - 1])


def verify(recording, expected):
    original = deepcopy(recording)
    actual = {**replay(recording), **subscriptions(recording)}
    require(recording == original and replay(recording) == replay(original), "mutated replay")
    require(actual == expected, f"unexpected projection {actual}")


def self_test(rec, expected):
    for defect, reason in [("duplicate", "duplicate instance"), ("time", "sequence"),
                           ("zero", "quality"), ("stale", "quality"),
                           ("overflow", "sum overflow"), ("order", "unexpected projection")]:
        sample, wanted = deepcopy(rec), deepcopy(expected)
        rows = sample["frames"][0]["rows"]
        if defect == "duplicate":
            rows.append(rows[0])
        elif defect == "time":
            sample["frames"][1]["at_ms"] = 1000
        elif defect == "zero":
            rows[2]["rss_bytes"] = 0
        elif defect == "stale":
            sample["frames"][-1]["rows"][1]["rss_bytes"] = 9
        elif defect == "overflow":
            rows[0]["rss_bytes"] = 2**64 - 1
        else:
            wanted["rank"].reverse()
        try:
            verify(sample, wanted)
        except ValueError as error:
            if str(error).startswith(reason):
                continue
            raise
        raise RuntimeError(f"missed {defect}")
    print("6 monitor mutations rejected")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    catalog, recording, expected = [json.loads((HERE / name).read_text(encoding="utf-8"))
                                    for name in ("widgets.json", "recording.json", "expected.json")]
    check_catalog(catalog)
    verify(recording, expected)
    print("13 widgets and monitor replay passed")
    if args.self_test:
        self_test(recording, expected)
