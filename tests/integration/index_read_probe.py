"""Offline Windows read-phase A/B. The >2 GiB case is manual, not part of CTest."""

from contextlib import closing
import hashlib
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile


def run(exe, path, mode, expected=0, *, overflow=False):
    before = path.stat()
    result = subprocess.run([exe, mode, path], capture_output=True, text=True, timeout=600)
    assert result.returncode == expected, (result.returncode, result.stderr)
    assert "private" not in (result.stdout + result.stderr)
    assert path.stat().st_mtime_ns == before.st_mtime_ns
    assert path.stat().st_size == before.st_size
    if expected:
        assert result.stderr and not result.stdout
        return
    counts = json.loads(result.stderr)
    summary = json.loads(result.stdout)
    assert counts["file_bytes"] == before.st_size and counts["io"] == mode and counts["restored"]
    assert summary["diagnostic"] == "read_only" and not summary["check_constraints"]
    assert summary["integrity_us"] > 0 and summary["foreign_keys_us"] > 0
    if mode == "mapped":
        assert 0 < counts["hard_max_bytes"] <= 2**30
        assert counts["mapped_fetches"]
        if overflow:
            assert counts["other_read_bytes"] > 0
        else:
            assert counts["tail_misses"] and counts["other_read_bytes"] == 0
        if before.st_size > 2**31:
            assert counts["fetches_above_2gib"] and counts["highest_end"] > 2**31
    else:
        assert not counts["mapped_fetches"] and counts["other_read_bytes"] > 0
    print(mode, counts, summary, flush=True)


def digest(path):
    with path.open("rb") as stream:
        result = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(block)
        return result.digest()


def check(exe, root, large):
    if large and shutil.disk_usage(root).free < 4 * 2**30:
        raise RuntimeError("reserve at least 4 GiB of free space for the scale check")
    path = root / "private fixture.sqlite"
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            PRAGMA page_size=4096;
            PRAGMA max_page_count=540672;
            CREATE TABLE private_parent(id INTEGER PRIMARY KEY, payload BLOB);
            CREATE TABLE child(id INTEGER REFERENCES private_parent);
        """)
        db.execute("""WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM seq WHERE n<?)
                      INSERT INTO private_parent SELECT n,zeroblob(3400) FROM seq""",
                   (525312 if large else 6144,))
        db.execute("INSERT INTO child SELECT id FROM private_parent WHERE id%32=0")
        db.commit()
    if large:
        assert 2**31 < path.stat().st_size <= 540672 * 4096
    original = digest(path)
    for mode in ("buffered", "mapped"):
        run(exe, path, mode)
        assert digest(path) == original
    assert list(root.iterdir()) == [path]
    with closing(sqlite3.connect(path)) as db:
        db.executescript("PRAGMA foreign_keys=OFF; INSERT INTO child VALUES(-1);")
    run(exe, path, "mapped", 1)
    journal = Path(str(path) + "-journal")
    journal.touch()
    run(exe, path, "mapped", 1)
    assert journal.is_file()

    # A multi-page FK value exercises SQLite's direct overflow xRead path
    # alongside mapped page fetches. This isn't an interior xFetch miss.
    overflow = root / "private overflow.sqlite"
    with closing(sqlite3.connect(overflow)) as db:
        db.executescript("""
            PRAGMA page_size=4096;
            CREATE TABLE parent(id BLOB PRIMARY KEY);
            CREATE TABLE child(id BLOB REFERENCES parent);
            INSERT INTO parent VALUES(zeroblob(32768));
            INSERT INTO child SELECT id FROM parent;
        """)
    original = digest(overflow)
    run(exe, overflow, "mapped", overflow=True)
    assert digest(overflow) == original


if __name__ == "__main__":
    if not __debug__ or sys.argv[2:] not in ([], ["--large"]):
        raise SystemExit("usage: python -B index_read_probe.py PROBE [--large]")
    with tempfile.TemporaryDirectory() as temp:
        check(sys.argv[1], Path(temp), "--large" in sys.argv)
