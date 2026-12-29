# SPDX-License-Identifier: BSD-2-Clause
"""MSVC provider metadata and public cross-image answers. Never execute the fixtures."""

from contextlib import closing
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile

from index_loader import context, providers
from index_providers import BODIES, INSIDE, WANTED, answers, build, digest


def check(exe, work, opt):
    build(work, opt)
    images = []
    for name in ("app.exe", "shared.dll", "backend.dll"):
        path = work / name
        pdb = path.with_suffix(".pdb")
        row = dict(id=path.stem, path=name, sha256=digest(path),
                   debug=pdb.name, debug_sha256=digest(pdb))
        if name != "app.exe":
            row["extraction"] = "metadata"
        images.append(row)
    manifest = work / "providers.json"
    target = context("mixed", app=dict(shared="shared", backend="backend"))
    manifest.write_text(json.dumps(dict(id="providers", variant=opt, revision="one", images=images,
                                        loader_contexts=[target])), encoding="utf-8")
    digests = set()
    for threads in ("1", "6"):
        out = work / threads
        code = subprocess.call([exe, "export", "--mode", "functions", "--manifest", manifest,
                                "--output", out, "--threads", threads, "--shards", "3"], timeout=180)
        assert code == 3, code
        result = json.loads((out / "manifest.json").read_bytes())
        assert not result["complete"] and result["finished"]
        assert {i["id"] for i in result["inputs"] if i.get("extraction") == "metadata"} == {"shared", "backend"}
        digests.add((result["logical_digest"], result["sha256"]))
        for provider in ("shared", "backend"):
            families = {c["family"]: c for c in result["coverage"] if c["image"] == provider}
            for family in ("function_bytes", "transfers", "function_addresses", "data_slots", "call",
                           "indirect_call", "caller_inventory"):
                assert not families[family]["complete"] and families[family]["gaps"], (provider, family)
            ranges = families["function_bytes"]
            assert ranges["expected"] == ranges["skipped"] > 0 and ranges["read"] == 0
            for family in ("imports", "delay_imports", "exports", "dependencies"):
                assert families[family]["complete"], (provider, family)
        with closing(sqlite3.connect((out / "index.sqlite").as_uri() + "?mode=ro", uri=True)) as db:
            assert not db.execute("PRAGMA foreign_key_check").fetchall()
            assert db.execute("SELECT count(*) FROM companion WHERE status='matched'").fetchone() == (3,)
            assert set(db.execute("SELECT image_id FROM image_load_policy")) == {("app",), ("shared",), ("backend",)}
            assert db.execute("SELECT 1 FROM decoded_range WHERE image_id='app'").fetchone()
            assert not db.execute("SELECT 1 FROM decoded_range WHERE image_id<>'app'").fetchone()
            assert db.execute("SELECT image_id,name FROM image_layout WHERE kind='pe_dll' ORDER BY 1").fetchall() == [
                ("backend", "backend.dll"), ("shared", "shared.dll")]
            assert db.execute("SELECT 1 FROM export_forward WHERE image_id='shared' AND name='forwarded'").fetchone()
            assert db.execute("SELECT 1 FROM import_slot WHERE delay_load AND name='delayed'").fetchone()
            assert db.execute("SELECT 1 FROM vtable WHERE image_id='shared'").fetchone()
            assert db.execute("SELECT 1 FROM class_descriptor WHERE image_id='shared'").fetchone()
            assert db.execute("SELECT 1 FROM slot_record WHERE image_id='shared'").fetchone()
            assert db.execute("SELECT 1 FROM import_slot WHERE image_id='shared'").fetchone()
            assert not db.execute("SELECT 1 FROM call_site WHERE image_id<>'app'").fetchone()
            assert db.execute("""SELECT DISTINCT table_image_id FROM virtual_path
                WHERE image_id='app' AND target_image_id='shared' ORDER BY 1""").fetchall() == [
                ("app",), ("shared",)]
    assert len(digests) == 1
    [forward] = providers(exe, out, scope="app", context="mixed", name="forwarded")
    assert forward["status"] == "predicted" and not forward["runtime_proof"], forward
    assert [(h["image_id"], h["name"]) for h in forward["hops"]] == [("shared", "forwarded"), ("backend", "work")]
    rows, names, _ = answers(exe, out)
    assert rows.keys() == WANTED and not INSIDE.keys() & rows.keys()
    for name, row in rows.items():
        # Identifying the DLL and its exports does not reveal what choose() returns.
        wanted = set() if name == "from_dll" else BODIES[name]
        assert {names[t["body_id"]] for t in row["targets"]} == wanted, (opt, name, row)
        if name == "from_dll":
            assert row["proof_status"] == "open" and row["flow_status"] == "unresolved"
            assert not row["external_boundary"]
            continue
        assert row["external_boundary"], (opt, name)
        if name.startswith("by_"):
            assert row["requested_import"]["binding"] == "bound", (opt, name)
            expected = "shared" if name in ("by_name", "by_ordinal") else "backend"
            assert {t["target_image_id"] for t in row["targets"]} == {expected}, (opt, name)
            [prediction] = row["loader_predictions"]
            assert prediction["status"] == "predicted" and prediction["target_image_id"] == expected, prediction
            assert prediction["phase"] == ("delay" if name == "by_delay" else "startup"), prediction
            if name == "by_forward":
                assert prediction["provider_image_id"] == "shared" and prediction["body_id"] == forward["body_id"]
        else:
            assert {t["provider_status"] for t in row["external_targets"]} == {"bound"}, (opt, name)


if __name__ == "__main__":
    for optimization in ("Od", "O2"):
        with tempfile.TemporaryDirectory() as directory:
            check(Path(sys.argv[1]).resolve(), Path(directory), optimization)
