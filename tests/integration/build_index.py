"""End-to-end publication checks. Only the index CLI is executed."""

from contextlib import closing
import hashlib
import json
from ntpath import basename, splitext
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile

from index_observations import check_observations
from index_query import check_queries


def database(output):
    return closing(sqlite3.connect((output / "index.sqlite").resolve().as_uri() + "?mode=ro", uri=True))


def check_oracle(output, oracle):
    kinds = {"direct_tail": "tail_candidate", "indirect_tail": "indirect_tail_candidate",
             "local_jump": "intra_body_jump"}
    with database(output) as db:
        symbols = db.execute("""
            SELECT n.spelling,i.start,i.end,i.id,i.parent_id,i.kind,i.body_id,u.object,s.path,
                   d.id
            FROM instance i JOIN definition d ON d.id=i.definition_id
            JOIN name n ON n.definition_id=d.id JOIN unit u ON u.id=d.unit_id
            LEFT JOIN source s ON d.source_id=s.id
            WHERE i.body_id IS NOT NULL AND n.kind='original'""").fetchall()
        witnesses = {(name, int(start, 16), splitext(basename(file))[0])
                     for name, start, _, _, _, _, _, obj, path, _ in symbols
                     for file in (obj, path) if file}
        for row in oracle["symbols"]:
            assert (row["name"], row["rva"], Path(row["unit"]).stem) in witnesses, row
        for row in oracle["transfers"]:
            site = f'{row["rva"]:016x}'
            target = row["target_rva"]
            actual = db.execute("SELECT kind,target,mnemonic FROM transfer WHERE site=?",
                                (site,)).fetchone()
            assert actual == (kinds.get(row["kind"], row["kind"]),
                              None if target is None else f"{target:016x}", row["mnemonic"]), (row, actual)
            assert db.execute("""
                SELECT 1 FROM transfer_body t JOIN instance i ON i.body_id=t.body_id
                JOIN name n USING(definition_id) WHERE t.site=? AND t.role='caller'
                AND n.spelling=?""", (site, row["source"])).fetchone(), row
        folded = oracle["scenarios"]["folding"]["names"]
        assert len({r[6] for r in symbols if r[0] in folded}) == 1
        assert len({r[9] for r in symbols if r[0] in folded}) == len(folded)
        for site in oracle["scenarios"]["inlining"]["sites"]:
            parent = None
            for name in site["chain"]:
                matches = [r for r in symbols if r[0] == name and r[4] == parent
                           and int(r[1], 16) <= site["rva"] < int(r[2], 16)]
                assert len(matches) == 1, (name, matches)
                parent = matches[0][3]
        assert not any(r[5] == "standalone" and r[0] == "inline_leaf" for r in symbols)
        assert len({r[9] for r in symbols if r[0] == "inline_leaf"}) == 1


def run(exe, image, companion, root):
    args = ["--image", image]
    if companion:
        args.extend(["--debug", companion])

    def call(*options, codes=(0, 3), stdin=""):
        process = subprocess.run([exe, *options], input=stdin, capture_output=True,
                                 encoding="utf-8", timeout=90, check=False)
        assert process.returncode in codes, (options, process.returncode, process.stderr)
        return process

    def produce(name, *options, inputs=args, command="export"):
        output = root / name
        outcome = call(command, "--output", output, *inputs, *options)
        manifest = json.loads((output / "manifest.json").read_bytes())
        assert manifest["finished"] and manifest["schema_version"] == 1
        assert manifest["complete"] == (outcome.returncode == 0)
        assert manifest["sha256"] == hashlib.sha256((output / "index.sqlite").read_bytes()).hexdigest()
        with database(output) as db:
            assert not db.execute("PRAGMA foreign_key_check").fetchall()
            assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
            assert manifest["coverage"] and not manifest["caller_evidence_complete"]
            for c in manifest["coverage"]:
                if c["family"] == "executable_bytes" and c["expected"] is not None:
                    for key, table in (("read", "decoded_range"), ("skipped", "unscanned")):
                        ranges = db.execute(f"SELECT start,end FROM {table} WHERE image_id=?",
                                            (c["image"],))
                        assert sum(int(end, 16) - int(start, 16) for start, end in ranges
                                   if start and end) == c[key], c
                    assert c["expected"] == c["read"] + c["skipped"]
                if c["gaps"]:
                    assert not c["complete"] and not manifest["complete"]
            for table, count in manifest["counts"].items():
                assert db.execute(f'SELECT count(*) FROM "{table}"').fetchone()[0] == count
        return output, manifest

    def request(output, **values):
        q = dict(request="q", scope="image-1", question="verify-build")
        q.update(values)
        result = call("query", "--output", output, stdin=json.dumps(q) + "\n", codes=(0,))
        rows = [json.loads(line) for line in result.stdout.splitlines()]
        assert rows[-1]["type"] == "summary" and rows[-1]["request"] == "q"
        assert rows[-1]["count"] == len(rows) - 1
        return rows

    assert json.loads(call("--version", codes=(0,)).stdout)["schema_version"] == 1
    first, one = produce("one")
    assert request(first)[-1]["status"] == "matched"
    assert one["counts"]["transfer"] and one["counts"]["body"] and one["counts"]["definition"]
    check_queries(exe, first)
    check_observations(exe, first)

    oracle_file = image.with_name("expected.json")
    if oracle_file.is_file():
        oracle = json.loads(oracle_file.read_bytes())
        check_oracle(first, oracle)
        bad = image.parent / oracle["mismatch"]
        wrong, _ = produce("substitution", inputs=["--image", image, "--debug", bad])
        assert request(wrong)[-1]["status"] == "mismatched"
        with database(wrong) as db:
            assert not db.execute("SELECT 1 FROM line_span").fetchone()
            assert not db.execute("SELECT 1 FROM definition d JOIN evidence e ON d.evidence_id=e.id "
                                  "WHERE e.format IN ('pdb','split')").fetchone()
        assert request(first, question="explain-presence", name="discarded")[-1]["status"] == "unknown"
        assert request(first, question="explain-presence", name="direct_tail")[-1]["status"] == "present"
        log = image.parent / "linker.log"
        line = next(n for n, line in enumerate(log.read_text().splitlines(), 1)
                    if "discarded" in line and "right." in line)
        decision = dict(unit="right", definition="discarded", decision="linker_discarded",
                        reason="linker removal", artifact=str(log), locator=f"line:{line}",
                        sha256=hashlib.sha256(log.read_bytes()).hexdigest())
        entry = dict(id="image-1", path=str(image), debug=str(companion), decisions=[decision])
        path = root / "dispositions.json"
        path.write_text(json.dumps(dict(id="known", variant="opt", revision="one", images=[entry])))
        proof, _ = produce("decisions", inputs=["--manifest", path])
        rows = request(proof, question="explain-presence", name="discarded")
        assert rows[0]["decisions"][0]["decision"] == "linker_discarded"
        assert rows[0]["presence"] == "unknown"  # One removal is not exhaustive.

    paths = {str(i): f"custom {i}/records.db" for i in range(4)}
    spec = root / "shards.json"
    spec.write_text(json.dumps(paths), encoding="utf-8")
    multi = ["--threads", "8", "--shards", "4", "--output-map", spec]
    second, four = produce("four", *multi)
    assert one["logical_digest"] == four["logical_digest"]
    assert request(first) == request(second)
    assert all((root / path).is_file() for path in paths.values())
    with database(first) as a, database(second) as b:
        for table in one["counts"]:
            sql = f'SELECT * FROM "{table}"'
            assert sorted(a.execute(sql)) == sorted(b.execute(sql)), table
    call("export", "--output", second, *args, codes=(1,))
    assert request(first) == request(second)

    # Independent K/N jobs must merge to the same index. No individual shard is consumable.
    separate = root / "separate"
    for number in range(2):
        call("export", "--output", separate, *args, "--shard", f"{number}/2", codes=(3,))
        assert not (separate / "manifest.json").exists()
        call("query", "--output", separate, codes=(1,))
    _, merged = produce("separate", "--shards", "2", command="merge")
    assert one["logical_digest"] == merged["logical_digest"]

    def reject(label):
        target = root / label
        call("merge", "--output", target, *args, *multi, codes=(1,))
        assert not (target / "manifest.json").exists()

    shard = root / paths["1"]
    original = shard.read_bytes()
    shard.write_bytes(original + b"changed")
    reject("stale")
    shard.write_bytes(original)
    other = root / "mixed"
    call("merge", "--output", other, *args, *multi, "--max-records", "1", codes=(1,))
    assert not (other / "manifest.json").exists()
    shard.unlink()
    reject("missing")
    shutil.copyfile(root / paths["0"], shard)
    shutil.copyfile(root / (paths["0"] + ".json"), Path(str(shard) + ".json"))
    reject("duplicate")
    paths["1"] = paths["0"]
    spec.write_text(json.dumps(paths), encoding="utf-8")
    reject("duplicate-map")
    bad_map = root / "invalid-map"
    call("export", "--output", bad_map, *args, *multi, codes=(1,))
    assert not bad_map.exists()

    limited, limited_manifest = produce("stop", "--max-records", "1")
    assert not limited_manifest["complete"]
    assert any(g["code"] == "budget_stop" and "max_records=1; observed=1" in g["needed"]
               for g in request(limited)[-1]["gaps"])
    page = request(first, question="lookup-definition", limit=1)[-1]
    assert not page["query_complete"]
    assert request(limited, question="lookup-definition", limit=1,
                   continuation=page["continuation"])[-1]["status"] == "error"
    (limited / "manifest.json").unlink()
    call("query", "--output", limited, codes=(1,))

    build = root / "build.json"
    row = dict(id="image-1", path=str(image), sha256=hashlib.sha256(image.read_bytes()).hexdigest())
    if companion:
        row.update(debug=str(companion))
    inventory = dict(id="build-1", variant="debug", revision="revision-1",
                     images=[row, dict(id="other", path="omitted.exe")])
    build.write_text(json.dumps(inventory), encoding="utf-8")
    scope, _ = produce("scope", inputs=["--manifest", build])
    assert request(scope)[-1]["status"] == "matched"
    assert not any(g["code"] == "missing_image" for g in request(scope)[-1]["gaps"])
    assert any(g["code"] == "missing_image" for g in request(scope, scope="build")[-1]["gaps"])
    row.update(sha256="0" * 64)
    build.write_text(json.dumps(inventory), encoding="utf-8")
    mismatch, _ = produce("wrong", inputs=["--manifest", build])
    assert request(mismatch)[-1]["status"] == "mismatched"
    with database(mismatch) as db:
        assert not db.execute("SELECT * FROM instance").fetchall()

    if companion:
        for name, reason in (("absent", "missing_companion"), ("truncated", "malformed_companion")):
            debug = root / name / companion.name
            if name == "truncated":
                debug.parent.mkdir()
                debug.write_bytes(companion.read_bytes()[:32])
            output, _ = produce(name + "-out", inputs=["--image", image, "--debug", debug])
            assert any(g["code"] == reason for g in request(output)[-1]["gaps"])

    # Exercise an ELF pair on Windows as well as Linux.
    fixtures = Path(__file__).resolve().parents[2] / "bin-matrix"
    base = fixtures / "elf-linux-x86_64-64-le-callgraph"
    elf, _ = produce("elf", inputs=["--image", base.with_suffix(".elf"),
                                    "--debug", base.with_suffix(".debug")])
    assert request(elf)[-1]["status"] == "matched"
    with database(elf) as db:
        assert db.execute("SELECT count(*) FROM transfer").fetchone()[0]
        assert db.execute("SELECT count(*) FROM evidence WHERE format='split'").fetchone()[0] > 1


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        run(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(),
            Path(sys.argv[3]).resolve() if len(sys.argv) > 3 and sys.argv[3] else None,
            Path(directory))
