"""Exercise observation imports and digest-scoped comparisons on a completed public export."""

from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import subprocess


def check_observations(exe, output):
    output = Path(output)
    index = output / "index.sqlite"
    manifest = json.loads((output / "manifest.json").read_bytes())
    scope = "image-1"
    with closing(sqlite3.connect(index.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        build, variant, image_hash = db.execute("""
            SELECT b.id,b.variant,i.sha256 FROM image i JOIN build b ON i.build_id=b.id
            WHERE i.id=? AND i.status='matched'""", (scope,)).fetchone()
        body, evidence, owners = db.execute("""
            SELECT b.id,b.evidence_id,count(DISTINCT i.definition_id) FROM body b
            LEFT JOIN instance i ON i.body_id=b.id WHERE b.image_id=?
            GROUP BY b.id ORDER BY 3 DESC,b.id LIMIT 1""", (scope,)).fetchone()
        bodies = [r[0] for r in db.execute(
            "SELECT id FROM body WHERE image_id=? ORDER BY id LIMIT 1000", (scope,))]
        source = db.execute("""
            SELECT s.digest FROM source s JOIN unit u ON s.unit_id=u.id
            WHERE u.image_id=? AND s.digest<>'' ORDER BY
            EXISTS (SELECT 1 FROM line_span l WHERE l.source_id=s.id) DESC,s.id LIMIT 1""",
                            (scope,)).fetchone()

    def call(command, *options, requests=(), success=True):
        lines = (r if isinstance(r, str) else json.dumps(r) for r in requests)
        result = subprocess.run([exe, command, "--output", output, *options],
                                input="\n".join(lines), capture_output=True,
                                encoding="utf-8", timeout=60, check=False)
        assert (result.returncode == 0) == success, (command, result.stderr)
        if not success:
            assert not result.stdout
            return
        replies, rows = [], []
        for line in result.stdout.splitlines():
            item = json.loads(line)
            if item["type"] == "result":
                rows.append(item)
                continue
            assert item["type"] == "summary" and item["count"] == len(rows)
            assert item["query_complete"] == (item["status"] != "error")
            assert [gap["code"] for gap in item["missing_evidence"]] == item["gaps"]
            assert all(gap["needed"] for gap in item["missing_evidence"])
            assert all(row[key] == item[key] for row in rows
                       for key in ("request", "scope", "question", "status"))
            replies.append((rows, item))
            rows = []
        assert not rows and len(replies) == len(requests), result.stdout
        return replies

    report = dict(logical_digest=manifest["logical_digest"], build_id=build, variant=variant,
                  scope=scope, image_sha256=image_hash, test_id='fixture "A"\n1', method="counter",
                  granularity="body", completed=True, event_loss=False,
                  probes=[dict(body_id=body, hits=7)])
    query = dict(request="body", scope=scope, question="test-observation", body_id=body)
    run_dir = output.with_name(output.name + "-observations")
    report_file = run_dir / "run.json"
    dataset = run_dir / "run.sqlite"
    second = run_dir / "second.sqlite"
    omitted = [dict(body_id=body, reason='probe not installed on "A"')]
    run_dir.mkdir()
    try:
        def ingest(values, success=True, destination=dataset):
            payload = json.dumps(values).encode("utf-8") + b"\n"
            report_file.write_bytes(payload)
            call("import-run", "--report", report_file, "--dataset", destination, success=success)
            return sha256(payload).hexdigest()

        for bad in (dict(logical_digest="wrong"), dict(build_id=build + "-other"),
                    dict(variant=variant + "-other"), dict(image_sha256="wrong"),
                    dict(scope="bad"), dict(completed=1), dict(event_loss=None),
                    dict(probes=report["probes"] * 2),
                    dict(exclusions=omitted), dict(uninstrumented=omitted),
                    dict(probes=[], exclusions=omitted, uninstrumented=omitted),
                    dict(probes=[], exclusions=[dict(body_id=body, reason="")]),
                    dict(probes=[], uninstrumented=[dict(body_id="outside", reason="test")]),
                    dict(probes=[dict(body_id=body, hits=-1)]),
                    dict(probes=[dict(body_id=body, hits=2**63)]),
                    dict(probes=[dict(body_id="no-such-body", hits=1)])):
            ingest(dict(report, **bad), success=False)
            assert not dataset.exists()

        expected = ingest(report)
        original = dataset.read_bytes()
        ingest(dict(report, test_id="replacement"), success=False)
        assert dataset.read_bytes() == original
        report_file.unlink()
        invalid, wrong_scope, positive, missing = call(
            "test-observation", "--dataset", dataset,
            requests=("{", dict(query, scope="wrong"), query,
                      dict(query, request="missing", body_id="unknown")))
        for rows, summary in (invalid, wrong_scope):
            assert not rows and summary["status"] == "error"
        (hit,), summary = positive
        assert hit["status"] == "observed" and hit["reported_hits"] == 7
        assert hit["function_status"] == "unknown" and hit["body_evidence_id"] == evidence
        assert hit["test_id"] == report["test_id"] and hit["report_sha256"] == expected
        assert summary["logical_digest"] == manifest["logical_digest"]
        assert ("shared_body" in summary["gaps"]) == (owners > 1)
        assert ("shared_body_attribution" in summary["gaps"]) == (owners > 1)
        assert hit["measurement"] == "measured" and hit["reason"] is None
        assert missing[0][0]["status"] == "unknown" and "unknown_body" in missing[1]["gaps"]
        assert dataset.read_bytes() == original
        with closing(sqlite3.connect(dataset)) as db:
            db.execute("UPDATE probe SET hits=0")
            db.commit()
        call("test-observation", "--dataset", dataset, requests=(query,), success=False)
        dataset.unlink()

        for hits, change, gap in ((0, {}, None), (None, {}, "not_instrumented"),
                                  (0, dict(completed=False), "incomplete_run"),
                                  (0, dict(event_loss=True), "event_loss"),
                                  (7, dict(event_loss=True), "event_loss"),
                                  (7, dict(granularity="coarse"), "coarse_probe"),
                                  (0, dict(method="sample"), "sampling")):
            probes = [] if hits is None else [dict(body_id=body, hits=hits)]
            ingest(dict(report, probes=probes, **change))
            ((row,), summary), = call("test-observation", "--dataset", dataset, requests=(query,))
            assert row["status"] == ("unknown" if gap else "not_observed_in_run")
            assert row["reported_hits"] == hits
            assert not gap or gap in summary["gaps"]
            dataset.unlink()

        for key, state, gap in (("exclusions", "excluded", "measurement_excluded"),
                                ("uninstrumented", "uninstrumented", "not_instrumented")):
            ingest(dict(report, probes=[], **{key: omitted}))
            ((row,), summary), = call("test-observation", "--dataset", dataset, requests=(query,))
            assert row["status"] == "unknown" and row["reported_hits"] is None
            assert row["measurement"] == state and row["reason"] == omitted[0]["reason"]
            assert gap in summary["gaps"]
            with closing(sqlite3.connect(dataset)) as db:
                db.execute("UPDATE omission SET reason='changed'")
                db.commit()
            call("test-observation", "--dataset", dataset, requests=(query,), success=False)
            dataset.unlink()

        positive = [dict(body_id=b, hits=1) for b in bodies]
        zeros = [dict(body_id=b, hits=0) for b in bodies]
        first_hash = ingest(dict(report, probes=positive))
        second_hash = ingest(dict(report, probes=zeros, test_id="run B"), destination=second)
        comparison = dict(request="pair", scope=scope, question="compare",
                          digest=source[0] if source else "not-an-indexed-hash")
        pair = dict(comparison, left_dataset=str(dataset), right_dataset=str(second))
        incomplete, static, changed, repeated = call(
            "compare", "--other", output, requests=(
                dict(comparison, left_dataset=str(dataset)), comparison, pair,
                dict(pair, request="same", right_dataset=str(dataset))))
        assert incomplete[1]["status"] == "error"
        (baseline,), _ = static
        (result,), summary = changed
        a, b = result["left"], result["right"]
        assert baseline["observation"] == "unknown" and baseline["left"]["run"] is None
        assert a["run"]["report_sha256"] == first_hash and b["run"]["report_sha256"] == second_hash
        assert a["run"]["logical_digest"] == b["run"]["logical_digest"] == manifest["logical_digest"]
        assert a["run"]["positive_bodies"] == a["run"]["reported_bodies"]
        assert not b["run"]["positive_bodies"]
        for key in ("compilation", "emission", "metadata", "metadata_availability", "attribution"):
            assert baseline[key] == result[key]
        if a["run"]["shared_bodies"]:
            assert "left:shared_body_attribution" in summary["gaps"]
        if (a["exact_bodies"] and a["run"]["reported_bodies"] == a["exact_bodies"]
                and not a["run"]["shared_bodies"]):
            assert result["observation"] == "changed"
            assert repeated[0][0]["observation"] == "same"
        else:
            assert result["observation"] == "unknown" and "observation_unknown" in summary["gaps"]
        second.unlink()
        exclusions = [dict(body_id=b, reason="deliberately excluded") for b in bodies]
        ingest(dict(report, probes=[], exclusions=exclusions), destination=second)
        ((result,), summary), = call("compare", "--other", output, requests=(pair,))
        assert result["observation"] == "unknown"
        assert result["right"]["run"]["excluded_bodies"] == a["run"]["reported_bodies"]
        if a["run"]["reported_bodies"]:
            assert "right:measurement_excluded" in summary["gaps"]
        second.unlink()
        ingest(dict(report, event_loss=True, probes=zeros), destination=second)
        ((result,), summary), = call("compare", "--other", output, requests=(pair,))
        assert result["observation"] == "unknown" and "right:event_loss" in summary["gaps"]
        with closing(sqlite3.connect(second)) as db:
            db.execute("UPDATE run SET logical_digest='different'")
            db.commit()
        call("compare", "--other", output, requests=(pair,), success=False)
    finally:
        report_file.unlink(missing_ok=True)
        dataset.unlink(missing_ok=True)
        second.unlink(missing_ok=True)
        run_dir.rmdir()

    compare = dict(request="missing", scope=scope, question="compare", digest="not-an-indexed-hash")
    cases = [dict(compare, digest=""), compare]
    if source:
        cases.append(dict(compare, request="same", digest=source[0], other_scope=scope))
    invalid, absent, *matched = call("compare", "--other", output, requests=cases)
    assert invalid[1]["status"] == "error"
    (row,), summary = absent
    assert row["compilation"] == row["emission"] == row["metadata"] == "unknown"
    assert row["attribution"] == row["observation"] == "unknown"
    assert "left:source_not_indexed" in summary["gaps"]
    if matched:
        (row,), _ = matched[0]
        left = row["left"]
        assert left == row["right"] and left["source_count"] > 0
        assert row["compilation"] == ("unknown" if left["compilation"] == "unknown" else "same")
        verified = left["image_status"] == left["companion_status"] == "matched"
        assert row["emission"] == ("same" if verified and left["exact_bodies"] else "unknown")
        assert row["attribution"] == ("same" if verified and left["exact_instances"] else "unknown")
        metadata = left["definitions"] or left["line_spans"]
        assert row["metadata"] == ("same" if verified and metadata else "unknown")
    assert sha256(index.read_bytes()).hexdigest() == manifest["sha256"]
