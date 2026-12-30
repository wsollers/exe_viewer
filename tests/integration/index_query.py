"""Check the query CLI against the evidence in a completed index export."""

from contextlib import closing
import json
from ntpath import basename
from pathlib import Path
import sqlite3
import subprocess

from index_query_external_targets import check_external_target_queries


def check_queries(exe, output):
    image = "image-1"
    uri = (Path(output) / "index.sqlite").resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        image_gaps = [r[0] for r in db.execute(
            "SELECT id FROM gap WHERE image_id IS NULL OR image_id=? ORDER BY id", (image,))]
        all_gaps = [r[0] for r in db.execute("SELECT id FROM gap ORDER BY id")]
        pairs = db.execute("""
            SELECT m.status,c.status FROM image m LEFT JOIN companion c ON m.id=c.image_id
            WHERE m.id=?""", (image,)).fetchone()
        definitions = db.execute("""
            SELECT d.id,i.id FROM definition d JOIN unit u ON u.id=d.unit_id
            LEFT JOIN instance i ON i.definition_id=d.id
            WHERE u.image_id=? ORDER BY d.id,i.id LIMIT 3""", (image,)).fetchall()
        assert definitions and pairs
        target = definitions[0][0]
        instances = db.execute("""
            SELECT d.id,i.id FROM definition d LEFT JOIN instance i ON i.definition_id=d.id
            WHERE d.id=? ORDER BY i.id""", (target,)).fetchall()
        spelling = db.execute("""
            SELECT n.spelling FROM name n JOIN definition d ON n.definition_id=d.id
            JOIN unit u ON u.id=d.unit_id WHERE u.image_id=? AND n.spelling<>''
            ORDER BY n.spelling LIMIT 1""", (image,)).fetchone()
        if spelling:
            named_ids = {r[0] for r in db.execute("""
                SELECT d.id FROM name n JOIN definition d ON n.definition_id=d.id
                JOIN unit u ON u.id=d.unit_id WHERE u.image_id=? AND n.spelling=?""",
                (image, spelling[0]))}
        mixed = db.execute("""
            SELECT n.spelling FROM name n JOIN definition d ON n.definition_id=d.id
            JOIN unit u ON u.id=d.unit_id LEFT JOIN source s ON s.id=d.source_id
            LEFT JOIN instance i ON i.definition_id=d.id LEFT JOIN body b ON b.id=i.body_id
            WHERE u.image_id=? AND n.spelling<>''
            GROUP BY n.spelling
            HAVING max(i.attribution='exact' AND i.evidence_id IS NOT NULL
                       AND s.compilation IS NOT 'excluded' AND b.image_id=u.image_id)
               AND max(i.attribution IS NOT 'exact' OR i.evidence_id IS NULL OR b.id IS NULL)
            ORDER BY n.spelling LIMIT 1""", (image,)).fetchone()
        span = db.execute("""
            SELECT l.source_id,l.id,l.line,l.col,l.end_col FROM line_span l
            JOIN source s ON l.source_id=s.id JOIN unit u ON u.id=s.unit_id
            WHERE u.image_id=? AND l.line>0 AND l.col>0 AND coalesce(l.end_line,l.line)=l.line
              AND l.end_col>l.col+1 ORDER BY l.id LIMIT 1""", (image,)).fetchone()
        point = db.execute("""
            SELECT l.source_id,l.id,l.line,l.col FROM line_span l
            JOIN source s ON l.source_id=s.id JOIN unit u ON u.id=s.unit_id
            WHERE u.image_id=? AND l.line>0 AND l.col>0 AND coalesce(l.end_line,l.line)=l.line
              AND coalesce(l.end_col,0)=0 ORDER BY l.id LIMIT 1""", (image,)).fetchone()
        multiline = db.execute("""
            SELECT l.source_id,l.id,l.line,l.col,l.end_line,l.end_col FROM line_span l
            JOIN source s ON l.source_id=s.id JOIN unit u ON u.id=s.unit_id
            WHERE u.image_id=? AND l.line>0 AND l.col>1 AND l.end_line>l.line AND l.end_col>1
            ORDER BY l.id LIMIT 1""", (image,)).fetchone()
        source = db.execute("""
            SELECT s.id,s.path,s.mapped_path,s.digest,u.id,u.context,s.compilation,s.evidence_id
            FROM source s JOIN unit u ON u.id=s.unit_id WHERE u.image_id=?
            ORDER BY EXISTS (SELECT 1 FROM definition d WHERE d.source_id=s.id) DESC,
                     EXISTS (SELECT 1 FROM line_span l WHERE l.source_id=s.id) DESC,
                     s.digest IS NOT NULL DESC,s.id LIMIT 1""", (image,)).fetchone()
        if source:
            links = db.execute("""
                SELECT l.id,a.instance_id,a.attribution,l.line,l.end_line,l.col,l.end_col
                FROM line_span l LEFT JOIN line_instance a ON l.id=a.line_id
                WHERE l.source_id=? ORDER BY l.id,a.instance_id""", (source[0],)).fetchall()
            declarations = db.execute("""
                SELECT d.id,i.id,d.line,d.col,d.evidence_id FROM definition d
                LEFT JOIN instance i ON i.definition_id=d.id
                WHERE d.source_id=? ORDER BY i.id,d.id""", (source[0],)).fetchall()
        # Prefer a declaration without line attribution, even if a different instance
        # of the same definition does have a raw line record in another source file.
        unlinked = db.execute("""
            SELECT d.source_id,d.id,i.id,d.line,d.col FROM definition d
            JOIN source s ON d.source_id=s.id JOIN unit u ON u.id=s.unit_id
            LEFT JOIN instance i ON i.definition_id=d.id
            WHERE u.image_id=? AND d.line>0 AND NOT EXISTS (
                SELECT 1 FROM line_instance a JOIN line_span l ON a.line_id=l.id
                WHERE a.instance_id=i.id AND l.source_id=s.id
                  AND d.line BETWEEN l.line AND coalesce(l.end_line,l.line))
            ORDER BY i.id IS NULL,i.kind='inline' DESC,d.id,i.id LIMIT 1""", (image,)).fetchone()
        coverage = [r[0] for r in db.execute("""
            SELECT id FROM coverage WHERE image_id IS NULL OR image_id=? ORDER BY id""", (image,))]

    def send(*requests):
        lines = (r if isinstance(r, bytes) else json.dumps(r).encode() for r in requests)
        result = subprocess.run([exe, "query", "--output", output], input=b"\n".join(lines) + b"\n",
                                capture_output=True, timeout=60, check=False)
        assert result.returncode == 0, result.stderr
        responses, rows = [], []
        for line in result.stdout.splitlines():
            record = json.loads(line)
            if record["type"] == "result":
                rows.append(record)
                continue
            assert record["type"] == "summary" and record["count"] == len(rows), record
            assert record["logical_digest"]
            assert all(r["request"] == record["request"] and
                       r["logical_digest"] == record["logical_digest"] for r in rows)
            expected = all_gaps if record["scope"] in (None, "build") else image_gaps
            gaps = record["gaps"]
            assert [gap["id"] for gap in gaps[:len(expected)]] == expected
            if not rows and record["query_complete"]:
                assert record["status"] == "unknown"
                gap, = gaps[len(expected):]
                assert gap["code"] == "no_matching_record" and gap["needed"]
                assert gap["scope"] == record["scope"]
                assert gap["image_id"] == (None if record["scope"] == "build" else image)
                assert gap["evidence_id"] is None
            else:
                assert len(gaps) == len(expected)
            if record["scope"] == image:
                assert [r["image_id"] for r in record["inventory"]] == [image]
            responses.append((rows, record))
            rows = []
        assert not rows and len(responses) == len(requests)
        return responses

    verify = {"request": "s", "question": "verify-build", "scope": image}
    lookup = dict(verify, request="definition", question="lookup-definition")
    *invalid, missing, unproven, verified, covered = send(
        b"{", b'{"request":"\xff"}', b" " * (1024 * 1024) + b"{}",
        dict(lookup, limit=0), dict(lookup, unsupported=True),
        dict(lookup, scope="build", name="not-a-symbol' OR 1=1 --"),
        dict(lookup, question="explain-presence", definition_id="no-such-definition"),
        verify, dict(verify, request="coverage", question="explain-coverage"))
    for rows, summary in invalid:
        assert not rows and not summary["query_complete"] and summary["status"] == "error"
    assert missing[0] == [] and missing[1]["status"] == "unknown" and missing[1]["query_complete"]
    assert "definition" in missing[1]["gaps"][-1]["needed"].lower()
    assert not unproven[0] and unproven[1]["status"] == "unknown"
    assert "exhaustive removal" in unproven[1]["gaps"][-1]["needed"]
    assert verified[1]["request"] == "s" and verified[1]["query_complete"]
    assert len(verified[0]) == 1
    if pairs == ("matched", "matched"):
        assert verified[1]["status"] == "matched"
    assert [row["coverage_id"] for row in covered[0]] == coverage

    by_id, presence = send(dict(lookup, id=target),
                           dict(lookup, question="explain-presence", definition_id=target))
    for rows, summary in (by_id, presence):
        assert summary["query_complete"]
        assert [(r["definition_id"], r["instance_id"]) for r in rows] == instances
        assert all(r["presence"] == "unknown" for r in rows
                   if r["instance_attribution"] != "exact")
    if spelling:
        named, = send(dict(lookup, name=spelling[0]))
        assert {row["definition_id"] for row in named[0]} == named_ids
    if mixed and pairs == ("matched", "matched"):
        request = dict(lookup, question="explain-presence", name=mixed[0])
        full, first = send(request, dict(request, limit=1))
        assert {row["presence"] for row in full[0]} == {"present", "unknown"}
        assert full[1]["status"] == first[1]["status"] == "present"
        assert not first[1]["query_complete"]
        second, = send(dict(request, limit=1, continuation=first[1]["continuation"]))
        assert second[1]["status"] == "present"

    for record in (span, point):
        if not record:
            continue
        source_id, line_id, line, start, *end = record
        request = dict(verify, question="lookup-source", source_id=source_id, line=line)
        inside, outside = send(dict(request, col=start + 1 if end else start),
                               dict(request, col=(end[0] if end else start) + 1))
        assert line_id in {r["line_id"] for r in inside[0]}
        assert line_id not in {r["line_id"] for r in outside[0]}
    if multiline:
        source_id, line_id, first_line, start, last_line, end_col = multiline
        request = dict(verify, question="lookup-source", source_id=source_id)
        checks = send(dict(request, line=first_line, col=start - 1),
                      dict(request, line=first_line, col=start + 1),
                      dict(request, line=last_line, col=end_col - 1),
                      dict(request, line=last_line, col=end_col + 1))
        assert [line_id in {r["line_id"] for r in rows} for rows, _ in checks] == [
            False, True, True, False]

    if unlinked:
        source_id, definition_id, instance_id, line, col = unlinked
        request = dict(verify, question="lookup-source", source_id=source_id, line=line)
        if col:
            request["col"] = col
        direct, discriminated = send(request, dict(request, discriminator=0))
        match, = [r for r in direct[0] if (r["definition_id"], r["instance_id"]) ==
                  (definition_id, instance_id)]
        assert match["provenance"] == "declaration" and match["line_id"] is None
        assert not any(r["provenance"] == "declaration" for r in discriminated[0])

    if source:
        source_id, path, mapped, digest, unit, context, compilation, evidence = source
        request = dict(verify, request="source", question="lookup-source", source_id=source_id,
                       unit_id=unit)
        for key, value in (("path", mapped or path), ("digest", digest), ("context", context)):
            if value:
                request[key] = value
        rows, summary = send(request)[0]
        assert summary["query_complete"] and rows
        raw = [r for r in rows if r["provenance"] == "line_span"]
        assert [(r["line_id"], r["instance_id"], r["attribution"]) for r in raw] == [
            (line, instance, attr or "unavailable") for line, instance, attr, *_ in links]
        locations = {}
        for _, instance, _, begin, end, col, last_col in links:
            if instance:
                locations.setdefault(instance, []).append((begin, end or begin, col, last_col))

        def represented(instance, line, column):
            for begin, end, start_col, end_col in locations.get(instance, []):
                if not line:
                    return True
                if not begin or not begin <= line <= end:
                    continue
                if not column:
                    return True
                if line == begin and (not start_col or column < start_col):
                    continue
                if line < end or (end_col and column <= end_col):
                    return True
                if not end_col and line == begin and column == start_col:
                    return True
            return False

        declared = [r for r in rows if r["provenance"] == "declaration"]
        assert [(r["definition_id"], r["instance_id"], r["line"], r["col"],
                 r["definition_evidence_id"]) for r in declared] == [
            d for d in declarations if not represented(d[1], d[2], d[3])]
        assert all(r[k] is None for r in declared for k in
                   ("line_id", "line_evidence_id", "start", "end", "discriminator"))
        assert len(rows) == max(1, len(raw) + len(declared))
        if not links and not declarations:
            assert rows[0]["provenance"] == "source"

        page = dict(request, limit=max(1, len(rows) // 2))
        paged = []
        while len(paged) < len(rows):
            chunk, summary = send(page)[0]
            assert chunk
            paged.extend(chunk)
            if summary["query_complete"]:
                break
            page["continuation"] = summary["continuation"]
        assert summary["query_complete"] and paged == rows
        expected = (compilation if compilation in ("compiled", "excluded") and evidence is not None
                    else "unknown")
        assert all(r["compilation"] == expected for r in rows)
        wrong_path = basename(mapped or path or "file")
        if not wrong_path or wrong_path in (path, mapped):
            wrong_path = "nonexistent-root\\" + wrong_path
        misses = send(
            dict(request, path=wrong_path),
            dict(request, digest="0" * 64 if digest != "0" * 64 else "1" * 64),
            dict(request, unit_id=unit + "-other"),
            dict(request, context=(context or "") + "-other"))
        for rows, summary in misses:
            assert not rows and summary["status"] == "unknown"
            assert "source" in summary["gaps"][-1]["needed"].lower()
        if links and links[0][3]:
            line = links[0][3]
            rows, _ = send(dict(request, line=line))[0]
            assert [(r["line_id"], r["instance_id"]) for r in rows if r["line_id"]] == [
                (lid, iid) for lid, iid, _, start, end, *_ in links
                if start is not None and start <= line <= (end if end is not None else start)]

    page = dict(lookup, limit=1)
    first, repeat = send(page, dict(reversed(list(page.items()))))
    assert first == repeat
    assert [(r["definition_id"], r["instance_id"]) for r in first[0]] == definitions[:1]
    if len(definitions) > 1:
        assert not first[1]["query_complete"]
        resume = dict(page, continuation=first[1]["continuation"])
        second, *rejected = send(
            dict(resume, request="next"), dict(resume, scope="build"), dict(resume, id=target),
            dict(resume, limit=2), dict(resume, question="explain-presence"),
            dict(resume, continuation=resume["continuation"] + "0"))
        assert [(r["definition_id"], r["instance_id"]) for r in second[0]] == definitions[1:2]
        assert second[1]["query_complete"] == (len(definitions) == 2)
        for rows, summary in rejected:
            assert not rows and summary["status"] == "error" and not summary["query_complete"]
    check_external_target_queries(exe)
