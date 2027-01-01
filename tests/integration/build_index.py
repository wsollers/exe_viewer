"""End-to-end publication checks. Only the index CLI is executed."""

from contextlib import closing
import hashlib
from itertools import zip_longest
import json
from ntpath import basename, splitext
from pathlib import Path
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile

from index_observations import check_counter_oracle, check_observations
from index_query import check_queries


def database(output):
    return closing(sqlite3.connect((output / "index.sqlite").resolve().as_uri() + "?mode=ro", uri=True))


def check_bulk_lookups(graph):
    # One site, signature and slot per body. Bound VM work, not wall time:
    # rescanning all sites per signature or all slots per body is quadratic.
    with database(graph) as source, closing(sqlite3.connect(":memory:")) as db:
        source.backup(db)
        db.execute("CREATE TEMP TABLE keys(id TEXT PRIMARY KEY, stop TEXT)")
        db.executemany("INSERT INTO keys VALUES(?,?)", [(f"{i:016x}", f"{i+1:016x}") for i in range(0x2000, 0x2400)])
        db.executescript("""
            INSERT INTO body(id,image_id) SELECT id,'image-1' FROM keys;
            INSERT INTO body_range(body_id,start,end) SELECT id,id,stop FROM keys;
            INSERT INTO instance(id,body_id,start,kind) SELECT id,id,id,'standalone' FROM keys;
            INSERT INTO debug_signature(image_id,instance_id,kind,pointer,evidence_id)
                SELECT 'image-1',id,'function',0,id FROM keys;
            INSERT INTO abi_formal(signature_id,ordinal,role) SELECT id,0,'formal' FROM keys;
            INSERT INTO transfer(image_id,site,target,kind) SELECT 'image-1',id,id,'direct_call' FROM keys;
            INSERT INTO call_site(image_id,site,target) SELECT 'image-1',id,id FROM keys;
            INSERT INTO slot_record(image_id,slot,target,evidence_id) SELECT 'image-1',id,id,id FROM keys;
        """)
        db.set_progress_handler(lambda: 1, 1_000_000)
        assert db.execute("""SELECT reason,count(*) FROM actual_argument
                             GROUP BY reason""").fetchall() == [("missing_reaching_value", 1024)]
        rows = db.execute("SELECT * FROM address_taken ORDER BY image_id,site")
        assert [r[1] for r in rows if r[3] == "vtable" and r[1] == r[5]] == [
            f"{i:016x}" for i in range(0x2000, 0x2400)]


def check_static_callers(produce, request, root):
    # Freestanding x64 PE: three disjoint runtime functions tile .text exactly.
    # Entry calls the second body; the third has no incoming call.
    data = bytearray(0x600)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 60, 0x40)
    struct.pack_into("<4sHH12xHH", data, 0x40, b"PE", 0x8664, 2, 240, 0x22)
    opt = 0x58
    struct.pack_into("<H", data, opt, 0x20b)
    struct.pack_into("<IIQII", data, opt + 16, 0x1000, 0x1000, 0x140000000, 0x1000, 0x200)
    struct.pack_into("<II", data, opt + 56, 0x3000, 0x200)
    struct.pack_into("<I", data, opt + 108, 16)
    struct.pack_into("<II", data, opt + 112 + 3 * 8, 0x2000, 36)
    for i, (name, size, flags) in enumerate(((b".text", 9, 0x60000020), (b".rdata", 512, 0x40000040))):
        struct.pack_into("<8sIIII12xI", data, opt + 240 + 40 * i, name, size, 0x1000 * (i + 1),
                         512, 0x200 * (i + 1), flags)
    data[0x200:0x209] = bytes.fromhex("e8 01 00 00 00 c3 90 c3 c3")
    for i, (begin, end) in enumerate(((0, 6), (6, 8), (8, 9))):
        struct.pack_into("<III", data, 0x400 + 12 * i, 0x1000 + begin, 0x1000 + end, 0x2040)
    data[0x440] = 1

    def publish(label, contents, *options, other=()):
        image = root / (label + ".exe")
        image.write_bytes(contents)
        row = dict(id="image-1", path=str(image), sha256=hashlib.sha256(contents).hexdigest())
        manifest = root / (label + ".json")
        manifest.write_text(json.dumps(dict(id="build", variant="test", revision="one",
                                            images=[row, *other])), encoding="utf-8")
        return produce(label, *options, inputs=["--manifest", manifest])[0]

    def census(index, offset=6):
        row, summary = request(index, question="no-other-callers", rva=f"{0x1000 + offset:016x}")
        assert summary["query_complete"]
        assert bool(row["no_other_callers"]) == (row["status"] == "matched") == (row["reason"] is None)
        return row

    complete = publish("static", data, "--timings", "phases")
    check_bulk_lookups(complete)
    entry, _ = request(complete, question="roots", kind="entry")
    assert entry["evidence_scope"] == "audited_image"
    row = census(complete)
    assert row["no_other_callers"] and row["reference_count"] == 1, row
    assert row["proof_scope"] == "pinned_static_body_entries" and "ordinary_returns" in row["assumptions"]
    assert census(complete, 8)["no_other_callers"]
    assert census(complete, 0)["reason"] == "address_or_root_exposure"
    call, _ = request(complete, question="call-targets", site="0000000000001000")
    assert call["argument_gap"] == "missing_signature"
    assert call["argument_signatures"] == call["actual_arguments"] == []
    assert request(complete, question="callback-invocations", site=call["site"])[-1]["status"] == "unknown"
    assert request(complete, question="callback-invocations", site=call["site"],
                   registration_site=call["site"])[-1]["status"] == "error"
    assert request(complete, question="virtual-paths", site="1000")[-1]["status"] == "error"
    inventory, _ = request(complete, question="caller-inventory")
    assert inventory["call_sites"] == inventory["roots"] == 1 and not inventory["open_sites"]
    with database(complete) as db, closing(sqlite3.connect(":memory:")) as missing:
        db.backup(missing)
        for change in ("DELETE FROM coverage WHERE family='code_addresses'",
                       "DELETE FROM coverage WHERE family='caller_inventory'",
                       "UPDATE coverage SET complete=0 WHERE family='data_slots'",
                       "DELETE FROM image_family WHERE family='dependencies'",
                       "UPDATE coverage SET skipped=1 WHERE family='call'",
                       "DELETE FROM caller_scan"):
            missing.execute(change)
            assert not missing.execute("SELECT 1 FROM caller_census WHERE no_other_callers").fetchone(), change
            missing.rollback()
        missing.execute("DELETE FROM caller_totals")
        assert missing.execute("SELECT reason FROM caller_census WHERE body_id=?",
                               (row["body_id"],)).fetchone() == ("missing_caller_coverage",)

    partial = publish("subset", data, "--mode", "functions")
    assert census(partial)["reason"] == "function_scope_only"
    absent = publish("missing-provider", data, other=[dict(id="other", path="missing.exe")])
    assert census(absent)["blocking_image_id"] == "other"
    changed = data.copy()
    struct.pack_into("<Q", changed, 0x480, 0x140001007)  # Interior, not just the entry.
    exposed = publish("exposed", changed)
    assert census(exposed)["reason"] == "address_or_root_exposure"
    assert census(exposed, 8)["no_other_callers"]
    changed = data.copy()
    changed[0x200:0x205] = bytes.fromhex("ff d0 90 90 90")
    indirect = publish("indirect", changed)
    assert census(indirect)["reason"] == "open_call_targets"
    changed = data.copy()
    changed[0x205] = 0x90
    assert census(publish("fallthrough", changed))["reason"] == "possible_fallthrough"
    changed = data.copy()
    struct.pack_into("<II", changed, opt + 112 + 8, 0x2080, 40)
    struct.pack_into("<III", changed, 0x48c, 0x20c0, 0x20e0, 0)
    changed[0x4c0:0x4cb] = b"static.exe\0"  # Empty thunk table, still a dependency.
    dependent = publish("dependency", changed)
    dep, _ = request(dependent, question="dependencies")
    assert dep["library"] == "static.exe" and dep["reason"] == "provider_not_listed"
    assert int(dep["file_offset"], 16) == 0x480
    assert census(dependent)["reason"] == "provider_boundary"
    provider = dict(id="provider", path="static.exe", sha256=hashlib.sha256(data).hexdigest())
    paired = publish("listed", changed, other=[provider])
    dep, _ = request(paired, question="dependencies")
    assert dep["provider_image_id"] == "provider" and dep["reason"] == "provider_candidate_only"
    assert census(paired)["reason"] == "provider_boundary"
    duplicate = publish("ambiguous", changed, other=[provider, dict(provider, id="another")])
    a, b, _ = request(duplicate, question="dependencies")
    assert [a["provider_image_id"], b["provider_image_id"]] == ["another", "provider"]
    assert a["reason"] == b["reason"] == "ambiguous_provider"

    # Three functions walk 40,000 words each. The ranges overlap, so together
    # they hold more cells than the image has words, plus one full table.
    cells = 40000
    large = data[:0x400] + bytearray(0x200 + cells * 8)
    struct.pack_into("<I", large, opt + 56, 0x2000 + 0x1000 * (len(large) // 0x1000 + 1))
    struct.pack_into("<I", large, opt + 248, 0x90)
    struct.pack_into("<II", large, opt + 288, 0x200 + cells * 8, 0x2000)
    struct.pack_into("<I", large, opt + 296, 0x200 + cells * 8)
    large[0x200:0x290] = b"\xcc" * 0x90
    large[0x440] = 1
    for i in range(3):
        start, table = 0x1000 + 48 * i, 0x2100 + 8 * i
        code = b"\x48\x8d\x05" + struct.pack("<i", table - start - 7)
        code += b"\x4c\x8d\x15" + struct.pack("<i", table + cells * 8 - start - 14)
        # loop: cmp [rax],ecx; je found; add rax,8; cmp rax,r10; jne loop; ret; found: call [rax]; ret
        code += bytes.fromhex("39 08 74 0a 48 83 c0 08 4c 39 d0 75 f3 c3 ff 10 c3")
        large[0x200 + 48 * i:0x200 + 48 * i + len(code)] = code
        struct.pack_into("<III", large, 0x400 + 12 * i, start, start + len(code), 0x2040)
    with database(publish("table-cells", large, "--mode", "functions")) as db:
        assert db.execute("SELECT count(*) FROM pointer_extent").fetchone() == (3,)
        lost = db.execute("SELECT start FROM gap WHERE family='data_slots' AND code='table_cell_limit'").fetchall()
        assert lost == [("0000000000002110",)], lost


def check_provider_metadata(call, produce, request, root, elf):
    capabilities = json.loads(call("--capabilities", codes=(0,)).stdout)["provider-metadata"]
    assert capabilities["version"] == 2 and capabilities["max_stub_probes"] is None
    assert capabilities["stub_probes"] == "distinct_unowned_rvas" and capabilities["direct_jump_chains"]
    manifest = root / "metadata.json"
    provider = dict(id="provider", path="static.exe", extraction="metadata")
    consumer = dict(id="image-1", path="dependency.exe")

    def write(images):
        manifest.write_text(json.dumps(dict(id="metadata", variant="pe", revision="one",
                                            images=images)), encoding="utf-8")

    for label, row, mode, reason in (
            ("audit", provider, "audit", "requires --mode functions"),
            ("unknown", dict(provider, extraction="fast"), "functions", "expected image extraction"),
            ("elf", dict(provider, path=str(elf)), "functions", "requires a PE provider")):
        write([consumer, row])
        out = root / ("invalid-provider-" + label)
        result = call("export", "--manifest", manifest, "--mode", mode, "--threads", "4",
                      "--output", out, codes=(1,))
        assert reason in result.stderr and not (out / "manifest.json").exists(), result.stderr

    def publish(name, row):
        write([consumer, row])
        return produce("provider-" + name, "--mode", "functions", "--threads", "4",
                       inputs=["--manifest", manifest])

    full, default = publish("default", dict(id="provider", path="static.exe"))
    explicit, named = publish("full", dict(provider, extraction="full"))
    # The manifest digest is itself build evidence, so it changes between these two plans.
    for key in ("inputs", "coverage", "counts", "gaps"):
        assert named[key] == default[key], key
    with database(full) as a, database(explicit) as b:
        assert b.execute("SELECT 1 FROM call_site WHERE image_id='provider'").fetchone()
        sql = "SELECT * FROM transfer ORDER BY image_id,site"
        assert a.execute(sql).fetchall() == b.execute(sql).fetchall()
    partial, quick = publish("partial", provider)
    assert quick["plan"] != named["plan"] and not quick["complete"]
    dep, _ = request(partial, question="dependencies")
    assert dep["provider_image_id"] == "provider"
    with database(partial) as db:
        assert not db.execute("SELECT 1 FROM transfer WHERE image_id='provider'").fetchone()
        assert db.execute("SELECT reason FROM unscanned WHERE image_id='provider'").fetchall() == [
            ("provider_metadata_only",)]
        assert db.execute("SELECT read FROM coverage WHERE family='stub_probes' AND image_id='provider'").fetchone() == (0,)
    wrong, _ = publish("wrong", dict(provider, sha256="0" * 64))
    with database(wrong) as db:
        assert db.execute("SELECT status FROM image WHERE id='provider'").fetchone() == ("mismatched",)
        assert not db.execute("SELECT 1 FROM root WHERE image_id='provider'").fetchone()

    # Place the imports and a real RTTI-backed virtual table after enough
    # distinct named exports to exhaust the former per-image probe allowance.
    early = 4096
    data = bytearray((root / "static.exe").read_bytes())
    stubs, raw = 0x15000, 0x13400
    data.extend(bytes(raw - len(data)) + b"\xc3" * 0x2000)
    opt = 0x58
    struct.pack_into("<H", data, 0x46, 3)
    struct.pack_into("<I", data, opt + 56, stubs + 0x2000)
    struct.pack_into("<II", data, opt + 112, 0x2100, 40)
    struct.pack_into("<III", data, opt + 288, 0x13000, 0x2000, 0x13000)
    struct.pack_into("<8sIIII12xI", data, opt + 320, b".stubs", 0x2000, stubs, 0x2000, raw, 0x60000020)
    decoy, wanted, delayed, last, suffix = range(stubs + 0x1100, stubs + 0x1150, 16)
    names = [f"N{i:04}" for i in range(early)] + ["WANTED", "Wanted", "Wanted2"]
    entries = [0x1000, stubs, *range(stubs + 5, stubs + 4 + early), decoy, wanted, wanted, delayed, last]
    # .rdata starts at RVA 0x2000, file offset 0x400.
    pointers, ordinals, strings = 0x6200, 0xa300, 0xc400
    struct.pack_into("<IIIIII", data, 0x510, 1, len(entries), len(names), 0x2140, pointers, ordinals)
    for i, rva in enumerate(entries):
        struct.pack_into("<I", data, 0x540 + i * 4, rva)
    for i, name in enumerate(names):
        struct.pack_into("<I", data, pointers - 0x1c00 + 4 * i, strings + 8 * i)
        struct.pack_into("<H", data, ordinals - 0x1c00 + 2 * i, i + 1)
        struct.pack_into("<8s", data, strings - 0x1c00 + 8 * i, name.encode("ascii"))
    virtual, other, cycle, back, rejected = range(stubs + 0x1200, stubs + 0x1250, 16)
    truncated = stubs + 0x1fff
    data[-1] = 0xe9  # No file-backed displacement.
    jumps = {stubs: 0x1006, decoy: 0x1006, wanted: 0x1006, delayed: 0x1006, last: suffix,
             virtual: other, other: suffix, suffix: 0x1006, cycle: back, back: cycle, rejected: stubs + 5}
    for rva, dest in jumps.items():
        struct.pack_into("<Bi", data, raw + rva - stubs, 0xe9, dest - rva - 5)
    # MSVC x64: the callable prefix ends at the adjacent type descriptor.
    # Only the table reaches `virtual`. Its chain converges with an ordinal import.
    slots = [virtual, virtual, wanted, cycle, rejected, stubs + 5, truncated, truncated]
    td, base = 0x14800, 0x140000000
    off = td - 0x1c00
    struct.pack_into("<11s", data, off + 16, b".?AVLeaf@@")
    struct.pack_into("<III", data, off + 40, 1, td + 48, td + 56)
    struct.pack_into("<IIIi", data, off + 56, td, 0, 0, -1)
    struct.pack_into("<6I", data, off + 80, 1, 0, 0, td, td + 32, td + 80)
    for i, rva in enumerate([td + 80, *slots]):
        struct.pack_into("<Q", data, off - 8 * (len(slots) + 1 - i), base + rva)
    (root / "stubs.dll").write_bytes(data)
    # The same entry is owned in each file. Only the provider's late jumps
    # should add candidates, and the two names at one RVA need just one probe.
    client = bytearray((root / "dependency.exe").read_bytes())
    client[0x4c0:0x4cb] = b"StUbS.DLL\0\0"
    struct.pack_into("<I", client, 0x480, 0x20a8)
    for slot in (0x4a8, 0x4e0):
        struct.pack_into("<Q", client, slot, (1 << 63) | len(entries))
    client[0x200:0x206] = b"\xff\x15" + struct.pack("<i", 0x20e0 - 0x1006)
    struct.pack_into("<II", client, opt + 112, 0x2100, 40)
    struct.pack_into("<IIII", client, 0x510, 1, 1, 0, 0x2140)
    struct.pack_into("<I", client, 0x540, 0x1000)
    (root / "client.exe").write_bytes(client)
    by_name = client.copy()
    struct.pack_into("<H7s", by_name, 0x5b0, 0, b"Wanted")
    for slot in (0x4a8, 0x4e0):
        struct.pack_into("<QQ", by_name, slot, 0x21b0, (1 << 63) | 1)
    struct.pack_into("<II", by_name, opt + 112 + 13 * 8, 0x2160, 64)
    struct.pack_into("<IIIII", by_name, 0x560, 1, 0x20c0, 0, 0x21d0, 0x21c0)
    for slot in (0x5c0, 0x5d0):
        struct.pack_into("<Q", by_name, slot, (1 << 63) | (len(entries) - 1))
    (root / "named.exe").write_bytes(by_name)
    images = [dict(provider, path="stubs.dll"), dict(consumer, path="client.exe"),
              dict(id="named", path="named.exe")]

    write(images)
    inputs = ["--manifest", manifest]
    graph, serial = produce("provider-serial", "--mode", "functions", "--threads", "1", inputs=inputs)
    workers, parallel = produce("provider-parallel", "--mode", "functions", "--threads", "4", "--shards", "2",
                                inputs=inputs)
    assert serial["logical_digest"] == parallel["logical_digest"] and not serial["complete"]
    assert serial["coverage"] == parallel["coverage"] and serial["counts"] == parallel["counts"]
    start, target = "0000000000001000", "0000000000001006"
    distinct = len(set(entries[1:]) | set(slots) | set(jumps))
    probes, = [c for c in serial["coverage"] if c["image"] == "provider" and c["family"] == "stub_probes"]
    assert probes["read"] == distinct and probes["emitted"] == len(jumps) and probes["complete"], probes

    def check_probes(db):
        assert db.execute("""SELECT read,emitted,coalesced,complete FROM family_status
            WHERE image_id='provider' AND family='stub_probes'""").fetchone() == (
                distinct, len(jumps), distinct - len(jumps), 1)
        assert not db.execute("SELECT 1 FROM gap WHERE code='provider_probe_limit'").fetchone()
        assert set(db.execute("SELECT site,target FROM transfer WHERE image_id='provider'")) == {
            (f"{rva:016x}", f"{dest:016x}") for rva, dest in jumps.items()}
        assert set(db.execute("""SELECT start,target,resolution FROM thunk WHERE image_id='provider'
            AND resolution='unresolved'""")) == {(f"{rva:016x}", None, "unresolved") for rva in (cycle, back)}
        assert set(db.execute("""SELECT name,ordinal,target FROM export_binding
            WHERE module_image_id='provider' AND thunk_id IS NOT NULL""")) == {
            ("N0000", 2, target), ("WANTED", len(entries) - 4, target),
            ("Wanted", len(entries) - 3, target), ("Wanted2", len(entries) - 2, target),
            ("", len(entries) - 1, target), ("", len(entries), target)}
        assert db.execute("""SELECT count(*) FROM root
                             WHERE image_id='provider' AND kind='export'""").fetchone() == (len(entries),)
        assert set(db.execute("SELECT image_id,raw_target,target FROM import_binding")) == {
            ("image-1", f"{last:016x}", target), ("named", f"{wanted:016x}", target)}
        assert set(db.execute("""SELECT s.delay_load,b.raw_target,b.target FROM import_body b
            JOIN import_slot s ON s.evidence_id=b.import_id WHERE b.image_id='named'""")) == {
            (0, start, start), (0, f"{wanted:016x}", target), (1, f"{delayed:016x}", target)}

    with database(graph) as db:
        check_probes(db)
        body, = db.execute("SELECT body_id FROM body_entry WHERE image_id='provider' AND entry=?", (target,)).fetchone()
        assert db.execute("""SELECT target,thunk,final_target,body_id FROM vtable_slot
            WHERE image_id='provider' AND raw_name='.?AVLeaf@@' ORDER BY slot_index""").fetchall() == [
                (f"{rva:016x}", f"{rva:016x}", target, body) for rva in slots[:3]] + [
                (f"{cycle:016x}", f"{cycle:016x}", None, None),
                (f"{rejected:016x}", f"{rejected:016x}", f"{stubs + 5:016x}", None),
                *((f"{rva:016x}", None, f"{rva:016x}", None) for rva in slots[5:])]
    slot_query = dict(question="address-uses-of", scope="provider", body_id=body)
    *rows, summary = request(graph, **slot_query)
    assert request(workers, **slot_query) == [*rows, summary]
    uses = [r for r in rows if r["kind"] == "vtable"]
    assert [(r["site"], r["raw_target"], r["target"], r["body_id"]) for r in uses] == [
        (f"{td - 8 * (len(slots) - i):016x}", f"{rva:016x}", target, body) for i, rva in enumerate(slots[:3])]
    assert all(r["thunk_evidence_id"] and r["evidence_scope"] == "provider_metadata" for r in uses)
    assert any(g["code"] == "provider_metadata_only" for g in summary["gaps"])
    for selectors in (dict(question="roots", kind="entry"), dict(question="address-uses-of", rva=start)):
        *rows, summary = request(graph, scope="build", **selectors)
        assert {(r["image_id"], r["evidence_scope"]) for r in rows} == {
            ("image-1", "recorded_functions"), ("named", "recorded_functions"), ("provider", "provider_metadata")}
        assert not any(g["code"] == "provider_probe_limit" for g in summary["gaps"])
    for selectors in (dict(question="call-targets", scope="build", site=start),
                      dict(question="call-targets", scope="image-1", site=start),
                      dict(question="call-targets", scope="named", site=start),
                      dict(question="call-targets", scope="provider", site=start),
                      dict(question="caller-inventory"), dict(question="no-other-callers", rva=start)):
        *rows, summary = request(graph, gap_detail="grouped", **selectors)
        assert summary["status"] != "error", summary
        assert not any(g["code"] == "provider_probe_limit" for g in summary["gaps"])
        scope = selectors.get("scope")
        if scope in ("build", "image-1", "named"):
            assert {r["image_id"] for r in rows} == ({"image-1", "named"} if scope == "build" else {scope})
            for row in rows:
                asked = row["requested_import"]
                assert (asked["name"], asked["ordinal"]) == (
                    ("Wanted", None) if row["image_id"] == "named" else (None, len(entries)))
                assert {t["target_image_id"] for t in row["targets"]} == {"provider"}
                assert row["proof_status"] == "open" and row["flow_status"] == "inferred"

    # A metadata importer also reaches WANTED (not Wanted), without displacing
    # the full clients' requests or changing discovery in the provider.
    pressure = bytearray((root / "dependency.exe").read_bytes())
    pressure.extend(bytes(0x8800 - len(pressure)))
    struct.pack_into("<I", pressure, opt + 56, 0xb000)
    struct.pack_into("<III", pressure, opt + 288, 0x8400, 0x2000, 0x8400)
    struct.pack_into("<I", pressure, 0x490, 0x2200)
    struct.pack_into("<11s", pressure, 0x4c0, b"stubs.dll")
    for i in range(early + 1):
        struct.pack_into("<Q", pressure, 0x600 + i * 8, (1 << 63) | (i + 2))
    (root / "pressure.dll").write_bytes(pressure)
    write([dict(provider, id="pressure", path="pressure.dll"), *reversed(images)])
    crowded, _ = produce("provider-pressure", "--mode", "functions", "--threads", "4", inputs=inputs)
    with database(crowded) as db:
        check_probes(db)
        assert db.execute("SELECT count(*) FROM import_slot WHERE image_id='pressure'").fetchone() == (early + 1,)
        assert set(db.execute("SELECT raw_target FROM import_body WHERE image_id='pressure'")) == {
            (f"{stubs:016x}",), (f"{decoy:016x}",)}

    # Same DLL name and machine, different forwarders for the requested ordinal.
    # Each forwarded key can land in either DLL. Replacing `last` with a
    # forwarder removes one probe, but the virtual slot still reaches `suffix`.
    dual = client.copy()
    for slot in (0x4b0, 0x4e8):
        struct.pack_into("<Q", dual, slot, (1 << 63) | 65535)
    (root / "dual.exe").write_bytes(dual)
    copies = [dict(id="dual", path="dual.exe")]
    for folder, filename, forward in (("left", "stubs.dll", "stubs.Wanted"),
                                      ("right", "STUBS.DLL", f"stubs.#{len(entries) - 1}")):
        copy = data.copy()
        struct.pack_into("<I", copy, opt + 116, 0x40)
        struct.pack_into("<24s", copy, 0x528, forward.encode("ascii"))
        struct.pack_into("<I", copy, 0x540 + 4 * (len(entries) - 1), 0x2128)
        (root / folder).mkdir()
        (root / folder / filename).write_bytes(copy)
        copies.append(dict(provider, id=folder, path=f"{folder}/{filename}"))
    # The manifest hash changes with order. Compare the actual bindings and coverage.
    for threads, items in ((1, copies), (4, copies[::-1])):
        write(items)
        both, _ = produce(f"provider-copies-{threads}", "--mode", "functions", "--threads", str(threads),
                          inputs=inputs)
        with database(both) as db:
            assert set(db.execute("""SELECT image_id,read,emitted,complete FROM family_status
                WHERE family='stub_probes' AND image_id IN ('left','right')""")) == {
                (image, distinct - 1, len(jumps) - 1, 1) for image in ("left", "right")}
            assert not db.execute("SELECT 1 FROM gap WHERE code='provider_probe_limit'").fetchone()
            assert db.execute("""SELECT module_image_id,target_image_id,raw_target,target,verified
                FROM import_binding WHERE image_id='dual' ORDER BY module_image_id,target_image_id""").fetchall() == [
                (source, dest, f"{rva:016x}", target, 0)
                for source, rva in (("left", wanted), ("right", delayed)) for dest in ("left", "right")]
            assert db.execute("""SELECT b.body_id FROM import_slot s LEFT JOIN import_body b
                ON b.import_id=s.evidence_id WHERE s.image_id='dual' AND s.ordinal=65535""").fetchall() == [(None,)]

    # outer -> client -> proxy!#1 -> ... -> the last ordinal in stubs.dll.
    # The next ordinal needs 33 hops; another goes to an unrelated DLL.
    proxy = bytearray((root / "static.exe").read_bytes()) + bytearray(0x400)
    struct.pack_into("<II", proxy, opt + 288, 0x600, 0x2000)
    struct.pack_into("<I", proxy, opt + 296, 0x600)
    struct.pack_into("<II", proxy, opt + 112, 0x2100, 0x500)
    hops = ["proxy.next", *(f"proxy.#{i}" for i in range(3, 33)),
            f"stubs.#{len(entries)}", "proxy.#1", f"noise.#{len(entries)}", "proxy.#35"]
    struct.pack_into("<IIIIII", proxy, 0x510, 1, len(hops), 1, 0x2140, 0x21e0, 0x21e4)
    struct.pack_into("<IH5s", proxy, 0x5e0, 0x21e6, 1, b"next")
    for i, hop in enumerate(hops):
        struct.pack_into("<I", proxy, 0x540 + 4 * i, 0x2200 + 16 * i)
        struct.pack_into("<16s", proxy, 0x600 + 16 * i, hop.encode("ascii"))
    (root / "proxy.dll").write_bytes(proxy)
    (root / "noise.dll").write_bytes(data)

    def importing(file, library, ordinal):
        image = client.copy()
        struct.pack_into("<16s", image, 0x4c0, library.encode("ascii"))
        for slot in (0x4a8, 0x4e0):
            struct.pack_into("<Q", image, slot, (1 << 63) | ordinal)
        (root / file).write_bytes(image)
        return dict(id=Path(file).stem, path=file, sha256=hashlib.sha256(image).hexdigest())

    images = [importing("outer.exe", "client.exe", 1), importing("client.exe", "proxy.dll", 1),
              importing("long.exe", "proxy.dll", 33), importing("cycle.exe", "proxy.dll", 35),
              dict(id="proxy", path="proxy.dll", extraction="metadata"),
              dict(provider, path="stubs.dll"), dict(provider, id="noise", path="noise.dll")]
    manifest.write_text(json.dumps(dict(id="chain", variant="pe", revision="one", images=images)), encoding="utf-8")
    chain, metadata = produce("provider-chain", "--mode", "functions", "--threads", "4", inputs=inputs)
    with database(chain) as db:
        assert not db.execute("SELECT 1 FROM gap WHERE code='provider_probe_limit'").fetchone()
        assert db.execute("""SELECT image_id,target_image_id,raw_target,target FROM import_body
            WHERE image_id IN ('client','long','cycle')""").fetchall() == [
            ("client", "provider", f"{last:016x}", target)]
        assert set(db.execute("SELECT site FROM transfer WHERE image_id='noise'")) == {
            (f"{rva:016x}",) for rva in jumps}
        body, = db.execute("SELECT body_id FROM body_entry WHERE image_id='outer' AND entry=?", (start,)).fetchone()
    # A retained index can still carry real losses from the old probe budget.
    historical = root / "historical-provider"
    historical.mkdir()
    path = historical / "index.sqlite"
    shutil.copyfile(chain / path.name, path)
    with closing(sqlite3.connect(path)) as db:
        db.execute("""INSERT INTO gap SELECT id,image_id,scope,family,'provider_probe_limit',
            'Full extraction; provider stub candidate limit=4096',NULL,NULL,evidence_id
            FROM coverage WHERE family='stub_probes' AND image_id IN ('provider','noise')""")
        db.commit()
    metadata["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    (historical / "manifest.json").write_text(json.dumps(metadata), encoding="utf-8")
    walk = dict(question="walk-functions", direction="callees", scope="outer", body_id=body)
    for query, expected in (
            (dict(question="call-targets", scope="client", site=start), ["provider"]),
            (dict(question="candidates-for-site", scope="client", site=start), ["provider"]),
            (dict(question="pointer-writes", scope="client", site=start), ["provider"]),
            (dict(question="call-targets", scope="client", site="0000000000001006"), []),
            (dict(question="call-targets", scope="long", site=start), []),
            (dict(question="call-targets", scope="cycle", site=start), []),
            (dict(walk, depth=1), []), (dict(walk, depth=2), ["provider"])):
        for options in ({}, {"gap_detail": "grouped"}):
            *rows, summary = request(historical, **query, **options)
            assert summary["status"] != "error", summary
            if "depth" in query:
                assert [r["image_id"] for r in rows] == ["outer", "client"][:query["depth"]]
            if query.get("scope") in ("long", "cycle"):
                assert len(rows) == 1 and not rows[0]["targets"] and rows[0]["proof_status"] == "open"
            assert [g["image_id"] for g in summary["gaps"] if g["code"] == "provider_probe_limit"] == expected, query

    # A single export, not thousands of seeds, reaches every jump. No chain
    # length cutoff, but a real record stop must not manufacture a binding.
    count = 4100
    code = 0x3000
    deep = bytearray((root / "static.exe").read_bytes()) + bytearray(0x5200)
    struct.pack_into("<H", deep, 0x46, 3)
    struct.pack_into("<I", deep, opt + 56, 0x9000)
    struct.pack_into("<II", deep, opt + 112, 0x2100, 40)
    struct.pack_into("<IIII", deep, 0x510, 1, 1, 0, 0x2140)
    struct.pack_into("<I", deep, 0x540, code)
    struct.pack_into("<8sIIII12xI", deep, opt + 320, b".stubs", count * 5, code, 0x5200, 0x600, 0x60000020)
    for i in range(count):
        struct.pack_into("<Bi", deep, 0x600 + 5 * i, 0xe9, 0 if i + 1 < count else 0x1006 - code - 5 * count)
    (root / "deep.dll").write_bytes(deep)
    write([dict(provider, path="deep.dll")])
    for budget in (0, 40, 1):
        out, result = produce(f"deep-{budget}", "--mode", "functions", "--max-records", str(budget), inputs=inputs)
        probes, = [c for c in result["coverage"] if c["family"] == "stub_probes"]
        transfers, = [c for c in result["coverage"] if c["family"] == "transfers"]
        with database(out) as db:
            assert not result["complete"] and not transfers["complete"]
            assert not db.execute("SELECT 1 FROM gap WHERE code='provider_probe_limit'").fetchone()
            bindings = db.execute("SELECT raw_target,target FROM export_binding").fetchall()
            assert probes["emitted"] == transfers["emitted"] == db.execute("SELECT count(*) FROM transfer").fetchone()[0]
            if not budget:
                assert probes["complete"] and probes["read"] == probes["emitted"] == count
                assert bindings == [(f"{code:016x}", target)]
            else:
                assert not probes["complete"] and not bindings
                assert db.execute("SELECT 1 FROM gap WHERE family='stub_probes' AND code='budget_stop'").fetchone()
                if budget == 1:
                    assert probes["read"] == 0
                else:
                    assert 0 < probes["emitted"] < count and probes["skipped"] == 1
                    assert probes["read"] == probes["emitted"] + 1


def check_msvc_arguments(graph, request):
    with database(graph) as db:
        if not db.execute("SELECT 1 FROM image WHERE format='PE' AND machine='x86-64'").fetchone():
            return
        rows = db.execute("""
            SELECT a.role,a.formal_position,a.abi_position,a.bank,a.location_index,
                   a.stack_offset,a.type_width,a.kind,a.value,a.reason
            FROM actual_argument a JOIN debug_signature s ON s.evidence_id=a.signature_id
            WHERE s.class_name LIKE '%MixedArguments' AND s.parameter_count=6
            ORDER BY a.ordinal""").fetchall()
        assert [r[:3] for r in rows] == [("object", None, 0)] + [
            ("formal", i, i + 1) for i in range(6)], rows
        assert [r[3:6] for r in rows] == [
            ("gpr", 0, None), ("gpr", 1, None), ("xmm", 2, None), ("gpr", 3, None),
            ("stack", 0, 32), ("stack", 1, 40), ("stack", 2, 48)], rows
        assert [r[6] for r in rows] == [8, 8, 8, 1, 4, 4, 4], rows
        for i in (1, 3, 4, 5, 6):
            assert rows[i][7:] == ("constant", f"{11 * i:016x}", None), rows
        assert rows[0][7] == "frame_address", rows
        assert rows[2][7] == "global_load" and rows[2][8] is not None, rows
        site, = db.execute("""SELECT a.site FROM argument_signature a JOIN debug_signature s
            ON s.evidence_id=a.signature_id WHERE s.class_name LIKE '%MixedArguments'
            AND s.parameter_count=6""").fetchone()
        call, _ = request(graph, question="call-targets", site=site)
        assert "argument_gap" not in call and call["argument_signatures"][0]["parameter_count"] == 6
        assert [(a["role"], a["formal_position"], a["abi_position"]) for a in
                call["actual_arguments"]] == [row[:3] for row in rows]
        assert [(a["bank"], a["location_index"]) for a in call["abi_inputs"]] == db.execute("""
            SELECT bank,location_index FROM abi_input WHERE site=? ORDER BY bank,location_index""",
            (site,)).fetchall()
        # A static member has no object argument. An aggregate return may
        # need hidden storage; never assign the formal to RCX by default.
        assert db.execute("""
            SELECT a.role,a.formal_position,a.abi_position,a.kind,a.reason
            FROM actual_argument a JOIN debug_signature s ON s.evidence_id=a.signature_id
            WHERE s.return_type LIKE '%DecompilerPacket' AND s.parameter_count=1
            ORDER BY a.ordinal""").fetchall() == [
                ("possible_result", None, None, "unknown", "unknown_return_abi"),
                ("formal", 0, None, "unknown", "unknown_return_abi")]


def check_thunk_order(request, graph, root):
    # Exercise query ordering independently of the linker's choice of stub RVAs.
    output = root / "thunk-order"
    output.mkdir()
    index = output / "index.sqlite"
    shutil.copyfile(graph / index.name, index)
    manifest = json.loads((graph / "manifest.json").read_bytes())
    expected = {}
    with closing(sqlite3.connect(index)) as db:
        sites = db.execute("SELECT site,evidence_id FROM call_site ORDER BY site LIMIT 2").fetchall()
        assert len(sites) == 2
        # A recorded zero-formal signature must survive even with no ABI rows.
        # At the second site a competing signature has a possible hidden result.
        db.execute("DELETE FROM call_signature WHERE site IN (?,?)", tuple(s for s, _ in sites))
        for key, count in (("test:zero", 0), ("test:one", 1)):
            db.execute("""INSERT INTO debug_signature(image_id,kind,parameter_count,evidence_id)
                          VALUES('image-1','site',?,?)""", (count, key))
        db.execute("""INSERT INTO abi_formal(signature_id,ordinal,role,reason)
                      VALUES('test:one',0,'possible_result','unknown_return_abi')""")
        db.execute("INSERT INTO call_signature VALUES('image-1',?,'test:one')", (sites[1][0],))
        for i, (site, evidence) in enumerate(sites):
            db.execute("INSERT INTO call_signature VALUES('image-1',?,'test:zero')", (site,))
            hops = [f"{0x1000000 + 10 * i + n:016x}" for n in (3, 1, 2)]
            expected[site] = hops
            db.execute("UPDATE call_site SET first_thunk=? WHERE site=?", (hops[0], site))
            end = hops[1] if i else None
            for start, target in zip(hops, hops[1:] + [end]):
                db.execute("INSERT INTO thunk VALUES('image-1',?,'jump_candidate',?,NULL,NULL,'unresolved',?)",
                           (start, target, evidence))
        db.commit()
    manifest["sha256"] = hashlib.sha256(index.read_bytes()).hexdigest()
    (output / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    for site, hops in expected.items():
        row, summary = request(output, question="call-targets", site=site)
        assert summary["query_complete"]
        assert [t["start"] for t in row["thunks"]] == hops
        assert "argument_gap" not in row
        competing = site == sites[1][0]
        assert [s["parameter_count"] for s in row["argument_signatures"]] == ([1, 0] if competing else [0])
        assert [a["role"] for a in row["actual_arguments"]] == (["possible_result"] if competing else [])


def check_unwind_ranges(produce, functions, image, companion, root):
    with database(functions) as db:
        if not db.execute("SELECT 1 FROM image WHERE format='PE' AND machine='x86-64'").fetchone():
            return
        procedures = {(int(start, 16), int(end, 16)) for start, end in db.execute("""
            SELECT start,end FROM function_range WHERE origin='pdb' AND file_start IS NOT NULL""")}
        offsets = [int(locator.split(":")[1], 16) for locator, in db.execute("""
            SELECT locator FROM evidence WHERE format='image' AND locator LIKE 'runtime:%'
            ORDER BY locator""")]

    # Split one procedure's unwind coverage and let a different record cross
    # its procedure's end. Neither the code nor the companion changes.
    data = bytearray(image.read_bytes())
    entries = [(offset, *struct.unpack_from("<II", data, offset)) for offset in offsets]
    matches = [(offset, a, b) for offset, a, b in entries if (a, b) in procedures and b > a + 2]
    assert len(matches) >= 3
    first, start, end = matches[0]
    split = (start + end) // 2
    third, left, right = next((off, a, b) for off, a, b in matches[2:]
                              if not any(x <= a + 1 and b + 1 <= y for x, y in procedures))
    changes = [(first, (start, split)), (matches[1][0], (split, end)), (third, (left + 1, right + 1))]
    for offset, fragment in changes:
        struct.pack_into("<II", data, offset, *fragment)
    path = root / "unwind-fragments.exe"
    path.write_bytes(data)

    def origins(db, extent):
        return db.execute("SELECT origin FROM function_range WHERE start=? AND end=?",
                          tuple(f"{rva:016x}" for rva in extent)).fetchall()

    inputs = ["--image", path]
    for mode in ("audit", "functions"):
        output, _ = produce("fragments-" + mode, "--mode", mode, inputs=[*inputs, "--debug", companion])
        with database(output) as db:
            assert origins(db, (start, end)) == [("pdb",)]
            for offset, fragment in changes[:2]:
                assert not origins(db, fragment)
                locator = f"runtime:{offset:016x}:pdb-covered:{fragment[0]:016x}:{fragment[1]:016x}"
                assert db.execute("SELECT 1 FROM evidence WHERE format='image' AND locator=?",
                                  (locator,)).fetchone()
            assert origins(db, (left, right)) == [("pdb",)]
            assert origins(db, changes[2][1]) == [("unwind",)]
    fallback, _ = produce("fragments-no-debug", "--mode", "functions", inputs=inputs)
    with database(fallback) as db:
        for _, fragment in changes:
            assert origins(db, fragment) == [("unwind",)]


def check_elf_operands(produce, graph, data, root):
    with database(graph) as db:
        ranges = [(int(a, 16), int(offset, 16)) for a, end, offset in db.execute(
            "SELECT start,end,file_start FROM function_range WHERE file_start IS NOT NULL ORDER BY start")
                  if int(end, 16) - int(a, 16) >= 17]
    # The bundled ET_EXEC's last two sized functions are not the process entry.
    (target, _), (start, off) = ranges[-2:]
    witness = (b"\x4c\x8d\x0d" + struct.pack("<i", target - start - 7) +   # lea r9,[rip+...]
               b"\x48\x8d\x05" + struct.pack("<i", target - start - 14) +  # lea rax,[rip+...]
               b"\xff\xd0\xc3")                                            # call rax; ret
    changed = bytearray(data)
    changed[off:off + len(witness)] = witness
    # Place metadata over the function VA. Only SHF_ALLOC makes it a conflicting mapping.
    shoff, = struct.unpack_from("<Q", data, 40)
    size, count = struct.unpack_from("<HH", data, 58)
    symtab = next(i for i in range(shoff, shoff + count * size, size)
                  if struct.unpack_from("<I", data, i + 4)[0] == 2)
    site = f"{start + 14:016x}"
    for allocated in (False, True):
        struct.pack_into("<QQ", changed, symtab + 8, 2 if allocated else 0, 0x400000 + start)
        path = root / f"mapped-{allocated}.elf"
        path.write_bytes(changed)
        output, _ = produce(path.stem, "--mode", "functions", inputs=["--image", path])
        with database(output) as db:
            assert db.execute("SELECT file_start FROM function_range WHERE start=?",
                              (f"{start:016x}",)).fetchall() == [(None if allocated else f"{off:016x}",)]
            assert db.execute("SELECT file_offset FROM transfer WHERE site=?", (site,)).fetchone() == (
                None if allocated else f"{off + 14:016x}",)
            if allocated:
                assert db.execute("SELECT 1 FROM gap WHERE code='unavailable_file_interval'").fetchone()
                continue
            assert db.execute("SELECT position,value,escape_status FROM call_argument WHERE site=?",
                              (site,)).fetchall() == [(5, f"{target:016x}", "unknown")]
            assert db.execute("""SELECT location_index,value FROM abi_input
                                 WHERE site=? AND bank='gpr' AND kind='address'""",
                              (site,)).fetchall() == [(5, f"{target:016x}")]
            assert not db.execute("SELECT 1 FROM actual_argument WHERE site=?", (site,)).fetchone()
            assert db.execute("""SELECT d.kind,d.target,a.status,a.reason FROM call_answer a
                                 JOIN call_destination d USING(image_id,site) WHERE a.site=?""",
                              (site,)).fetchall() == [
                                  ("address", f"{target:016x}", "open", "address_path_incomplete")]


def check_elf_receiver(request, produce, root, trap=False):
    # Only api::Widget has a table. No call-site DIE supplies the type.
    pack = struct.pack
    text = bytes.fromhex("48 8b 07 ff 10 c3 90 90") * 5 + b"\xc3"
    base = 0x400000
    code, data = base + 0x100, base + 0x200
    body = code + len(text) - 1
    rodata = pack("<QQQQQ", 0, data + 40, 0, data, 0 if trap else body) + b"N3api6WidgetE\0"
    names = b"\0_ZTIN3api6WidgetE\0_ZTVN3api6WidgetE\0body\0__cxa_pure_virtual\0"
    symbols = bytes(24)
    for name, kind, section, address, size in ((b"_ZTI", 17, 2, data, 16),
                                                (b"_ZTV", 17, 2, data + 16, 24),
                                                (b"body", 18, 1, body, 1)):
        symbols += pack("<IBBHQQ", names.index(name), kind, 0, section, address, size)
    symbols += pack("<IBBHQQ", names.index(b"__cxa"), 18, 0, 0, 0, 0)
    # The loader fills the slot of a pure virtual function through a relocation.
    fixup = pack("<QQq", data + 32, 4 << 32 | 1, 0) if trap else b""
    abbrev = bytes.fromhex("""
        01 11 01 00 00
        02 39 01 03 08 00 00
        03 13 00 03 08 00 00
        04 0f 00 49 13 00 00
        05 2e 01 03 08 11 01 12 0b 00 00
        06 05 00 49 13 00 00
        07 05 00 49 13 34 19 03 08 00 00 00""")
    info = bytearray(pack("<HIBB", 4, 0, 8, 1))
    for i, (scope, cls) in enumerate(((b"api", b"Widget"), (b"other", b"Widget"),
                                      (b"api", b"Widget<int>"), (b"api", b"Widget"),
                                      (b"api", b"Widget"))):
        info += b"\x02" + scope + b"\0"
        owner = len(info) + 4
        info += b"\x03" + cls + b"\0\0"
        pointer = len(info) + 4
        info += b"\x04" + pack("<I", owner)
        if i == 4:  # Widget** is not an incoming Widget receiver.
            info += b"\x04" + pack("<I", pointer)
            pointer += 5
        info += b"\x05caller" + str(i).encode() + b"\0" + pack("<QB", code + 8*i, 6)
        info += (b"\x07" + pack("<I", pointer) + b"this\0" if i == 3 else b"\x06" + pack("<I", pointer))
        info += b"\0"
    info += b"\0"
    sections = b"\0.text\0.rodata\0.strtab\0.symtab\0.debug_info\0.debug_abbrev\0.shstrtab\0.rela.rodata\0"
    image = bytearray(0x940)
    image[:64] = pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01", 2, 62, 1, body,
                      64, 0x700, 0, 64, 56, 1, 64, 9, 7)
    struct.pack_into("<IIQQQQQQ", image, 64, 1, 5, 0, base, base, 0x240, 0x240, 0x1000)
    for index, (name, kind, flags, offset, content) in enumerate((
            (b".text", 1, 6, 0x100, text), (b".rodata", 1, 2, 0x200, rodata),
            (b".strtab", 3, 0, 0x300, names), (b".symtab", 2, 0, 0x340, symbols),
            (b".debug_info", 1, 0, 0x400, pack("<I", len(info)) + info),
            (b".debug_abbrev", 1, 0, 0x500, abbrev), (b".shstrtab", 3, 0, 0x600, sections),
            (b".rela.rodata", 4, 2, 0x5C0, fixup)), 1):
        image[offset:offset + len(content)] = content
        struct.pack_into("<IIQQQQIIQQ", image, 0x700 + 64*index, sections.index(name), kind, flags,
                         base + offset if flags else 0, offset, len(content), {2: 3, 4: 4}.get(kind, 0),
                         {2: 1, 4: 2}.get(kind, 0), 1, 24 if kind in (2, 4) else 0)
    path = root / ("trap.elf" if trap else "receiver.elf")
    path.write_bytes(image)
    output, _ = produce(path.stem + "-elf", "--mode", "functions", inputs=["--image", path])
    if trap:
        # The slot is accounted for as the runtime's trap. It is neither a destination nor an open slot.
        with database(output) as db:
            sites = [s for s, in db.execute("SELECT site FROM virtual_source ORDER BY site")]
        rows = [request(output, question="call-targets", site=site)[0] for site in sites]
        assert [r["pure_virtual_slot"] for r in rows] == [True, False, True], rows
        assert not any(r["targets"] or r["external_targets"] or r["unresolved_slot_count"] for r in rows), rows
        return
    with database(output) as db:
        rows = db.execute("""SELECT s.identity,d.member,v.target,a.status,a.reason FROM call_answer a
            JOIN call_operand o USING(image_id,site)
            LEFT JOIN virtual_source x USING(image_id,site) LEFT JOIN virtual_set s USING(set_id)
            LEFT JOIN debug_signature d ON d.evidence_id=x.type_evidence_id
            LEFT JOIN virtual_target v ON v.image_id=a.image_id AND v.site=a.site
            WHERE o.slot_offset=0 ORDER BY a.site""").fetchall()
        missing = (None, None, None, "open", "receiver_type_link_unavailable")
        assert rows == [("N3api6WidgetE", 0, f"{body - base:016x}", "open", "receiver_set_incomplete"),
                        ("N5other6WidgetE", 0, None, "open", "receiver_table_not_recorded"),
                        missing,
                        ("N3api6WidgetE", 1, f"{body - base:016x}", "open", "receiver_set_incomplete"),
                        missing], rows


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
            if row["kind"] in ("direct_call", "direct_tail", "indirect_call", "indirect_tail"):
                assert db.execute("SELECT count(*) FROM call WHERE site=?", (site,)).fetchone() == (1,)
            elif row["kind"] in ("local_jump", "conditional_jump", "return"):
                assert not db.execute("SELECT 1 FROM call WHERE site=?", (site,)).fetchone(), row
        folded = oracle["scenarios"]["folding"]["names"]
        assert len({r[6] for r in symbols if r[0] in folded}) == 1
        assert len({r[9] for r in symbols if r[0] in folded}) == len(folded)
        # Each folded definition in this fixture fits on its own source line.
        # When a compiler retains only one contribution, don't guess its owner.
        source = Path(__file__).resolve().parents[1] / "fixtures" / "build_index" / "fixture.c"
        lines = source.read_text(encoding="utf-8").splitlines()
        expected = {name: next(n for n, text in enumerate(lines, 1) if f" {name}(" in text)
                    for name in folded}
        body = next(r[6] for r in symbols if r[0] in folded)
        links = db.execute("""
            SELECT n.spelling,d.line,l.line,a.attribution FROM instance i
            JOIN definition d ON d.id=i.definition_id JOIN name n ON n.definition_id=d.id
            LEFT JOIN line_instance a ON a.instance_id=i.id LEFT JOIN line_span l ON l.id=a.line_id
            WHERE i.body_id=? AND i.kind='standalone' AND n.kind='original'""", (body,)).fetchall()
        assert {name for name, decl, line, _ in links if decl or line} >= set(folded), links
        for name, _, line, attribution in links:
            if name in expected and attribution == "exact":
                assert line == expected[name], links
        if db.execute("SELECT 1 FROM companion WHERE kind='pdb'").fetchone():
            copies = db.execute("""
                SELECT i.inline_copy_id,p.kind,c.call_line,c.attribution,g.code FROM inlined_at i
                JOIN name n ON n.definition_id=i.definition_id
                JOIN instance p ON p.id=i.parent_id
                LEFT JOIN inline_invocation c ON c.instance_id=i.instance_id
                LEFT JOIN gap g ON g.id=i.instance_id||':invocation'
                WHERE n.spelling='inline_leaf'""").fetchall()
            assert len({row[0] for row in copies if row[0]}) == 2, copies
            expected_calls = {n for n, text in enumerate(lines, 1) if "return inline_leaf(" in text}
            assert {row[1] for row in copies} == {"standalone", "inline"}, copies
            assert {row[2] for row in copies} >= expected_calls, copies
            for _, kind, line, attribution, gap in copies:
                if attribution == "exact":
                    assert line in expected_calls and not gap, copies
                else:
                    # The host declaration and its return can start at the very same PC.
                    assert kind == "standalone" and gap == "ambiguous_inline_invocation", copies
        for site in oracle["scenarios"]["inlining"]["sites"]:
            parent = None
            for name in site["chain"]:
                matches = [r for r in symbols if r[0] == name and r[4] == parent
                           and int(r[1], 16) <= site["rva"] < int(r[2], 16)]
                assert len(matches) == 1, (name, matches)
                parent = matches[0][3]
        assert not any(r[5] == "standalone" and r[0] == "inline_leaf" for r in symbols)
        assert len({r[9] for r in symbols if r[0] == "inline_leaf"}) == 1


def check_code_owners(image, companion, root, produce, request, call):
    entry = dict(id="image-1", path=str(image), debug=str(companion), code_owner="application")
    manifest = root / "owners.json"

    def inventory():
        manifest.write_text(json.dumps(dict(id="sample", variant="pe", revision="one", images=[entry])))
        return ["--manifest", manifest]

    graph, metadata = produce("owners", "--mode", "functions", inputs=inventory())
    assert {"code_provenance", "call_endpoints", "data_variable"} <= set(metadata["families"])
    main = request(graph, question="lookup-function", name="main")[:-1]
    assert main and all(r["code_provenance"]["category"] == "application" for r in main)
    with database(graph) as db:
        runtime = db.execute("""SELECT n.spelling FROM name n JOIN definition d ON d.id=n.definition_id
            JOIN code_compiland c USING(unit_id) JOIN instance i ON i.definition_id=d.id
            WHERE n.kind='original' AND i.kind='standalone' AND n.spelling='__security_init_cookie'
              AND c.library<>''""").fetchone()
        contract = db.execute("""SELECT site FROM call WHERE library LIKE 'api-ms-win-crt-%'
                                 ORDER BY site LIMIT 1""").fetchone()
        scoped = db.execute("""SELECT v.name,v.evidence_id FROM data_variable v
            JOIN code_compiland c USING(unit_id) WHERE v.procedure_id=v.scope_id
            AND lower(c.library) LIKE '%msvcrt.lib' ORDER BY v.evidence_id LIMIT 1""").fetchone()
    if runtime:
        rows = request(graph, question="lookup-function", name=runtime[0])[:-1]
        assert rows and all(r["code_provenance"]["category"] == "microsoft_runtime"
                            and r["code_provenance"]["certainty"] == "inferred" for r in rows)
        assert all(r["body_code_provenance"] == r["code_provenance"] for r in rows)
    if scoped:
        rows = request(graph, question="lookup-variable", name=scoped[0])[:-1]
        variable, = [r for r in rows if r["evidence_id"] == scoped[1]]
        assert variable["procedure_id"] and variable["procedure_id"] == variable["scope_id"]
        assert variable["code_provenance"]["category"] == "microsoft_runtime"
        assert variable["procedure_code_provenance"] == variable["code_provenance"]
    if contract:
        site, _ = request(graph, question="call-targets", site=contract[0])
        hint = site["requested_import"]["code_provenance"]
        assert hint["basis"] == "api_set_contract" and hint["certainty"] == "hint"
        assert hint["category"] == "microsoft_runtime" and site["destination_location"] is None
        assert site["callee_code_provenance"]["category"] == "unknown"
    # Model a publication made before the optional families and their indexes.
    old = root / "old-graph"
    old.mkdir()
    path = old / "index.sqlite"
    shutil.copyfile(graph / path.name, path)
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""DROP INDEX inline_copy; DROP TABLE code_owner; DROP TABLE data_variable;
                            DROP TABLE code_compiland; DROP TABLE image_layout; DROP TABLE image_section;""")
    metadata["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    (old / "manifest.json").write_text(json.dumps(metadata))
    edges = request(old, question="walk-functions", name="main", direction="callees", depth=1)[:-1]
    assert edges and all(r["source_location"]["image_kind"] == "unknown" and
                         r["caller_code_provenance"]["category"] == "unknown" for r in edges)
    assert request(old, question="lookup-variable", name="g_sink")[-1]["status"] == "error"
    entry["code_owner"] = "not-an-owner"
    call("export", "--output", root / "invalid-owner", *inventory(), codes=(1,))


def check_deferred(root, produce, call):
    features = json.loads(call("--capabilities", codes=(0,)).stdout)
    capability = features["validation"]
    measured = "validation-io" in features
    if sys.platform == "win32" and struct.calcsize("P") == 8:
        assert measured
    assert capability["default"] == "full" and capability["command"] == "validate"
    assert capability["modes"] == ["full", "deferred"]
    inputs = ["--manifest", root / "static.json"]
    baseline = root / "static"
    full = json.loads((baseline / "manifest.json").read_bytes())
    assert full["validation"] == "passed"
    output, pending = produce("deferred", "--validation", "deferred", "--timings", "phases",
                              inputs=inputs)
    assert pending["validation"] == "deferred"
    for key in ("plan", "logical_digest", "coverage", "counts", "complete", "gaps", "finished"):
        assert pending[key] == full[key], key

    def query(directory):
        request = {"request": "q", "scope": "image-1", "question": "call-targets",
                   "site": "0000000000001000"}
        return call("query", "--output", directory, stdin=json.dumps(request) + "\n", codes=(0,))

    def validate(directory, expected=None, failure=None):
        db = directory / "index.sqlite"
        manifest = directory / "manifest.json"
        before = db.read_bytes(), db.stat().st_mtime_ns, manifest.read_bytes()
        result = call("validate", "--output", directory, codes=(1,) if failure else (0,))
        assert before == (db.read_bytes(), db.stat().st_mtime_ns, manifest.read_bytes())
        if failure:
            assert failure in result.stderr and not result.stdout, result
        else:
            assert not result.stderr and json.loads(result.stdout) == {
                "validation": "passed", "sha256": expected,
                "integrity_check": "ok", "foreign_key_check": "ok"}

    reference = query(baseline)
    assert not reference.stderr and json.loads(reference.stdout.splitlines()[-1])["count"] == 1
    provisional = query(output)
    assert "provisional" in provisional.stderr and pending["sha256"] in provisional.stderr
    assert provisional.stdout == reference.stdout
    validate(output, pending["sha256"])
    assert query(output).stderr == provisional.stderr  # No retroactive upgrade.
    graph, metadata = produce("post-graph", "--mode", "functions", "--validation", "full",
                              inputs=inputs)
    assert metadata["validation"] == "passed"
    validate(graph, metadata["sha256"])
    quick, info = produce("post-quick", "--mode", "functions", "--validation", "deferred",
                          inputs=inputs)
    assert info["validation"] == "deferred" and info["logical_digest"] == metadata["logical_digest"]
    result = query(quick)
    assert "provisional" in result.stderr and result.stdout == query(graph).stdout
    validate(quick, info["sha256"])

    call("query", "--output", output, "--validation-io", "mapped", codes=(1,))
    call("validate", "--output", output, "--validation-io", "unknown", codes=(1,))
    if measured:
        assert features["validation-io"]["default"] == "buffered"
        for io in ("buffered", "mapped"):
            target = root / ("read-" + io)
            args = ["--validation-io", io]
            exported = call("export", "--output", target, *inputs, *args)
            assert not exported.stdout
            assert json.loads((target / "manifest.json").read_bytes()) == full
            assert query(target).stdout == reference.stdout
            checked = call("validate", "--output", target, *args, codes=(0,))
            assert json.loads(checked.stdout)["sha256"] == full["sha256"]
            rows = [json.loads(line) for line in (exported.stderr + checked.stderr).splitlines()]
            assert [r["stage"] for r in rows] == ["finish_shard", "verify_shard", "merged", "validate"]
            for row in rows:
                assert row["io"] == io and row["restored"] and row["file_bytes"] > 0, row
                if io == "mapped":
                    assert 0 < row["hard_max_bytes"] <= 2**30 and row["mapped_fetches"] > 0, row
                    assert 0 < row["highest_end"] <= row["file_bytes"]
                else:
                    assert not row["mapped_fetches"] and not row["highest_end"]
        mapped, fast = produce("mapped-deferred", "--mode", "functions", "--validation", "deferred",
                               "--validation-io", "mapped", "--timings", "phases", inputs=inputs)
        assert fast == info and query(mapped).stdout == result.stdout
        parallel, split = produce("mapped-split", "--threads", "6", "--shards", "2",
                                  "--validation-io", "mapped", inputs=inputs)
        assert split["logical_digest"] == full["logical_digest"]
        assert query(parallel).stdout == reference.stdout
    else:
        call("validate", "--output", output, "--validation-io", "mapped", codes=(1,))

    manifest = output / "manifest.json"
    legacy = pending.copy()
    del legacy["validation"]
    manifest.write_text(json.dumps(legacy))
    assert query(output).stdout == reference.stdout
    manifest.write_text(json.dumps(pending | {"validation": "unknown"}))
    call("query", "--output", output, codes=(1,))
    validate(output, failure="validation state")
    manifest.write_text(json.dumps(pending | {"finished": False}))
    validate(output, failure="unpublished")
    manifest.write_text(json.dumps(pending | {"sha256": "0" * 64}))
    validate(output, failure="inconsistent")
    manifest.unlink()
    call("validate", "--output", output, codes=(1,))
    manifest.write_text(json.dumps(pending))
    for suffix in ("-journal", "-wal", "-shm"):
        sidecar = output / ("index.sqlite" + suffix)
        sidecar.touch()
        validate(output, failure="sidecars")
        sidecar.unlink()
    missing = root / "missing-validation"
    call("validate", codes=(1,))
    call("validate", "--output", missing, codes=(1,))
    assert not missing.exists()
    for options in (["--validation", "off"], ["--validation", "deferred", "--shard", "0/1"],
                    ["--validation", "full", "--validation", "deferred"], ["--validation"]):
        call("export", "--output", missing, *inputs, *options, codes=(1,))
        assert not missing.exists()
    for command in ("query", "validate"):
        call(command, "--output", output, "--validation", "deferred", codes=(1,))

    # SQLite 3.50.4 omits CHECK expressions on read-only connections. Seed
    # a real schema violation with matching file SHA and no FK violation.
    path = output / "index.sqlite"
    if sys.platform == "win32":
        mode = path.stat().st_mode
        try:
            path.chmod(0o444)
            assert query(output).stdout == reference.stdout
            denied = call("validate", "--output", output, codes=(1,))
            assert denied.stderr and not denied.stdout
        finally:
            path.chmod(mode)
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            PRAGMA ignore_check_constraints=ON;
            INSERT INTO virtual_set(image_id,identity,byte_offset,missing_table)
              VALUES('image-1','invalid',0,2);
            PRAGMA ignore_check_constraints=OFF;
        """)
        assert db.execute("PRAGMA foreign_key_check").fetchone() is None
        assert "CHECK constraint failed" in db.execute("PRAGMA integrity_check").fetchone()[0]
    manifest.write_text(json.dumps(pending | {"sha256": hashlib.sha256(path.read_bytes()).hexdigest()}))
    validate(output, failure="integrity check failed")
    if measured:
        invalid = call("validate", "--output", output, "--validation-io", "mapped", codes=(1,))
        assert "integrity check failed" in invalid.stderr and not invalid.stdout
    path.write_bytes(b"not a SQLite database")
    manifest.write_text(json.dumps(pending | {"sha256": hashlib.sha256(path.read_bytes()).hexdigest()}))
    validate(output, failure="rollback-journal")
    path.unlink()
    call("validate", "--output", output, codes=(1,))
    assert not path.exists()

    # Preserve shard counts and ownership but break one merged reference.
    shards = root / "post-shards"
    call("export", "--output", shards, *inputs, "--shard", "0/1", codes=(3,))
    path = shards / "shard-0.sqlite"
    receipt = shards / "shard-0.sqlite.json"
    spec = root / "post-map.json"
    spec.write_text(json.dumps({"0": str(path)}))
    with closing(sqlite3.connect(path)) as db:
        db.executescript("PRAGMA foreign_keys=OFF; UPDATE image SET build_id='missing';")
    args = [*inputs, "--output-map", spec]
    rejected = root / "rejected"
    stale = call("merge", "--output", rejected, *args, "--validation", "deferred", codes=(1,))
    assert "stale" in stale.stderr and not (rejected / "manifest.json").exists()
    row = json.loads(receipt.read_bytes())
    receipt.write_text(json.dumps(row | {"sha256": hashlib.sha256(path.read_bytes()).hexdigest()}))
    checked = root / "checked-merge"
    result = call("merge", "--output", checked, *args, codes=(1,))
    assert "foreign key check failed" in result.stderr and not (checked / "manifest.json").exists()
    deferred = root / "post-merge"
    call("merge", "--output", deferred, *args, "--validation", "deferred")
    assert json.loads((deferred / "manifest.json").read_bytes())["validation"] == "deferred"
    with database(deferred) as db:
        assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        assert db.execute("PRAGMA foreign_key_check").fetchone()[0] == "image"
    validate(deferred, failure="foreign key check failed")
    if measured:
        invalid = call("validate", "--output", deferred, "--validation-io", "mapped", codes=(1,))
        assert "foreign key check failed" in invalid.stderr and not invalid.stdout
        target = root / "mapped-merge"
        invalid = call("merge", "--output", target, *args, "--validation-io", "mapped", codes=(1,))
        assert "foreign key check failed" in invalid.stderr and not (target / "manifest.json").exists()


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
        if "--timings" in options:
            phases = [json.loads(line) for line in outcome.stderr.splitlines()]
            expected = ["plan", "extract", "finish_shards", "merge", "associate",
                        "resolve_calls", "validate", "digest", "publish"]
            assert [row["phase"] for row in phases] == expected
            assert all(row["elapsed_us"] >= 0 for row in phases) and not outcome.stdout
        manifest = json.loads((output / "manifest.json").read_bytes())
        assert manifest["finished"] and manifest["schema_version"] == 3
        assert manifest["complete"] == (outcome.returncode == 0)
        assert manifest["sha256"] == hashlib.sha256((output / "index.sqlite").read_bytes()).hexdigest()
        with database(output) as db:
            assert db.execute("PRAGMA user_version").fetchone() == (manifest["schema_version"],)
            assert not db.execute("PRAGMA foreign_key_check").fetchall()
            assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
            assert manifest["coverage"] and not manifest["caller_evidence_complete"]
            assert not db.execute("""
                SELECT 1 FROM family_status f WHERE f.family='call' AND f.complete
                AND EXISTS (SELECT 1 FROM unscanned u WHERE u.image_id=f.image_id)""").fetchone()
            assert not db.execute("""
                SELECT 1 FROM call_site c WHERE c.resolution='unresolved'
                AND EXISTS (SELECT 1 FROM call_candidate t WHERE t.image_id=c.image_id
                            AND t.site=c.site)""").fetchone()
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

    assert json.loads(call("--version", codes=(0,)).stdout)["schema_version"] == 3
    check_static_callers(produce, request, root)
    check_deferred(root, produce, call)
    # Use the same pinned build for both schedules, including a much smaller
    # image, a missing input and an import resolved after every producer joins.
    small = dict(id="small", path="static.exe")
    consumer = dict(id="consumer", path="dependency.exe")
    main_image = dict(id="image-1", path=str(image))
    if companion:
        main_image["debug"] = str(companion)
    batch = root / "batch.json"
    for label, items, limit in (
            ("uneven", [main_image, consumer, small, dict(id="missing", path="absent")], 0),
            ("reversed", [small, consumer, main_image], 0),
            ("limited", [small, consumer, main_image], 4)):
        batch.write_text(json.dumps(dict(id="batch", variant="test", revision="one", images=items)),
                         encoding="utf-8")
        options = ("--mode", "functions", "--shards", "2", "--max-records", str(limit))
        inputs = ["--manifest", batch]
        serial, left = produce(label + "-one", *options, inputs=inputs)
        parallel, right = produce(label + "-many", *options, "--threads", "6", inputs=inputs)
        for key in ("plan", "logical_digest", "counts", "coverage", "gaps", "complete"):
            assert left[key] == right[key], (label, key)
        if limit:
            with database(parallel) as db:
                assert db.execute("SELECT 1 FROM gap WHERE code='budget_stop'").fetchone()
        else:
            lookup = dict(scope="consumer", question="dependencies")
            rows = request(parallel, **lookup)
            assert rows == request(serial, **lookup) and rows[0]["provider_image_id"] == "small"
    invalid = dict(id="invalid", path="static.exe", units=False)
    batch.write_text(json.dumps(dict(id="bad", variant="test", revision="one",
                                     images=[main_image, invalid, small])), encoding="utf-8")
    failed = root / "worker-failure"
    error = call("export", "--manifest", batch, "--output", failed, "--threads", "6", codes=(1,))
    assert "units must be an array" in error.stderr and not (failed / "manifest.json").exists()
    first, one = produce("one")
    assert request(first)[-1]["status"] == "matched"
    assert one["counts"]["transfer"] and one["counts"]["body"] and one["counts"]["definition"]
    # Shards must fingerprint the entire public SQL, including comments and the
    # functions-only suffix, with the same bytes on LF and CRLF checkouts.
    schema = (Path(__file__).resolve().parents[2] / "docs" / "index" / "schema.sql").read_bytes()
    schema_digest = hashlib.sha256(schema.replace(b"\r\n", b"\n")).hexdigest()
    [entry] = one["inputs"]
    plan = (f"v{one['schema_version']}:{one['commit']}:{one['version']}:{len(one['shards'])}:"
            f"{one['max_records']}:{one['manifest_sha256']}{schema_digest}"
            f"|{entry['id']}:{entry['sha256']}:{str(bool(companion)).lower()}:{entry['debug_sha256']}")
    assert one["plan"] == hashlib.sha256(plan.encode()).hexdigest()
    with database(first) as db:
        assert not db.execute("SELECT 1 FROM sqlite_schema WHERE name='relation_instance'").fetchone()
        site = db.execute("SELECT site FROM call_site ORDER BY site LIMIT 1").fetchone()
        assert site
        targets = db.execute("SELECT DISTINCT body_id FROM call_target WHERE site=?", site).fetchall()
    matches = request(first, question="candidates-for-site", site=site[0], gap_detail="grouped")
    assert len(matches) == 2 and matches[0]["site"] == site[0]
    assert {r["body_id"] for r in matches[0]["targets"]} == {r[0] for r in targets}
    assert request(first, question="candidates-for-site", site="not-hex")[-1]["status"] == "error"
    assert request(first, question="lookup-function", name="main")[-1]["status"] == "error"
    check_queries(exe, first)
    check_observations(exe, first)

    functions, graph = produce("functions", "--mode", "functions")
    assert graph["mode"] == "functions" and graph["plan"] != one["plan"]
    with database(functions) as db:
        assert db.execute("SELECT 1 FROM sqlite_schema WHERE name='relation_instance'").fetchone()
    if companion:
        if image.stem == "peelf_callgraph_fixture":
            check_msvc_arguments(functions, request)
            check_code_owners(image, companion, root, produce, request, call)
        check_unwind_ranges(produce, functions, image, companion, root)
    for wrong in (dict(schema_version=1), dict(mode="audit"), dict(function_graph_version=2)):
        (functions / "manifest.json").write_text(json.dumps(graph | wrong), encoding="utf-8")
        call("query", "--output", functions, codes=(1,))
    (functions / "manifest.json").write_text(json.dumps(graph), encoding="utf-8")
    assert request(functions, question="lookup-source", line=1)[-1]["status"] == "error"
    assert request(functions, question="slots-of-class", class_rva="1000")[-1]["status"] == "error"
    for row in request(functions, question="roots")[:-1]:
        assert row["evidence_scope"] == "recorded_functions", row
    assert request(functions, question="walk-functions", name="main", depth=0,
                   direction="callees")[-1]["status"] == "error"
    assert request(functions, question="lookup-function", name="__unrecorded__")[-1]["status"] == "unknown"
    call("compare", "--output", first, "--other", functions, codes=(1,))
    call("export", "--output", root / "invalid", *args, "--mode", "other", codes=(1,))
    mixed = root / "mixed"
    call("export", "--output", mixed, *args, "--mode", "functions", "--shard", "0/2", codes=(3,))
    call("export", "--output", mixed, *args, "--mode", "audit", "--shard", "1/2", codes=(3,))
    call("merge", "--output", mixed, *args, "--mode", "functions", "--shards", "2", codes=(1,))
    assert not (mixed / "manifest.json").exists()

    oracle_file = image.with_name("expected.json")
    if oracle_file.is_file():
        oracle = json.loads(oracle_file.read_bytes())
        check_oracle(first, oracle)
        folded = oracle["scenarios"]["folding"]["names"]
        folded_hits = [request(functions, question="lookup-function", name=name)[:-1] for name in folded]
        assert len({r["body_id"] for hits in folded_hits for m in hits for r in m["ranges"]}) == 1
        assert all(any(m["other_instances"] for m in hits) for hits in folded_hits)
        inlines = [i for m in request(functions, question="lookup-function", name="inline_leaf")[:-1]
                   for i in m["instances"] if i["kind"] == "inline"]
        assert inlines and all(i["parent_id"] and i["body_id"] for i in inlines)
        for i in inlines:
            assert int(i["end"], 16) - int(i["start"], 16) == int(i["size"], 16)
            assert int(i["file_end"], 16) - int(i["file_start"], 16) == int(i["size"], 16)
        callers = [request(first, question="callers-of", name=name)[:-1] for name in folded]
        assert callers[0] and all(rows == callers[0] for rows in callers)
        for call_row in callers[0]:
            assert {t["spelling"] for t in call_row["targets"]} >= set(folded)
            assert len({t["body_id"] for t in call_row["targets"]}) == 1
        bad = image.parent / oracle["mismatch"]
        wrong, _ = produce("substitution", inputs=["--image", image, "--debug", bad])
        assert request(wrong)[-1]["status"] == "mismatched"
        swapped, _ = produce("wrong-functions", "--mode", "functions",
                             inputs=["--image", image, "--debug", bad])
        assert request(swapped)[-1]["status"] == "mismatched"
        with database(swapped) as db:
            assert not db.execute("SELECT 1 FROM debug_signature").fetchone()
            assert not db.execute("SELECT 1 FROM instance WHERE kind='inline'").fetchone()
        check_counter_oracle(exe, first, oracle_file, missing_metadata=wrong)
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
        partial = request(proof, question="function-state", name="discarded")
        assert partial[0]["state"] == "no_body_found" and partial[0]["reason"]

        # Exercise an explicit normalized certificate separately from the raw log.
        # The indexer cannot infer its extent by searching for an absent symbol.
        source = Path(__file__).resolve().parents[1] / "fixtures" / "build_index" / "right.c"
        digest = "sha256:" + hashlib.sha256(source.read_bytes()).hexdigest()
        entry.update(sha256=oracle["sha256"][oracle["image"]],
                     units=[dict(id="right", path="right.c", digest=digest, compilation="compiled")])
        decision.update(compiler_id="external:discarded", source="right.c", digest=digest,
                        extent="all_instances_in_image")
        selector = dict(question="explain-presence", context="right", digest=digest,
                        compiler_id=decision["compiler_id"])

        def disposition(label, images):
            path.write_text(json.dumps(dict(id="known", variant="opt", revision="one", images=images)))
            return produce(label, inputs=["--manifest", path])[0]

        certified = disposition("exhaustive", [entry, dict(id="other", path="omitted.exe")])
        exact = request(certified, **selector)
        assert exact[0]["presence"] == exact[-1]["status"] == "absent_in_scope"
        assert exact[0]["decisions"][0]["extent"] == "all_instances_in_image"
        state = request(certified, question="function-state", name="discarded")
        assert state[0]["state"] == "not_in_binary" and state[0]["reason"] is None
        assert state[0]["evidence_id"] == exact[0]["decisions"][0]["evidence_id"]
        with database(certified) as db:
            for change in ("DELETE FROM coverage WHERE family='inventory'",
                           "UPDATE coverage SET complete=0 WHERE family='decisions'",
                           "UPDATE evidence SET digest='wrong' WHERE format='manifest'",
                           "DELETE FROM evidence WHERE format='link_record'"):
                with closing(sqlite3.connect(":memory:")) as copy:
                    db.backup(copy)
                    assert copy.execute(change).rowcount, change
                    assert not copy.execute("SELECT 1 FROM removal_proof").fetchone(), change
                    assert copy.execute("""SELECT state,reason FROM function_state
                        WHERE definition_id IN (SELECT definition_id FROM build_decision)""").fetchall() == [
                            ("no_body_found", "missing_body_or_removal_proof")], change
        assert request(certified, scope="build", **selector)[-1]["status"] == "unknown"
        assert request(certified, question="explain-presence", name="discarded")[-1]["status"] == "unknown"
        assert request(certified, **dict(selector, digest="sha256:" + "0" * 64))[-1]["status"] == "unknown"
        conflict = dict(decision, definition="inline_leaf")
        contradicted = disposition("conflict", [dict(entry, decisions=[conflict])])
        assert request(contradicted, **selector)[-1]["status"] == "unknown"
        unpinned = disposition("no-image-pin", [dict(entry, sha256="")])
        assert request(unpinned, **selector)[-1]["status"] == "unknown"
        bad_log = disposition("bad-artifact", [dict(entry, decisions=[dict(decision, sha256="0" * 64)])])
        rejected = request(bad_log, **selector)[-1]
        assert rejected["status"] == "unknown"
        assert any(g["code"] == "missing_link_decisions" for g in rejected["gaps"])

        # MSVC may remove the out-of-line copy even though the inlined instances survive.
        removed = next((n for n, text in enumerate(log.read_text().splitlines(), 1)
                        if "Discarded inline_leaf from fixture.obj" in text), None)
        if removed:
            with database(first) as db:
                uid, compiler, path_text, digest = db.execute("""
                    SELECT u.context,d.compiler_id,s.path,s.digest FROM definition d
                    JOIN name n ON n.definition_id=d.id JOIN unit u ON u.id=d.unit_id
                    JOIN source s ON s.id=d.source_id WHERE n.spelling='inline_leaf'""").fetchone()
            inline = dict(decision, unit=uid, compiler_id=compiler, definition="inline_leaf",
                          source=path_text, digest=digest, extent="", locator=f"line:{removed}")
            linked = disposition("retained-inline", [dict(entry, decisions=[inline])])
            rows = request(linked, question="explain-presence", context=uid, compiler_id=compiler,
                           digest=digest)
            assert rows[-1]["status"] == "present"
            survivors = [r for r in rows[:-1] if r["kind"] == "inline"]
            assert survivors and all(r["decisions"][0]["decision"] == "linker_discarded"
                                     for r in survivors)

    paths = {str(i): f"custom {i}/records.db" for i in range(4)}
    spec = root / "shards.json"
    spec.write_text(json.dumps(paths), encoding="utf-8")
    multi = ["--threads", "8", "--shards", "4", "--output-map", spec]
    second, four = produce("four", *multi)
    assert one["logical_digest"] == four["logical_digest"]
    assert request(first) == request(second)
    assert all((root / path).is_file() for path in paths.values())
    with database(first) as a, database(second) as b:
        # SQLite does not report primary-key metadata for views.
        view_keys = {
            "call_candidate": "image_id,site,body_id,evidence_id",
            "virtual_target": ("image_id,site,type_evidence_id,operand_site,table_evidence_id,"
                               "slot_evidence_id,body_id,receiver_offset"),
        }
        assert view_keys.keys() <= one["counts"].keys()
        for table in one["counts"]:
            keys = [row[1] for row in a.execute(
                "SELECT pk,name FROM pragma_table_info(?) WHERE pk>0 ORDER BY pk", (table,))]
            if table in view_keys:
                assert not keys
                keys = view_keys[table].split(",")
                assert not a.execute(f'SELECT 1 FROM "{table}" GROUP BY {view_keys[table]} '
                                     'HAVING count(*)>1 LIMIT 1').fetchone(), table
            assert keys, table
            sql = f'SELECT * FROM "{table}" ORDER BY {",".join(keys)}'
            for left, right in zip_longest(a.execute(sql), b.execute(sql)):
                assert left == right, table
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
    receipt = Path(str(shard) + ".json")
    original_receipt = receipt.read_bytes()
    with closing(sqlite3.connect(shard)) as db:
        db.execute("INSERT INTO shard SELECT 77,plan FROM shard")
        db.commit()
    receipt.write_text(json.dumps(dict(json.loads(original_receipt),
                                       sha256=hashlib.sha256(shard.read_bytes()).hexdigest())))
    reject("multiple-owners")
    receipt.write_bytes(original_receipt)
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
    paths["0"], paths["1"] = "collision", "collision.stage/data.sqlite"
    spec.write_text(json.dumps(paths), encoding="utf-8")
    call("export", "--output", bad_map, *args, *multi, codes=(1,))
    assert not (root / "collision.stage").exists() and not bad_map.exists()

    limited, limited_manifest = produce("stop", "--max-records", "1")
    assert not limited_manifest["complete"]
    families = {c["family"]: c for c in limited_manifest["coverage"]}
    for family in ("call", "indirect_call", "address_taken", "unscanned", "guard_target", "vtable"):
        assert not families[family]["complete"], family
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
        assert not db.execute("SELECT * FROM site_type").fetchall()
        assert not db.execute("SELECT * FROM call").fetchall()

    if companion:
        absent, _ = produce("missing-functions", "--mode", "functions",
                            inputs=["--image", image, "--debug", root / "missing.debug"])
        assert any(g["code"] == "missing_companion" for g in request(absent)[-1]["gaps"])
        with database(absent) as db:
            assert not db.execute("SELECT 1 FROM debug_signature").fetchone()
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
    check_provider_metadata(call, produce, request, root, base.with_suffix(".elf"))
    elf, _ = produce("elf", inputs=["--image", base.with_suffix(".elf"),
                                    "--debug", base.with_suffix(".debug")])
    assert request(elf)[-1]["status"] == "matched"
    graph_elf, _ = produce("elf-functions", "--mode", "functions",
                           inputs=["--image", base.with_suffix(".elf"), "--debug", base.with_suffix(".debug")])
    # The symbol table and split DWARF name the same leaf, not two folded procedures.
    for output in (elf, graph_elf):
        *calls, _ = request(output, question="callers-of", name="leaf")
        *states, _ = request(output, question="function-state", name="leaf")
        assert len(calls) == 2 and all(c["proof_status"] == "exact" for c in calls)
        target = calls[0]["target_body_id"]
        assert target and calls[1]["target_body_id"] == target
        assert len(states) == 2 and len({s["evidence_id"] for s in states}) == 2
        assert all(s["state"] == "body" and s["body_id"] == target for s in states), states
        assert {(s["is_shared"], s["is_split"]) for s in states} == {(0, 0), (None, None)}
    check_thunk_order(request, graph_elf, root)
    with database(graph_elf) as db:
        values = db.execute("""
            SELECT kind,value,reason FROM actual_argument
            WHERE signature_basis='callee' AND abi='sysv_x64' AND role='formal'
              AND formal_position=0 AND abi_position=0 AND bank='gpr' AND location_index=0
              AND type_name='int32_t' ORDER BY site""").fetchall()
        assert values == [("unknown", None, "missing_reaching_value")] * 2 + [
            ("constant", f"{n:016x}", None) for n in (10, 20)], values
        assert not db.execute("SELECT 1 FROM line_span").fetchone()
        assert db.execute("SELECT 1 FROM function_range WHERE file_start IS NOT NULL").fetchone()
        assert db.execute("SELECT DISTINCT cfg_declared,cet_compat,guard_membership FROM function_protection"
                          ).fetchall() == [("not_applicable",) * 3]
        assert db.execute("SELECT shstk,ibt FROM image_protection").fetchone() == ("set", "set")
        assert not db.execute("SELECT 1 FROM unscanned WHERE reason='uncovered_executable_segment'").fetchone()
    # The bundled ELF has a GNU_PROPERTY_X86_FEATURE_1_AND followed by another property.
    data = base.with_suffix(".elf").read_bytes()
    check_elf_operands(produce, graph_elf, data, root)
    for trap in (False, True):
        check_elf_receiver(request, produce, root, trap)
    feature = bytes.fromhex("020000c0 04000000 03000000 00000000")
    assert data.count(feature) == 1
    offset = data.index(feature)
    for name, flags, expected in (("ibt", 1, ("clear", "set")), ("shstk", 2, ("set", "clear")),
                                  ("conflict", None, ("unknown", "unknown"))):
        changed = bytearray(data)
        if flags is None:
            changed[offset + 16:offset + 32] = feature
            changed[offset + 24] = 1
        else:
            changed[offset + 8] = flags
        path = root / (name + ".elf")
        path.write_bytes(changed)
        product, _ = produce("property-" + name, "--mode", "functions", inputs=["--image", path])
        with database(product) as db:
            assert db.execute("SELECT shstk,ibt FROM image_protection").fetchone() == expected
            if flags is None:
                assert db.execute("SELECT 1 FROM gap WHERE code='invalid_protection_record'").fetchone()
    with database(elf) as db:
        assert db.execute("SELECT count(*) FROM transfer").fetchone()[0]
        assert db.execute("SELECT count(*) FROM evidence WHERE format='split'").fetchone()[0] > 1
        holes = db.execute("SELECT start,end FROM unscanned WHERE reason='uncovered_executable_segment'")
        assert sum(int(end, 16) - int(start, 16) for start, end in holes) == 7
        assert db.execute("SELECT complete FROM family_status WHERE family='call'").fetchone() == (0,)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        run(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(),
            Path(sys.argv[3]).resolve() if len(sys.argv) > 3 and sys.argv[3] else None,
            Path(directory))
