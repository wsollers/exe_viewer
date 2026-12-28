"""Offline automation regressions; stand-ins replace the compiler, oracle and index CLI."""

import importlib
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile


pkg = importlib.import_module("package-index")
SHA = "a" * 40
TAG = "v1.2.3"
RELEASE = dict(tag=TAG, version="1.2.3", commit=SHA, schema_version=2, stage=False)


def document_blob(command, *args):
    if command == "ls-tree":
        return (b"docs/index/examples/build.json\ndocs/index/examples/queries.jsonl\n"
                b"docs/index/examples/symbol-detail.jsonl\ndocs/index/examples/value-flow.jsonl\n"
                b"docs/index/examples/type-detail.jsonl\n")
    return args[-1].encode()


with patch.object(pkg, "git", document_blob):
    DOCS = pkg.documents(SHA)


class Packages(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.fixtures = self.root / "pairs"
        self.dist = self.root / "dist"
        self.version = dict(version="1.2.3", commit=SHA, schema_version=2, sqlite_version="3.50.4",
                            capstone_version="5.0.6", backend="builtin")
        self.target = "0000000000000020"
        self.leak = False
        self.unsupported = False
        for fmt in pkg.PAIRS:
            folder = self.fixtures / fmt
            (folder / "mismatch").mkdir(parents=True)
            paths = pkg.PAIRS[fmt] | pkg.EVIDENCE
            files = {name: f"{fmt}:{name}".encode() for name in paths.values()}
            for name, data in files.items():
                (folder / name).write_bytes(data)
            (folder / "expected.json").write_bytes(pkg.encode({
                **paths, "schema": "build-index-fixture-v1", "format": fmt,
                "sha256": {name: pkg.digest(data) for name, data in files.items()},
                "symbols": [{"name": "entry", "unit": "a", "rva": 16}],
                "transfers": [{"rva": 18, "target_rva": 32, "kind": "direct_call"}],
                "scenarios": {"split_code": {"status": "unsupported", "reason": "no partition"}},
            }))

    @staticmethod
    def compile(work, release, host):
        product = work / pkg.HOSTS[host][0]
        product.parent.mkdir()
        product.write_bytes(host.encode())
        for name in pkg.LICENSES.values():
            path = work / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"notice")
        return product

    def cli(self, args, **options):
        if args[1] == "-B":
            self.assertEqual(args[2:4], [pkg.ORACLE, "--verify"])
            self.assertTrue((args[4] / "pe/fixture.exe").exists())
            return subprocess.CompletedProcess(args, 0)
        product = args[0]
        self.assertEqual(product.parent.parent.name, "unpacked")
        self.assertEqual(options["env"]["PATH"], "")
        if args[1] == "--version":
            return subprocess.CompletedProcess(args, 0, pkg.encode(self.version), b"")
        output = args[args.index("--output") + 1]
        wrong = output.name.endswith("-mismatch")
        if args[1] == "query":
            self.assertEqual(pkg.decode(options["input"])["question"], "verify-build")
            terminal = {"request": "s", "query_complete": True, "status": "mismatched" if wrong else "matched"}
            return subprocess.CompletedProcess(args, 0, (json.dumps(terminal) + "\n").encode(), b"")
        self.assertEqual(args[1], "export")
        debug = args[args.index("--debug") + 1]
        image = args[args.index("--image") + 1]
        self.assertEqual(set(image.parent.iterdir()), {image, debug})
        self.assertEqual(b"mismatch/" in debug.read_bytes(), wrong)
        output.mkdir()
        complete = not wrong and not self.unsupported
        (output / "manifest.json").write_bytes(pkg.encode({
            "schema_version": 2, "logical_digest": "abc", "finished": True, "complete": complete,
        }))
        db = sqlite3.connect(output / "index.sqlite")
        try:
            db.executescript("""
                CREATE TABLE name(definition_id,spelling);
                CREATE TABLE instance(definition_id,start);
                CREATE TABLE source_instance(line,attribution,start,end);
                CREATE TABLE unit(id,object,image_id);
                CREATE TABLE source(unit_id,path);
                CREATE TABLE transfer(image_id,site,target,kind,resolution,mnemonic);
                CREATE TABLE gap(image_id,scope,family,code,needed,start,end);
                CREATE TABLE coverage(scope,family,expected,read,emitted,coalesced,skipped,unsupported,malformed,complete);
                INSERT INTO name VALUES(1,'entry');
                INSERT INTO instance VALUES(1,'0000000000000010');
            """)
            if self.unsupported:
                db.execute("INSERT INTO gap VALUES('image-1','image-1','transfers','unsupported_decoder',"
                           "'decoder',NULL,NULL)")
            else:
                db.execute("INSERT INTO transfer VALUES('image-1','0000000000000012',?,'direct_call','direct','call')",
                           (self.target,))
            if not wrong or self.leak:
                db.execute("INSERT INTO source_instance VALUES(4,'line','0000000000000010','0000000000000018')")
            db.commit()
        finally:
            db.close()
        return subprocess.CompletedProcess(args, 0 if complete else 3, b"", b"")

    def build(self, host="windows-x64"):
        out = self.root / host
        with patch.object(pkg, "compile_index", self.compile), patch.object(pkg, "imports", return_value=["runtime"]), \
                patch.object(pkg.subprocess, "run", self.cli):
            pkg.build(out, self.fixtures, RELEASE, host, DOCS)
        shutil.copytree(out, self.dist, dirs_exist_ok=True)
        return pkg.archive_path(self.dist, RELEASE, host)

    def test_round_trip_and_pair_comparison(self):
        for host in pkg.HOSTS:
            self.build(host)
        pkg.compare(self.dist, RELEASE, DOCS)
        result = pkg.decode((self.dist / "portability.json").read_bytes())
        self.assertEqual(result["differences"], {})
        case = result["native_reports"]["linux-x86_64"]["cases"]["elf-companion"]
        self.assertEqual(case["smoke"], "passed")
        self.assertEqual(case["records"]["known_answers"]["status"], "agreed")
        self.assertEqual(len((self.dist / "SHA256SUMS.txt").read_text().splitlines()), 3)
        extra = self.dist / "peelf-index-stale.zip"
        extra.write_bytes(b"stale")
        with self.assertRaisesRegex(ValueError, "unexpected release products"):
            pkg.compare(self.dist, RELEASE, DOCS)
        extra.unlink()
        report = self.dist / "linux-x86_64.json"
        data = pkg.decode(report.read_bytes())
        data["cases"]["pe-companion"]["records"]["gaps"].append(["image-1", "lines", "partial"])
        report.write_bytes(pkg.encode(data))
        pkg.compare(self.dist, RELEASE, DOCS)
        result = pkg.decode((self.dist / "portability.json").read_bytes())
        self.assertEqual(result["differences"], {"pe-companion": ["gaps"]})
        data["archive_sha256"] = "0" * 64
        report.write_bytes(pkg.encode(data))
        with self.assertRaisesRegex(ValueError, "stale report"):
            pkg.compare(self.dist, RELEASE, DOCS)

    def test_successful_smoke_with_partial_witnesses_is_not_parity(self):
        self.build("windows-x64")
        self.unsupported = True
        self.build("linux-x86_64")
        pkg.compare(self.dist, RELEASE, DOCS)
        result = pkg.decode((self.dist / "portability.json").read_bytes())
        self.assertEqual(result["symbol_and_transfer_agreement"]["pe-companion"],
                         {"windows-x64": "agreed", "linux-x86_64": "partial"})
        self.assertIn("known_answers", result["differences"]["pe-companion"])
        case = result["native_reports"]["linux-x86_64"]["cases"]["pe-companion"]
        self.assertEqual(case["smoke"], "passed")
        self.assertFalse(case["complete"])
        self.assertEqual(case["records"]["known_answers"]["unsupported_fixture_scenarios"],
                         {"split_code": "no partition"})

    def test_rejects_archive_corruption_and_schema_substitution(self):
        path = self.build()
        with zipfile.ZipFile(path) as archive:
            manifest = pkg.decode(archive.read("package.json"))
            for name in ("docs/index/transfers.md", "docs/index/observations.md",
                         "tests/fixtures/call_facts/README.md", "docs/index/examples/symbol-detail.jsonl",
                         "tests/fixtures/symbol_detail/README.md", "docs/index/examples/value-flow.jsonl",
                         "tests/fixtures/type_detail/README.md", "docs/index/examples/type-detail.jsonl"):
                self.assertIn(f"]({name})".encode(), archive.read("README.md"))
                self.assertEqual(manifest["files"][name], pkg.digest(archive.read(name)))
            for name in ("tests/fixtures/call_facts/build.py", "tests/fixtures/call_facts/calls.cpp",
                         "tests/fixtures/call_facts/provider.cpp", "tests/fixtures/call_facts/read_sites.cpp",
                         "tests/integration/index_call_facts.py", *pkg.DETAIL_ORACLE, *pkg.FLOW_ORACLE,
                         *pkg.TYPE_ORACLE):
                self.assertEqual(manifest["files"][name], pkg.digest(archive.read(name)))
            self.assertFalse(any("work-pe/" in name or "work-elf/" in name for name in archive.namelist()))
        with self.assertRaisesRegex(ValueError, "document differs"):
            pkg.unpack(path, self.root / "bad-schema", RELEASE, "windows-x64", {**DOCS, pkg.SCHEMA: b"changed"})
        path.write_bytes(path.read_bytes() + b"corrupt")
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            pkg.unpack(path, self.root / "corrupt", RELEASE, "windows-x64", DOCS)

    def test_rejects_debris_and_changed_oracle_bytes(self):
        extra = self.fixtures / "pe/build.pdb"
        extra.write_bytes(b"private")
        with self.assertRaisesRegex(ValueError, "fixture files"):
            self.build()
        extra.unlink()
        (self.fixtures / "elf/fixture.debug").write_bytes(b"wrong")
        with self.assertRaisesRegex(ValueError, "oracle path or hash"):
            self.build()

    def test_private_paths_and_dynamic_product_dependencies(self):
        for encoding in ("ascii", "utf-16le"):
            with self.assertRaisesRegex(ValueError, "private path"):
                pkg.check_private_paths("fixture.pdb", r"C:\Users\tester\fixture.c".encode(encoding))
        header = b"8664 machine (x64)\r\n    kernel32.dll\r\n    peelf_symbols.dll\r\n"
        with patch.object(pkg.subprocess, "check_output", return_value=header), \
                self.assertRaisesRegex(ValueError, "unexpected runtime"):
            pkg.imports("peelf-index.exe", "windows-x64")

    def test_product_failures_leave_no_candidate(self):
        self.version["schema_version"] = True
        with self.assertRaisesRegex(ValueError, "--version"):
            self.build()
        self.version["schema_version"] = 2
        self.leak = True
        with self.assertRaisesRegex(ValueError, "source attribution"):
            self.build()
        self.leak = False
        self.target = "000000000000000f"
        with self.assertRaisesRegex(ValueError, "known-answer mismatches") as error:
            self.build()
        self.assertIn("pe-companion", str(error.exception))
        self.assertIn("elf-companion", str(error.exception))
        self.assertFalse((self.root / "windows-x64").exists())

    def test_tag_gate_applies_to_stages_too(self):
        head = SHA.encode()
        with patch.object(pkg, "git", side_effect=[head, b"", b""]):
            self.assertTrue(pkg.identity(TAG, SHA, True)["stage"])
        with patch.object(pkg, "git", side_effect=[head, b"", b""]), self.assertRaisesRegex(ValueError, "absent"):
            pkg.identity(TAG, SHA, False)
        with patch.object(pkg, "git", side_effect=[head, b"", TAG.encode(), b"wrong"]), \
                self.assertRaisesRegex(ValueError, "tag does not identify"):
            pkg.identity(TAG, SHA, True)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            pkg.decode('{"version":"a","version":"b"}')


class Witnesses(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript("""
            CREATE TABLE unit(id,object,image_id);
            CREATE TABLE source(unit_id,path);
            INSERT INTO unit VALUES ('image-1:u:1','left.obj','image-1'),('image-1:u:2','right.obj','image-1');
        """)
        self.oracle = {
            "scenarios": {},
            "symbols": [{"name": "local_case", "unit": "left.c", "rva": 4},
                        {"name": "local_case", "unit": "right.c", "rva": 8}],
            "transfers": [{"rva": n, "kind": kind, "target_rva": target} for n, kind, target in (
                (10, "direct_call", 4), (12, "indirect_call", None), (14, "return", None),
                (16, "direct_tail", 8), (18, "indirect_tail", None),
                (20, "local_jump", 22), (22, "conditional_jump", 20))],
        }
        self.names = {("local_case", 4), ("local_case", 8)}
        self.rows = [(10, 4, "direct_call", "direct", "call"), (12, None, "indirect_call", "register", "call"),
                     (14, None, "return", "implicit", "ret"), (16, 8, "tail_candidate", "direct", "jmp"),
                     (18, None, "indirect_tail_candidate", "register", "jmp"),
                     (20, 22, "intra_body_jump", "direct", "jmp"), (22, 20, "conditional_jump", "direct", "jz")]

    def check(self, gaps=(), complete=True):
        return pkg.known_answers(self.db, self.oracle, self.names, self.rows, gaps, complete)

    def test_v1_candidate_mapping_and_conflicting_evidence(self):
        self.assertEqual(self.check()["status"], "agreed")
        self.rows[3:] = [(16, 8, "intra_body_jump", "direct", "jmp"), (18, 5, "indirect_tail_candidate", "register", "jmp"),
                         (20, 22, "tail_candidate", "direct", "jmp"), (22, 20, "tail_candidate", "direct", "jz")]
        result = self.check([("image-1", "transfers", "unsupported_decoder", "", None, None)], complete=False)
        self.assertEqual(result["status"], "failed")
        self.assertEqual([m["witness"]["rva"] for m in result["mismatches"]], [16, 18, 20, 22])

    def test_partial_requires_matching_unit_family_and_half_open_site(self):
        self.names.remove(("local_case", 8))
        self.rows.pop()
        unreported = self.check()
        self.assertEqual(unreported["status"], "failed")
        self.assertEqual(len(unreported["mismatches"]), 2)
        gaps = [("image-1:u:1", "pdb.proc", "unsupported", "", None, None),
                ("image-1", "inventory", "missing_inventory", "", None, None),
                ("image-1", "transfers", "undecodable", "", "0000000000000014", "0000000000000016")]
        self.assertEqual(len(self.check(gaps, False)["mismatches"]), 2)
        gaps.extend([("image-1:u:2", "pdb.proc", "unsupported", "", None, None),
                     ("image-1", "transfers", "unsupported_isa", "", "0000000000000016", "0000000000000017")])
        result = self.check(gaps, False)
        self.assertEqual(result["status"], "partial")
        self.assertEqual(len(result["partial"]), 2)
        self.assertEqual(self.check(gaps, True)["status"], "failed")

    def test_unresolved_tail_is_not_agreement(self):
        self.rows[3] = (16, 8, "unknown_jump", "ambiguous_ownership", "jmp")
        self.assertEqual(self.check(complete=False)["status"], "partial")
        self.rows[3] = (16, 9, "unknown_jump", "ambiguous_ownership", "jmp")
        self.assertEqual(self.check(complete=False)["status"], "failed")
        self.rows[3] = (16, 8, "tail_candidate", "direct", "jmp")
        self.rows[4] = (18, None, "dispatch", "register", "jmp")
        self.assertEqual(self.check(complete=False)["status"], "failed")
        scoped = [("image-1", "transfers", "undecodable", "", "0000000000000012", "0000000000000014")]
        self.assertEqual(self.check(scoped, False)["status"], "partial")


if __name__ == "__main__":
    unittest.main()
