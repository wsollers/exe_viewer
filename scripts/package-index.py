"""Build and check native peelf-index release candidates (Python 3.10+, stdlib).

Use a neutral TEMP/TMP for fixture generation (VS 2026 x64 or GCC + LLD).
From a clean checkout in an x64 VS developer shell or Ubuntu with Clang 18:
  python scripts/package-index.py fixtures --out out/native
  # Combine the resulting pe/ and elf/ directories unchanged into out/pairs.
  python scripts/package-index.py build --fixtures out/pairs --out out/dist --tag vX.Y.Z --commit FULL_SHA
  python scripts/package-index.py verify --dist out/dist --tag vX.Y.Z --commit FULL_SHA

Use --stage on both build and verify to allow an absent tag for a private
rehearsal. Stages are separately named and cannot enter the release comparison.
Verify uses the pinned checkout, dumpbin or readelf, and the native package;
it neither builds nor fetches dependencies. Only verify trusted releases:
the checksum detects corruption, not substitution of both archive and checksum.
"""

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parents[1]
ORACLE = ROOT / "tests/fixtures/build_index/build.py"
HOSTS = {"windows-x64": ("bin/peelf-index.exe", ".zip"),
         "linux-x86_64": ("bin/peelf-index", ".tar.gz")}
CAPSTONE = "accf4df62f1fba6f92cae692985d27063552601c"  # 5.0.6
STATIC = {
    "capstone": {"version": "5.0.6", "commit": CAPSTONE},
    "sqlite": {"version": "3.50.4", "sha256": "1d3049dd0f830a025a53105fc79fd2ab9431aea99e137809d064d8ee8356b032"},
    "zlib": {"version": "1.3.1", "sha256": "9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23"},
    "zstd": {"version": "1.5.6", "sha256": "8c29e06cf42aacc1eafc4077ae2ec6c6fcb96a626157e0593d5e82a34fd403c1"},
}
LICENSES = {
    "licenses/capstone.txt": "capstone/LICENSE.TXT",
    "licenses/capstone-llvm.txt": "capstone/LICENSE_LLVM.TXT",
    "licenses/zlib.txt": "build/_deps/zlib_src-src/LICENSE",
    "licenses/zstd.txt": "build/_deps/zstd_src-src/LICENSE",
}
PAIRS = {
    "pe": {"image": "fixture.exe", "companion": "fixture.pdb", "mismatch": "mismatch/fixture.pdb"},
    "elf": {"image": "fixture.elf", "companion": "fixture.debug", "mismatch": "mismatch/fixture.debug"},
}
EVIDENCE = {"map": "fixture.map", "linker_log": "linker.log", "coverage": "coverage.json", "license": "LICENSE"}
SCHEMA = "docs/index/schema.sql"
GUIDES = ("docs/index/README.md", "docs/index/transfers.md", "docs/index/observations.md")
CALL_ORACLE = ("tests/fixtures/call_facts/README.md", "tests/fixtures/call_facts/build.py",
               "tests/fixtures/call_facts/calls.cpp", "tests/fixtures/call_facts/provider.cpp",
               "tests/fixtures/call_facts/read_sites.cpp", "tests/integration/index_call_facts.py")
DETAIL_ORACLE = ("tests/fixtures/symbol_detail/README.md", "tests/fixtures/symbol_detail/build.py",
                 "tests/fixtures/symbol_detail/detail.cpp", "tests/fixtures/symbol_detail/read_detail.cpp",
                 "tests/integration/index_symbol_detail.py")
FLOW_ORACLE = ("tests/fixtures/value_flow/build.py", "tests/fixtures/value_flow/flow.cpp",
               "tests/integration/index_value_flow.py")
TYPE_ORACLE = ("tests/fixtures/type_detail/README.md", "tests/fixtures/type_detail/build.py",
               "tests/fixtures/type_detail/types.cpp", "tests/fixtures/type_detail/read_types.cpp",
               "tests/integration/index_type_detail.py", "tests/integration/index_source_identity.py",
               "tests/integration/index_spills.py", "tests/integration/index_control_flow.py",
               "tests/integration/index_pointer_paths.py", "tests/integration/index_providers.py",
               "tests/integration/index_loader.py", "tests/integration/index_metadata.py",
               "tests/integration/index_missing_targets.py", "tests/integration/index_receiver_limits.py",
               "tests/integration/index_receiver_places.py")
# The x64 oracle records register-indirect witnesses. The scanner reports
# addressing evidence, not a proof that a jump implements a tail call.
WITNESSES = {
    "direct_call": ("direct_call", "direct"),
    "indirect_call": ("indirect_call", "register"),
    "direct_tail": ("tail_candidate", "direct"),
    "indirect_tail": ("indirect_tail_candidate", "register"),
    "local_jump": ("intra_body_jump", "direct"),
    "conditional_jump": ("conditional_jump", "direct"),
    "return": ("return", "implicit"),
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()


def decode(data):
    def unique(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), "duplicate JSON field")
        return result

    return json.loads(data, object_pairs_hook=unique)


def native_host():
    require(platform.machine().lower() in ("amd64", "x86_64"), "native x64 host required")
    if sys.platform == "win32":
        return "windows-x64"
    require(sys.platform == "linux", "Windows or Linux required")
    return "linux-x86_64"


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def identity(tag, commit, stage):
    number = r"(0|[1-9][0-9]*)"
    require(re.fullmatch(rf"v{number}\.{number}\.{number}", tag), "expected tag vX.Y.Z")
    require(re.fullmatch("[0-9a-f]{40}", commit), "expected full lowercase Git commit")
    require(git("rev-parse", "HEAD").decode().strip() == commit, "checkout is not pinned commit")
    require(not git("status", "--porcelain"), "package from a clean checkout only")
    if git("tag", "--list", tag):
        actual = git("rev-parse", "--verify", f"refs/tags/{tag}^{{commit}}").decode().strip()
        require(actual == commit, "tag does not identify pinned commit")
    else:
        require(stage, "release tag is absent")
    return {"tag": tag, "stage": stage, "version": tag[1:], "commit": commit, "schema_version": 3}


def documents(commit):
    # Read canonical blobs, not host-converted CRLF or untracked local examples.
    examples = git("ls-tree", "-r", "--name-only", commit, "--", "docs/index/examples").decode().splitlines()
    require(examples and all(re.fullmatch(r"docs/index/examples/[\w-]+\.(jsonl?|sql|md)", name)
                             for name in examples), "missing or unexpected index example")
    names = ["LICENSE", *GUIDES, SCHEMA, *examples, *CALL_ORACLE, *DETAIL_ORACLE, *FLOW_ORACLE, *TYPE_ORACLE]
    require(len(set(name.lower() for name in names)) == len(names), "ambiguous document names")
    docs = {name: git("cat-file", "blob", f"{commit}:{name}") for name in names}
    docs["README.md"] = (
        b"# peelf-index\n\n[Getting started](docs/index/README.md) | "
        b"[Transfer evidence and ISA matrix](docs/index/transfers.md) | "
        b"[Run observations](docs/index/observations.md) | [SQL schema](docs/index/schema.sql) | "
        b"[Call-fact witnesses](tests/fixtures/call_facts/README.md) | "
        b"[Lazy PDB examples](docs/index/examples/symbol-detail.jsonl) | "
        b"[Variable witnesses](tests/fixtures/symbol_detail/README.md) | "
        b"[Value flow examples](docs/index/examples/value-flow.jsonl) | "
        b"[Type and dispatch examples](docs/index/examples/type-detail.jsonl) | "
        b"[Type witnesses](tests/fixtures/type_detail/README.md)\n"
    )
    return docs


def fixture_names(fmt):
    return {"expected.json", *PAIRS[fmt].values(), *EVIDENCE.values()}


def check_private_paths(name, data):
    paths = rb"(?i)(?:[a-z]:[\\/]+users[\\/]|/home/|/users/)"
    require(not re.search(paths, data) and not re.search(paths, data.replace(b"\0", b"")),
            f"private path in {name}; use a neutral build directory")


def bundle(root, fmt):
    require(root.is_dir() and not root.is_symlink(), f"missing {fmt} bundle")
    paths = list(root.rglob("*"))
    require(not any(p.is_symlink() for p in paths), "fixture links are not portable")
    files = {p.relative_to(root).as_posix(): p.read_bytes() for p in paths if p.is_file()}
    require(files.keys() == fixture_names(fmt), f"unexpected or missing {fmt} fixture files")
    expected = decode(files["expected.json"])
    require(expected["schema"] == "build-index-fixture-v1" and expected["format"] == fmt,
            f"invalid {fmt} fixture identity")
    for key, name in (PAIRS[fmt] | EVIDENCE).items():
        require(expected[key] == name and expected["sha256"][name] == digest(files[name]),
                f"invalid {fmt} oracle path or hash: {name}")
    require(expected["sha256"].keys() == files.keys() - {"expected.json"}, "unexpected oracle digest set")
    require(files[expected["companion"]] != files[expected["mismatch"]], "identical companions")
    for name, data in files.items():
        require(data, f"empty fixture: {name}")
        check_private_paths(name, data)
    return {f"fixtures/{fmt}/{name}": data for name, data in files.items()}


def generate(out):
    fmt = "pe" if native_host() == "windows-x64" else "elf"
    # Linux's Actions RUNNER_TEMP is under /home/runner, unlike the system temp.
    with tempfile.TemporaryDirectory(dir=os.environ.get("RUNNER_TEMP") if fmt == "pe" else None) as tmp:
        subprocess.run([sys.executable, "-B", ORACLE, "--out", tmp], cwd=ROOT, check=True)
        files = bundle(Path(tmp) / fmt, fmt)
        for name, data in files.items():
            path = out / name.removeprefix("fixtures/")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)


def compile_index(work, release, host):
    for name in ("zlib", "zstd", "sqlite"):
        source = "sqlite" if name == "sqlite" else "debug_compression"
        cmake = (ROOT / f"third_party/{source}.cmake").read_text(encoding="utf-8")
        require(f"SHA256={STATIC[name]['sha256']}" in cmake, f"update {name} source pin")

    # Resolve the mutable upstream tag before letting CMake execute third-party code.
    capstone = work / "capstone"
    subprocess.run(["git", "clone", "-c", "core.autocrlf=false", "--depth=1",
                    "--branch", STATIC["capstone"]["version"],
                    "https://github.com/capstone-engine/capstone.git", capstone], check=True)
    require(git("-C", str(capstone), "rev-parse", "HEAD").decode().strip() == CAPSTONE,
            "Capstone tag differs from pinned commit")
    build = work / "build"
    output = work / "bin"
    if host == "windows-x64":
        toolchain = ["-A", "x64", "-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded",
                     "-DPEELF_DIA_INCLUDE_DIR:PATH=", "-DPEELF_DIA_GUIDS_LIBRARY:FILEPATH="]
    else:
        # std::source_location can retain absolute paths even in a stripped Release binary.
        flags = f'-O3 -DNDEBUG "-ffile-prefix-map={ROOT}=." "-ffile-prefix-map={work}=build"'
        toolchain = ["--preset", "clang18-headless-release",
                     f"-DCMAKE_C_FLAGS_RELEASE={flags}", f"-DCMAKE_CXX_FLAGS_RELEASE={flags}"]
    subprocess.run([
        "cmake", *toolchain, "-S", ROOT, "-B", build,
        "-DCMAKE_BUILD_TYPE=Release", f"-DCMAKE_RUNTIME_OUTPUT_DIRECTORY_RELEASE={output}",
        f"-DFETCHCONTENT_SOURCE_DIR_CAPSTONE={capstone}", "-DPEELF_BUILD_INDEX:BOOL=ON",
        f"-DPEELF_INDEX_VERSION:STRING={release['version']}",
        f"-DPEELF_INDEX_COMMIT:STRING={release['commit']}",
        "-DPEELF_BUILD_ANALYSIS=ON", "-DPEELF_BUILD_SHARED=OFF", "-DBUILD_SHARED_LIBS=OFF", "-DPEELF_BUILD_GUI=OFF",
        "-DPEELF_BUILD_VIEWER=OFF", "-DPEELF_BUILD_TESTS=OFF", "-DPEELF_BUILD_GHIDRA_ENGINE=OFF",
        "-DPEELF_ENABLE_ASMTK=OFF", "-DPEELF_WARNINGS_AS_ERRORS=ON",
    ], cwd=ROOT, check=True)
    subprocess.run(["cmake", "--build", build, "--config", "Release", "--target", "peelf_index",
                    "--parallel"], cwd=ROOT, check=True)
    product = work / HOSTS[host][0]
    require([p.name for p in output.iterdir()] == [product.name] and not product.is_symlink(),
            "missing or conflicting peelf-index products")
    return product


def imports(product, host):
    if host == "windows-x64":
        output = subprocess.check_output(["dumpbin", "/nologo", "/headers", "/dependents", product],
                                         env={**os.environ, "VSLANG": "1033"})
        require(re.search(rb"\b8664 machine", output), "not an x64 PE")
        names = re.findall(rb"(?im)^\s+(\S+\.dll)\s*$", output)
        allowed = (r"(?:kernel32|advapi32|bcrypt|crypt32|dbghelp|ntdll|ole32|oleaut32|rpcrt4|shell32|"
                   r"user32|version|winhttp|wintrust|ws2_32|api-ms-win-[\w-]+)\.dll")
    else:
        output = subprocess.check_output(["readelf", "-h", "-d", product], env={**os.environ, "LC_ALL": "C"})
        require(b"ELF64" in output and b"X86-64" in output, "not an x86-64 ELF")
        names = re.findall(rb"\(NEEDED\).*?\[([^]]+)\]", output)
        allowed = r"(?:ld-linux-x86-64|lib(?:c|m|c\+\+|c\+\+abi|dl|gcc_s|pthread|unwind))\.so\.\d+"
    names = sorted({name.decode("ascii").lower() for name in names})
    require(names and all(re.fullmatch(allowed, name) for name in names),
            f"missing or unexpected runtime imports: {names}")
    return names


def archive_path(dist, release, host):
    prefix = "stage-" if release["stage"] else ""
    return dist / f"{prefix}peelf-index-{release['tag']}-{host}{HOSTS[host][1]}"


def write_archive(path, files, product):
    if path.suffix == ".zip":
        with zipfile.ZipFile(path, "x") as archive:
            for name, data in sorted(files.items()):
                archive.writestr(zipfile.ZipInfo(name), data, compress_type=zipfile.ZIP_DEFLATED)
    else:
        with gzip.GzipFile(str(path), "xb", mtime=0) as compressed, \
                tarfile.open(fileobj=compressed, mode="w") as archive:
            for name, data in sorted(files.items()):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = 0o755 if name == product else 0o644
                archive.addfile(info, io.BytesIO(data))
    sha = digest(path.read_bytes())
    path.with_name(path.name + ".sha256").write_bytes(f"{sha}  {path.name}\n".encode())


def unpack(path, dest, release, host, docs):
    sha = digest(path.read_bytes())
    require(path.with_name(path.name + ".sha256").read_bytes() == f"{sha}  {path.name}\n".encode(),
            "archive checksum mismatch")
    product = HOSTS[host][0]
    remaining = {product, "package.json", *LICENSES, *docs,
                 *(f"fixtures/{fmt}/{name}" for fmt in PAIRS for name in fixture_names(fmt))}
    hashes = {}

    def extract(name, data):
        require(name in remaining and data, f"unexpected, duplicate or empty entry: {name}")
        remaining.remove(name)
        if name in docs:
            require(data == docs[name], f"document differs from pinned revision: {name}")
        if name == product:
            check_private_paths(name, data)
        target = dest / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        if name != "package.json":
            hashes[name] = digest(data)

    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as archive:
            for info in archive.infolist():
                require(info.external_attr >> 28 in (0, 8), "non-file ZIP entry")
                extract(info.filename, archive.read(info))
    else:
        with tarfile.open(path, "r:gz") as archive:
            for info in archive:
                require(info.isfile() and info.mode == (0o755 if info.name == product else 0o644),
                        "invalid tar entry or executable mode")
                extract(info.name, archive.extractfile(info).read())
                (dest / info.name).chmod(info.mode)
    require(not remaining, f"missing package entries: {sorted(remaining)}")
    manifest = decode((dest / "package.json").read_bytes())
    expected = {**release, "host": host, "files": hashes, "static": STATIC, "runtime": manifest["runtime"]}
    require(encode(manifest) == encode(expected), "package identity, inventory or checksums disagree")
    return sha, manifest


def rva(value):
    require(isinstance(value, str) and re.fullmatch("[0-9a-f]{16}", value), "non-canonical database RVA")
    return int(value, 16)


def known_answers(db, oracle, names, transfers, gaps, complete):
    units = {}
    for scope, obj, path in db.execute(
            "SELECT u.id,u.object,s.path FROM unit u LEFT JOIN source s ON s.unit_id=u.id "
            "WHERE u.image_id='image-1'"):
        for file in (obj, path):
            if file:
                units.setdefault(scope, set()).add(Path(file.replace("\\", "/")).stem)

    def diagnostic(families, site, unit=None):
        if complete:
            return None
        for scope, family, code, _, start, end in gaps:
            if family not in families or not code:
                continue
            if scope != "image-1" and (not unit or Path(unit).stem not in units.get(scope, ())):
                continue
            if (start is None and end is None) or (
                    start is not None and end is not None and rva(start) <= site < rva(end)):
                return {"scope": scope, "family": family, "code": code, "start": start, "end": end}
        return None

    failed, partial = [], []
    expected = {(s["name"], s["rva"]) for s in oracle["symbols"]}
    require(expected and all(isinstance(name, str) and type(site) is int for name, site in expected),
            "invalid symbol oracle")
    families = {"symbols", "debug", "pdb.proc", "pdb.symbol", "pdb.module",
                "dwarf.subprogram", "dwarf.ranges", "dwarf.units"}
    for symbol in oracle["symbols"]:
        name, site = symbol["name"], symbol["rva"]
        if (name, site) in names:
            continue
        other = sorted(offset for spelling, offset in names - expected if spelling == name)
        gap = diagnostic(families, site, symbol["unit"])
        if gap and not other:
            partial.append({"symbol": symbol, "gap": gap})
        else:
            failed.append({"symbol": symbol, "unexpected_rvas": other})

    observed = {site: (kind, resolution, target) for site, target, kind, resolution, _ in transfers}
    witnesses = oracle["transfers"]
    require(witnesses and len({w["rva"] for w in witnesses}) == len(witnesses), "invalid transfer oracle")
    for witness in witnesses:
        site, target = witness["rva"], witness["target_rva"]
        kind, resolution = WITNESSES[witness["kind"]]
        require(type(site) is int and (type(target) is int if resolution == "direct" else target is None),
                "invalid oracle transfer address")
        actual = observed.get(site)
        if actual == (kind, resolution, target):
            continue
        issue = {"witness": witness, "expected_kind": kind, "expected_resolution": resolution,
                 "observed": None if actual is None else
                 {"kind": actual[0], "resolution": actual[1], "target_rva": actual[2]}}
        gap = diagnostic({"transfers", "executable_bytes"}, site)
        unresolved_tail = (witness["kind"] == "indirect_tail" and actual == ("dispatch", "register", None))
        if gap and (actual is None or unresolved_tail):
            partial.append({**issue, "gap": gap})
        elif (not complete and witness["kind"] in ("direct_tail", "local_jump") and actual
              and actual[0] == "unknown_jump" and actual[1] in ("unowned", "ambiguous_ownership")
              and actual[2] == target):
            partial.append(issue)  # Site-specific ownership uncertainty, not a verified tail.
        else:
            failed.append(issue)
    unsupported = {k: v["reason"] for k, v in oracle["scenarios"].items() if v["status"] == "unsupported"}
    return {"status": "failed" if failed else "partial" if partial else "agreed",
            "symbols_checked": len(expected), "sites_checked": len(witnesses),
            "mismatches": failed, "partial": partial, "unsupported_fixture_scenarios": unsupported}


def records(db, oracle, mismatch, complete):
    # Compare public values, never database row IDs, host paths or database bytes.
    lines = [(line, attribution, rva(start) if start is not None else None,
              rva(end) if end is not None else None) for line, attribution, start, end in db.execute(
        "SELECT DISTINCT line,attribution,start,end FROM source_instance ORDER BY 1,2,3,4")]
    require(not mismatch or not lines, "mismatched companion supplied source attribution")
    names = {(name, rva(start)) for name, start in db.execute(
        "SELECT DISTINCT n.spelling,i.start FROM name n JOIN instance i USING(definition_id) "
        "WHERE i.start IS NOT NULL")}
    transfers = [(rva(site), None if target is None else rva(target), kind, resolution, mnemonic)
                 for site, target, kind, resolution, mnemonic in db.execute(
                     "SELECT site,target,kind,resolution,mnemonic FROM transfer WHERE image_id='image-1' ORDER BY site")]
    gaps = list(db.execute("SELECT scope,family,code,needed,start,end FROM gap "
                           "WHERE image_id='image-1' ORDER BY 1,2,3,4,5,6"))
    agreement = ({"status": "not_applicable"} if mismatch else
                 known_answers(db, oracle, names, transfers, gaps, complete))
    return {
        "symbols": sorted(names), "source_lines": lines, "transfers": transfers,
        "known_answers": agreement, "gaps": gaps,
        "coverage": list(db.execute(
            "SELECT scope,family,expected,read,emitted,coalesced,skipped,unsupported,malformed,complete "
            "FROM coverage ORDER BY 1,2,3,4,5,6,7,8,9,10")),
    }


def expected_version(release):
    return {**{k: release[k] for k in ("commit", "version", "schema_version")},
            "sqlite_version": STATIC["sqlite"]["version"],
            "capstone_version": STATIC["capstone"]["version"], "backend": "builtin"}


def smoke(product, release, fixtures, scratch):
    # No developer PATH, symbol-server settings, cache, or build-tree search path.
    env = {k: os.environ[k] for k in ("SystemRoot", "WINDIR") if k in os.environ}
    env.update(HOME=str(scratch), USERPROFILE=str(scratch), TEMP=str(scratch), TMP=str(scratch),
               TMPDIR=str(scratch), PATH="", DEBUGINFOD_URLS="")

    def run(*args, stdin=b"", codes=(0,)):
        result = subprocess.run([product, *args], cwd=scratch, env=env, input=stdin,
                                capture_output=True, timeout=120)
        require(result.returncode in codes, f"{args[0]} exit {result.returncode}: {result.stderr!r}")
        return result

    version = decode(run("--version").stdout)
    expected = expected_version(release)
    require(encode({k: version[k] for k in expected}) == encode(expected), "--version disagrees with package")
    cases = {}
    for fmt, paths in PAIRS.items():
        for kind, status in (("companion", "matched"), ("mismatch", "mismatched")):
            case = f"{fmt}-{kind}"
            source = fixtures / fmt
            # The wrong companion must be the only discoverable sidecar. Never
            # give the indexer an oracle, a fallback match, a map or a linker log.
            pair = scratch / f"{case}-inputs"
            pair.mkdir()
            image = shutil.copyfile(source / paths["image"], pair / paths["image"])
            debug = shutil.copyfile(source / paths[kind], pair / paths["companion"])
            output = scratch / case
            export = run("export", "--image", image, "--debug", debug,
                         "--output", output, "--threads", "1", "--shards", "1", codes=(0, 3))
            manifest = decode((output / "manifest.json").read_bytes())
            require(manifest["finished"] is True and manifest["complete"] is (export.returncode == 0)
                    and (kind != "mismatch" or export.returncode == 3)
                    and type(manifest["schema_version"]) is int
                    and manifest["schema_version"] == release["schema_version"]
                    and isinstance(manifest["logical_digest"], str) and manifest["logical_digest"],
                    f"{case}: inconsistent export manifest")
            db = output / "index.sqlite"
            require(db.is_file() and db.stat().st_size > 0, f"{case}: missing database")
            conn = sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)
            try:
                require(conn.execute("PRAGMA integrity_check").fetchall() == [("ok",)],
                        f"{case}: database integrity failure")
                facts = records(conn, decode((source / "expected.json").read_bytes()),
                                kind == "mismatch", manifest["complete"])
            finally:
                conn.close()
            query = run("query", "--output", output,
                        stdin=b'{"request":"s","question":"verify-build","scope":"image-1"}\n')
            rows = [decode(line) for line in query.stdout.splitlines()]
            require(rows and all(row["request"] == "s" for row in rows)
                    and not any(row.get("query_complete") for row in rows[:-1])
                    and rows[-1]["query_complete"] is True and rows[-1]["status"] == status,
                    f"{case}: invalid verify-build terminal")
            cases[case] = {
                "complete": manifest["complete"], "logical_digest": manifest["logical_digest"],
                "status": status, "smoke": "passed", "records": facts,
                "diagnostics": {k: manifest[k] for k in ("diagnostics", "gaps", "limitations") if k in manifest},
                "query": rows, "stderr": (export.stderr + query.stderr).decode("utf-8"),
            }
    # Keep native diagnostics as evidence outside the distribution, without temporary paths.
    report = encode({"version": expected, "cases": cases})
    for value in (str(scratch.parent), scratch.parent.as_posix()):
        report = report.replace(json.dumps(value)[1:-1].encode(), b"<check>")
    return decode(report)


def verify(path, release, host, docs):
    with tempfile.TemporaryDirectory() as tmp:
        dest = Path(tmp) / "unpacked"
        scratch = Path(tmp) / "check"
        scratch.mkdir()
        sha, manifest = unpack(path, dest, release, host, docs)
        product = dest / HOSTS[host][0]
        fixtures = dest / "fixtures"
        require(imports(product, host) == manifest["runtime"], "runtime inventory differs from product")
        for fmt in PAIRS:
            bundle(fixtures / fmt, fmt)
        subprocess.run([sys.executable, "-B", ORACLE, "--verify", fixtures], cwd=scratch, check=True)
        result = smoke(product, release, fixtures, scratch)
        failures = {case: row["records"]["known_answers"]["mismatches"] for case, row in result["cases"].items()
                    if row["records"]["known_answers"]["status"] == "failed"}
        require(not failures, f"CLI smoke passed; known-answer mismatches:\n{encode(failures).decode()}")
        return {"archive_sha256": sha, "host": host, "schema_sha256": manifest["files"][SCHEMA], **result}


def build(out, fixtures, release, host, docs):
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        files = dict(docs)
        for fmt in PAIRS:
            files.update(bundle(fixtures / fmt, fmt))
        product = compile_index(work, release, host)
        files[HOSTS[host][0]] = product.read_bytes()
        files.update({name: (work / src).read_bytes().replace(b"\r\n", b"\n") for name, src in LICENSES.items()})
        files["package.json"] = encode({
            **release, "host": host, "static": STATIC, "runtime": imports(product, host),
            "files": {name: digest(data) for name, data in files.items()},
        })
        ready = work / "ready"
        ready.mkdir()
        path = archive_path(ready, release, host)
        write_archive(path, files, HOSTS[host][0])
        report = verify(path, release, host, docs)
        (ready / f"{host}.json").write_bytes(encode(report))
        shutil.copytree(ready, out)


def compare(dist, release, docs):
    reports = {}
    shared = {}
    checksums = []
    products = {archive_path(dist, release, host).name for host in HOSTS}
    permitted = products | {f"{name}.sha256" for name in products} | {f"{host}.json" for host in HOSTS}
    require({p.name for p in dist.iterdir()} - {"SHA256SUMS.txt", "portability.json"} == permitted,
            "missing or unexpected release products")
    for host, (product, _) in HOSTS.items():
        path = archive_path(dist, release, host)
        with tempfile.TemporaryDirectory() as tmp:
            sha, manifest = unpack(path, Path(tmp), release, host, docs)
        report = decode((dist / f"{host}.json").read_bytes())
        require(report["archive_sha256"] == sha and report["host"] == host
                and report["schema_sha256"] == manifest["files"][SCHEMA], f"{host}: stale report")
        require(encode(report["version"]) == encode(expected_version(release)), f"{host}: invalid version")
        shared[host] = {k: v for k, v in manifest["files"].items() if k != product}
        reports[host] = report
        checksums.append(f"{sha}  {path.name}\n")
    windows, linux = HOSTS
    require(shared[windows] == shared[linux], "release inputs differ between hosts")
    left, right = reports[windows]["cases"], reports[linux]["cases"]
    expected = {f"{fmt}-{k}" for fmt in PAIRS for k in ("companion", "mismatch")}
    require(left.keys() == right.keys() == expected, "missing or conflicting native results")
    differences, agreement = {}, {}
    for case in sorted(expected):
        status = "mismatched" if case.endswith("-mismatch") else "matched"
        agreement[case] = {}
        for host in HOSTS:
            row = reports[host]["cases"][case]
            require(row["smoke"] == "passed" and row["status"] == status and type(row["complete"]) is bool,
                    f"{case}: {host} failed smoke verification")
            answers = row["records"]["known_answers"]
            agreement[case][host] = answers["status"]
            if status == "mismatched":
                require(not row["complete"] and answers["status"] == "not_applicable",
                        f"{case}: {host} invalid rejection")
            else:
                outcome = "partial" if answers["partial"] else "agreed"
                require(not answers["mismatches"] and answers["status"] == outcome
                        and answers["symbols_checked"] > 0 and answers["sites_checked"] > 0
                        and not (answers["partial"] and row["complete"]),
                        f"{case}: {host} invalid known-answer result")
        for key in ("complete", "diagnostics", "stderr", "query", "logical_digest"):
            if left[case][key] != right[case][key]:
                differences.setdefault(case, []).append(key)
        for key in ("symbols", "source_lines", "transfers", "gaps", "coverage", "known_answers"):
            if left[case]["records"][key] != right[case]["records"][key]:
                differences.setdefault(case, []).append(key)
    result = {**release, "native_reports": reports, "differences": differences,
              "symbol_and_transfer_agreement": agreement}
    report = encode(result)
    (dist / "portability.json").write_bytes(report)
    checksums.append(f"{digest(report)}  portability.json\n")
    (dist / "SHA256SUMS.txt").write_bytes("".join(checksums).encode())
    print(f"Compiler symbol and transfer agreement: {agreement}")
    print(f"Native diagnostic and record differences: {differences}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("fixtures").add_argument("--out", type=Path, required=True)
    for cmd in ("build", "verify", "compare"):
        sub = commands.add_parser(cmd)
        sub.add_argument("--tag", required=True)
        sub.add_argument("--commit", required=True)
        if cmd != "compare":
            sub.add_argument("--stage", action="store_true")
        if cmd == "build":
            sub.add_argument("--fixtures", type=Path, required=True)
            sub.add_argument("--out", type=Path, required=True)
        else:
            sub.add_argument("--dist", type=Path, required=True)
    args = parser.parse_args()
    if args.command in ("fixtures", "build"):
        require(not args.out.exists(), "refusing to overwrite output directory")
    if args.command == "fixtures":
        generate(args.out)
        return
    release = identity(args.tag, args.commit, getattr(args, "stage", False))
    docs = documents(args.commit)
    if args.command == "build":
        build(args.out, args.fixtures, release, native_host(), docs)
    elif args.command == "verify":
        host = native_host()
        report = verify(archive_path(args.dist, release, host), release, host, docs)
        print(encode(report).decode())
    else:
        compare(args.dist, release, docs)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, sqlite3.Error, subprocess.SubprocessError,
            zipfile.BadZipFile, tarfile.TarError) as error:
        sys.exit(f"package-index: {error}")
