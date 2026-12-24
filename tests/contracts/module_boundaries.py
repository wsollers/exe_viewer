"""Check ownership across all hosts, including sources disabled in this build."""

from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[2]
INCLUDE = re.compile(r'^\s*#\s*include\s*[<"]peelf/([^">]+)', re.MULTILINE)
SOURCE = re.compile(r'\bsrc/[\w./-]+\.cpp\b')


def check():
    errors = []
    families = [path for base in ("libs", "frontends", "apps")
                for path in (ROOT / base).iterdir() if path.is_dir()]
    headers = {path.relative_to(family / "include" / "peelf").as_posix()
               for family in families
               for path in (family / "include" / "peelf").rglob("*")
               if path.suffix in (".hpp", ".h")}
    for family in families:
        cmake = family / "CMakeLists.txt"
        sources = SOURCE.findall(cmake.read_text(encoding="utf-8")) if cmake.exists() else []
        actual = {path.relative_to(family).as_posix() for path in family.rglob("*.cpp")}
        for name in sorted(actual | set(sources)):
            if name not in actual or sources.count(name) != 1:
                errors.append(f"{family.name}/{name} must exist and have exactly one source entry")
        for path in family.rglob("*"):
            if path.suffix not in (".cpp", ".hpp", ".h"):
                continue
            for header in INCLUDE.findall(path.read_text(encoding="utf-8-sig")):
                dep = header.split("/")[0]
                if header not in headers:
                    errors.append(f"{path.name} has an unresolved include peelf/{header}")
                if family.parent.name != "libs":
                    continue
                if dep in {"cli", "gui", "lua", "tui"} or (dep == "application" and family.name != dep):
                    errors.append(f"{path.name} depends on higher-level {header}")
                if family.name == "images" and dep not in {"images", "foundation"}:
                    errors.append(f"Image analysis requires {header} outside the target view")
                if family.name == "foundation" and dep != "foundation":
                    errors.append(f"Foundation requires {header}")
    if errors:
        raise SystemExit("\n".join(errors))


if __name__ == "__main__":
    check()
