# Documentation validation and update

Instructions for an agent that checks exe_viewer's documentation against the code and corrects it. They are
complete: point an agent at this file to start. Run it after a [code review](CodeReview.MD) and any fixes that
came out of it.

```text
Read DocumentationValidationAndUpdate.MD and run it with the defaults.
Read DocumentationValidationAndUpdate.MD and run it: review=<path to the review report>
Read DocumentationValidationAndUpdate.MD and run it: scope=docs/index, edits=audit-only
```

**Goal:** a reader who follows the documents gets the described result, and everything a user or developer needs
is described. Documents describe what the code **does at the pinned revision**, not what it should do or will do.

## Settings

| Setting | Default | Other values |
|---|---|---|
| `scope` | All current documentation | Paths, or `since=<commit>` for areas changed since then |
| `revision` | `HEAD` at the start, as a full SHA | Any commit |
| `edits` | Correct the documents | `audit-only`: report and change nothing |
| `review` | None | One or more review reports, used as leads |
| `agents` | Subagents allowed, see [Split the work](#4-split-the-work) | `single` |
| `commit` | Follow [AGENTS.md](AGENTS.md#working-rules). One documentation-only commit | `none`: leave the edits uncommitted |

**Change documents only.** Do not change code, help strings, tests, schemas or build files to make a document true.
If the code looks wrong, describe what it does, and report the disagreement. Never push unless the user asks.

**A review finding is not a fix.** Check the pinned revision. If the defect is still there, document the behavior
or limit that users meet, where it matters to them. Do not write as if it were fixed.

## 1. Prepare

1. Read [AGENTS.md](AGENTS.md), [repository structure](docs/architecture/REPOSITORY_STRUCTURE.md), and the
   [decisions](docs/decisions/README.md) and [reports](docs/reports/README.md) indexes.
2. Record `git status --short`, the branch and the full SHA. Leave other people's changes alone. If the tree is
   dirty or others are working in it, use a separate branch and worktree.
3. Build the pinned revision with the commands in [AGENTS.md](AGENTS.md#build-and-test). Examples and help text must
   come from that build, not from an older or installed program.
4. List every document with `git ls-files`, and give each one a class from the next section.

## 2. Classes of document

| Class | Where | Rule |
|---|---|---|
| Current | `README.md`, `docs/USER_GUIDE.md`, `docs/ARCHITECTURE.md`, `docs/CODE_GUIDELINES.md`, `docs/index/*.md`, feature guides in `docs/`, `docs/architecture/**/*.md`, README files in subfolders, agent files | Must match the code. Correct them |
| Change log | `changes.md` | Add missing user-visible changes under "Unreleased". Leave released sections alone, except for broken links |
| Intent | `ToDo.md`, `docs/ROADMAP_DESIGN.md`, `PRODUCT_VISION.md`, `docs/MODULAR_ARCHITECTURE.md` | Keep goals, acceptance criteria and open questions. Correct a status only when the code and tests prove it |
| Record | `docs/reports/`, `docs/decisions/`, `codequality.md`, `docs/architecture/SOURCE_MAP.tsv`, anything marked as a snapshot | Do not rewrite. Fix only broken links and index rows. A changed decision gets a new file |
| Product or test input | `docs/index/schema.sql`, which is compiled into `peelf-index`, and the `.json`, `.jsonl`, `.tsv` and `.py` files under `docs/` | Treat as code: read and report, do not edit |
| Third party and generated | `third_party/`, build output, license texts | Do not edit. Check that the origin, version and license statements are right |

If a file fits two classes, use the stricter rule and say so. A dated section inside a current document is a record.

## 3. Compare in both directions

**Evidence, strongest first:** behavior of the pinned build, then code and passing tests, then help text and schemas.
Other documents are never evidence. If help text and behavior disagree, that is a product defect to report.

**Code to documents.** List what the product offers, then find where each item is described:

| Surface | Read it from | Described in |
|---|---|---|
| Programs, subcommands, options, defaults, exit codes | `--help` and `--version` of each program that has them, and the parsers in `frontends/cli`, `frontends/calls`, `apps/viewer`, `apps/index` and `apps/ghidra_engine` | README, user guide, `docs/index/` |
| Output formats, fields, units, "unknown" and truncation markers | Writers, `schema.sql`, real output | User guide, `docs/index/` |
| Panels, menus, shortcuts, settings, themes | `frontends/gui` | User guide, README |
| Lua functions, permissions and limits | `frontends/lua` | User guide |
| Files, folders and environment variables that are read or written | Code search, including `PEELF_` names | User guide, feature guides |
| Public library and plugin interfaces | `include/peelf/` headers, `libs/remote_contracts` | Architecture documents |
| Build options, presets, prerequisites, versions | `CMakeLists.txt`, `apps/*/CMakeLists.txt`, `CMakePresets.json` | README, user guide, AGENTS.md |
| CI jobs, packages and their contents | `.github/workflows/`, the install rules, `scripts/package-index.py` | README, `docs/index/`, `scripts/README.md` |
| Module ownership, data flow, threads | Code, the `Architecture.ModuleBoundaries` test | Architecture documents and diagrams |
| Platform differences, optional tools, limits | Platform code, tests that skip | Wherever the feature is described |

Include features that only an error message or a test reveals, and features that were removed or renamed.

**Documents to code.** Check every statement that could be wrong: names, paths, commands, counts, defaults, limits,
versions, outputs, support on each platform, and words such as "all", "never", "only", "automatic" and "verified".
Check numbers that appear in more than one place against each other.

Give each statement one result:

| Result | Action |
|---|---|
| Correct | Leave it, even if you would word it differently |
| Wrong or outdated | Correct it from evidence |
| Missing | Add it in the one place where readers look for it, and link from elsewhere |
| Duplicated | Keep one source and link to it |
| Unclear intent | If code and document disagree and neither is clearly right, describe the behavior and report the contradiction |
| Cannot be checked here | Leave it, and record the platform or tool it needs |

## 4. Split the work

Subagents are optional. Useful slices are: **user** (README, user guide, GUI, Lua), **index** (`docs/index/`,
`apps/index`), **developer** (architecture, diagrams, ownership, contracts), **build and release** (prerequisites,
options, CI, packages, change log) and **live and remote** (System Monitor, runtime, remote agent).

- Give each agent this file, the revision, its documents, the code they describe and the result format.
- Each document has one editor. Agents who find a problem elsewhere report it to the lead.
- The lead alone edits shared files: `README.md`, `AGENTS.md`, `changes.md`, `ToDo.md` and the index tables. The lead
  also merges duplicates, makes terms consistent and reads the complete diff.
- One agent builds and runs programs at a time. Agents do not start further agents.

## 5. Edit

- **Change what is wrong, not the style.** Keep structure, headings and anchors, because other files link to them. If a
  heading must change, update every link to it.
- **Write for the reader.** Put the task and the result first. Use short sentences, ordinary words and the names shown on
  screen. Describe behavior before implementation.
- **State limits next to the feature**, including platform, optional tools, and what an empty or partial result means.
- **Keep evidence levels.** Never turn "unverified", "planned" or "experimental" into "verified" or "supported" without
  running the named case. This applies above all to the ledger in [docs/index/README.md](docs/index/README.md#capability-and-verification-ledger).
- **Use real output.** Regenerate examples from the pinned build with fixtures from this repository. Shorten them
  visibly. Never write expected output from memory.
- **Update diagrams with the text.** Node names must match real modules, and arrows the real direction of calls or data.
- **Replace screenshots only** from the pinned build, after viewing them, and only when they mislead.
- **Keep private data out.** The repository is public: no user names, home folders, machine names, tokens, private links
  or names from private binaries, including inside examples and images.
- **Keep the record rules** in [AGENTS.md](AGENTS.md#keep-the-record-current). Do not add status notes or plans.

## 6. Validate

Run every check that applies, after the last edit:

1. **Commands.** Run each documented command that is safe, with repository fixtures and a temporary output folder. Compare
   the output and exit code with the text. Do not run commands that install software, attach to other processes, change
   the system or publish anything. Check those against the parser or script, and record them as "read, not run".
2. **Help text.** Compare every documented option with the real `--help`, in both directions.
3. **GUI statements.** Try them in the running GUI. If there is none, trace them in the code and record them as
   "traced, not seen".
4. **Links and anchors.** Save the [link check](#link-check) outside the checkout, and run it from inside the checkout with
   Python 3. Check external links separately. A timeout or a login page is "not checked", not broken.
5. **Diagrams.** Render each changed Mermaid diagram and look at it. Without a renderer, record "not rendered".
6. **Repository checks.** Run the two validators that CI uses, plus the validator of any package you touched, and the
   CTest cases whose names start with `Architecture.`.

   ```sh
   python -B docs/architecture/operations/validate.py
   python -B docs/architecture/wu-51a-integration/validate.py
   ```
7. **Diff.** Run `git diff --check`. Confirm that only documents changed, and that every new fact has evidence. Then do the
   [final review](docs/CODE_GUIDELINES.md#final-review). If no code or build input changed, record that the C++ checks do
   not apply.

Record each check as **passed**, **failed**, **skipped** or **not run**, with the command, platform and reason. A skip is
a gap to report, never a pass.

### Link check

It covers relative links and heading anchors in all Markdown files except `third_party/`, including new files that are
not committed yet. It is case-sensitive, like Linux and GitHub.

```python
import pathlib, posixpath, re, subprocess, sys, urllib.parse

ROOT = pathlib.Path(subprocess.check_output(
    ["git", "rev-parse", "--show-toplevel"], text=True, encoding="utf-8").strip())
NAMES = subprocess.check_output(
    ["git", "-C", str(ROOT), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
    text=True, encoding="utf-8").split("\0")
FILES = {n for n in NAMES if n and (ROOT / n).is_file()}
DIRS = {str(p) for n in FILES for p in pathlib.PurePosixPath(n).parents}
FENCE = re.compile(r"(?ms)^ {0,3}(`{3,}|~{3,}).*?^ {0,3}\1[`~]*\s*$")
LINK = re.compile(r"\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")


def prose(name):
    text = (ROOT / name).read_text(encoding="utf-8-sig")
    return FENCE.sub(lambda m: "\n" * m[0].count("\n"), text)


def anchors(name):
    text, found, seen = prose(name), set(), {}
    for title in re.findall(r"(?m)^ {0,3}#{1,6}[ \t]+(.+?)[ \t]*#*$", text):
        title = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", title)
        slug = re.sub(r"[^\w\- ]", "", title.lower()).replace(" ", "-")
        count = seen[slug] = seen.get(slug, -1) + 1
        found.add(f"{slug}-{count}" if count else slug)
    return found | set(re.findall(r"<a\s+(?:id|name)=[\"']([^\"']+)", text))


pages = sorted(n for n in FILES if n.lower().endswith(".md") and not n.startswith("third_party/"))
checked = broken = 0
for page in pages:
    text = re.sub(r"(`+)(?!`).+?(?<!`)\1(?!`)", "code", prose(page))
    for match in LINK.finditer(text):
        target = urllib.parse.unquote(match[1])
        if re.match(r"[a-z][a-z0-9+.-]*:", target, re.I):
            continue
        checked += 1
        path, _, anchor = target.partition("#")
        name = posixpath.normpath(posixpath.join(posixpath.dirname(page), path)) if path else page
        if name not in FILES and name not in DIRS:
            problem = "missing file"
        elif anchor and name.lower().endswith(".md") and anchor not in anchors(name):
            problem = "missing anchor"
        else:
            continue
        broken += 1
        print(f"{page}:{text.count(chr(10), 0, match.start()) + 1}: {problem}: {match[1]}")
print(f"{len(pages)} pages, {checked} relative links, {broken} broken")
sys.exit(bool(broken))
```

## 7. Hand off

```md
# Documentation update: <scope>

**Revision checked:** <full SHA>. **Commit:** <SHA or none>. **Platforms and tools:** <versions>

## Result
<Up to five sentences: state of the documents, the most important corrections, and what is still open.>

## Corrections
| Document | Was | Now | Evidence |

## Coverage
| Surface or document | Class | Checked by running, by reading or not checked | Gaps |

## Checks
| Check | Command | Platform | Result |

## Contradictions and product defects
<Document, code location, what each says, the effect on users, and who must decide. Nothing here was changed in code.>

## Review findings used
| ID | State at this revision | Documented where, or why not |

## Left alone on purpose
<Records, intent and statements that could not be checked.>
```

Return this as the final message. It is a status update, so do not commit it, unless the user asks for a report in
[docs/reports](docs/reports/README.md).

## 8. Finished when

- [ ] Every tracked document has a class, and every current document was checked or is listed as a gap.
- [ ] Every surface in the code-to-documents table was compared in both directions.
- [ ] Every correction has evidence from the pinned revision.
- [ ] No review finding is described as fixed unless the code proves it.
- [ ] Links, anchors, documented options and repository validators pass, or each failure is explained.
- [ ] Skips, optional tools and platforms that were not available are listed.
- [ ] Records are unchanged, no private data was added, and the diff contains documents only.
- [ ] Contradictions are reported with both locations, and the final message gives the result, the commit and the gaps.
