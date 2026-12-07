"""C-2 evidence builder: one evidence-only dossier per commit in the labelling set.

AI-prepared tool (Claude, 2026-12-07), implementing decision D-2 (b). For each
commit on the blank labeller sheet it writes a Markdown dossier and a
``.citations.json`` sidecar for ``qa_gate.py``. A dossier contains:

* the commit, its first parent, a compare link and the diffstat;
* sets of string literals that follow ``name`` (and ``NewTool(``, ``.tool(``,
  ``registerTool(``) across the source tree, before and after, and which
  appeared or disappeared;
* changed lines that match a fixed table of plain patterns (process, network,
  file writes, environment, credential words, registration calls, package
  commands, delegation words), each with a link and line number;
* every changed line in dependency manifests.

What it never does: run SafeAI, read the study's ``commits.jsonl`` or
``key.jsonl`` (both hold SafeAI's output), interpret a change, or suggest an
answer. A pattern match is a pointer, not a finding, and the absence of a
match proves nothing. The patterns are fixed here, before any dossier is
read, and are the same for every item.

Usage:
    python c2_evidence.py --sheet SHEET.csv --targets targets.yml \\
        --cache CLONES --out OUT [--packets OFFICIAL_PACKETS] [--item ID ...] [--limit N]

Exit codes: 0 done · 1 some commits failed · 2 usage error.
"""

from __future__ import annotations

import argparse
import csv
import glob
import hashlib
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from prep_common import (
    NO_EVIDENCE_NOTE,
    PrepError,
    Sidecar,
    cached_clone,
    ensure_commit,
    git,
    web_url,
)

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
sys.path.insert(0, os.path.join(REPO, "scripts"))

PREPARED_BY = "Claude (AI assistant), research/preparation/tools/c2_evidence.py"
SOURCE_EXT = (".ts", ".tsx", ".js", ".mjs", ".cjs", ".py", ".go")
CONFIG_EXT = (".json", ".yaml", ".yml", ".toml", ".sh")
EXCLUDE = (
    ":!**/node_modules/**",
    ":!**/dist/**",
    ":!**/build/**",
    ":!**/vendor/**",
    ":!*.min.js",
    ":!*.d.ts",
    ":!*.map",
    ":!**/package-lock.json",
    ":!**/pnpm-lock.yaml",
    ":!**/yarn.lock",
    ":!**/uv.lock",
    ":!**/poetry.lock",
    ":!**/go.sum",
)
MANIFESTS = re.compile(
    r"(^|/)(package\.json|pyproject\.toml|requirements[^/]*\.txt|setup\.py|"
    r"setup\.cfg|go\.mod|Cargo\.toml|Pipfile)$"
)
MAX_LISTED = 12
MAX_OTHER = 15
ALNUM = re.compile(r"[A-Za-z0-9]")
MAX_MANIFEST_LINES = 60
MAX_FILES = 100

# Fixed before any dossier was generated. Names describe the text matched, not a meaning.
PATTERNS: list[tuple[str, str]] = [
    (
        "process or shell call",
        (
            r"child_process|\bspawn(Sync)?\(|\bexecSync\(|\bexecFile|\bexec\(|"
            r"subprocess\.|os\.system\(|os\.popen\(|\bPopen\(|exec\.Command|shell\s*[:=]\s*[Tt]rue"
        ),
    ),
    (
        "network call",
        (
            r"\bfetch\(|\baxios\b|https?\.request\(|\bhttps?\.get\(|requests\.(get|post|put|"
            r"patch|delete|request)\(|\bhttpx\.|urllib\.request|http\.NewRequest|http\.(Get|Post)\(|"
            r"\bWebSocket\("
        ),
    ),
    (
        "file write or delete",
        (
            r"\bwriteFile|\bappendFile|createWriteStream|fs\.(rm|rmdir|unlink|"
            r"mkdir|rename|copyFile)|\bopen\([^)]*['\"][wax]\+?b?['\"]|os\.(remove|unlink|rename|makedirs)|"
            r"shutil\.|os\.(WriteFile|Create|Remove|RemoveAll|Rename)\("
        ),
    ),
    (
        "environment read",
        r"process\.env|os\.environ|os\.getenv|os\.Getenv|os\.LookupEnv",
    ),
    (
        "credential word",
        (
            r"(?i)\b(api[_-]?key|access[_-]?token|secret|password|passwd|bearer|"
            r"authorization|private[_-]?key|credential)s?\b"
        ),
    ),
    (
        "tool or handler registration",
        (
            r"\.tool\(|registerTool|defineTool|NewTool\(|AddTool|"
            r"@(mcp|server|app)\.tool|@tool\b|function_tool|setRequestHandler|ListToolsRequestSchema|"
            r"CallToolRequestSchema|inputSchema|input_schema"
        ),
    ),
    (
        "permission or approval word",
        (
            r"(?i)\b(permissions?|approv(e|al|ed)|confirm(ation)?|"
            r"readOnlyHint|destructiveHint|idempotentHint|openWorldHint|allow(ed)?[_-]?list|deny)\b"
        ),
    ),
    (
        "package command",
        (
            r"\bnpm (install|i|publish|exec)\b|\bnpx\b|\bpnpm (add|install|dlx)\b|"
            r"\byarn (add|dlx)\b|\bpip3? install\b|\buvx?\b|\bgo install\b"
        ),
    ),
    ("delegation word", r"(?i)\b(handoffs?|sub-?agents?|delegat(e|ion|ed))\b"),
]
COMPILED = [(name, re.compile(rx)) for name, rx in PATTERNS]

NAME_PATTERNS = [
    re.compile(r"""\bname\s*[:=]\s*['"]([A-Za-z][A-Za-z0-9_\-.]{1,63})['"]"""),
    re.compile(r""""name"\s*:\s*"([A-Za-z][A-Za-z0-9_\-.]{1,63})\""""),
    re.compile(
        r"""(?:NewTool|\.tool|registerTool|AddTool)\(\s*['"`]([A-Za-z][A-Za-z0-9_\-.]{1,63})"""
    ),
]
NAME_GREP = r"""name|NewTool\(|\.tool\(|registerTool|AddTool\("""
# A dependency-shaped line: "pkg": "version" (JSON), a requirement specifier, or a go.mod require.
DEP_LINE = re.compile(
    r"""^\s*"[@\w./-]+"\s*:\s*"[\^~<>=*\dvwl]|^\s*(require\s+)?[\w.-]+\.[\w./-]+\s+v\d"""
)
# A requirement specifier ("name>=1.2"): a name, then an operator, tested without a regex.
REQ_NAME = re.compile(r"^\s*[A-Za-z0-9_.\[\]-]+\s*")
REQ_OPERATORS = ("==", ">=", "<=", "~=", "!=", "<", ">")


def is_dep_line(text: str) -> bool:
    if DEP_LINE.search(text):
        return True
    name = REQ_NAME.match(text)
    return bool(name) and text[name.end() :].startswith(REQ_OPERATORS)


HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def load_targets(path: str) -> dict[str, str]:
    from study_common import load_yaml

    data = load_yaml(path)
    rows = data.get("targets", data) if isinstance(data, dict) else data
    return {t["id"]: t["url"] for t in rows if t.get("status") == "confirmed"}


def read_items(sheet: str) -> list[dict[str, str]]:
    with open(sheet, encoding="utf-8", newline="") as fh:
        return [
            {k: row.get(k, "") for k in ("item", "kind", "target", "sha")}
            for row in csv.DictReader(fh)
        ]


def source_spec() -> list[str]:
    return [f"*{e}" for e in SOURCE_EXT + CONFIG_EXT] + list(EXCLUDE)


def name_sites(repo: str, rev: str) -> dict[str, list[tuple[str, int]]]:
    """Every literal that follows a ``name`` pattern, with where it occurs at ``rev``."""
    out = git(
        repo,
        "grep",
        "-n",
        "-I",
        "-E",
        NAME_GREP,
        rev,
        "--",
        *source_spec(),
        check=False,
    )
    sites: dict[str, list[tuple[str, int]]] = defaultdict(list)
    for line in out.splitlines():
        parts = line.split(":", 3)  # rev:path:line:text
        if len(parts) < 4 or not parts[2].isdigit():
            continue
        path, number, text = parts[1], int(parts[2]), parts[3]
        if MANIFESTS.search(path):
            continue
        for rx in NAME_PATTERNS:
            for match in rx.finditer(text):
                sites[match.group(1)].append((path, number))
    return sites


def changed_lines(repo: str, parent: str, sha: str) -> list[dict]:
    """Added and removed lines of the first-parent diff, with their line numbers."""
    diff = git(
        repo,
        "diff",
        "-U0",
        "-M",
        "--no-color",
        "--no-ext-diff",
        parent,
        sha,
        "--",
        *(
            [f"*{e}" for e in SOURCE_EXT + CONFIG_EXT]
            + ["*.txt", "*.cfg", "*.mod", "Dockerfile", "**/Dockerfile"]
            + list(EXCLUDE)
        ),
    )
    rows, old_path, new_path, old_no, new_no = [], None, None, 0, 0
    for line in diff.splitlines():
        if line.startswith("--- "):
            old_path = None if line[4:] == "/dev/null" else line[6:]
        elif line.startswith("+++ "):
            new_path = None if line[4:] == "/dev/null" else line[6:]
        elif line.startswith("@@"):
            m = HUNK.match(line)
            if m:
                old_no, new_no = int(m.group(1)), int(m.group(3))
        elif line.startswith("+") and new_path:
            rows.append(
                {"side": "+", "path": new_path, "line": new_no, "text": line[1:]}
            )
            new_no += 1
        elif line.startswith("-") and old_path:
            rows.append(
                {"side": "-", "path": old_path, "line": old_no, "text": line[1:]}
            )
            old_no += 1
    return rows


def pair_lines(hits: list[dict]) -> tuple[int, int, int, list[dict]]:
    """Counts of + and − lines, how many pair up by identical text, and the unpaired lines."""
    plus = Counter(h["text"].strip() for h in hits if h["side"] == "+")
    minus = Counter(h["text"].strip() for h in hits if h["side"] == "-")
    left = {"+": plus - minus, "-": minus - plus}
    only = []
    for h in hits:
        bucket = left[h["side"]]
        if bucket[h["text"].strip()] > 0:
            bucket[h["text"].strip()] -= 1
            only.append(h)
    return sum(plus.values()), sum(minus.values()), sum((plus & minus).values()), only


def cite_lines(
    side: Sidecar,
    url: str,
    repo: str,
    web: str,
    sha: str,
    parent: str,
    lines: list[dict],
    limit: int,
) -> list[str]:
    out = []
    for h in lines[:limit]:
        rev = sha if h["side"] == "+" else parent
        side.cite(url, repo, rev, h["path"], h["line"])
        out.append(
            f"- `{h['side']}` {link(web, rev, h['path'], h['line'])}: `{clip(h['text'])}`"
        )
    if len(lines) > limit:
        out.append(f"- *({len(lines) - limit} more; see the compare link)*")
    return out


def link(url: str, rev: str, path: str, line: int) -> str:
    return f"[`{path}:{line}`]({url}/blob/{rev}/{path}#L{line})"


def clip(text: str, n: int = 160) -> str:
    text = text.strip().replace("`", "'").replace("|", "\\|")
    return text if len(text) <= n else text[:n] + " …"


def build(
    target: str,
    url: str,
    sha: str,
    items: list[dict],
    repo: str,
    out: str,
    packets: str | None,
    tool_hash: str,
) -> str:
    ensure_commit(repo, sha)
    web = web_url(url)
    parents = git(repo, "rev-list", "--parents", "-n", "1", sha).split()[1:]
    if not parents:
        raise PrepError(f"{sha[:12]} has no parent")
    parent = parents[0]
    when, subject = (
        git(repo, "log", "-1", "--format=%aI%x00%s", sha).rstrip("\n").split("\x00", 1)
    )
    stem = f"{target}__{sha[:12]}"
    side = Sidecar(stem + ".md", PREPARED_BY, date.today().isoformat())

    numstat = [
        line.split("\t")
        for line in git(repo, "diff", "--numstat", "-M", parent, sha).splitlines()
        if line
    ]
    rows = changed_lines(repo, parent, sha)
    before, after = name_sites(repo, parent), name_sites(repo, sha)
    added = sorted(set(after) - set(before))
    removed = sorted(set(before) - set(after))
    official = None
    if packets:
        hits = glob.glob(
            os.path.join(packets, f"{glob.escape(target)}__*_{sha[:12]}.md")
        )
        official = os.path.basename(hits[0]) if hits else None

    kinds = sorted({i["kind"] for i in items})
    L = [
        f"# C-2 evidence dossier: `{target}` @ `{sha[:12]}`",
        "",
        "> **AI-prepared, evidence-only aid (decision D-2 (b)). Not a label.** It sits",
        "> beside the official packet and replaces nothing in it. SafeAI was not run, and",
        "> no file holding SafeAI's output was read. Pattern matches are pointers: a",
        "> match is not a finding, and no match proves nothing. **Do not send to a",
        "> labeller until the protocol-change entry is approved.**",
        "",
        "## 1. Provenance",
        "",
        "| | |",
        "|---|---|",
        "| Items | " + ", ".join("`" + i["item"] + "`" for i in items) + " |",
        f"| Official packet | `{official or 'not located'}` |",
        f"| Repository | <{web}> |",
        f"| Commit | [`{sha}`]({web}/commit/{sha}), {when} |",
        f"| Subject | {clip(subject, 200)} |",
        f"| First parent | `{parent}`"
        + (
            f" ({len(parents)} parents; first-parent diff used)"
            if len(parents) > 1
            else ""
        )
        + " |",
        f"| Compare | <{web}/compare/{parent}...{sha}> |",
        f"| Built by | `c2_evidence.py` (sha256 `{tool_hash[:16]}…`) on {date.today().isoformat()} |",
        "",
        "## 2. Files changed",
        "",
        f"{len(numstat)} files. Rows show added / removed lines (`-` = binary).",
        "",
        "| File | + | − |",
        "|---|---|---|",
    ]
    for parts in numstat[:MAX_FILES]:
        L.append(f"| `{parts[2]}` | {parts[0]} | {parts[1]} |")
    if len(numstat) > MAX_FILES:
        L.append(f"| *({len(numstat) - MAX_FILES} more files)* | | |")

    L += [
        "",
        "## 3. Names before and after",
        "",
        (
            'String literals that follow `name:` / `name=` / `"name":`, or `NewTool(`, `.tool(`, '
            "`registerTool(`, `AddTool(`, in source and config files across the whole tree "
            "(dependency manifests excluded). These include tool names and also any other "
            "named object."
        ),
        "",
        f"- Distinct names: **{len(before)}** at the parent, **{len(after)}** at the commit.",
        f"- Appeared: **{len(added)}**. Disappeared: **{len(removed)}**.",
        "",
    ]
    for title, names, sites, rev in (
        ("Appeared", added, after, sha),
        ("Disappeared", removed, before, parent),
    ):
        if not names:
            continue
        L += [f"**{title}** (first location shown):", ""]
        for n in names[:40]:
            path, number = sites[n][0]
            side.cite(url, repo, rev, path, number)
            L.append(f"- `{n}`: {link(web, rev, path, number)}")
        if len(names) > 40:
            L.append(f"- *({len(names) - 40} more)*")
        L.append("")

    L += [
        "## 4. Changed lines that match a pattern",
        "",
        "Patterns are fixed in `c2_evidence.py` and are the same for every item. `+` lines",
        "are cited at the commit, `−` lines at the parent. Dependency lock files and",
        "generated folders are excluded. A line whose text (ignoring surrounding",
        "whitespace) was both removed and added is counted as **same text**; only the",
        "other lines are listed.",
        "",
        "| Pattern | + lines | − lines | same text on both sides | only + | only − |",
        "|---|---|---|---|---|---|",
    ]
    matched = {name: [r for r in rows if rx.search(r["text"])] for name, rx in COMPILED}
    unpaired = {}
    for name, hits in matched.items():
        n_plus, n_minus, same, only = pair_lines(hits)
        unpaired[name] = only
        L.append(
            f"| {name} | {n_plus} | {n_minus} | {same} | "
            f"{sum(h['side'] == '+' for h in only)} | {sum(h['side'] == '-' for h in only)} |"
        )
    for name, only in unpaired.items():
        if not only:
            continue
        L += ["", f"**{name}**: lines only on one side", ""]
        L += cite_lines(side, url, repo, web, sha, parent, only, MAX_LISTED)

    other = [
        r
        for r in rows
        if not MANIFESTS.search(r["path"])
        and ALNUM.search(r["text"])
        and not any(rx.search(r["text"]) for _, rx in COMPILED)
    ]
    n_plus, n_minus, same, only = pair_lines(other)
    L += [
        "",
        "## 4b. Other changed lines (no pattern matched)",
        "",
        (
            f"Source and configuration lines changed that matched none of the patterns above "
            f"(lines with no letter or digit are skipped): {n_plus} added, {n_minus} removed, "
            f"{same} with the same text on both sides. The first {MAX_OTHER} of the "
            f"{len(only)} on one side only, in diff order:"
        ),
        "",
    ]
    if not only:
        L.append("None.")
    L += cite_lines(side, url, repo, web, sha, parent, only, MAX_OTHER)

    status = {}
    for line in git(repo, "diff", "--name-status", "-M", parent, sha).splitlines():
        parts = line.split("\t")
        status[parts[-1]] = parts[0][0]
    whole = {p for p, st in status.items() if st in "AD" and MANIFESTS.search(p)}
    manifest = [
        r
        for r in rows
        if MANIFESTS.search(r["path"])
        and r["text"].strip()
        and (r["path"] not in whole or is_dep_line(r["text"]))
    ]
    L += ["", "## 5. Dependency manifest lines changed", ""]
    for p in sorted(whole):
        rev = sha if status[p] == "A" else parent
        L.append(
            f"- `{p}` was {'added' if status[p] == 'A' else 'deleted'} "
            f"([whole file]({web}/blob/{rev}/{p})); only dependency-shaped lines "
            "are listed below."
        )
    if whole:
        L.append("")
    if not manifest:
        L.append("None.")
    for h in manifest[:MAX_MANIFEST_LINES]:
        rev = sha if h["side"] == "+" else parent
        side.cite(url, repo, rev, h["path"], h["line"])
        L.append(
            f"- `{h['side']}` {link(web, rev, h['path'], h['line'])}: `{clip(h['text'])}`"
        )
    if len(manifest) > MAX_MANIFEST_LINES:
        L.append(f"- *({len(manifest) - MAX_MANIFEST_LINES} more)*")

    if not side.citations:
        side.no_line_evidence = True
        L += [
            "",
            (
                f"**{NO_EVIDENCE_NOTE}** The files changed are listed in §2; read them "
                "through the compare link."
            ),
        ]
    L += [
        "",
        "## 6. Limits",
        "",
        "- Pattern matching only: no parsing, no call tracing, no data flow.",
        "- Files outside the listed types (images, docs, lock files) are not searched.",
        "- SafeAI's baseline for a commit is the previous *scanned* first-parent commit. That",
        "  is the first parent, except right after a commit the study skipped as binary-only.",
        "- Names in §3 are compared as sets: a name that moved between files counts as",
        "  unchanged.",
        "",
        "## 7. Your questions",
        "",
        (
            "Answer the questions in the official packet, on your own sheet "
            f"({' and '.join(kinds)} item{'s' if len(items) > 1 else ''}). Do not discuss "
            "with the other labeller until both sheets are in."
        ),
        "",
        "## 8. Not included, on purpose",
        "",
        "- SafeAI's output, beyond what the official packet itself states.",
        "- Any reading of what the change means, and any suggested answer.",
        "",
    ]

    path = os.path.join(out, stem + ".md")
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(L))
    side.write(os.path.join(out, stem + ".citations.json"))
    return path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="c2_evidence", description=__doc__.split("\n\n")[0]
    )
    parser.add_argument(
        "--sheet", required=True, help="a blank labeller sheet (item list)"
    )
    parser.add_argument("--targets", required=True)
    parser.add_argument("--cache", required=True, help="folder for bare clones")
    parser.add_argument("--out", required=True)
    parser.add_argument(
        "--packets", default=None, help="official packets folder (names only)"
    )
    parser.add_argument(
        "--item", action="append", default=[], help="only these item IDs"
    )
    parser.add_argument("--limit", type=int, default=0, help="at most N commits")
    args = parser.parse_args(argv)

    for forbidden in ("key.jsonl", "commits.jsonl", "changes.jsonl"):
        if os.path.basename(args.sheet) == forbidden:
            print(
                f"refusing to read {forbidden}: it holds SafeAI's output",
                file=sys.stderr,
            )
            return 2
    targets = load_targets(args.targets)
    items = read_items(args.sheet)
    if args.item:
        items = [i for i in items if i["item"] in set(args.item)]
    groups: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for item in items:
        groups[(item["target"], item["sha"])].append(item)
    keys = list(groups)[: args.limit or None]
    if not keys:
        print("no items selected", file=sys.stderr)
        return 2
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.abspath(__file__), "rb") as fh:
        tool_hash = hashlib.sha256(fh.read()).hexdigest()
    failed = 0
    for target, sha in keys:
        if target not in targets:
            print(f"FAIL {target} {sha[:12]}: not a confirmed target", file=sys.stderr)
            failed += 1
            continue
        try:
            repo = cached_clone(targets[target], args.cache)
            path = build(
                target,
                targets[target],
                sha,
                groups[(target, sha)],
                repo,
                args.out,
                args.packets,
                tool_hash,
            )
            print(f"wrote {path}")
        except PrepError as exc:
            print(f"FAIL {target} {sha[:12]}: {exc}", file=sys.stderr)
            failed += 1
    print(f"{len(keys) - failed} of {len(keys)} commits")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
