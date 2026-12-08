"""C-3 evidence builder: one evidence-only dossier per incident candidate.

AI-prepared tool (Claude, 2026-12-07), implementing decision D-2 (b) for C-3.
It goes beside the official packet from ``scripts/incident_verify.py packets``
and replaces nothing in it. For each candidate, in the pre-registered order
(``sha256("<seed>:<id>")``), it writes a Markdown dossier and a
``.citations.json`` sidecar for ``qa_gate.py``. A dossier contains:

* provenance, and a check that ``vulnerable_ref`` is a parent of ``fixed_ref``;
* the other candidates that share the same fix commit, and whether their
  drafted ``paths`` are identical (finding Q-3);
* every file the fix changes, with line counts, and where the official packet
  cuts its diff (finding Q-4);
* the code at the vulnerable revision around every line the fix changes in the
  drafted paths, each excerpt cited by line (finding Q-4);
* the pull requests and commits the advisory's references name in the same
  repository, with facts about each one: merged when, merge commit, whether
  that commit is in the history of the vulnerable revision.

What it never does: run SafeAI, map the flaw to a rule, say anything about
``static_visibility`` or ``decision``, or call a commit the one that
introduced the flaw. Every heading and limit is fixed here and is the same for
every candidate.

Usage:
    python c3_evidence.py --registry research/credibility/incidents.yml \\
        --cache CLONES --out OUT (--count N | --id ID ...) [--offline]

``--offline`` skips the GitHub API (advisory references and pull requests).

Exit codes: 0 done · 1 some candidates failed · 2 usage error.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess  # fixed argv lists only, never shell=True
import sys
from collections import defaultdict
from datetime import date
from typing import Any

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from prep_common import (
    GITHUB,
    PrepError,
    Sidecar,
    cached_clone,
    ensure_commit,
    file_lines,
    git,
    web_url,
)

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
sys.path.insert(0, os.path.join(REPO, "scripts"))

PREPARED_BY = "Claude (AI assistant), research/preparation/tools/c3_evidence.py"
CONTEXT = 3  # lines shown before and after each changed line
MAX_FILE_LINES = 80  # excerpt lines per file, at most
MIN_FILE_LINES = 20  # a file's share is never cut below this
MIN_PART_LINES = 10  # the smallest start of a region worth showing on its own
MAX_TOTAL_LINES = 400  # excerpt lines per dossier
MAX_LINE_CHARS = 240  # longer lines are shortened in the text, not in the citation
PACKET_PATCH_LINES = 120  # incident_verify.MAX_PATCH_LINES, repeated for the text
HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
MENTION = re.compile(r"(?<![\w/&])#(\d{1,6})\b")
REF = re.compile(
    r"^https://github\.com/([\w.-]+)/([\w.-]+)/(pull|pulls|commit|commits)/([0-9a-fA-F]+|\d+)"
)


# --- inputs ------------------------------------------------------------------------


def load_order(registry: str, seed: int) -> list[dict[str, Any]]:
    from incident_verify import load_registry, verification_order

    return verification_order(load_registry(registry)["incidents"], seed)


def select(
    order: list[dict], count: int | None, ids: list[str] | None
) -> list[tuple[int, dict]]:
    ranked = list(enumerate(order, 1))
    if ids:
        wanted = set(ids)
        missing = wanted - {e["id"] for _, e in ranked}
        if missing:
            raise PrepError(f"not a candidate: {', '.join(sorted(missing))}")
        return [(r, e) for r, e in ranked if e["id"] in wanted]
    return ranked[: count or 0]


def gh_json(path: str, cache: str) -> Any:
    """``gh api`` GET, cached as JSON under ``cache/gh/`` so a re-run reads the same answer."""
    name = re.sub(r"[^\w.-]", "_", path) + ".json"
    cached = os.path.join(cache, "gh", name)
    if os.path.isfile(cached):
        with open(cached, encoding="utf-8") as fh:
            return json.load(fh)
    out = subprocess.run(
        ["gh", "api", "-X", "GET", path],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=300,
        check=False,
    )
    if out.returncode != 0:
        raise PrepError(f"gh api {path}: {out.stderr.strip()[:200]}")
    data = json.loads(out.stdout)
    os.makedirs(os.path.dirname(cached), exist_ok=True)
    with open(cached, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(data, fh, indent=1)
    return data


def named_refs(references: list[Any], owner: str, name: str) -> list[tuple[str, str]]:
    """``(kind, value)`` for each pull request or commit in the same repository, in order."""
    seen, found = set(), []
    for ref in references or []:
        url = ref.get("url") if isinstance(ref, dict) else ref
        match = REF.match(str(url or ""))
        if not match or (match.group(1).lower(), match.group(2).lower()) != (
            owner.lower(),
            name.lower(),
        ):
            continue
        kind = "pull" if match.group(3).startswith("pull") else "commit"
        value = match.group(4).lower()
        if kind == "pull" and not value.isdigit():
            continue
        if (kind, value) not in seen:
            seen.add((kind, value))
            found.append((kind, value))
    return found


def advisory_refs(
    advisory: dict[str, Any], owner: str, name: str
) -> list[tuple[str, str, str]]:
    """``(kind, value, where)``: references first, then links and ``#N`` in the description."""
    found = [
        (k, v, "references")
        for k, v in named_refs(advisory.get("references") or [], owner, name)
    ]
    seen = {(k, v) for k, v, _ in found}
    text = advisory.get("description") or ""
    urls = re.findall(r"https://github\.com/[^\s)\]>'\"]+", text)
    numbers = [
        f"https://github.com/{owner}/{name}/pull/{n}" for n in MENTION.findall(text)
    ]
    for kind, value in named_refs(urls + numbers, owner, name):
        if (kind, value) not in seen:
            seen.add((kind, value))
            found.append((kind, value, "description"))
    return found


def ref_row(
    kind: str,
    value: str,
    where: str,
    repo: str,
    url: str,
    owner: str,
    name: str,
    vuln: str,
    fixed: str,
    cache: str,
) -> str:
    title, merged, sha = "—", "—", ""
    if kind == "pull":
        label = f"[#{value}]({url}/pull/{value})"
        try:
            pr = gh_json(f"repos/{owner}/{name}/pulls/{value}", cache)
        except PrepError:
            return (
                f"| {label} | {where} | not a pull request, or not readable | | | | |"
            )
        title = (pr.get("title") or "").replace("|", "/")
        merged = (pr.get("merged_at") or "not merged")[:10]
        sha = (pr.get("merge_commit_sha") or "") if pr.get("merged_at") else ""
    else:
        label = f"[`{value[:12]}`]({url}/commit/{value})"
        ensure_commit_quiet(repo, value)
        sha = git(
            repo, "rev-parse", "--verify", "-q", value + "^{commit}", check=False
        ).strip()
        if sha:
            title = (
                git(repo, "show", "-s", "--format=%s", sha).strip().replace("|", "/")
            )
            merged = git(repo, "show", "-s", "--format=%cs", sha).strip()
    if not sha:
        return f"| {label} | {where} | {title} | {merged} | — | — | — |"
    ensure_commit_quiet(repo, sha)
    history = {True: "yes", False: "no", None: "commit not in the clone"}[
        is_ancestor(repo, sha, vuln)
    ]
    commit = f"[`{sha[:12]}`]({url}/commit/{sha})"
    return (
        f"| {label} | {where} | {title} | {merged} | {commit} | "
        f"{'yes' if sha == fixed else 'no'} | {history} |"
    )


# --- git facts ---------------------------------------------------------------------


def parents(repo: str, sha: str) -> list[str]:
    return git(repo, "rev-list", "--parents", "-n", "1", sha).split()[1:]


def is_ancestor(repo: str, a: str, b: str) -> bool | None:
    """True or False; None when ``a`` is not in the clone."""
    if git(repo, "cat-file", "-t", a, check=False).strip() != "commit":
        return None
    out = subprocess.run(
        ["git", "-C", repo, "merge-base", "--is-ancestor", a, b],
        capture_output=True,
        check=False,
    )
    return out.returncode == 0


def numstat(repo: str, old: str, new: str) -> list[tuple[str, str, str, str]]:
    """``(status, path_at_old, path_at_new, counts)`` for every file the fix changes."""
    status = {}
    for line in git(repo, "diff", "--name-status", "-M", old, new).splitlines():
        parts = line.split("\t")
        status[parts[-1]] = (parts[0][0], parts[1])
    rows = []
    for line in git(repo, "diff", "--numstat", "-M", old, new).splitlines():
        added, deleted, path = line.split("\t", 2)
        if " => " in path:  # rename: "dir/{a => b}.py" or "a => b"
            new_path = status_path(path)
        else:
            new_path = path
        kind, old_path = status.get(new_path, ("M", new_path))
        counts = "binary" if added == "-" else f"+{added} −{deleted}"
        rows.append((kind, old_path, new_path, counts))
    return rows


def status_path(path: str) -> str:
    match = re.match(r"^(.*)\{(.*) => (.*)\}(.*)$", path)
    if match:
        return (match.group(1) + match.group(3) + match.group(4)).replace("//", "/")
    return path.split(" => ")[1]


def old_ranges(repo: str, old: str, new: str, path: str) -> list[tuple[int, int, bool]]:
    """``(start, end, insertion)`` at ``old`` for each hunk of the fix in ``path``."""
    ranges = []
    for line in git(repo, "diff", "-U0", "-M", old, new, "--", path).splitlines():
        match = HUNK.match(line)
        if not match:
            continue
        start, count = int(match.group(1)), int(match.group(2) or "1")
        if count == 0:  # pure insertion after line ``start``
            ranges.append((max(start, 1), max(start, 1), True))
        else:
            ranges.append((start, start + count - 1, False))
    return ranges


def windows(
    ranges: list[tuple[int, int, bool]], total: int
) -> list[tuple[int, int, set[int]]]:
    """Merge hunks into excerpt windows with CONTEXT lines; marks the lines the fix changes."""
    merged: list[list[Any]] = []
    for start, end, insertion in ranges:
        lo, hi = max(1, start - CONTEXT), min(total, end + CONTEXT)
        marks = set() if insertion else set(range(start, end + 1))
        if merged and lo <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], hi)
            merged[-1][2] |= marks
        else:
            merged.append([lo, hi, marks])
    return [(lo, hi, marks) for lo, hi, marks in merged if lo <= hi]


# --- dossier -----------------------------------------------------------------------


def link(url: str, rev: str, path: str, start: int, end: int | None = None) -> str:
    anchor = f"#L{start}" + (f"-L{end}" if end and end != start else "")
    label = f"{path}:{start}" + (f"-{end}" if end and end != start else "")
    return f"[`{label}`]({url}/blob/{rev}/{path}{anchor})"


def fence(lines: list[str]) -> str:
    longest = max(
        (len(m) for line in lines for m in re.findall(r"`{3,}", line)), default=2
    )
    return "`" * max(3, longest + 1)


def show(line: str) -> str:
    return (
        line if len(line) <= MAX_LINE_CHARS else line[:MAX_LINE_CHARS] + " …[shortened]"
    )


def build(
    rank: int,
    entry: dict[str, Any],
    order: list[dict[str, Any]],
    cache: str,
    out_dir: str,
    offline: bool,
    seed: int,
    today: str,
) -> tuple[str, dict[str, int]]:
    url = web_url(entry["repository"])
    match = GITHUB.match(entry["repository"].strip())
    if match:
        owner, name = match.group(1), match.group(2)
    elif os.path.isdir(entry["repository"]):  # a local repository (tests)
        owner, name = "local", os.path.basename(url)
    else:
        raise PrepError(f"{entry['id']}: not a github.com repository")
    vuln, fixed = entry["vulnerable_ref"], entry["fixed_ref"]
    repo = cached_clone(entry["repository"], cache, blobless=True)
    ensure_commit(repo, fixed)
    ensure_commit(repo, vuln)

    stem = f"{rank:03d}-{entry['id']}"
    sidecar = Sidecar(stem + ".md", PREPARED_BY, today)
    drafted = list((entry.get("expected") or {}).get("paths") or [])
    fix_parents = parents(repo, fixed)
    subject, when = (
        git(repo, "show", "-s", "--format=%s%x00%cs", fixed).strip().split("\0")
    )
    ranks = {e["id"]: r for r, e in enumerate(order, 1)}
    stats = {"citations": 0, "excerpt_lines": 0, "cut_files": 0}

    L = [
        f"# C-3 evidence dossier: `{entry['id']}` (rank {rank})",
        "",
        (
            "> **AI-prepared supplementary aid (Claude), "
            f"{today}. Not a verification.** It goes beside the official packet from"
        ),
        "> `incident_verify.py packets` and replaces nothing in it. SafeAI was",
        "> **not** run. Every section is produced by script, with the same headings",
        "> and limits for every candidate. Nothing here suggests an answer to any",
        "> question on your sheet.",
        "",
        "## 1. Provenance",
        "",
        "| | |",
        "|---|---|",
        f"| Candidate | `{entry['id']}`, rank {rank} in `incident_verify.py order` (seed {seed}) |",
        f"| Advisory | <{entry['advisory']}> |",
        f"| Published | {entry.get('published', '?')} |",
        f"| Packages | {', '.join(entry.get('packages') or []) or '?'} |",
        f"| CWEs | {', '.join(entry.get('cwes') or []) or '?'} |",
        f"| Registry summary | {(entry.get('notes') or '').strip() or '—'} |",
        f"| Repository | <{url}> |",
        f"| `vulnerable_ref` | [`{vuln[:12]}`]({url}/tree/{vuln}) |",
        (
            f"| `fixed_ref` | [`{fixed[:12]}`]({url}/commit/{fixed}), "
            f'{when}, "{subject.replace("|", "/")}" |'
        ),
    ]
    if vuln in fix_parents:
        which = (
            "the only parent"
            if len(fix_parents) == 1
            else (
                f"parent {fix_parents.index(vuln) + 1} of {len(fix_parents)} (a merge commit)"
            )
        )
        L.append(f"| Parent check | `vulnerable_ref` is {which} of `fixed_ref` |")
    else:
        L.append(
            "| Parent check | **`vulnerable_ref` is not a parent of `fixed_ref`**; "
            f"the parents are {', '.join(f'`{p[:12]}`' for p in fix_parents) or 'none'} |"
        )
    L += [
        "| How the facts were produced | A bare `git clone`, then `git diff` and "
        "`git show`"
        + ("" if offline else ", plus `gh api` for the advisory and pull requests")
        + ". No code was installed or run |",
        "",
    ]

    # 2. Shared fix
    siblings = [
        e for e in order if e["id"] != entry["id"] and e.get("fixed_ref") == fixed
    ]
    L += ["## 2. Other candidates with the same fix commit", ""]
    if not siblings:
        L += ["None: no other candidate in the registry names this fix commit.", ""]
    else:
        same = sum(
            sorted((e.get("expected") or {}).get("paths") or []) == sorted(drafted)
            for e in siblings
        )
        L += [
            (
                f"{len(siblings)} other candidate(s) name the same `fixed_ref`; "
                f"{same} of them have the same drafted `paths` as this one. When one commit "
                "fixes several advisories, the drafted `paths` may hold the files for all of "
                "them (finding Q-3)."
            ),
            "",
            "| Rank | Candidate | CWEs | Same `vulnerable_ref` | Same drafted paths | Summary |",
            "|---|---|---|---|---|---|",
        ]
        for e in sorted(siblings, key=lambda e: ranks[e["id"]]):
            L.append(
                f"| {ranks[e['id']]} | `{e['id']}` | {', '.join(e.get('cwes') or [])} | "
                f"{'yes' if e.get('vulnerable_ref') == vuln else 'no'} | "
                f"{'yes' if sorted((e.get('expected') or {}).get('paths') or []) == sorted(drafted) else 'no'} | "
                f"{(e.get('notes') or '').strip().replace('|', '/')} |"
            )
        L.append("")

    # 3. Files the fix changes
    files = numstat(repo, vuln, fixed)
    L += [
        "## 3. Files the fix changes",
        "",
        (
            f"`git diff -M {vuln[:12]} {fixed[:12]}`. **Drafted** marks the files in the "
            "registry's drafted `paths`. The official packet shows the first "
            f"{PACKET_PATCH_LINES} lines of each file's patch; **Cut in the packet** marks "
            "the files where the change alone is longer than that."
        ),
        "",
        "| File | Status | Lines | Drafted | Cut in the packet |",
        "|---|---|---|---|---|",
    ]
    kinds = {
        "A": "added",
        "D": "deleted",
        "M": "modified",
        "R": "renamed",
        "C": "copied",
        "T": "type changed",
    }
    for kind, old_path, new_path, counts in files:
        shown = new_path if old_path == new_path else f"{old_path} → {new_path}"
        cut = False
        if counts != "binary":
            plus, minus = counts.split()
            cut = int(plus[1:]) + int(minus[1:]) > PACKET_PATCH_LINES
        stats["cut_files"] += cut
        L.append(
            f"| `{shown}` | {kinds.get(kind, kind)} | {counts} | "
            f"{'yes' if new_path in drafted or old_path in drafted else ''} | "
            f"{'yes' if cut else ''} |"
        )
    missing = [
        p for p in drafted if p not in {f[2] for f in files} | {f[1] for f in files}
    ]
    if missing:
        L.append("")
        L.append(
            "Drafted paths the fix does not change: "
            + ", ".join(f"`{p}`" for p in missing)
        )
    L.append("")

    # 4. Code at the vulnerable revision
    by_new = {f[2]: f for f in files}
    by_old = {f[1]: f for f in files}
    plan = []  # (path, kind, old_path, lines, windows)
    for path in drafted:
        row = by_new.get(path) or by_old.get(path)
        if not row:
            continue
        kind, old_path, _new_path, _counts = row
        lines = None if kind == "A" else file_lines(repo, vuln, old_path)
        if kind != "A" and lines is None:
            raise PrepError(f"cannot read {vuln[:12]}:{old_path}")
        wins = (
            []
            if lines is None
            else windows(old_ranges(repo, vuln, fixed, old_path), len(lines))
        )
        plan.append((path, kind, old_path, lines, wins))
    with_marks = sum(any(m for _, _, m in p[4]) for p in plan)
    per_file = min(
        MAX_FILE_LINES, max(MIN_FILE_LINES, MAX_TOTAL_LINES // max(with_marks, 1))
    )
    L += [
        f"## 4. Code at the vulnerable revision (`{vuln[:12]}`)",
        "",
        (
            "For each drafted path that exists at the vulnerable revision: the lines the "
            f"fix removes or rewrites, marked `>`, with {CONTEXT} lines before and after. "
            "Each excerpt is cited by line in the sidecar. Places where the fix only adds "
            "lines are linked, not shown. Files the fix adds have no code here. In this "
            f"dossier each file shows at most {per_file} lines, and all files together at "
            f"most {MAX_TOTAL_LINES}. When a file's first changed region is longer than "
            "that, its first lines are shown. Everything left out is linked."
        ),
        "",
    ]
    total = 0
    for path, kind, old_path, lines, wins in plan:
        if lines is None:
            L += [
                f"### `{path}`",
                "",
                "Added by the fix: no code at the vulnerable revision.",
                "",
            ]
            continue
        L += [f"### `{old_path}`", ""]
        used, not_shown, adds_only = 0, [], []
        for lo, hi, marks in wins:
            if not marks:
                adds_only.append(link(url, vuln, old_path, lo, hi))
                continue
            size = hi - lo + 1
            room = min(per_file - used, MAX_TOTAL_LINES - total)
            if size > room:
                if used or room < MIN_PART_LINES:
                    not_shown.append(link(url, vuln, old_path, lo, hi))
                    continue
                # Nothing of this file is shown yet: show the start of the region, link the rest.
                not_shown.append(link(url, vuln, old_path, lo + room, hi))
                hi, size = lo + room - 1, room
            cited = sidecar.cite(entry["repository"], repo, vuln, old_path, lo, hi)
            used += size
            total += size
            width = len(str(hi))
            body = [
                f"{n:>{width}} {'>' if n in marks else ' '} {show(text)}"
                for n, text in enumerate(cited, lo)
            ]
            mark = fence(body)
            L += [link(url, vuln, old_path, lo, hi), "", mark + "text", *body, mark, ""]
        if not_shown:
            L += [
                f"Not shown (limit reached), lines the fix changes: {', '.join(not_shown)}.",
                "",
            ]
        if adds_only:
            L += [f"Places where the fix only adds lines: {', '.join(adds_only)}.", ""]
        if not wins:
            L += [
                "The fix changes no line of this file's text (a rename or mode change).",
                "",
            ]
    if not drafted:
        L += ["The registry has no drafted paths for this candidate.", ""]
    stats["excerpt_lines"] = total

    # 5. What the advisory names
    L += ["## 5. Pull requests and commits the advisory names", ""]
    if offline:
        L += ["Not looked up (`--offline`). Open the advisory's references.", ""]
    else:
        advisory = gh_json(f"advisories/{entry['id']}", cache)
        refs = advisory_refs(advisory, owner, name)
        if not refs:
            L += [
                f"The advisory names no pull request or commit in `{owner}/{name}`.",
                "",
            ]
        else:
            L += [
                (
                    f"Every pull request or commit in `{owner}/{name}` that the advisory names, "
                    "in its references or as a link or `#number` in its description. The "
                    "columns are facts about each one; which of them, if any, introduced or "
                    "fixed the flaw is for you to decide."
                ),
                "",
                (
                    "| Reference | Named in | Title | Merged | Commit | Is `fixed_ref` "
                    "| In the history of `vulnerable_ref` |"
                ),
                "|---|---|---|---|---|---|---|",
            ]
            for kind, value, where in refs:
                L.append(
                    ref_row(
                        kind, value, where, repo, url, owner, name, vuln, fixed, cache
                    )
                )
            L.append("")

    # 6. Limits
    L += [
        "## 6. Limits",
        "",
        (
            "- Excerpts follow the drafted `paths`. A file outside them is listed in §3 but "
            "has no excerpt, even if the flaw lives there."
        ),
        (
            "- `>` marks lines the fix changes. A changed line is not necessarily the flaw, "
            "and the flaw may sit in lines the fix does not touch."
        ),
        (
            '- §5 lists only references in the same repository. "In the history" means the '
            "commit is an ancestor of the vulnerable revision, nothing more."
        ),
        (
            "- Text outside the excerpts (advisory, CWEs, summary) is copied from the "
            "registry or the advisory, not checked."
        ),
        "",
        "## 7. Your sheet",
        "",
        (
            "The questions, and what each answer means, are in the official packet. This "
            "dossier does not restate them, so that there is one wording."
        ),
        "",
        "## 8. Not included, on purpose",
        "",
        "- What SafeAI reports on the vulnerable revision; SafeAI was not run.",
        "- Any rule from the catalogue, or any view on the questions in the packet.",
        "- Any view on which commit introduced the flaw.",
        "- The answers of any other verifier.",
        "",
    ]

    path = os.path.join(out_dir, stem + ".md")
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(L))
    sidecar.write(os.path.join(out_dir, stem + ".citations.json"))
    stats["citations"] = len(sidecar.citations)
    return path, stats


def ensure_commit_quiet(repo: str, sha: str) -> None:
    try:
        ensure_commit(repo, sha)
    except PrepError:
        pass  # reported as "commit not in the clone"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="c3_evidence", description=__doc__.split("\n\n")[0]
    )
    parser.add_argument("--registry", required=True)
    parser.add_argument("--cache", required=True, help="clone and API cache directory")
    parser.add_argument("--out", required=True)
    parser.add_argument("--seed", type=int, default=20261107)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--count", type=int, help="the first N candidates in the order")
    group.add_argument(
        "--id", action="append", dest="ids", help="one candidate (repeatable)"
    )
    parser.add_argument("--offline", action="store_true", help="skip the GitHub API")
    parser.add_argument("--today", default=date.today().isoformat())
    args = parser.parse_args(argv)
    try:
        order = load_order(args.registry, args.seed)
        chosen = select(order, args.count, args.ids)
    except Exception as exc:  # registry and selection errors are usage errors
        print(f"c3_evidence: {exc}", file=sys.stderr)
        return 2
    os.makedirs(args.out, exist_ok=True)
    failed = 0
    totals: dict[str, int] = defaultdict(int)
    for rank, entry in chosen:
        try:
            path, stats = build(
                rank,
                entry,
                order,
                args.cache,
                args.out,
                args.offline,
                args.seed,
                args.today,
            )
        except (PrepError, OSError, subprocess.SubprocessError, ValueError) as exc:
            failed += 1
            print(
                f"{rank:4d} {entry['id']}: FAILED {type(exc).__name__}: {exc}",
                flush=True,
            )
            continue
        for key, value in stats.items():
            totals[key] += value
        print(
            f"{rank:4d} {entry['id']}: {stats['citations']} citations, "
            f"{stats['excerpt_lines']} excerpt lines -> {path}",
            flush=True,
        )
    print(
        f"{len(chosen) - failed} of {len(chosen)} dossiers; "
        f"{totals['citations']} citations; {totals['cut_files']} files cut in the packet"
    )
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
