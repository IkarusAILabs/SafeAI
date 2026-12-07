"""Quality gate for preparation dossiers (AI-prepared tool, 2026-12-07).

A dossier must pass this gate before anyone receives it. It fails on:

1. **Citations.** Each line range in the dossier's ``.citations.json`` sidecar
   must still exist at its pinned revision, with the recorded SHA-256. A
   dossier with no sidecar fails, unless ``--allow-no-sidecar`` is given (for
   the hand-made milestone-1 samples, which have their own checker).
2. **SafeAI output.** The dossier must not contain any SafeAI rule ID (from the
   rule catalogue and the rule IDs emitted in ``safeai/`` source) or any change
   class name. ``--allow ID`` admits an ID that appears in a target's own code,
   and each use is reported.
3. **Answers.** The dossier must contain no text shaped like a sheet answer
   (``real: yes``, ``missed = no``, ``decision: verified``, ``surface: yes``, ...).
4. **Labels.** The dossier must say it is AI-prepared and must have a
   "Not included, on purpose" section.

The gate reads only dossiers, their sidecars, git repositories and SafeAI's
rule catalogue. It never reads SafeAI's output on any target.

Usage:
    python qa_gate.py --cache CLONES DOSSIER.md [DOSSIER.md ...] [--allow ID]

Exit codes: 0 every dossier passes · 1 a check failed · 2 usage error.
"""

from __future__ import annotations

import argparse
import ast
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from prep_common import (
    NO_EVIDENCE_NOTE,
    PrepError,
    cached_clone,
    digest,
    ensure_commit,
    file_lines,
    read_sidecar,
    sidecar_path,
)

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
CHANGE_CLASSES = (
    "NO_CHANGE",
    "LOW_CHANGE",
    "MATERIAL_CHANGE",
    "HIGH_RISK_CHANGE",
    "NON_MATERIAL_CHANGE",
    "UNKNOWN_CHANGE",
)
FIELDS = (
    "real",
    "material",
    "missed",
    "verdict",
    "decision",
    "static_visibility",
    "surface",
    "execute",
    "write_or_broader",
    "approval_missing",
    "static_credential",
)
VALUES = (
    "yes",
    "no",
    "unsure",
    "true",
    "false",
    "correct",
    "partly",
    "wrong",
    "verified",
    "rejected",
    "visible",
    "runtime-only",
)
ANSWER = re.compile(
    r"`?\b("
    + "|".join(FIELDS)
    + r")\b`?\s*(?:[:=]|is|→|->)\s*`?\*{0,2}("
    + "|".join(re.escape(v) for v in VALUES)
    + r")\b",
    re.IGNORECASE,
)
LABEL = re.compile(r"AI-prepared", re.IGNORECASE)
NOT_INCLUDED = re.compile(
    r"^#+\s.*Not included, on purpose", re.IGNORECASE | re.MULTILINE
)


def safeai_rule_ids(repo: str = REPO) -> set[str]:
    """Rule IDs from the catalogue, plus string constants in safeai/ with the same prefixes."""
    sys.path.insert(0, repo)
    from safeai.rules.loader import load_rules

    ids = {r["id"] for r in load_rules()[0]}
    prefixes = {i.split("_")[0] for i in ids} | {"ESC", "PROMPT", "COMPONENT", "TOOL"}
    shape = re.compile(r"^(?:" + "|".join(sorted(prefixes)) + r")_[A-Za-z0-9_]+$")
    for dirpath, _, names in os.walk(os.path.join(repo, "safeai")):
        for name in names:
            if not name.endswith(".py"):
                continue
            with open(os.path.join(dirpath, name), encoding="utf-8") as fh:
                try:
                    tree = ast.parse(fh.read())
                except SyntaxError:
                    continue
            ids |= {
                n.value
                for n in ast.walk(tree)
                if isinstance(n, ast.Constant)
                and isinstance(n.value, str)
                and shape.match(n.value)
            }
    return ids


def check_citations(dossier: str, cache: str, allow_no_sidecar: bool) -> list[str]:
    side = sidecar_path(dossier)
    if not os.path.isfile(side):
        return [] if allow_no_sidecar else [f"no sidecar {os.path.basename(side)}"]
    data = read_sidecar(side)
    problems = []
    if not data.get("citations"):
        if not data.get("no_line_evidence"):
            problems.append("sidecar lists no citations")
        else:
            with open(dossier, encoding="utf-8") as fh:
                if NO_EVIDENCE_NOTE not in fh.read():
                    problems.append(
                        "sidecar says no line evidence, but the dossier does not say so"
                    )
    elif data.get("no_line_evidence"):
        problems.append("sidecar says no line evidence, but lists citations")
    for c in data.get("citations", []):
        where = f"{c['path']}:{c['start']}-{c['end']} @ {c['rev'][:12]}"
        try:
            repo = cached_clone(c["repo_url"], cache)
            ensure_commit(repo, c["rev"])
        except PrepError as exc:
            problems.append(f"{where}: {exc}")
            continue
        lines = file_lines(repo, c["rev"], c["path"])
        if lines is None or not 1 <= c["start"] <= c["end"] <= len(lines):
            problems.append(f"{where}: lines do not exist")
        elif digest(lines[c["start"] - 1 : c["end"]]) != c["sha256"]:
            problems.append(f"{where}: text differs from what was cited")
    return problems


def check_text(
    text: str, rule_ids: set[str], allow: set[str]
) -> tuple[list[str], list[str]]:
    problems, allowed = [], []
    tokens = set(re.findall(r"\b[A-Z][A-Za-z0-9]*_[A-Za-z0-9_]+\b", text))
    for token in sorted(tokens & (rule_ids | set(CHANGE_CLASSES))):
        if token in allow:
            allowed.append(token)
        else:
            problems.append(f"SafeAI identifier {token!r}")
    for match in ANSWER.finditer(text):
        problems.append(f"answer-shaped text {match.group(0)!r}")
    if not LABEL.search(text):
        problems.append("missing the 'AI-prepared' label")
    if not NOT_INCLUDED.search(text):
        problems.append("missing a 'Not included, on purpose' section")
    return problems, allowed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="qa_gate", description=__doc__.split("\n\n")[0]
    )
    parser.add_argument("dossiers", nargs="+")
    parser.add_argument("--cache", required=True, help="folder for bare clones")
    parser.add_argument("--allow", action="append", default=[])
    parser.add_argument("--allow-no-sidecar", action="store_true")
    args = parser.parse_args(argv)
    rule_ids = safeai_rule_ids()
    failed = 0
    for dossier in args.dossiers:
        if not os.path.isfile(dossier):
            print(f"no such dossier: {dossier}", file=sys.stderr)
            return 2
        with open(dossier, encoding="utf-8") as fh:
            text = fh.read()
        problems, allowed = check_text(text, rule_ids, set(args.allow))
        problems += check_citations(dossier, args.cache, args.allow_no_sidecar)
        name = os.path.basename(dossier)
        if problems:
            failed += 1
            print(f"FAIL {name}")
            for p in problems:
                print(f"  - {p}")
        else:
            n = (
                len(read_sidecar(sidecar_path(dossier))["citations"])
                if os.path.isfile(sidecar_path(dossier))
                else 0
            )
            print(f"PASS {name} ({n} citations)")
        for token in allowed:
            print(f"  allowed by --allow: {token}")
    print(f"{len(args.dossiers) - failed} of {len(args.dossiers)} dossiers pass")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
