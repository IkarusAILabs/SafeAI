"""Shared helpers for the research-preparation tools (AI-prepared, 2026-12-07).

Every dossier is written with a sidecar ``<dossier>.citations.json`` that
lists each file/line it cites at a pinned revision, so ``qa_gate.py`` can
check them again without trusting the dossier text.

Nothing here runs SafeAI or reads any file that holds SafeAI's answers.
Repositories are cloned bare (no checkout, no hooks), and target code is never
installed or executed.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess  # fixed argv lists only, never shell=True
from dataclasses import asdict, dataclass, field
from typing import Any

NO_EVIDENCE_NOTE = (
    "No line with a letter or digit changed in the searched source and "
    "configuration files, no name appeared or disappeared, and no dependency "
    "line changed, so this dossier cites no line."
)
GITHUB = re.compile(r"^https://github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?/?$")


class PrepError(RuntimeError):
    pass


def git(repo: str, *args: str, check: bool = True) -> str:
    out = subprocess.run(
        ["git", "-C", repo, *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if check and out.returncode != 0:
        raise PrepError(f"git {' '.join(args[:3])}: {out.stderr.strip()[:300]}")
    return out.stdout


def repo_slug(url: str) -> str:
    match = GITHUB.match(url.strip())
    if not match:
        raise PrepError(f"not a github.com repository URL: {url!r}")
    return f"{match.group(1)}__{match.group(2)}"


def web_url(url: str) -> str:
    return url.strip().removesuffix("/").removesuffix(".git")


def cached_clone(url: str, cache: str) -> str:
    """A full bare clone of ``url`` under ``cache``, made once and fetched again on reuse.

    A local git directory is used as it is (tests use temporary repositories).
    """
    if os.path.isdir(url):
        return url
    path = os.path.join(cache, repo_slug(url) + ".git")
    if not os.path.isdir(path):
        os.makedirs(cache, exist_ok=True)
        out = subprocess.run(
            ["git", "clone", "--quiet", "--bare", web_url(url) + ".git", path],
            capture_output=True,
            text=True,
            check=False,
        )
        if out.returncode != 0:
            raise PrepError(f"clone {url}: {out.stderr.strip()[:300]}")
    return path


def ensure_commit(repo: str, sha: str) -> None:
    if git(repo, "cat-file", "-t", sha, check=False).strip() != "commit":
        git(repo, "fetch", "--quiet", "origin", sha)


_LINES: dict[tuple[str, str, str], list[str] | None] = {}


def file_lines(repo: str, rev: str, path: str) -> list[str] | None:
    key = (repo, rev, path)
    if key not in _LINES:
        _LINES[key] = _read_lines(repo, rev, path)
    return _LINES[key]


def _read_lines(repo: str, rev: str, path: str) -> list[str] | None:
    out = subprocess.run(
        ["git", "-C", repo, "show", f"{rev}:{path}"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    return out.stdout.splitlines() if out.returncode == 0 else None


def digest(lines: list[str]) -> str:
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()


@dataclass
class Citation:
    """A range of lines at ``rev:path``; ``sha256`` covers the exact lines, joined by a newline."""

    repo_url: str
    rev: str
    path: str
    start: int
    end: int
    sha256: str


@dataclass
class Sidecar:
    dossier: str
    prepared_by: str
    prepared_on: str
    citations: list[Citation] = field(default_factory=list)
    #: True only when the dossier states that nothing in it could be cited (NO_EVIDENCE_NOTE).
    no_line_evidence: bool = False

    def cite(
        self,
        repo_url: str,
        repo: str,
        rev: str,
        path: str,
        start: int,
        end: int | None = None,
    ) -> list[str]:
        """Record a citation and return the cited lines (raises if they do not exist)."""
        end = end or start
        lines = file_lines(repo, rev, path)
        if lines is None or not 1 <= start <= end <= len(lines):
            raise PrepError(f"cannot cite {rev[:12]}:{path}:{start}-{end}")
        cited = lines[start - 1 : end]
        self.citations.append(Citation(repo_url, rev, path, start, end, digest(cited)))
        return cited

    def write(self, path: str) -> None:
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(
                {**asdict(self), "citations": [asdict(c) for c in self.citations]},
                fh,
                indent=1,
            )


def read_sidecar(path: str) -> dict[str, Any]:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def sidecar_path(dossier: str) -> str:
    return os.path.splitext(dossier)[0] + ".citations.json"
