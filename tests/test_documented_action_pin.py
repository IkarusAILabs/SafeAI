"""Documentation examples pin the action to a release, as the README does.

The floating `v2` tag is not moved on every release; it points to a commit of
2026-09-27, so an example that uses it installs an old scanner.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
USES = re.compile(r"uses:\s*IkarusAILabs/SafeAI@(\S+)")
RELEASE_OR_SHA = re.compile(r"v\d+\.\d+\.\d+|[0-9a-f]{40}|<full-commit-sha>")
PAGES = [ROOT / "README.md", *sorted((ROOT / "docs").rglob("*.md"))]


def _refs():
    return [(page.relative_to(ROOT).as_posix(), ref)
            for page in PAGES
            for ref in USES.findall(page.read_text(encoding="utf-8"))]


def test_no_example_uses_a_floating_tag():
    refs = _refs()
    assert refs
    assert [r for r in refs if not RELEASE_OR_SHA.fullmatch(r[1])] == []


def test_every_example_shows_the_readme_release():
    releases = {ref for _, ref in _refs() if ref.startswith("v")}
    assert len(releases) == 1, f"examples pin different releases: {_refs()}"
