"""Tests for c3_evidence.py on a throwaway repository (no network, no SafeAI)."""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import c3_evidence
import qa_gate
from test_c2_evidence import commit

OLD_SERVER = "".join(f"line {n}\n" for n in range(1, 41)).replace(
    "line 20\n", "run(user_input)\n"
)
NEW_SERVER = OLD_SERVER.replace(
    "run(user_input)\n", "run(check(user_input))\n"
).replace("line 35\n", "line 35\nextra = 1\n")


@pytest.fixture()
def setup(tmp_path):
    repo = tmp_path / "target"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
    vuln = commit(repo, {"server.py": OLD_SERVER, "README.md": "x\n"}, "base")
    fixed = commit(
        repo,
        {"server.py": NEW_SERVER, "guard.py": "def check(x):\n    return x\n"},
        "fix two flaws",
    )

    def entry(ident, paths, notes):
        return {
            "id": ident,
            "advisory": f"https://github.com/advisories/{ident}",
            "repository": str(repo),
            "vulnerable_ref": vuln,
            "fixed_ref": fixed,
            "static_visibility": "undetermined",
            "expected": {"rules": [], "paths": paths},
            "status": "candidate",
            "cwes": ["CWE-78"],
            "notes": notes,
        }

    registry = tmp_path / "incidents.yml"
    registry.write_text(
        json.dumps(  # JSON is valid YAML
            {
                "version": 1,
                "incidents": [
                    entry(
                        "GHSA-aaaa-aaaa-aaaa", ["server.py", "guard.py"], "first flaw"
                    ),
                    entry(
                        "GHSA-bbbb-bbbb-bbbb", ["server.py", "guard.py"], "second flaw"
                    ),
                    {
                        **entry("GHSA-cccc-cccc-cccc", ["README.md"], "other"),
                        "fixed_ref": vuln,
                        "vulnerable_ref": vuln,
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    return tmp_path, registry, vuln, fixed


def build_one(tmp_path, registry, ident):
    out = tmp_path / "out"
    code = c3_evidence.main(
        [
            "--registry",
            str(registry),
            "--cache",
            str(tmp_path / "cache"),
            "--out",
            str(out),
            "--id",
            ident,
            "--offline",
            "--today",
            "2026-12-07",
        ]
    )
    assert code == 0
    (dossier,) = [p for p in out.iterdir() if p.suffix == ".md" and ident in p.name]
    return dossier, dossier.read_text(encoding="utf-8")


def test_dossier_shape_and_gate(setup, monkeypatch):
    tmp_path, registry, vuln, _fixed = setup
    dossier, text = build_one(tmp_path, registry, "GHSA-aaaa-aaaa-aaaa")
    assert "AI-prepared" in text and "## 8. Not included, on purpose" in text
    assert "`vulnerable_ref` is the only parent of `fixed_ref`" in text
    # the shared fix is reported with the sibling and identical paths
    assert "1 other candidate(s) name the same `fixed_ref`; 1 of them" in text
    assert "`GHSA-bbbb-bbbb-bbbb`" in text and "second flaw" in text
    assert "GHSA-cccc" not in text
    # the changed line is excerpted and marked; the added file has no code
    assert "20 > run(user_input)" in text
    assert "Added by the fix: no code at the vulnerable revision." in text
    sidecar = json.loads(
        dossier.with_suffix("").with_suffix(".citations.json").read_text()
    )
    assert sidecar["citations"] and all(c["rev"] == vuln for c in sidecar["citations"])
    monkeypatch.setattr(qa_gate, "safeai_rule_ids", lambda *a: {"CAP_example_rule"})
    assert qa_gate.main([str(dossier), "--cache", str(tmp_path / "cache")]) == 0


def test_insertion_only_hunk_is_a_link_not_code(setup):
    tmp_path, registry, _vuln, _fixed = setup
    _dossier, text = build_one(tmp_path, registry, "GHSA-aaaa-aaaa-aaaa")
    assert "line 35" not in text  # the insertion point is not excerpted
    assert "Places where the fix only adds lines: [`server.py:32-38`]" in text


def test_advisory_refs_reads_description():
    advisory = {
        "references": ["https://github.com/org/repo/pull/7"],
        "description": (
            "Added in #1977 and widened in https://github.com/org/repo/pull/2292). "
            "Fixed by #7. See also https://github.com/org/repo/issues/5#issue-1 and &#39;."
        ),
    }
    assert c3_evidence.advisory_refs(advisory, "org", "repo") == [
        ("pull", "7", "references"),
        ("pull", "2292", "description"),
        ("pull", "1977", "description"),
    ]


def test_no_answer_words(setup):
    tmp_path, registry, _vuln, _fixed = setup
    _dossier, text = build_one(tmp_path, registry, "GHSA-aaaa-aaaa-aaaa")
    for word in ("runtime-only", "visible", "verified", "rejected", "introduced_ref"):
        assert word not in text


def test_windows_merge_and_mark():
    wins = c3_evidence.windows([(5, 5, False), (9, 9, False), (30, 30, True)], 40)
    assert wins == [(2, 12, {5, 9}), (27, 33, set())]


def test_named_refs_same_repo_only():
    refs = [
        "https://github.com/Org/Repo/pull/12",
        {"url": "https://github.com/org/repo/commit/ABCDEF1234"},
        "https://github.com/org/repo/pull/12",
        "https://github.com/other/repo/pull/3",
        "https://nvd.nist.gov/vuln/detail/CVE-1",
    ]
    assert c3_evidence.named_refs(refs, "org", "repo") == [
        ("pull", "12"),
        ("commit", "abcdef1234"),
    ]


def test_unknown_id_is_usage_error(setup):
    tmp_path, registry, _vuln, _fixed = setup
    code = c3_evidence.main(
        [
            "--registry",
            str(registry),
            "--cache",
            str(tmp_path / "c"),
            "--out",
            str(tmp_path / "o"),
            "--id",
            "GHSA-zzzz",
            "--offline",
        ]
    )
    assert code == 2


def test_long_region_shows_its_start_and_links_the_rest(setup, monkeypatch):
    tmp_path, registry, _vuln, _fixed = setup
    monkeypatch.setattr(c3_evidence, "MAX_FILE_LINES", 5)
    monkeypatch.setattr(c3_evidence, "MIN_PART_LINES", 3)
    _dossier, text = build_one(tmp_path, registry, "GHSA-aaaa-aaaa-aaaa")
    assert "20 > run(user_input)" in text and "21   line 21" in text
    assert "22   line 22" not in text
    assert "lines the fix changes: [`server.py:22-23`]" in text
