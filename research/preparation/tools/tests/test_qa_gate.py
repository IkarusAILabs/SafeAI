"""Tests for qa_gate.py: each check must fail on the input it exists to catch."""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import qa_gate
from prep_common import Sidecar

GOOD = """# Dossier
> **AI-prepared supplementary aid.**

Some evidence.

## 7. Not included, on purpose

- SafeAI's output.
"""


@pytest.fixture()
def repo(tmp_path):
    path = tmp_path / "target"
    path.mkdir()
    (path / "a.py").write_text(
        "import os\nos.system(cmd)\nprint('x')\n", encoding="utf-8"
    )
    for args in (
        ["init", "-q"],
        ["add", "a.py"],
        [
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.invalid",
            "commit",
            "-q",
            "-m",
            "c",
        ],
    ):
        subprocess.run(["git", "-C", str(path), *args], check=True)
    sha = subprocess.run(
        ["git", "-C", str(path), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    return str(path), sha


def write(tmp_path, text, repo=None, cite=True):
    dossier = tmp_path / "d.md"
    dossier.write_text(text, encoding="utf-8")
    if repo:
        side = Sidecar("d.md", "test", "2026-12-07")
        if cite:
            side.cite(repo[0], repo[0], repo[1], "a.py", 2)
        side.write(str(tmp_path / "d.citations.json"))
    return str(dossier)


def run(dossier, tmp_path, *extra):
    return qa_gate.main([dossier, "--cache", str(tmp_path / "cache"), *extra])


def test_good_dossier_passes(tmp_path, repo):
    assert run(write(tmp_path, GOOD, repo), tmp_path) == 0


def test_later_commit_does_not_matter(tmp_path, repo):
    dossier = write(tmp_path, GOOD, repo)
    (tmp_path / "target" / "a.py").write_text("import os\nchanged\n", encoding="utf-8")
    subprocess.run(
        [
            "git",
            "-C",
            repo[0],
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.invalid",
            "commit",
            "-qam",
            "c2",
        ],
        check=True,
    )
    # The citation is pinned to the first commit, so a later commit must not matter.
    assert run(dossier, tmp_path) == 0


def test_tampered_digest_fails(tmp_path, repo, capsys):
    dossier = write(tmp_path, GOOD, repo)
    side = tmp_path / "d.citations.json"
    side.write_text(
        side.read_text(encoding="utf-8")
        .replace('"start": 2', '"start": 3')
        .replace('"end": 2', '"end": 3'),
        encoding="utf-8",
    )
    assert run(dossier, tmp_path) == 1
    assert "text differs" in capsys.readouterr().out


def test_missing_line_fails(tmp_path, repo, capsys):
    dossier = write(tmp_path, GOOD, repo)
    side = tmp_path / "d.citations.json"
    side.write_text(
        side.read_text(encoding="utf-8").replace('"end": 2', '"end": 99'),
        encoding="utf-8",
    )
    assert run(dossier, tmp_path) == 1
    assert "do not exist" in capsys.readouterr().out


def test_rule_id_fails_and_allow_admits(tmp_path, repo, capsys):
    dossier = write(tmp_path, GOOD + "\nSee CAP_filesystem.\n", repo)
    assert run(dossier, tmp_path) == 1
    assert "CAP_filesystem" in capsys.readouterr().out
    assert run(dossier, tmp_path, "--allow", "CAP_filesystem") == 0


def test_change_class_fails(tmp_path, repo):
    assert (
        run(write(tmp_path, GOOD + "\nClass: MATERIAL_CHANGE\n", repo), tmp_path) == 1
    )


@pytest.mark.parametrize(
    "answer",
    [
        "real: yes",
        "`missed` = no",
        "decision: verified",
        "surface: **yes**",
        "verdict -> correct",
    ],
)
def test_answer_shaped_text_fails(tmp_path, repo, answer):
    assert run(write(tmp_path, GOOD + f"\n{answer}\n", repo), tmp_path) == 1


def test_question_wording_passes(tmp_path, repo):
    text = GOOD + "\nAnswer `missed` (yes / no / unsure) on your own sheet.\n"
    assert run(write(tmp_path, text, repo), tmp_path) == 0


def test_missing_label_or_section_fails(tmp_path, repo):
    assert (
        run(write(tmp_path, GOOD.replace("AI-prepared", "Prepared"), repo), tmp_path)
        == 1
    )
    assert (
        run(write(tmp_path, GOOD.replace("Not included", "Left out"), repo), tmp_path)
        == 1
    )


def test_missing_sidecar_fails_unless_allowed(tmp_path):
    dossier = write(tmp_path, GOOD)
    assert run(dossier, tmp_path) == 1
    assert run(dossier, tmp_path, "--allow-no-sidecar") == 0


def test_empty_sidecar_fails(tmp_path, repo):
    assert run(write(tmp_path, GOOD, repo, cite=False), tmp_path) == 1


def test_rule_ids_include_undeclared_emitted_ids():
    ids = qa_gate.safeai_rule_ids()
    assert "CAP_filesystem" in ids  # from the catalogue
    assert "PROMPT_XML_INJECTION" in ids  # emitted in source, not in the catalogue


def _flagged(tmp_path, text):
    from prep_common import Sidecar

    dossier = tmp_path / "d.md"
    dossier.write_text(text, encoding="utf-8")
    side = Sidecar("d.md", "test", "2026-12-07")
    side.no_line_evidence = True
    side.write(str(tmp_path / "d.citations.json"))
    return str(dossier)


def test_empty_sidecar_passes_when_flagged_and_stated(tmp_path):
    from prep_common import NO_EVIDENCE_NOTE

    assert run(_flagged(tmp_path, GOOD + "\n" + NO_EVIDENCE_NOTE + "\n"), tmp_path) == 0


def test_flag_without_statement_fails(tmp_path, capsys):
    assert run(_flagged(tmp_path, GOOD), tmp_path) == 1
    assert "does not say so" in capsys.readouterr().out
