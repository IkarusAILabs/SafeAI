"""The requested --rules directory must be usable before a scan starts."""

from __future__ import annotations

from pathlib import Path

import pytest

from safeai.cmd.cli import main


@pytest.fixture
def clean_project(tmp_path: Path) -> Path:
    root = tmp_path / "proj"
    root.mkdir()
    (root / "notes.py").write_text("VALUE = 1\n", encoding="utf-8")
    return root


def _scan(project: Path, tmp_path: Path, *extra: str) -> int:
    argv = [
        "scan",
        str(project),
        "--no-registry",
        "--sarif",
        str(tmp_path / "out.sarif"),
        *extra,
    ]
    try:
        return main(argv)
    except SystemExit as exc:
        return exc.code or 0


def test_missing_rules_folder_is_named_and_exits_2(clean_project, tmp_path, capsys):
    missing = tmp_path / "no-such-rules"
    assert _scan(clean_project, tmp_path, "--rules", str(missing)) == 2
    err = capsys.readouterr().err
    assert "--rules" in err
    assert str(missing) in err


def test_rules_path_to_file_is_refused(clean_project, tmp_path, capsys):
    rules_file = tmp_path / "rules.yaml"
    rules_file.write_text("[]\n", encoding="utf-8")
    assert _scan(clean_project, tmp_path, "--rules", str(rules_file)) == 2
    err = capsys.readouterr().err
    assert "--rules" in err
    assert str(rules_file) in err


def test_valid_rules_folder_still_works(clean_project, tmp_path):
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    assert _scan(clean_project, tmp_path, "--rules", str(rules_dir)) == 0
