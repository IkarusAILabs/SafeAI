from __future__ import annotations

import pytest

from safeai.cmd.cli import main


@pytest.mark.parametrize(
    ("option", "attr"),
    [
        ("--sarif", "report.sarif"),
        ("--json", "out.json"),
        ("--html", "out.html"),
        ("--manifest", "safeai-manifest.json"),
        ("--pr-comment", "comment.md"),
    ],
)
def test_missing_output_folder_fails_before_scan(tmp_path, capsys, option, attr):
    project = tmp_path / "project"
    project.mkdir()
    (project / "agent.py").write_text("x = 1\n", encoding="utf-8")
    missing = tmp_path / "missing"
    output = missing / attr

    rc = main(["scan", str(project), option, str(output), "--no-registry"])

    captured = capsys.readouterr()
    assert rc == 2
    assert option in captured.err
    assert str(missing) in captured.err
    assert "Traceback" not in captured.err
    assert not missing.exists()


def test_plain_file_name_output_still_works(tmp_path, monkeypatch):
    project = tmp_path / "project"
    project.mkdir()
    (project / "agent.py").write_text("x = 1\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    rc = main(["scan", str(project), "--json", "out.json", "--no-registry"])

    assert rc in (0, 1)
    assert (tmp_path / "out.json").is_file()
