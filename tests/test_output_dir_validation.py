"""Report output parent directories must exist before a scan starts (#444)."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from safeai.cmd import postprocess
from safeai.cmd.cli import main

OUTPUT_OPTIONS = [
    ("--json", "out.json"),
    ("--sarif", "out.sarif"),
    ("--html", "out.html"),
    ("--manifest", "manifest.json"),
    ("--pr-comment", "comment.md"),
]


@pytest.fixture
def clean_project(tmp_path: Path) -> Path:
    root = tmp_path / "proj"
    root.mkdir()
    (root / "notes.py").write_text("VALUE = 1\n", encoding="utf-8")
    return root


def _scan(project: Path, tmp_path: Path, *extra: str) -> int:
    argv = ["scan", str(project), "--no-registry"]
    if "--sarif" not in extra:
        argv.extend(["--sarif", str(tmp_path / "out.sarif")])
    argv.extend(extra)
    try:
        return main(argv)
    except SystemExit as exc:
        return exc.code or 0


@pytest.mark.parametrize(("option", "filename"), OUTPUT_OPTIONS)
def test_missing_output_dir_exits_2_before_scan(
    clean_project: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    option: str,
    filename: str,
):
    scan_called = False

    def _fail_if_called(*args, **kwargs):
        nonlocal scan_called
        scan_called = True
        raise AssertionError("run_scan should not be called when output directory is missing")

    monkeypatch.setattr(postprocess, "run_scan", _fail_if_called)

    missing_dir = tmp_path / "missing-reports"
    target = missing_dir / filename

    assert _scan(clean_project, tmp_path, option, str(target)) == 2
    assert not scan_called
    assert not missing_dir.exists()

    err = capsys.readouterr().err
    lines = [line for line in err.splitlines() if line.strip()]
    assert len(lines) == 1
    assert option in lines[0]
    assert str(missing_dir) in lines[0]
    assert "Traceback" not in err


@pytest.mark.parametrize(("option", "filename"), OUTPUT_OPTIONS)
def test_output_parent_is_a_file_exits_2(
    clean_project: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    option: str,
    filename: str,
):
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("file\n", encoding="utf-8")
    target = blocker / filename

    assert _scan(clean_project, tmp_path, option, str(target)) == 2
    err = capsys.readouterr().err
    lines = [line for line in err.splitlines() if line.strip()]
    assert len(lines) == 1
    assert option in lines[0]
    assert str(blocker) in lines[0]
    assert "a file" in lines[0]


@pytest.mark.parametrize(("option", "filename"), OUTPUT_OPTIONS)
def test_plain_output_filename_works(
    clean_project: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    option: str,
    filename: str,
):
    out_dir = tmp_path / "cwd"
    out_dir.mkdir()
    monkeypatch.chdir(out_dir)

    assert _scan(clean_project, out_dir, option, filename) == 0
    assert (out_dir / filename).is_file()


@pytest.mark.parametrize(
    ("option", "relative_path"),
    [
        ("--manifest", ".safeai/manifest.json"),
        ("--json", ".safeai/report.json"),
    ],
)
def test_fresh_project_safeai_output_dir_is_allowed(
    clean_project: Path,
    monkeypatch: pytest.MonkeyPatch,
    option: str,
    relative_path: str,
):
    monkeypatch.chdir(clean_project)
    assert not (clean_project / ".safeai").exists()

    assert _scan(clean_project, clean_project, option, relative_path) == 0
    assert (clean_project / relative_path).is_file()


def test_nested_missing_dir_inside_safeai_is_rejected(
    clean_project: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.chdir(clean_project)
    nested = ".safeai/nested"

    assert _scan(clean_project, clean_project, "--json", f"{nested}/report.json") == 2
    assert not (clean_project / nested).exists()
    err = capsys.readouterr().err
    assert "--json" in err
    assert nested in err


def test_other_directory_safeai_is_not_exempt(
    clean_project: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
):
    other_dir = tmp_path / "other"
    other_dir.mkdir()
    monkeypatch.chdir(other_dir)

    assert _scan(clean_project, other_dir, "--json", ".safeai/report.json") == 2
    assert not (other_dir / ".safeai").exists()
    err = capsys.readouterr().err
    assert "--json" in err
    assert ".safeai" in err


@pytest.mark.parametrize(
    ("option", "relative_path"),
    [
        ("--manifest", ".safeai/manifest.json"),
        ("--json", ".safeai/report.json"),
    ],
)
def test_git_remote_project_missing_safeai_exits_2_before_scan(
    clean_project: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    option: str,
    relative_path: str,
):
    subprocess.run(["git", "init"], cwd=clean_project, check=True, capture_output=True)
    subprocess.run(
        ["git", "remote", "add", "origin", "https://github.com/example/repo.git"],
        cwd=clean_project,
        check=True,
        capture_output=True,
    )

    scan_called = False

    def _fail_if_called(*args, **kwargs):
        nonlocal scan_called
        scan_called = True
        raise AssertionError("run_scan should not be called when .safeai will not be created")

    monkeypatch.setattr(postprocess, "run_scan", _fail_if_called)
    monkeypatch.chdir(clean_project)
    assert not (clean_project / ".safeai").exists()

    assert _scan(clean_project, tmp_path, option, relative_path) == 2
    assert not scan_called
    assert not (clean_project / ".safeai").exists()

    err = capsys.readouterr().err
    lines = [line for line in err.splitlines() if line.strip()]
    assert len(lines) == 1
    assert option in lines[0]
    assert ".safeai" in lines[0]
    assert "Traceback" not in err


@pytest.mark.parametrize(
    ("option", "relative_path"),
    [
        ("--manifest", ".safeai/manifest.json"),
        ("--json", ".safeai/report.json"),
    ],
)
def test_scan_root_safeai_as_file_exits_2_before_scan(
    clean_project: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    option: str,
    relative_path: str,
):
    safeai_file = clean_project / ".safeai"
    safeai_file.write_text("not a directory\n", encoding="utf-8")

    scan_called = False

    def _fail_if_called(*args, **kwargs):
        nonlocal scan_called
        scan_called = True
        raise AssertionError("run_scan should not be called when .safeai is a file")

    monkeypatch.setattr(postprocess, "run_scan", _fail_if_called)
    monkeypatch.chdir(clean_project)

    assert _scan(clean_project, tmp_path, option, relative_path) == 2
    assert not scan_called
    assert safeai_file.is_file()

    err = capsys.readouterr().err
    lines = [line for line in err.splitlines() if line.strip()]
    assert len(lines) == 1
    assert option in lines[0]
    assert ".safeai" in lines[0]
    assert "a file" in lines[0]
    assert "Traceback" not in err
