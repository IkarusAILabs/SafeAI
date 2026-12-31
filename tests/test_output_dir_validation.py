"""Report output parent directories must exist before a scan starts (#444)."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from safeai.cmd import postprocess
from safeai.cmd.cli import main

OUTPUT_OPTIONS = [
    ("--json", "out.json"),
    ("--csv", "out.csv"),
    ("--markdown", "out.md"),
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


def _scan_raw(project: Path, tmp_path: Path, *extra: str) -> int:
    argv = ["scan", str(project)]
    if "--sarif" not in extra:
        argv.extend(["--sarif", str(tmp_path / "out.sarif")])
    argv.extend(extra)
    try:
        return main(argv)
    except SystemExit as exc:
        return exc.code or 0


def test_registry_dir_allows_matching_report_output(
    clean_project: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.delenv("SAFEAI_REGISTRY", raising=False)
    monkeypatch.chdir(tmp_path)

    assert _scan_raw(
        clean_project, tmp_path,
        "--registry", "out/registry.db",
        "--json", "out/r.json",
    ) == 0
    assert (tmp_path / "out" / "registry.db").is_file()
    assert (tmp_path / "out" / "r.json").is_file()


def test_registry_ancestors_allow_parent_report_but_not_child(
    clean_project: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.delenv("SAFEAI_REGISTRY", raising=False)
    monkeypatch.chdir(tmp_path)

    assert _scan_raw(
        clean_project, tmp_path,
        "--registry", "deep/sub/registry.db",
        "--json", "deep/r.json",
    ) == 0
    assert (tmp_path / "deep" / "sub" / "registry.db").is_file()
    assert (tmp_path / "deep" / "r.json").is_file()

    assert _scan_raw(
        clean_project, tmp_path,
        "--registry", "shallow/registry.db",
        "--json", "shallow/child/r.json",
    ) == 2
    assert not (tmp_path / "shallow").exists()
    err = capsys.readouterr().err
    assert "--json" in err
    assert "shallow/child" in err
    assert "Traceback" not in err


def test_safeai_registry_env_allows_shared_missing_dir(
    clean_project: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setenv("SAFEAI_REGISTRY", str(tmp_path / "shared" / "registry.db"))
    monkeypatch.chdir(tmp_path)

    assert _scan_raw(clean_project, tmp_path, "--json", "shared/r.json") == 0
    assert (tmp_path / "shared" / "registry.db").is_file()
    assert (tmp_path / "shared" / "r.json").is_file()


def test_git_remote_project_with_registry_allows_manifest_in_safeai(
    clean_project: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    subprocess.run(["git", "init"], cwd=clean_project, check=True, capture_output=True)
    subprocess.run(
        ["git", "remote", "add", "origin", "https://github.com/example/repo.git"],
        cwd=clean_project,
        check=True,
        capture_output=True,
    )
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.delenv("SAFEAI_REGISTRY", raising=False)
    monkeypatch.chdir(clean_project)
    assert not (clean_project / ".safeai").exists()

    assert _scan_raw(
        clean_project, tmp_path,
        "--registry", ".safeai/registry.db",
        "--manifest", ".safeai/m.json",
    ) == 0
    assert (clean_project / ".safeai" / "registry.db").is_file()
    assert (clean_project / ".safeai" / "m.json").is_file()


def test_no_registry_disables_registry_dir_exemption(
    clean_project: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.delenv("SAFEAI_REGISTRY", raising=False)
    monkeypatch.chdir(tmp_path)

    assert _scan_raw(
        clean_project, tmp_path,
        "--no-registry",
        "--registry", "out/registry.db",
        "--json", "out/r.json",
    ) == 2
    assert not (tmp_path / "out").exists()
    err = capsys.readouterr().err
    assert "--json" in err
    assert "out" in err
    assert "Traceback" not in err


def test_ci_without_explicit_registry_rejects_default_registry_dir(
    clean_project: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
):
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("CI", "true")
    monkeypatch.delenv("SAFEAI_REGISTRY", raising=False)

    target = fake_home / ".safeai" / "r.json"
    assert _scan_raw(clean_project, tmp_path, "--json", str(target)) == 2
    assert not (fake_home / ".safeai").exists()
    err = capsys.readouterr().err
    assert "--json" in err
    assert str(fake_home / ".safeai") in err
    assert "Traceback" not in err


@pytest.mark.parametrize("via_env", [False, True])
def test_ci_with_explicit_registry_allows_shared_missing_dir(
    clean_project: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    via_env: bool,
):
    monkeypatch.setenv("CI", "true")
    monkeypatch.chdir(tmp_path)
    extra = ["--json", "ci-out/r.json"]
    if via_env:
        monkeypatch.setenv("SAFEAI_REGISTRY", str(tmp_path / "ci-out" / "registry.db"))
    else:
        monkeypatch.delenv("SAFEAI_REGISTRY", raising=False)
        extra.extend(["--registry", "ci-out/registry.db"])

    assert _scan_raw(clean_project, tmp_path, *extra) == 0
    assert (tmp_path / "ci-out" / "registry.db").is_file()
    assert (tmp_path / "ci-out" / "r.json").is_file()


def test_unrelated_missing_dir_still_rejected_with_registry(
    clean_project: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.delenv("SAFEAI_REGISTRY", raising=False)
    monkeypatch.chdir(tmp_path)

    assert _scan_raw(
        clean_project, tmp_path,
        "--registry", "reg-dir/registry.db",
        "--json", "other-dir/r.json",
    ) == 2
    assert not (tmp_path / "reg-dir").exists()
    assert not (tmp_path / "other-dir").exists()
    err = capsys.readouterr().err
    assert "--json" in err
    assert "other-dir" in err
    assert "Traceback" not in err


def test_registry_flag_takes_precedence_over_env_var(
    clean_project: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setenv("SAFEAI_REGISTRY", str(tmp_path / "env-dir" / "registry.db"))
    monkeypatch.chdir(tmp_path)

    assert _scan_raw(
        clean_project, tmp_path,
        "--registry", "flag-dir/registry.db",
        "--json", "env-dir/r.json",
    ) == 2
    assert not (tmp_path / "env-dir").exists()
    assert not (tmp_path / "flag-dir").exists()
    err = capsys.readouterr().err
    assert "--json" in err
    assert "env-dir" in err

    assert _scan_raw(
        clean_project, tmp_path,
        "--registry", "flag-dir/registry.db",
        "--json", "flag-dir/r.json",
    ) == 0
    assert (tmp_path / "flag-dir" / "registry.db").is_file()
    assert (tmp_path / "flag-dir" / "r.json").is_file()
    assert not (tmp_path / "env-dir").exists()


EXPORT_OUTPUT_OPTIONS = [
    ("--ocsf", "events.jsonl", False),
    ("--ssf-set", "ssf.jsonl", False),
    ("--digest-file", "manifest.sha256", True),
    ("--experimental-attestation", "attestation.json", True),
]


@pytest.mark.parametrize(("option", "filename", "needs_manifest"), EXPORT_OUTPUT_OPTIONS)
def test_export_missing_output_dir_exits_2_before_scan(
    clean_project: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    option: str,
    filename: str,
    needs_manifest: bool,
):
    scan_called = False

    def _fail_if_called(*args, **kwargs):
        nonlocal scan_called
        scan_called = True
        raise AssertionError("run_scan should not be called when output directory is missing")

    monkeypatch.setattr(postprocess, "run_scan", _fail_if_called)

    missing_dir = tmp_path / "missing-exports"
    target = missing_dir / filename
    extra: list[str] = [option, str(target)]
    if needs_manifest:
        extra.extend(["--manifest", str(tmp_path / "manifest.json")])

    assert _scan(clean_project, tmp_path, *extra) == 2
    assert not scan_called
    assert not missing_dir.exists()

    err = capsys.readouterr().err
    lines = [line for line in err.splitlines() if line.strip()]
    assert len(lines) == 1
    assert option in lines[0]
    assert str(missing_dir) in lines[0]
    assert "Traceback" not in err


@pytest.mark.parametrize(("option", "filename", "needs_manifest"), EXPORT_OUTPUT_OPTIONS)
def test_export_output_parent_is_a_file_exits_2(
    clean_project: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    option: str,
    filename: str,
    needs_manifest: bool,
):
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("file\n", encoding="utf-8")
    target = blocker / filename
    extra: list[str] = [option, str(target)]
    if needs_manifest:
        extra.extend(["--manifest", str(tmp_path / "manifest.json")])

    assert _scan(clean_project, tmp_path, *extra) == 2
    err = capsys.readouterr().err
    lines = [line for line in err.splitlines() if line.strip()]
    assert len(lines) == 1
    assert option in lines[0]
    assert str(blocker) in lines[0]
    assert "a file" in lines[0]


@pytest.mark.parametrize(("option", "filename", "needs_manifest"), EXPORT_OUTPUT_OPTIONS)
def test_export_plain_output_filename_works(
    clean_project: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    option: str,
    filename: str,
    needs_manifest: bool,
):
    out_dir = tmp_path / "cwd"
    out_dir.mkdir()
    monkeypatch.chdir(out_dir)
    extra: list[str] = [option, filename]
    if needs_manifest:
        extra.extend(["--manifest", "manifest.json"])

    assert _scan(clean_project, out_dir, *extra) == 0
    assert (out_dir / filename).is_file()


@pytest.mark.parametrize(
    ("option", "filename"),
    [
        ("--digest-file", "manifest.sha256"),
        ("--experimental-attestation", "attestation.json"),
    ],
)
def test_manifest_dependent_options_without_manifest_keep_requires_error(
    clean_project: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    option: str,
    filename: str,
):
    missing_target = tmp_path / "missing-dir" / filename
    assert _scan(clean_project, tmp_path, option, str(missing_target)) == 2
    err = capsys.readouterr().err
    assert f"{option} requires --manifest" in err
