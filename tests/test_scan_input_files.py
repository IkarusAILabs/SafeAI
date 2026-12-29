"""An explicit --suppressions or --exceptions file must exist."""

import pytest

from safeai.cmd.cli import main

OPTIONS = ["--suppressions", "--exceptions"]


@pytest.fixture
def project(tmp_path):
    directory = tmp_path / "project"
    directory.mkdir()
    (directory / "agent.py").write_text("print('hello')\n", encoding="utf-8")
    return directory


def _scan(project, *extra):
    return main(["scan", str(project), "--no-registry", *extra])


@pytest.mark.parametrize("option", OPTIONS)
@pytest.mark.parametrize("name, reason", [("typo.yml", "not found"), (".", "a directory")])
def test_unusable_file_is_an_error(project, tmp_path, capsys, option, name, reason):
    path = tmp_path / name

    assert _scan(project, option, str(path)) == 2
    captured = capsys.readouterr()
    assert captured.err == f"safeai scan: {option} {path}: {reason}; give a YAML file to load\n"
    assert captured.out == ""


@pytest.mark.parametrize("option", OPTIONS)
def test_existing_file_is_accepted(project, tmp_path, option):
    path = tmp_path / "empty.yml"
    path.write_text("", encoding="utf-8")

    assert _scan(project, option, str(path)) == 0


def test_default_files_are_optional(project, capsys):
    assert not (project / ".safeai" / "suppressions.yml").exists()
    assert not (project / ".safeai" / "exceptions.yml").exists()

    assert _scan(project) == 0
    err = capsys.readouterr().err
    assert "suppressions" not in err
    assert "exceptions" not in err
