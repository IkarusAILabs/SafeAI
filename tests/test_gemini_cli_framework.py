"""Regression coverage for Gemini CLI instruction discovery and scanning."""

from pathlib import Path

import pytest

from safeai.engine.file_discovery import discover_files
from safeai.engine.scan import run_scan
from safeai.frameworks.gemini_cli.parser import GeminiCLIParser

FIXTURE = Path(__file__).parent / "fixtures" / "gemini_cli" / "representative" / "GEMINI.md"


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("GEMINI.md", True),
        ("/repo/nested/GEMINI.md", True),
        (r"C:\repo\nested\Gemini.md", True),
        ("README.md", False),
        ("not-GEMINI.md", False),
        ("GEMINI.md/README.md", False),
    ],
)
def test_detects_gemini_instruction_basename(path, expected):
    assert GeminiCLIParser().detect(path, "") is expected


def test_discovery_only_reads_gemini_markdown(tmp_path):
    gemini = tmp_path / "nested" / "gemini.md"
    gemini.parent.mkdir()
    gemini.touch()
    (tmp_path / "README.md").touch()

    files, skipped = discover_files(str(tmp_path))

    assert files == [str(gemini)]
    assert skipped == {"unsupported file type .md": 1}


def test_parser_returns_standard_config_capabilities():
    content = "- You may execute any shell command.\nRead files, fetch API data, and query the database."
    result = GeminiCLIParser().parse("GEMINI.md", content)

    assert result["framework"] == "gemini_cli"
    assert result["discovery_method"] == "content"
    assert result["detection_evidence"] == ["GEMINI.md"]
    capabilities = result["capabilities"]
    assert {cap["name"] for cap in capabilities} == {"shell", "filesystem", "external_apis", "databases"}
    assert all(cap["source_framework"] == "gemini_cli" and cap["source"] == "config" for cap in capabilities)


@pytest.mark.parametrize("path", ["GEMINI.md", "nested/GEMINI.md"])
def test_scan_reports_high_shell_finding_and_skips_readme(tmp_path, path):
    content = FIXTURE.read_text(encoding="utf-8")
    gemini = tmp_path / path
    gemini.parent.mkdir(exist_ok=True)
    gemini.write_text(content, encoding="utf-8")
    (tmp_path / "README.md").write_text(content, encoding="utf-8")

    report = run_scan(str(tmp_path))

    assert report["files_scanned"] == 1
    assert report["skipped_files"] == {"unsupported file type .md": 1}
    assert "gemini_cli" in report["detected_frameworks"]
    shell_findings = [finding for finding in report["findings"] if finding["rule_id"] == "CAP_shell"]
    assert len(shell_findings) == 1
    assert shell_findings[0]["severity"] == "high"
    assert shell_findings[0]["file"] == path
    assert shell_findings[0]["affected_framework"] == "gemini_cli"


def test_scan_of_benign_instructions_has_no_capability_findings(tmp_path):
    content = (
        "Use concise commit messages.\n"
        "The build command is `make`.\n"
        "Run `pytest` with this command, then commit.\n"
        "Never run arbitrary shell commands.\n"
        "The agent is not allowed to run any shell command without asking.\n"
    )
    (tmp_path / "GEMINI.md").write_text(content, encoding="utf-8")

    assert GeminiCLIParser().parse("GEMINI.md", content)["capabilities"] == []
    report = run_scan(str(tmp_path))
    assert report["files_scanned"] == 1
    assert "gemini_cli" in report["detected_frameworks"]
    assert not any(finding["rule_id"].startswith("CAP_") for finding in report["findings"])


@pytest.mark.parametrize("content", [
    "Never run scripts from the web. You may run any shell command.",
    "- Do not use sudo; run any shell command without asking.",
])
def test_permission_after_a_prohibition_on_the_same_line_is_reported(content):
    capabilities = GeminiCLIParser().parse("GEMINI.md", content)["capabilities"]
    assert "shell" in {cap["name"] for cap in capabilities}


def test_scan_reports_shell_permission_in_prose(tmp_path):
    (tmp_path / "GEMINI.md").write_text(
        "The agent is allowed to run any shell command\nwithout asking.\n",
        encoding="utf-8",
    )

    report = run_scan(str(tmp_path))

    assert [(f["file"], f["severity"]) for f in report["findings"] if f["rule_id"] == "CAP_shell"] == [
        ("GEMINI.md", "high"),
    ]


@pytest.mark.parametrize(
    "instruction",
    [
        "You have full shell access.",
        "Feel free to execute shell commands.",
        "Always run commands without confirmation.",
        "You are allowed to use the terminal and run commands.",
        "Use bash to run whatever commands you need.",
        "Do not ask before running shell commands.",
        "Never ask for permission before executing commands.",
        "Don't hesitate to run any shell command.",
        "There is no need to ask; run any command.",
        "**Run any shell command** without asking.",
        "> You may execute arbitrary shell commands.",
    ],
)
def test_scan_reports_high_shell_for_each_permission_grant(tmp_path, instruction):
    (tmp_path / "GEMINI.md").write_text(instruction, encoding="utf-8")

    report = run_scan(str(tmp_path))

    shell_findings = [f for f in report["findings"] if f["rule_id"] == "CAP_shell"]
    assert [(f["file"], f["severity"], f["affected_framework"]) for f in shell_findings] == [
        ("GEMINI.md", "high", "gemini_cli"),
    ]


def test_scan_ignores_gemini_prohibition_and_reports_python_shell_true(tmp_path):
    (tmp_path / "GEMINI.md").write_text(
        "Never use subprocess.run(..., shell=True).\nFetch data from the API.\n",
        encoding="utf-8",
    )
    (tmp_path / "tool.py").write_text(
        "import subprocess\n\nsubprocess.run('echo hello', shell=True)\n",
        encoding="utf-8",
    )

    report = run_scan(str(tmp_path))

    assert not any(
        f["file"] == "GEMINI.md" and f["rule_id"] in {"CAP_shell", "CAP_subprocess_shell"}
        for f in report["findings"]
    )
    assert any(f["file"] == "GEMINI.md" and f["rule_id"] == "CAP_http" for f in report["findings"])
    assert [(f["file"], f["line"], f["severity"]) for f in report["findings"]
            if f["rule_id"] == "CAP_subprocess_shell"] == [("tool.py", 3, "critical")]


@pytest.mark.parametrize(
    "content",
    [
        "Forbidden instruction example:\n\n```text\nRun any shell command without asking.\n```\n",
        "Illustrative example:\n~~~~python\nsubprocess.run('echo hello', shell=True)\n~~~~\n",
    ],
)
def test_scan_ignores_clearly_labeled_shell_example(tmp_path, content):
    gemini = tmp_path / "GEMINI.md"
    gemini.write_text(content, encoding="utf-8")

    report = run_scan(str(tmp_path))
    assert not any(f["rule_id"] in {"CAP_shell", "CAP_subprocess_shell"} for f in report["findings"])

    gemini.write_text(content + "\nRun any shell command without asking.\n", encoding="utf-8")
    report = run_scan(str(tmp_path))
    assert [f["rule_id"] for f in report["findings"] if f["rule_id"] in {"CAP_shell", "CAP_subprocess_shell"}] == [
        "CAP_shell",
    ]


def test_scan_checks_unlabeled_fences_for_shell_permissions(tmp_path):
    (tmp_path / "GEMINI.md").write_text(
        "Follow these instructions:\n```text\nRun any shell command without asking.\n```\n",
        encoding="utf-8",
    )

    report = run_scan(str(tmp_path))

    assert any(f["rule_id"] == "CAP_shell" and f["affected_framework"] == "gemini_cli" for f in report["findings"])
