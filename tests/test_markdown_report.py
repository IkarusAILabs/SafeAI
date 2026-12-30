"""Standalone Markdown report (curated list item 11, issue #1)."""

from safeai.report.markdown_report import render_markdown, write_markdown


def _report():
    return {
        "findings": [
            {
                "rule_id": "CAP_shell",
                "severity": "critical",
                "file": "agent.py",
                "line": 12,
                "message": "Tool can run shell commands | pipes included",
            },
            {
                "rule_id": "CAP_http",
                "severity": "medium",
                "file": "tools.py",
                "line": 3,
                "message": "Tool can make web requests",
            },
        ]
    }


def test_markdown_report_lists_findings():
    text = render_markdown(_report())
    assert text.startswith("# SafeAI scan report")
    assert "2 findings: 1 critical, 1 medium." in text
    assert "| critical | CAP_shell | agent.py:12 |" in text
    assert "pipes included" in text
    # A pipe in a message must not break the table.
    assert "\\|" in text


def test_markdown_report_no_findings():
    text = render_markdown({"findings": []})
    assert "No findings." in text
    assert "|" not in text


def test_markdown_report_is_deterministic_and_writes(tmp_path):
    assert render_markdown(_report()) == render_markdown(_report())
    path = tmp_path / "report.md"
    write_markdown(_report(), str(path))
    assert path.read_text(encoding="utf-8") == render_markdown(_report())
