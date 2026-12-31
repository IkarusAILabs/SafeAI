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


def test_markdown_summary_counts_info_findings():
    text = render_markdown({"findings": [{
        "rule_id": "INFO_RULE", "severity": "info",
        "file": "<scan>", "line": 1, "message": "note",
    }]})
    assert "1 finding: 1 info." in text
    # <scan> must stay visible, not be read as an HTML tag.
    assert "&lt;scan>:1" in text
    assert "<scan>" not in text


def test_markdown_rows_sort_by_severity_then_location():
    text = render_markdown({"findings": [
        {"rule_id": "LOW", "severity": "low", "file": "a.py", "line": 1,
         "message": "low first in input"},
        {"rule_id": "CRIT_B", "severity": "critical", "file": "b.py",
         "line": 2, "message": "critical b"},
        {"rule_id": "CRIT_A", "severity": "critical", "file": "a.py",
         "line": 9, "message": "critical a"},
        {"rule_id": "INFO", "severity": "info", "file": "a.py", "line": 1,
         "message": "info last"},
    ]})
    rows = [line for line in text.splitlines() if line.startswith("| ")
            and "Severity" not in line and "---" not in line]
    assert [row.split("|")[2].strip() for row in rows] == [
        "CRIT_A", "CRIT_B", "LOW", "INFO",
    ]
    assert "4 findings: 2 critical, 1 low, 1 info." in text


def test_markdown_backslash_before_pipe_stays_in_its_cell():
    text = render_markdown({"findings": [{
        "rule_id": "R", "severity": "low", "file": "src\\a.py", "line": 1,
        "message": "grep a\\|b",
    }]})
    assert "| src\\\\a.py:1 | grep a\\\\\\|b |" in text
