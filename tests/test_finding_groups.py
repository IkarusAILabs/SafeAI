"""Repeated findings are grouped for people; the records do not change."""

import json

from safeai.analyzers.governance.analyzer import GovernanceAnalyzer
from safeai.cmd.cli import main
from safeai.report.grouping import group_findings
from safeai.report.html import write_html
from safeai.report.terminal import print_summary

CONTROLS = ("timeout", "retry", "approval", "audit", "rate_limit", "circuit_breaker",
            "backpressure", "health_check", "max_iterations", "recursion_guard")


def _governance(*tools):
    rules = [{"id": "GOV_MAX_ITERATIONS_MISSING", "severity": "high"},
             {"id": "GOV_BACKPRESSURE_MISSING", "severity": "low"}]
    models = [{"file": "agent.py", "data": {"tools": list(tools)}}]
    return GovernanceAnalyzer().run({}, rules, agent_models=models)


def _cap(line, **extra):
    return {"rule_id": "CAP_http", "severity": "medium", "file": "a.py", "line": line,
            "message": "Capability detected by fallback pattern: external_apis",
            "evidence": f"evidence-{line}", **extra}


def _report(findings):
    return {"files_scanned": 1, "counts": {"medium": len(findings)}, "findings": findings}


def _finding_lines(output):
    return [line for line in output.split("Findings:\n", 1)[1].splitlines() if line.startswith("[")]


def test_one_item_per_tool_names_every_missing_control():
    findings = _governance({"name": "search", "line": 5}, {"name": "send", "line": 40})
    items = group_findings(findings)

    assert len(findings) == 20
    assert [(i["file"], i["line"], len(i["findings"])) for i in items] == [
        ("agent.py", 5, 10), ("agent.py", 40, 10)]
    for item in items:
        assert item["severity"] == "high"
        assert "high: max_iterations;" in item["message"]
        assert item["message"].endswith("low: backpressure")
        assert all(control in item["message"] for control in CONTROLS)


def test_a_control_missing_at_another_line_says_so():
    findings = _governance({"name": "search", "line": 5, "kwargs": {"timeout": 1}},
                           {"name": "search", "line": 90})
    (item,) = group_findings(findings)
    assert item["line"] == 5
    assert "timeout (line 90)" in item["message"]


def test_repeated_capability_lists_every_line():
    (item,) = group_findings([_cap(3), _cap(9), _cap(9), _cap(200)])
    assert item["line"] == 3
    assert item["message"].endswith("(4 findings, lines 3, 9 (x2), 200)")


def test_what_differs_is_not_merged():
    findings = [
        _cap(1),
        _cap(2, file="b.py"),
        _cap(3, severity="high"),
        _cap(4, message="Capability discovered: http"),
        _cap(5, status="existing"),
        _cap(6, status="suppressed"),
        _cap(7, rule_id="CAP_shell"),
        _cap(8, rule_id="PROMPT_INJECTION", severity="critical"),
        _cap(9, rule_id="PROMPT_INJECTION", severity="critical"),
    ]
    items = group_findings(findings)
    assert [i["findings"] for i in items] == [[f] for f in findings]
    assert [i["message"] for i in items] == [f["message"] for f in findings]


def test_every_record_is_in_exactly_one_item_unchanged():
    findings = [_cap(1), *_governance({"name": "t", "line": 2}), _cap(2)]
    before = json.dumps(findings)
    members = [id(f) for i in group_findings(findings) for f in i["findings"]]
    assert sorted(members) == sorted(id(f) for f in findings)
    assert json.dumps(findings) == before


def test_terminal_groups_by_default_and_can_print_each(capsys):
    findings = [*_governance({"name": "search", "line": 5}), _cap(1), _cap(2)]
    print_summary(_report(findings))
    grouped = capsys.readouterr().out
    assert "Review items: 2 (from 12 findings;" in grouped
    assert len(_finding_lines(grouped)) == 2
    assert grouped.count("  Next: ") == 1

    print_summary(_report(findings), all_findings=True)
    full = capsys.readouterr().out
    assert "Review items:" not in full
    assert len(_finding_lines(full)) == 12


def test_html_shows_items_and_keeps_every_record(tmp_path):
    out = tmp_path / "report.html"
    write_html(_report([_cap(n) for n in (3, 9, 200)]), str(out))
    items, records = out.read_text(encoding="utf-8").split("<details><summary>All 3 finding records")
    assert "lines 3, 9, 200" in items
    assert "evidence-9" not in items
    for line in (3, 9, 200):
        assert f"evidence-{line}" in records


def test_scan_records_and_exit_code_do_not_depend_on_grouping(tmp_path, capsys):
    project = tmp_path / "project"
    project.mkdir()
    (project / "a.py").write_text(
        "import requests\n" + "requests.get('https://example.com')\n" * 4, encoding="utf-8")

    def scan(*extra):
        out = tmp_path / "report.json"
        code = main(["scan", str(project), "--no-registry", "--json", str(out), *extra])
        printed = _finding_lines(capsys.readouterr().out)
        return code, [f["fingerprint"] for f in json.loads(out.read_text())["findings"]], printed

    code, records, printed = scan("--fail-on", "medium")
    full_code, full_records, full_printed = scan("--fail-on", "medium", "--all-findings")
    assert code == full_code == 1
    assert records == full_records
    assert len(full_printed) == len(records)
    assert len(printed) < len(records)
