import json

import pytest

from safeai.report.sarif import SARIF_LEVELS, SECURITY_SEVERITY, write_sarif
from safeai.severity import SEVERITIES


def test_sarif_structure(tmp_path):
    report = {
        "findings": [
            {
                "rule_id": "TEST",
                "message": "msg",
                "file": "a.py",
                "line": 1,
                "severity": "low",
                "owasp_llm": "LLM01",
            }
        ],
        "counts": {},
    }

    out = tmp_path / "out.sarif"
    write_sarif(report, str(out))

    data = json.loads(out.read_text())
    assert data["version"] == "2.1.0"
    assert "runs" in data


def _run(tmp_path, *severities):
    """The SARIF run for one finding per ``(rule_id, severity)``."""
    findings = [
        {"rule_id": rule_id, "message": "msg", "file": "a.py", "line": 1, "severity": severity}
        for rule_id, severity in severities
    ]
    out = tmp_path / "out.sarif"
    write_sarif({"findings": findings, "counts": {}}, str(out))
    return json.loads(out.read_text())["runs"][0]


@pytest.mark.parametrize(
    ("severity", "level", "score"),
    [
        ("critical", "error", "9.5"),
        ("high", "error", "8.0"),
        ("medium", "warning", "5.5"),
        ("low", "note", "2.0"),
        ("info", "note", None),
    ],
)
def test_severity_reaches_the_result_and_its_rule(tmp_path, severity, level, score):
    run = _run(tmp_path, ("TEST", severity))
    assert run["results"][0]["level"] == level
    props = run["tool"]["driver"]["rules"][0].get("properties", {})
    assert props.get("security-severity") == score
    if score:
        assert "security" in props["tags"]


@pytest.mark.parametrize("order", [("low", "high"), ("high", "low")])
def test_rule_gets_the_highest_severity_of_its_findings(tmp_path, order):
    run = _run(tmp_path, *[("MIXED", severity) for severity in order], ("OTHER", "medium"))
    rules = {r["id"]: r["properties"]["security-severity"] for r in run["tool"]["driver"]["rules"]}
    assert rules == {"MIXED": "8.0", "OTHER": "5.5"}
    levels = {"low": "note", "high": "error"}
    assert [r["level"] for r in run["results"]] == [levels[s] for s in order] + ["warning"]


def test_every_severity_has_a_level():
    assert set(SARIF_LEVELS) == set(SEVERITIES)
    assert set(SECURITY_SEVERITY) == set(SEVERITIES) - {"info"}
