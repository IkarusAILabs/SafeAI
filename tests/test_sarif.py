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


def _result(tmp_path, finding):
    out = tmp_path / "out.sarif"
    write_sarif({"findings": [finding], "counts": {}}, str(out))
    return json.loads(out.read_text())["runs"][0]["results"][0]


def _locations(result):
    return result["codeFlows"][0]["threadFlows"][0]["locations"]


def test_code_flow_steps_reach_the_sarif_result(tmp_path):
    result = _result(tmp_path, {
        "rule_id": "DATAFLOW_shell",
        "message": "msg",
        "file": "app.py",
        "line": 5,
        "severity": "high",
        "code_flow": [
            {"kind": "source", "file": "app.py", "line": 4,
             "label": "Untrusted input 'user_input'"},
            {"kind": "call", "file": "app.py", "line": 5,
             "label": "Passed to save()"},
            {"kind": "sink", "file": "app.py", "line": 2,
             "label": "file_write sink"},
        ],
    })
    locations = _locations(result)
    assert [
        loc["location"]["physicalLocation"]["region"]["startLine"]
        for loc in locations
    ] == [4, 5, 2]
    assert [
        loc["location"]["message"]["text"] for loc in locations
    ] == ["Untrusted input 'user_input'", "Passed to save()", "file_write sink"]
    assert locations[0]["kinds"] == ["taint"]
    assert locations[1]["kinds"] == ["call", "taint"]
    assert locations[0]["importance"] == "essential"
    assert locations[1]["importance"] == "important"
    assert locations[-1]["importance"] == "essential"


def test_dataflow_evidence_string_still_gives_a_code_flow(tmp_path):
    """A report from before structured steps keeps its path in evidence."""
    result = _result(tmp_path, {
        "rule_id": "DATAFLOW_file_write",
        "message": "msg",
        "file": "app.py",
        "line": 2,
        "severity": "high",
        "evidence": "source:user_input@L4 -> call:save()@L5 -> sink:file_write@L2",
    })
    locations = _locations(result)
    assert [
        loc["location"]["physicalLocation"]["region"]["startLine"]
        for loc in locations
    ] == [4, 5, 2]
    assert locations[0]["location"]["physicalLocation"]["artifactLocation"] == {
        "uri": "app.py"
    }


def test_a_finding_without_a_path_has_no_code_flows(tmp_path):
    result = _result(tmp_path, {
        "rule_id": "TEST",
        "message": "msg",
        "file": "a.py",
        "line": 1,
        "severity": "low",
        "evidence": "something else entirely",
    })
    assert "codeFlows" not in result


@pytest.mark.parametrize("code_flow", [
    [{"kind": "source", "file": "a.py", "line": 1, "label": "only step"}],
    [{"kind": "source", "line": 0, "label": "bad line"},
     {"kind": "sink", "line": "2", "label": "bad line too"}],
    "not a list",
    [None, 42],
])
def test_unusable_code_flow_steps_emit_nothing(tmp_path, code_flow):
    result = _result(tmp_path, {
        "rule_id": "TEST",
        "message": "msg",
        "file": "a.py",
        "line": 1,
        "severity": "low",
        "code_flow": code_flow,
    })
    assert "codeFlows" not in result


def test_code_flow_uris_match_the_finding_after_a_whole_scan(tmp_path):
    """A real scan shortens finding paths; step uris must follow."""
    from safeai.engine.scan import run_scan

    project = tmp_path / "project"
    project.mkdir()
    (project / "app.py").write_text(
        "import os\nuser_input = input()\nos.system(user_input)\n",
        encoding="utf-8",
    )
    report = run_scan(str(project))
    out = tmp_path / "out.sarif"
    write_sarif(report, str(out))
    results = json.loads(out.read_text())["runs"][0]["results"]
    with_flows = [r for r in results if "codeFlows" in r]
    assert with_flows
    for result in with_flows:
        finding_uri = result["locations"][0]["physicalLocation"][
            "artifactLocation"
        ]["uri"]
        assert finding_uri == "app.py"
        for location in _locations(result):
            step_uri = location["location"]["physicalLocation"][
                "artifactLocation"
            ]["uri"]
            assert step_uri == finding_uri
