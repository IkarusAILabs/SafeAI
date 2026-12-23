"""Tests for the ``insufficient-evidence`` policy outcome (D-2, #380)."""

import json
import os
from pathlib import Path

import jsonschema
import pytest

from safeai.cmd.cli import main
from safeai.kya.contract import POLICY_OUTCOMES, validate_manifest
from safeai.report.pr_comment import MARKER, render_pr_comment

ROOT = Path(__file__).resolve().parent.parent
SCHEMA_V14 = json.loads((ROOT / "schemas/safeai-manifest/v1.4.0.json").read_text(encoding="utf-8"))


def _project(tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    (project / ".mcp.json").write_text(json.dumps({"mcpServers": {
        "writer": {"command": "node", "args": ["server.js"],
                   "tools": [{"name": "delete_record",
                              "description": "delete a record"}]}}}),
        encoding="utf-8")
    (project / "agent.py").write_text(
        "from langgraph.graph import StateGraph\n\n"
        "def build():\n    return StateGraph(dict)\n",
        encoding="utf-8")
    return project


def _legacy_baseline(tmp_path):
    legacy = tmp_path / "legacy.json"
    legacy.write_text(json.dumps({"findings": []}), encoding="utf-8")
    return legacy


@pytest.mark.parametrize("gate_args", [
    ["--fail-on-authority-change", "material"],
    ["--fail-on-escalation", "high"],
    ["--unknown-authority", "block"],
])
def test_diff_blind_baseline_records_insufficient_evidence(tmp_path, capsys, gate_args):
    project = _project(tmp_path)
    legacy = _legacy_baseline(tmp_path)
    manifest_path = tmp_path / "manifest.json"
    json_path = tmp_path / "report.json"
    sarif_path = tmp_path / "report.sarif"
    pr_path = tmp_path / "pr.md"

    rc = main([
        "scan", str(project),
        "--baseline", str(legacy),
        "--no-registry",
        "--manifest", str(manifest_path),
        "--json", str(json_path),
        "--sarif", str(sarif_path),
        "--pr-comment", str(pr_path),
        *gate_args,
    ])
    out = capsys.readouterr().out

    assert rc == 2
    assert "Policy outcome: insufficient-evidence" in out
    assert "Policy reason: baseline-diff-unavailable" in out
    assert "Policy message:" in out

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["contract"]["version"] == "1.4.0"
    decision = manifest["summary"]["policy_decision"]
    assert decision["outcome"] == "insufficient-evidence"
    assert decision["reason_code"] == "baseline-diff-unavailable"
    assert decision["message"]
    assert validate_manifest(manifest)[0] == []
    assert list(jsonschema.Draft202012Validator(SCHEMA_V14).iter_errors(manifest)) == []

    report = json.loads(json_path.read_text(encoding="utf-8"))
    assert report["policy_decision"]["outcome"] == "insufficient-evidence"
    assert report["policy_decision"]["reason_code"] == "baseline-diff-unavailable"

    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    run_policy = sarif["runs"][0]["properties"]["policyDecision"]
    assert run_policy["outcome"] == "insufficient-evidence"
    assert run_policy["reason_code"] == "baseline-diff-unavailable"

    pr_comment = pr_path.read_text(encoding="utf-8")
    assert pr_comment.startswith(MARKER)
    assert "insufficient-evidence" in pr_comment
    assert "baseline-diff-unavailable" in pr_comment
    assert "first scan" not in pr_comment


def test_policy_file_deny_with_diff_blind_baseline_records_insufficient_evidence(tmp_path):
    project = _project(tmp_path)
    legacy = _legacy_baseline(tmp_path)
    policy = tmp_path / "policy.yml"
    policy.write_text(
        'version: "1"\ndefault_action: warn\npolicies: []\n'
        "authority:\n  unknown: deny\n",
        encoding="utf-8",
    )
    manifest_path = tmp_path / "manifest.json"
    rc = main([
        "scan", str(project),
        "--baseline", str(legacy),
        "--policy", str(policy),
        "--no-registry",
        "--manifest", str(manifest_path),
    ])
    assert rc == 2
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    decision = manifest["summary"]["policy_decision"]
    assert decision["outcome"] == "insufficient-evidence"
    assert decision["reason_code"] == "baseline-diff-unavailable"
    assert "authority.unknown: deny" in decision["message"]


def test_allow_diff_blind_baseline_does_not_record_insufficient_evidence(tmp_path):
    project = _project(tmp_path)
    legacy = _legacy_baseline(tmp_path)
    json_path = tmp_path / "report.json"
    rc = main([
        "scan", str(project),
        "--baseline", str(legacy),
        "--no-registry",
        "--json", str(json_path),
        "--fail-on-authority-change", "material",
        "--allow-diff-blind-baseline",
    ])
    assert rc == 0
    report = json.loads(json_path.read_text(encoding="utf-8"))
    assert report["policy_decision"]["outcome"] != "insufficient-evidence"


def test_strict_analysis_records_insufficient_evidence(tmp_path, capsys):
    root = tmp_path / "empty"
    root.mkdir()
    manifest_path = tmp_path / "manifest.json"
    json_path = tmp_path / "report.json"
    sarif_path = tmp_path / "report.sarif"
    pr_path = tmp_path / "pr.md"

    rc = main([
        "scan", str(root),
        "--no-registry",
        "--strict-analysis",
        "--manifest", str(manifest_path),
        "--json", str(json_path),
        "--sarif", str(sarif_path),
        "--pr-comment", str(pr_path),
    ])
    captured = capsys.readouterr()

    assert rc == 2
    assert "Policy outcome: insufficient-evidence" in captured.out
    assert "Policy reason: incomplete-analysis" in captured.out
    assert "analysis is nothing_analysed" in captured.err

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    decision = manifest["summary"]["policy_decision"]
    assert decision["outcome"] == "insufficient-evidence"
    assert decision["reason_code"] == "incomplete-analysis"
    assert decision["message"]
    assert validate_manifest(manifest)[0] == []
    assert list(jsonschema.Draft202012Validator(SCHEMA_V14).iter_errors(manifest)) == []

    report = json.loads(json_path.read_text(encoding="utf-8"))
    assert report["policy_decision"]["outcome"] == "insufficient-evidence"
    assert report["policy_decision"]["reason_code"] == "incomplete-analysis"

    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif["runs"][0]["properties"]["policyDecision"]["outcome"] == "insufficient-evidence"
    assert sarif["runs"][0]["properties"]["policyDecision"]["reason_code"] == "incomplete-analysis"

    pr_comment = pr_path.read_text(encoding="utf-8")
    assert "insufficient-evidence" in pr_comment
    assert "incomplete-analysis" in pr_comment


def test_pr_comment_insufficient_evidence_even_with_diff():
    report = {
        "policy_decision": {
            "outcome": "insufficient-evidence",
            "reason_code": "baseline-diff-unavailable",
            "reason_codes": ["baseline-diff-unavailable"],
            "message": "Baseline lacks tool_surface and normalized_capabilities.",
        },
        "capability_diff": {
            "baseline_available": True,
            "tools": [],
        },
    }
    text = render_pr_comment(report)
    assert "insufficient-evidence" in text
    assert "baseline-diff-unavailable" in text
    assert "no capability escalations" not in text


def test_pr_comment_insufficient_evidence_preserves_escalations():
    report = {
        "policy_decision": {
            "outcome": "insufficient-evidence",
            "reason_code": "incomplete-analysis",
            "reason_codes": ["incomplete-analysis"],
            "message": "Analysis is partial (1 of 2 collected files read).",
        },
        "capability_diff": {
            "baseline_available": True,
            "tools": [
                {
                    "tool_key": "mcp:writer",
                    "tool": {"name": "writer"},
                    "status": "changed",
                    "access_summary": {"before": "read", "after": "execute"},
                    "escalations": [
                        {
                            "id": "ESC_SHELL_EXEC",
                            "severity": "critical",
                            "summary": "Tool gained shell execution capability",
                            "evidence": [{"path": "server.py", "line": 12}],
                        }
                    ],
                }
            ],
        },
    }
    text = render_pr_comment(report)
    assert text.startswith(MARKER)
    assert "insufficient-evidence" in text
    assert "incomplete-analysis" in text
    assert "mcp:writer" in text
    assert "read → execute" in text
    assert "critical" in text
    assert "Tool gained shell execution capability" in text
    assert text.index("insufficient-evidence") < text.index("mcp:writer")


def test_block_precedence_and_action_omitted(tmp_path):
    root = tmp_path / "empty"
    root.mkdir()
    policy = tmp_path / "policy.yml"
    policy.write_text(
        'version: "1"\n'
        "default_action: deny\n"
        "policies: []\n",
        encoding="utf-8",
    )
    manifest_path = tmp_path / "manifest.json"
    json_path = tmp_path / "report.json"

    rc = main([
        "scan", str(root),
        "--policy", str(policy),
        "--no-registry",
        "--strict-analysis",
        "--manifest", str(manifest_path),
        "--json", str(json_path),
    ])
    assert rc == 2

    report = json.loads(json_path.read_text(encoding="utf-8"))
    decision = report["policy_decision"]
    assert decision["outcome"] == "insufficient-evidence"
    assert "action" not in decision
    assert "lane" not in decision
    assert decision["reason_code"] == "incomplete-analysis"
    assert decision["reason_codes"] == ["incomplete-analysis"]
    assert any("default action 'deny'" in r for r in decision["reasons"])

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["summary"]["policy_decision"]["outcome"] == "insufficient-evidence"
    assert "action" not in manifest["summary"]["policy_decision"]
    assert validate_manifest(manifest)[0] == []
    assert list(jsonschema.Draft202012Validator(SCHEMA_V14).iter_errors(manifest)) == []


def test_both_gates_failing_preserve_both_reason_codes(tmp_path, capsys):
    root = tmp_path / "empty"
    root.mkdir()
    legacy = _legacy_baseline(tmp_path)
    manifest_path = tmp_path / "manifest.json"
    json_path = tmp_path / "report.json"
    sarif_path = tmp_path / "report.sarif"
    pr_path = tmp_path / "pr.md"

    rc = main([
        "scan", str(root),
        "--baseline", str(legacy),
        "--no-registry",
        "--fail-on-authority-change", "material",
        "--strict-analysis",
        "--manifest", str(manifest_path),
        "--json", str(json_path),
        "--sarif", str(sarif_path),
        "--pr-comment", str(pr_path),
    ])
    out = capsys.readouterr().out

    assert rc == 2
    assert "Policy outcome: insufficient-evidence" in out
    assert "baseline-diff-unavailable" in out
    assert "incomplete-analysis" in out

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    decision = manifest["summary"]["policy_decision"]
    assert decision["outcome"] == "insufficient-evidence"
    assert decision["reason_code"] == "baseline-diff-unavailable"
    assert decision["reason_codes"] == ["baseline-diff-unavailable", "incomplete-analysis"]
    assert any("tool_surface" in r for r in decision["reasons"])
    assert any("nothing_analysed" in r for r in decision["reasons"])
    assert validate_manifest(manifest)[0] == []
    assert list(jsonschema.Draft202012Validator(SCHEMA_V14).iter_errors(manifest)) == []

    report = json.loads(json_path.read_text(encoding="utf-8"))
    assert report["policy_decision"]["reason_codes"] == [
        "baseline-diff-unavailable",
        "incomplete-analysis",
    ]
    assert "action" not in report["policy_decision"]

    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    sarif_policy = sarif["runs"][0]["properties"]["policyDecision"]
    assert sarif_policy["reason_codes"] == [
        "baseline-diff-unavailable",
        "incomplete-analysis",
    ]

    pr_comment = pr_path.read_text(encoding="utf-8")
    assert "insufficient-evidence" in pr_comment
    assert "baseline-diff-unavailable" in pr_comment
    assert "incomplete-analysis" in pr_comment


def test_old_manifests_validate_against_v1_4_schema():
    for contract_version in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
        doc = {
            "schema_version": "1.2",
            "contract": {"name": "safeai-manifest", "version": contract_version},
            "manifest_type": "safeai.kya",
            "safeai": {"version": "2.15.0"},
            "project": {"project_id": "legacy-proj"},
            "agents": [],
            "findings": [],
            "summary": {"policy_decision": {"outcome": "warn"}},
            "assurance_boundary": {},
            "limitations": ["static analysis only"],
        }
        assert validate_manifest(doc)[0] == []
        assert list(jsonschema.Draft202012Validator(SCHEMA_V14).iter_errors(doc)) == []

    # Legacy 1.0 manifest without contract block still validates.
    old = {
        "schema_version": "1.0",
        "manifest_type": "safeai.kya",
        "safeai": {"version": "2.0.0"},
        "project": {"project_id": "old-proj"},
        "agents": [],
        "findings": [],
        "summary": {"policy_decision": {"outcome": "pass"}},
        "assurance_boundary": {},
        "limitations": ["static analysis only"],
    }
    errors, warnings = validate_manifest(old)
    assert errors == []
    assert warnings
    assert list(jsonschema.Draft202012Validator(SCHEMA_V14).iter_errors(old)) == []


def test_policy_outcomes_contains_insufficient_evidence():
    assert "insufficient-evidence" in POLICY_OUTCOMES
    outcome_enum = (SCHEMA_V14["properties"]["summary"]["properties"]
                    ["policy_decision"]["properties"]["outcome"]["enum"])
    assert set(outcome_enum) == set(POLICY_OUTCOMES)
    assert os.path.exists(ROOT / "schemas/safeai-manifest/v1.3.0.json")
