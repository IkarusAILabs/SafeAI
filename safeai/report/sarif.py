"""SARIF 2.1.0 report writer.

Converts SafeAI findings into the SARIF format compatible with
GitHub Advanced Security, Azure DevOps, and other SARIF consumers.
Each finding becomes a SARIF result with OWASP LLM attribution
and SafeAI-specific properties (risk category, confidence,
remediation, etc.). A finding that carries a ``code_flow`` (the
data-flow analyzer's source to sink steps) also gets a SARIF
``codeFlows`` entry, so a consumer can show the path, not only
the sink line.
"""

import re

from safeai.kya.util import redact_document
from safeai.report.json_report import dump_json_atomic
from safeai.severity import SEVERITIES, rank

#: SARIF result level per finding severity.
SARIF_LEVELS = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}

#: ``security-severity`` score per finding severity. GitHub reads above 9.0 as
#: Critical, 7.0-8.9 as High, 4.0-6.9 as Medium and 0.1-3.9 as Low. It has no
#: informational severity, so ``info`` has no score.
SECURITY_SEVERITY = {
    "critical": "9.5",
    "high": "8.0",
    "medium": "5.5",
    "low": "2.0",
}


def _severity(finding):
    """The finding's severity in the shared vocabulary; an unknown one counts as ``info``."""
    return SEVERITIES[rank(finding.get("severity"))]


#: The evidence string the data-flow analyzer wrote before findings carried
#: a structured ``code_flow``: ``source:var@L1 -> call:name()@L2 -> sink:shell@L3``.
_EVIDENCE_FLOW_RE = re.compile(
    r"^source:(?P<source>.+?)@L(?P<source_line>\d+)"
    r"(?: -> call:(?P<call>.+?)\(\)@L(?P<call_line>\d+))?"
    r" -> sink:(?P<sink>.+?)@L(?P<sink_line>\d+)$"
)

#: SARIF threadFlowLocation kinds per step kind. ``taint`` and ``call`` are
#: the kinds SARIF 2.1.0 defines for this; anything else is left untagged.
_STEP_KINDS = {
    "source": ["taint"],
    "call": ["call", "taint"],
    "sink": ["taint"],
}


def _evidence_steps(finding):
    """Code-flow steps parsed from a data-flow finding's evidence string.

    Reports written before findings carried ``code_flow`` still hold the
    whole path in that string, in one file, so the SARIF writer can
    recover it instead of dropping the path on the floor.
    """
    match = _EVIDENCE_FLOW_RE.match(str(finding.get("evidence") or ""))
    if not match:
        return []
    steps = [{
        "kind": "source",
        "line": int(match.group("source_line")),
        "label": f"Untrusted input '{match.group('source')}'",
    }]
    if match.group("call"):
        steps.append({
            "kind": "call",
            "line": int(match.group("call_line")),
            "label": f"Passed to {match.group('call')}()",
        })
    steps.append({
        "kind": "sink",
        "line": int(match.group("sink_line")),
        "label": f"{match.group('sink')} sink",
    })
    return steps


def _code_flows(finding):
    """The SARIF ``codeFlows`` for one finding, or ``None`` when it has no path.

    Steps come from the finding's ``code_flow`` list of
    ``{"kind", "file", "line", "label"}`` dicts, falling back to the
    data-flow evidence string. A step needs a positive line number; its
    file defaults to the finding's file. Fewer than two usable steps is
    not a flow, so no entry is emitted rather than a one-point path.
    """
    steps = finding.get("code_flow")
    if not isinstance(steps, list) or not steps:
        steps = _evidence_steps(finding)

    locations = []
    seen = set()
    for step in steps:
        if not isinstance(step, dict):
            continue
        line = step.get("line")
        if not isinstance(line, int) or isinstance(line, bool) or line < 1:
            continue
        uri = str(step.get("file") or finding.get("file") or "")
        if not uri:
            continue
        label = str(step.get("label") or step.get("kind") or "step")
        key = (uri, line, label)
        if key in seen:
            continue
        seen.add(key)
        entry = {
            "location": {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": line},
                },
                "message": {"text": label},
            },
            "importance": "important",
        }
        kinds = _STEP_KINDS.get(step.get("kind"))
        if kinds:
            entry["kinds"] = kinds
        locations.append(entry)

    if len(locations) < 2:
        return None
    # The ends of the path are the points a reader must not miss.
    locations[0]["importance"] = "essential"
    locations[-1]["importance"] = "essential"
    return [{"threadFlows": [{"id": "dataflow", "locations": locations}]}]


def write_sarif(report, path):
    report = redact_document(report)
    findings = report["findings"]

    # Stable rule metadata with remediation help text where available.
    rules_meta = {}
    for finding in findings:
        rule_id = finding.get("rule_id")
        if rule_id and rule_id not in rules_meta:
            entry = {"id": rule_id}
            if finding.get("remediation"):
                entry["help"] = {"text": finding["remediation"]}
            if finding.get("message"):
                entry["shortDescription"] = {"text": str(finding["message"]).split("\n")[0][:160]}
            controls = [m["control_id"] for m in finding.get("control_mappings") or []]
            if controls:
                entry["properties"] = {"tags": ["security", *controls]}
            rules_meta[rule_id] = entry

    # A rule can report findings of different severities, but SARIF scores the
    # rule: use the highest one. GitHub reads the score only on rules tagged
    # "security".
    rule_severity = {}
    for finding in findings:
        rule_id = finding.get("rule_id")
        if rule_id:
            current = rule_severity.get(rule_id, SEVERITIES[0])
            rule_severity[rule_id] = max(current, _severity(finding), key=rank)
    for rule_id, severity in rule_severity.items():
        if severity in SECURITY_SEVERITY:
            props = rules_meta[rule_id].setdefault("properties", {"tags": ["security"]})
            props["security-severity"] = SECURITY_SEVERITY[severity]

    results = []
    for f in findings:
        result = {
            "ruleId": f["rule_id"],
            "level": SARIF_LEVELS[_severity(f)],
            "message": {"text": f["message"]},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f["file"]},
                        "region": {"startLine": f["line"]},
                    }
                }
            ],
            "properties": {"owasp_llm": f.get("owasp_llm")},
        }
        if f.get("fingerprint"):
            result["partialFingerprints"] = {"safeaiFindingFingerprint": f["fingerprint"]}
        if f.get("status"):
            result.setdefault("properties", {})["status"] = f["status"]
        code_flows = _code_flows(f)
        if code_flows:
            result["codeFlows"] = code_flows
        results.append(result)

    sarif = {
        "$schema": "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "safeai", "rules": list(rules_meta.values())}},
                "results": results,
            }
        ],
    }

    for result, finding in zip(sarif["runs"][0]["results"], findings):
        props = result.setdefault("properties", {})
        for key in [
            "risk_category",
            "affected_framework",
            "affected_capability",
            "score_contribution",
            "confidence",
            "confidence_label",
            "evidence_type",
            "resolved_definition",
            "schema_version",
            "validation_rule",
            "affected_object",
        ]:
            if key in finding:
                props[key] = finding.get(key)
        if finding.get("evidence"):
            props["evidence"] = finding.get("evidence")
        if finding.get("reason"):
            props["reason"] = finding.get("reason")
        if finding.get("remediation"):
            props["remediation"] = finding.get("remediation")
        controls = [
            f"{m['framework']}:{m['control_id']}" for m in finding.get("control_mappings") or []
        ]
        if controls:
            props["controls"] = controls

    # G-2: whether every collected file was read and analysed. A consumer
    # that sees no results can tell "clean" from "not analysed".
    # D-2: record insufficient-evidence policy decisions on the SARIF run.
    run_props = {}
    completeness = report.get("analysis_completeness")
    if completeness:
        run_props["analysisCompleteness"] = completeness
    policy = report.get("policy_decision") or {}
    if policy.get("outcome") == "insufficient-evidence":
        entry = {"outcome": policy["outcome"]}
        for key in ("reason_code", "reason_codes", "message", "reasons"):
            if policy.get(key):
                entry[key] = policy[key]
        run_props["policyDecision"] = entry
    if run_props:
        sarif["runs"][0]["properties"] = run_props

    dump_json_atomic(sarif, path)
