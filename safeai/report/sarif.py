"""SARIF 2.1.0 report writer.

Converts SafeAI findings into the SARIF format compatible with
GitHub Advanced Security, Azure DevOps, and other SARIF consumers.
Each finding becomes a SARIF result with OWASP LLM attribution
and SafeAI-specific properties (risk category, confidence,
remediation, etc.).
"""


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
