"""Group repeated findings into review items for the human-facing reports.

A view over the finding records, not detection logic. The records keep their
rule IDs, fingerprints and severities, so gates, baselines, suppressions,
policy, scores, JSON, SARIF and the manifest do not depend on this module.

Two kinds of repetition are grouped:

* ``GOV_*_MISSING``: one item per tool, listing every missing control;
* ``CAP_*``: one item per rule, message and severity in a file, listing
  every line.

Records with a different status (new, existing, suppressed) are never put in
the same item. Every other finding is an item of its own.
"""

from collections import Counter

from safeai.analyzers.governance.analyzer import MISSING_CONTROL_REASON
from safeai.severity import rank


def _is_missing_control(finding):
    rule = str(finding.get("rule_id") or "")
    return (rule.startswith("GOV_") and rule.endswith("_MISSING")
            and str(finding.get("reason") or "").startswith(MISSING_CONTROL_REASON))


def _group_key(finding):
    """Key shared by the records of one item, or ``None`` to stand alone."""
    common = (finding.get("file"), finding.get("status"))
    if _is_missing_control(finding):
        return ("controls", *common, finding["reason"])
    rule = str(finding.get("rule_id") or "")
    if rule.startswith("CAP_"):
        return ("capability", *common, rule, finding.get("severity"), finding.get("message"))
    return None


def _severity_rank(finding):
    return rank(finding.get("severity"))


def _controls_message(members, line):
    tool = members[0]["reason"][len(MISSING_CONTROL_REASON):]
    by_severity = {}
    for finding in sorted(members, key=_severity_rank, reverse=True):
        name = finding["rule_id"][len("GOV_"):-len("_MISSING")].lower()
        if finding.get("line") != line:
            name += f" (line {finding.get('line')})"
        by_severity.setdefault(finding.get("severity"), []).append(name)
    controls = "; ".join(f"{sev}: {', '.join(names)}" for sev, names in by_severity.items())
    return (f"Observation: tool '{tool}' does not declare {len(members)} controls in source "
            f"within ±10 lines of its definition (not verified at runtime) - {controls}")


def _capability_message(members):
    lines = Counter(f.get("line") for f in members)
    listed = ", ".join(f"{line} (x{n})" if n > 1 else str(line) for line, n in lines.items())
    return f"{members[0].get('message')} ({len(members)} findings, lines {listed})"


def group_findings(findings):
    """Return the review items for ``findings``, in order of first appearance.

    Each item has ``severity`` (the highest of its records), ``status``,
    ``file``, ``line``, ``message`` and ``findings`` (its records, unchanged).
    Every record is in exactly one item. An item with one record repeats that
    record's own message.
    """
    groups = {}
    for index, finding in enumerate(findings):
        groups.setdefault(_group_key(finding) or index, []).append(finding)

    items = []
    for members in groups.values():
        top = max(members, key=_severity_rank)
        line = members[0].get("line")
        if len(members) == 1:
            message = top.get("message")
        elif _is_missing_control(top):
            message = _controls_message(members, line)
        else:
            message = _capability_message(members)
        items.append({
            "severity": top.get("severity"),
            "status": top.get("status"),
            "file": members[0].get("file"),
            "line": line,
            "message": message,
            "findings": members,
        })
    return items
