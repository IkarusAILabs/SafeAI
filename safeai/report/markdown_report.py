"""Standalone Markdown report writer.

The PR comment is a short summary for reviewers. This report is the
full findings list in Markdown, for saving with a release, pasting into
an issue, or reading without a browser. Deterministic: no timestamps.
"""

from collections import Counter

from safeai.kya.util import redact_document
from safeai.report.json_report import write_text_atomic
from safeai.report.pr_comment import sanitize_pr_text
from safeai.severity import rank as _severity_rank

_SEVERITIES = ("critical", "high", "medium", "low", "info")


def _cell(value):
    """Return ``value`` safe for one Markdown table cell."""
    # The backslash first: a `\\|` in the text would otherwise end the cell.
    text = sanitize_pr_text(value).replace("\\", "\\\\")
    return text.replace("|", "\\|").replace("<", "&lt;")


def render_markdown(report):
    """Render ``report`` findings as a standalone Markdown document."""
    findings = redact_document(report.get("findings") or [])
    counts = Counter(
        str(f.get("severity") or "low").lower() for f in findings
    )
    lines = ["# SafeAI scan report", ""]
    if findings:
        summary = ", ".join(
            f"{counts[sev]} {sev}" for sev in _SEVERITIES if counts[sev]
        )
        noun = "finding" if len(findings) == 1 else "findings"
        lines.append(f"{len(findings)} {noun}: {summary}.")
    else:
        lines.append("No findings.")
    lines.append("")
    findings = sorted(
        findings,
        key=lambda f: (
            -_severity_rank(f.get("severity")),
            str(f.get("file") or ""),
            f.get("line") if isinstance(f.get("line"), int) else 0,
        ),
    )
    if findings:
        lines.append("| Severity | Rule | Location | Message |")
        lines.append("| --- | --- | --- | --- |")
        for finding in findings:
            location = _cell(finding.get("file"))
            if finding.get("line"):
                location = f"{location}:{finding['line']}"
            lines.append(
                "| {severity} | {rule} | {location} | {message} |".format(
                    severity=_cell(finding.get("severity")),
                    rule=_cell(finding.get("rule_id")),
                    location=location,
                    message=_cell(finding.get("message")),
                )
            )
        lines.append("")
    return "\n".join(lines)


def write_markdown(report, path):
    """Write the Markdown report to ``path``. Secrets are masked."""
    write_text_atomic(render_markdown(report), path, newline="")
