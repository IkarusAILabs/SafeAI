"""CSV report writer.

Flattens the scan findings into one row per finding for spreadsheet and
SIEM-ingest workflows. Uses only the standard library ``csv`` module.
"""

import csv

CSV_COLUMNS = (
    "rule_id",
    "severity",
    "file",
    "line",
    "message",
    "risk_category",
    "remediation",
)


def write_csv(report, path):
    """Write one header row plus one row per finding to ``path``."""
    findings = report.get("findings") or []
    with open(path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(CSV_COLUMNS)
        for finding in findings:
            writer.writerow(
                [
                    "" if finding.get(column) is None else finding.get(column)
                    for column in CSV_COLUMNS
                ]
            )
