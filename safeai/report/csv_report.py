"""CSV report writer.

Flattens the scan findings into one row per finding for spreadsheet and
SIEM-ingest workflows. Uses only the standard library ``csv`` module.
"""

import csv
import io

from safeai.kya.util import redact_document
from safeai.report.json_report import write_text_atomic

CSV_COLUMNS = (
    "rule_id",
    "severity",
    "file",
    "line",
    "message",
    "risk_category",
    "remediation",
)


# A cell that starts with one of these can run as a formula in a spreadsheet.
_FORMULA_STARTS = ("=", "+", "-", "@", "\t", "\r")


def _cell(value):
    """Return ``value`` for a cell, with text that looks like a formula quoted."""
    if value is None:
        return ""
    if isinstance(value, str) and value.startswith(_FORMULA_STARTS):
        return "'" + value
    return value


def write_csv(report, path):
    """Write one header row plus one row per finding to ``path``.

    Secrets are masked, as in the JSON report. File names and messages come
    from the scanned code, so cells that look like a formula start with ``'``.
    """
    text = io.StringIO()
    writer = csv.writer(text, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)
    for finding in redact_document(report.get("findings") or []):
        writer.writerow([_cell(finding.get(column)) for column in CSV_COLUMNS])
    write_text_atomic(text.getvalue(), path, newline="")
