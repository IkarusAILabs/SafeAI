from __future__ import annotations

import csv

import pytest

from safeai.cmd.cli import main
from safeai.report import json_report
from safeai.report.csv_report import CSV_COLUMNS, write_csv


def _read_rows(path):
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.reader(handle))


def test_write_csv_writes_header_and_rows(tmp_path):
    report = {
        "findings": [
            {
                "rule_id": "CAP_EXEC",
                "severity": "high",
                "file": "agent.py",
                "line": 3,
                "message": "runs a shell command",
                "risk_category": "execution",
                "remediation": "review the command",
            }
        ]
    }
    path = tmp_path / "report.csv"
    write_csv(report, path)
    raw = path.read_bytes()
    assert raw.endswith(b"\n")
    assert b"\r\n" not in raw
    rows = _read_rows(path)
    assert rows == [
        list(CSV_COLUMNS),
        [
            "CAP_EXEC",
            "high",
            "agent.py",
            "3",
            "runs a shell command",
            "execution",
            "review the command",
        ],
    ]


def test_write_csv_empty_findings_still_writes_header(tmp_path):
    path = tmp_path / "empty.csv"
    write_csv({"findings": []}, path)
    rows = _read_rows(path)
    assert rows == [list(CSV_COLUMNS)]


def test_write_csv_quotes_special_characters(tmp_path):
    message = 'uses "quoted", comma\nand newline'
    path = tmp_path / "special.csv"
    write_csv(
        {
            "findings": [
                {
                    "rule_id": "R1",
                    "severity": "low",
                    "file": "a,b.py",
                    "line": 1,
                    "message": message,
                    "risk_category": "x",
                    "remediation": "y",
                },
                {
                    "rule_id": "R2",
                    "severity": "medium",
                    "file": "c.py",
                    "line": 2,
                    "message": "plain",
                    "risk_category": "x",
                    "remediation": "z",
                },
            ]
        },
        path,
    )
    rows = _read_rows(path)
    assert rows[1][4] == message
    assert rows[1][2] == "a,b.py"
    assert rows[2][0] == "R2"
    assert len(rows) == 3


def test_scan_csv_flag_writes_report_end_to_end(tmp_path, monkeypatch):
    project = tmp_path / "project"
    project.mkdir()
    (project / "agent.py").write_text("x = 1\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    out = tmp_path / "out.csv"

    rc = main(
        [
            "scan",
            str(project),
            "--csv",
            str(out),
            "--sarif",
            str(tmp_path / "report.sarif"),
            "--no-registry",
        ]
    )

    assert rc in (0, 1)
    assert out.is_file()
    first_line = out.read_text(encoding="utf-8").splitlines()[0]
    assert first_line == ",".join(CSV_COLUMNS)


@pytest.mark.parametrize("text", ["=cmd.py", "+1", "-x", "@SUM(A1)", "\t=1", "\r=1"])
def test_write_csv_does_not_export_formulas(tmp_path, text):
    path = tmp_path / "formula.csv"
    write_csv({"findings": [{"rule_id": "R", "file": text, "line": -1, "message": text}]}, path)
    row = _read_rows(path)[1]
    assert (row[2], row[4]) == ("'" + text, "'" + text)
    assert row[3] == "-1"


def test_write_csv_masks_secrets(tmp_path):
    key = "ghp_" + "a1B2c3" * 6
    path = tmp_path / "secret.csv"
    write_csv({"findings": [{"rule_id": "R", "message": f"connect({key})"}]}, path)
    assert key not in path.read_text(encoding="utf-8")


def test_failed_write_keeps_the_earlier_report(tmp_path, monkeypatch):
    path = tmp_path / "report.csv"
    path.write_text("earlier\n", encoding="utf-8")

    def fail(*args):
        raise OSError("disk full")

    monkeypatch.setattr(json_report, "_replace", fail)
    with pytest.raises(OSError, match="disk full"):
        write_csv({"findings": []}, path)
    assert path.read_text(encoding="utf-8") == "earlier\n"
    assert [entry.name for entry in tmp_path.iterdir()] == ["report.csv"]
