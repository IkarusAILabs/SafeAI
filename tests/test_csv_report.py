from __future__ import annotations

import csv

from safeai.cmd.cli import main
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
