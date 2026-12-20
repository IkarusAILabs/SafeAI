import json

from safeai.cmd.cli import main
from safeai.kya.integrity import payload_digest
from safeai.report.json_report import REPORT_SCHEMA_VERSION


def test_json_report_schema_version(kya_project, tmp_path):
    json_path = tmp_path / "report.json"

    main([
        "scan", kya_project["root"],
        "--json", str(json_path),
        "--no-registry",
    ])

    report = json.loads(json_path.read_text(encoding="utf-8"))

    assert report["report_schema_version"] == REPORT_SCHEMA_VERSION
    assert REPORT_SCHEMA_VERSION == "1.0.0"


def test_json_output_preserves_manifest_digest(kya_project, tmp_path):
    before = tmp_path / "before.json"
    after = tmp_path / "after.json"
    report = tmp_path / "report.json"

    main([
        "scan", kya_project["root"],
        "--manifest", str(before),
        "--no-registry",
    ])

    main([
        "scan", kya_project["root"],
        "--manifest", str(after),
        "--json", str(report),
        "--no-registry",
    ])

    first = json.loads(before.read_text(encoding="utf-8"))
    second = json.loads(after.read_text(encoding="utf-8"))

    assert "report_schema_version" not in second
    assert payload_digest(first) == payload_digest(second)
