"""Tests for baseline comparison and --fail-on-new semantics."""

import json
import os

import pytest

from safeai.cmd.cli import main
from safeai.kya.baseline import compare_with_baseline, load_baseline
from safeai.kya.fingerprints import compute_fingerprint


def _scan_manifest(project_root, tmp_path, name="safeai-manifest.json", extra=None):
    path = os.path.join(project_root, name)
    argv = ["scan", project_root, "--manifest", path,
            "--sarif", os.path.join(tmp_path, "r.sarif"), "--no-registry"]
    if extra:
        argv += extra
    main(argv)
    with open(path, encoding="utf-8") as fh:
        return json.load(fh), path


def test_load_baseline_manifest(kya_project, tmp_path):
    _, path = _scan_manifest(kya_project["root"], str(tmp_path))
    fps, doc = load_baseline(path)
    assert doc["manifest_type"] == "safeai.kya"
    assert len(fps) == len(doc["findings"])


def test_load_baseline_legacy_report(kya_project, tmp_path):
    report_path = os.path.join(str(tmp_path), "legacy.json")
    main(["scan", kya_project["root"], "--json", report_path,
          "--sarif", os.path.join(tmp_path, "r.sarif"), "--no-registry"])
    fps, doc = load_baseline(report_path)
    assert "findings" in doc
    assert len(fps) >= 1


def test_baseline_invalid_top_level_object_fails_cleanly(tmp_path):
    bad = os.path.join(str(tmp_path), "bad-baseline.json")
    with open(bad, "w", encoding="utf-8") as fh:
        fh.write("[]")

    with pytest.raises(SystemExit) as exc:
        main([
            "scan",
            str(tmp_path),
            "--baseline",
            bad,
            "--no-registry",
            "--sarif",
            os.path.join(tmp_path, "r.sarif"),
        ])
    assert exc.value.code == 2


def test_baseline_new_existing_resolved(kya_project, tmp_path):
    # Baseline = v1 scan.
    _, baseline_path = _scan_manifest(kya_project["root"], str(tmp_path))

    # Current = v2 scan (secret removed, requests added, lines shifted).
    kya_project["write_version"](kya_project["v2"])
    manifest_v2, _ = _scan_manifest(kya_project["root"], str(tmp_path), name="m2.json")

    baseline_fps, _ = load_baseline(baseline_path)
    findings = [{**f} for f in manifest_v2["findings"]]
    summary = compare_with_baseline(findings, baseline_fps)

    statuses = {f["rule_id"]: f["status"] for f in findings}
    assert summary["new"] >= 1
    assert summary["existing"] >= 1
    assert summary["resolved"] >= 1  # the DATA_LEAKAGE finding disappeared
    assert summary["new_high_critical"] >= 1
    assert any(s == "new" for s in statuses.values())
    assert any(s == "existing" for s in statuses.values())


def test_baseline_identical_scan_all_existing(kya_project, tmp_path):
    _, baseline_path = _scan_manifest(kya_project["root"], str(tmp_path))
    manifest_same, _ = _scan_manifest(kya_project["root"], str(tmp_path), name="m2.json")

    baseline_fps, _ = load_baseline(baseline_path)
    findings = [{**f} for f in manifest_same["findings"]]
    summary = compare_with_baseline(findings, baseline_fps)

    assert summary["new"] == 0
    assert summary["resolved"] == 0
    assert summary["existing"] == len(findings)


def test_fail_on_new_exit_codes(kya_project, tmp_path):
    _, baseline_path = _scan_manifest(kya_project["root"], str(tmp_path))

    # Same code: no new findings -> pass even with critical findings present.
    rc_same = main(["scan", kya_project["root"], "--baseline", baseline_path,
                    "--fail-on-new", "--fail-on", "high",
                    "--sarif", os.path.join(tmp_path, "r.sarif"), "--no-registry"])
    assert rc_same == 0

    # Changed code: new findings at high/critical -> fail.
    kya_project["write_version"](kya_project["v2"])
    rc_changed = main(["scan", kya_project["root"], "--baseline", baseline_path,
                       "--fail-on-new", "--fail-on", "high",
                       "--sarif", os.path.join(tmp_path, "r.sarif"), "--no-registry"])
    assert rc_changed == 1

    # Without --fail-on-new the unchanged tree still fails on critical
    # (backward-compatible --fail-on semantics).
    kya_project["write_version"](kya_project["v1"])
    rc_legacy = main(["scan", kya_project["root"], "--baseline", baseline_path,
                      "--fail-on", "critical",
                      "--sarif", os.path.join(tmp_path, "r.sarif"), "--no-registry"])
    assert rc_legacy == 1


# --- A JSON report holds masked evidence and the fingerprint of the original ---


def _scan(project, report, *extra):
    return main(["scan", str(project), "--no-registry", "--json", str(report),
                 "--sarif", str(report.with_suffix(".sarif")), *extra])


def _gate(project, tmp_path, baseline):
    report = tmp_path / "now.json"
    code = _scan(project, report, "--baseline", str(baseline),
                 "--fail-on-new", "--fail-on", "medium")
    findings = json.loads(report.read_text(encoding="utf-8"))["findings"]
    return code, [f["rule_id"] for f in findings if f["status"] == "new"]


def test_a_json_report_with_a_secret_is_a_stable_baseline(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    # Joined here so that no scanner reads this file as holding a key.
    key = "AKIA" + "IOSFODNN7EXAMPLE"
    (project / "settings.py").write_text(f"KEYS = [('aws {key}', 'aws')]\n", encoding="utf-8")
    baseline = tmp_path / "before.json"
    _scan(project, baseline)
    stored = json.loads(baseline.read_text(encoding="utf-8"))["findings"]
    assert "DATA_LEAKAGE" in {f["rule_id"] for f in stored}
    assert key not in baseline.read_text(encoding="utf-8")

    assert _gate(project, tmp_path, baseline) == (0, [])

    # A second secret is still new.
    other = "AKIA" + "ZZZZZZZZ7EXAMPLE"
    with (project / "settings.py").open("a", encoding="utf-8") as fh:
        fh.write(f"MORE = [('aws {other}', 'aws')]\n")
    code, new = _gate(project, tmp_path, baseline)
    assert code == 1
    assert set(new) == {"DATA_LEAKAGE"}


def test_a_report_without_fingerprints_is_still_computed(tmp_path):
    finding = {"rule_id": "CAP_shell", "file": "a.py", "line": 3, "evidence": "os.system(x)"}
    stored = {**finding, "line": 4, "fingerprint": "f" * 64}
    path = tmp_path / "report.json"
    path.write_text(json.dumps({"findings": [finding, stored]}), encoding="utf-8")
    assert load_baseline(path)[0] == {
        compute_fingerprint("CAP_shell", "a.py", 3, "os.system(x)"), "f" * 64}
