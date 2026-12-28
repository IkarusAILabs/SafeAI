"""GitHub Actions workflows are not MCP configurations and do not break analysis."""

import json

from safeai.analysis.components import _extract_model_configs
from safeai.cmd.cli import main

WORKFLOW = """name: Assistant
on: [issue_comment]
jobs:
  run:
    runs-on: ubuntu-latest
    steps:
      - run: echo mcp
"""


def _scan(root, tmp_path, *flags):
    report = tmp_path / "report.json"
    try:
        code = main(["scan", str(root), "--no-registry", "--json", str(report), *flags])
    except SystemExit as stop:
        code = stop.code
    return code, json.loads(report.read_text(encoding="utf-8"))


def _repo(tmp_path, files):
    root = tmp_path / "repo"
    for name, text in files.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    return root


def test_yaml_boolean_key_does_not_break_model_extraction():
    assert _extract_model_configs(".github/workflows/ci.yml", WORKFLOW) == []


def test_workflow_that_mentions_mcp_is_not_an_mcp_config(tmp_path):
    root = _repo(tmp_path, {".github/workflows/assistant.yml": WORKFLOW})
    code, report = _scan(root, tmp_path, "--strict-analysis")
    assert report["analysis_completeness"]["status"] == "complete"
    assert not [f for f in report["findings"] if f["rule_id"].startswith("MCP_") and f["severity"] != "info"]
    assert not code


def test_real_mcp_config_is_still_reported(tmp_path):
    config = json.dumps({"mcpServers": {"files": {"command": "npx", "args": ["some-server"]}}})
    root = _repo(tmp_path, {".mcp.json": config, ".github/workflows/assistant.yml": WORKFLOW})
    _, report = _scan(root, tmp_path)
    assert [a["file"] for a in report["mcp_assets"]] == [".mcp.json"]
