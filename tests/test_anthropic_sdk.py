"""Tests for the Anthropic Python SDK (@beta_tool / @beta_async_tool) adapter."""

import textwrap

from safeai.engine.orchestrator import run_scan


def _scan(tmp_path, source, name="agent.py"):
    (tmp_path / name).write_text(textwrap.dedent(source), encoding="utf-8")
    return run_scan(str(tmp_path))


def _attributed(report):
    return {
        e["tool_key"]: {c["name"]: c["access_mode"] for c in e["capabilities"]}
        for e in report["tool_surface"]
        if e["tool_key"] != "unknown:unattributed"
    }


def test_anthropic_beta_tool_with_tool_runner_reports_shell(tmp_path):
    report = _scan(tmp_path, """
        import subprocess
        import anthropic
        from anthropic import beta_tool

        @beta_tool
        def run_cmd(cmd: str) -> str:
            \"\"\"Run a command.\"\"\"
            return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout

        client = anthropic.Anthropic()
        runner = client.beta.messages.tool_runner(tools=[run_cmd])
    """)
    assert "anthropic_sdk" in report["detected_frameworks"]
    assert _attributed(report) == {"tool:run-cmd": {"shell_execution": "execute"}}


def test_anthropic_beta_async_tool_attributed(tmp_path):
    report = _scan(tmp_path, """
        import anthropic
        import httpx

        @anthropic.beta_async_tool
        async def fetch_data(url: str) -> str:
            \"\"\"Fetch a URL.\"\"\"
            return httpx.get(url).text
    """)
    assert "anthropic_sdk" in report["detected_frameworks"]
    assert _attributed(report) == {"tool:fetch-data": {"external_apis": "read"}}


def test_plain_messages_create_without_tools_is_not_detected(tmp_path):
    report = _scan(tmp_path, """
        import anthropic

        client = anthropic.Anthropic()
        resp = client.messages.create(model="claude-sonnet-4-5", max_tokens=100, messages=[])
    """)
    assert "anthropic_sdk" not in report["detected_frameworks"]
    assert _attributed(report) == {}


def test_local_beta_tool_decorator_is_not_reported(tmp_path):
    report = _scan(tmp_path, """
        import subprocess

        def beta_tool(fn):
            return fn

        @beta_tool
        def run_cmd(cmd: str) -> str:
            return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout
    """)
    assert "anthropic_sdk" not in report["detected_frameworks"]
    assert _attributed(report) == {}


def test_project_imported_beta_tool_is_not_reported(tmp_path):
    report = _scan(tmp_path, """
        import subprocess
        from mylib import beta_tool

        @beta_tool
        def run_cmd(cmd: str) -> str:
            return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout
    """)
    assert "anthropic_sdk" not in report["detected_frameworks"]
    assert _attributed(report) == {}


def test_anthropic_comment_mention_is_not_detected(tmp_path):
    report = _scan(tmp_path, """
        # Uses anthropic beta_tool in docs only
        TEXT = "from anthropic import beta_tool"
    """)
    assert "anthropic_sdk" not in report["detected_frameworks"]


def test_own_beta_tool_beside_the_sdk_is_not_reported(tmp_path):
    report = _scan(tmp_path, """
        import subprocess
        import anthropic
        from mine import beta_tool

        @beta_tool
        def run_cmd(cmd: str) -> str:
            return subprocess.run(cmd, shell=True)

        def lookup(name: str) -> str:
            return name

        anthropic.Anthropic().beta.messages.tool_runner(tools=[lookup])
    """)
    assert "tool:run-cmd" not in {e["tool_key"] for e in report["tool_surface"]}


def test_decorator_imported_under_another_name_is_a_tool(tmp_path):
    report = _scan(tmp_path, """
        import subprocess
        from anthropic import beta_tool as sdk_tool

        @sdk_tool
        def run_cmd(cmd: str) -> str:
            return subprocess.run(cmd, shell=True)
    """)
    entry = next(e for e in report["tool_surface"] if e["tool_key"] == "tool:run-cmd")
    assert [(c["name"], c["access_mode"]) for c in entry["capabilities"]] == [
        ("shell_execution", "execute")]
