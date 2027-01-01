"""Tests for tools defined inside functions and methods (#664)."""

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


def test_openai_agents_nested_function_tool(tmp_path):
    report = _scan(tmp_path, """
        import subprocess
        from agents import Agent, function_tool

        def build():
            @function_tool
            def run_cmd(cmd: str) -> str:
                \"\"\"Run a command.\"\"\"
                return subprocess.run(cmd, shell=True)

            return Agent(name="helper", tools=[run_cmd])
    """)
    assert _attributed(report) == {"tool:run-cmd": {"shell_execution": "execute"}}


def test_langchain_nested_tool(tmp_path):
    report = _scan(tmp_path, """
        import subprocess
        from langchain.agents import create_agent
        from langchain_core.tools import tool

        def build():
            @tool
            def run_cmd(cmd: str) -> str:
                \"\"\"Run a command.\"\"\"
                return subprocess.run(cmd, shell=True)

            return create_agent("openai:gpt-5", tools=[run_cmd])
    """)
    assert _attributed(report) == {"tool:run-cmd": {"shell_execution": "execute"}}


def test_fastmcp_nested_tool(tmp_path):
    report = _scan(tmp_path, """
        import subprocess
        from mcp.server.fastmcp import FastMCP

        def build_server():
            mcp = FastMCP("demo")

            @mcp.tool()
            def run_cmd(cmd: str) -> str:
                return subprocess.run(cmd, shell=True)

            return mcp
    """)
    assert _attributed(report) == {"tool:run-cmd": {"shell_execution": "execute"}}


def test_pydantic_ai_nested_tool(tmp_path):
    report = _scan(tmp_path, """
        import subprocess
        from pydantic_ai import Agent

        def build():
            agent = Agent("openai:gpt-5")

            @agent.tool_plain
            def run_cmd(cmd: str) -> str:
                return subprocess.run(cmd, shell=True)

            return agent
    """)
    assert _attributed(report) == {"tool:run-cmd": {"shell_execution": "execute"}}


def test_nested_tool_inside_method(tmp_path):
    report = _scan(tmp_path, """
        import subprocess
        from agents import Agent, function_tool

        class Factory:
            def build(self):
                @function_tool
                def run_cmd(cmd: str) -> str:
                    return subprocess.run(cmd, shell=True)

                return Agent(name="helper", tools=[run_cmd])
    """)
    assert _attributed(report) == {"tool:run-cmd": {"shell_execution": "execute"}}


def test_plain_inner_helper_is_not_listed_and_outer_calls_not_linked(tmp_path):
    report = _scan(tmp_path, """
        import os
        import subprocess
        from agents import Agent, function_tool

        def build():
            def helper():
                return os.listdir(".")

            @function_tool
            def run_cmd(cmd: str) -> str:
                return subprocess.run(cmd, shell=True)

            open("config.txt", "r").read()
            helper()
            return Agent(name="helper", tools=[run_cmd])
    """)
    attributed = _attributed(report)
    assert attributed == {"tool:run-cmd": {"shell_execution": "execute"}}
    assert "tool:helper" not in attributed
    unattributed = {
        c["name"]
        for e in report["tool_surface"]
        if e["tool_key"] == "unknown:unattributed"
        for c in e["capabilities"]
    }
    assert "filesystem_access" in unattributed


def test_duplicate_nested_tool_names_both_preserved(tmp_path):
    report = _scan(tmp_path, """
        import subprocess
        from agents import Agent, function_tool

        def build_a():
            @function_tool
            def run_cmd(cmd: str) -> str:
                return subprocess.run(cmd, shell=True)

            return Agent(name="a", tools=[run_cmd])

        def build_b():
            @function_tool
            def run_cmd(path: str) -> str:
                return open(path, "r").read()

            return Agent(name="b", tools=[run_cmd])
    """)
    attributed = _attributed(report)
    assert attributed == {
        "tool:build-a-run-cmd": {"shell_execution": "execute"},
        "tool:build-b-run-cmd": {"filesystem_access": "read"},
    }
