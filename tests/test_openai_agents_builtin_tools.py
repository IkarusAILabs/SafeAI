"""Tests for OpenAI Agents SDK built-in tool classes (#649)."""

import textwrap

from safeai.cmd.cli import main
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


def test_builtin_tool_classes_report_access(tmp_path):
    report = _scan(tmp_path, """
        from agents import (
            Agent,
            CodeInterpreterTool,
            ComputerTool,
            FileSearchTool,
            HostedMCPTool,
            LocalShellTool,
            WebSearchTool,
        )

        agent = Agent(
            name="helper",
            tools=[
                LocalShellTool(executor=None),
                CodeInterpreterTool(tool_config={}),
                ComputerTool(computer=None),
                WebSearchTool(),
                FileSearchTool(vector_store_ids=["vs_1"]),
                HostedMCPTool(tool_config={}),
            ],
        )
    """)
    assert _attributed(report) == {
        "tool:localshelltool": {"shell_execution": "execute"},
        "tool:codeinterpretertool": {"code_exec": "execute"},
        "tool:computertool": {"browser": "execute"},
        "tool:websearchtool": {"external_apis": "read"},
        "tool:filesearchtool": {"rag": "read"},
        "tool:hostedmcptool": {"mcp_integration": "execute"},
    }


def test_aliased_local_shell_tool_is_recognized(tmp_path):
    report = _scan(tmp_path, """
        from agents import Agent, LocalShellTool as Shell

        agent = Agent(name="helper", tools=[Shell(executor=None)])
    """)
    assert _attributed(report) == {"tool:localshelltool": {"shell_execution": "execute"}}


def test_local_class_with_same_name_is_ignored(tmp_path):
    report = _scan(tmp_path, """
        from agents import Agent

        class ComputerTool:
            pass

        agent = Agent(name="helper", tools=[ComputerTool()])
    """)
    assert "tool:computertool" not in _attributed(report)


def test_shell_and_apply_patch_tool_classes_report_access(tmp_path):
    report = _scan(tmp_path, """
        from agents import Agent, ApplyPatchTool, ShellTool

        def run(command):
            return command

        def editor(operation):
            return operation

        agent = Agent(
            name="helper",
            tools=[ShellTool(executor=run), ApplyPatchTool(editor=editor)],
        )
    """)
    assert _attributed(report) == {
        "tool:shelltool": {"shell_execution": "execute"},
        "tool:applypatchtool": {"filesystem_access": "write"},
    }


def test_aliased_shell_and_apply_patch_tools_are_recognized(tmp_path):
    report = _scan(tmp_path, """
        from agents import Agent, ApplyPatchTool as Patch, ShellTool as Shell

        agent = Agent(name="helper", tools=[Shell(executor=None), Patch(editor=None)])
    """)
    assert _attributed(report) == {
        "tool:shelltool": {"shell_execution": "execute"},
        "tool:applypatchtool": {"filesystem_access": "write"},
    }


def test_local_shell_tool_class_is_ignored(tmp_path):
    report = _scan(tmp_path, """
        from agents import Agent

        class ShellTool:
            pass

        agent = Agent(name="helper", tools=[ShellTool()])
    """)
    assert "tool:shelltool" not in _attributed(report)


def test_adding_local_shell_tool_triggers_escalation_gate(tmp_path):
    import json

    project = tmp_path / "proj"
    project.mkdir()
    agent = project / "agent.py"
    baseline = tmp_path / "baseline.json"

    agent.write_text(textwrap.dedent("""
        from agents import Agent

        agent = Agent(name="helper", tools=[])
    """), encoding="utf-8")
    before = run_scan(str(project))
    baseline.write_text(json.dumps(before), encoding="utf-8")

    agent.write_text(textwrap.dedent("""
        from agents import Agent, LocalShellTool

        agent = Agent(name="helper", tools=[LocalShellTool(executor=None)])
    """), encoding="utf-8")
    assert main([
        "scan", str(project), "--no-registry",
        "--baseline", str(baseline),
        "--fail-on-escalation", "medium",
    ]) == 1


def test_own_agents_package_is_not_the_sdk(tmp_path):
    package = tmp_path / "agents"
    package.mkdir()
    (package / "__init__.py").write_text("class LocalShellTool:\n    pass\n", encoding="utf-8")
    report = _scan(tmp_path, """
        from agents import LocalShellTool

        tools = [LocalShellTool()]
    """, name="main.py")
    assert _attributed(report) == {}
