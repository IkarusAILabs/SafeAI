"""Tests for the Strands Agents framework adapter."""

import os

import pytest

from safeai.engine.scan import run_scan
from safeai.frameworks.strands.parser import StrandsParser

FIXTURE = os.path.join(
    os.path.dirname(__file__), "fixtures", "strands", "representative"
)


@pytest.mark.parametrize("content", [
    "import strands",
    "from strands import Agent",
    "from strands import Agent, tool",
    "import strands as sa",
    "from strands import Agent as StrandsAgent",
])
def test_detect_strands_imports(content):
    parser = StrandsParser()
    assert parser.detect("agent.py", content)


@pytest.mark.parametrize("path,content", [
    ("agent.py", "# Using strands for agent development"),
    ("agent.py", 'message = "strands"'),
    ("agent.py", "import os"),
    ("agent.py", "import strands_example"),
    ("agent.py", "from other_framework import Agent"),
    ("README.md", "from strands import Agent"),
    ("agent.py", ""),
])
def test_ignore_unrelated_files(path, content):
    parser = StrandsParser()
    assert not parser.detect(path, content)


def test_extract_registered_tool():
    content = """
from strands import Agent, tool

@tool
def greet():
    return "Hello"

agent = Agent(tools=[greet])
"""
    result = StrandsParser().parse("agent.py", content)

    assert result["framework"] == "strands"
    assert result["tools"] == ["greet"]
    assert len(result["agents"]) == 1


def test_agent_without_tools():
    content = """
from strands import Agent

agent = Agent()
"""
    result = StrandsParser().parse("agent.py", content)

    assert len(result["agents"]) == 1
    assert result["tools"] == []


def test_multiple_registered_tools():
    content = """
from strands import Agent

agent = Agent(tools=[search, calculate])
"""
    result = StrandsParser().parse("agent.py", content)

    assert result["tools"] == ["search", "calculate"]


def test_duplicate_tool_references():
    content = """
from strands import Agent

agent = Agent(tools=[search, search])
"""
    result = StrandsParser().parse("agent.py", content)

    assert result["tools"] == ["search"]


def test_unrelated_agent_is_ignored():
    content = """
from strands import tool
from another_framework import Agent

agent = Agent(tools=[search])
"""
    result = StrandsParser().parse("agent.py", content)

    assert result["agents"] == []
    assert result["tools"] == []


def test_strands_tool_shell_execution_attribution():
    report = run_scan(FIXTURE)

    assert "strands" in report["detected_frameworks"]

    tools = [
        entry
        for entry in report["tool_surface"]
        if entry["tool"]["framework"] == "strands"
        and entry["tool"]["name"] == "run_cmd"
    ]

    assert len(tools) == 1

    assert any(
        capability["name"] == "shell_execution"
        and capability["access_mode"] == "execute"
        and capability["inferred"] is False
        for capability in tools[0]["capabilities"]
    )

    model = next(
        model
        for model in report["unified_models"]
        if "strands" in model.get("frameworks", [])
    )

    artifacts = model["artifacts"]

    assert any(
        agent["name"] == "Agent"
        for agent in artifacts["agents"]
    )

    assert any(
        tool["name"] == "run_cmd"
        for tool in artifacts["tools"]
    )



@pytest.mark.parametrize(
    ("import_statement", "agent_class"),
    [
        ("from strands.agent.agent import Agent", "Agent"),
        ("from strands.agent.agent import Agent as StrandsAgent", "StrandsAgent"),
    ],
)
def test_agent_defining_module(import_statement, agent_class):
    content = f"{import_statement}\nagent = {agent_class}(tools=[search])"

    result = StrandsParser().parse("agent.py", content)

    assert result["agents"] == ["Agent"]
    assert result["tools"] == ["search"]


@pytest.mark.parametrize("module", ["strands_tools", "strands.vended_tools"])
@pytest.mark.parametrize("tools_expression", ["[shell, file_write]", "TOOLS"])
def test_ready_made_tools(module, tools_expression):
    content = f"""
from strands import Agent
from {module} import shell, file_write

TOOLS = [shell, file_write]
agent = Agent(tools={tools_expression})
"""

    result = StrandsParser().parse("agent.py", content)

    assert result["tools"] == ["shell", "file_write"]


@pytest.mark.parametrize(
    ("imports", "decorator", "agent_class"),
    [
        ("from strands import Agent, tool", "tool", "Agent"),
        ("import strands", "strands.tool", "strands.Agent"),
    ],
)
def test_renamed_tool_attribution(
    tmp_path, imports, decorator, agent_class
):
    content = f"""
import subprocess

{imports}


@{decorator}(name="shell_it")
def run_cmd(cmd: str) -> str:
    return subprocess.run(
        cmd,
        shell=True,
        check=False,
        capture_output=True,
        text=True,
    ).stdout


agent = {agent_class}(tools=[run_cmd])
"""

    result = StrandsParser().parse("agent.py", content)

    assert result["tools"] == ["shell_it"]

    (tmp_path / "agent.py").write_text(content)
    report = run_scan(str(tmp_path))

    tools = [
        entry
        for entry in report["tool_surface"]
        if entry["tool"]["framework"] == "strands"
    ]

    assert [entry["tool"]["name"] for entry in tools] == ["shell_it"]

    assert any(
        capability["name"] == "shell_execution"
        and capability["access_mode"] == "execute"
        and capability["inferred"] is False
        for capability in tools[0]["capabilities"]
    )