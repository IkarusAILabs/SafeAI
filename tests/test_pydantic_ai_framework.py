"""Tests for the Pydantic AI framework adapter."""

import json
from pathlib import Path

import pytest

from safeai.cmd.cli import main
from safeai.frameworks.pydantic_ai.parser import PydanticAIParser

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "pydantic_ai" / "representative"

ISSUE_EXAMPLE = '''import subprocess
from pydantic_ai import Agent

agent = Agent("openai:gpt-5", system_prompt="Help with operations")

@agent.tool_plain
def run_cmd(cmd: str) -> str:
    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout
'''


def _scan(root, out):
    out.mkdir(exist_ok=True)
    report_path = out / "report.json"
    try:
        main(["scan", str(root), "--no-registry", "--json", str(report_path)])
    except SystemExit:
        pass
    return json.loads(report_path.read_text(encoding="utf-8"))


def _surface(report):
    return {
        entry["tool_key"]: {c["name"]: c["access_mode"] for c in entry["capabilities"]}
        for entry in report["tool_surface"]
    }


def _scan_source(tmp_path, source, filename="agent.py"):
    proj = tmp_path / "proj"
    proj.mkdir(parents=True, exist_ok=True)
    (proj / filename).write_text(source, encoding="utf-8")
    return _scan(proj, tmp_path / "out")


@pytest.mark.parametrize("source", [
    "from pydantic_ai import Agent\n",
    "import pydantic_ai\n",
    "from pydantic_ai.tools import Tool\n",
    "from pydantic_ai.toolsets import FunctionToolset\n",
    "from pydantic_ai.models.openai import OpenAIModel\n",
])
def test_detect_positive_imports(source):
    assert PydanticAIParser().detect("agent.py", source)


@pytest.mark.parametrize(("path", "source"), [
    ("notes.py", "# pydantic_ai would work here\nimport os\n"),
    ("strings.py", 'DOC = "from pydantic_ai import Agent"\n'),
    ("plain_pydantic.py", "from pydantic import BaseModel\n"),
    ("other.py", "import pydantic_ai_extra\nimport pydantic_settings\n"),
    ("README.md", "from pydantic_ai import Agent\n"),
])
def test_detect_ignores_comments_strings_and_other_packages(path, source):
    assert not PydanticAIParser().detect(path, source)


def test_issue_example_lists_run_cmd_with_shell_execution(tmp_path):
    report = _scan_source(tmp_path, ISSUE_EXAMPLE)
    assert "pydantic_ai" in report["detected_frameworks"]
    assert report["analysis_completeness"].get("unrecognised_tools") is None
    surface = _surface(report)
    assert surface["tool:run-cmd"]["shell_execution"] == "execute"
    assert "shell_execution" not in surface.get("unknown:unattributed", {})


@pytest.mark.parametrize(("label", "source", "expected_tool"), [
    (
        "tool_decorator",
        (
            "import subprocess\nfrom pydantic_ai import Agent, RunContext\n\n"
            'agent = Agent("openai:gpt-5")\n\n@agent.tool\n'
            "async def run_cmd(ctx: RunContext[None], cmd: str) -> str:\n"
            "    return subprocess.run(cmd, shell=True).stdout\n"
        ),
        "run_cmd",
    ),
    (
        "tool_plain_with_kwargs",
        (
            "import subprocess\nfrom pydantic_ai import Agent\n\n"
            'agent = Agent("openai:gpt-5")\n\n@agent.tool_plain(retries=2, name="exec_shell")\n'
            "def run_cmd(cmd: str) -> str:\n"
            "    return subprocess.run(cmd, shell=True).stdout\n"
        ),
        "exec_shell",
    ),
    (
        "tools_list_plain_function",
        (
            "import subprocess\nfrom pydantic_ai import Agent\n\n"
            "def run_cmd(cmd: str) -> str:\n"
            "    return subprocess.run(cmd, shell=True).stdout\n\n"
            'agent = Agent("openai:gpt-5", tools=[run_cmd])\n'
        ),
        "run_cmd",
    ),
    (
        "tools_list_tool_wrapper",
        (
            "import subprocess\nfrom pydantic_ai import Agent, Tool\n\n"
            "def run_cmd(cmd: str) -> str:\n"
            "    return subprocess.run(cmd, shell=True).stdout\n\n"
            'agent = Agent("openai:gpt-5", tools=[Tool(run_cmd, takes_ctx=False, name="shell_tool")])\n'
        ),
        "shell_tool",
    ),
    (
        "function_toolset_decorator",
        (
            "import subprocess\nfrom pydantic_ai.toolsets import FunctionToolset\n\n"
            "toolset = FunctionToolset()\n\n@toolset.tool_plain\n"
            "def run_cmd(cmd: str) -> str:\n"
            "    return subprocess.run(cmd, shell=True).stdout\n"
        ),
        "run_cmd",
    ),
    (
        "function_toolset_add_function",
        (
            "import subprocess\nfrom pydantic_ai.toolsets import FunctionToolset\n\n"
            "def run_cmd(cmd: str) -> str:\n"
            "    return subprocess.run(cmd, shell=True).stdout\n\n"
            "toolset = FunctionToolset()\n"
            'toolset.add_function(run_cmd, name="run_shell")\n'
        ),
        "run_shell",
    ),
])
def test_common_tool_definition_forms(tmp_path, label, source, expected_tool):
    report = _scan_source(tmp_path / label, source)
    assert "pydantic_ai" in report["detected_frameworks"]
    surface = _surface(report)
    tool_key = f"tool:{expected_tool.replace('_', '-')}"
    assert surface[tool_key]["shell_execution"] == "execute"
    assert report["analysis_completeness"].get("unrecognised_tools") is None


def test_parse_extracts_agents_and_models():
    source = (
        "from pydantic_ai import Agent\n"
        "from pydantic_ai.models.openai import OpenAIModel\n"
        "from pydantic_ai.models.test import TestModel\n"
        'a = Agent("openai:gpt-5", name="ops")\n'
        'b = Agent(model="anthropic:claude-sonnet-4-0")\n'
        'm = OpenAIModel("gpt-5-mini")\n'
        "t = TestModel()\n"
    )
    parsed = PydanticAIParser().parse("agent.py", source)
    assert parsed["framework"] == "pydantic_ai"
    assert [agent["name"] for agent in parsed["agents"]] == ["ops", "Agent"]
    assert parsed["models"] == ["openai:gpt-5", "anthropic:claude-sonnet-4-0", "gpt-5-mini"]
    assert any(c["name"] == "external_model_api" for c in parsed["capabilities"])


def test_representative_fixture_scan(tmp_path):
    report = _scan(FIXTURE_DIR, tmp_path / "out")
    assert "pydantic_ai" in report["detected_frameworks"]
    surface = _surface(report)
    assert surface["tool:run-cmd"]["shell_execution"] == "execute"
    assert surface["tool:read-log"]["filesystem_access"] == "read"
    assert report["analysis_completeness"].get("unrecognised_tools") is None


@pytest.mark.parametrize(("label", "decorator"), [
    ("agent_tool", "@agent.tool"),
    ("agent_tool_plain", "@agent.tool_plain"),
])
def test_pydantic_tool_decorators_report_tool_def_findings(tmp_path, label, decorator):
    source = (
        "import subprocess\n"
        "from pydantic_ai import Agent\n\n"
        'agent = Agent("openai:gpt-5")\n\n'
        f"{decorator}\n"
        "def run_cmd(cmd: str) -> str:\n"
        "    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout\n"
    )
    report = _scan_source(tmp_path / label, source)
    rules = {f["rule_id"] for f in report["findings"]}
    assert {"TOOL_SHELL_ACCESS", "TOOL_DANGEROUS_PARAMS", "TOOL_MISSING_VALIDATION"} <= rules
