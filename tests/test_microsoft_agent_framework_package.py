"""The Microsoft Agent Framework is imported as ``agent_framework``."""

import pytest

from safeai.analysis.agent_names import possible_agents
from safeai.engine.orchestrator import run_scan

FRAMEWORK = "microsoft_agent_framework"


def _scan(tmp_path, code):
    (tmp_path / "app.py").write_text(code, encoding="utf-8")
    return run_scan(str(tmp_path))


def _artifacts(report, kind):
    return [a for m in report["agent_models"] if m["framework"] == FRAMEWORK
            for a in m["data"][kind]]


def test_an_agent_and_its_tools_are_found(tmp_path):
    report = _scan(tmp_path, '''
import subprocess
from agent_framework import Agent, Message, tool
from agent_framework.openai import OpenAIChatClient


@tool(approval_mode="never_require")
def run_cmd(cmd: str) -> str:
    """Run a command."""
    return subprocess.run(cmd, shell=True).stdout


def read_notes(path: str) -> str:
    """Read the notes."""
    with open(path) as handle:
        return handle.read()


agent = Agent(client=OpenAIChatClient(), name="researcher", tools=[run_cmd, read_notes])
agent.run([Message("user", ["hi"])])
''')
    assert report["detected_frameworks"] == [FRAMEWORK]
    assert [(a["name"], a["declared_name"]) for a in _artifacts(report, "agents")] == [
        ("Agent", "researcher")]
    tools = {t["tool_key"]: [(c["name"], c["access_mode"]) for c in t["capabilities"]]
             for t in report["tool_surface"]}
    assert tools["tool:run-cmd"] == [("shell_execution", "execute")]
    assert tools["tool:read-notes"] == [("filesystem_access", "read")]


@pytest.mark.parametrize(("code", "names"), [
    ("from agent_framework import Agent\na = Agent(client=None)\n", [None]),
    ("import agent_framework as af\na = af.Agent(client=None, name='n')\n", ["n"]),
    ("from agent_framework import ChatAgent\na = ChatAgent(chat_client=None, name='n')\n", ["n"]),
    (("from agent_framework.openai import OpenAIChatClient\n"
     "client = OpenAIChatClient()\na = client.as_agent(name='n')\n"), ["n"]),
    # Every name of the package contains "agent"; most are not agents.
    (("from agent_framework import AgentExecutorResponse, Message\n"
     "m = Message('user', ['agent'])\nr = AgentExecutorResponse()\n"), []),
])
def test_only_agents_are_reported_as_agents(tmp_path, code, names):
    report = _scan(tmp_path, code)
    assert report["detected_frameworks"] == [FRAMEWORK]
    assert [a["declared_name"] for a in _artifacts(report, "agents")] == names


def test_a_helper_or_own_class_is_a_possible_agent(tmp_path):
    report = _scan(tmp_path, """
from agent_framework import Agent, BaseAgent


class NotesAgent(BaseAgent):
    pass


def build_agent():
    return Agent(client=None, name="built")


first = build_agent()
second = NotesAgent()
""")
    names = [a["name"] for a in _artifacts(report, "agents") if a.get("declared_name_status")]
    assert names == ["Agent"]
    possible = possible_agents(report["agent_models"])
    assert sorted(p["name"] for p in possible["examples"]) == ["NotesAgent", "build_agent"]


def test_workflow_builders_are_workflows_and_other_calls_are_not(tmp_path):
    report = _scan(tmp_path, '''
import subprocess
from agent_framework import WorkflowBuilder
from agent_framework.orchestrations import SequentialBuilder
flow = WorkflowBuilder(start_executor=first).build()
steps = SequentialBuilder(participants=[first, second]).build()
subprocess.run(["ls"])
''')
    assert [w["name"] for w in _artifacts(report, "workflows")] == [
        "WorkflowBuilder", "SequentialBuilder"]


def test_a_projects_own_module_of_that_name_is_not_the_framework(tmp_path):
    package = tmp_path / "agent_framework"
    package.mkdir()
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "core.py").write_text("class Agent:\n    pass\n", encoding="utf-8")
    report = _scan(tmp_path, "from agent_framework.core import Agent\na = Agent()\n")
    assert FRAMEWORK not in report["detected_frameworks"]


@pytest.mark.parametrize("code", [
    "# from agent_framework import Agent\n",
    "text = 'from agent_framework import Agent'\n",
    "from agent_framework_helpers import Agent\na = Agent()\n",
    "from app.agent_framework import Agent\na = Agent()\n",
])
def test_the_name_alone_is_not_the_framework(tmp_path, code):
    assert FRAMEWORK not in _scan(tmp_path, code)["detected_frameworks"]
