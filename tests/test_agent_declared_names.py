"""Agent records carry the name the code gives, next to the existing label."""

import pytest

from safeai.engine.scan import run_scan
from safeai.frameworks.autogen.parser import AutoGenParser
from safeai.frameworks.crewai.parser import CrewAIParser
from safeai.frameworks.langchain.parser import LangChainParser
from safeai.frameworks.microsoft_agent.parser import MicrosoftAgentFrameworkParser
from safeai.frameworks.openai_agents.parser import OpenAIAgentsParser
from safeai.frameworks.pydantic_ai.parser import PydanticAIParser

OPENAI = "from agents import Agent\n"
CREW = "from crewai import Agent\n"


def _names(parser, code):
    return [(a["name"], a.get("declared_name"), a.get("declared_name_status"))
            for a in parser().parse("app.py", code)["agents"]]


@pytest.mark.parametrize(("parser", "code", "expected"), [
    (OpenAIAgentsParser, OPENAI + 'a = Agent(name="triage")\n', ("Agent", "triage", "literal")),
    (OpenAIAgentsParser, OPENAI + 'a = Agent("triage")\n', ("Agent", "triage", "literal")),
    (OpenAIAgentsParser, OPENAI + "a = Agent(name=NAME)\n", ("Agent", None, "unresolved")),
    (OpenAIAgentsParser, OPENAI + 'a = Agent(name=f"{x}-bot")\n', ("Agent", None, "unresolved")),
    (OpenAIAgentsParser, OPENAI + "a = Agent(**options)\n", ("Agent", None, "unresolved")),
    (OpenAIAgentsParser, OPENAI + 'a = Agent(instructions="x")\n', ("Agent", None, "absent")),
    (OpenAIAgentsParser, OPENAI + 'a = Agent(name=" ")\n', ("Agent", None, "absent")),
    (CrewAIParser, CREW + 'a = Agent(role="Worker")\nTask()\n', ("Agent", "Worker", "literal")),
    (CrewAIParser, CREW + 'a = Agent(config=CONFIG["worker"])\nTask()\n',
     ("Agent", None, "unresolved")),
    (LangChainParser, ("from langchain.agents import initialize_agent\n"
     "agent = initialize_agent(tools=[])\n"), ("initialize_agent", None, "absent")),
    (LangChainParser, ("from langchain.agents import create_agent\n"
     'a = create_agent(model, name="triage")\n'), ("create_agent", "triage", "literal")),
    (AutoGenParser, ("from autogen_agentchat.agents import AssistantAgent\n"
     'a = AssistantAgent("triage")\n'), ("triage", "triage", "literal")),
    (AutoGenParser, ("from autogen_agentchat.agents import AssistantAgent\n"
     "a = AssistantAgent(NAME)\n"), ("AssistantAgent", None, "unresolved")),
    (PydanticAIParser, ("from pydantic_ai import Agent\n"
     'a = Agent("openai:gpt-5", name="triage")\n'), ("triage", "triage", "literal")),
    # The first positional argument is the model, not a name.
    (PydanticAIParser, ("from pydantic_ai import Agent\n"
     'a = Agent("openai:gpt-5")\n'), ("Agent", None, "absent")),
    (MicrosoftAgentFrameworkParser, ("from agent_framework import ChatAgent\n"
     'a = ChatAgent(chat_client=c, name="triage")\n'), ("ChatAgent", "triage", "literal")),
    (CrewAIParser, CREW + 'a = Agent(from_repository="worker")\nTask()\n',
     ("Agent", None, "unresolved")),
])
def test_declared_name(parser, code, expected):
    assert _names(parser, code) == [expected]


def test_a_call_that_creates_no_agent_gets_no_name():
    names = _names(OpenAIAgentsParser, OPENAI + 'a = Agent(name="a")\nrun_agent(name="job")\n')
    assert names == [("Agent", "a", "literal"), ("run_agent", None, None)]


def test_a_helper_of_the_project_is_not_a_definition():
    code = OPENAI + "def create_order_agent():\n    return Agent(name=NAME)\ncreate_order_agent()\n"
    assert sorted(_names(OpenAIAgentsParser, code), key=str) == [
        ("Agent", None, "unresolved"), ("create_order_agent", None, None)]


def test_another_frameworks_agent_gets_no_status():
    code = CREW + 'from langchain.tools import tool\na = Agent(role="Worker")\n'
    assert _names(LangChainParser, code) == [("Agent", None, None)]


def test_a_method_can_create_an_agent():
    code = ("from agent_framework.openai import OpenAIChatClient\n"
            'a = client.create_agent(name="triage")\n')
    assert ("client.create_agent", "triage", "literal") in _names(
        MicrosoftAgentFrameworkParser, code)


def test_agent_ids_and_labels_do_not_change(tmp_path):
    (tmp_path / "crew.py").write_text(
        "from crewai import Agent, Task\n"
        'a = Agent(role="Worker", goal="g")\nb = Agent(role="Manager", goal="g")\nt = Task()\n',
        encoding="utf-8")
    report = run_scan(str(tmp_path))
    agents = [a for m in report["agent_models"] for a in m["data"]["agents"]]
    assert [a["name"] for a in agents] == ["Agent", "Agent"]
    assert [a["declared_name"] for a in agents] == ["Worker", "Manager"]
    merged = [a for m in report["unified_models"] for a in m["artifacts"]["agents"]]
    assert [a["name"] for a in merged] == ["Agent"]
    # One merged entry stands for both agents, so it must not take one's name.
    assert "declared_name" not in merged[0]
