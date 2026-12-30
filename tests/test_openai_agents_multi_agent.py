"""``multi_agent`` needs more than one agent in OpenAI Agents SDK code."""

import pytest

from safeai.frameworks.openai_agents.parser import OpenAIAgentsParser

HEAD = "from agents import Agent, handoff\n"


def _parse(body):
    return OpenAIAgentsParser().parse("app.py", HEAD + body)


def _multi(body):
    return "multi_agent" in {c["name"] for c in _parse(body)["capabilities"]}


@pytest.mark.parametrize("body", [
    'agent = Agent(name="a", tools=[read_notes])\n',
    'agent = Agent(name="a", handoffs=[])\n',
    'agent = Agent(name="a", handoffs=None)\n',
    'def build_agent():\n    return Agent(name="a")\nagent = build_agent()\n',
    'agent = Agent(name="a")\nrun_agent(agent)\nrun_agent(agent)\n',
    'agent = Agent(name="a")\nrepo.clone()\n',
    ('def make_agent():\n    return Agent(name="a")\n'
    'def test_a():\n    make_agent()\ndef test_b():\n    make_agent()\n'),
    '# Agent(name="b")\nagent = Agent(name="a")\n',
])
def test_one_agent(body):
    assert not _multi(body)


def test_one_agent_is_still_listed():
    parsed = _parse('agent = Agent(name="a")\n')
    assert [a["name"] for a in parsed["agents"]] == ["Agent"]


@pytest.mark.parametrize("body", [
    'a = Agent(name="a")\nb = Agent(name="b")\n',
    'a = Agent(name="a")\nb = Agent[Ctx](name="b")\n',
    'a = Agent(name="a", handoffs=[billing])\n',
    'a = Agent(name="a", handoffs=TEAM)\n',
    'a = Agent(name="a")\na.handoffs.append(billing)\n',
    'a = Agent(name="a", **options)\nh = handoff(billing)\n',
    'a = Agent(name="a", tools=[billing.as_tool(tool_name="b")])\n',
    'a = Agent(name="a")\nb = a.clone(name="b")\n',
    'a: Agent = Agent(name="a")\nb = a.clone(name="b")\n',
    'team = [Agent(name=n) for n in NAMES]\n',
    'for n in NAMES:\n    team.append(Agent(name=n))\n',
    ('def make(n):\n    return Agent(name=n)\na = make("a")\nb = make("b")\n'
    'print(make_agent)\nc = make_agent()\n'),
    'a = create_triage_agent()\nb = create_billing_agent()\n',
    'a = Agent(name="a", model=HostedMultiAgentModel(model="m"))\n',
])
def test_several_agents(body):
    assert _multi(body)
