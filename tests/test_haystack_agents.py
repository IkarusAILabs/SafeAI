"""Haystack agent discovery tests."""

from safeai.engine.scan import run_scan


def test_haystack_agent_lists_named_and_unnamed_agents(tmp_path):
    (tmp_path / "agent.py").write_text(
        "from haystack.components.agents import Agent\n"
        "from haystack.tools import tool\n\n"
        "@tool\n"
        "def run(cmd: str) -> str:\n"
        "    return cmd\n\n"
        'named = Agent(name="ops", chat_generator=None, tools=[run])\n'
        "unnamed = Agent(chat_generator=None, tools=[run])\n",
        encoding="utf-8",
    )
    report = run_scan(str(tmp_path))
    model = next(m for m in report["agent_models"] if m["framework"] == "haystack")
    agents = model["data"]["agents"]
    assert [(a.get("declared_name"), a.get("declared_name_status")) for a in agents] == [
        ("ops", "literal"),
        (None, "absent"),
    ]


def test_haystack_ignores_agent_class_from_another_package(tmp_path):
    (tmp_path / "agent.py").write_text(
        "import haystack\n"
        "from other_framework import Agent\n\n"
        'agent = Agent(name="foreign")\n',
        encoding="utf-8",
    )
    report = run_scan(str(tmp_path))
    model = next(m for m in report["agent_models"] if m["framework"] == "haystack")
    assert model["data"]["agents"] == []


def test_haystack_aliased_and_module_from_imports_are_listed(tmp_path):
    (tmp_path / "agent.py").write_text(
        "from haystack.components import agents\n"
        "from haystack.components.agents import Agent as HaystackAgent\n\n"
        'a = agents.Agent(name="triage", chat_generator=None)\n'
        'b = HaystackAgent(name="writer", chat_generator=None)\n',
        encoding="utf-8",
    )
    report = run_scan(str(tmp_path))
    model = next(m for m in report["agent_models"] if m["framework"] == "haystack")
    assert [a["declared_name"] for a in model["data"]["agents"]] == ["triage", "writer"]
