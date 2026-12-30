"""LangGraph agent discovery tests."""

from safeai.engine.scan import run_scan


def test_langgraph_lists_named_and_unnamed_agents(tmp_path):
    (tmp_path / "agent.py").write_text(
        "from langgraph.prebuilt import create_react_agent\n\n"
        "def run(cmd: str) -> str:\n"
        "    return cmd\n\n"
        'named = create_react_agent("openai:gpt-4o", tools=[run], name="ops")\n'
        'unnamed = create_react_agent("openai:gpt-4o", tools=[run])\n',
        encoding="utf-8",
    )
    report = run_scan(str(tmp_path))
    model = next(m for m in report["agent_models"] if m["framework"] == "langgraph")
    agents = model["data"]["agents"]
    assert [(a.get("declared_name"), a.get("declared_name_status")) for a in agents] == [
        ("ops", "literal"),
        (None, "absent"),
    ]


def test_langgraph_ignores_agent_constructor_from_another_package(tmp_path):
    (tmp_path / "agent.py").write_text(
        "from langgraph.graph import StateGraph\n"
        "from other_framework import create_react_agent\n\n"
        'agent = create_react_agent("openai:gpt-4o", tools=[], name="foreign")\n',
        encoding="utf-8",
    )
    report = run_scan(str(tmp_path))
    model = next(m for m in report["agent_models"] if m["framework"] == "langgraph")
    assert model["data"]["agents"] == []


def test_langgraph_aliased_import_is_listed(tmp_path):
    (tmp_path / "agent.py").write_text(
        "from langgraph.prebuilt import create_react_agent as make_agent\n\n"
        'agent = make_agent("openai:gpt-4o", tools=[], name="planner")\n',
        encoding="utf-8",
    )
    report = run_scan(str(tmp_path))
    model = next(m for m in report["agent_models"] if m["framework"] == "langgraph")
    agents = model["data"]["agents"]
    assert len(agents) == 1
    assert agents[0]["declared_name"] == "planner"
    assert agents[0]["declared_name_status"] == "literal"


def test_langgraph_create_agent_and_module_from_import_are_listed(tmp_path):
    (tmp_path / "agent.py").write_text(
        "from langchain.agents import create_agent\n"
        "from langgraph import prebuilt\n\n"
        'a = prebuilt.create_react_agent("openai:gpt-4o", tools=[], name="router")\n'
        'b = prebuilt.create_agent("openai:gpt-4o", tools=[], name="worker")\n',
        encoding="utf-8",
    )
    report = run_scan(str(tmp_path))
    model = next(m for m in report["agent_models"] if m["framework"] == "langgraph")
    assert [a["declared_name"] for a in model["data"]["agents"]] == ["router", "worker"]
