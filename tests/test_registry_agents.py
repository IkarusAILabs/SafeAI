"""Which listed agents get a registry entry, and which are only possible."""

import json
import os

import pytest

from safeai.analysis.agent_names import possible_agents
from safeai.cmd.cli import main
from safeai.frameworks.crewai.parser import CrewAIParser
from safeai.frameworks.openai_agents.parser import OpenAIAgentsParser
from safeai.frameworks.pydantic_ai.parser import PydanticAIParser

FACTORY = '''from agents import Agent


def build_agent():
    return Agent(name="Helper")


def get_user_agent():
    return "browser/1.0"


helper = build_agent()
header = get_user_agent()
'''


def _scan(tmp_path, files, capsys=None):
    root = tmp_path / "p"
    root.mkdir()
    for name, text in files.items():
        (root / name).write_text(text, encoding="utf-8")
    out = tmp_path / "r.json"
    main(["scan", str(root), "--no-registry", "--sarif", str(tmp_path / "r.sarif"),
          "--json", str(out), "--html", str(tmp_path / "r.html")])
    return json.loads(out.read_text(encoding="utf-8"))


def _entries(report):
    return sorted((a["agent_type"], a["name"], os.path.basename(a["source_locations"][0]["path"]))
                  for a in report["kya_agents"])


def test_only_definitions_become_entries(tmp_path, capsys):
    report = _scan(tmp_path, {"a.py": FACTORY})
    assert _entries(report) == [("agent", "Helper", "a.py")]
    assert report["possible_agents"] == {"count": 2, "examples": [
        {"file": "a.py", "line": 12, "name": "build_agent"},
        {"file": "a.py", "line": 13, "name": "get_user_agent"}]}
    # The raw scan result still lists all three calls.
    names = [a["name"] for m in report["agent_models"] for a in m["data"]["agents"]]
    assert sorted(names) == ["Agent", "build_agent", "get_user_agent"]
    assert ("Possible agents, not confirmed: 2 (for example build_agent in a.py:12)"
            in capsys.readouterr().out)
    assert "Possible agents, not confirmed: 2." in (tmp_path / "r.html").read_text(encoding="utf-8")


def test_a_file_without_a_definition_keeps_an_entry_of_unknown_type(tmp_path):
    report = _scan(tmp_path, {
        "a.py": "from agents import Runner\nfrom shop import order_agent\n\nagent = order_agent()\n"})
    assert _entries(report) == [("unknown", "openai_agents-unknown", "a.py")]
    assert report["possible_agents"]["count"] == 1


def test_no_line_when_there_are_no_possible_agents(tmp_path, capsys):
    report = _scan(tmp_path, {"a.py": 'from agents import Agent\n\na = Agent(name="A")\n'})
    assert report["possible_agents"] == {"count": 0, "examples": []}
    assert "Possible agents" not in capsys.readouterr().out


@pytest.mark.parametrize("parser, imports, call, name", [
    (OpenAIAgentsParser, "from agents import Agent", 'Agent[Context](name="Helper")', "Helper"),
    (OpenAIAgentsParser, "import agents", 'agents.Agent[Context](name="Helper")', "Helper"),
    (PydanticAIParser, "from pydantic_ai import Agent", 'Agent[Deps, str]("m", name="Helper")',
     "Helper"),
])
def test_an_agent_with_a_type_in_brackets_is_a_definition(parser, imports, call, name):
    agents = parser().parse("a.py", f"{imports}\n\na = {call}\n")["agents"]
    assert [a["declared_name"] for a in agents] == [name]


def test_other_subscripts_are_not_read_as_calls():
    from safeai.analysis.semantic import build_semantic_document

    doc = build_semantic_document("a.py", "handlers[0](1)\nBox[int](2)\nmake_agents[0]()\n")
    assert doc.calls == []


@pytest.mark.parametrize("tail, names", [
    ("", ["Worker"]),
    ('\nt = Task(description="d", agent=a)\n', ["Worker"]),
])
def test_a_crewai_agent_is_listed_once(tail, names):
    code = 'from crewai import Agent, Task\n\na = Agent(role="Worker")\n' + tail
    agents = CrewAIParser().parse("a.py", code)["agents"]
    assert [a.get("declared_name") for a in agents] == names


def test_a_call_that_another_parser_lists_as_an_agent_is_not_only_possible():
    call = {"name": "Agent", "line": 3}
    defined = {**call, "declared_name": "A", "declared_name_status": "literal"}
    crew = {"file": "a.py", "framework": "crewai", "data": {"agents": [call]}}
    assert possible_agents([crew])["count"] == 1
    assert possible_agents([crew, crew])["count"] == 1
    assert possible_agents([crew, {"file": "a.py", "framework": "openai_agents",
                                   "data": {"agents": [defined]}}])["count"] == 0
    # Google ADK lists names only, so the class call cannot be matched by line.
    adk = {"file": "a.py", "framework": "google_adk", "data": {"agents": ["root"]}}
    assert possible_agents([crew, adk])["count"] == 0
    made = {"file": "a.py", "framework": "crewai", "data": {"agents": [{"name": "make_agent", "line": 9}]}}
    assert possible_agents([made, adk])["count"] == 1
