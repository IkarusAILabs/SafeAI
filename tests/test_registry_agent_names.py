"""One registry entry per named agent: names, IDs, own tools and earlier IDs."""

import json
import sqlite3

import pytest

from safeai.analysis.agent_tools import attach_own_tools, call_tools
from safeai.cmd.cli import main
from safeai.frameworks.autogen.parser import AutoGenParser
from safeai.frameworks.crewai.parser import CrewAIParser
from safeai.frameworks.langchain.parser import LangChainParser
from safeai.frameworks.openai_agents.parser import OpenAIAgentsParser
from safeai.kya.agent_identity import attach_identities
from safeai.kya.enrich import build_agent_records, tools_note
from safeai.kya.governance import attach_governance
from safeai.kya.identity import derive_agent_id
from safeai.kya.registry import (
    connect,
    get_agent_metadata,
    init_registry,
    persist_scan,
    set_agent_metadata,
)

CREW = '''import subprocess
from crewai import Agent
from crewai.tools import tool


@tool
def run_cmd(cmd: str) -> str:
    """Run a command."""
    return subprocess.run(cmd, shell=True)


worker = Agent(role="Worker", goal="g", backstory="b", tools=[run_cmd])
manager = Agent(role="Manager", goal="g", backstory="b", tools=[])
'''
WORKER, MANAGER = CREW.splitlines(keepends=True)[-2:]
HEAD = CREW[:CREW.index(WORKER)]


def _run(tmp_path, *extra, out="r"):
    path = tmp_path / f"{out}.json"
    main(["scan", str(tmp_path / "p"), "--sarif", str(tmp_path / "r.sarif"),
          "--json", str(path), *(extra or ["--no-registry"])])
    return json.loads(path.read_text(encoding="utf-8"))


def _scan(tmp_path, files, *extra, out="r"):
    root = tmp_path / "p"
    root.mkdir(exist_ok=True)
    for name, text in files.items():
        (root / name).write_text(text, encoding="utf-8")
    return _run(tmp_path, *extra, out=out)


def _agents(report):
    return {a["name"]: a for a in report["kya_agents"] if a["agent_type"] == "agent"}


def test_each_named_agent_is_an_entry_with_its_own_tools(tmp_path):
    agents = _agents(_scan(tmp_path, {"crew.py": CREW}))
    assert sorted(agents) == ["Manager", "Worker"]
    worker, manager = agents["Worker"], agents["Manager"]
    assert (worker["tools"], worker["tools_status"]) == (["run_cmd"], "known")
    assert [c["name"] for c in worker["capabilities"]] == ["shell_execution"]
    assert (manager["tools"], manager["tools_status"], manager["capabilities"]) == ([], "known", [])
    assert [c["name"] for c in manager["file_capabilities"]] == ["shell_execution"]
    assert "file_tools" not in manager
    assert worker["source_locations"] == [{"path": "crew.py", "line_start": 12, "line_end": 12}]
    assert worker["previous_agent_ids"] == manager["previous_agent_ids"]


def _ids(tmp_path, text):
    return {n: a["agent_id"] for n, a in _agents(_scan(tmp_path, {"crew.py": text})).items()}


def test_an_id_changes_only_when_the_name_does(tmp_path):
    before = _ids(tmp_path, CREW)
    added = _ids(tmp_path, HEAD + WORKER.replace("Worker", "First") + WORKER + MANAGER)
    assert {n: added[n] for n in before} == before
    assert _ids(tmp_path, HEAD + MANAGER + WORKER) == before
    assert _ids(tmp_path, HEAD + WORKER) == {"Worker": before["Worker"]}
    assert _ids(tmp_path, HEAD + WORKER.replace("worker =", "renamed =") + MANAGER) == before
    assert _ids(tmp_path, CREW.replace('"Worker"', '"  Worker\\n"')) == before
    reworded = _ids(tmp_path, CREW.replace("Worker", "Senior Worker"))
    assert reworded["Manager"] == before["Manager"]
    assert reworded["Senior Worker"] != before["Worker"]


def test_the_same_name_twice_is_one_entry_with_both_lines(tmp_path):
    agents = _agents(_scan(tmp_path, {"crew.py": HEAD + WORKER + WORKER.replace("[run_cmd]", "[]")}))
    (worker,) = agents.values()
    assert worker["definitions"] == 2 and worker["tools"] == ["run_cmd"]
    assert [loc["line_start"] for loc in worker["source_locations"]] == [12, 13]


def test_unnamed_agents_share_an_entry_and_keep_their_id(tmp_path):
    report = _scan(tmp_path, {"a.py": '''from agents import Agent

one = Agent(name="Named")
two = Agent(instructions="x")
three = Agent(name=load_name())
'''})
    agents = _agents(report)
    assert sorted(agents) == ["Agent", "Named"]
    assert agents["Agent"]["definitions"] == 2
    assert "previous_agent_ids" not in agents["Agent"]
    assert agents["Named"]["previous_agent_ids"] == [agents["Agent"]["agent_id"]]


def test_a_secret_in_a_name_is_not_in_the_id(tmp_path):
    secret = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    text = json.dumps(_scan(tmp_path, {"a.py": f'from agents import Agent\n\na = Agent(name="{secret}")\n'}))
    assert secret not in text and secret.lower() not in text


OPENAI = "from agents import Agent, function_tool\n\n\n@function_tool\ndef look(x: str) -> str:\n    return x\n\n\n"


@pytest.mark.parametrize("definition, tools, status", [
    ('Agent(name="A", tools=[look])', ["look"], "known"),
    ('Agent(name="A", tools=[])', [], "known"),
    ('Agent(name="A")', [], "known"),
    ('Agent(name="A", tools=[SearchTool()])', ["SearchTool"], "known"),
    ('Agent(name="A", tools=[look, make_tool()])', ["look"], "partial"),
    ('Agent(name="A", tools=[look, *more])', ["look"], "partial"),
    ('Agent(name="A", tools=[look], mcp_servers=[server])', ["look"], "partial"),
    ('Agent(name="A", tools=load_tools())', [], "unknown"),
    ('Agent(name="A", tools=[look] + more)', [], "unknown"),
    ('Agent(name="A", mcp_servers=[server])', [], "unknown"),
    ('Agent(name="A", **options)', [], "unknown"),
    ('Agent(name="A", tools=[look])\na.tools.append(more)', ["look"], "partial"),
    ('Agent(name="A")\na.tools = [look]', [], "unknown"),
    ('Agent(name="A")\nb = a.clone(tools=[look])', [], "unknown"),
])
def test_what_a_definition_says_about_tools(definition, tools, status):
    text = f"{OPENAI}a = {definition}\n"
    parsed = attach_own_tools(OpenAIAgentsParser().parse("a.py", text), text)
    record = parsed["agents"][0]
    assert (record["own_tools"], record["own_tools_status"]) == (tools, status)


def test_a_class_with_possible_built_in_tools_is_not_complete():
    assert call_tools({"kwargs": {"tools": []}}, "Agent")["own_tools_status"] == "known"
    assert call_tools({"kwargs": {"tools": []}}, "SandboxAgent")["own_tools_status"] == "unknown"


def test_a_tool_of_the_same_name_in_another_file_does_not_count(tmp_path):
    other = CREW.replace("import subprocess\n", "").replace(
        "return subprocess.run(cmd, shell=True)", 'return open(cmd, "w").write("x")')
    report = _scan(tmp_path, {"crew.py": CREW, "other.py": other.replace("Worker", "Clerk")})
    agents = _agents(report)
    assert [c["name"] for c in agents["Worker"]["capabilities"]] == ["shell_execution"]
    assert "shell_execution" not in [c["name"] for c in agents["Clerk"]["capabilities"]]


def test_a_tool_has_the_name_it_is_registered_under():
    text = OPENAI.replace("@function_tool", '@function_tool(name="lookup")') + "a = Agent(name='A', tools=[look])\n"
    parsed = attach_own_tools(OpenAIAgentsParser().parse("a.py", text), text)
    assert parsed["agents"][0]["own_tools"] == ["lookup"]


def test_tools_given_by_position():
    text = "from langchain.agents import create_react_agent\n\na = create_react_agent(llm, [search], prompt)\n"
    parsed = attach_own_tools(LangChainParser().parse("a.py", text), text)
    assert parsed["agents"][0]["own_tools"] == ["search"]


@pytest.mark.parametrize("arguments, tools, status", [
    ('"A", client, [look]', ["look"], "known"),
    ('"A", client, load()', [], "unknown"),
    ('"A", client', [], "known"),
    ('"A", client, workbench=bench', [], "unknown"),
])
def test_autogen_tools(arguments, tools, status):
    text = f"from autogen_agentchat.agents import AssistantAgent\n\na = AssistantAgent({arguments})\n"
    parsed = attach_own_tools(AutoGenParser().parse("a.py", text), text)
    record = parsed["agents"][0]
    assert (record["own_tools"], record["own_tools_status"]) == (tools, status)


@pytest.mark.parametrize("value, status", [("True", "unknown"), ("False", "known")])
def test_crewai_delegation_adds_tools(value, status):
    text = HEAD + MANAGER.replace("tools=[]", f"tools=[], allow_delegation={value}")
    parsed = attach_own_tools(CrewAIParser().parse("a.py", text), text)
    assert parsed["agents"][0]["own_tools_status"] == status


def test_a_task_with_tools_leaves_the_agent_open():
    text = HEAD + MANAGER + "t = Task(description='d', agent=manager, tools=[run_cmd])\n"
    parsed = attach_own_tools(CrewAIParser().parse("a.py", text), text)
    record = next(a for a in parsed["agents"] if a.get("declared_name") == "Manager")
    assert record["own_tools_status"] == "unknown"


def test_unknown_tools_are_said_to_be_unknown(tmp_path):
    report = _scan(tmp_path, {"crew.py": CREW.replace("tools=[]", "tools=load()")})
    manager = _agents(report)["Manager"]
    assert manager["tools"] == [] and manager["tools_status"] == "unknown"
    assert "run_cmd" in manager["file_tools"]
    assert "not known" in tools_note(manager) and "run_cmd" in tools_note(manager)
    assert tools_note(_agents(report)["Worker"]) == ""


def test_other_records_are_unchanged():
    report = {"unified_models": [{"file": "a.py", "frameworks": ["x"], "data": {}, "artifacts": {
        "agents": ["Plain"], "tools": ["t"]}}],
        "agent_models": [{"file": "a.py", "framework": "x", "data": {"agents": ["Plain"]}}]}
    for record in build_agent_records(report, "p"):
        assert "tools_status" not in record and "previous_agent_ids" not in record


# Upgrading a registry written when IDs came from the constructor.

def _old_id(report, path="crew.py", framework="crewai"):
    return derive_agent_id(report["project"]["project_id"], framework, "Agent", path, "agent")


def _manifest(tmp_path, files, old=None):
    """A manifest of ``files``; ``old`` folds its agents into one ``Agent`` entry."""
    root = tmp_path / "p"
    root.mkdir(exist_ok=True)
    for name, text in files.items():
        (root / name).write_text(text, encoding="utf-8")
    path = tmp_path / "m.json"
    _run(tmp_path, "--no-registry", "--manifest", str(path))
    manifest = json.loads(path.read_text(encoding="utf-8"))
    if old:
        first = next(a for a in manifest["agents"] if a["agent_type"] == "agent")
        first.update(agent_id=old, name="Agent")
        first.pop("previous_agent_ids", None)
        manifest["agents"] = [first]
    return manifest


def _upgrade(tmp_path, before, after):
    current = _manifest(tmp_path, before)
    previous = next(a["previous_agent_ids"][0] for a in current["agents"]
                    if a.get("previous_agent_ids"))
    conn, _ = init_registry(str(tmp_path / "r.db"))
    persist_scan(conn, _manifest(tmp_path, before, old=previous))
    set_agent_metadata(conn, previous, owner="team", purpose="demo")
    conn.commit()
    manifest = _manifest(tmp_path, after)
    stats = persist_scan(conn, manifest)
    owners = {a["name"]: (get_agent_metadata(conn, a["agent_id"]) or {}).get("owner")
              for a in manifest["agents"] if a["agent_type"] == "agent"}
    return conn, previous, owners, stats


def test_an_owner_moves_to_the_only_successor(tmp_path):
    solo = {"crew.py": HEAD + WORKER}
    conn, previous, owners, stats = _upgrade(tmp_path, solo, solo)
    assert owners == {"Worker": "team"}
    assert "copied to Worker" in stats["notes"][0]
    # Nothing is deleted, and a second scan copies nothing again.
    assert get_agent_metadata(conn, previous)["owner"] == "team"
    assert persist_scan(conn, _manifest(tmp_path, solo))["notes"] == []
    # An agent added later is not an heir.
    late = _manifest(tmp_path, {"crew.py": CREW})
    assert persist_scan(conn, late)["notes"] == []
    manager = next(a for a in late["agents"] if a["name"] == "Manager")
    assert get_agent_metadata(conn, manager["agent_id"]) is None
    conn.close()


def test_an_owner_of_several_agents_is_not_copied(tmp_path):
    files = {"crew.py": CREW}
    conn, _, owners, stats = _upgrade(tmp_path, files, files)
    conn.close()
    assert owners == {"Manager": None, "Worker": None}
    (note,) = stats["notes"]
    assert "Manager" in note and "Worker" in note and "not copied" in note


def test_an_entry_that_keeps_only_unnamed_agents_is_reported(tmp_path):
    files = {"crew.py": HEAD + WORKER + 'x = Agent(goal="g", backstory="b")\n'}
    conn, _, owners, stats = _upgrade(tmp_path, files, files)
    conn.close()
    assert owners == {"Agent": "team", "Worker": None}
    assert "only for unnamed agents" in stats["notes"][0]


def test_metadata_set_is_saved(tmp_path, capsys):
    db = str(tmp_path / "r.db")
    report = _scan(tmp_path, {"crew.py": CREW}, "--registry", db)
    agent = _agents(report)["Worker"]["agent_id"]
    main(["registry", "metadata", "--registry", db, "set", agent, "--owner", "team"])
    conn = connect(db)
    assert get_agent_metadata(conn, agent)["owner"] == "team"
    conn.close()


def test_the_registry_gives_a_tool_to_the_agent_that_lists_it(tmp_path):
    db = str(tmp_path / "r.db")
    report = _scan(tmp_path, {"crew.py": CREW}, "--registry", db)
    conn = sqlite3.connect(db)
    owner = conn.execute("SELECT agent_id FROM agent_tool_snapshots "
                         "WHERE tool_key = 'tool:run-cmd'").fetchone()[0]
    conn.close()
    assert owner == _agents(report)["Worker"]["agent_id"]


def test_declarations_accept_an_earlier_id_of_one_agent_only(tmp_path):
    two = _scan(tmp_path, {"crew.py": CREW})["kya_agents"]
    previous = two[0]["previous_agent_ids"][0]
    declared = [{"agent": previous, "owner": "x", "evidence": []}]
    notes = attach_governance(two, declared, [])
    assert "Manager, Worker" in notes[0]
    one = _scan(tmp_path, {"crew.py": HEAD + WORKER})["kya_agents"]
    assert attach_governance(one, declared, []) == []
    identity = [{"agent": "Agent", "id": "spiffe://x/a", "scheme": "spiffe", "evidence": []}]
    assert "Worker" in attach_identities(one, identity, None)[0]


def test_a_baseline_does_not_depend_on_agent_ids(tmp_path):
    _scan(tmp_path, {"crew.py": CREW.replace("shell=True", "")}, "--no-registry", out="base")
    path = tmp_path / "base.json"
    base = json.loads(path.read_text(encoding="utf-8"))
    diffs = []
    for old_ids in (False, True):
        if old_ids:
            for agent in base["kya_agents"]:
                agent["agent_id"], agent["name"] = "agent-000000000000", "Agent"
            path.write_text(json.dumps(base), encoding="utf-8")
        report = _scan(tmp_path, {"crew.py": CREW}, "--no-registry", "--baseline", str(path))
        diffs.append({k: v for k, v in report["capability_diff"].items() if "generated" not in k})
    assert diffs[0] == diffs[1]
