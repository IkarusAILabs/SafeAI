"""Claude Agent SDK adapter tests."""

import os

import pytest

from safeai.engine.scan import run_scan
from safeai.frameworks.claude_agent_sdk.parser import ClaudeAgentSdkParser
from safeai.kya.enrich import build_agent_records

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "claude_agent_sdk")


def _caps_by_tool(report):
    return {
        entry["tool_key"]: {cap["name"]: cap["access_mode"] for cap in entry["capabilities"]}
        for entry in report["tool_surface"]
    }


def test_claude_agent_sdk_options_recognized_with_shell_and_file_access(tmp_path):
    (tmp_path / "agent.py").write_text(
        "from claude_agent_sdk import ClaudeAgentOptions\n\n"
        "options = ClaudeAgentOptions(\n"
        '    allowed_tools=["Bash", "Write"],\n'
        '    permission_mode="bypassPermissions",\n'
        ")\n",
        encoding="utf-8",
    )
    report = run_scan(str(tmp_path))

    assert "claude_agent_sdk" in report["detected_frameworks"]
    model = next(m for m in report["agent_models"] if m["framework"] == "claude_agent_sdk")
    agents = model["data"]["agents"]
    assert len(agents) == 1
    assert agents[0]["permission_mode"] == "bypassPermissions"

    surface = _caps_by_tool(report)
    assert surface["tool:bash"]["shell"] == "execute"
    assert surface["tool:write"]["filesystem"] == "write"


def test_claude_agent_sdk_edit_webfetch_and_decorated_tool_bodies(tmp_path):
    (tmp_path / "agent.py").write_text(
        "import subprocess\n"
        "import claude_agent_sdk\n\n"
        "tools_list = [\"Edit\", \"WebFetch\"]\n\n"
        '@claude_agent_sdk.tool("run_cmd", "Run a shell command", {"cmd": str})\n'
        "async def run_cmd_fn(args):\n"
        '    return subprocess.run(["echo", args["cmd"]], capture_output=True)\n\n'
        "options = claude_agent_sdk.ClaudeAgentOptions(\n"
        "    allowed_tools=tools_list,\n"
        '    permission_mode="acceptEdits",\n'
        ")\n",
        encoding="utf-8",
    )
    report = run_scan(str(tmp_path))

    model = next(m for m in report["agent_models"] if m["framework"] == "claude_agent_sdk")
    assert set(model["data"]["tools"]) >= {"Edit", "WebFetch", "run_cmd"}
    assert model["data"]["agents"][0]["permission_mode"] == "acceptEdits"

    surface = _caps_by_tool(report)
    assert surface["tool:edit"]["filesystem"] == "write"
    assert surface["tool:webfetch"]["external_apis"] == "read"
    assert surface["tool:run-cmd"]["shell_execution"] == "execute"


def test_claude_agent_sdk_comment_or_string_mention_is_not_detected(tmp_path):
    (tmp_path / "notes.py").write_text(
        "# claude_agent_sdk is mentioned only in a comment\n"
        'DESCRIPTION = "Use claude_agent_sdk for agents"\n',
        encoding="utf-8",
    )
    report = run_scan(str(tmp_path))
    assert "claude_agent_sdk" not in report["detected_frameworks"]


def test_claude_agent_sdk_ignores_foreign_options_class(tmp_path):
    (tmp_path / "agent.py").write_text(
        "import claude_agent_sdk\n"
        "from other_sdk import ClaudeAgentOptions\n\n"
        'options = ClaudeAgentOptions(allowed_tools=["Bash"], permission_mode="bypassPermissions")\n',
        encoding="utf-8",
    )
    parser = ClaudeAgentSdkParser()
    parsed = parser.parse(str(tmp_path / "agent.py"), (tmp_path / "agent.py").read_text(encoding="utf-8"))
    assert parsed["agents"] == []
    assert parsed["tools"] == []
    assert parsed["capabilities"] == []


def test_claude_agent_sdk_fixture_scan():
    report = run_scan(FIXTURE)
    assert "claude_agent_sdk" in report["detected_frameworks"]
    surface = _caps_by_tool(report)
    assert surface["tool:bash"]["shell"] == "execute"
    assert surface["tool:write"]["filesystem"] == "write"
    assert surface["tool:run-check"]["shell_execution"] == "execute"


def _agents(tmp_path, code):
    path = tmp_path / "agent.py"
    path.write_text("from claude_agent_sdk import AgentDefinition, ClaudeAgentOptions\n\n" + code,
                    encoding="utf-8")
    parsed = ClaudeAgentSdkParser().parse(str(path), path.read_text(encoding="utf-8"))
    return [a for a in parsed["agents"] if a["evidence"].endswith("AgentDefinition")]


@pytest.mark.parametrize("code", [
    ('o = ClaudeAgentOptions(agents={"reviewer": AgentDefinition(description="d", prompt="p"),'
    ' "tester": AgentDefinition(description="d", prompt="p")})\n'),
    ('team = {\n    "reviewer": AgentDefinition(description="d", prompt="p"),\n'
    '    "tester": AgentDefinition(description="d", prompt="p"),\n}\n'
    "o = ClaudeAgentOptions(agents=team)\n"),
    'team = dict(reviewer=AgentDefinition("d", "p"), tester=AgentDefinition("d", "p"))\n',
    ('team = {}\nteam["reviewer"] = AgentDefinition("d", "p")\n'
    'team["tester"] = AgentDefinition("d", "p")\n'),
    ('a = AgentDefinition("d", "p")\nb = AgentDefinition("d", "p")\n'
    'o = ClaudeAgentOptions(agents={"tester": b, "reviewer": a})\n'),
])
def test_subagent_is_named_by_its_key(tmp_path, code):
    agents = _agents(tmp_path, code)
    assert {a["declared_name"] for a in agents} == {"reviewer", "tester"}
    assert [a["name"] for a in agents] == [a["declared_name"] for a in agents]
    assert {a["declared_name_status"] for a in agents} == {"literal"}


@pytest.mark.parametrize("code", [
    "def team(key):\n    return {key: AgentDefinition('d', 'p')}\n",
    "a = AgentDefinition('d', 'p')\n",
    "a = AgentDefinition('d', 'p')\nteam = {'one': a, 'two': a}\n",
])
def test_subagent_without_one_known_key_has_no_name(tmp_path, code):
    [agent] = _agents(tmp_path, code)
    assert agent["name"] == "AgentDefinition"
    assert agent["declared_name"] is None
    assert agent["declared_name_status"] == "unresolved"


@pytest.mark.parametrize("arguments, tools, status", [
    ('tools=["Read", "Bash"]', ["Bash", "Read"], "known"),
    ('"d", "p", ["Read"]', ["Read"], "known"),
    ('tools=["Read"], mcpServers=["db"]', ["Read"], "partial"),
    ('tools=["Read", EXTRA]', ["Read"], "partial"),
    ('description="d"', [], "unknown"),
])
def test_subagent_lists_its_own_tools(tmp_path, arguments, tools, status):
    [agent] = _agents(tmp_path, f'team = {{"reviewer": AgentDefinition({arguments})}}\n')
    assert (agent["own_tools"], agent["own_tools_status"]) == (tools, status)


def test_registry_entry_per_subagent(tmp_path):
    (tmp_path / "agent.py").write_text(
        "from claude_agent_sdk import AgentDefinition, ClaudeAgentOptions\n\n"
        "options = ClaudeAgentOptions(\n"
        '    allowed_tools=["Read"],\n'
        "    agents={\n"
        '        "reviewer": AgentDefinition(description="d", prompt="p", tools=["Read"]),\n'
        '        "tester": AgentDefinition(description="d", prompt="p", tools=["Bash"]),\n'
        "    },\n"
        ")\n",
        encoding="utf-8",
    )
    records = {r["name"]: r for r in build_agent_records(run_scan(str(tmp_path)), "project")}
    assert {name: r["tools"] for name, r in records.items()} == {
        "ClaudeAgentOptions": ["Read"], "reviewer": ["Read"], "tester": ["Bash"],
    }
    assert [c["name"] for c in records["reviewer"]["capabilities"]] == ["filesystem"]
    assert "previous_agent_ids" not in records["reviewer"]
