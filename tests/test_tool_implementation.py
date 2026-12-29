"""Unit tests for the tool <-> implementation mapping (CE 1.5).

These exercise the orphan-detection logic directly with minimal report
dicts so the matching/provenance behaviour is locked down independent of
the full scan pipeline.
"""

from safeai.analysis.tool_implementation import map_tool_implementations


def _report(tool_surface=None, components=None):
    return {"tool_surface": tool_surface or [], "components": components or []}


def test_matched_tool_produces_no_finding():
    surface = [{
        "tool_key": "tool:slack",
        "tool": {"kind": "tool", "name": "slack"},
        "capabilities": [
            {"name": "post", "evidence": [{"path": "impl/slack.py", "line": 12}]}
        ],
    }]
    components = [{
        "type": "skill",
        "name": "s1",
        "data": {"tools": ["slack"]},
        "path": "skills/s1.py",
        "line": 5,
    }]
    findings, summary = map_tool_implementations(_report(surface, components))

    assert findings == []
    assert summary["declared_tools"] == 1
    assert summary["implemented_tools"] == 1
    assert summary["orphaned_declared"] == 0
    assert summary["orphaned_implemented"] == 0
    assert len(summary["mappings"]) == 1
    assert summary["mappings"][0]["status"] == "matched"


def test_orphan_declared_carries_provenance():
    components = [{
        "type": "skill",
        "name": "s1",
        "data": {"tools": ["ghost"]},
        "path": "skills/s1.py",
        "line": 5,
    }]
    findings, summary = map_tool_implementations(_report([], components))

    assert len(findings) == 1
    finding = findings[0]
    assert finding["rule_id"] == "TOOL_ORPHAN_DECLARED"
    assert finding["file"] == "skills/s1.py"
    assert finding["line"] == 5
    assert summary["orphaned_declared"] == 1
    assert summary["orphaned_implemented"] == 0


def test_orphan_implemented_carries_provenance():
    surface = [{
        "tool_key": "tool:bar",
        "tool": {"kind": "tool", "name": "bar"},
        "capabilities": [
            {"name": "x", "evidence": [{"path": "impl/bar.py", "line": 3}]}
        ],
    }]
    findings, summary = map_tool_implementations(_report(surface, []))

    assert len(findings) == 1
    finding = findings[0]
    assert finding["rule_id"] == "TOOL_ORPHAN_IMPLEMENTED"
    assert finding["file"] == "impl/bar.py"
    assert finding["line"] == 3
    assert summary["orphaned_implemented"] == 1


def test_mcp_keys_are_skipped():
    surface = [{
        "tool_key": "mcp_server:x",
        "tool": {"kind": "mcp_server", "name": "x"},
        "capabilities": [],
    }]
    findings, summary = map_tool_implementations(_report(surface, []))

    assert findings == []
    assert summary["mcp_tools"] == 1


def test_output_is_deterministic():
    surface = [
        {
            "tool_key": "tool:slack",
            "tool": {"kind": "tool", "name": "slack"},
            "capabilities": [],
        },
        {
            "tool_key": "tool:bar",
            "tool": {"kind": "tool", "name": "bar"},
            "capabilities": [],
        },
    ]
    components = [{
        "type": "skill",
        "name": "s1",
        "data": {"tools": ["slack", "bar"]},
        "path": "skills/s1.py",
        "line": 1,
    }]
    _, first = map_tool_implementations(_report(surface, components))
    _, second = map_tool_implementations(_report(surface, components))

    assert first["mappings"] == second["mappings"]
    assert first == second


def test_dotted_decorator_registers_tool_for_servers_and_agents():
    for decorator in ("mcp.tool", "agent.tool"):
        components = [{
            "type": "tool",
            "name": "lookup",
            "decorator": decorator,
            "file": "server.py",
            "line": 7,
        }]
        findings, summary = map_tool_implementations(_report([], components))

        assert findings == []
        assert summary["orphaned_implemented"] == 0
        assert summary["mappings"][0]["status"] == "matched"
        declaration = summary["mappings"][0]["declarations"][0]
        assert declaration["source"] == "code_registration"
        assert declaration["path"] == "server.py"
        assert declaration["line"] == 7


def test_plain_tool_decorator_without_use_is_still_orphan():
    components = [{
        "type": "tool",
        "name": "orphan",
        "decorator": "tool",
        "file": "tools.py",
        "line": 4,
    }]
    findings, summary = map_tool_implementations(_report([], components))

    assert len(findings) == 1
    assert findings[0]["rule_id"] == "TOOL_ORPHAN_IMPLEMENTED"
    assert summary["orphaned_implemented"] == 1


def test_tools_argument_registers_tool():
    components = [{
        "type": "tool",
        "name": "add",
        "decorator": "tool",
        "file": "agent.py",
        "line": 5,
    }]
    report = _report([], components)
    report["agent_models"] = [{
        "file": "agent.py",
        "data": {
            "agents": [{
                "name": "create_agent",
                "line": 9,
                "kwargs": {"tools": [["ref", "add"]]},
            }],
        },
    }]
    findings, summary = map_tool_implementations(report)

    assert findings == []
    assert summary["declared_tools"] == 1
    declaration = summary["mappings"][0]["declarations"][0]
    assert declaration["source"] == "code_registration"
    assert declaration["path"] == "agent.py"
    assert declaration["line"] == 9


def test_tools_argument_accepts_nested_lists_and_dotted_refs():
    components = [
        {
            "type": "tool",
            "name": "search",
            "decorator": "tool",
            "file": "agent.py",
            "line": 5,
        },
        {
            "type": "tool",
            "name": "other",
            "decorator": "tool",
            "file": "agent.py",
            "line": 6,
        },
    ]
    report = _report([], components)
    report["agent_models"] = [{
        "file": "agent.py",
        "data": {
            "agents": [{
                "name": "Agent",
                "line": 8,
                "kwargs": {"tools": [["ref", "helpers.search"], ["ref", "other"]]},
            }],
        },
    }]
    findings, summary = map_tool_implementations(report)

    assert findings == []
    assert {m["tool_key"] for m in summary["mappings"]} == {"tool:search", "tool:other"}
    assert all(m["status"] == "matched" for m in summary["mappings"])


def test_scan_recognises_tools_registered_by_agents_and_servers(tmp_path):
    from safeai.engine.scan import run_scan

    project = tmp_path / "registered"
    project.mkdir()
    (project / "agent.py").write_text(
        "from langchain.tools import tool\n"
        "from langchain.agents import create_agent\n"
        "@tool\n"
        "def add(a: int, b: int) -> int:\n"
        "    \"\"\"Add two numbers.\"\"\"\n"
        "    return a + b\n"
        "agent = create_agent(\"openai:gpt-5\", tools=[add])\n"
    )
    (project / "openai_agent.py").write_text(
        "from agents import Agent, function_tool\n"
        "@function_tool\n"
        "def mul(a: int, b: int) -> int:\n"
        "    return a * b\n"
        "agent = Agent(tools=[mul])\n"
    )
    (project / "mcp_server.py").write_text(
        "from fastmcp import FastMCP\n"
        "mcp = FastMCP(\"demo\")\n"
        "@mcp.tool\n"
        "def sub(a: int, b: int) -> int:\n"
        "    return a - b\n"
    )

    report = run_scan(str(project))
    orphans = [f for f in report["findings"] if f.get("rule_id") == "TOOL_ORPHAN_IMPLEMENTED"]
    assert orphans == []


def test_scan_keeps_unused_plain_tool_as_orphan(tmp_path):
    from safeai.engine.scan import run_scan

    project = tmp_path / "unused"
    project.mkdir()
    (project / "tools.py").write_text(
        "from langchain.tools import tool\n"
        "@tool\n"
        "def orphan(x: int) -> int:\n"
        "    return x\n"
    )

    report = run_scan(str(project))
    orphans = [f for f in report["findings"] if f.get("rule_id") == "TOOL_ORPHAN_IMPLEMENTED"]
    assert len(orphans) == 1
    assert orphans[0]["message"].startswith("Tool 'tool:orphan'")


def test_call_tagged_tool_list_does_not_declare_call_marker(tmp_path):
    from safeai.engine.scan import run_scan

    project = tmp_path / "calltag"
    project.mkdir()
    (project / "agent.py").write_text(
        "from agents import Agent, WebSearchTool\n"
        "agent = Agent(tools=[WebSearchTool()])\n"
    )

    report = run_scan(str(project))
    orphans = [f for f in report["findings"] if f.get("rule_id", "").startswith("TOOL_ORPHAN_")]
    assert orphans == []


def test_tools_collection_variable_resolves_members(tmp_path):
    from safeai.engine.scan import run_scan

    project = tmp_path / "collection"
    project.mkdir()
    (project / "agent.py").write_text(
        "from langchain.tools import tool\n"
        "from langchain.agents import create_agent\n"
        "@tool\n"
        "def add(a: int, b: int) -> int:\n"
        "    \"\"\"Add two numbers.\"\"\"\n"
        "    return a + b\n"
        "registered_tools = [add]\n"
        "agent = create_agent(\"openai:gpt-5\", tools=registered_tools)\n"
    )

    report = run_scan(str(project))
    orphans = [f for f in report["findings"] if f.get("rule_id", "").startswith("TOOL_ORPHAN_")]
    assert orphans == []


def test_module_qualified_decorator_does_not_register_tool(tmp_path):
    from safeai.engine.scan import run_scan

    project = tmp_path / "moduledecorator"
    project.mkdir()
    (project / "tools.py").write_text(
        "import agents\n"
        "@agents.function_tool\n"
        "def lonely(x: int) -> int:\n"
        "    return x\n"
    )

    report = run_scan(str(project))
    orphans = [f for f in report["findings"] if f.get("rule_id") == "TOOL_ORPHAN_IMPLEMENTED"]
    assert len(orphans) == 1
    assert orphans[0]["message"].startswith("Tool 'tool:lonely'")
