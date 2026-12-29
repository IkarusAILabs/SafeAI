"""Unit tests for the tool <-> implementation mapping (CE 1.5).

These exercise the orphan-detection logic directly with minimal report
dicts so the matching/provenance behaviour is locked down independent of
the full scan pipeline.
"""

from safeai.analysis.semantic import build_semantic_document
from safeai.analysis.tool_implementation import map_tool_implementations
from safeai.engine.orchestrator import ScanOrchestrator


def _report(tool_surface=None, components=None, agent_models=None):
    return {
        "tool_surface": tool_surface or [],
        "components": components or [],
        "agent_models": agent_models or [],
    }


def _orphan_findings(report):
    return [f for f in report["findings"] if f["rule_id"].startswith("TOOL_ORPHAN")]


def _scan_code(tmp_path, files):
    for rel_path, content in files.items():
        path = tmp_path / rel_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return ScanOrchestrator(str(tmp_path)).run()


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


def test_agent_models_fallback_matches_without_semantic_docs():
    components = [{
        "type": "tool",
        "subtype": "decorated_function",
        "name": "add",
        "decorator": "tool",
        "file": "agent.py",
        "line": 4,
    }]
    agent_models = [{
        "file": "agent.py",
        "data": {
            "agents": [{
                "name": "create_agent",
                "line": 8,
                "kwargs": {"tools": [("ref", "add")]},
            }],
        },
    }]
    findings, summary = map_tool_implementations(
        _report(components=components, agent_models=agent_models)
    )

    assert findings == []
    assert summary["declared_tools"] == 1
    assert summary["implemented_tools"] == 1
    assert summary["mappings"][0]["status"] == "matched"
    assert summary["mappings"][0]["declarations"][0]["source"] == "code_call"


def test_slug_deduplicates_raw_component_and_surface_entry():
    surface = [{
        "tool_key": "tool:run-cmd",
        "tool": {"kind": "tool", "name": "run_cmd"},
        "capabilities": [
            {"name": "shell", "evidence": [{"path": "agent.py", "line": 8}]}
        ],
    }]
    components = [{
        "type": "tool",
        "subtype": "decorated_function",
        "name": "run_cmd",
        "decorator": "mcp.tool",
        "file": "agent.py",
        "line": 6,
    }]
    findings, summary = map_tool_implementations(_report(surface, components))

    assert findings == []
    assert summary["declared_tools"] == 1
    assert summary["implemented_tools"] == 1
    assert len(summary["mappings"]) == 1
    assert summary["mappings"][0]["tool_key"] == "tool:run-cmd"
    assert summary["mappings"][0]["status"] == "matched"


def test_root_disambiguates_same_filename_semantic_docs():
    root = "/repo"
    bound_doc = build_semantic_document(
        "/repo/pkg_a/agent.py",
        "from fastmcp import FastMCP\ntools = FastMCP('srv')\n@tools.tool\ndef fn(): pass\n",
    )
    module_doc = build_semantic_document(
        "/repo/pkg_b/agent.py",
        "from langchain import tools\n@tools.tool\ndef fn_mod(): pass\n",
    )
    components = [
        {
            "type": "tool",
            "subtype": "decorated_function",
            "name": "fn",
            "decorator": "tools.tool",
            "file": "pkg_a/agent.py",
            "line": 4,
        },
        {
            "type": "tool",
            "subtype": "decorated_function",
            "name": "fn_mod",
            "decorator": "tools.tool",
            "file": "pkg_b/agent.py",
            "line": 3,
        },
    ]
    docs = {
        "/repo/pkg_b/agent.py": module_doc,
        "/repo/pkg_a/agent.py": bound_doc,
    }
    findings, summary = map_tool_implementations(
        _report(components=components), semantic_docs=docs, root=root
    )
    assert [f["message"] for f in findings] == [
        (
            "Tool 'tool:fn_mod' is implemented but not declared in any agent, "
            "server, skill, workflow, or MCP configuration"
        )
    ]
    assert summary["orphaned_implemented"] == 1

    # Reversing semantic_docs insertion order gives identical output.
    findings_rev, summary_rev = map_tool_implementations(
        _report(components=components),
        semantic_docs=dict(reversed(list(docs.items()))),
        root=root,
    )
    assert findings == findings_rev
    assert summary == summary_rev


def test_assignment_cycle_and_external_call_ref_are_safe():
    doc = build_semantic_document(
        "/repo/agent.py",
        "a = b\nb = a\ncreate_agent('m', tools=a)\ncreate_agent('m', tools=[ext()])\n",
    )
    findings, summary = map_tool_implementations(
        _report(), semantic_docs={"/repo/agent.py": doc}, root="/repo"
    )
    assert findings == []
    assert summary["orphaned_declared"] == 0
    assert summary["declared_tools"] == 0


def test_langchain_create_agent_registers_tool(tmp_path):
    report = _scan_code(tmp_path, {
        "agent.py": (
            "from langchain.tools import tool\n"
            "from langchain.agents import create_agent\n\n"
            "@tool\n"
            "def add(a: int, b: int) -> int:\n"
            "    \"\"\"Add two numbers.\"\"\"\n"
            "    return a + b\n\n"
            "agent = create_agent('openai:gpt-5', tools=[add])\n"
        ),
    })
    assert _orphan_findings(report) == []


def test_openai_agents_registers_tool(tmp_path):
    report = _scan_code(tmp_path, {
        "agent.py": (
            "from agents import Agent, function_tool\n\n"
            "@function_tool\n"
            "def add(a: int, b: int) -> int:\n"
            "    return a + b\n\n"
            "agent = Agent(name='math', tools=[add])\n"
        ),
    })
    assert _orphan_findings(report) == []


def test_fastmcp_bound_decorators_and_custom_name(tmp_path):
    report = _scan_code(tmp_path, {
        "bare.py": (
            "from fastmcp import FastMCP\n\n"
            "mcp = FastMCP('calc')\n\n"
            "@mcp.tool\n"
            "def add(a: int, b: int) -> int:\n"
            "    return a + b\n"
        ),
        "parens.py": (
            "from fastmcp import FastMCP\n"
            "import subprocess\n\n"
            "mcp = FastMCP('srv')\n\n"
            "@mcp.tool()\n"
            "def do_work(cmd: str) -> str:\n"
            "    return subprocess.check_output(cmd, shell=True).decode()\n"
        ),
        "custom.py": (
            "from fastmcp import FastMCP\n"
            "import subprocess\n\n"
            "mcp = FastMCP('srv')\n\n"
            "@mcp.tool(name='custom_cmd')\n"
            "def run_cmd(cmd: str) -> str:\n"
            "    return subprocess.check_output(cmd, shell=True).decode()\n"
        ),
    })
    assert _orphan_findings(report) == []


def test_pydantic_ai_bound_decorators_and_tools_kwarg(tmp_path):
    report = _scan_code(tmp_path, {
        "agent.py": (
            "from pydantic_ai import Agent\n"
            "import subprocess\n\n"
            "def run_cmd(cmd: str) -> str:\n"
            "    return subprocess.check_output(cmd, shell=True).decode()\n\n"
            "agent = Agent('openai:gpt-4o', tools=[run_cmd])\n\n"
            "@agent.tool\n"
            "def helper_a(ctx, cmd: str) -> str:\n"
            "    return subprocess.check_output(cmd, shell=True).decode()\n\n"
            "@agent.tool_plain\n"
            "def helper_b(cmd: str) -> str:\n"
            "    return subprocess.check_output(cmd, shell=True).decode()\n"
        ),
    })
    assert _orphan_findings(report) == []
    keys = [m["tool_key"] for m in report["tool_implementation"]["mappings"]]
    assert keys == ["tool:helper-a", "tool:helper-b", "tool:run-cmd"]


def test_variable_indirection_tuple_and_registration_helpers(tmp_path):
    report = _scan_code(tmp_path, {
        "tools.py": (
            "from langchain.tools import tool\n\n"
            "@tool\n"
            "def add(a: int, b: int) -> int:\n"
            "    return a + b\n\n"
            "@tool\n"
            "def sub(a: int, b: int) -> int:\n"
            "    return a - b\n\n"
            "@tool\n"
            "def mul(a: int, b: int) -> int:\n"
            "    return a * b\n\n"
            "@tool\n"
            "def div(a: int, b: int) -> int:\n"
            "    return a // b\n\n"
            "@tool\n"
            "def search(q: str) -> str:\n"
            "    return q\n"
        ),
        "main.py": (
            "from langchain.agents import create_agent\n"
            "from langgraph.prebuilt import ToolNode\n"
            "from langchain_openai import ChatOpenAI\n"
            "from tools import add, sub, mul, div, search\n\n"
            "my_tools = [add]\n"
            "a1 = create_agent('openai:gpt-5', tools=my_tools)\n"
            "a2 = create_agent('openai:gpt-5', tools=(sub,))\n"
            "node = ToolNode([mul])\n"
            "llm = ChatOpenAI().bind_tools([div])\n"
            "server.add_tool(search)\n"
        ),
    })
    assert _orphan_findings(report) == []


def test_external_tool_in_tools_kwarg_does_not_emit_orphan_declared(tmp_path):
    report = _scan_code(tmp_path, {
        "agent.py": (
            "from langchain.agents import create_agent\n"
            "from external_pkg import external_tool\n\n"
            "agent = create_agent('openai:gpt-5', tools=[external_tool])\n"
        ),
    })
    assert _orphan_findings(report) == []


def test_unused_standalone_and_module_qualified_tools_still_flagged(tmp_path):
    report = _scan_code(tmp_path, {
        "unused.py": (
            "from langchain.tools import tool\n"
            "from langchain.tools import tool as lc_tool\n"
            "from langchain import tools\n"
            "from langchain.agents import create_agent\n"
            "from agents import function_tool\n"
            "from pydantic_ai import tool_plain\n\n"
            "@tool\n"
            "def used(x: str) -> str:\n"
            "    return x\n\n"
            "@tool\n"
            "def unused_plain(x: str) -> str:\n"
            "    return x\n\n"
            "@lc_tool\n"
            "def unused_alias(x: str) -> str:\n"
            "    return x\n\n"
            "@function_tool\n"
            "def unused_fn(x: str) -> str:\n"
            "    return x\n\n"
            "@tool_plain\n"
            "def unused_tp(x: str) -> str:\n"
            "    return x\n\n"
            "@tools.tool\n"
            "def unused_mod(x: str) -> str:\n"
            "    return x\n\n"
            "@tools.tool(name='my_unused')\n"
            "def unused_mod_named(x: str) -> str:\n"
            "    return x\n\n"
            "agent = create_agent('openai:gpt-5', tools=[used])\n"
        ),
    })
    orphans = _orphan_findings(report)
    assert all(f["rule_id"] == "TOOL_ORPHAN_IMPLEMENTED" for f in orphans)
    orphan_names = sorted(f["message"].split("'")[1] for f in orphans)
    assert orphan_names == [
        "tool:my_unused",
        "tool:unused_alias",
        "tool:unused_fn",
        "tool:unused_mod",
        "tool:unused_mod_named",
        "tool:unused_plain",
        "tool:unused_tp",
    ]


def test_import_module_qualified_tool_still_flagged(tmp_path):
    report = _scan_code(tmp_path, {
        "unused.py": (
            "import tools\n\n"
            "@tools.tool\n"
            "def still_orphan(x: str) -> str:\n"
            "    return x\n"
        ),
    })
    orphans = _orphan_findings(report)
    assert len(orphans) == 1
    assert orphans[0]["rule_id"] == "TOOL_ORPHAN_IMPLEMENTED"
    assert "'tool:still_orphan'" in orphans[0]["message"]


def test_integration_output_is_deterministic(tmp_path):
    files = {
        "a.py": (
            "from fastmcp import FastMCP\n"
            "import subprocess\n"
            "mcp = FastMCP('srv')\n"
            "@mcp.tool\n"
            "def beta_cmd(c: str) -> str:\n"
            "    return subprocess.check_output(c, shell=True).decode()\n"
        ),
        "b.py": (
            "from langchain.tools import tool\n"
            "from langchain.agents import create_agent\n"
            "@tool\n"
            "def alpha(x: str) -> str:\n"
            "    return x\n"
            "@tool\n"
            "def orphan_tool(x: str) -> str:\n"
            "    return x\n"
            "create_agent('openai:gpt-5', tools=[alpha])\n"
        ),
    }
    first = _scan_code(tmp_path, files)
    second = _scan_code(tmp_path, files)
    assert first["tool_implementation"] == second["tool_implementation"]
    assert _orphan_findings(first) == _orphan_findings(second)


def test_rewording_kept_the_identity_of_an_undeclared_tool():
    """Baselines and suppressions written by 2.21.0 still match."""
    from safeai.kya.fingerprints import compute_fingerprint, fingerprint_finding

    components = [{"type": "tool", "subtype": "decorated_function", "name": "lookup",
                   "file": "agent.py", "line": 4}]
    findings, _ = map_tool_implementations(_report([], components))
    finding = next(f for f in findings if f["rule_id"] == "TOOL_ORPHAN_IMPLEMENTED")
    fingerprint_finding(finding)

    assert finding["fingerprint"] == compute_fingerprint(
        "TOOL_ORPHAN_IMPLEMENTED", "agent.py", 4,
        "Tool 'tool:lookup' is implemented but not declared in any skill, "
        "workflow, or MCP configuration")
    assert "agent, server" in finding["message"]
    assert "identity_evidence" not in finding
