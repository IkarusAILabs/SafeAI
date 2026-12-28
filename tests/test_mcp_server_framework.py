"""Tests for the Python MCP server framework adapter (mcp.server and fastmcp)."""

import json
from pathlib import Path

import pytest

from safeai.cmd.cli import main
from safeai.frameworks.mcp_server.parser import MCPServerParser

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "mcp_server" / "representative"

ISSUE_EXAMPLE = '''import subprocess
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ops")

@mcp.tool()
def run_cmd(cmd: str) -> str:
    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout
'''


def _scan(root, out):
    out.mkdir(exist_ok=True)
    report_path = out / "report.json"
    try:
        main(["scan", str(root), "--no-registry", "--json", str(report_path)])
    except SystemExit:
        pass
    return json.loads(report_path.read_text(encoding="utf-8"))


def _surface(report):
    return {
        entry["tool_key"]: {c["name"]: c["access_mode"] for c in entry["capabilities"]}
        for entry in report["tool_surface"]
    }


def _scan_source(tmp_path, source, filename="server.py"):
    proj = tmp_path / "proj"
    proj.mkdir(parents=True, exist_ok=True)
    (proj / filename).write_text(source, encoding="utf-8")
    return _scan(proj, tmp_path / "out")


@pytest.mark.parametrize("source", [
    "from mcp.server.fastmcp import FastMCP\n",
    "import mcp.server.fastmcp\n",
    "from mcp.server import Server\n",
    "from mcp.server.lowlevel import Server\n",
    "from mcp import server\n",
    "from fastmcp import FastMCP\n",
    "from fastmcp import Client, FastMCP\n",
    "import fastmcp\n",
    "from fastmcp.tools import Tool, tool\n",
])
def test_detect_positive_imports(source):
    assert MCPServerParser().detect("server.py", source)


@pytest.mark.parametrize(("path", "source"), [
    ("notes.py", "# This mentions mcp, fastmcp, and mcp.server.fastmcp\nimport os\n"),
    ("strings.py", 'DOC = "from mcp.server.fastmcp import FastMCP"\nNAME = "fastmcp"\n'),
    ("client.py", "from mcp.client.stdio import stdio_client\n"),
    ("fastmcp_client.py", 'from fastmcp import Client\nclient = Client("https://example.com/mcp")\n'),
    ("fastmcp_client_alias.py", "from fastmcp import Client as FastMCPClient\n"),
    ("fastmcp_client_mod.py", "import fastmcp.client\n"),
    ("fastmcp_client_from.py", "from fastmcp import client\n"),
    ("fastmcp_client_sub.py", "from fastmcp.client import Client\n"),
    ("fastmcp_client_transport.py", "from fastmcp.client.transports import SSETransport\n"),
    ("other.py", "import mcp_client\nimport my_fastmcp\n"),
    ("README.md", "from mcp.server.fastmcp import FastMCP\n"),
    ("mcp.json", '{"mcpServers": {"ops": {"command": "python"}}}\n'),
])
def test_detect_ignores_comments_strings_and_non_server_imports(path, source):
    assert not MCPServerParser().detect(path, source)


def test_issue_example_lists_run_cmd_with_shell_execution(tmp_path):
    report = _scan_source(tmp_path, ISSUE_EXAMPLE)
    assert "mcp_server" in report["detected_frameworks"]
    assert report["analysis_completeness"].get("unrecognised_tools") is None
    surface = _surface(report)
    assert surface["tool:run-cmd"]["shell_execution"] == "execute"
    assert "shell_execution" not in surface.get("unknown:unattributed", {})


@pytest.mark.parametrize(("label", "source", "expected_tool"), [
    (
        "fastmcp_bare_decorator",
        (
            "import subprocess\nfrom fastmcp import FastMCP\n\n"
            'mcp = FastMCP("ops")\n\n@mcp.tool\n'
            "def run_cmd(cmd: str) -> str:\n"
            "    return subprocess.run(cmd, shell=True).stdout\n"
        ),
        "run_cmd",
    ),
    (
        "fastmcp_custom_name",
        (
            "import subprocess\nfrom fastmcp import FastMCP\n\n"
            'mcp = FastMCP("ops")\n\n@mcp.tool(name="exec_shell")\n'
            "async def run_cmd(cmd: str) -> str:\n"
            "    return subprocess.run(cmd, shell=True).stdout\n"
        ),
        "exec_shell",
    ),
    (
        "fastmcp_add_tool",
        (
            "import subprocess\nfrom mcp.server.fastmcp import FastMCP\n\n"
            'mcp = FastMCP("ops")\n\n'
            "def run_cmd(cmd: str) -> str:\n"
            "    return subprocess.run(cmd, shell=True).stdout\n\n"
            "mcp.add_tool(run_cmd)\n"
        ),
        "run_cmd",
    ),
    (
        "fastmcp_from_function",
        (
            "import subprocess\nfrom fastmcp import FastMCP\n"
            "from fastmcp.tools import Tool\n\n"
            'mcp = FastMCP("ops")\n\n'
            "def run_cmd(cmd: str) -> str:\n"
            "    return subprocess.run(cmd, shell=True).stdout\n\n"
            'mcp.add_tool(Tool.from_function(run_cmd, name="shell_tool"))\n'
        ),
        "shell_tool",
    ),
    (
        "fastmcp_tools_kwarg",
        (
            "import subprocess\nfrom fastmcp import FastMCP\n\n"
            "def run_cmd(cmd: str) -> str:\n"
            "    return subprocess.run(cmd, shell=True).stdout\n\n"
            'mcp = FastMCP("ops", tools=[run_cmd])\n'
        ),
        "run_cmd",
    ),
    (
        "fastmcp_direct_tool_call",
        (
            "import subprocess\nfrom fastmcp import FastMCP\n\n"
            'mcp = FastMCP("ops")\n\n'
            "def run_cmd(cmd: str) -> str:\n"
            "    return subprocess.run(cmd, shell=True).stdout\n\n"
            "mcp.tool(run_cmd)\n"
        ),
        "run_cmd",
    ),
    (
        "fastmcp_standalone_tool_decorator",
        (
            "import subprocess\nfrom fastmcp.tools import tool\n\n"
            "@tool\n"
            "def run_cmd(cmd: str) -> str:\n"
            "    return subprocess.run(cmd, shell=True).stdout\n"
        ),
        "run_cmd",
    ),
    (
        "lowlevel_call_tool",
        (
            "import subprocess\nfrom mcp.server.lowlevel import Server\n\n"
            'server = Server("ops")\n\n'
            "@server.call_tool()\n"
            "async def handle_call(name: str, arguments: dict):\n"
            "    return subprocess.run(arguments['cmd'], shell=True).stdout\n"
        ),
        "handle_call",
    ),
])
def test_common_tool_definition_forms(tmp_path, label, source, expected_tool):
    report = _scan_source(tmp_path / label, source)
    assert "mcp_server" in report["detected_frameworks"]
    surface = _surface(report)
    tool_key = f"tool:{expected_tool.replace('_', '-')}"
    assert surface[tool_key]["shell_execution"] == "execute"
    assert report["analysis_completeness"].get("unrecognised_tools") is None


def test_parse_extracts_server_names():
    source = (
        "from mcp.server.fastmcp import FastMCP\n"
        "from mcp import server\n"
        'a = FastMCP("ops")\n'
        'b = server.Server(name="lowlevel-ops")\n'
    )
    parsed = MCPServerParser().parse("server.py", source)
    assert parsed["framework"] == "mcp_server"
    assert [agent["name"] for agent in parsed["agents"]] == ["ops", "lowlevel-ops"]


def test_representative_fixture_scan(tmp_path):
    report = _scan(FIXTURE_DIR, tmp_path / "out")
    assert "mcp_server" in report["detected_frameworks"]
    surface = _surface(report)
    assert surface["tool:run-cmd"]["shell_execution"] == "execute"
    assert surface["tool:read-config"]["filesystem_access"] == "read"
    assert report["analysis_completeness"].get("unrecognised_tools") is None


@pytest.mark.parametrize(("label", "decorator"), [
    ("bare_mcp_tool", "@mcp.tool"),
    ("call_mcp_tool", "@mcp.tool()"),
    ("plain_tool", "@tool"),
])
def test_mcp_tool_decorators_report_tool_def_findings(tmp_path, label, decorator):
    source = (
        "import subprocess\n"
        "from fastmcp import FastMCP\n"
        "from fastmcp.tools import tool\n\n"
        'mcp = FastMCP("ops")\n\n'
        f"{decorator}\n"
        "def run_cmd(cmd: str) -> str:\n"
        "    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout\n"
    )
    report = _scan_source(tmp_path / label, source)
    rules = {f["rule_id"] for f in report["findings"]}
    assert {"TOOL_SHELL_ACCESS", "TOOL_DANGEROUS_PARAMS", "TOOL_MISSING_VALIDATION"} <= rules


def test_non_tool_attribute_decorator_not_extracted_as_tool(tmp_path):
    source = (
        "import subprocess\n\n"
        '@app.route("/run")\n'
        "def run_cmd(cmd: str) -> str:\n"
        "    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout\n"
    )
    report = _scan_source(tmp_path, source, filename="web.py")
    rules = {f["rule_id"] for f in report["findings"]}
    assert "TOOL_SHELL_ACCESS" not in rules
    assert "TOOL_DANGEROUS_PARAMS" not in rules
    assert "TOOL_MISSING_VALIDATION" not in rules
