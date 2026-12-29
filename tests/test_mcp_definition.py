"""A file is MCP configuration when it defines servers or tools, not when it says "mcp"."""

import json

import pytest

from safeai.cmd.cli import main
from safeai.engine.scan import run_scan

NPX = {"command": "npx", "args": ["-y", "docs-mcp"]}
REMOTE = {"type": "http", "url": "https://docs.example.test/mcp"}


def _repo(root, files):
    for name, text in files.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text if isinstance(text, str) else json.dumps(text), encoding="utf-8")
    return root


def _mcp(root, files):
    report = run_scan(str(_repo(root, files)))
    return ({a["file"] for a in report["mcp_assets"]},
            {f["rule_id"] for f in report["findings"]
             if f["rule_id"].startswith("MCP_") and f["severity"] != "info"}, report)


#: Every supported shape, each in a file whose name says nothing.
SHAPES = {
    "client mcpServers": {"mcpServers": {"docs": NPX}},
    "client mcpServers, no arguments": {"mcpServers": {"docs": {"command": "docs-server"}}, "note": "mcp"},
    "client mcpServers, url only": {"mcpServers": {"docs": {"url": "https://docs.example.test"}}},
    "client mcpServers, empty": {"mcpServers": {}},
    "client mcpServers as a list": {"mcpServers": [{"name": "docs", **NPX}]},
    "client mcpServers, names only": {"mcpServers": ["docs", "github"]},
    "snake case": {"mcp_servers": {"docs": NPX}},
    "dotted settings key": {"mcp.servers": {"docs": NPX}},
    "nested in an application's settings": {"projects": {"/srv/app": {"mcpServers": {"docs": NPX}}}},
    "nested url string": {"agent": {"mcp_servers": {"docs": "https://docs.example.test/mcp"}}},
    "SafeAI block": {"mcp": {"version": "1.1", "servers": [{"name": "docs"}], "tools": ["read"]}},
    "SafeAI block, empty lists": {"mcp": {"servers": [], "tools": ["exec"]}},
    "SafeAI block, endpoint only": {"mcp": {"endpoints": ["http://0.0.0.0:8080"]}},
    "mcp block of servers": {"mcp": {"docs": {"type": "local", "command": ["npx", "docs"]}}},
    "mcp block with one url": {"mcp": {"url": "https://docs.example.test/sse"}},
    "mcp block of url strings": {"mcp": {"docs": "https://docs.example.test/sse"}},
    "nested mcp block": {"customizations": {"vscode": {"mcp": {"servers": {"docs": NPX}}}}},
    "servers mapping": {"servers": {"docs": NPX}},
    "servers list": {"servers": [{"name": "docs-mcp", "url": "https://docs.example.test"}]},
    "servers and tools": {"servers": [{"name": "docs"}], "tools": ["read"], "about": "mcp"},
    "context_servers": {"context_servers": {"docs": NPX}},
    "bare server map with a transport": {"docs-mcp": {"transport": "stdio", "command": "python", "args": ["s.py"]}},
    "bare server map": {"docs": NPX},
    "single server entry": {"name": "docs", **NPX},
    "remote server entry": {"docs": REMOTE},
    "hosted tool": {"tools": [{"type": "mcp", "server_label": "docs", "server_url": "https://docs.example.test"}]},
    "connection parameters": {"tools": [{"name": "McpToolset", "args": {"stdio_server_params": {
        "command": "npx", "args": ["docs"]}}}]},
    "CrewAI mcps": {"researcher": {"role": "r", "mcps": ["https://docs.example.test/mcp"]}},
    "bundle manifest": {"name": "docs", "server": {"type": "node", "mcp_config": NPX}},
    "registry manifest": {"$schema": "https://static.modelcontextprotocol.io/schemas/server.schema.json",
                          "name": "docs", "packages": [{"identifier": "docs-mcp"}]},
    "Kubernetes resource": {"apiVersion": "v1", "kind": "MCPServer", "spec": {"image": "docs"}},
    "Smithery": {"startCommand": {"type": "stdio"}, "description": "an mcp server"},
    "tool list": {"about": "mcp", "result": {"tools": [{"name": "read", "inputSchema": {"type": "object"}}]}},
    "described tools": {"about": "mcp", "tools": [{"name": "read", "description": "Read a file."}]},
}


@pytest.mark.parametrize("suffix", ["json", "yaml"])
@pytest.mark.parametrize("shape", list(SHAPES))
def test_every_supported_shape_is_found_whatever_the_file_name(tmp_path, shape, suffix):
    name = f"deploy/settings.prod.{suffix}"   # JSON is also YAML
    files, rules, _ = _mcp(tmp_path, {name: SHAPES[shape]})
    assert files == {name}
    assert "MCP_AUTH_MISSING" in rules


@pytest.mark.parametrize("name", [".mcp.json", "mcp.json", "mcp.yaml", "team-mcp.yml", ".cursor/x/mcp.json"])
def test_file_named_as_mcp_configuration_always_counts(tmp_path, name):
    files, _, _ = _mcp(tmp_path, {name.replace(".cursor/", "ide/"): {"anything": 1}})
    assert len(files) == 1


MENTIONS = {
    "package-lock.json": {"lockfileVersion": 3, "packages": {"node_modules/a": {
        "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "integrity": "sha512-xmcpQ9MCP=="}}},
    "tsconfig.json": {"compilerOptions": {"paths": {"@mcp/*": ["src/mcp/*"]}}, "include": ["src/mcp/**/*.ts"]},
    "package.json": {"name": "app", "scripts": {"mcp": "node mcp.js"},
                     "dependencies": {"@modelcontextprotocol/sdk": "1.0.0"}},
    "locales/en.json": {"com_ui_mcp_servers": "MCP Servers", "mcp": {"title": "MCP"},
                        "ui": {"mcpServers": {"title": "Your MCP servers"}}},
    "docs/redirects.json": {"redirects": [{"source": "/mcp", "destination": "/tools/mcp"}]},
    "recording.json": {"events": [{"type": "message", "text": "use the mcp server"}], "mcp_config": {}},
    "openapi.yaml": {"openapi": "3.1.0", "servers": [{"url": "https://api.example.test/mcp"}], "paths": {}},
    "schema.json": {"type": "object", "properties": {"mcpServers": {
        "type": "object", "properties": {"command": {"type": "string"}}, "required": ["command"]}}},
    "compose.yaml": {"services": {"mcp": {"image": "docs-mcp", "command": ["serve"], "args": ["mcp"]}}},
    "values.yaml": "# Ports for remote MCP servers\nports: [443]\n",
    "tests.json": [{"name": "test_mcp", "seconds": 1}],
    "chart/templates/policy.yaml": "{{- if .Values.x }}\n# MCP servers\nkind: NetworkPolicy\n{{- end }}\n",
}


@pytest.mark.parametrize("name", list(MENTIONS))
def test_file_that_only_mentions_mcp_is_not_configuration(tmp_path, name):
    files, rules, report = _mcp(tmp_path, {name: MENTIONS[name]})
    assert files == set()
    assert rules == set()
    assert not [c for e in report["tool_surface"] for c in e["capabilities"] if c["name"] == "mcp"]


def test_unparseable_file_with_a_server_block_is_still_an_asset(tmp_path):
    files, _, _ = _mcp(tmp_path, {
        "settings.json": '{\n  // comment\n  "mcpServers": {"docs": {"command": "npx"}},\n}\n'})
    assert files == {"settings.json"}


def test_secret_in_a_definition_is_still_critical(tmp_path):
    config = {"mcpServers": {"docs": {**NPX, "env": {"API_KEY": "k9-" + "a1b2c3d4e5f6"}}}}
    _, rules, _ = _mcp(tmp_path, {"config/agent-settings.json": config})
    assert "MCP_HARDCODED_SECRET" in rules


def _main(*argv):
    try:
        return main(list(argv)) or 0
    except SystemExit as stop:
        return stop.code or 0


def test_removed_mentions_do_not_fail_a_gate(tmp_path, monkeypatch):
    """A baseline that still holds the old findings passes every gate."""
    from safeai.analyzers.mcp import analyzer

    root = _repo(tmp_path / "repo", {"package-lock.json": MENTIONS["package-lock.json"],
                                     "settings.json": {"mcpServers": {"docs": NPX}}})
    old, report = tmp_path / "old.json", tmp_path / "new.json"
    with monkeypatch.context() as before:
        before.setattr(analyzer, "defines_mcp", lambda data: True)
        _main("scan", str(root), "--no-registry", "--manifest", str(old))
    assert "package-lock.json" in old.read_text(encoding="utf-8")
    for gate in (["--fail-on-new", "--fail-on", "medium"], ["--fail-on-escalation", "medium"],
                 ["--fail-on-authority-change", "material"]):
        assert _main("scan", str(root), "--no-registry", "--baseline", str(old),
                     "--json", str(report), *gate) == 0, gate
    assert not [f for f in json.loads(report.read_text(encoding="utf-8"))["findings"]
                if f["file"] == "package-lock.json" and f["rule_id"].startswith("MCP_")]
