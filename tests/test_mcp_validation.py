import json

import pytest

from safeai.analyzers.mcp.analyzer import MCPAnalyzer
from safeai.kya.fingerprints import fingerprint_finding


def test_mcp_validation_findings_for_missing_auth_and_permissions():
    file_cache = {
        "mcp.json": '{"mcp": {"servers": [{"name": "s1"}], "tools": ["exec"], "resources": [], "transports": ["http"]}}'
    }
    findings = MCPAnalyzer().run(file_cache, rules=[], agent_models=[])
    rule_ids = {f["rule_id"] for f in findings}
    assert "MCP_AUTH_MISSING" in rule_ids
    assert "MCP_PERMISSIONS_MISSING" in rule_ids
    assert "MCP_DANGEROUS_TOOL" in rule_ids
    assert "MCP_SCHEMA_REQUIRED" in rule_ids


def test_mcp_assets_embedded_in_summary_finding():
    file_cache = {"mcp.yaml": "mcp:\n  version: '1.1'\n  servers: []\n  tools: []\n  resources: []\n  transports: ['stdio']\n  auth: token\n  permissions: {}\n"}
    findings = MCPAnalyzer().run(file_cache, rules=[], agent_models=[])
    summary = next(f for f in findings if f["rule_id"] == "MCP_ASSETS_DISCOVERED")
    assert isinstance(summary.get("mcp_assets"), list)
    assert "1.1" in summary.get("schema_versions", [])


_OAUTH = {"type": "oauth"}
_FILE_MISSING = ("MCP_AUTH_MISSING", "MCP configuration does not define authentication")
_FILE_WEAK = ("MCP_AUTH_WEAK", "MCP authentication is weak or disabled")


def _missing(name):
    return ("MCP_AUTH_MISSING", f"MCP server does not define authentication: {name}")


def _weak(name):
    return ("MCP_AUTH_WEAK", f"MCP server authentication is weak or disabled: {name}")


def _scan(config):
    return MCPAnalyzer().run({".mcp.json": json.dumps(config)}, rules=[], agent_models=[])


def _auth_findings(config):
    return [(f["rule_id"], f["message"]) for f in _scan(config) if f["rule_id"].startswith("MCP_AUTH_")]


@pytest.mark.parametrize("file_auth, servers, expected", [
    # The four cases from issue #450.
    (None, {"a": {"auth": _OAUTH}, "b": {"auth": _OAUTH}}, []),
    (None, {"a": {"auth": _OAUTH}, "b": {}}, [_missing("b")]),
    (_OAUTH, {"a": {"auth": "none"}, "b": {}}, [_weak("a")]),
    (None, {"a": {}, "b": {}}, [_FILE_MISSING]),
    # A server without its own auth uses the file's.
    (_OAUTH, {"a": {}, "b": {"auth": _OAUTH}}, []),
    ("none", {"a": {}, "b": {"auth": _OAUTH}}, [_FILE_WEAK]),
    ("none", {"a": {"auth": _OAUTH}}, []),
    # Other spellings and values.
    (None, {"a": {"authentication": _OAUTH}}, []),
    (_OAUTH, {"a": {"auth": "Disabled"}}, [_weak("a")]),
    (_OAUTH, {"a": {"auth": False}}, [_weak("a")]),
    (_OAUTH, {"a": {"auth": ""}, "b": {"auth": None}}, []),
    (None, {"a": {"auth": "none"}, "b": {}}, [_weak("a"), _missing("b")]),
    (None, {}, [_FILE_MISSING]),
])
def test_auth_is_checked_per_server(file_auth, servers, expected):
    config = {"mcpServers": servers}
    if file_auth is not None:
        config["auth"] = file_auth
    assert _auth_findings(config) == expected


def test_server_list_entries_without_a_name_are_numbered():
    config = {"servers": [{"auth": _OAUTH}, {"url": "https://b.example/mcp"}]}
    assert _auth_findings(config) == [_missing("#2")]


@pytest.mark.parametrize("servers, required", [
    ({"a": {"auth": _OAUTH}}, False),
    ({"a": {"auth": _OAUTH}, "b": {}}, True),
    ({}, True),
])
def test_schema_needs_file_auth_only_when_a_server_lacks_its_own(servers, required):
    messages = {f["message"] for f in _scan({"mcpServers": servers})}
    assert ("Missing required MCP field: auth" in messages) is required


def test_auth_findings_for_different_servers_have_different_fingerprints():
    findings = _scan({"mcpServers": {"a": {"auth": "none"}, "b": {"auth": "none"}}})
    weak = [fingerprint_finding(f) for f in findings if f["rule_id"] == "MCP_AUTH_WEAK"]
    assert len(weak) == len(set(weak)) == 2


def test_auth_evidence_names_the_server_but_not_the_auth_value():
    findings = _scan({"auth": _OAUTH, "mcpServers": {"a": {"auth": "anonymous"}}})
    weak = next(f for f in findings if f["rule_id"] == "MCP_AUTH_WEAK")
    assert "server=a" in weak["evidence"]
    assert "anonymous" not in weak["evidence"]


def test_vscode_mcp_jsonc_parses_comments_and_trailing_commas():
    jsonc = """// servers for this project
{
  "servers": {
    /* local filesystem server */
    "files": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"],
    },
  }
}
"""
    plain = """{
  "servers": {
    "files": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"]
    }
  }
}
"""
    jsonc_findings = MCPAnalyzer().run({".vscode/mcp.json": jsonc}, rules=[], agent_models=[])
    plain_findings = MCPAnalyzer().run({".vscode/mcp.json": plain}, rules=[], agent_models=[])

    jsonc_summary = next(f for f in jsonc_findings if f["rule_id"] == "MCP_ASSETS_DISCOVERED")
    plain_summary = next(f for f in plain_findings if f["rule_id"] == "MCP_ASSETS_DISCOVERED")

    assert jsonc_summary["mcp_assets"][0]["kind"] == "mcp_config"
    assert jsonc_summary["mcp_assets"][0]["servers"] == plain_summary["mcp_assets"][0]["servers"]
    assert [f["line"] for f in jsonc_findings] == [f["line"] for f in plain_findings]


def test_mcp_jsonc_preserves_comment_sequences_inside_quoted_strings():
    jsonc = """{
  // comment before servers
  "servers": {
    "remote": {
      "url": "https://example.com/mcp", // inline comment
      "description": "keep /* block */ and // line markers inside strings",
    },
  }
}
"""
    findings = MCPAnalyzer().run({".vscode/mcp.json": jsonc}, rules=[], agent_models=[])
    summary = next(f for f in findings if f["rule_id"] == "MCP_ASSETS_DISCOVERED")
    asset = summary["mcp_assets"][0]
    assert asset["kind"] == "mcp_config"
    assert asset["servers"][0]["url"] == "https://example.com/mcp"
    assert asset["servers"][0]["description"] == "keep /* block */ and // line markers inside strings"


@pytest.mark.parametrize("broken", [
    '{"servers": {',
    '/* unterminated comment\n{"servers": {}}',
    '{"servers": [,]}',
    '{"servers": [1, ,]}',
])
def test_mcp_broken_json_still_falls_back_to_reference(broken):
    findings = MCPAnalyzer().run({".vscode/mcp.json": broken}, rules=[], agent_models=[])
    summary = next(f for f in findings if f["rule_id"] == "MCP_ASSETS_DISCOVERED")
    assert summary["mcp_assets"][0]["kind"] == "mcp_reference"
