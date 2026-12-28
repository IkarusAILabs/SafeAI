import json

from safeai.analyzers.mcp.analyzer import MCPAnalyzer


def _run_mcp_json(payload: dict) -> list[dict]:
    return MCPAnalyzer().run({".mcp.json": json.dumps(payload)}, rules=[], agent_models=[])


def _auth_required_missing(findings: list[dict]) -> bool:
    return any(
        f["rule_id"] == "MCP_SCHEMA_REQUIRED" and f["affected_object"] == "auth"
        for f in findings
    )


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


def test_every_server_with_own_auth_has_no_auth_findings_or_schema_error():
    findings = _run_mcp_json(
        {"mcpServers": {"a": {"url": "https://a.example/mcp", "auth": {"type": "oauth"}}}}
    )
    assert not any(f["rule_id"] in {"MCP_AUTH_MISSING", "MCP_AUTH_WEAK"} for f in findings)
    assert not _auth_required_missing(findings)
    # Other required schema fields are still enforced.
    assert any(
        f["rule_id"] == "MCP_SCHEMA_REQUIRED" and f["affected_object"] == "permissions"
        for f in findings
    )


def test_one_server_with_auth_and_one_without_flags_only_missing_server():
    findings = _run_mcp_json(
        {
            "mcpServers": {
                "a": {"url": "https://a.example/mcp", "auth": {"type": "oauth"}},
                "b": {"url": "https://b.example/mcp"},
            }
        }
    )
    missing = [f for f in findings if f["rule_id"] == "MCP_AUTH_MISSING"]
    assert len(missing) == 1
    assert "b" in missing[0]["message"]
    assert missing[0]["affected_object"] == "b"
    assert missing[0]["severity"] == "high"
    assert _auth_required_missing(findings)


def test_server_auth_none_overrides_top_level_auth():
    findings = _run_mcp_json(
        {
            "auth": {"type": "oauth"},
            "mcpServers": {"a": {"url": "https://a.example/mcp", "auth": "none"}},
        }
    )
    weak = [f for f in findings if f["rule_id"] == "MCP_AUTH_WEAK"]
    assert len(weak) == 1
    assert "a" in weak[0]["message"]
    assert weak[0]["affected_object"] == "a"
    assert weak[0]["severity"] == "high"
    assert not any(f["rule_id"] == "MCP_AUTH_MISSING" for f in findings)


def test_no_auth_anywhere_reports_each_server_and_schema_required():
    findings = _run_mcp_json(
        {
            "mcpServers": {
                "alpha": {"url": "https://alpha.example/mcp"},
                "beta": {"url": "https://beta.example/mcp"},
            }
        }
    )
    missing = [f for f in findings if f["rule_id"] == "MCP_AUTH_MISSING"]
    assert [f["affected_object"] for f in missing] == ["alpha", "beta"]
    assert all(f["affected_object"] in f["message"] for f in missing)
    assert _auth_required_missing(findings)


def test_empty_mcp_servers_keeps_file_level_missing_auth():
    findings = _run_mcp_json({"mcpServers": {}})
    missing = [f for f in findings if f["rule_id"] == "MCP_AUTH_MISSING"]
    assert len(missing) == 1
    assert missing[0]["affected_object"] == "auth"
    assert _auth_required_missing(findings)


def test_falsy_server_auth_overrides_top_level_auth():
    findings = _run_mcp_json(
        {
            "auth": {"type": "oauth"},
            "mcpServers": {
                "null_srv": {"url": "https://n.example/mcp", "auth": None},
                "empty_srv": {"url": "https://e.example/mcp", "auth": ""},
                "false_srv": {"url": "https://f.example/mcp", "auth": False},
                "ok_srv": {"url": "https://o.example/mcp"},
            },
        }
    )
    missing = [f for f in findings if f["rule_id"] == "MCP_AUTH_MISSING"]
    assert [f["affected_object"] for f in missing] == ["empty_srv", "false_srv", "null_srv"]
    assert not any(f["rule_id"] == "MCP_AUTH_WEAK" for f in findings)


def test_authentication_alias_at_top_and_server_level():
    findings = _run_mcp_json(
        {
            "authentication": {"type": "oauth"},
            "mcpServers": {
                "inherits": {"url": "https://i.example/mcp"},
                "disabled": {"url": "https://d.example/mcp", "authentication": "none"},
            },
        }
    )
    weak = [f for f in findings if f["rule_id"] == "MCP_AUTH_WEAK"]
    assert len(weak) == 1
    assert weak[0]["affected_object"] == "disabled"
    assert not any(f["rule_id"] == "MCP_AUTH_MISSING" for f in findings)

    per_server_only = _run_mcp_json(
        {
            "mcpServers": {
                "svc": {"url": "https://s.example/mcp", "authentication": {"type": "bearer"}},
            }
        }
    )
    assert not any(f["rule_id"] in {"MCP_AUTH_MISSING", "MCP_AUTH_WEAK"} for f in per_server_only)
    assert not _auth_required_missing(per_server_only)


def test_mixed_servers_and_non_dict_entry():
    findings = _run_mcp_json(
        {
            "mcpServers": {
                "bad_entry": "not-a-dict",
                "missing": {"url": "https://m.example/mcp"},
                "valid": {"url": "https://v.example/mcp", "auth": {"type": "oauth"}},
                "weak": {"url": "https://w.example/mcp", "auth": "anonymous"},
            }
        }
    )
    missing = [f["affected_object"] for f in findings if f["rule_id"] == "MCP_AUTH_MISSING"]
    weak = [f["affected_object"] for f in findings if f["rule_id"] == "MCP_AUTH_WEAK"]
    assert missing == ["bad_entry", "missing"]
    assert weak == ["weak"]
    assert _auth_required_missing(findings)
