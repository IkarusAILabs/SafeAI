"""Regression tests for whole-word access-mode inference (issue #445)."""

import pytest

from safeai.analysis.tool_surface import (
    _mode_from_tool_name,
    build_tool_surface,
    surface_index,
)


@pytest.mark.parametrize(
    "tool_name",
    [
        "document_retrieval",
        "get_address",
        "getAddress",
        "postgres_list",
        "get_settings",
        "getSettings",
        "compute_total",
        "dropdown_options",
        "get_executive_summary",
        "fetch_dataset",
        "list_presets",
        "read_output",
        "recommend_items",
        "getaddress",
        "runtime_info",
        "check_throughput",
        "read_input",
        "offset_query",
        "asset_list",
    ],
)
def test_read_only_lookalike_names_stay_read(tool_name):
    """Lookalike substrings inside unrelated words must not escalate access mode."""
    assert _mode_from_tool_name(tool_name) == "read"


@pytest.mark.parametrize(
    ("tool_name", "expected_mode"),
    [
        ("execute", "execute"),
        ("execute_sql", "execute"),
        ("running", "execute"),
        ("evaluate", "execute"),
        ("runCommand", "execute"),
        ("evalCode", "execute"),
        ("powershell", "execute"),
        ("execsql", "execute"),
        ("runsql", "execute"),
        ("runcommand", "execute"),
        ("executesql", "execute"),
        ("shellexec", "execute"),
        ("deleted", "mutate"),
        ("deleteFile", "mutate"),
        ("deletefile", "mutate"),
        ("deleteuser", "mutate"),
        ("droptable", "mutate"),
        ("deleter", "mutate"),
        ("remover", "mutate"),
        ("remove_item", "mutate"),
        ("dropTable", "mutate"),
        ("terminateSession", "mutate"),
        ("creates", "write"),
        ("createRecord", "write"),
        ("writefile", "write"),
        ("sendmail", "write"),
        ("sendemail", "write"),
        ("uploadfile", "write"),
        ("uploader", "write"),
        ("installer", "write"),
        ("setConfig", "write"),
        ("uploadArtifact", "write"),
        ("reset_cache", "write"),
    ],
)
def test_real_verb_inflections_and_camelcase_keep_mode(tool_name, expected_mode):
    """Legitimate verbs, inflections, and camelCase/compound forms keep their mode."""
    assert _mode_from_tool_name(tool_name) == expected_mode


def test_mcp_tool_surface_reports_read_only_for_lookalike_tools():
    """End-to-end tool_surface attribution assigns read mode to lookalike MCP tools."""
    report = {
        "agent_models": [],
        "mcp_assets": [
            {
                "file": ".mcp.json",
                "servers": [
                    {
                        "name": "reader",
                        "tools": [
                            "document_retrieval",
                            "get_address",
                            "postgres_list",
                            "get_settings",
                            "compute_total",
                            "dropdown_options",
                        ],
                    }
                ],
            }
        ],
    }
    entry = surface_index(build_tool_surface(report))["mcp_server:reader"]
    modes = {cap["name"]: cap["access_mode"] for cap in entry["capabilities"]}
    assert modes["mcp"] == "read"
    for name in (
        "mcp_tool:document_retrieval",
        "mcp_tool:get_address",
        "mcp_tool:postgres_list",
        "mcp_tool:get_settings",
        "mcp_tool:compute_total",
        "mcp_tool:dropdown_options",
    ):
        assert modes[name] == "read"
