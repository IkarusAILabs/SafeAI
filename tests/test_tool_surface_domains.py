"""Domain inference for MCP tool names must be token-aware (issue #430).

Substring matching tagged ``get_report`` as GitHub ("repo" in "report"),
``get_profile`` as Filesystem ("file" in "profile") and a ``query`` tool
on a ``github-reader`` server as Databases. These tests pin the
token-boundary behaviour and the true positives it must preserve.
"""

import pytest

from safeai.analysis.tool_surface import _domains_for, build_tool_surface


def _domain_names(text, context=""):
    return [name for name, _label in _domains_for(text, context=context)]


@pytest.mark.parametrize(
    "text",
    [
        "get_report",       # "repo" is a substring of "report"
        "getReport",
        "get-report",
        "generate_reports",
        "get_profile",      # "file" is a substring of "profile"
        "search_storage",   # "rag" is a substring of "storage"
        "get_laws",         # "aws" is a substring of "laws"
        "check_stable",     # "table" is a substring of "stable"
        "run_executive_summary",  # "exec" is a substring of "executive"
    ],
)
def test_substring_lookalikes_do_not_imply_a_domain(text):
    assert _domain_names(text) == []


@pytest.mark.parametrize(
    "text,expected",
    [
        ("list_repos", "github"),
        ("get_repository", "github"),
        ("list_repositories", "github"),
        ("create_pull_request", "github"),
        ("git_clone", "github"),
        ("query_database", "databases"),
        ("db_query", "databases"),
        ("list_tables", "databases"),
        ("read_file", "filesystem"),
        ("fs_read", "filesystem"),
        ("list_directories", "filesystem"),
        ("api_call", "external_apis"),
        ("fetch_url", "external_apis"),
        ("retrieve_documents", "rag"),
        ("embedding_search", "memory"),
        ("listRepos", "github"),
        ("queryDatabase", "databases"),
    ],
)
def test_real_domain_terms_still_match(text, expected):
    assert expected in _domain_names(text)


def test_query_alone_still_implies_databases_without_context():
    # Existing behaviour, pinned by the authority benchmark corpus
    # (unknown/mcp_auth_unresolved: a bare "query" tool).
    assert _domain_names("query") == ["databases"]
    assert _domain_names("query", context="private") == ["databases"]


def test_query_does_not_imply_databases_on_a_github_server():
    assert _domain_names("query", context="github-reader") == []
    # A strong database term in the tool name itself still wins.
    assert _domain_names("query_database", context="github-reader") == ["databases"]


def _capability_names(server_name, tools):
    report = {
        "agent_models": [],
        "mcp_assets": [
            {
                "file": ".mcp.json",
                "servers": [{"name": server_name, "tools": tools}],
            }
        ],
    }
    surface = build_tool_surface(report)
    assert len(surface) == 1
    return {cap["name"] for cap in surface[0]["capabilities"]}


def test_github_reader_surface_has_no_false_positive_domains():
    names = _capability_names("github-reader", ["query", "get_report"])
    assert "databases" not in names
    assert "github" not in names
    assert {"mcp", "mcp_tool:query", "mcp_tool:get_report"} <= names


def test_private_server_query_surface_keeps_databases():
    names = _capability_names("private", ["query"])
    assert "databases" in names
