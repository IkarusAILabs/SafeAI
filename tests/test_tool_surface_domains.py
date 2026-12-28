"""Regression tests for token-aware MCP domain inference (issue #430)."""

from safeai.analysis.tool_surface import (
    _domains_for,
    build_tool_surface,
    surface_index,
)


def _mcp_report(server_name, tools, command="npx", args=None, **extra):
    server = {"name": server_name, "command": command, "tools": tools}
    if args is not None:
        server["args"] = args
    server.update(extra)
    return {
        "agent_models": [],
        "mcp_assets": [{"file": ".mcp.json", "servers": [server]}],
    }


def _cap_names(report, tool_key):
    entry = surface_index(build_tool_surface(report))[tool_key]
    return {cap["name"] for cap in entry["capabilities"]}


def test_get_report_does_not_match_github_domain():
    """Issue #430 repro 1: 'repo' inside 'report' must not trigger github."""
    assert _domains_for("get_report") == []
    assert _domains_for("generateReport") == []
    caps = _cap_names(_mcp_report("analytics", ["get_report"]), "mcp_server:analytics")
    assert "github" not in caps


def test_substring_collisions_do_not_trigger_false_domains():
    """Whole-token matching prevents unrelated words containing domain substrings."""
    assert _domains_for("read_storage") == []
    assert _domains_for("check_portable_status") == []
    assert _domains_for("get_thumbnail") == []
    assert _domains_for("get_profile") == []
    assert _domains_for("digital_signature") == []
    assert _domains_for("rapid_check") == []


def test_true_positive_domain_terms_still_match():
    """Token-aware matching keeps legitimate snake_case, kebab-case, camelCase, and plurals."""
    assert dict(_domains_for("get_repo")) == {"github": "GitHub"}
    assert dict(_domains_for("list_repos")) == {"github": "GitHub"}
    assert "github" in dict(_domains_for("create_pull_request"))
    assert "github" in dict(_domains_for("createPullRequest"))
    assert dict(_domains_for("git_clone")) == {"github": "GitHub"}
    assert dict(_domains_for("fs_read")) == {"filesystem": "Filesystem"}
    assert dict(_domains_for("read_files")) == {"filesystem": "Filesystem"}
    assert dict(_domains_for("s3_list_buckets")) == {"cloud": "Cloud"}
    assert dict(_domains_for("fetch_url")) == {"external_apis": "External APIs"}
    assert dict(_domains_for("api_call")) == {"external_apis": "External APIs"}
    assert dict(_domains_for("execute_sql")) == {
        "shell": "Shell",
        "databases": "Databases",
    }
    assert dict(_domains_for("db_read")) == {"databases": "Databases"}
    assert dict(_domains_for("retrieve_docs")) == {"rag": "RAG"}


def test_generic_query_on_non_database_server_does_not_infer_databases():
    """Issue #430 repro 2: github-reader exposing 'query' must not infer databases."""
    report = _mcp_report(
        "github-reader",
        ["query"],
        args=["-y", "@example/github-reader"],
    )
    caps = _cap_names(report, "mcp_server:github-reader")
    assert "databases" not in caps
    assert "mcp_tool:query" in caps


def test_query_with_database_server_context_still_infers_databases():
    """'query' still infers databases when the server or tool itself signals a database."""
    pg_report = _mcp_report(
        "postgres",
        ["query"],
        args=["-y", "@modelcontextprotocol/server-postgres"],
    )
    assert "databases" in _cap_names(pg_report, "mcp_server:postgres")

    sqlite_report = _mcp_report(
        "analytics",
        ["query"],
        args=["-y", "@modelcontextprotocol/server-sqlite"],
    )
    assert "databases" in _cap_names(sqlite_report, "mcp_server:analytics")

    sql_tool_report = _mcp_report("generic", ["run_sql_query"])
    assert "databases" in _cap_names(sql_tool_report, "mcp_server:generic")
