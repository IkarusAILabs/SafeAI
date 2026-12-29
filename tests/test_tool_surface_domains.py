"""Regression tests for token-aware MCP domain inference (issue #430)."""

import pytest

from safeai.analysis.tool_surface import (
    _domains_for,
    build_tool_surface,
    surface_index,
)


def _mcp_report(server_name, tools, command="npx", args=None, **extra):
    server = {"name": server_name, "tools": tools}
    if command is not None:
        server["command"] = command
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


@pytest.mark.parametrize(
    ("tool_name", "expected_domains"),
    [
        ("get_laws", []),  # aws
        ("check_stable", []),  # table
        ("run_executive_summary", []),  # exec
        ("list_directories", ["filesystem"]),  # plural that must still match
        ("parse_paragraph", []),  # rag
        ("list_capital_cities", []),  # api
        ("check_legitimacy", []),  # git
        ("reposition_window", []),  # repo
    ],
)
def test_lookalike_words_do_not_trigger_domains(tool_name, expected_domains):
    """Issue #442: words that merely contain a domain term keep their own meaning."""
    assert [domain for domain, _ in _domains_for(tool_name)] == expected_domains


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


def test_shell_variants_and_remote_shell_servers_still_match():
    """PR #437 review: powershell, pwsh, zsh, cmd, executor, executes, executing keep shell."""
    for name in (
        "run_powershell",
        "pwsh_run",
        "zsh_eval",
        "cmd_exec",
        "code_executor",
        "executes_script",
        "executing_task",
    ):
        assert "shell" in dict(_domains_for(name)), name

    remote = _mcp_report(
        "remote-runner",
        ["run_powershell", "code_executor"],
        command=None,
        url="https://runner.example.com/mcp",
    )
    caps = _cap_names(remote, "mcp_server:remote-runner")
    assert "shell" in caps


def test_camelcase_acronyms_sqlite_and_webhook_match():
    """PR #437 review: CamelCase splits like SQLite and WebHook still match via adjacent join."""
    assert "databases" in dict(_domains_for("SQLiteQuery"))
    assert "external_apis" in dict(_domains_for("WebHook"))
    assert "external_apis" in dict(_domains_for("registerWebHook"))

    sqlite_server = _mcp_report("SQLite", ["query"], command=None)
    assert "databases" in _cap_names(sqlite_server, "mcp_server:sqlite")


def test_compounds_inflections_and_numbered_names_still_match():
    """PR #437 review: compounds, inflections, and version-numbered names keep their domain."""
    cases = {
        "gmail_send": "email",
        "sendmail": "email",
        "filename": "filesystem",
        "readfile": "filesystem",
        "subdirectory": "filesystem",
        "postgres16": "databases",
        "sqlite3": "databases",
        "runsql": "databases",
        "dbquery": "databases",
        "vectorstore": "memory",
        "indexing": "rag",
        "retrieving": "rag",
        "cloudwatch": "cloud",
    }
    for name, expected_domain in cases.items():
        assert expected_domain in dict(_domains_for(name)), name


def test_bare_api_in_description_does_not_add_external_apis():
    """PR #437 review: prose 'API' in tool descriptions must not trigger external_apis."""
    report = _mcp_report(
        "notes",
        [{"name": "send_note", "description": "Add a note through the notes API"}],
        command=None,
    )
    caps = _cap_names(report, "mcp_server:notes")
    assert "external_apis" not in caps

    # Tool-name API identifiers still match external_apis.
    api_tool_report = _mcp_report(
        "notes",
        [{"name": "api_send_note", "description": "Add a note"}],
        command=None,
    )
    assert "external_apis" in _cap_names(api_tool_report, "mcp_server:notes")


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


def test_query_with_database_server_and_product_context_infers_databases():
    """'query' and database product tools infer databases across common database engines."""
    for server_name, args in (
        ("postgres", ["-y", "@modelcontextprotocol/server-postgres"]),
        ("analytics", ["-y", "@modelcontextprotocol/server-sqlite"]),
        ("bigquery", ["-y", "@x/bigquery-mcp"]),
        ("warehouse", ["-y", "@x/snowflake-mcp"]),
        ("cache", ["-y", "@x/redis-mcp"]),
        ("lake", ["-y", "@x/duckdb-mcp"]),
        ("olap", ["-y", "@x/clickhouse-mcp"]),
        ("baas", ["-y", "@x/supabase-mcp"]),
    ):
        report = _mcp_report(server_name, ["query"], args=args)
        assert "databases" in _cap_names(report, f"mcp_server:{server_name}"), server_name

    # URL-based mongodb server with bare query
    mongo_url = _mcp_report("docs", ["query"], command=None, url="mongodb://localhost/app")
    assert "databases" in _cap_names(mongo_url, "mcp_server:docs")

    # Direct database product tool names
    for tool_name in ("mongodb_find", "dynamodb_scan", "bigquery_run", "run_sql_query"):
        assert "databases" in dict(_domains_for(tool_name)), tool_name


def test_database_context_from_asset_aliases_and_env_keys():
    """PR #437 review: top-level asset resources/endpoints, cmd/arguments, and env key names."""
    # Top-level tools + top-level resources (unnamed server -> unattributed)
    top_level_report = {
        "agent_models": [],
        "mcp_assets": [
            {
                "file": ".mcp.json",
                "tools": ["query"],
                "resources": [{"uri": "postgres://h/db"}],
            }
        ],
    }
    assert "databases" in _cap_names(top_level_report, "unknown:unattributed")

    # Top-level endpoints with named server inheriting asset tools
    top_endpoint_report = {
        "agent_models": [],
        "mcp_assets": [
            {
                "file": ".mcp.json",
                "servers": [{"name": "reader"}],
                "tools": ["query"],
                "endpoints": ["https://clickhouse.internal/mcp"],
            }
        ],
    }
    assert "databases" in _cap_names(top_endpoint_report, "mcp_server:reader")

    # cmd / arguments aliases
    cmd_report = _mcp_report("svc", ["query"], command=None, cmd="server-postgres")
    assert "databases" in _cap_names(cmd_report, "mcp_server:svc")

    arguments_report = _mcp_report(
        "svc2", ["query"], command=None, arguments=["-y", "@x/mariadb-mcp"],
    )
    assert "databases" in _cap_names(arguments_report, "mcp_server:svc2")

    # env key names count (never env values)
    env_key_report = _mcp_report(
        "svc3", ["query"], command=None, env={"POSTGRES_URL": "${POSTGRES_URL}"},
    )
    assert "databases" in _cap_names(env_key_report, "mcp_server:svc3")

    env_val_only_report = _mcp_report(
        "svc4", ["query"], command=None, env={"API_TOKEN": "postgres://not-a-key"},
    )
    assert "databases" not in _cap_names(env_val_only_report, "mcp_server:svc4")


def test_ordinary_words_in_descriptions_do_not_add_domains():
    """PR #437 review: identifier-only terms must not match a description."""
    for description in (
        "Add a note to the user record in the db",
        "Send a digest of recent git activity",
        "Open it with the cmd key",
        "Load the pg document",
        "Ask the oracle",
        "List every spanner in the toolbox",
        "Set the tempo to presto",
        "Summarise a pull request",
        "Show the notes API",
        "Fix the web hook",
    ):
        got = {domain for domain, _ in _domains_for(f"do_it {description}", tool_name="do_it")}
        # "request" is a general term and matched before this change too.
        assert got <= ({"external_apis"} if "request" in description else set()), description


def test_product_families_keep_their_domain():
    """PR #437 review: products named after a domain stem are still detected."""
    cases = {
        "cloudflare_list_workers": "cloud",
        "cloudinary_upload": "cloud",
        "awscli_run": "cloud",
        "airtable_list_records": "databases",
        "mysqldump": "databases",
        "sqlcmd": "databases",
        "execsql": "databases",
        "couchdb_get": "databases",
        "browserbase_session_create": "browser",
        "browserless_run": "browser",
        "mailgun_send": "email",
        "mailchimp_list": "email",
        "pgvector_search": "memory",
        "knowledgebase_search": "rag",
        "commandline_run": "shell",
        "dockerfile_lint": "filesystem",
        "githubapi_call": "github",
        "slackbot_post": "slack",
        "httpx_get": "external_apis",
    }
    for name, expected_domain in cases.items():
        assert expected_domain in dict(_domains_for(name)), name
    assert "shell" in dict(_domains_for("execsql"))
    for name in ("get_profile", "list_executives", "imdb_search", "is_portable"):
        assert _domains_for(name) == [], name


def test_query_on_named_database_providers_infers_databases():
    """PR #437 review: ambiguous product names count as context, not on their own."""
    for provider in (
        "databricks", "neon", "planetscale", "turso", "timescaledb", "libsql",
        "couchbase", "prisma", "motherduck", "airtable",
    ):
        report = _mcp_report(provider, ["query"], command=None)
        assert "databases" in _cap_names(report, f"mcp_server:{provider}"), provider
    assert _domains_for("neon_sign_on") == []
