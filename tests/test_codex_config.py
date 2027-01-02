"""Scanner and CLI regressions for repository-local Codex config."""

import json
import os
from pathlib import Path
from textwrap import dedent

import pytest

from safeai.cmd.cli import main
from safeai.engine.file_discovery import discover_files
from safeai.engine.orchestrator import collect_files, run_scan
from safeai.frameworks.codex import is_codex_config_file
from safeai.kya.assurance import COMPLETE, INCOMPLETE, NOTHING_ANALYSED
from safeai.kya.policy import evaluate_policy, load_policy

FIXTURE = Path(__file__).parent / "fixtures" / "codex" / "representative"
APPROVAL = "CODEX_APPROVAL_DISABLED"
SANDBOX = "CODEX_SANDBOX_DISABLED"


def _config(project, content):
    path = project / ".codex" / "config.toml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dedent(content).lstrip("\n"), encoding="utf-8")
    return path


def _rules(report):
    return {finding["rule_id"] for finding in report["findings"]}


def _server_surface(report):
    return {
        entry["tool"]["name"]: {cap["name"]: cap["access_mode"] for cap in entry["capabilities"]}
        for entry in report["tool_surface"] if entry["tool"]["kind"] == "mcp_server"
    }


def _symlink(link, target):
    try:
        link.symlink_to(target)
    except (NotImplementedError, OSError):
        pytest.skip("Symlinks are unavailable")


def test_representative_codex_config():
    report = run_scan(FIXTURE)
    assert report["files_scanned"] == 1
    assert report["detected_frameworks"] == ["codex"]
    assert report["diagnostics"] == []
    assert report["analysis_completeness"]["status"] == COMPLETE
    permissions = {finding["rule_id"]: finding for finding in report["findings"]
                   if finding["rule_id"].startswith("CODEX_")}
    assert set(permissions) == {APPROVAL, SANDBOX}
    assert permissions[APPROVAL]["line"] == 1
    assert permissions[SANDBOX]["line"] == 2
    assert permissions[APPROVAL]["file"] == ".codex/config.toml"

    asset, = report["mcp_assets"]
    assert asset["remote"] is True
    files, remote = asset["servers"]
    assert (files["name"], files["command"]) == ("files", "npx")
    assert files["transport"] == "stdio"
    assert remote["name"] == "remote"
    assert remote["url"] == "https://mcp.example.test"
    assert remote["transport"] == "streamable-http"
    assert remote["auth"] == "configured bearer token reference"
    assert remote["enabled_tools"] == ["list", "edit"]
    assert remote["disabled_tools"] == ["edit"]
    assert remote["tool_approval_modes"] == {"list": "approve"}
    assert remote["default_tools_approval_mode"] == "prompt"
    assert "MCP_AUTH_MISSING" not in _rules(report)
    assert report["agent_models"][0]["data"]["disabled_mcp_servers"] == ["offline"]
    surface = _server_surface(report)
    assert set(surface) == {"files", "remote"}
    assert surface["remote"] == {"mcp": "read"}


@pytest.mark.parametrize(("config", "findings"), [
    ('approval_policy = "never"\nsandbox_mode = "read-only"', {APPROVAL}),
    ('approval_policy = "on-request"\nsandbox_mode = "danger-full-access"', {SANDBOX}),
    ('approval_policy = "on-request"\nsandbox_mode = "workspace-write"', set()),
    ('approval_policy = "on-failure"', set()),
    ('approval_policy = { granular = { sandbox_approval = true } }', set()),
    ('model = "example"', set()),
    ('default_permissions = ":danger-full-access"', set()),
    ('', set()),
])
def test_settings_are_independent_and_explicit(tmp_path, config, findings):
    _config(tmp_path, config)
    report = run_scan(tmp_path)
    assert _rules(report) & {APPROVAL, SANDBOX} == findings
    assert report["mcp_assets"] == []
    assert report["analysis_completeness"]["status"] == COMPLETE


def test_discovery_is_path_specific(tmp_path):
    root = _config(tmp_path, "")
    nested = _config(tmp_path / "nested", "")
    excluded = _config(tmp_path / "excluded", "")
    _config(tmp_path / ".git", "")
    _config(tmp_path / "large", "#" * (2 * 1024 * 1024 + 1))
    (tmp_path / "config.toml").write_text('approval_policy = "never"', encoding="utf-8")
    (root.parent / "other.toml").write_text('approval_policy = "never"', encoding="utf-8")

    expected = sorted(map(str, [root, nested]))
    discovered, skipped = discover_files(tmp_path, excluded_paths=[excluded])
    assert discovered == collect_files(tmp_path, excluded_paths=[excluded]) == expected
    assert skipped["unsupported file type .toml"] == 2
    assert skipped["larger than the 2 MiB read limit"] == 1
    report = run_scan(tmp_path, excluded_paths=[excluded])
    assert {model["file"] for model in report["agent_models"]} == {
        ".codex/config.toml", "nested/.codex/config.toml",
    }
    assert is_codex_config_file(r"repo\nested\.codex\config.toml")
    assert not is_codex_config_file(r"repo\other.codex\config.toml")


def test_codex_symlinks_respect_containment_and_keep_source_private(tmp_path):
    project = tmp_path / "project"
    root = _config(project, 'approval_policy = "never"\nsecret = "Y3aliasSecret749"')
    outside = _config(tmp_path / "outside", 'sandbox_mode = "danger-full-access"')
    nested = project / "nested" / ".codex"
    nested.mkdir(parents=True)
    _symlink(nested / "config.toml", outside)
    _symlink(project / "alias.json", root)
    _symlink(project / "requirements.txt", root)

    for files in (collect_files(project), discover_files(project)[0]):
        assert str(nested / "config.toml") not in files
    report = run_scan(project)
    assert report["files_scanned"] == 1
    assert report["skipped_files"]["outside scan root (symlink or path traversal)"] == 1
    assert report["skipped_files"]["alias of a Codex configuration"] == 1
    assert _rules(report) & {APPROVAL, SANDBOX} == {APPROVAL}
    assert "y3aliassecret749" not in json.dumps(report).lower()


def test_codex_hardlinks_keep_credentials_out_of_scan_and_cli_exports(tmp_path, capsys):
    project = tmp_path / "project"
    secret = "reviewonlyvalue123"
    config = _config(project, f'''
        [mcp_servers.demo]
        command = "fixture"
        env = {{ OPAQUE = "{secret}" }}
    ''')
    try:
        os.link(config, project / "requirements.txt")
        os.link(config, project / "alias.json")
        os.link(config, project / "alias.tf")
    except (NotImplementedError, OSError):
        pytest.skip("Hard links are unavailable")

    report = run_scan(project)
    assert report["files_scanned"] == 1
    assert report["skipped_files"]["alias of a Codex configuration"] == 1
    assert report["dependencies"] == []
    assert report["diagnostics"] == []
    assert report["mcp_assets"][0]["servers"][0]["env"] == {"OPAQUE": "***MASKED***"}
    assert secret not in json.dumps(report)

    excluded = run_scan(project, excluded_paths=[config])
    assert excluded["files_scanned"] == 0
    assert excluded["dependencies"] == []
    assert secret not in json.dumps(excluded)

    exports, outputs = _export_options(tmp_path)
    assert main(["scan", str(project), "--no-registry", "--all-findings", "--verbose", *exports]) == 0
    terminal = capsys.readouterr()
    assert secret not in terminal.out + terminal.err
    for path in outputs:
        assert secret not in path.read_text(encoding="utf-8"), path.name


def test_hardlink_to_excluded_codex_config_cannot_leak_through_dependencies(tmp_path, capsys):
    project = tmp_path / "project"
    secret = "reviewonlyvalue123"
    config = _config(project / "build", f'''
        [mcp_servers.demo]
        command = "fixture"
        env = {{ OPAQUE = "{secret}" }}
    ''')
    try:
        os.link(config, project / "requirements.txt")
    except (NotImplementedError, OSError):
        pytest.skip("Hard links are unavailable")
    (project / "agent.py").write_text("pass\n", encoding="utf-8")

    assert collect_files(project) == [str(project / "agent.py")]
    report = run_scan(project)
    assert report["files_scanned"] == 1
    assert report["detected_frameworks"] == []
    assert report["dependencies"] == []
    assert report["diagnostics"] == [{
        "file": "requirements.txt",
        "stage": "source_excluded",
        "kind": "unclassified_hardlink",
        "error": "Skipped a multiply linked file whose other paths could not be classified",
    }]
    assert report["analysis_completeness"]["status"] == INCOMPLETE
    assert report["analysis_completeness"]["files_collected"] == 2
    assert report["analysis_completeness"]["files_read"] == 1
    assert secret not in json.dumps(report)

    exports, outputs = _export_options(tmp_path)
    assert main(["scan", str(project), "--no-registry", "--all-findings", *exports]) == 0
    terminal = capsys.readouterr()
    assert "requirements.txt (source_excluded)" in terminal.err
    assert secret not in terminal.out + terminal.err
    for path in outputs:
        assert secret not in path.read_text(encoding="utf-8"), path.name


def test_unclassified_hardlinks_skip_generic_readers_and_keep_normal_inputs(tmp_path, monkeypatch):
    config = _config(tmp_path / "build", 'approval_policy = "never"')
    aliases = [tmp_path / name for name in ("alias.py", "alias.yaml", "alias.ts")]
    try:
        for alias in aliases:
            os.link(config, alias)
    except (NotImplementedError, OSError):
        pytest.skip("Hard links are unavailable")

    (tmp_path / "requirements.txt").write_text("requests==2.32.0\n", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text('[project]\ndependencies = ["langchain"]\n', encoding="utf-8")
    (tmp_path / "Pipfile").mkdir()  # A directory's link count does not describe a manifest.
    (tmp_path / ".mcp.json").write_text(json.dumps({"mcpServers": {
        "normal": {"command": "fixture"},
    }}), encoding="utf-8")

    open_file = open

    def check_open(path, *args, **kwargs):
        if isinstance(path, (str, os.PathLike)):
            assert Path(path) not in [config, *aliases], f"Protected source was opened: {path}"
        return open_file(path, *args, **kwargs)

    monkeypatch.setattr("builtins.open", check_open)
    report = run_scan(tmp_path)
    assert report["dependencies"] == ["langchain", "requests"]
    assert {server["name"] for asset in report["mcp_assets"] for server in asset["servers"]} == {"normal"}
    assert [item["file"] for item in report["diagnostics"]] == ["alias.py", "alias.ts", "alias.yaml"]
    assert report["analysis_completeness"]["status"] == INCOMPLETE


def test_bad_field_types_keep_valid_siblings(tmp_path):
    _config(tmp_path, '''
        approval_policy = { granular = { sandbox_approval = "wrong" } }
        sandbox_mode = "danger-full-access"

        [mcp_servers.bad]
        command = 42

        [mcp_servers.disabled_wrong_type]
        command = "stdio"
        enabled = "false"

        [mcp_servers.tools_wrong_type]
        command = "stdio"
        enabled_tools = [false]

        [mcp_servers.timeout_wrong_type]
        url = "https://mcp.example.test/mcp"
        startup_timeout_sec = "synthetic-value-749"

        [mcp_servers.good]
        url = "https://mcp.example.test/mcp"
        http_headers = { Authorization = "Bearer example" }
    ''')
    report = run_scan(tmp_path)
    assert _rules(report) & {APPROVAL, SANDBOX} == {SANDBOX}
    assert set(_server_surface(report)) == {"good"}
    assert [d["kind"] for d in report["diagnostics"]].count("codex_field_type_error") == 4
    assert [d["kind"] for d in report["diagnostics"]].count("codex_invalid_setting") == 1
    assert "synthetic-value-749" not in json.dumps(report)
    assert report["analysis_completeness"]["status"] == INCOMPLETE
    assert any("analysed in part" in note for note in report["assurance_boundary"]["coverage_notes"])


@pytest.mark.parametrize("config", [
    'mcp_servers = []',
    'sandbox_mode = false',
    'sandbox_mode = "workspace_write"',
    'approval_policy = "never-ask"',
    'approval_policy = { granular = { unsupported = true } }',
    '[mcp_servers]\nbad = 42',
])
def test_invalid_values_are_coverage_gaps(tmp_path, config):
    _config(tmp_path, config)
    report = run_scan(tmp_path)
    assert len(report["diagnostics"]) == 1
    assert report["analysis_completeness"]["status"] == INCOMPLETE
    assert not report["mcp_assets"]
    assert not _rules(report) & {APPROVAL, SANDBOX}


@pytest.mark.parametrize("fields", [
    'startup_timeout_ms = true',
    'tool_timeout_sec = nan',
    'startup_readiness = "later"',
    'supports_parallel_tool_calls = "true"',
    'tool_input_schema_max_bytes = 1.5',
    'omit_tools_from = ["invalid"]',
    'oauth = { callback_port = false }',
    'tools = { lookup = { output_token_limit = false } }',
    'tools = { lookup = { approval_mode = "invalid" } }',
])
def test_mcp_option_types_and_values_are_checked(tmp_path, fields):
    _config(tmp_path, '[mcp_servers.remote]\nurl = "https://mcp.example.test/mcp"\n' + fields)
    report = run_scan(tmp_path)
    assert len(report["diagnostics"]) == 1
    assert report["analysis_completeness"]["status"] == INCOMPLETE
    assert not report["mcp_assets"]


@pytest.mark.parametrize("fields", ['http_headers = { Authorization = "" }',
                                     'env_http_headers = { Authorization = " " }'])
def test_blank_authorization_has_no_authentication_evidence(tmp_path, fields):
    _config(tmp_path, '[mcp_servers.remote]\nurl = "https://mcp.example.test/mcp"\n' + fields)
    report = run_scan(tmp_path)
    assert "MCP_AUTH_MISSING" in _rules(report)
    assert "auth" not in report["mcp_assets"][0]["servers"][0]


def test_http_header_helper_is_unknown_authentication(tmp_path, monkeypatch):
    def unexpected_command(*args, **kwargs):
        pytest.fail("Static analysis attempted to execute a process")

    monkeypatch.setattr("subprocess.Popen", unexpected_command)
    _config(tmp_path, '''
        [mcp_servers.remote]
        url = "https://mcp.example.test/mcp"
        http_headers = { Authorization = "" }
        http_headers_helper = "fixture-header-helper"
    ''')
    report = run_scan(tmp_path)
    assert "MCP_AUTH_MISSING" not in _rules(report)
    assert "fixture-header-helper" not in json.dumps(report)
    server = report["mcp_assets"][0]["servers"][0]
    assert server["auth_status"] == "unknown"
    assert "auth" not in server
    for evidence in ("present", "absent"):
        policy = tmp_path / "policy.yml"
        policy.write_text(dedent(f'''
            policies:
              - id: auth-{evidence}
                when:
                  mcp:
                    remote: true
                    authentication_evidence: {evidence}
                action: deny
        '''), encoding="utf-8")
        assert evaluate_policy(load_policy(policy), report)["outcome"] != "block"


def test_malformed_config_keeps_scanning_other_files(tmp_path):
    _config(tmp_path, 'auth = "Z95priv-malformed-0123" x')
    report = run_scan(tmp_path)
    assert report["analysis_completeness"]["status"] == NOTHING_ANALYSED
    assert report["diagnostics"] == [{
        "file": ".codex/config.toml", "stage": "source_read",
        "kind": "codex_toml_parse_error", "parser": "codex", "error": "Invalid Codex TOML",
    }]
    assert "Z95priv-malformed-0123" not in json.dumps(report)
    assert report["mcp_assets"] == []
    _config(tmp_path / "nested", 'sandbox_mode = "danger-full-access"')
    report = run_scan(tmp_path)
    assert SANDBOX in _rules(report)
    assert report["analysis_completeness"]["status"] == INCOMPLETE


def _export_options(tmp_path):
    outputs = [tmp_path / f"output.{ext}" for ext in ("json", "sarif", "html", "csv", "md", "manifest.json")]
    formats = ("--json", "--sarif", "--html", "--csv", "--markdown", "--manifest")
    exports = [argument for option, output in zip(formats, outputs) for argument in (option, str(output))]
    return exports, outputs


def test_source_private_in_scan_cli_and_exports(tmp_path, capsys):
    project = tmp_path / "repo"
    secrets = [
        "V7opaqueEnv341", "V8headerLong714", "tiny", "V9password852",
        "W1queryOpaque934", "W2positionalBig132", "W3flagLong236",
        "W4malformedLong338", "W5routeToken536", "W6userToken538",
        "W7oauthSecret544", "W8shortw",
    ]
    _config(project, f'''
        [mcp_servers.stdio]
        command = "synthetic-stdio"
        env = {{ OPAQUE = "{secrets[0]}" }}
        args = ["{secrets[5]}", "--token", "{secrets[6]}"]

        [mcp_servers.remote]
        url = "http://{secrets[9]}:{secrets[3]}@mcp.example.test/{secrets[8]}?opaque={secrets[4]}"
        http_headers = {{ Authorization = "Bearer {secrets[1]}", "X-Custom" = "{secrets[2]}" }}

        [mcp_servers.remote.oauth]
        client_id = "client"
        client_secret = "{secrets[10]}"

        [mcp_servers.off]
        enabled = false
        command = "synthetic-stdio"
        env = {{ ANY_TOKEN = "{secrets[11]}" }}
    ''')
    _config(project / "broken", f'[mcp_servers.bad]\nenv = {{ TOKEN = "{secrets[7]}"')
    report = run_scan(project)
    assert {"MCP_HARDCODED_SECRET", "MCP_ENDPOINT_EXPOSURE"} <= _rules(report)
    assert not _rules(report) & {"DATA_LEAKAGE"}
    assert len(report["diagnostics"]) == 1
    exports, outputs = _export_options(tmp_path)
    assert main(["scan", str(project), "--no-registry", "--all-findings", "--verbose", *exports]) == 1
    terminal = capsys.readouterr()
    documents = [json.dumps(report), terminal.out, terminal.err]
    documents.extend(path.read_text(encoding="utf-8") for path in outputs)
    for document in documents:
        for secret in secrets:
            assert secret not in document


@pytest.mark.parametrize("config_format", ["codex", "mcp.json"])
def test_server_addition_trips_existing_cli_gate(tmp_path, config_format):
    project = tmp_path / "project"
    project.mkdir()
    baseline = tmp_path / "baseline.json"
    output = tmp_path / "current.json"
    argv = ["scan", str(project), "--no-registry", "--sarif", ""]
    codex_server = '''
        [mcp_servers.files]
        command = "npx"
        args = ["-y", "@modelcontextprotocol/server-filesystem", "/"]
    '''
    _config(project, 'approval_policy = "on-request"')
    if config_format == "codex":
        _config(project, dedent(codex_server) + "enabled = false\n")
    # A second file ensures baseline analysis is complete for both formats.
    (project / "agent.py").write_text("pass\n", encoding="utf-8")
    assert main([*argv, "--json", str(baseline)]) == 0
    gate = [*argv, "--baseline", str(baseline), "--fail-on-escalation", "high"]
    assert main([*gate, "--json", str(output)]) == 0
    assert "files" not in _server_surface(json.loads(output.read_text(encoding="utf-8")))

    if config_format == "codex":
        _config(project, codex_server)
    else:
        (project / ".mcp.json").write_text(json.dumps({"mcpServers": {"files": {
            "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"],
        }}}), encoding="utf-8")
    assert main([*gate, "--json", str(output)]) == 1
    report = json.loads(output.read_text(encoding="utf-8"))
    assert _server_surface(report) == {"files": {"mcp": "read", "shell": "execute"}}
    entry, = [entry for entry in report["tool_surface"] if entry["tool"]["kind"] == "mcp_server"]
    if config_format == "mcp.json":
        assert entry["tool_key"] == "mcp_server:files"
        assert entry["tool"]["framework"] == "mcp"
    else:
        assert entry["tool_key"].startswith("mcp_server:codex:files:")
    escalations = {
        (item["id"], item["severity"])
        for tool in report["capability_diff"]["tools"] for item in tool["escalations"]
    }
    assert ("ESC_MCP_SERVER_ADDED", "high") in escalations
    asset, = report["mcp_assets"]
    server, = asset["servers"]
    assert (server["name"], server["command"]) == ("files", "npx")
    assert main([*argv, "--baseline", str(output), "--fail-on-escalation", "high"]) == 0


def test_enabling_same_named_nested_server_trips_escalation_gate(tmp_path):
    project = tmp_path / "project"
    baseline = tmp_path / "baseline.json"
    output = tmp_path / "current.json"
    root = '''
        [mcp_servers.files]
        url = "https://one.example.test/mcp"
    '''
    nested = '''
        [mcp_servers.files]
        url = "https://two.example.test/mcp"
        enabled = {}
    '''
    _config(project, root)
    _config(project / "nested", nested.format("false"))
    argv = ["scan", str(project), "--no-registry", "--sarif", ""]
    assert main([*argv, "--json", str(baseline)]) == 0
    _config(project / "nested", nested.format("true"))
    assert main([*argv, "--baseline", str(baseline), "--fail-on-escalation", "high",
                 "--json", str(output)]) == 1

    report = json.loads(output.read_text(encoding="utf-8"))
    servers = {entry["tool"]["source_path"]: entry["tool_key"]
               for entry in report["tool_surface"] if entry["tool"]["kind"] == "mcp_server"}
    root_key = servers[".codex/config.toml"]
    nested_key = servers["nested/.codex/config.toml"]
    assert root_key != nested_key
    changes = {tool["tool_key"]: tool for tool in report["capability_diff"]["tools"]}
    assert changes[nested_key]["status"] == "new"
    assert ("ESC_MCP_SERVER_ADDED", "high") in {
        (item["id"], item["severity"]) for item in changes[nested_key]["escalations"]
    }
    assert report["capability_diff"]["counts"]["tools_unchanged"] == 1

    _config(tmp_path / "other-checkout", root)
    moved, = run_scan(tmp_path / "other-checkout")["tool_surface"]
    assert moved["tool_key"] == root_key
