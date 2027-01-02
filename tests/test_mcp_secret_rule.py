"""MCP_HARDCODED_SECRET: literal credentials in MCP configuration (#391).

The rule used to run a regex over ``json.dumps`` of the configuration and
could never match a key/value pair. These tests pin what it reports now
(positive cases), what it must leave alone (negative cases), and that the
value itself never reaches a finding or a report.
"""

import json

import pytest

from safeai.analyzers.mcp.analyzer import MCPAnalyzer
from safeai.analyzers.mcp.secrets import find_hardcoded_secrets, mask_hardcoded_secrets
from safeai.kya.fingerprints import fingerprint_finding

# Synthetic, built at run time so no credential-shaped literal is committed.
FAKE = "synthetic-" + "4f9c2a7e1b3d5f60"

RULE = "MCP_HARDCODED_SECRET"


def _findings(name, text):
    return MCPAnalyzer().run({name: text}, rules=[], agent_models=[])


def _secret_findings(name, text):
    return [f for f in _findings(name, text) if f["rule_id"] == RULE]


POSITIVE = {
    "env literal": {"mcpServers": {"github": {"command": "npx", "args": ["-y", "server-github"],
                                              "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": FAKE}}}},
    "top-level token": {"mcp": {"servers": [{"name": "s"}], "token": FAKE}},
    "auth block token": {"mcp": {"servers": [{"name": "s"}], "auth": {"type": "bearer", "token": FAKE}}},
    "authorization header": {"mcpServers": {"remote": {"url": "https://mcp.example.test/sse",
                                                       "headers": {"Authorization": "Bearer " + FAKE}}}},
    "api-key header": {"mcpServers": {"remote": {"url": "https://mcp.example.test/sse",
                                                 "headers": {"X-API-Key": FAKE}}}},
    "flag with equals": {"mcpServers": {"x": {"command": "npx", "args": ["-y", "pkg", "--api-key=" + FAKE]}}},
    "flag then value": {"mcpServers": {"x": {"command": "uvx", "args": ["pkg", "--token", FAKE]}}},
    "docker -e assignment": {"mcpServers": {"x": {"command": "docker",
                                                  "args": ["run", "-e", "STRIPE_SECRET_KEY=" + FAKE, "img"]}}},
    "url user-info": {"mcpServers": {"x": {"url": "https://bob:" + FAKE + "@mcp.example.test/sse"}}},
    "url query key": {"mcpServers": {"x": {"url": "https://mcp.example.test/sse?api_key=" + FAKE}}},
    "client secret": {"mcpServers": {"x": {"command": "node", "env": {"CLIENT_SECRET": FAKE}}}},
}

NEGATIVE = {
    "env reference ${}": {"mcpServers": {"x": {"command": "npx", "env": {"GITHUB_TOKEN": "${GITHUB_TOKEN}"}}}},
    "vscode input": {"servers": {"x": {"command": "npx", "env": {"API_KEY": "${input:api_key}"}}}},
    "env reference $VAR": {"mcpServers": {"x": {"command": "npx", "env": {"API_KEY": "$OPENAI_API_KEY"}}}},
    "env reference %VAR%": {"mcpServers": {"x": {"command": "npx", "env": {"API_KEY": "%OPENAI_API_KEY%"}}}},
    "env: prefix": {"mcpServers": {"x": {"command": "npx", "env": {"API_KEY": "env:OPENAI_API_KEY"}}}},
    "angle placeholder": {"mcpServers": {"x": {"command": "npx", "env": {"API_KEY": "<your-api-key>"}}}},
    "your-token placeholder": {"mcpServers": {"x": {"command": "npx",
                                                    "env": {"GITHUB_TOKEN": "ghp_your_token_here"}}}},
    "xxxx placeholder": {"mcpServers": {"x": {"command": "npx", "env": {"API_KEY": "sk-xxxxxxxxxxxx"}}}},
    "empty value": {"mcpServers": {"x": {"command": "npx", "env": {"API_KEY": ""}}}},
    "too short": {"mcpServers": {"x": {"command": "npx", "env": {"API_KEY": "abc"}}}},
    "max_tokens is not a token": {"mcp": {"servers": [{"name": "s"}], "max_tokens": "4096000000"}},
    "token_url is not a token": {"mcp": {"servers": [{"name": "s"}],
                                         "token_url": "https://auth.example.test/oauth/token"}},
    "credentials file path": {"mcpServers": {"x": {"command": "npx",
                                                   "env": {"GOOGLE_APPLICATION_CREDENTIALS": "/home/me/creds.json"}}}},
    "header from env": {"mcpServers": {"x": {"url": "https://mcp.example.test/sse",
                                             "headers": {"Authorization": "Bearer ${API_TOKEN}"}}}},
    "flag then reference": {"mcpServers": {"x": {"command": "uvx", "args": ["pkg", "--token", "${TOKEN}"]}}},
    "plain url": {"mcpServers": {"x": {"url": "https://mcp.example.test/sse"}}},
}


@pytest.mark.parametrize("name", sorted(POSITIVE))
def test_literal_credential_is_reported(name):
    found = _secret_findings(".mcp.json", json.dumps(POSITIVE[name]))
    assert len(found) == 1, name
    assert found[0]["severity"] == "critical"


@pytest.mark.parametrize("name", sorted(NEGATIVE))
def test_reference_placeholder_or_non_secret_is_not_reported(name):
    assert _secret_findings(".mcp.json", json.dumps(NEGATIVE[name])) == [], name


def test_yaml_configuration_is_walked_too():
    text = "mcp:\n  servers:\n    - name: s\n  auth:\n    token: " + FAKE + "\n"
    assert len(_secret_findings("mcp.yaml", text)) == 1


def test_a_file_that_only_mentions_mcp_is_not_walked():
    """A CI workflow with an ``mcp-compat`` job is not an MCP configuration."""
    text = ("name: tests\njobs:\n  mcp-compat:\n    runs-on: ubuntu-latest\n"
            "    env:\n      OPENAI_API_KEY: " + FAKE + "\n")
    assert _secret_findings(".github/workflows/tests.yml", text) == []


@pytest.mark.parametrize("value", ["fake-for-tests", "not-a-real-key", "dummy_token_value"])
def test_words_only_values_are_placeholders(value):
    data = {"mcpServers": {"x": {"command": "npx", "env": {"OPENAI_API_KEY": value}}}}
    assert _secret_findings(".mcp.json", json.dumps(data)) == []


def test_evidence_names_key_paths_never_the_value():
    found = _secret_findings(".mcp.json", json.dumps(POSITIVE["env literal"]))
    assert "mcpServers.github.env.GITHUB_PERSONAL_ACCESS_TOKEN" in found[0]["evidence"]
    assert FAKE not in json.dumps(found)


def test_one_finding_per_file_with_every_path():
    data = {"mcpServers": {"a": {"command": "npx", "env": {"API_KEY": FAKE}},
                           "b": {"command": "npx", "env": {"SLACK_BOT_TOKEN": FAKE + "b"}}}}
    found = _secret_findings(".mcp.json", json.dumps(data))
    assert len(found) == 1
    assert "mcpServers.a.env.API_KEY" in found[0]["evidence"]
    assert "mcpServers.b.env.SLACK_BOT_TOKEN" in found[0]["evidence"]


def test_paths_are_sorted_and_deterministic():
    data = {"mcpServers": {"z": {"env": {"API_KEY": FAKE}}, "a": {"env": {"API_KEY": FAKE}}}}
    assert find_hardcoded_secrets(data) == ["mcpServers.a.env.API_KEY", "mcpServers.z.env.API_KEY"]


@pytest.mark.parametrize("name", ["clean_server.json", "missing_auth.json", "exposed_endpoint.json"])
def test_existing_clean_fixtures_stay_clean(name):
    from pathlib import Path
    text = (Path(__file__).parent / "fixtures" / "mcp" / "golden" / name).read_text(encoding="utf-8")
    assert _secret_findings("mcp.json", text) == []


def test_mask_keeps_references_scheme_and_host():
    data = {"mcpServers": {"x": {
        "url": "https://bob:" + FAKE + "@mcp.example.test/sse?api_key=" + FAKE + "&region=eu",
        "headers": {"Authorization": "Bearer " + FAKE, "Accept": "application/json"},
        "args": ["--api-key=" + FAKE, "--token", FAKE, "--port", "8080", 7],
        "env": {"API_KEY": "${API_KEY}", "GH_PAT": FAKE, "LOG_LEVEL": "debug"}}}}
    masked = mask_hardcoded_secrets(data)
    assert FAKE not in json.dumps(masked)
    server = masked["mcpServers"]["x"]
    assert server["url"].startswith("https://bob:***MASKED***@mcp.example.test/sse?")
    assert "region=eu" in server["url"]
    assert server["headers"] == {"Authorization": "Bearer ***MASKED***", "Accept": "application/json"}
    assert server["args"] == ["--api-key=***MASKED***", "--token", "***MASKED***", "--port", "8080", 7]
    # A reference names the variable and is kept; any literal env value is masked.
    assert server["env"] == {"API_KEY": "${API_KEY}", "GH_PAT": "***MASKED***", "LOG_LEVEL": "***MASKED***"}
    assert data["mcpServers"]["x"]["env"]["GH_PAT"] == FAKE  # the input is not modified


def test_mcp_assets_carry_no_literal_value():
    data = {"mcpServers": {"x": {"command": "npx", "args": ["--token", FAKE],
                                 "env": {"GH_PAT": FAKE},
                                 "headers": {"Authorization": "Bearer " + FAKE}}}}
    findings = _findings(".mcp.json", json.dumps(data))
    assert FAKE not in json.dumps(findings)
    summary = next(f for f in findings if f["rule_id"] == "MCP_ASSETS_DISCOVERED")
    assert summary["mcp_assets"][0]["servers"][0]["env"] == {"GH_PAT": "***MASKED***"}


def test_mcp_json_credential_url_preserves_baseline_fingerprint_for_uppercase_hostname():
    data = {
        "mcpServers": {"remote": {"url": "http://EXAMPLE.test"}},
        "endpoints": [f"http://user:{FAKE}@EXAMPLE.test/mcp"],
    }
    finding = next(f for f in _findings(".mcp.json", json.dumps(data))
                   if f["rule_id"] == "MCP_ENDPOINT_EXPOSURE")
    assert finding["evidence"] == "http://user:***MASKED***@example.test/mcp"
    assert fingerprint_finding(finding) == "d2530ff1ba59ab21c73c854a9b718499c6fb7f3562bbab3a3856db664d294ea1"


def test_full_scan_report_never_contains_the_value(tmp_path):
    """End to end: no output file (JSON, SARIF, manifest, HTML) holds the value."""
    import subprocess
    import sys

    project = tmp_path / "proj"
    project.mkdir()
    config = dict(POSITIVE["env literal"])
    config["mcpServers"] = {"github": dict(config["mcpServers"]["github"],
                                           args=["-y", "server-github", "--token", FAKE],
                                           headers={"Authorization": "Bearer " + FAKE})}
    (project / ".mcp.json").write_text(json.dumps(config), encoding="utf-8")
    out = tmp_path / "out"
    out.mkdir()
    cmd = [sys.executable, "-m", "safeai", "scan", str(project), "--no-registry",
           "--json", str(out / "report.json"), "--sarif", str(out / "report.sarif"),
           "--manifest", str(out / "manifest.json"), "--html", str(out / "report.html")]
    subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=300)  # exit 1 = findings gate
    written = [p for p in out.iterdir() if p.is_file()]
    assert written, "the scan wrote no output"
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert RULE in {f.get("rule_id") for f in report.get("findings", [])}
    for path in written:
        assert FAKE not in path.read_text(encoding="utf-8"), path.name
