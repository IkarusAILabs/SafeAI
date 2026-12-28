"""Every detected secret is masked in every report format.

Key-shaped values are built from parts, so that no secret scanner mistakes
this file for a leak.
"""

import html
import subprocess
import sys

import pytest

from safeai.frameworks.claude_code.parser import ClaudeCodeParser
from safeai.kya.fingerprints import compute_fingerprint
from safeai.kya.util import redact_secrets

_BODY = "a1B2c3"
_JWT = "eyJ" + "hbGciOiJIUzI1NiJ9" + ".eyJ" + "zdWIiOiIxMjM0In0." + _BODY * 7
_PEM_BODY = "MIIEvQ" + _BODY * 9

#: name -> (source line, the part no report may contain)
SECRETS = {
    "jwt": (f'client = connect("{_JWT}")', _JWT[8:]),
    "jwt_unsigned": (f'client = connect("{_JWT.rsplit(".", 1)[0]}")', "zdWIiOiIxMjM0In0"),
    "aws": ('client = connect("' + "AK" + "IA" + "ABCD1234" * 2 + '")', "ABCD1234" * 2),
    "aws_temporary": ('client = connect("' + "AS" + "IA" + "ABCD1234" * 2 + '")', "ABCD1234" * 2),
    "private_key": (
        'k = "-----BEGIN ' + "PRIVATE KEY-----\\n" + _PEM_BODY + "\\n-----END " + 'PRIVATE KEY-----"', _PEM_BODY),
    "private_key_cut_off": ('k = "-----BEGIN RSA ' + "PRIVATE KEY-----\\n" + _PEM_BODY, _PEM_BODY),
    "url_user": ('db = connect("postgres://bob:hunter2pw@db/x")', "hunter2pw"),
    "url_no_user": ('db = connect("redis://:hunter5pw@db:6379/0")', "hunter5pw"),
    "url_at_sign": ('db = connect("postgres://bob:hunt@er2pw@db/x")', "er2pw"),
    "base64_key": ('key = "' + "abCD1234" * 6 + '"', "CD1234" + "abCD1234" * 5),
    "hex_key": ('signing_key = "' + "0a1b2c3d" * 5 + '"', "2c3d" + "0a1b2c3d" * 4),
    "password_spaces": ('password = "correct horse battery"', "horse"),
    "password_comma": ('password = "abcd,efgh9"', "efgh9"),
    "password_brace": ('db = dict(password = "hunt}er3pw")', "er3pw"),
    "password_short": ('password = "xqz"', "xqz"),
    "password_escaped_quote": ("password = 'hunt\\'er4pw'", "er4pw"),
    "bearer": (f'requests.get(u, headers={{"Authorization": "Bearer {_JWT}"}})', _JWT[8:]),
}

OTHER_FORMATS = {
    "github": "ghp" + "_" + _BODY * 6,
    "github_fine_grained": "github" + "_pat_" + _BODY * 13,
    "gitlab": "glpat" + "-" + _BODY * 4,
    "google": "AI" + "za" + _BODY * 6,
    "hugging_face": "hf" + "_" + _BODY * 6,
    "stripe": "sk" + "_live_" + _BODY * 4,
}


def test_no_report_contains_a_detected_secret(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    for name, (line, _) in SECRETS.items():
        (project / f"{name}.py").write_text(f"import requests\n{line}\n", encoding="utf-8")
    (project / "CLAUDE.md").write_text(
        "\n".join(line for line, _ in SECRETS.values()) + "\n", encoding="utf-8")
    out = tmp_path / "out"
    out.mkdir()
    result = subprocess.run(
        [sys.executable, "-m", "safeai", "scan", str(project), "--all-findings",
         "--registry", str(out / "registry.db"), "--json", str(out / "report.json"),
         "--sarif", str(out / "report.sarif"), "--html", str(out / "report.html"),
         "--manifest", str(out / "manifest.json"), "--pr-comment", str(out / "comment.md"),
         "--ocsf", str(out / "events.json"), "--scorecard-md", str(out / "scorecard.md"),
         "--scorecard-json", str(out / "scorecard.json")],
        capture_output=True, text=True, encoding="utf-8", check=False)
    assert result.returncode in (0, 1), result.stderr
    written = {p.name: p.read_bytes().decode("utf-8", "replace") for p in out.iterdir()}
    assert {"report.json", "report.sarif", "report.html", "manifest.json", "registry.db"} <= set(written)
    written["terminal"] = result.stdout + result.stderr
    for name in SECRETS:
        assert f"{name}.py" in written["report.json"], f"{name} was not reported"
    shown = [(name, where) for name, (_, secret) in SECRETS.items()
             for where, text in written.items()
             if secret in text or html.escape(secret) in text]
    assert shown == []


@pytest.mark.parametrize("name", OTHER_FORMATS)
def test_known_key_formats_are_masked_on_any_line(name):
    value = OTHER_FORMATS[name]
    masked = redact_secrets(f'client = connect("{value}")')
    assert masked == f'client = connect("{value[:4]}***MASKED***")'


@pytest.mark.parametrize("name", SECRETS)
def test_masking_twice_changes_nothing(name):
    masked = redact_secrets(SECRETS[name][0])
    assert SECRETS[name][1] not in masked
    assert redact_secrets(masked) == masked


@pytest.mark.parametrize("text", [
    "max_tokens = 4096",
    'key = "short"',
    'password = ""',
    'url = "https://example.com/a@b"',
    'url = "http://localhost:8080/x@y"',
    "git@github.com:org/repo.git",
    'marker = "-----BEGIN ' + 'PRIVATE KEY-----"',
    "return subprocess.run(cmd, shell=True)",
])
def test_ordinary_text_is_left_alone(text):
    assert redact_secrets(text) == text


def test_address_in_claude_md_is_not_a_tool_mention():
    content = "Use @browser and mail me@example.com or postgres://bob:hunt@er2pw@db/x.\n"
    assert ClaudeCodeParser().parse("CLAUDE.md", content)["tools"] == ["browser"]


def test_fingerprints_of_masked_findings_stay_the_same():
    """Baselines and suppressions hold these; computed with SafeAI 2.20.0."""
    expected = {
        "jwt": "ad7bbae8275c448496da4e279e8a3f4afdcc2780e7bb5d106eea07e9d6158f85",
        "aws_temporary": "ef26f896b11b672c97cd0b8d00e32d871de1ec95c2b7e9381aebcfeb209b2ff2",
        "url_no_user": "b7b93ffab2210b897761a52f96c014911b91ca9c8a2fb69a677b1f6feb62445b",
        "password_spaces": "b02a6986abea168bc1e6611c472f3dd7635a74c074c5e9ca45c03039c0d4debc",
        "password_short": "cbb40c56c656635fdd40ee997304b0ed11b8c9038a0b52507fc748be7df7ef65",
    }
    for name, fingerprint in expected.items():
        assert compute_fingerprint("DATA_LEAKAGE", "a.py", 2, SECRETS[name][0]) == fingerprint, name
