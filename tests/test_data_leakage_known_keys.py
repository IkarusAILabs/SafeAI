"""Well-known key formats are found by shape, without a telling name."""

import pytest

from safeai.analyzers.data_leakage.analyzer import DataLeakageAnalyzer

KEYS = {
    "ANTHROPIC_API_KEY": "sk-ant-" + "a1B2c3" * 6,
    "OPENAI_API_KEY": "sk-proj-" + "a1B2c3" * 6,
    "GITHUB_TOKEN": "ghp_" + "a1B2c3" * 6,
    "GITLAB_TOKEN": "glpat-" + "a1B2c3" * 4,
    "GOOGLE_API_KEY": "AIza" + "a1B2c3-_" * 4 + "a1B",
    "HUGGINGFACE_TOKEN": "hf_" + "a1B2c3" * 6,
    "SLACK_TOKEN": "xoxb-" + "1234567890-" + "a1B2c3" * 4,
    "STRIPE_SECRET_KEY": "sk_live_" + "a1B2c3" * 4,
}


@pytest.mark.parametrize("name,key", KEYS.items())
@pytest.mark.parametrize("path", ["agent.py", "CLAUDE.md"])
def test_known_key_found_without_telling_name(name, key, path):
    findings = DataLeakageAnalyzer().run({path: f'connect("{key}")'}, [])
    messages = [f["message"] for f in findings]
    assert f"Potential secret exposure: {name}" in messages
    assert all(key not in f["evidence"] for f in findings)


@pytest.mark.parametrize("text", ["sk-...", "ghp_<redacted>", "api_key = '<redacted>'"])
def test_placeholders_not_reported_as_known_keys(text):
    findings = DataLeakageAnalyzer().run({"agent.py": text}, [])
    assert not any(
        name in f["message"] for f in findings for name in KEYS
    )


def test_known_key_with_telling_name_reported_once():
    key = KEYS["OPENAI_API_KEY"]
    findings = DataLeakageAnalyzer().run(
        {"agent.py": f'API_KEY = "{key}"'}, []
    )
    assert [f["message"] for f in findings] == [
        "Potential secret exposure: OPENAI_API_KEY"
    ]


@pytest.mark.parametrize("text", [
    "css = 'task-management-system-for-agents'",
    "name = 'disk-snapshot-controller-manager'",
    "x = 'sk-your-api-key-goes-here-please'",
    "k = 'sk-ant-your-anthropic-key-here'",
    "t = 'xoxb-your-slack-token-here'",
    "t = 'xoxb-123456789012-your-token-here'",
    "t = 'xoxp-000000000000-xxxxxxxxxxxxxxxx'",
    "disk_live_migrationcontroller()",
    "task_test_configurationloader = 1",
])
def test_ordinary_text_and_placeholders_not_reported_as_keys(text):
    findings = DataLeakageAnalyzer().run({"agent.py": text}, [])
    assert not any(
        name in f["message"] for f in findings for name in KEYS
    )


@pytest.mark.parametrize("token", [
    # User token: three numeric ids, then lower-case hex.
    "xoxp-" + "123456789012-" * 3 + "0a1b2c3d" * 4,
    "xoxb-" + "123456789012-" * 2 + "a1B2c3" * 4,
    "xoxa-2-" + "123456789012-" * 3 + "0a1b2c3d" * 4,
    # App-level token.
    "xapp-1-" + "A012BCD34EF-" + "1234567890123-" + "0a1b2c3d" * 8,
])
def test_slack_token_kinds_found_without_telling_name(token):
    findings = DataLeakageAnalyzer().run({"agent.py": f'connect("{token}")'}, [])
    assert [f["message"] for f in findings] == [
        "Potential secret exposure: SLACK_TOKEN"
    ]
    assert token not in findings[0]["evidence"]


@pytest.mark.parametrize("prefix", ["sk_live_", "sk_test_", "rk_live_"])
def test_stripe_key_found_after_punctuation(prefix):
    key = prefix + "a1B2c3" * 4
    for text in (f'pay("{key}")', f"url = 'https://{key}@example.com'", f"k={key}"):
        findings = DataLeakageAnalyzer().run({"agent.py": text}, [])
        assert "Potential secret exposure: STRIPE_SECRET_KEY" in [
            f["message"] for f in findings
        ]
