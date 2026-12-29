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
])
def test_ordinary_text_and_placeholders_not_reported_as_keys(text):
    findings = DataLeakageAnalyzer().run({"agent.py": text}, [])
    assert not any(
        name in f["message"] for f in findings for name in KEYS
    )
