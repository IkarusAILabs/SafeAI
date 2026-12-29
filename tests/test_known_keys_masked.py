"""Every key format that is reported is also masked in the whole report."""

import pytest

from safeai.analyzers.data_leakage.analyzer import _KNOWN_KEY_NAMES, DataLeakageAnalyzer
from safeai.kya.util import redact_document
from tests.test_data_leakage_known_keys import KEYS

# Every kind of key a format covers, not only the one in ``KEYS``.
MASKED_KEYS = [
    *KEYS.items(),
    ("ANTHROPIC_API_KEY", "sk-ant-api03-" + "a1B2c3" * 6),
    ("OPENAI_API_KEY", "sk-" + "a1B2c3" * 6),
    *(("GITHUB_TOKEN", f"gh{kind}_" + "a1B2c3" * 6) for kind in "opusr"),
    ("GITHUB_TOKEN", "github_pat_" + "a1B2c3" * 6),
    *(("SLACK_TOKEN", f"xox{kind}-123456789012-" + "a1B2c3" * 4) for kind in "baprs"),
    ("SLACK_TOKEN", "xapp-1-A012BCD34EF-1234567890123-" + "0a1b2c3d" * 8),
    *(("STRIPE_SECRET_KEY", prefix + "a1B2c3" * 4)
      for prefix in ("sk_test_", "rk_live_", "rk_test_")),
]


def test_masked_keys_cover_every_known_format():
    assert {name for name, _ in MASKED_KEYS} == set(_KNOWN_KEY_NAMES)


@pytest.mark.parametrize("name,key", MASKED_KEYS)
@pytest.mark.parametrize("text", ['connect("{}")', "npx server {}", "https://h/{}/x", "id_{}"])
def test_reported_key_is_masked_in_the_whole_report(name, key, text):
    """A key that is reported can't be read anywhere else in the report."""
    text = text.format(key)
    findings = DataLeakageAnalyzer().run({"agent.py": text}, [])
    assert f"Potential secret exposure: {name}" in [f["message"] for f in findings]
    assert key[-12:] not in str(redact_document({"args": [text], text: "x"}))
