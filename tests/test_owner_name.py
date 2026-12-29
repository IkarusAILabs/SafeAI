"""The licence and the release parts list name the same copyright owner."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OWNER = "Copyright 2026 Ikarus AI Labs and SafeAI contributors"


def test_the_copyright_owner_has_one_name():
    assert f"   {OWNER}\n" in (ROOT / "LICENSE").read_text(encoding="utf-8")
    script = (ROOT / "scripts/generate_release_artifacts.py").read_text(encoding="utf-8")
    assert set(re.findall(r'"copyrightText": "([^"]*)"', script)) == {OWNER}
