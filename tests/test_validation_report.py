"""The prose of the authority validation report agrees with evaluation.json.

The generated records are checked in CI, but the report's text is written by
hand: three figures outside its results section stayed at older values.
"""

import json
import re
from pathlib import Path

AUTHORITY = Path(__file__).resolve().parents[1] / "docs" / "benchmarks" / "authority"

METRICS = json.loads(
    (AUTHORITY / "evaluation.json").read_text(encoding="utf-8"))["metrics"]
_REPORT = (AUTHORITY / "VALIDATION_REPORT.md").read_text(encoding="utf-8")
# The maintenance log quotes earlier values on purpose.
CURRENT, _LOG = _REPORT.split("## Truth maintenance log")
CURRENT = " ".join(CURRENT.split())


def _all(pattern):
    found = re.findall(pattern, CURRENT)
    assert found, f"the report no longer states: {pattern}"
    return set(found)


def test_case_count():
    total = str(METRICS["cases"])
    assert _all(r"(\d+) cases pair") == {total}
    assert _all(r"Gold provenance: (\d+) cases") == {total}
    assert _all(r"(\d+/\d+) cases hold") == {f"{METRICS['passed']}/{total}"}


def test_surface_blind_count():
    blind = str(METRICS["canonical"]["surface_blind"])
    assert _all(r"counted blind spots \((\d+)\)") == {blind}
    assert _all(r"(\d+) surface-blind material change") == {blind}
    assert _all(r"surface-blind entries (\d+)") == {blind}
    assert _all(r"Surface-blind material entries: (\d+)") == {blind}


def test_relationship_coverage():
    relationships = METRICS["canonical"]["entities"]["relationships"]
    coverage = str(relationships["coverage"])
    assert _all(r"relationship coverage (\d\.\d+)") == {coverage}
    assert _all(r"counted separately, coverage (\d\.\d+)") == {coverage}
    assert _all(r"relationships (\d+/\d+) resolvable") == {
        f"{relationships['correct']}/{relationships['resolvable']}"}


def test_authority_attribution_coverage():
    attribution = METRICS["attribution"]
    stated = (str(attribution["end_to_end"]),
              f"{attribution['matched']}/{attribution['expected']}")
    assert _all(r"coverage:? \**(\d\.\d+) \((\d+/\d+)\)") == {stated}
