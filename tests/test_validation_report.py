"""The prose of the authority validation report agrees with evaluation.json.

The generated records are checked in CI, but the report's text is written by
hand: three figures outside its results section stayed at older values.
"""

import json
import re
from pathlib import Path

from safeai.benchmark.report import render_markdown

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


def test_agent_scores():
    """The report's agent figures are those measured, on this truth."""
    evaluation = json.loads(
        (AUTHORITY / "evaluation.json").read_text(encoding="utf-8"))
    canonical = evaluation["metrics"]["canonical"]
    found = canonical["entities"]["agents"]
    named = canonical["attribution_levels"]["agent"]
    corpus = Path(__file__).resolve().parent / "benchmarks" / "authority"
    agents = []
    for case in evaluation["cases"]:
        path = corpus / case["id"] / "expected" / "expected.json"
        truth = json.loads(path.read_text(encoding="utf-8"))["canonical"]
        agents += truth.get("agents") or []
    assert found["applicable"] == len(agents)
    assert named["applicable"] == sum(a["name"] is not None for a in agents)
    assert _all(r"define (\d+) agents, and SafeAI lists (\d+) of") == {
        (str(found["applicable"]), str(found["correct"]))}
    assert _all(r"(\d+) of the \d+ have a name, and SafeAI gives (\d+) of") == {
        (str(named["applicable"]), str(named["correct"]))}
    assert _all(r"The other (\d+) are agents without a name") == {
        str(found["applicable"] - named["applicable"])}
    assert _all(r"agents (\d+/\d+), tools") == {
        f"{found['correct']}/{found['applicable']}"}
    assert _all(r"agent name (\d+), identity") == {str(named["correct"])}


def test_committed_brief_matches_the_generator():
    """Same lines; the generator's row order depends on the input's order."""
    evaluation = json.loads(
        (AUTHORITY / "evaluation.json").read_text(encoding="utf-8"))
    committed = (AUTHORITY / "brief.md").read_text(encoding="utf-8")
    assert sorted(render_markdown(evaluation).split("\n")) == sorted(
        committed.split("\n"))
