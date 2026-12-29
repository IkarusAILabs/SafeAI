"""The prose of the authority validation report agrees with evaluation.json.

The generated records are checked in CI, but the report's text is written by
hand: three figures outside its results section stayed at older values.
"""

import json
import re
from collections import Counter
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


def test_agent_score_note():
    """The note on agent names holds for the cases that were measured."""
    evaluation = json.loads(
        (AUTHORITY / "evaluation.json").read_text(encoding="utf-8"))
    corpus = Path(__file__).resolve().parent / "benchmarks" / "authority"
    names, in_code, entries = Counter(), 0, 0
    for case in evaluation["cases"]:
        folder = corpus / case["id"]
        truth = json.loads(
            (folder / "expected" / "expected.json").read_text(encoding="utf-8"))
        agents = [a["name"] for a in truth["canonical"].get("agents") or []]
        names.update(agents)
        roles = {role for path in folder.rglob("*.py")
                 for role in re.findall(r'\bAgent\(\s*role="([^"]+)"',
                                        path.read_text(encoding="utf-8"))}
        if roles:
            in_code += len(roles)
            entries += len(agents)
    assert _all(r"`initialize_agent` \((\d+)\) or `Agent` \((\d+)\)") == {
        (str(names["initialize_agent"]), str(names["Agent"]))}
    assert set(names) == {"initialize_agent", "Agent"}
    assert _all(r"(\d+) agents in all, for which the truth has (\d+) entries") == {
        (str(in_code), str(entries))}
    assert _all(r"Agents score (\d+)/\d+") == {str(sum(names.values()))}


def test_committed_brief_matches_the_generator():
    """Same lines; the generator's row order depends on the input's order."""
    evaluation = json.loads(
        (AUTHORITY / "evaluation.json").read_text(encoding="utf-8"))
    committed = (AUTHORITY / "brief.md").read_text(encoding="utf-8")
    assert sorted(render_markdown(evaluation).split("\n")) == sorted(
        committed.split("\n"))
