#!/usr/bin/env python3
"""Warn when the published authority results no longer match the scanner.

Usage: check_committed_benchmark.py CURRENT.json [COMMITTED.json]

``safeai benchmark`` fails when a case stops matching its expected answer.
It does not notice when a change moves a case and its answer together and
leaves the published ``evaluation.json`` behind. This compares each case
listed there with a fresh run. Cases that are not listed yet are counted,
not reported as a problem. A warning never fails the job: exit 1 means only
that the input could not be read.
"""

import json
import sys
from pathlib import Path

COMMITTED = (Path(__file__).resolve().parents[1]
             / "docs" / "benchmarks" / "authority" / "evaluation.json")
REGENERATE = ("python -m safeai.cmd.cli benchmark --no-determinism "
              "--json docs/benchmarks/authority/evaluation.json "
              "--markdown docs/benchmarks/authority/brief.md")


def _cases(evaluation):
    """``{id: result}`` without the determinism flag, which depends on the options."""
    return {case["id"]: {k: v for k, v in case.items() if k != "determinism"}
            for case in evaluation["cases"]}


def compare(committed, current):
    """``(stale ids, ids not listed yet)``; a listed case that is gone is stale."""
    listed, measured = _cases(committed), _cases(current)
    stale = sorted(i for i in listed if listed[i] != measured.get(i))
    return stale, sorted(set(measured) - set(listed))


def main(argv):
    if len(argv) not in (1, 2):
        print(__doc__, file=sys.stderr)
        return 1
    try:
        current, committed = (json.loads(Path(p).read_text(encoding="utf-8"))
                              for p in (argv[0], argv[1] if len(argv) == 2 else COMMITTED))
        stale, new = compare(committed, current)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"error: cannot compare the results: {exc!r}", file=sys.stderr)
        return 1
    if stale:
        print(f"::warning title=Published benchmark results are out of date::{len(stale)} "
              f"listed case(s) measure differently now: {', '.join(stale)}. Regenerate with: "
              f"{REGENERATE} and update VALIDATION_REPORT.md.")
    else:
        print("Every listed case still measures what is published.")
    if new:
        print(f"{len(new)} case(s) are not in the published results yet: {', '.join(new)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
