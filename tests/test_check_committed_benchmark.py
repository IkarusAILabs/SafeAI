"""scripts/check_committed_benchmark.py reports published results that drifted."""

import copy
import importlib.util
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location(
    "check_committed_benchmark", REPO / "scripts" / "check_committed_benchmark.py")
check = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check)

COMMITTED = {"cases": [
    {"id": "a", "passed": True, "parts": {"n": 1}, "determinism": {"checked": False}},
    {"id": "b", "passed": True, "parts": {"n": 2}, "determinism": {"checked": False}}]}


def _run(tmp_path, current, capsys):
    paths = [tmp_path / "current.json", tmp_path / "committed.json"]
    for path, doc in zip(paths, (current, COMMITTED)):
        path.write_text(json.dumps(doc), encoding="utf-8")
    return check.main([str(p) for p in paths]), capsys.readouterr().out


def test_unchanged_cases_and_new_ones_do_not_warn(tmp_path, capsys):
    current = copy.deepcopy(COMMITTED)
    for case in current["cases"]:
        case["determinism"] = {"checked": True}  # CI runs with the checks on
    current["cases"].append({"id": "c", "parts": {}})
    code, out = _run(tmp_path, current, capsys)
    assert code == 0
    assert "::warning" not in out
    assert "1 case(s) are not in the published results yet: c" in out


def test_a_case_that_moved_or_went_away_warns(tmp_path, capsys):
    current = {"cases": [{**COMMITTED["cases"][0], "parts": {"n": 9}}]}
    code, out = _run(tmp_path, current, capsys)
    assert code == 0  # a warning, never a failure
    assert "::warning" in out
    assert "2 listed case(s) measure differently now: a, b" in out


def test_unreadable_input_is_an_error_not_a_pass(tmp_path, capsys):
    assert check.main([str(tmp_path / "missing.json")]) == 1
    empty = tmp_path / "empty.json"
    empty.write_text("{}", encoding="utf-8")
    assert check.main([str(empty)]) == 1
    assert "cannot compare" in capsys.readouterr().err


def test_the_published_results_are_readable():
    published = json.loads(check.COMMITTED.read_text(encoding="utf-8"))
    assert check.compare(published, published) == ([], [])
