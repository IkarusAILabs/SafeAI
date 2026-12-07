"""Reports stay valid JSON: non-JSON literals and failed writes."""
import json

import pytest

from safeai.analysis.semantic import build_semantic_document
from safeai.report.json_report import dump_json_atomic, write_json


def test_non_json_constants_become_unknown():
    doc = build_semantic_document("t.py", (
        "Trimmer(tools=b'search', marker=..., z=1j, n=None, s='x', i=1, f=1.5, b=True)\n"
        "Trimmer({'k': b'v'}, [b'a', 'b'])\n"))
    first, second = doc.calls
    assert first["kwargs"] == {"tools": None, "marker": None, "z": None, "n": None,
                               "s": "x", "i": 1, "f": 1.5, "b": True}
    assert second["args"] == [{"k": None}, [None, "b"]]
    json.dumps([c for c in doc.calls])  # serialisable


def test_failed_serialisation_leaves_previous_report(tmp_path):
    path = tmp_path / "report.json"
    write_json({"ok": 1}, str(path))
    with pytest.raises(TypeError):
        write_json({"bad": b"bytes"}, str(path))
    assert json.loads(path.read_text(encoding="utf-8")) == {"ok": 1}
    assert [p.name for p in tmp_path.iterdir()] == ["report.json"]


def test_failed_serialisation_writes_no_file(tmp_path):
    path = tmp_path / "out.sarif"
    with pytest.raises(TypeError):
        dump_json_atomic({"bad": {1, 2}}, str(path))
    assert list(tmp_path.iterdir()) == []


def test_atomic_write_round_trips(tmp_path):
    path = tmp_path / "r.json"
    dump_json_atomic({"a": [1, "b"]}, str(path))
    assert json.loads(path.read_text(encoding="utf-8")) == {"a": [1, "b"]}
