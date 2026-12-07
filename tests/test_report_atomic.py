"""Reports stay valid JSON: non-JSON literals and failed writes."""
import json
import os
import stat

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


def test_locked_target_falls_back_to_direct_write(tmp_path, monkeypatch):
    """Windows refuses the move while another process has the file open."""
    from safeai.report import json_report

    path = tmp_path / "report.sarif"
    path.write_text("old", encoding="utf-8")

    def locked(src, dst):
        raise PermissionError(5, "Access is denied")

    monkeypatch.setattr(json_report.os, "replace", locked)
    monkeypatch.setattr(json_report, "_REPLACE_DELAYS", (0, 0))
    dump_json_atomic({"new": 1}, str(path))
    assert json.loads(path.read_text(encoding="utf-8")) == {"new": 1}
    assert [p.name for p in tmp_path.iterdir()] == ["report.sarif"]


def test_transient_lock_is_retried(tmp_path, monkeypatch):
    from safeai.report import json_report

    real = json_report.os.replace
    calls = []

    def flaky(src, dst):
        calls.append(1)
        if len(calls) < 3:
            raise PermissionError(5, "Access is denied")
        real(src, dst)

    monkeypatch.setattr(json_report.os, "replace", flaky)
    monkeypatch.setattr(json_report, "_REPLACE_DELAYS", (0, 0, 0))
    dump_json_atomic({"a": 1}, str(tmp_path / "r.json"))
    assert len(calls) == 3
    assert [p.name for p in tmp_path.iterdir()] == ["r.json"]


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_new_report_gets_umask_permissions(tmp_path):
    old = os.umask(0o022)
    try:
        path = tmp_path / "r.json"
        dump_json_atomic({}, str(path))
        assert stat.S_IMODE(path.stat().st_mode) == 0o644
    finally:
        os.umask(old)


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_existing_report_keeps_its_permissions(tmp_path):
    path = tmp_path / "r.json"
    path.write_text("{}", encoding="utf-8")
    os.chmod(path, 0o640)
    dump_json_atomic({"a": 1}, str(path))
    assert stat.S_IMODE(path.stat().st_mode) == 0o640
