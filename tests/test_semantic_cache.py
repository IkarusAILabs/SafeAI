"""The semantic document is built once per (path, content, module)."""
import os

from safeai.analysis import semantic
from safeai.analysis.semantic import build_semantic_document
from safeai.engine.orchestrator import run_scan

SRC = "import subprocess\n\ndef run(c):\n    subprocess.run(c, shell=True)\n"


def test_same_input_shares_one_document():
    a = build_semantic_document("cache_t.py", SRC, module_name="m")
    b = build_semantic_document("cache_t.py", SRC, module_name="m")
    assert a is b


def test_each_argument_is_part_of_the_key():
    base = build_semantic_document("cache_k.py", SRC, module_name="m")
    assert build_semantic_document("cache_k2.py", SRC, module_name="m") is not base
    assert build_semantic_document("cache_k.py", SRC + "x = 1\n", module_name="m") is not base
    other = build_semantic_document("cache_k.py", SRC, module_name="n")
    assert other is not base and other.module_name == "n"


def test_default_module_name_matches_empty_string():
    a = build_semantic_document("cache_d.py", SRC)
    assert build_semantic_document("cache_d.py", SRC, "") is a


def test_cache_is_bounded():
    info = semantic._build_semantic_document.cache_info()
    assert info.maxsize == semantic._DOCUMENT_CACHE_SIZE


def test_scans_do_not_modify_shared_documents(monkeypatch):
    """A caller that changed a cached document would corrupt later scans."""
    cached = semantic._build_semantic_document
    seen = set()

    def recording(path, content, module_name):
        seen.add((path, content, module_name))
        return cached(path, content, module_name)

    monkeypatch.setattr(semantic, "_build_semantic_document", recording)
    here = os.path.dirname(os.path.abspath(__file__))
    examples = os.path.join(os.path.dirname(here), "examples")
    projects = [os.path.join(examples, n) for n in sorted(os.listdir(examples))]
    # Every authority benchmark case: the parsers of all frameworks.
    for top, dirs, _ in os.walk(os.path.join(here, "benchmarks")):
        if "input" in dirs:
            projects.append(os.path.join(top, "input"))
    for project in projects:
        if os.path.isdir(project):
            run_scan(project)
    assert len(seen) > 50
    for path, content, module_name in seen:
        shared = cached(path, content, module_name)
        fresh = cached.__wrapped__(path, content, module_name)
        assert vars(shared) == vars(fresh), path
