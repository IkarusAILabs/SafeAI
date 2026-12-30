import pytest

from safeai.analysis.import_graph import build_import_graph
from safeai.analysis.semantic import (
    build_semantic_document,
    resolve_symbol,
    resolve_symbol_origin,
)
from safeai.engine.scan import run_scan


def test_semantic_resolution_and_alias():
    content = """
import subprocess as sp
from mypkg.tools import run_shell as runner

def call_a():
    return sp.run("ls")

def call_b():
    return runner("pwd")
"""
    doc = build_semantic_document("a.py", content, module_name="app.main")
    assert resolve_symbol(doc, "sp.run") == "subprocess.run"
    assert resolve_symbol(doc, "runner") == "mypkg.tools.run_shell"


def test_resolve_symbol_origin_uses_import_graph(tmp_path):
    a = tmp_path / "a.py"
    b = tmp_path / "b.py"
    a.write_text("from b import do_it\n\ndo_it()\n")
    b.write_text("def do_it():\n    return 1\n")

    doc_a = build_semantic_document(str(a), a.read_text(), module_name="a")
    doc_b = build_semantic_document(str(b), b.read_text(), module_name="b")
    graph = build_import_graph(str(tmp_path), [str(a), str(b)], {str(a): doc_a, str(b): doc_b})

    origin = resolve_symbol_origin(doc_a, "do_it", import_graph=graph)
    assert origin["file"].endswith("b.py")


def test_init_reexport_from_same_named_submodule(tmp_path):
    init = tmp_path / "scraper" / "__init__.py"
    sub = tmp_path / "scraper" / "scraper.py"
    init.parent.mkdir()
    init.write_text("from .scraper import Scraper\n")
    sub.write_text("class Scraper:\n    pass\n")

    doc = build_semantic_document(str(init), init.read_text(), module_name="scraper")
    assert resolve_symbol(doc, "Scraper") == "scraper.scraper.Scraper"


def test_resolve_symbol_handles_cycle_gracefully(tmp_path):
    init = tmp_path / "pkg" / "__init__.py"
    init.parent.mkdir()
    init.write_text("from .core import Core\n")

    doc = build_semantic_document(str(init), init.read_text(), module_name="pkg")
    graph = build_import_graph(
        str(tmp_path),
        [str(init)],
        {str(init): doc},
    )

    origin = resolve_symbol_origin(doc, "Core", import_graph=graph)
    assert origin["file"].endswith("__init__.py")


def _resolved(content, name):
    return resolve_symbol(build_semantic_document("a.py", content, module_name="app.main"), name)


@pytest.mark.parametrize("content", [
    "def f():\n    from subprocess import run as go\n",
    "async def f():\n    if x:\n        from subprocess import run as go\n",
    "def f():\n    def g():\n        from subprocess import run as go\n",
    "class C:\n    from subprocess import run as go\n",
    "class C:\n    def f(self):\n        from subprocess import run as go\n",
    "if x:\n    from subprocess import run as go\n",
    "try:\n    from subprocess import run as go\nexcept ImportError:\n    go = None\n",
    "go = None\ntry:\n    from subprocess import run as go\nexcept ImportError:\n    pass\n",
    "try:\n    from subprocess import run as go\nexcept ImportError:\n    from old import go\n",
    "try:\n    import missing\nexcept ImportError:\n    from subprocess import run as go\n",
    "def f():\n    from subprocess import run as go\ndef g():\n    from subprocess import run as go\n",
])
def test_an_import_below_the_top_level_is_read(content):
    assert _resolved(content, "go") == "subprocess.run"


@pytest.mark.parametrize("content, expected", [
    ("from mylib import go\ndef f():\n    from subprocess import run as go\n", "mylib.go"),
    ("def f():\n    from subprocess import run as go\nfrom mylib import go\n", "mylib.go"),
    ("import mylib as go\ndef f():\n    from subprocess import run as go\n", "mylib"),
    ("from mylib import go\nif x:\n    from subprocess import run as go\n", "mylib.go"),
    (("try:\n    from mylib import go\nexcept ImportError:\n    pass\n"
      "def f():\n    from subprocess import run as go\n"), "mylib.go"),
    ("def go():\n    pass\ndef f():\n    from subprocess import run as go\n", "go"),
    ("class go:\n    pass\ndef f():\n    from subprocess import run as go\n", "go"),
    ("go = make()\ndef f():\n    from subprocess import run as go\n", "go"),
])
def test_a_top_level_name_wins_over_a_nested_import(content, expected):
    assert _resolved(content, "go") == expected


@pytest.mark.parametrize("other", [
    "def g():\n    from mylib import go\n",
    "def g(go):\n    go()\n",
    "def g():\n    go = make()\n    go()\n",
    "def g():\n    def go():\n        pass\n    go()\n",
    "class C:\n    def g(self):\n        from mylib import go\n",
])
def test_a_name_with_two_meanings_in_two_functions_is_left_out(other):
    content = f"def f():\n    from subprocess import run as go\n{other}"
    assert _resolved(content, "go") == "go"


def test_a_builtin_is_not_replaced_by_an_import_in_a_function():
    assert _resolved("def f():\n    from os import open\ndef g():\n    open('a')\n", "open") == "open"


@pytest.mark.parametrize("content, expected", [
    ("if TYPE_CHECKING:\n    from mylib import go\n", "go"),
    ("if typing.TYPE_CHECKING:\n    from mylib import go\n", "go"),
    ("if TYPE_CHECKING:\n    from hints import go\nelse:\n    from mylib import go\n", "mylib.go"),
    ("if not TYPE_CHECKING:\n    from mylib import go\nelse:\n    from hints import go\n", "mylib.go"),
])
def test_an_import_for_type_hints_only_does_not_count(content, expected):
    assert _resolved(content, "go") == expected


def test_a_nested_submodule_import_binds_the_package():
    content = "def f():\n    import os.path\n    import urllib.request as req\n    os.system('ls')\n"
    assert _resolved(content, "os.system") == "os.system"
    assert _resolved(content, "req.urlopen") == "urllib.request.urlopen"


def test_a_relative_import_in_a_function_is_resolved():
    assert _resolved("def f():\n    from .tools import go\n", "go") == "app.tools.go"


def test_scan_finds_an_agent_whose_framework_is_imported_in_a_function(tmp_path):
    (tmp_path / "agent.py").write_text(
        "def build():\n    from pydantic_ai import Agent\n"
        '    return Agent("openai:gpt-4o", name="ops")\n', encoding="utf-8")
    models = run_scan(str(tmp_path))["agent_models"]
    assert [(m["framework"], a["name"]) for m in models for a in m["data"]["agents"]] == [
        ("pydantic_ai", "ops")]


def test_scan_gives_a_tool_the_shell_access_it_imports_in_its_body(tmp_path):
    (tmp_path / "agent.py").write_text(
        'from langchain.tools import tool\n\n@tool\ndef run(cmd: str):\n    """Run a command."""\n'
        "    from subprocess import run as execute\n    return execute(cmd, shell=True)\n",
        encoding="utf-8")
    [entry] = run_scan(str(tmp_path))["tool_surface"]
    assert entry["tool_key"].endswith("run")
    assert [c["name"] for c in entry["capabilities"]] == ["shell_execution"]
