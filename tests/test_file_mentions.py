"""Naming ``pathlib`` or a word that ends in ``open`` is not file access."""

import pytest

from safeai.analyzers.capability.analyzer import CapabilityAnalyzer

TYPED = "from pathlib import Path\n\n\ndef f(p: Path):\n    "


def _lines(source, rule_id="CAP_filesystem", path="app.py"):
    findings = CapabilityAnalyzer().run({path: source}, [])
    return [f["line"] for f in findings if f["rule_id"] == rule_id]


@pytest.mark.parametrize("path", ["app.py", "app.ts", "README.md"])
@pytest.mark.parametrize("source", [
    "urlopen(url)\n", "urllib.request.urlopen(url)\n", "subprocess.Popen(['ls'])\n",
    "os.popen('ls')\n", "setIsOpen(true)\n", "mock_open()\n",
])
def test_a_longer_name_opens_no_file(source, path):
    assert _lines(source, path=path) == []


@pytest.mark.parametrize("path", ["app.py", "app.ts", "README.md"])
@pytest.mark.parametrize("source", [
    "open(p)\n", "x = open(p)\n", "io.open(p)\n", "p.open()\n", "(open(p))\n",
    "os.fdopen(fd)\n", "os.remove(p)\n", "os.write(fd, b)\n", "urlopen(u), open(p)\n",
])
def test_opening_a_file_is_reported(source, path):
    assert _lines(source, path=path) == [1]


def test_the_other_capability_of_the_call_stays():
    assert _lines("import urllib.request\n\nurllib.request.urlopen(u)\n", "CAP_http") == [1, 3]
    assert _lines("import subprocess\n\nsubprocess.Popen(['ls'])\n", "CAP_shell") == [3]


@pytest.mark.parametrize("source", [
    "import pathlib\n",
    "from pathlib import Path\n",
    "from pathlib import Path\n\nROOT: Path | None = None\n",
    "import pathlib\n\n\ndef f(p: pathlib.Path) -> pathlib.Path:\n    return p\n",
    "# open(path) or pathlib\nVALUE = 1\n",
    '"""Uses pathlib."""\n\n\ndef f():\n    """Calls open(path)."""\n',
    # The same names on strings, lists and matches reach no file.
    TYPED + "return 'a'.replace('a', 'b')\n",
    TYPED + "return [1].copy()\n",
    TYPED + "return MATCH.group(1)\n",
])
def test_a_mention_is_not_reported(source):
    assert _lines(source) == []


@pytest.mark.parametrize("source, expected", [
    # The access is reported. The import beside it adds nothing.
    ("import pathlib\n\npathlib.Path('x').unlink()\n", [3]),
    (TYPED + "return p.open()\n", [5]),
    (TYPED + "return open(p)\n", [5]),
    # The access does not match the pattern, so the import is its only sign.
    ("from pathlib import Path\n\nPath('x').unlink()\n", [1]),
    ("from pathlib import Path as P\n\np = P('x')\n", [1]),
    ("from pathlib import *\n", [1]),
    ("from pathlib import Path; Path('x').unlink()\n", [1]),
    ("def f():\n    from pathlib import Path\n    return Path('x').read_text()\n", [2]),
    # ``Path`` is only a type here, and the file is still changed.
    (TYPED + "p.unlink()\n", [1]),
    (TYPED + "p.write_text('x')\n", [1]),
    (TYPED + "p.replace('y')\n", [1]),
    (TYPED + "p.replace(target='y')\n", [1]),
    (TYPED + "return map(p.rename, 'y')\n", [1]),
    (TYPED + "shutil.move(p, 'y')\n", [1]),
    (TYPED + "os.unlink(p)\n", [1]),
    (TYPED + "(p\n     .parent\n     .mkdir())\n", [1]),
    ("import pathlib\n\n\ndef f(p: pathlib.Path):\n    p.unlink()\n", [1]),
    ("import pathlib\n\n\ndef f(p: pathlib.Path): p.unlink()\n", [1]),
    # The line matches in its comment only, which hides nothing.
    (TYPED + "p.unlink()  # a pathlib path\n", [1]),
    ("from pathlib import Path\n\nPath('x').unlink()  # pathlib\n", [1]),
    # One access that is reported does not hide another.
    (TYPED + "open(p)\n    p.unlink()\n", [1, 5]),
    # A string can be a script. Source that does not parse is not judged.
    ("SCRIPT = 'open(path)'\n", [1]),
    ("from pathlib import Path\nprint 'x'\n", [1]),
])
def test_file_access_keeps_a_finding(source, expected):
    assert _lines(source) == expected


def test_other_languages_keep_their_mentions():
    assert _lines("# open(path)\n", path="tools.yaml") == [1]
