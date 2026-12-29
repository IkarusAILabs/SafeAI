"""A longer name, a comment or an unused ``pathlib`` is not file access."""

import pytest

from safeai.analyzers.capability.analyzer import CapabilityAnalyzer


def _lines(source, path="app.py"):
    findings = CapabilityAnalyzer().run({path: source}, [])
    return [f["line"] for f in findings if f["rule_id"] == "CAP_filesystem"]


@pytest.mark.parametrize("line", [
    "urlopen(url)", "x = subprocess.Popen(cmd)", "if is_open(port):", "repos.remove(name)",
    "mypathlib = 1",
])
@pytest.mark.parametrize("path", ["app.py", "app.ts", "notes.yml"])
def test_a_longer_name_is_not_reported(line, path):
    assert _lines(line + "\n", path) == []


@pytest.mark.parametrize("line", [
    "f = open(name)", "f = fdopen(fd)", "f = fopen(name)", "f = safe_open(name)",
    "f = smart_open(name)", "f = path.open()", "f = fs.open(name)", "os.remove(name)",
    "os.write(fd, data)",
])
@pytest.mark.parametrize("path", ["app.py", "app.ts"])
def test_a_file_call_is_reported(line, path):
    assert _lines(line + "\n", path) == [1]


@pytest.mark.parametrize("source", [
    "# open(name) and pathlib\nx = 1\n",
    '"""Uses open(name) and pathlib."""\n',
    "import webbrowser\nwebbrowser.open(url)\n",
    "class Door:\n    def open(self):\n        pass\n",
    "class Door:\n    async def open(self):\n        pass\n",
    "def safe_open(door):\n    pass\n",
    "from pathlib import Path\n\nHERE = Path(__file__).parent / 'data'\n",
    "import pathlib\n\n\ndef f(path: pathlib.Path) -> pathlib.Path:\n    return path / 'x'\n",
    # A variable that happens to have the name of a file function.
    "from pathlib import Path\n\nexists = True\nprint(Path('x'), exists)\n",
])
def test_a_mention_is_not_reported(source):
    assert _lines(source) == []


@pytest.mark.parametrize("use", [
    "Path('x').read_text()",
    "Path('x').write_bytes(b'')",
    "run(Path('x').read_text)",  # passed on, for example to asyncio.to_thread
    "Path('x').exists()",
    "import shutil; shutil.copy('a', 'b')",
    "import os; os.makedirs('x')",
    "from os import listdir; listdir('x')",
    "import os as system; system.listdir('x')",
    "from shutil import copyfile as copy; copy('a', 'b')",
    "import tempfile; tempfile.mkdtemp()",
    "from tempfile import TemporaryDirectory; TemporaryDirectory()",
    "import sqlite3; sqlite3.connect('x.db')",
    "from sqlite3 import connect; connect('x.db')",
    "import logging; logging.FileHandler('x.log')",
    "from dotenv import load_dotenv; load_dotenv('x')",
])
def test_the_first_import_stays_when_it_is_the_only_sign(use):
    assert _lines(f"import sys\nfrom pathlib import Path\nfrom pathlib import PurePath\n{use}\n") == [2]


def test_the_import_goes_when_another_line_is_reported():
    assert _lines("from pathlib import Path\n\nPath('x').read_text()\nopen('y')\n") == [4]


@pytest.mark.parametrize("source, expected", [
    ("import pathlib\n\npathlib.Path('x').write_text('y')\n", [3]),
    ("import pathlib\n\npathlib.Path(\n    'x'\n).write_text('y')\n", [3]),
    # Text in a string may be a script.
    ("SCRIPT = \"open('x').read()\"\n", [1]),
    ("SCRIPT = '''\nfrom pathlib import Path\n'''\n", [2]),
    # A mention and a call on one line.
    ("f = open('x')  # not urlopen(\n", [1]),
    ("def f(p: pathlib.Path): return open(p)\n", [1]),
    ("é = 1; open('x')  # é open(\n", [1]),
    # Python evaluates annotations and defaults.
    ("def f(x=open('y')):\n    pass\n", [1]),
    ("x: open('y')\n", [1]),
])
def test_real_use_beside_a_mention_is_reported(source, expected):
    assert _lines(source) == expected


@pytest.mark.parametrize("source, expected", [
    ("from pathlib import Path\nif:\n", [1]),
    ("# open(x)\x0c\nfrom pathlib import Path\n", [1, 3]),
])
def test_source_that_cannot_be_placed_keeps_every_match(source, expected):
    assert _lines(source) == expected


def test_line_endings_do_not_change_the_result():
    source = "from pathlib import Path\n\nPath('x').read_text()\n# open(x)\n"
    assert _lines(source.replace("\n", "\r\n")) == _lines(source) == [1]
