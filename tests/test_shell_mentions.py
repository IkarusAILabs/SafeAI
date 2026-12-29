"""Naming ``subprocess`` or ``pexpect``, or a longer word ending in ``exec`` is not a capability."""

import pytest

from safeai.analyzers.capability.analyzer import CAP_PATTERNS, CapabilityAnalyzer

SHELL = CAP_PATTERNS["shell"]


def _lines(source, rule_id, path="app.py"):
    findings = CapabilityAnalyzer().run({path: source}, [])
    return [f["line"] for f in findings if f["rule_id"] == rule_id]


@pytest.mark.parametrize("source", [
    "import subprocess\n",
    "import subprocess\n\nprocess: subprocess.Popen | None = None\n",
    "import subprocess\n\n\ndef f(p: subprocess.Popen) -> subprocess.CompletedProcess:\n    return p\n",
    "import subprocess\n\nQUIET = dict(stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)\n",
    "import subprocess as sp\n\nQUIET = dict(stdout=sp.DEVNULL)\n",
    "import subprocess\n\ntry:\n    go()\nexcept subprocess.CalledProcessError:\n    pass\n",
    "import asyncio\n\nOUT = asyncio.subprocess.PIPE\n",
    "# subprocess.run(command)\nVALUE = 1\n",
    '"""Wraps subprocess.run()."""\n\n\ndef f():\n    """Uses os.system."""\n',
    "from .subprocess_terminal import Terminal\n",
    # Another module on the same line is used; subprocess is not.
    "import logging, subprocess\n\nlogging.info('x')\n",
    "import subprocess, sys as system\n\nsystem.exit(0)\n",
    "from asyncio import sleep, subprocess\n\nOUT = subprocess.PIPE\nsleep(1)\n",
    # A type beside a call that has nothing to do with it.
    "import subprocess\n\n\ndef f(p: Annotated[subprocess.Popen, Field(gt=0)]):\n    return p\n",
    # ``pexpect`` for its exceptions only.
    "import pexpect\n\ntry:\n    go()\nexcept (pexpect.EOF, pexpect.TIMEOUT):\n    pass\n",
    "import logging, pexpect\n\nlogging.info('x')\n",
    "# pexpect.run(command)\nVALUE = 1\n",
])
def test_a_mention_is_not_reported(source):
    assert _lines(source, "CAP_shell") == []


@pytest.mark.parametrize("source, expected", [
    # The call is reported. The import beside it adds nothing.
    ("import subprocess\n\nsubprocess.run(['ls'])\n", [3]),
    ("import subprocess\n\nsubprocess.run(\n    ['ls'],\n    stdout=subprocess.PIPE,\n)\n", [3]),
    ("import subprocess\n\nsubprocess.run(['ls'], stdout=subprocess.PIPE)\n", [3]),
    ("import os\n\nos.system('ls')\n", [3]),
    ("import asyncio\n\n\nasync def f(c):\n    await asyncio.create_subprocess_shell(c)\n", [5]),
    # The call does not match the pattern, so the import is its only sign.
    ("import subprocess as sp\n\nsp.run(['ls'])\n", [1]),
    ("from subprocess import run\n\nrun(['ls'])\n", [1]),
    ("from subprocess import PIPE, run as go\n\ngo(['ls'], stdout=PIPE)\n", [1]),
    ("from tools.subprocess import go\n\ngo('ls')\n", [1]),
    ("from subprocess import *\n\nrun(['ls'])\n", [1]),
    ("def f():\n    import subprocess as sp\n    return sp.run(['ls'])\n", [2]),
    # Several modules on one line.
    ("import logging, subprocess\n\nlogging.info('x')\nsubprocess.run(['ls'])\n", [4]),
    ("import logging, subprocess as sp\n\nlogging.info('x')\nsp.run(['ls'])\n", [1]),
    ("import logging, tools.subprocess as go\n\ngo.start('ls')\n", [1]),
    ("from asyncio import sleep, subprocess as sp\n\nsp.create(['ls'])\n", [1]),
    ("from tools.subprocess import a, subprocess\n\na('ls')\n", [1]),
    # Handed on instead of called.
    ("import subprocess\n\nRUN = partial(subprocess.run, check=True)\n", [3]),
    ("import subprocess\n\nrun = getattr(subprocess, 'run')\n", [3]),
    # A string can be a script that runs elsewhere, or a dynamic import.
    ("SCRIPT = 'import subprocess; subprocess.run(cmd)'\n", [1]),
    ("import importlib\n\nm = importlib.import_module('subprocess')\n", [3]),
    # Python evaluates an annotation, so a call inside one runs.
    ("import subprocess\n\n\ndef f(x: subprocess.run(['ls']) = None):\n    return x\n", [4]),
    ("import subprocess\n\n\ndef f() -> subprocess.check_output(['ls']):\n    pass\n", [4]),
    ("import subprocess\n\nx: subprocess.run(['ls']) = 1\n", [3]),
    ("import subprocess\n\n\ndef f(x: Annotated[int, subprocess.run(['ls'])]):\n    pass\n", [4]),
    ("import subprocess\n\n\ndef f(x: go(subprocess.run, ['ls'])):\n    pass\n", [4]),
    ("import subprocess as sp\n\n\ndef f(x: sp.run(['ls'])):\n    pass\n", [1]),
    # A mention and a call on one line.
    ("import subprocess\n\np: subprocess.Popen = subprocess.Popen(['ls'])\n", [3]),
    ("import subprocess\n\nsubprocess.run(['é'])  # subprocess\n", [3]),
])
def test_execution_stays_reported(source, expected):
    assert _lines(source, "CAP_shell") == expected


@pytest.mark.parametrize("source, path", [
    ("import subprocess\nthis does not parse (\n", "app.py"),
    ("import subprocess\n", "notes.txt"),
])
def test_other_files_are_matched_by_line_as_before(source, path):
    assert _lines(source, "CAP_shell", path) == [1]


@pytest.mark.parametrize("call", [
    f"os.{name}(path, args)" for name in (
        "execl", "execle", "execlp", "execlpe", "execv", "execve", "execvp", "execvpe",
        "spawnl", "spawnle", "spawnlp", "spawnlpe", "spawnv", "spawnve", "spawnvp", "spawnvpe",
        "posix_spawn", "posix_spawnp")])
def test_os_calls_that_start_a_program_are_reported(call):
    assert _lines(f"import os\n\n{call}\n", "CAP_shell") == [3]


@pytest.mark.parametrize("source, expected", [
    ("import pexpect\n\npexpect.run('ls')\n", [3]),
    ("import pexpect\n\nchild = pexpect.spawn('ls')\nchild.expect(pexpect.EOF)\n", [3]),
    ("from pexpect import popen_spawn\n\npopen_spawn.PopenSpawn('ls')\n", [3]),
    ("import logging, pexpect\n\nlogging.info('x')\npexpect.run('ls')\n", [4]),
    # The call does not match the pattern, so the import is its only sign.
    ("import pexpect as px\n\npx.run('ls')\n", [1]),
    ("from pexpect import spawn\n\nspawn('ls')\n", [1]),
    ("from pexpect.replwrap import bash\n\nbash()\n", [1]),
])
def test_pexpect_is_reported(source, expected):
    assert _lines(source, "CAP_shell") == expected


@pytest.mark.parametrize("source", [
    'import multiprocessing\n\nmultiprocessing.set_start_method("spawn")\n',
    'import multiprocessing\n\nCONTEXT = multiprocessing.get_context("spawn")\n',
    "exec(code)\n",
    "repos.execute(query)\n",
    "repos.spawnl(1)\n",
    "enemies.spawn(3)\n",
])
def test_a_lookalike_is_not_a_shell(source):
    assert _lines(source, "CAP_shell") == []


@pytest.mark.parametrize("line", [
    "pexpect==4.9.0", "See https://pexpect.readthedocs.io for details."])
def test_naming_the_pexpect_package_is_not_a_shell(line):
    assert _lines(line + "\n", "CAP_shell", "notes.txt") == []


@pytest.mark.parametrize("call", [
    "updated_noexec(flag)", "ast.literal_eval(text)", "run_pre_exec(cmd)", "my_eval(x)"])
def test_a_longer_name_is_not_code_execution(call):
    assert _lines(call + "\n", "CAP_code_exec") == []


@pytest.mark.parametrize("call", ["exec(code)", "x = eval(text)", "builtins.exec(code)",
                                  "(eval(text))", "frame.eval(text)"])
def test_exec_and_eval_stay_reported(call):
    assert _lines(call + "\n", "CAP_code_exec") == [1]
