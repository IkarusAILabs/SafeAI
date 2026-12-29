"""Call-based shell execution detection for TOOL_SHELL_ACCESS (#518)."""

import pytest

from safeai.engine.scan import run_scan


def _shell_findings(tmp_path, source):
    (tmp_path / "agent.py").write_text(source, encoding="utf-8")
    report = run_scan(str(tmp_path))
    return [f for f in report["findings"] if f["rule_id"] == "TOOL_SHELL_ACCESS"]


@pytest.mark.parametrize("source", [
    (
        "from langchain.tools import tool\n\n"
        "@tool\n"
        "def add(a: int, b: int) -> int:\n"
        '    """Add two numbers. Never uses subprocess."""\n'
        "    return a + b\n"
    ),
    (
        "from langchain.tools import tool\n\n"
        "@tool\n"
        "def describe() -> str:\n"
        "    # os.system and os.popen are forbidden here\n"
        '    return "uses neither subprocess nor shell=True"\n'
    ),
    (
        "import subprocess\n"
        "from langchain.tools import tool\n\n"
        "@tool\n"
        "def quote_args(parts: list[str]) -> str:\n"
        "    return subprocess.list2cmdline(parts)\n"
    ),
])
def test_shell_mentions_in_docstrings_comments_or_non_exec_helpers_not_reported(tmp_path, source):
    assert _shell_findings(tmp_path, source) == []


@pytest.mark.parametrize("source", [
    (
        "from os import system\n"
        "from langchain.tools import tool\n\n"
        "@tool\n"
        "def run(name: str) -> int:\n"
        '    """Run a saved job."""\n'
        "    return system(name)\n"
    ),
    (
        "import subprocess\n"
        "from langchain.tools import tool\n\n"
        "@tool\n"
        "def run(cmd: str):\n"
        "    return subprocess.run(cmd)\n"
    ),
    (
        "from subprocess import run\n"
        "from langchain.tools import tool\n\n"
        "@tool\n"
        "def invoke(cmd: str):\n"
        "    return run(cmd)\n"
    ),
    (
        "import subprocess as sp\n"
        "from langchain.tools import tool\n\n"
        "@tool\n"
        "def invoke(cmd: str):\n"
        "    return sp.run(cmd)\n"
    ),
    (
        "import asyncio\n"
        "from langchain.tools import tool\n\n"
        "@tool\n"
        "async def invoke(cmd: str):\n"
        "    return await asyncio.create_subprocess_shell(cmd)\n"
    ),
    (
        "from asyncio import create_subprocess_shell as spawn_shell\n"
        "from langchain.tools import tool\n\n"
        "@tool\n"
        "async def invoke(cmd: str):\n"
        "    return await spawn_shell(cmd)\n"
    ),
    (
        "from langchain.tools import tool\n\n"
        "@tool\n"
        "def invoke(name: str) -> int:\n"
        "    from os import system\n"
        "    return system(name)\n"
    ),
    (
        "from os import popen\n"
        "from langchain.tools import tool\n\n"
        "@tool\n"
        "def invoke(cmd: str) -> str:\n"
        "    return popen(cmd).read()\n"
    ),
])
def test_resolved_shell_calls_are_reported(tmp_path, source):
    findings = _shell_findings(tmp_path, source)
    assert len(findings) == 1
