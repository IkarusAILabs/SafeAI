"""A scan that finds shell access but no tool says that tools may be missing."""

import json

import pytest

from safeai.cmd.cli import main

CLASS_TOOL = '''import subprocess


class ShellTool:
    name = "shell"

    def run(self, command: str) -> str:
        return subprocess.run(command, shell=True, capture_output=True).stdout
'''
SENTENCE = "no agent tool was recognised"


def _scan(root, out, *flags):
    out.mkdir(exist_ok=True)
    report = out / "report.json"
    argv = ["scan", str(root), "--no-registry", "--json", str(report), *flags]
    try:
        rc = main(argv)
    except SystemExit as exc:
        rc = exc.code
    return rc, json.loads(report.read_text(encoding="utf-8"))


def _project(tmp_path, files):
    root = tmp_path / "proj"
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return root


def _record(tmp_path, files):
    _, report = _scan(_project(tmp_path, files), tmp_path / "out")
    return report["analysis_completeness"].get("unrecognised_tools")


def test_a_class_based_shell_tool_is_reported(tmp_path):
    assert _record(tmp_path, {"agent.py": CLASS_TOOL}) == {
        "calls": 1, "files": 1, "examples": ["agent.py:8"]}


def test_strict_analysis_and_the_status_do_not_change(tmp_path):
    root = _project(tmp_path, {"agent.py": CLASS_TOOL})
    plain, report = _scan(root, tmp_path / "a")
    strict, strict_report = _scan(root, tmp_path / "b", "--strict-analysis")
    assert strict == plain
    assert report["analysis_completeness"]["status"] == "complete"
    assert strict_report["policy_decision"]["outcome"] == report["policy_decision"]["outcome"]


def test_the_warning_is_shown_wherever_the_result_is(tmp_path, capsys):
    root = _project(tmp_path, {"agent.py": CLASS_TOOL})
    paths = {name: tmp_path / name for name in ("c.md", "s.md", "s.json", "r.html", "m.json")}
    _, report = _scan(root, tmp_path / "out", "--pr-comment", str(paths["c.md"]),
                      "--scorecard", str(paths["s.md"]), "--scorecard-json", str(paths["s.json"]),
                      "--html", str(paths["r.html"]), "--manifest", str(paths["m.json"]))
    assert SENTENCE in capsys.readouterr().out
    assert any(n.startswith(SENTENCE) for n in report["assurance_boundary"]["coverage_notes"])
    for path in paths.values():
        assert SENTENCE in path.read_text(encoding="utf-8"), path.name


@pytest.mark.parametrize("source", [
    "import subprocess\n\nOUT = subprocess.DEVNULL\n",
    "# subprocess.run(command)\nHELP = 'call subprocess.run(command)'\n",
    "import re\n\nP = re.compile('x')\n\n\ndef updated_noexec(flag):\n    return flag\n\n\nupdated_noexec(1)\n",
    "import ast\n\nVALUE = ast.literal_eval('1')\n",
    "def go(session, model):\n    session.exec('select 1')\n    model.eval()\n",
])
def test_a_mention_is_not_a_call(tmp_path, source):
    assert _record(tmp_path, {"app.py": source}) is None


@pytest.mark.parametrize("source, line", [
    ("from subprocess import run as go\n\ngo(['ls'])\n", 3),
    ("import subprocess as sp\n\nsp.Popen(['ls'])\n", 3),
    ("import os\n\nos.system('ls')\n", 3),
    ("import asyncio\n\n\nasync def f(c):\n    await asyncio.create_subprocess_shell(c)\n", 5),
    ("def f(code):\n    exec(code)\n", 2),
])
def test_calls_are_found_through_imports(tmp_path, source, line):
    assert _record(tmp_path, {"app.py": source})["examples"] == [f"app.py:{line}"]


@pytest.mark.parametrize("path", [
    "tests/helper.py", "pkg/test_shell.py", "scripts/release.py", "docs/conf.py", "setup.py",
    ".agents/skills/check/run.py"])
def test_support_code_is_left_out(tmp_path, path):
    assert _record(tmp_path, {path: CLASS_TOOL, "app.py": "VALUE = 1\n"}) is None


def test_a_scan_root_below_a_tests_directory_is_not_support_code(tmp_path):
    root = _project(tmp_path / "tests", {"agent.py": CLASS_TOOL})
    _, report = _scan(root, tmp_path / "out")
    assert report["analysis_completeness"]["unrecognised_tools"]["calls"] == 1


def test_a_recognised_tool_silences_it(tmp_path):
    tool = ("import subprocess\n\nfrom agents import Agent, function_tool\n\n\n"
            "@function_tool\ndef run_shell(command: str) -> str:\n"
            "    \"\"\"Run a command.\"\"\"\n"
            "    return subprocess.run(command, shell=True).stdout\n\n\n"
            "agent = Agent(name='ops', tools=[run_shell])\n")
    assert _record(tmp_path, {"agent.py": tool}) is None


def test_an_mcp_server_entry_does_not_silence_it(tmp_path):
    config = '{"mcpServers": {"files": {"command": "npx", "args": ["server"]}}}\n'
    assert _record(tmp_path, {"agent.py": CLASS_TOOL, ".mcp.json": config})["calls"] == 1


def test_only_three_examples_are_listed(tmp_path):
    record = _record(tmp_path, {f"m{i}.py": CLASS_TOOL for i in range(5)})
    assert (record["calls"], record["files"], len(record["examples"])) == (5, 5, 3)
