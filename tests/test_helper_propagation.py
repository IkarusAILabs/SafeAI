"""Tests for following same-file helper functions called by a tool (#646)."""

import json
import textwrap

from safeai.cmd.cli import main
from safeai.engine.orchestrator import run_scan


def _scan(tmp_path, source, name="agent.py"):
    (tmp_path / name).write_text(textwrap.dedent(source), encoding="utf-8")
    return run_scan(str(tmp_path))


def _surface(report):
    return {
        e["tool_key"]: {c["name"]: c["access_mode"] for c in e["capabilities"]}
        for e in report["tool_surface"]
    }


def test_tool_inherits_helper_shell_with_helper_line(tmp_path):
    report = _scan(tmp_path, """
        import subprocess
        from langchain.tools import tool

        def run(cmd):
            return subprocess.run(cmd, shell=True)

        @tool
        def deploy(target: str):
            \"\"\"Deploy.\"\"\"
            return run(f"make {target}")
    """)
    surface = _surface(report)
    assert surface["tool:deploy"] == {"shell_execution": "execute"}
    assert "shell_execution" not in surface.get("unknown:unattributed", {})
    entry = next(e for e in report["tool_surface"] if e["tool_key"] == "tool:deploy")
    assert entry["capabilities"][0]["evidence"] == [{"path": "agent.py", "line": 6}]


def test_two_tools_sharing_helper_both_get_access(tmp_path):
    report = _scan(tmp_path, """
        import subprocess
        from langchain.tools import tool

        def run(cmd):
            return subprocess.run(cmd, shell=True)

        @tool
        def deploy(target: str):
            \"\"\"Deploy.\"\"\"
            return run(f"make {target}")

        @tool
        def test(suite: str):
            \"\"\"Test.\"\"\"
            return run(f"pytest {suite}")
    """)
    surface = _surface(report)
    assert surface["tool:deploy"] == {"shell_execution": "execute"}
    assert surface["tool:test"] == {"shell_execution": "execute"}


def test_transitive_helpers_up_to_depth_limit(tmp_path):
    report = _scan(tmp_path, """
        import subprocess
        from langchain.tools import tool

        def leaf(cmd):
            return subprocess.run(cmd, shell=True)

        def mid(cmd):
            return leaf(cmd)

        @tool
        def deploy(target: str):
            \"\"\"Deploy.\"\"\"
            return mid(target)
    """)
    assert _surface(report)["tool:deploy"] == {"shell_execution": "execute"}


def test_helper_cycle_terminates_cleanly(tmp_path):
    report = _scan(tmp_path, """
        import subprocess
        from langchain.tools import tool

        def a(n):
            return b(n)

        def b(n):
            if n <= 0:
                return subprocess.run("echo done", shell=True)
            return a(n - 1)

        @tool
        def deploy(n: int):
            \"\"\"Deploy.\"\"\"
            return a(n)
    """)
    assert _surface(report)["tool:deploy"] == {"shell_execution": "execute"}


def test_local_variable_shadowing_helper_is_not_followed(tmp_path):
    report = _scan(tmp_path, """
        import subprocess
        from langchain.tools import tool

        def run(cmd):
            return subprocess.run(cmd, shell=True)

        @tool
        def deploy(run):
            \"\"\"Shadowed helper.\"\"\"
            return run("echo hi")
    """)
    surface = _surface(report)
    assert "tool:deploy" not in surface
    assert surface["unknown:unattributed"] == {"shell_execution": "execute"}


def test_uncalled_helper_stays_unattributed(tmp_path):
    report = _scan(tmp_path, """
        import subprocess
        from langchain.tools import tool

        def unused_helper(cmd):
            return subprocess.run(cmd, shell=True)

        @tool
        def ping():
            \"\"\"Ping.\"\"\"
            return "pong"
    """)
    surface = _surface(report)
    assert "tool:ping" not in surface
    assert surface["unknown:unattributed"] == {"shell_execution": "execute"}


def test_second_tool_calling_helper_triggers_escalation_gate(tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    agent = project / "agent.py"
    baseline = tmp_path / "baseline.json"

    agent.write_text(textwrap.dedent("""
        import subprocess
        from langchain.tools import tool

        def run(cmd):
            return subprocess.run(cmd, shell=True)

        @tool
        def deploy(target: str):
            \"\"\"Deploy.\"\"\"
            return run(f"make {target}")

        @tool
        def status():
            \"\"\"Status.\"\"\"
            return "ok"
    """), encoding="utf-8")
    baseline.write_text(json.dumps(run_scan(str(project))), encoding="utf-8")

    agent.write_text(textwrap.dedent("""
        import subprocess
        from langchain.tools import tool

        def run(cmd):
            return subprocess.run(cmd, shell=True)

        @tool
        def deploy(target: str):
            \"\"\"Deploy.\"\"\"
            return run(f"make {target}")

        @tool
        def status():
            \"\"\"Status.\"\"\"
            return run("uptime")
    """), encoding="utf-8")
    assert main([
        "scan", str(project), "--no-registry",
        "--baseline", str(baseline),
        "--fail-on-escalation", "medium",
    ]) == 1
