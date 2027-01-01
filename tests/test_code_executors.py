"""Tests for local and sandboxed code executors in Google ADK and AutoGen (#667)."""

import json
import textwrap

import pytest

from safeai.cmd.cli import main
from safeai.engine.orchestrator import run_scan


def _scan(tmp_path, source, name="agent.py"):
    (tmp_path / name).write_text(textwrap.dedent(source), encoding="utf-8")
    return run_scan(str(tmp_path))


def _attributed(report):
    return {
        e["tool_key"]: {c["name"]: c["access_mode"] for c in e["capabilities"]}
        for e in report["tool_surface"]
        if e["tool_key"] != "unknown:unattributed"
    }


def _code_exec_evidence(report):
    return [
        ev
        for cap in report["normalized_capabilities"]
        if cap["name"] == "code_exec"
        for ev in cap["evidence"]
    ]


# --- Google ADK ---------------------------------------------------------


def test_google_adk_unsafe_local_code_executor(tmp_path):
    report = _scan(tmp_path, """
        from google.adk.agents import LlmAgent
        from google.adk.code_executors import UnsafeLocalCodeExecutor

        root_agent = LlmAgent(
            name="helper",
            model="gemini-2.5-flash",
            code_executor=UnsafeLocalCodeExecutor(),
        )
    """)
    assert "google_adk" in report["detected_frameworks"]
    assert _attributed(report) == {
        "tool:unsafelocalcodeexecutor": {"code_exec": "execute"},
    }
    evidence = _code_exec_evidence(report)
    assert any("UnsafeLocalCodeExecutor" in e and "local" in e and "unsandboxed" in e for e in evidence)
    model = next(m["data"] for m in report["agent_models"] if m["framework"] == "google_adk")
    assert "UnsafeLocalCodeExecutor" in model["tools"]
    assert any("local, unsandboxed" in e for e in model["detection_evidence"])
    cap_finding = next(f for f in report["findings"] if f["rule_id"] == "CAP_code_exec")
    assert "local" in cap_finding["evidence"] and "unsandboxed" in cap_finding["evidence"]


@pytest.mark.parametrize(("cls_name", "expected_marker"), [
    ("ContainerCodeExecutor", "sandboxed: docker"),
    ("BuiltInCodeExecutor", "sandboxed: remote"),
    ("VertexAiCodeExecutor", "sandboxed: remote"),
    ("AgentEngineSandboxCodeExecutor", "sandboxed: remote"),
])
def test_google_adk_sandboxed_code_executors(tmp_path, cls_name, expected_marker):
    report = _scan(tmp_path, f"""
        from google.adk.agents import Agent
        from google.adk.code_executors import {cls_name}

        root_agent = Agent(
            name="sandboxed",
            model="gemini-2.5-flash",
            code_executor={cls_name}(),
        )
    """)
    assert _attributed(report) == {
        f"tool:{cls_name.lower()}": {"code_exec": "execute"},
    }
    evidence = _code_exec_evidence(report)
    assert any(cls_name in e and expected_marker in e for e in evidence)
    # Sandboxed executors carry a lower risk weight than unsandboxed local ones.
    cap = next(c for c in report["normalized_capabilities"] if c["name"] == "code_exec")
    assert cap["risk_weight"] < 1.8


def test_google_adk_executor_via_variable_and_alias(tmp_path):
    report = _scan(tmp_path, """
        from google.adk.agents import LlmAgent
        from google.adk.code_executors import UnsafeLocalCodeExecutor as LocalExec

        def make_agent():
            executor = LocalExec()
            return LlmAgent(name="helper", model="gemini-2.5-flash", code_executor=executor)
    """)
    assert _attributed(report) == {
        "tool:unsafelocalcodeexecutor": {"code_exec": "execute"},
    }
    assert any("local, unsandboxed" in e for e in _code_exec_evidence(report))


def test_google_adk_executor_via_module_alias(tmp_path):
    report = _scan(tmp_path, """
        import google.adk.code_executors as ce
        from google.adk.agents import LlmAgent

        executor = ce.ContainerCodeExecutor()
        root_agent = LlmAgent(name="helper", model="gemini-2.5-flash", code_executor=executor)
    """)
    assert _attributed(report) == {
        "tool:containercodeexecutor": {"code_exec": "execute"},
    }
    assert any("sandboxed: docker" in e for e in _code_exec_evidence(report))


def test_google_adk_unused_executor_import_not_reported(tmp_path):
    report = _scan(tmp_path, """
        from google.adk.agents import LlmAgent
        from google.adk.code_executors import UnsafeLocalCodeExecutor

        root_agent = LlmAgent(name="helper", model="gemini-2.5-flash")
    """)
    assert _attributed(report) == {}
    assert _code_exec_evidence(report) == []


def test_google_adk_instantiated_but_unattached_executor_not_reported(tmp_path):
    report = _scan(tmp_path, """
        from google.adk.agents import LlmAgent
        from google.adk.code_executors import UnsafeLocalCodeExecutor

        unused = UnsafeLocalCodeExecutor()
        root_agent = LlmAgent(name="helper", model="gemini-2.5-flash")
    """)
    assert _attributed(report) == {}
    assert _code_exec_evidence(report) == []


def test_google_adk_local_class_shadowing_not_reported(tmp_path):
    report = _scan(tmp_path, """
        from google.adk.agents import LlmAgent

        class UnsafeLocalCodeExecutor:
            pass

        root_agent = LlmAgent(
            name="helper",
            model="gemini-2.5-flash",
            code_executor=UnsafeLocalCodeExecutor(),
        )
    """)
    assert _attributed(report) == {}
    assert _code_exec_evidence(report) == []


def test_google_adk_local_class_in_function_shadowing_not_reported(tmp_path):
    report = _scan(tmp_path, """
        from google.adk.agents import LlmAgent
        from google.adk.code_executors import UnsafeLocalCodeExecutor

        def build():
            class UnsafeLocalCodeExecutor:
                pass
            return LlmAgent(
                name="helper",
                model="gemini-2.5-flash",
                code_executor=UnsafeLocalCodeExecutor(),
            )
    """)
    assert _attributed(report) == {}
    assert _code_exec_evidence(report) == []


def test_google_adk_own_package_not_reported(tmp_path):
    pkg = tmp_path / "google" / "adk" / "code_executors"
    pkg.mkdir(parents=True)
    (tmp_path / "google" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "google" / "adk" / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "__init__.py").write_text(
        "class UnsafeLocalCodeExecutor:\n    pass\n", encoding="utf-8"
    )
    report = _scan(tmp_path, """
        from google.adk.agents import LlmAgent
        from google.adk.code_executors import UnsafeLocalCodeExecutor

        root_agent = LlmAgent(
            name="helper",
            model="gemini-2.5-flash",
            code_executor=UnsafeLocalCodeExecutor(),
        )
    """, name="main.py")
    assert _attributed(report) == {}
    assert _code_exec_evidence(report) == []


def test_google_adk_none_executor_not_reported(tmp_path):
    report = _scan(tmp_path, """
        from google.adk.agents import LlmAgent
        from google.adk.code_executors import UnsafeLocalCodeExecutor

        root_agent = LlmAgent(name="helper", model="gemini-2.5-flash", code_executor=None)
    """)
    assert _attributed(report) == {}
    assert _code_exec_evidence(report) == []


def test_google_adk_adding_local_executor_triggers_escalation_gate(tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    agent = project / "agent.py"
    baseline = tmp_path / "baseline.json"

    agent.write_text(textwrap.dedent("""
        from google.adk.agents import LlmAgent

        root_agent = LlmAgent(name="helper", model="gemini-2.5-flash")
    """), encoding="utf-8")
    baseline.write_text(json.dumps(run_scan(str(project))), encoding="utf-8")

    agent.write_text(textwrap.dedent("""
        from google.adk.agents import LlmAgent
        from google.adk.code_executors import UnsafeLocalCodeExecutor

        root_agent = LlmAgent(
            name="helper",
            model="gemini-2.5-flash",
            code_executor=UnsafeLocalCodeExecutor(),
        )
    """), encoding="utf-8")
    assert main([
        "scan", str(project), "--no-registry",
        "--baseline", str(baseline),
        "--fail-on-escalation", "medium",
    ]) == 1


# --- AutoGen 0.4+ -------------------------------------------------------


def test_autogen_local_command_line_code_executor(tmp_path):
    report = _scan(tmp_path, """
        from autogen_agentchat.agents import CodeExecutorAgent
        from autogen_ext.code_executors.local import LocalCommandLineCodeExecutor

        agent = CodeExecutorAgent(
            "runner",
            code_executor=LocalCommandLineCodeExecutor(work_dir="work"),
        )
    """)
    assert "autogen" in report["detected_frameworks"]
    assert _attributed(report) == {
        "tool:localcommandlinecodeexecutor": {"code_exec": "execute"},
    }
    evidence = _code_exec_evidence(report)
    assert any("LocalCommandLineCodeExecutor" in e and "local, unsandboxed" in e for e in evidence)
    model = next(m["data"] for m in report["agent_models"] if m["framework"] == "autogen")
    assert model["agents"][0]["name"] == "runner"
    assert model["agents"][0]["name_resolved"] is True
    assert any("local, unsandboxed" in e for e in model["detection_evidence"])
    cap_finding = next(f for f in report["findings"] if f["rule_id"] == "CAP_code_exec")
    assert "local, unsandboxed" in cap_finding["evidence"]


@pytest.mark.parametrize(("module", "cls_name", "expected_marker"), [
    ("autogen_ext.code_executors.docker", "DockerCommandLineCodeExecutor", "sandboxed: docker"),
    ("autogen_ext.code_executors.docker_jupyter", "DockerJupyterCodeExecutor", "sandboxed: docker"),
    ("autogen_ext.code_executors.azure", "ACADynamicSessionsCodeExecutor", "sandboxed: remote"),
    ("autogen_ext.code_executors.jupyter", "JupyterCodeExecutor", "jupyter kernel, may be local"),
])
def test_autogen_sandboxed_and_jupyter_executors(tmp_path, module, cls_name, expected_marker):
    report = _scan(tmp_path, f"""
        from autogen_agentchat.agents import CodeExecutorAgent
        from {module} import {cls_name}

        executor = {cls_name}()
        agent = CodeExecutorAgent("runner", code_executor=executor)
    """)
    assert "autogen" in report["detected_frameworks"]
    assert _attributed(report) == {
        f"tool:{cls_name.lower()}": {"code_exec": "execute"},
    }
    evidence = _code_exec_evidence(report)
    assert any(cls_name in e and expected_marker in e for e in evidence)


def test_autogen_default_executor_factory(tmp_path):
    report = _scan(tmp_path, """
        from autogen_agentchat.agents import CodeExecutorAgent
        from autogen_ext.code_executors import create_default_code_executor

        agent = CodeExecutorAgent("runner", code_executor=create_default_code_executor("work"))
    """)
    assert _attributed(report) == {
        "tool:create-default-code-executor": {"code_exec": "execute"},
    }
    assert any("docker or local fallback" in e for e in _code_exec_evidence(report))


def test_autogen_executor_via_alias_and_function_variable(tmp_path):
    report = _scan(tmp_path, """
        from autogen_agentchat.agents import CodeExecutorAgent as Runner
        from autogen_ext.code_executors.local import LocalCommandLineCodeExecutor as LocalExec

        def build():
            ex = LocalExec(work_dir="work")
            return Runner("runner", code_executor=ex)
    """)
    assert _attributed(report) == {
        "tool:localcommandlinecodeexecutor": {"code_exec": "execute"},
    }
    assert any("local, unsandboxed" in e for e in _code_exec_evidence(report))


def test_autogen_unused_executor_import_not_reported(tmp_path):
    report = _scan(tmp_path, """
        from autogen_agentchat.agents import CodeExecutorAgent
        from autogen_ext.code_executors.local import LocalCommandLineCodeExecutor

        agent = CodeExecutorAgent("runner", code_executor=None)
    """)
    assert _attributed(report) == {}
    assert _code_exec_evidence(report) == []


def test_autogen_local_class_shadowing_not_reported(tmp_path):
    report = _scan(tmp_path, """
        from autogen_agentchat.agents import CodeExecutorAgent

        class LocalCommandLineCodeExecutor:
            pass

        agent = CodeExecutorAgent(
            "runner",
            code_executor=LocalCommandLineCodeExecutor(),
        )
    """)
    assert _attributed(report) == {}
    assert _code_exec_evidence(report) == []


def test_autogen_local_code_executor_agent_shadowing_not_reported(tmp_path):
    report = _scan(tmp_path, """
        from autogen_ext.code_executors.local import LocalCommandLineCodeExecutor

        class CodeExecutorAgent:
            def __init__(self, name, code_executor=None):
                pass

        agent = CodeExecutorAgent(
            "runner",
            code_executor=LocalCommandLineCodeExecutor(work_dir="work"),
        )
    """)
    assert "autogen" not in report["detected_frameworks"]
    assert _attributed(report) == {}
    assert _code_exec_evidence(report) == []


def test_autogen_own_ext_package_not_reported(tmp_path):
    pkg = tmp_path / "autogen_ext" / "code_executors"
    pkg.mkdir(parents=True)
    (tmp_path / "autogen_ext" / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "local.py").write_text(
        "class LocalCommandLineCodeExecutor:\n    pass\n", encoding="utf-8"
    )
    report = _scan(tmp_path, """
        from autogen_agentchat.agents import CodeExecutorAgent
        from autogen_ext.code_executors.local import LocalCommandLineCodeExecutor

        agent = CodeExecutorAgent(
            "runner",
            code_executor=LocalCommandLineCodeExecutor(),
        )
    """, name="main.py")
    assert _attributed(report) == {}


def test_autogen_mixed_local_and_docker_executors_preserve_both(tmp_path):
    report = _scan(tmp_path, """
        from autogen_agentchat.agents import CodeExecutorAgent
        from autogen_ext.code_executors.docker import DockerCommandLineCodeExecutor
        from autogen_ext.code_executors.local import LocalCommandLineCodeExecutor

        local_agent = CodeExecutorAgent(
            "local_runner",
            code_executor=LocalCommandLineCodeExecutor(work_dir="work"),
        )
        docker_agent = CodeExecutorAgent(
            "docker_runner",
            code_executor=DockerCommandLineCodeExecutor(work_dir="work"),
        )
    """)
    assert _attributed(report) == {
        "tool:localcommandlinecodeexecutor": {"code_exec": "execute"},
        "tool:dockercommandlinecodeexecutor": {"code_exec": "execute"},
    }
    evidence = _code_exec_evidence(report)
    assert any("LocalCommandLineCodeExecutor (local, unsandboxed)" in e for e in evidence)
    assert any("DockerCommandLineCodeExecutor (sandboxed: docker)" in e for e in evidence)


def test_autogen_adding_local_executor_triggers_escalation_gate(tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    agent = project / "agent.py"
    baseline = tmp_path / "baseline.json"

    agent.write_text(textwrap.dedent("""
        from autogen_agentchat.agents import CodeExecutorAgent

        agent = CodeExecutorAgent("runner", code_executor=None)
    """), encoding="utf-8")
    baseline.write_text(json.dumps(run_scan(str(project))), encoding="utf-8")

    agent.write_text(textwrap.dedent("""
        from autogen_agentchat.agents import CodeExecutorAgent
        from autogen_ext.code_executors.local import LocalCommandLineCodeExecutor

        agent = CodeExecutorAgent(
            "runner",
            code_executor=LocalCommandLineCodeExecutor(work_dir="work"),
        )
    """), encoding="utf-8")
    assert main([
        "scan", str(project), "--no-registry",
        "--baseline", str(baseline),
        "--fail-on-escalation", "medium",
    ]) == 1


def test_autogen_own_agentchat_package_not_reported(tmp_path):
    pkg = tmp_path / "autogen_agentchat" / "agents"
    pkg.mkdir(parents=True)
    (tmp_path / "autogen_agentchat" / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "__init__.py").write_text(
        "class CodeExecutorAgent:\n    pass\n", encoding="utf-8"
    )
    report = _scan(tmp_path, """
        from autogen_agentchat.agents import CodeExecutorAgent
        from autogen_ext.code_executors.local import LocalCommandLineCodeExecutor

        agent = CodeExecutorAgent(
            "runner",
            code_executor=LocalCommandLineCodeExecutor(),
        )
    """, name="main.py")
    assert "autogen" not in report["detected_frameworks"]
    assert _attributed(report) == {}
    assert _code_exec_evidence(report) == []


@pytest.mark.parametrize("body", [
    "agent = CodeExecutorAgent('r', LocalCommandLineCodeExecutor())",
    """async def main():
    async with LocalCommandLineCodeExecutor(work_dir="w") as executor:
        agent = CodeExecutorAgent("r", code_executor=executor)""",
    """def main(ready):
    if ready:
        executor = LocalCommandLineCodeExecutor()
        agent = CodeExecutorAgent("r", code_executor=executor)""",
    """class Team:
    def __init__(self):
        self.executor = LocalCommandLineCodeExecutor()
        self.agent = CodeExecutorAgent("r", code_executor=self.executor)""",
], ids=["positional", "async-with", "nested-block", "attribute"])
def test_autogen_common_ways_to_pass_an_executor(tmp_path, body):
    report = _scan(tmp_path, (
        "from autogen_agentchat.agents import CodeExecutorAgent\n"
        "from autogen_ext.code_executors.local import LocalCommandLineCodeExecutor\n"
        f"{body}\n"))
    assert _attributed(report) == {
        "tool:localcommandlinecodeexecutor": {"code_exec": "execute"}}


def test_google_adk_executor_through_its_module(tmp_path):
    report = _scan(tmp_path, """
        from google.adk import code_executors
        from google.adk.agents import LlmAgent

        agent = LlmAgent(name="h", code_executor=code_executors.UnsafeLocalCodeExecutor())
    """)
    assert _attributed(report) == {"tool:unsafelocalcodeexecutor": {"code_exec": "execute"}}


def test_finding_names_the_unsandboxed_executor_first(tmp_path):
    report = _scan(tmp_path, """
        from google.adk.agents import LlmAgent
        from google.adk.code_executors import ContainerCodeExecutor, UnsafeLocalCodeExecutor

        safe = LlmAgent(name="a", code_executor=ContainerCodeExecutor())
        unsafe = LlmAgent(name="b", code_executor=UnsafeLocalCodeExecutor())
    """)
    finding = next(f for f in report["findings"] if f["rule_id"] == "CAP_code_exec")
    assert finding["evidence"] == "UnsafeLocalCodeExecutor (local, unsandboxed)"
