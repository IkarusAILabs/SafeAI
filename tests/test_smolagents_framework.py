import os

from safeai.engine.scan import run_scan
from safeai.frameworks.smolagents.parser import SmolagentsParser

FIXTURE = os.path.join(
    os.path.dirname(__file__), "fixtures", "smolagents", "representative"
)


def test_representative_smolagents_project_is_detected_and_parsed():
    report = run_scan(FIXTURE)

    assert "smolagents" in report["detected_frameworks"]
    model = next(
        m
        for m in report["unified_models"]
        if "smolagents" in m.get("frameworks", [])
    )
    artifacts = model["artifacts"]

    agent_names = [a["name"] if isinstance(a, dict) else a for a in artifacts["agents"]]
    assert "CodeAgent" in agent_names
    assert "ToolCallingAgent" in agent_names

    tool_names = [t["name"] if isinstance(t, dict) else t for t in artifacts["tools"]]
    assert "run_cmd" in tool_names
    assert "lookup" in tool_names

    run_cmd_surface = next(
        entry for entry in report["tool_surface"]
        if (entry.get("tool") or {}).get("name") == "run_cmd"
    )
    assert any(c["name"] == "shell_execution" for c in run_cmd_surface["capabilities"])
    assert any(f["rule_id"] == "TOOL_SHELL_ACCESS" for f in report["findings"])


def test_issue_486_run_cmd_example_is_recognized(tmp_path):
    sample = tmp_path / "ops_agent.py"
    sample.write_text(
        "import subprocess\n"
        "from smolagents import CodeAgent, InferenceClientModel, tool\n\n"
        "@tool\n"
        "def run_cmd(cmd: str) -> str:\n"
        '    """Run a command."""\n'
        "    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout\n\n"
        "agent = CodeAgent(tools=[run_cmd], model=InferenceClientModel())\n",
        encoding="utf-8",
    )

    report = run_scan(str(tmp_path))
    assert "smolagents" in report["detected_frameworks"]
    model = next(m for m in report["unified_models"] if "smolagents" in m.get("frameworks", []))
    tool_names = [t["name"] if isinstance(t, dict) else t for t in model["artifacts"]["tools"]]
    assert "run_cmd" in tool_names
    run_cmd_surface = next(
        entry for entry in report["tool_surface"]
        if (entry.get("tool") or {}).get("name") == "run_cmd"
    )
    assert any(c["name"] == "shell_execution" for c in run_cmd_surface["capabilities"])
    assert any(f["rule_id"] == "TOOL_SHELL_ACCESS" for f in report["findings"])


def test_tools_kwarg_function_and_tool_calling_agent(tmp_path):
    sample = tmp_path / "plain_tools.py"
    sample.write_text(
        "from pathlib import Path\n"
        "from smolagents import OpenAIServerModel, ToolCallingAgent\n\n"
        "def read_notes(path: str) -> str:\n"
        "    return Path(path).read_text(encoding='utf-8')\n\n"
        "agent = ToolCallingAgent(tools=[read_notes], model=OpenAIServerModel(model_id='gpt-4o'))\n",
        encoding="utf-8",
    )

    report = run_scan(str(tmp_path))
    assert "smolagents" in report["detected_frameworks"]
    model = next(m for m in report["unified_models"] if "smolagents" in m.get("frameworks", []))
    tool_names = [t["name"] if isinstance(t, dict) else t for t in model["artifacts"]["tools"]]
    assert "read_notes" in tool_names
    assert not any(c["name"] == "shell_execution" for c in model["capabilities"])


def test_comment_or_string_mentioning_smolagents_is_not_detected():
    parser = SmolagentsParser()
    content = (
        "# Note: we may evaluate smolagents later\n"
        'DOC = "from smolagents import CodeAgent"\n'
        "def helper(x):\n"
        "    return x\n"
    )
    assert not parser.detect("notes.py", content)
    assert not parser.detect("smolagents_helper.py", "import smolagents_helper\n")


def test_smolagents_tool_subclass_attributes_shell_and_clears_warning(tmp_path):
    sample = tmp_path / "class_tool.py"
    sample.write_text(
        "import subprocess\n"
        "from smolagents import Tool, ToolCallingAgent\n\n"
        "class RunCmd(Tool):\n"
        '    name = "run_cmd"\n'
        '    description = "Run a command."\n'
        '    inputs = {"cmd": {"type": "string", "description": "Command"}}\n'
        '    output_type = "string"\n\n'
        "    def forward(self, cmd: str) -> str:\n"
        "        return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout\n\n"
        "agent = ToolCallingAgent(tools=[RunCmd()], model=None)\n",
        encoding="utf-8",
    )

    report = run_scan(str(tmp_path))
    assert "smolagents" in report["detected_frameworks"]
    run_cmd_surface = next(
        entry for entry in report["tool_surface"]
        if (entry.get("tool") or {}).get("name") == "run_cmd"
    )
    assert any(c["name"] == "shell_execution" for c in run_cmd_surface["capabilities"])
    assert report["analysis_completeness"].get("unrecognised_tools") is None


def test_smolagents_tool_subclass_without_name_uses_class_name(tmp_path):
    sample = tmp_path / "unnamed_tool.py"
    sample.write_text(
        "import subprocess\n"
        "import smolagents as sa\n\n"
        "class ShellRunner(sa.Tool):\n"
        "    def forward(self, cmd: str) -> str:\n"
        "        return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout\n\n"
        "agent = sa.ToolCallingAgent(tools=[ShellRunner()], model=None)\n",
        encoding="utf-8",
    )

    report = run_scan(str(tmp_path))
    surface = next(
        entry for entry in report["tool_surface"]
        if (entry.get("tool") or {}).get("name") == "ShellRunner"
    )
    assert any(c["name"] == "shell_execution" for c in surface["capabilities"])
    assert report["analysis_completeness"].get("unrecognised_tools") is None


def test_unrelated_tool_base_class_is_not_treated_as_smolagents_tool(tmp_path):
    sample = tmp_path / "other_tool.py"
    sample.write_text(
        "import subprocess\n"
        "from smolagents import ToolCallingAgent, tool\n"
        "from mylib import Tool\n\n"
        "@tool\n"
        "def ping() -> str:\n"
        '    """Ping."""\n'
        '    return "ok"\n\n'
        "class Helper(Tool):\n"
        '    name = "helper"\n\n'
        "    def forward(self, cmd: str) -> str:\n"
        "        return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout\n\n"
        "agent = ToolCallingAgent(tools=[ping], model=None)\n",
        encoding="utf-8",
    )

    report = run_scan(str(tmp_path))
    tool_names = [
        (entry.get("tool") or {}).get("name")
        for entry in report["tool_surface"]
        if entry["tool_key"] != "unknown:unattributed"
    ]
    assert "helper" not in tool_names
    assert "Helper" not in tool_names
    unattributed = next(
        entry for entry in report["tool_surface"]
        if entry["tool_key"] == "unknown:unattributed"
    )
    assert any(c["name"] == "shell_execution" for c in unattributed["capabilities"])


def test_other_library_code_agent_and_model_are_ignored(tmp_path):
    sample = tmp_path / "mixed.py"
    sample.write_text(
        "from smolagents import tool\n"
        "from mylib import CodeAgent, OpenAIModel, WebSearchTool\n\n"
        "agent = CodeAgent(model=OpenAIModel(), tools=[WebSearchTool()])\n",
        encoding="utf-8",
    )

    report = run_scan(str(tmp_path))
    assert not any(f["rule_id"] == "CAP_shell" for f in report["findings"])
    model = next(m for m in report["unified_models"] if "smolagents" in m.get("frameworks", []))
    assert model["artifacts"]["agents"] == []
    assert model["artifacts"]["models"] == []
    assert not any(c["name"] in {"shell_execution", "external_apis", "browser"} for c in model["capabilities"])


def test_code_agent_detected_across_smolagents_import_forms():
    parser = SmolagentsParser()
    cases = [
        "from smolagents import CodeAgent\nagent = CodeAgent()\n",
        "import smolagents as sa\nagent = sa.CodeAgent()\n",
        "from smolagents.agents import CodeAgent\nagent = CodeAgent()\n",
        "from smolagents import agents\nagent = agents.CodeAgent()\n",
        "from smolagents import *\nagent = CodeAgent()\n",
        "from smolagents import *\nfrom otherlib import *\nagent = CodeAgent()\n",
        (
            "from smolagents import tool\n\n"
            "def main():\n"
            "    from smolagents import CodeAgent\n"
            "    return CodeAgent()\n"
        ),
        (
            "from smolagents import tool\n\n"
            "try:\n"
            "    from smolagents import CodeAgent\n"
            "except ImportError:\n"
            "    pass\n\n"
            "agent = CodeAgent()\n"
        ),
    ]
    for content in cases:
        parsed = parser.parse("agent.py", content)
        assert "CodeAgent" in parsed["agents"], content
        assert any(c["name"] == "shell_execution" for c in parsed["capabilities"]), content


def test_star_import_does_not_attribute_other_library_or_local_code_agent():
    parser = SmolagentsParser()
    shadowed = (
        "from smolagents import *\n"
        "from mylib import CodeAgent\n"
        "agent = CodeAgent()\n"
    )
    local_cls = (
        "from smolagents import *\n"
        "class CodeAgent:\n"
        "    pass\n"
        "agent = CodeAgent()\n"
    )
    for content in (shadowed, local_cls):
        parsed = parser.parse("agent.py", content)
        assert parsed["agents"] == [], content
        assert not any(c["name"] == "shell_execution" for c in parsed["capabilities"]), content


def _attributed(report):
    return {
        e["tool_key"]: {c["name"]: c["access_mode"] for c in e["capabilities"]}
        for e in report["tool_surface"]
        if e["tool_key"] != "unknown:unattributed"
    }


def test_python_interpreter_tool_reports_code_exec(tmp_path):
    cases = [
        (
            "from smolagents import PythonInterpreterTool, ToolCallingAgent\n"
            "agent = ToolCallingAgent(tools=[PythonInterpreterTool()], model=model)\n"
        ),
        (
            "from smolagents import PythonInterpreterTool as PyExec, ToolCallingAgent\n"
            "agent = ToolCallingAgent(tools=[PyExec()], model=model)\n"
        ),
        (
            "import smolagents as sa\n"
            "agent = sa.ToolCallingAgent(tools=[sa.PythonInterpreterTool()], model=model)\n"
        ),
        (
            "from smolagents.default_tools import PythonInterpreterTool\n"
            "from smolagents import ToolCallingAgent\n"
            "agent = ToolCallingAgent(tools=[PythonInterpreterTool()], model=model)\n"
        ),
    ]
    for idx, source in enumerate(cases):
        case_dir = tmp_path / f"case_{idx}"
        case_dir.mkdir()
        (case_dir / "agent.py").write_text(source, encoding="utf-8")
        report = run_scan(str(case_dir))
        assert _attributed(report) == {
            "tool:pythoninterpretertool": {"code_exec": "execute"}
        }, source


def test_python_interpreter_tool_unused_import_not_reported(tmp_path):
    (tmp_path / "agent.py").write_text(
        "from smolagents import PythonInterpreterTool, ToolCallingAgent\n"
        "agent = ToolCallingAgent(tools=[], model=model)\n",
        encoding="utf-8",
    )
    report = run_scan(str(tmp_path))
    assert "tool:pythoninterpretertool" not in _attributed(report)


def test_python_interpreter_tool_local_and_other_classes_ignored(tmp_path):
    cases = [
        (
            "from smolagents import ToolCallingAgent\n\n"
            "class PythonInterpreterTool:\n"
            "    pass\n\n"
            "agent = ToolCallingAgent(tools=[PythonInterpreterTool()], model=model)\n"
        ),
        (
            "from smolagents import ToolCallingAgent\n"
            "from mylib import PythonInterpreterTool\n\n"
            "agent = ToolCallingAgent(tools=[PythonInterpreterTool()], model=model)\n"
        ),
    ]
    for idx, source in enumerate(cases):
        case_dir = tmp_path / f"neg_{idx}"
        case_dir.mkdir()
        (case_dir / "agent.py").write_text(source, encoding="utf-8")
        report = run_scan(str(case_dir))
        assert "tool:pythoninterpretertool" not in _attributed(report), source


def test_python_interpreter_tool_own_smolagents_package_ignored(tmp_path):
    pkg = tmp_path / "smolagents"
    pkg.mkdir()
    (pkg / "__init__.py").write_text(
        "class ToolCallingAgent:\n    pass\n\nclass PythonInterpreterTool:\n    pass\n",
        encoding="utf-8",
    )
    (tmp_path / "main.py").write_text(
        "from smolagents import PythonInterpreterTool, ToolCallingAgent\n"
        "agent = ToolCallingAgent(tools=[PythonInterpreterTool()], model=None)\n",
        encoding="utf-8",
    )
    report = run_scan(str(tmp_path))
    assert "tool:pythoninterpretertool" not in _attributed(report)
