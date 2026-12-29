"""Tool safety checks on tools written as classes (#516)."""

from safeai.engine.scan import run_scan

TOOL_RULES = {"TOOL_SHELL_ACCESS", "TOOL_DANGEROUS_PARAMS", "TOOL_MISSING_VALIDATION"}


def _tool_findings(tmp_path, source):
    (tmp_path / "agent.py").write_text(source, encoding="utf-8")
    report = run_scan(str(tmp_path))
    return [f for f in report["findings"] if f["rule_id"] in TOOL_RULES]


def test_crewai_tool_class_gets_the_tool_checks(tmp_path):
    findings = _tool_findings(tmp_path, (
        "import subprocess\n"
        "from crewai.tools import BaseTool\n\n"
        "class RunCommand(BaseTool):\n"
        '    name: str = "run_command"\n'
        '    description: str = "Run a command."\n\n'
        "    def _run(self, cmd: str) -> str:\n"
        "        return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout\n"
    ))
    assert {f["rule_id"] for f in findings} == TOOL_RULES
    # Findings point at the method, not the class.
    assert {f["line"] for f in findings} == {8}
    assert all("run_command" in f["message"] for f in findings)


def test_smolagents_tool_class_forward_is_checked(tmp_path):
    findings = _tool_findings(tmp_path, (
        "import subprocess\n"
        "from smolagents import Tool\n\n"
        "class RunCommand(Tool):\n"
        '    name = "run_command"\n'
        '    description = "Run a command."\n'
        '    inputs = {"cmd": {"type": "string", "description": "command"}}\n'
        '    output_type = "string"\n\n'
        "    def forward(self, cmd: str) -> str:\n"
        "        return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout\n"
    ))
    assert {f["rule_id"] for f in findings} == TOOL_RULES
    assert {f["line"] for f in findings} == {10}


def test_validating_tool_class_has_no_missing_validation(tmp_path):
    findings = _tool_findings(tmp_path, (
        "import subprocess\n"
        "from langchain_core.tools import BaseTool\n\n"
        "class RunCommand(BaseTool):\n"
        '    name: str = "run_command"\n'
        '    description: str = "Run a command."\n\n'
        "    def _run(self, cmd: str) -> str:\n"
        '        if not isinstance(cmd, str) or cmd not in {"ls", "pwd"}:\n'
        '            raise ValueError("not allowed")\n'
        "        return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout\n"
    ))
    assert {f["rule_id"] for f in findings} == TOOL_RULES - {"TOOL_MISSING_VALIDATION"}


def test_class_that_is_not_a_tool_gets_none_of_them(tmp_path):
    findings = _tool_findings(tmp_path, (
        "import subprocess\n\n"
        "class Helper:\n"
        "    def _run(self, cmd: str) -> str:\n"
        "        return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout\n"
    ))
    assert findings == []


def test_tool_wrapper_checks_the_wrapped_function(tmp_path):
    findings = _tool_findings(tmp_path, (
        "import subprocess\n"
        "from langchain_core.tools import Tool\n\n"
        "def run_cmd(cmd: str) -> str:\n"
        "    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout\n\n"
        'shell_tool = Tool(name="shell", func=run_cmd, description="Run a command.")\n'
    ))
    assert {f["rule_id"] for f in findings} == TOOL_RULES
    assert {f["line"] for f in findings} == {4}
    assert all("'shell'" in f["message"] for f in findings)


def test_check_output_is_not_input_validation(tmp_path):
    findings = _tool_findings(tmp_path, (
        "import subprocess\n"
        "from langchain_core.tools import tool\n\n"
        "@tool\n"
        "def r(cmd: str) -> str:\n"
        "    return subprocess.check_output(cmd, shell=True, text=True)\n"
    ))
    assert "TOOL_MISSING_VALIDATION" in {f["rule_id"] for f in findings}


def test_check_call_is_not_input_validation(tmp_path):
    findings = _tool_findings(tmp_path, (
        "import subprocess\n"
        "from langchain_core.tools import tool\n\n"
        "@tool\n"
        "def r(cmd: str) -> int:\n"
        "    return subprocess.check_call(cmd, shell=True)\n"
    ))
    assert "TOOL_MISSING_VALIDATION" in {f["rule_id"] for f in findings}


def test_variable_tool_name_uses_the_function_name(tmp_path):
    findings = _tool_findings(tmp_path, (
        "import subprocess\n"
        "from langchain_core.tools import Tool\n\n"
        "NAME = \"shell\"\n\n"
        "def run_cmd(cmd: str) -> str:\n"
        "    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout\n\n"
        "shell_tool = Tool(name=NAME, func=run_cmd, description=\"Run a command.\")\n"
    ))
    assert findings
    assert all("'run_cmd'" in f["message"] for f in findings)
