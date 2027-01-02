"""Tests for provider built-in tools passed as dictionaries (#666)."""

import textwrap

import pytest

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


def test_anthropic_beta_messages_bash_dict_tool(tmp_path):
    report = _scan(tmp_path, """
        import anthropic

        client = anthropic.Anthropic()
        client.beta.messages.create(
            model="claude-sonnet-4-5",
            max_tokens=1024,
            messages=[],
            tools=[{"type": "bash_20250124", "name": "bash"}],
        )
    """)
    assert "anthropic_sdk" in report["detected_frameworks"]
    assert _attributed(report) == {"tool:bash": {"shell_execution": "execute"}}


@pytest.mark.parametrize(("tool_type", "tool_name", "cap_name", "mode"), [
    ("bash_20250124", "bash", "shell_execution", "execute"),
    ("text_editor_20250728", "str_replace_based_edit_tool", "filesystem_access", "write"),
    ("computer_20250124", "computer", "browser", "execute"),
    ("code_execution_20250522", "code_execution", "code_exec", "execute"),
])
def test_anthropic_versioned_builtin_dict_tools(tmp_path, tool_type, tool_name, cap_name, mode):
    report = _scan(tmp_path, f"""
        import anthropic

        client = anthropic.Anthropic()
        client.beta.messages.create(
            model="claude-sonnet-4-5",
            max_tokens=1024,
            messages=[],
            tools=[{{"type": "{tool_type}", "name": "{tool_name}"}}],
        )
    """)
    key = f"tool:{tool_name.replace('_', '-')}"
    assert _attributed(report) == {key: {cap_name: mode}}


def test_anthropic_tools_from_variable(tmp_path):
    report = _scan(tmp_path, """
        import anthropic

        TOOLS = [
            {"type": "bash_20250124", "name": "bash"},
            {"type": "text_editor_20250124", "name": "editor"},
        ]
        client = anthropic.Anthropic()
        client.messages.create(model="claude-sonnet-4-5", max_tokens=1024, messages=[], tools=TOOLS)
    """)
    assert _attributed(report) == {
        "tool:bash": {"shell_execution": "execute"},
        "tool:editor": {"filesystem_access": "write"},
    }


def test_anthropic_custom_input_schema_tool_ignored(tmp_path):
    report = _scan(tmp_path, """
        import anthropic

        client = anthropic.Anthropic()
        client.messages.create(
            model="claude-sonnet-4-5",
            max_tokens=1024,
            messages=[],
            tools=[{"type": "bash_20250124", "name": "fake", "input_schema": {"type": "object"}}],
        )
    """)
    assert "anthropic_sdk" not in report["detected_frameworks"]
    assert _attributed(report) == {}


def test_anthropic_without_import_ignored(tmp_path):
    report = _scan(tmp_path, """
        class FakeClient:
            class beta:
                class messages:
                    @staticmethod
                    def create(**kwargs):
                        pass

        FakeClient.beta.messages.create(tools=[{"type": "bash_20250124", "name": "bash"}])
    """)
    assert "anthropic_sdk" not in report["detected_frameworks"]
    assert _attributed(report) == {}


def test_anthropic_own_package_shadowed_ignored(tmp_path):
    pkg = tmp_path / "anthropic"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("class Anthropic:\n    pass\n", encoding="utf-8")
    report = _scan(tmp_path, """
        import anthropic

        client = anthropic.Anthropic()
        client.beta.messages.create(tools=[{"type": "bash_20250124", "name": "bash"}])
    """, name="main.py")
    assert "anthropic_sdk" not in report["detected_frameworks"]
    assert _attributed(report) == {}


def test_openai_responses_dict_tools(tmp_path):
    report = _scan(tmp_path, """
        from openai import OpenAI

        OpenAI().responses.create(
            model="gpt-5",
            input="hi",
            tools=[{"type": "local_shell"}, {"type": "code_interpreter", "container": {"type": "auto"}}],
        )
    """)
    assert "openai_agents" in report["detected_frameworks"]
    assert _attributed(report) == {
        "tool:local-shell": {"shell_execution": "execute"},
        "tool:code-interpreter": {"code_exec": "execute"},
    }


@pytest.mark.parametrize(("tool_type", "cap_name", "mode"), [
    ("shell", "shell_execution", "execute"),
    ("local_shell", "shell_execution", "execute"),
    ("code_interpreter", "code_exec", "execute"),
    ("file_search", "rag", "read"),
    ("mcp", "mcp_integration", "execute"),
])
def test_openai_responses_all_supported_types(tmp_path, tool_type, cap_name, mode):
    report = _scan(tmp_path, f"""
        from openai import OpenAI

        client = OpenAI()
        client.responses.create(model="gpt-5", input="hi", tools=[{{"type": "{tool_type}"}}])
    """)
    assert _attributed(report) == {f"tool:{tool_type.replace('_', '-')}": {cap_name: mode}}


def test_openai_responses_tools_from_function_variable(tmp_path):
    report = _scan(tmp_path, """
        from openai import OpenAI

        def run():
            tools = [{"type": "shell"}, {"type": "file_search"}]
            return OpenAI().responses.create(model="gpt-5", input="hi", tools=tools)
    """)
    assert _attributed(report) == {
        "tool:shell": {"shell_execution": "execute"},
        "tool:file-search": {"rag": "read"},
    }


def test_openai_responses_without_tools_not_reported(tmp_path):
    report = _scan(tmp_path, """
        from openai import OpenAI

        OpenAI().responses.create(model="gpt-5", input="hello")
    """)
    assert "openai_agents" not in report["detected_frameworks"]
    assert _attributed(report) == {}


def test_openai_responses_custom_parameters_dict_ignored(tmp_path):
    report = _scan(tmp_path, """
        from openai import OpenAI

        OpenAI().responses.create(
            model="gpt-5",
            input="hi",
            tools=[{"type": "shell", "parameters": {"type": "object"}}],
        )
    """)
    assert "openai_agents" not in report["detected_frameworks"]
    assert _attributed(report) == {}


def test_openai_without_import_ignored(tmp_path):
    report = _scan(tmp_path, """
        client.responses.create(
            model="gpt-5",
            input="hi",
            tools=[{"type": "local_shell"}],
        )
    """)
    assert "openai_agents" not in report["detected_frameworks"]
    assert _attributed(report) == {}


def test_openai_own_package_shadowed_ignored(tmp_path):
    pkg = tmp_path / "openai"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("class OpenAI:\n    pass\n", encoding="utf-8")
    report = _scan(tmp_path, """
        from openai import OpenAI

        OpenAI().responses.create(tools=[{"type": "local_shell"}])
    """, name="main.py")
    assert "openai_agents" not in report["detected_frameworks"]
    assert _attributed(report) == {}


@pytest.mark.parametrize("body", [
    "TOOLS = [BASH]\nclient.messages.create(tools=TOOLS + [{'name': 'x', 'input_schema': {}}])",
    "client.messages.create(tools=[BASH])",
    "TOOLS = [BASH]\nTOOLS = TOOLS + [{'name': 'x', 'input_schema': {}}]\nclient.messages.create(tools=TOOLS)",
    "def run(ready):\n    if ready:\n        tools = [BASH]\n        client.messages.create(tools=tools)",
], ids=["joined", "stored-dict", "extended", "nested-block"])
def test_anthropic_common_ways_to_build_the_list(tmp_path, body):
    report = _scan(tmp_path, (
        "import anthropic\n"
        "client = anthropic.Anthropic()\n"
        "BASH = {'type': 'bash_20250124', 'name': 'bash'}\n"
        f"{body}\n"))
    assert _attributed(report) == {"tool:bash": {"shell_execution": "execute"}}


def test_list_that_only_refers_to_itself_is_not_followed_forever(tmp_path):
    report = _scan(tmp_path, """
        import anthropic

        TOOLS = TOOLS + OTHER
        OTHER = TOOLS + OTHER
        anthropic.Anthropic().messages.create(tools=TOOLS)
    """)
    assert _attributed(report) == {}


def test_openai_responses_parse_is_read(tmp_path):
    report = _scan(tmp_path, """
        from openai import OpenAI

        OpenAI().responses.parse(model="m", tools=[{"type": "local_shell"}])
    """)
    assert _attributed(report) == {"tool:local-shell": {"shell_execution": "execute"}}
