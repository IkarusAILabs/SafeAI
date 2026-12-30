"""A capability is reported under its own rule, never as file access by default."""

import ast
import json
from pathlib import Path

import pytest

from safeai.analyzers.capability.analyzer import (
    DESCRIPTIVE_CAPABILITIES,
    OTHER_RULE,
    CapabilityAnalyzer,
    capability_rule,
)
from safeai.cmd.cli import main

FRAMEWORKS = Path(__file__).resolve().parents[1] / "safeai" / "frameworks"
FILE_ACCESS = {"filesystem", "filesystem_access"}
#: Real access without a rule of its own. Add a name here on purpose only.
WITHOUT_OWN_RULE = {"cloud_service", "untrusted_input"}


def _names_in_parsers():
    """Every capability name written as a literal in a framework parser."""
    names = set()
    for path in FRAMEWORKS.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if (isinstance(node, ast.Call) and node.args
                    and getattr(node.func, "id", "") == "make_capability"
                    and isinstance(node.args[0], ast.Constant)):
                names.add(node.args[0].value)
    return names


def _rules(*names):
    models = [{"file": "agent.py", "framework": "x", "data": {"capabilities": [
        {"name": name, "category": "C"} for name in names]}}]
    return [(f["rule_id"], f["message"]) for f in CapabilityAnalyzer().run({}, [], models)]


def test_only_file_access_is_reported_as_file_access():
    names = _names_in_parsers()
    assert FILE_ACCESS < names
    assert {name for name in names if capability_rule(name) == "CAP_filesystem"} == FILE_ACCESS


def test_every_capability_of_a_parser_was_given_a_place():
    assert {name for name in _names_in_parsers()
            if capability_rule(name) == OTHER_RULE} <= WITHOUT_OWN_RULE


def test_an_unknown_capability_is_shown_as_what_it_is():
    assert _rules("teleport_things") == [(OTHER_RULE, "Capability discovered: teleport_things")]


@pytest.mark.parametrize("name", sorted(DESCRIPTIVE_CAPABILITIES))
def test_how_an_agent_is_built_is_not_a_finding(name):
    assert _rules(name) == []


@pytest.mark.parametrize("name, rule", [
    ("filesystem_access", "CAP_filesystem"), ("shell_execution", "CAP_shell"),
    ("external_apis", "CAP_http"), ("databases", "CAP_db"), ("browser", "CAP_browser"),
    ("package_manager", "CAP_package_manager"), ("email", "CAP_email"),
    ("messaging", "CAP_messaging"),
    ("cloud_service", OTHER_RULE),
])
def test_real_access_keeps_a_finding(name, rule):
    assert [found for found, _ in _rules(name)] == [rule]


def test_an_agent_that_only_adds_numbers(tmp_path, capsys):
    root = tmp_path / "project"
    root.mkdir()
    (root / "agent.py").write_text(
        "from langchain.tools import tool\nfrom langchain.agents import create_agent\n\n"
        "@tool\ndef add(a: int, b: int) -> int:\n    \"\"\"Add two numbers.\"\"\"\n    return a + b\n\n"
        "agent = create_agent('openai:gpt-5', tools=[add])\n", encoding="utf-8")
    out = tmp_path / "r.json"
    main(["scan", str(root), "--no-registry", "--json", str(out)])
    report = json.loads(out.read_text(encoding="utf-8"))
    assert not [f for f in report["findings"] if f["rule_id"].startswith("CAP_")]
    listed = {c["name"] for entry in report["tool_surface"] for c in entry["capabilities"]}
    assert {"planner_chain", "multi_agent_or_delegation"} <= listed
