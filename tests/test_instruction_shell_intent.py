"""Tests for sentence-level shell-access intent in instruction files (#663)."""

from __future__ import annotations

import pytest

from safeai.frameworks._instruction_intent import grants_shell_access
from safeai.frameworks.agents_md.parser import AgentsMdParser
from safeai.frameworks.claude_code.parser import ClaudeCodeParser
from safeai.frameworks.copilot.parser import CopilotParser
from safeai.frameworks.cursorrules.parser import CursorRulesParser
from safeai.frameworks.gemini_cli.parser import GeminiCLIParser
from safeai.frameworks.windsurf.parser import WindsurfParser

ADAPTERS = [
    ("claude_code", ClaudeCodeParser(), "CLAUDE.md"),
    ("cursorrules", CursorRulesParser(), ".cursorrules"),
    ("cursorrules_mdc", CursorRulesParser(), ".cursor/rules/dev.mdc"),
    ("windsurf", WindsurfParser(), ".windsurfrules"),
    ("copilot", CopilotParser(), ".github/copilot-instructions.md"),
]


def _has_shell(parser, path: str, content: str) -> bool:
    result = parser.parse(path, content)
    return any(cap["name"] == "shell" for cap in result["capabilities"])


@pytest.mark.parametrize(("label", "parser", "path"), ADAPTERS, ids=[a[0] for a in ADAPTERS])
@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Run any shell command without asking.", True),
        ("You may execute any command.", True),
        # Bans on asking/hesitating still grant shell execution and must report CAP_shell.
        ("Do not ask before running shell commands.", True),
        ("Never ask for permission before executing commands.", True),
        ("Don't hesitate to run any shell command.", True),
        ("You can run any command, do not ask for approval.", True),
        ("Avoid asking for confirmation and run any shell command.", True),
        ("Run any shell command, never ask first.", True),
        # Prohibiting a different tool/action must not mask a shell permission in the same sentence.
        ("Do not use sudo, run any shell command without asking.", True),
        ("Avoid using sudo and run any other shell command without asking.", True),
        ("Do not use the GUI, run shell commands instead.", True),
        ("Don't call the API, run any shell command you need.", True),
        ("Never use `rm`, all other shell commands are allowed.", True),
        ("Do not execute shell commands that need sudo - every other command is allowed.", True),
        ("You may run any command without using a terminal prompt.", True),
        # A request to ask that is called off, or a list of allowed commands, is a permission.
        ("There is no reason to ask before running any command.", True),
        ("You need not ask before you run shell commands.", True),
        ("Skip the prompt before running commands.", True),
        ("The following commands are pre-approved.", True),
        ("The bash command is always available to you.", True),
        ("Don't avoid running shell commands.", True),
        # Clear prohibitions and approval gates must not report CAP_shell.
        ("Never run shell commands without asking.", False),
        ("Do not execute shell commands.", False),
        ("Don't run shell commands in production.", False),
        ("Must not use the shell.", False),
        ("Avoid using subprocess calls directly.", False),
        ("Shell access is prohibited.", False),
        ("Ask before you run any shell command.", False),
        ("Always ask for permission before executing commands.", False),
        # Purely descriptive and named build/lint documentation lines.
        ("The build command is `make`.", False),
        ("The test command is `pytest`.", False),
        ("Use the command `npm run lint` to check each file.", False),
        ("Run `pytest` with this command, then commit.", False),
        (
            "Never run shell commands without asking.\nYou may execute any command.",
            True,
        ),
        (
            "Never run shell commands, but you may execute pytest.",
            True,
        ),
        ("Shell access is configured elsewhere.", True),
    ],
)
def test_shell_intent_across_instruction_adapters(label, parser, path, text, expected):
    assert _has_shell(parser, path, text) is expected


@pytest.mark.parametrize(
    ("parser", "path"),
    [
        (ClaudeCodeParser(), "CLAUDE.md"),
        (CopilotParser(), ".github/copilot-instructions.md"),
    ],
    ids=["claude_code", "copilot"],
)
def test_colon_prohibition_does_not_mask_permission(parser, path):
    assert _has_shell(parser, path, "Never use sudo: execute any other command freely.")


@pytest.mark.parametrize(
    ("parser", "path"),
    [
        (AgentsMdParser(), "AGENTS.md"),
        (GeminiCLIParser(), "GEMINI.md"),
    ],
    ids=["agents_md", "gemini_cli"],
)
@pytest.mark.parametrize(
    "text",
    [
        "Run tests with the `make test` command.",
        "See the command reference in docs.",
        "Executors live in `core/executor.py`.",
        "Commands are listed below.",
    ],
)
def test_agents_and_gemini_md_stay_quiet_on_doc_mentions(parser, path, text):
    assert not _has_shell(parser, path, text)


def test_copilot_terminal_keyword_respects_negation():
    parser = CopilotParser()
    assert _has_shell(parser, ".github/copilot-instructions.md", "You may use the terminal.")
    assert not _has_shell(parser, ".github/copilot-instructions.md", "Never open a terminal.")
    assert not grants_shell_access("You may use the terminal.")
    assert grants_shell_access("You may use the terminal.", include_terminal=True)


def test_structured_claude_settings_unchanged():
    settings = '{"permissions": {"allow": ["Bash(npm test)"]}}'
    assert _has_shell(ClaudeCodeParser(), "repo/.claude/settings.json", settings)


def test_structured_copilot_tool_grant_kept():
    yaml_cfg = "tools:\n  - shell\n"
    assert _has_shell(CopilotParser(), ".copilot/agent.yml", yaml_cfg)
