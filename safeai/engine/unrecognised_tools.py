"""Calls that run commands or code in a project with no recognised agent tool.

SafeAI recognises a tool by how a supported framework declares it. A project
that defines tools as classes of its own gets an empty tool list, which reads
as "this agent has no tools". This module finds the calls that make such a
list doubtful. It does not say that a tool exists.
"""

import os
import re

from safeai.analysis.semantic import resolve_symbol

#: Fully qualified calls that start a process or run a shell command.
_COMMAND_CALL = re.compile(
    r"(?:subprocess\.(?:run|Popen|call|check_call|check_output|getoutput|getstatusoutput)"
    r"|os\.(?:system|popen|exec[lv]p?e?|spawn[lv]p?e?|posix_spawnp?)"
    r"|asyncio\.create_subprocess_(?:exec|shell)"
    r"|pty\.spawn)"
)
_CODE_CALLS = frozenset({"exec", "eval", "builtins.exec", "builtins.eval"})

#: Code that supports the project and is not part of the agent.
_SUPPORT_DIRS = frozenset({
    "test", "tests", "testing", "docs", "doc", "scripts", "examples", "example",
    "benchmarks", "vendor", "vendored", "third_party",
})
_EXAMPLES = 3


def _is_support_code(relative_path):
    parts = relative_path.lower().split("/")
    name = parts[-1]
    return (
        any(part in _SUPPORT_DIRS or part.startswith(".") for part in parts[:-1])
        or name.startswith("test_")
        or name.endswith("_test.py")
        or name in ("conftest.py", "setup.py", "noxfile.py", "tasks.py")
    )


def _runs_commands_or_code(name):
    return name in _CODE_CALLS or _COMMAND_CALL.fullmatch(name) is not None


def find_unrecognised_tool_calls(root, semantic_docs, tool_surface):
    """Record of command and code execution no tool accounts for, or ``None``.

    ``None`` when any framework tool was recognised, or when there is no such
    call outside support code (tests, docs, scripts, examples, hidden folders). MCP servers do
    not count as recognised tools: they are configuration, not project code.
    """
    if any((entry.get("tool") or {}).get("kind") == "tool" for entry in tool_surface or []):
        return None
    found = set()
    for path, document in semantic_docs.items():
        relative = os.path.relpath(path, root).replace(os.sep, "/")
        if _is_support_code(relative):
            continue
        for call in document.calls:
            if _runs_commands_or_code(resolve_symbol(document, call["name"])):
                found.add((relative, call["line"]))
    if not found:
        return None
    return {
        "calls": len(found),
        "files": len({path for path, _ in found}),
        "examples": [f"{path}:{line}" for path, line in sorted(found)[:_EXAMPLES]],
    }
