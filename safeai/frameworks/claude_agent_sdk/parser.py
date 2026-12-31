"""Claude Agent SDK framework adapter.

Detects Python agents built with ``claude_agent_sdk`` via AST imports,
reads ``allowed_tools`` and ``permission_mode`` from ``ClaudeAgentOptions``
(reusing Claude Code's built-in tool permission model), and attributes tool
bodies for ``@tool`` definitions.

A subagent has no name of its own: ``ClaudeAgentOptions(agents={"reviewer":
AgentDefinition(...)})`` names it by its key in that dictionary.
"""

import ast

from safeai.analysis.capabilities import dedupe_capabilities
from safeai.analysis.semantic import _name_of, build_semantic_document, resolve_symbol
from safeai.frameworks import register_parser
from safeai.frameworks.claude_code import permissions as cc_permissions


def _is_sdk_import(imported: str) -> bool:
    return imported == "claude_agent_sdk" or imported.startswith("claude_agent_sdk.")


def _resolve_call(doc, symbol: str) -> str:
    resolved = resolve_symbol(doc, symbol)
    if resolved != symbol:
        return resolved
    first, sep, rest = symbol.partition(".")
    if sep and first in doc.from_imports:
        return f"{doc.from_imports[first]}.{rest}"
    return symbol


def _resolve_value(doc, value):
    if isinstance(value, tuple) and len(value) == 2 and value[0] == "ref" and isinstance(value[1], str):
        return doc.assignments.get(value[1], value)
    return value


#: ``AgentDefinition`` arguments that can give a subagent more tools.
_MORE_TOOLS = ("mcpServers", "skills")


def _definition_names(content):
    """``{(called name, line): [key, ...]}``: the dictionary key each call is stored under.

    Calls on one line keep the order of ``SemanticDocument.calls``. The key is
    ``None`` when it is only known at run time, when the call is stored under
    several keys, or under none in this file.
    """
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError, RecursionError):
        return {}
    nodes = list(ast.walk(tree))
    keys, variables = {}, {}  # call -> keys, variable -> what is assigned to it

    def store(key, value):
        if isinstance(value, ast.Name):
            values = variables.get(value.id) or []
            value = values[0] if len(values) == 1 else None
        if isinstance(value, ast.Call):
            name = key.value if isinstance(key, ast.Constant) else key
            keys.setdefault(id(value), set()).add(
                name.strip() or None if isinstance(name, str) else None)

    for node in nodes:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    variables.setdefault(target.id, []).append(node.value)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            variables.setdefault(node.target.id, []).append(node.value)
    for node in nodes:
        if isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                store(key, value)
        elif isinstance(node, ast.Call) and _name_of(node.func) == "dict":
            for keyword in node.keywords:
                store(keyword.arg, keyword.value)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Subscript):
                    store(target.slice, node.value)

    names = {}
    for node in nodes:
        if isinstance(node, ast.Call):
            found = keys.get(id(node)) or {None}
            names.setdefault((_name_of(node.func), node.lineno), []).append(
                next(iter(found)) if len(found) == 1 else None)
    return names


@register_parser
class ClaudeAgentSdkParser:
    """Parse Python agents built with the Claude Agent SDK."""

    name = "claude_agent_sdk"
    attributes_tool_bodies = True
    tool_entries_are_names = True

    def detect(self, path: str, content: str, scan_ctx=None) -> bool:
        if not path.endswith(".py"):
            return False
        module_name = ""
        if scan_ctx:
            module_name = scan_ctx.get("module_by_file", {}).get(path, "")
        doc = build_semantic_document(path, content, module_name=module_name)
        imported = list(doc.imports.values()) + [
            v.rsplit(".", 1)[0] for v in doc.from_imports.values()
        ]
        return any(_is_sdk_import(name) for name in imported)

    def parse(self, path: str, content: str, scan_ctx=None) -> dict:
        module_name = ""
        if scan_ctx:
            module_name = scan_ctx.get("module_by_file", {}).get(path, "")
        doc = build_semantic_document(path, content, module_name=module_name)

        agents = []
        tools = []
        capabilities = []
        evidence = []

        for imported in list(doc.imports.values()) + [
            v.rsplit(".", 1)[0] for v in doc.from_imports.values()
        ]:
            if _is_sdk_import(imported):
                tag = f"imports:{imported}"
                if tag not in evidence:
                    evidence.append(tag)

        def grant(value, line):
            """Record the tools of a literal list. Returns their names and whether that is all."""
            value = _resolve_value(doc, value)
            if not isinstance(value, list):
                return [], False
            names = []
            for entry in value:
                if not isinstance(entry, str) or not entry.strip() or entry == "<fstring>":
                    continue
                record = cc_permissions.classify_entry(
                    entry, "allow", path, line=line, framework=self.name,
                )
                if record["tool"]:
                    names.append(record["tool"])
                    if record["tool"] not in tools:
                        tools.append(record["tool"])
                capabilities.extend(
                    cc_permissions.capabilities_for(
                        record,
                        evidence_prefix="claude agent sdk allowed_tools",
                        framework=self.name,
                    )
                )
            return sorted(set(names)), len(names) == len(value)

        definition_names = _definition_names(content)
        for call in doc.calls:
            resolved = _resolve_call(doc, call["name"])
            if not _is_sdk_import(resolved):
                continue
            base = resolved.rsplit(".", 1)[-1]
            kwargs = call.get("kwargs") or {}
            args = call.get("args") or []
            line = call.get("line") or 0

            if base == "ClaudeAgentOptions":
                mode = _resolve_value(doc, kwargs.get("permission_mode"))
                own, _ = grant(kwargs.get("allowed_tools"), line)
                agent_entry = {
                    "name": "ClaudeAgentOptions",
                    "line": line or None,
                    "evidence": call["name"],
                    "declared_name": None,
                    "declared_name_status": "absent",
                    # ``allowed_tools`` lists what needs no approval, not all
                    # the tools the agent has.
                    "own_tools": own,
                    "own_tools_status": "partial" if own else "unknown",
                }
                if isinstance(mode, str) and mode.strip():
                    agent_entry["permission_mode"] = mode.strip()
                    evidence.append(f"permission_mode:{mode.strip()}")
                agents.append(agent_entry)
            elif base == "AgentDefinition":
                name = (definition_names.get((call["name"], line)) or [None]).pop(0)
                # Third argument of the SDK's class. Without it, the subagent
                # has the tools of the main agent.
                own, whole = grant(kwargs.get("tools", args[2] if len(args) > 2 else None), line)
                whole = whole and not call.get("unpacked") and not any(
                    key in kwargs for key in _MORE_TOOLS)
                agents.append({
                    "name": name or "AgentDefinition",
                    "line": line or None,
                    "evidence": call["name"],
                    "declared_name": name,
                    "declared_name_status": "literal" if name else "unresolved",
                    "own_tools": own,
                    "own_tools_status": "known" if whole else "partial" if own else "unknown",
                })

        return {
            "framework": self.name,
            "agents": agents,
            "tools": tools,
            "workflows": [],
            "models": [],
            "capabilities": dedupe_capabilities(capabilities),
            "relationships": [],
            "discovery_method": "ast",
            "parser_confidence": 0.85,
            "detection_evidence": evidence,
        }
