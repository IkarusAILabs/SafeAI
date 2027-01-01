"""Anthropic Python SDK adapter for ``@beta_tool`` / ``@beta_async_tool`` tools.

Recognises Python files that import ``anthropic`` and define tools with
``@beta_tool`` / ``@beta_async_tool`` or run them via
``client.beta.messages.tool_runner(...)``. Plain ``client.messages.create(...)``
calls without tools are not treated as agents, and a project's own
``beta_tool`` decorator is ignored.
"""

import ast

from safeai.analysis.api_dict_tools import extract_api_dict_tools
from safeai.analysis.capabilities import dedupe_capabilities
from safeai.analysis.semantic import build_semantic_document, resolve_symbol
from safeai.frameworks import register_parser

_TOOL_DECORATORS = frozenset({"beta_tool", "beta_async_tool"})
_FUNCTION_NODES = (ast.FunctionDef, ast.AsyncFunctionDef)


def _is_anthropic_import(imported: str) -> bool:
    return imported == "anthropic" or imported.startswith("anthropic.")


def _decorator_name(dec: ast.expr) -> str:
    node = dec.func if isinstance(dec, ast.Call) else dec
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _decorator_tool_name(dec: ast.expr, fallback: str) -> str:
    if isinstance(dec, ast.Call):
        for kw in dec.keywords:
            if kw.arg == "name" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                return kw.value.value
        if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
            return dec.args[0].value
    return fallback


def _anthropic_tool_units(doc, content: str) -> dict[str, str]:
    """Map ``func_name -> tool_name`` for functions decorated with Anthropic's beta_tool."""
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError, RecursionError):
        return {}
    units: dict[str, str] = {}
    for node in tree.body:
        if not isinstance(node, _FUNCTION_NODES):
            continue
        for dec in node.decorator_list:
            raw = _decorator_name(dec)
            if not raw:
                continue
            resolved = resolve_symbol(doc, raw)
            if not _is_anthropic_import(resolved):
                continue
            if resolved.rsplit(".", 1)[-1] in _TOOL_DECORATORS:
                units[node.name] = _decorator_tool_name(dec, node.name)
                break
    return units


def _has_tool_runner(doc) -> bool:
    for call in doc.calls:
        name = call.get("name", "")
        if name.endswith((".beta.messages.tool_runner", ".tool_runner")):
            return True
    return False


def _uses_anthropic(doc) -> bool:
    imported = list(doc.imports.values()) + list(doc.from_imports.values())
    return any(_is_anthropic_import(mod) for mod in imported)


@register_parser
class AnthropicSdkParser:
    """Parse Python agent tools defined with the Anthropic Python SDK."""

    name = "anthropic_sdk"
    attributes_tool_bodies = True
    tool_entries_are_names = True

    def detect(self, path: str, content: str, scan_ctx=None) -> bool:
        if not path.endswith(".py"):
            return False
        module_name = ""
        import_graph = None
        if scan_ctx:
            module_name = scan_ctx.get("module_by_file", {}).get(path, "")
            import_graph = scan_ctx.get("import_graph")
        doc = build_semantic_document(path, content, module_name=module_name)
        if not _uses_anthropic(doc):
            return False
        if _anthropic_tool_units(doc, content) or _has_tool_runner(doc):
            return True
        dict_tools, _, _ = extract_api_dict_tools("anthropic", path, content, doc, import_graph)
        return bool(dict_tools)

    def parse(self, path: str, content: str, scan_ctx=None) -> dict:
        module_name = ""
        import_graph = None
        if scan_ctx:
            module_name = scan_ctx.get("module_by_file", {}).get(path, "")
            import_graph = scan_ctx.get("import_graph")
        doc = build_semantic_document(path, content, module_name=module_name)
        units = _anthropic_tool_units(doc, content)
        has_runner = _has_tool_runner(doc)
        dict_tools, dict_caps, dict_evidence = extract_api_dict_tools(
            "anthropic", path, content, doc, import_graph
        )

        evidence = ["imports:anthropic"]
        agents = []
        if has_runner:
            agents.append("tool_runner")
            evidence.append("call:beta.messages.tool_runner")
        for tool_name in units.values():
            evidence.append(f"beta_tool:{tool_name}")
        evidence.extend(dict_evidence)

        return {
            "framework": self.name,
            "agents": agents,
            "tools": list(dict.fromkeys([*units.values(), *dict_tools])),
            "workflows": [],
            "models": [],
            "capabilities": dedupe_capabilities(dict_caps),
            "relationships": [],
            "discovery_method": "ast",
            "parser_confidence": 0.85,
            "detection_evidence": evidence,
        }
