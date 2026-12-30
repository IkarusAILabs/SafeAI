"""LlamaIndex framework adapter.

Detects LlamaIndex agent files via ``llama-index`` / ``llama_index``
imports, ``VectorStoreIndex`` / ``Agent`` / ``Tool`` class usage.
Extracts agents, tools, indexes, and model references.
"""

import ast

from safeai.analysis.agent_names import declared_name
from safeai.analysis.capabilities import dedupe_capabilities, make_capability
from safeai.analysis.semantic import build_semantic_document, resolve_symbol
from safeai.frameworks import register_parser

# Class methods that create an agent, next to calling the class itself.
_AGENT_FACTORIES = frozenset({"from_defaults", "from_llm", "from_tools"})


def _star_import(content):
    """The LlamaIndex module of a ``*`` import, and the classes the file defines itself."""
    star, classes = None, set()
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError, RecursionError):
        return None, set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            classes.add(node.name)
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if (not node.level and f"{module}.".startswith("llama_index.")
                    and any(alias.name == "*" for alias in node.names)):
                star = module
    return star, classes


def _agent_class(doc, symbol, star_import):
    """Qualified name of the LlamaIndex agent class a call creates, or ``None``.

    Covers ``FunctionAgent(...)``, ``workflow.FunctionAgent(...)`` and
    ``ReActAgent.from_tools(...)``. A class of the same name imported from
    another package is not one.
    """
    resolved = resolve_symbol(doc, symbol)
    first, sep, rest = symbol.partition(".")
    if resolved == symbol and sep and first in doc.from_imports:
        resolved = f"{doc.from_imports[first]}.{rest}"
    star, classes = star_import
    if (star and resolved == symbol and first not in doc.from_imports
            and first not in doc.imports and first not in classes
            and (not rest or rest in _AGENT_FACTORIES)):
        resolved = f"{star}.{symbol}"
    owner, _, last = resolved.rpartition(".")
    if last in _AGENT_FACTORIES:
        resolved = owner
    base = resolved.rsplit(".", 1)[-1]
    if resolved.startswith("llama_index.") and (base.endswith("Agent") or base == "AgentRunner"):
        return resolved
    return None


@register_parser
class LlamaIndexParser:
    name = "llamaindex"
    # Shell, file and HTTP calls in registered tool functions are reported
    # as that tool's authority (safeai.analysis.tool_bodies).
    attributes_tool_bodies = True
    tool_entries_are_names = True  # this parser lists tools as name strings

    def detect(self, path, content, scan_ctx=None):
        if not path.endswith(".py"):
            return False
        if "llama-index" in content.lower() or "llama_index" in content.lower():
            return True
        doc = build_semantic_document(path, content, module_name="")
        for imported in list(doc.imports.values()) + list(doc.from_imports.values()):
            if "llama_index" in imported or "llama-index" in imported:
                return True
        return False

    def parse(self, path, content, scan_ctx=None):
        module_name = ""
        if scan_ctx:
            module_name = scan_ctx.get("module_by_file", {}).get(path, "")
        doc = build_semantic_document(path, content, module_name=module_name)

        result = {
            "framework": "llamaindex",
            "agents": [],
            "tools": [],
            "workflows": [],
            "models": [],
            "capabilities": [],
            "relationships": [],
            "discovery_method": "ast",
            "parser_confidence": 0.82,
            "detection_evidence": [],
        }

        caps = []
        star_import = _star_import(content)

        for call in doc.calls:
            resolved = resolve_symbol(doc, call["name"])
            base = resolved.rsplit(".", 1)[-1] if "." in resolved else resolved

            if base in ("VectorStoreIndex", "SimpleDirectoryReader", "ServiceContext"):
                caps.append(make_capability(
                    "rag", "RAG", "llamaindex",
                    f"{base} call", confidence=0.8, source="ast",
                ))

            agent_class = _agent_class(doc, call["name"], star_import)
            if agent_class:
                named = declared_name(call, agent_class, functions=("AgentRunner",))
                label = named["declared_name"] or agent_class.rsplit(".", 1)[-1]
                result["agents"].append({
                    "name": label,
                    "line": call.get("line"),
                    "evidence": call["name"],
                    **named,
                })

            if base in ("FunctionTool", "QueryEngineTool", "ToolSpec", "Tool"):
                tool_name = call.get("kwargs", {}).get("name") or (call.get("args") or [None])[0]
                if tool_name:
                    result["tools"].append(str(tool_name))

            if base in ("OpenAI", "Anthropic", "Gemini", "Bedrock"):
                model_name = call.get("kwargs", {}).get("model") or (call.get("args") or [None])[0]
                result["models"].append(str(model_name or base))
                caps.append(make_capability(
                    "external_model_api", "External APIs", "llamaindex",
                    f"{base} model call", confidence=0.8, source="ast",
                ))

            if base in ("SQLDatabase", "SQLTableSchema"):
                caps.append(make_capability(
                    "databases", "Databases", "llamaindex",
                    f"{base} call", confidence=0.8, source="ast",
                ))

        result["capabilities"] = dedupe_capabilities(caps)
        return result
