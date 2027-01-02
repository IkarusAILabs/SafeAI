"""smolagents (Hugging Face) framework adapter.

Detects smolagents agent files via ``smolagents`` imports. Extracts agents
(``CodeAgent``, ``ToolCallingAgent``, ``MultiStepAgent``), ``@tool`` / ``Tool``
tools, model backends, and reports code-execution capability on ``CodeAgent``.
"""

from safeai.analysis.capabilities import dedupe_capabilities, make_capability
from safeai.analysis.semantic import (
    build_semantic_document,
    resolve_symbol,
    resolve_symbol_origin,
)
from safeai.analysis.tool_bodies import tool_class_units
from safeai.analysis.tool_identity import make_tool_identity
from safeai.frameworks import register_parser

_AGENT_CLASSES = frozenset({"CodeAgent", "ToolCallingAgent", "MultiStepAgent"})
_MODEL_CLASSES = frozenset({
    "InferenceClientModel",
    "HfApiModel",
    "OpenAIServerModel",
    "OpenAIModel",
    "AnthropicModel",
    "LiteLLMModel",
    "TransformersModel",
    "AzureOpenAIServerModel",
    "VLLMModel",
})
_WEB_TOOLS = frozenset({
    "WebSearchTool",
    "DuckDuckGoSearchTool",
    "GoogleSearchTool",
    "VisitWebpageTool",
    "WikipediaSearchTool",
})

#: smolagents built-in code-execution tools mapped to
#: (capability_name, category, access_mode, risk_weight).
_BUILTIN_TOOL_CAPABILITIES = {
    "PythonInterpreterTool": ("code_exec", "Shell", "execute", 1.6),
}


def _is_smolagents_module(module_name: str) -> bool:
    return module_name == "smolagents" or module_name.startswith("smolagents.")


def _resolve_smolagents_symbol(doc, call_name: str) -> str | None:
    resolved = resolve_symbol(doc, call_name)
    if "." in resolved:
        first, rest = resolved.split(".", 1)
        if first in doc.from_imports:
            resolved = f"{doc.from_imports[first]}.{rest}"
        module_part, base = resolved.rsplit(".", 1)
        return base if _is_smolagents_module(module_part) else None
    if resolved not in doc.classes and resolved not in doc.functions:
        return resolved
    return None


def _extract_tool_subclasses(content: str) -> list[str]:
    """Return declared names (or class names) of classes inheriting from smolagents ``Tool``."""
    return list(tool_class_units(content).values())


@register_parser
class SmolagentsParser:
    name = "smolagents"
    # Shell, file and HTTP calls in registered tool functions are reported
    # as that tool's authority (safeai.analysis.tool_bodies).
    attributes_tool_bodies = True
    tool_entries_are_names = True

    def detect(self, path, content, scan_ctx=None):
        if not path.endswith(".py"):
            return False
        module_name = ""
        if scan_ctx:
            module_name = scan_ctx.get("module_by_file", {}).get(path, "")
        doc = build_semantic_document(path, content, module_name=module_name)
        for imported in doc.imports.values():
            if _is_smolagents_module(imported):
                return True
        for imported in doc.from_imports.values():
            if _is_smolagents_module(imported) or _is_smolagents_module(imported.rsplit(".", 1)[0]):
                return True
        return False

    def parse(self, path, content, scan_ctx=None):
        module_name = ""
        if scan_ctx:
            module_name = scan_ctx.get("module_by_file", {}).get(path, "")
        doc = build_semantic_document(path, content, module_name=module_name)

        agents: list[str] = []
        tools: list[str] = []
        models: list[str] = []
        caps = []
        evidence: list[str] = []

        for tool_name in _extract_tool_subclasses(content):
            if tool_name not in tools:
                tools.append(tool_name)

        for call in doc.calls:
            base = _resolve_smolagents_symbol(doc, call["name"])
            if base is None:
                continue
            kwargs = call.get("kwargs") or {}

            if base in _AGENT_CLASSES:
                raw_name = kwargs.get("name")
                agent_name = raw_name if isinstance(raw_name, str) and raw_name else base
                agents.append(agent_name)
                evidence.append(f"Agent: {agent_name}")
                if base == "CodeAgent":
                    caps.append(make_capability(
                        "shell_execution",
                        "Shell",
                        self.name,
                        call["name"],
                        confidence=0.9,
                        risk_weight=1.6,
                        access_mode="execute",
                        line=call.get("line"),
                    ))

            if base in _MODEL_CLASSES:
                raw_model = kwargs.get("model_id") or kwargs.get("model")
                model_name = raw_model if isinstance(raw_model, str) and raw_model else base
                models.append(model_name)
                caps.append(make_capability(
                    "external_apis",
                    "External APIs",
                    self.name,
                    call["name"],
                    confidence=0.8,
                    access_mode="read",
                    line=call.get("line"),
                ))

            if base in _WEB_TOOLS:
                if base not in tools:
                    tools.append(base)
                caps.append(make_capability(
                    "browser",
                    "Browser",
                    self.name,
                    call["name"],
                    confidence=0.8,
                    access_mode="read",
                    line=call.get("line"),
                ))

            builtin = _BUILTIN_TOOL_CAPABILITIES.get(base)
            if builtin is not None:
                import_graph = scan_ctx.get("import_graph") if scan_ctx else None
                origin = resolve_symbol_origin(doc, call["name"], import_graph=import_graph)
                call_root = call["name"].split(".", 1)[0]
                if (
                    origin.get("file")
                    or call["name"] in doc.classes
                    or call_root in doc.classes
                ):
                    continue
                cap_name, category, access_mode, risk_weight = builtin
                if base not in tools:
                    tools.append(base)
                caps.append(make_capability(
                    cap_name,
                    category,
                    self.name,
                    base,
                    confidence=0.95,
                    risk_weight=risk_weight,
                    access_mode=access_mode,
                    tool_identity=make_tool_identity(
                        "tool", base, self.name, source_path=path
                    ),
                    line=call.get("line"),
                    resolved_definition=f"{origin.get('qualified_name')}@{origin.get('file') or 'unknown'}",
                ))

        return {
            "framework": self.name,
            "agents": agents,
            "tools": tools,
            "workflows": [],
            "models": models,
            "capabilities": dedupe_capabilities(caps),
            "relationships": [],
            "discovery_method": "ast",
            "parser_confidence": 0.85,
            "detection_evidence": evidence,
        }
