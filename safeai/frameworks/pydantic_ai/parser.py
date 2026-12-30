"""Pydantic AI framework adapter.

Detects Pydantic AI agent files via ``pydantic_ai`` imports. Extracts
agents and models, and relies on :mod:`safeai.analysis.tool_bodies` for
tool discovery and capability attribution.
"""

from safeai.analysis.agent_names import declared_name
from safeai.analysis.capabilities import dedupe_capabilities, make_capability
from safeai.analysis.semantic import build_semantic_document, resolve_symbol
from safeai.frameworks import register_parser

_LOCAL_MODEL_CLASSES = frozenset({"TestModel", "FunctionModel"})


def _is_pydantic_ai_import(imported):
    return imported == "pydantic_ai" or imported.startswith("pydantic_ai.")


def _resolve_call(doc, symbol):
    resolved = resolve_symbol(doc, symbol)
    if resolved != symbol:
        return resolved
    first, sep, rest = symbol.partition(".")
    if sep and first in doc.from_imports:
        return f"{doc.from_imports[first]}.{rest}"
    return symbol


def _extract_model(call):
    kwargs = call.get("kwargs") or {}
    model = kwargs.get("model")
    if isinstance(model, str) and model:
        return model
    args = call.get("args") or []
    if args and isinstance(args[0], str) and args[0]:
        return args[0]
    return None


@register_parser
class PydanticAIParser:
    name = "pydantic_ai"
    # Shell, file and HTTP calls in registered tool functions are reported
    # as that tool's authority (safeai.analysis.tool_bodies).
    attributes_tool_bodies = True

    def detect(self, path, content, scan_ctx=None):
        if not path.endswith(".py"):
            return False
        module_name = ""
        if scan_ctx:
            module_name = scan_ctx.get("module_by_file", {}).get(path, "")
        doc = build_semantic_document(path, content, module_name=module_name)
        imported = list(doc.imports.values()) + list(doc.from_imports.values())
        return any(_is_pydantic_ai_import(name) for name in imported)

    def parse(self, path, content, scan_ctx=None):
        module_name = ""
        if scan_ctx:
            module_name = scan_ctx.get("module_by_file", {}).get(path, "")
        doc = build_semantic_document(path, content, module_name=module_name)

        agents = []
        models = []
        caps = []
        evidence = []

        for imported in list(doc.imports.values()) + list(doc.from_imports.values()):
            if _is_pydantic_ai_import(imported):
                tag = f"imports:{imported}"
                if tag not in evidence:
                    evidence.append(tag)

        for call in doc.calls:
            resolved = _resolve_call(doc, call["name"])
            if not _is_pydantic_ai_import(resolved):
                continue
            base = resolved.rsplit(".", 1)[-1]
            kwargs = call.get("kwargs") or {}

            if base == "Agent":
                agent_name = kwargs.get("name")
                if not isinstance(agent_name, str) or not agent_name:
                    agent_name = "Agent"
                agents.append({
                    "name": agent_name,
                    "line": call.get("line"),
                    "evidence": call["name"],
                    **declared_name(call, resolved),
                })
                evidence.append(f"Agent: {agent_name}")

                model = _extract_model(call)
                if model:
                    models.append(model)
                    if model != "test":
                        caps.append(make_capability(
                            "external_model_api",
                            "External APIs",
                            self.name,
                            f"Agent({model})",
                            confidence=0.85,
                            source="ast",
                            line=call.get("line"),
                        ))
            elif base.endswith("Model") and base not in _LOCAL_MODEL_CLASSES:
                model_name = _extract_model(call) or base
                models.append(model_name)
                caps.append(make_capability(
                    "external_model_api",
                    "External APIs",
                    self.name,
                    f"{base}({model_name})",
                    confidence=0.85,
                    source="ast",
                    line=call.get("line"),
                ))

        return {
            "framework": self.name,
            "agents": agents,
            "tools": [],
            "workflows": [],
            "models": models,
            "capabilities": dedupe_capabilities(caps),
            "relationships": [],
            "discovery_method": "ast",
            "parser_confidence": 0.85,
            "detection_evidence": evidence,
        }
