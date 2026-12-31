"""Microsoft Agent Framework adapter.

Detects the Microsoft Agent Framework by its Python package,
``agent_framework``, and Azure AI Agents via dependency metadata
(``azure-ai-agents``, ``azure-ai-projects``), AST import analysis
(``azure.ai.agents``, ``microsoft.agent``), and YAML/JSON config patterns.
Extracts agents, workflows, tools, prompts, memory, model references, and
cloud model capabilities.
"""

import re

from safeai.analysis.agent_names import declared_name
from safeai.analysis.capabilities import dedupe_capabilities, make_capability
from safeai.analysis.semantic import (
    build_semantic_document,
    resolve_symbol,
    resolve_symbol_origin,
)
from safeai.analysis.tool_calls import ToolCalls
from safeai.frameworks import register_parser

_PACKAGE = "agent_framework"
_OLDER_PACKAGES = ("azure.ai.agents", "microsoft.agent")
#: Builders of ``agent_framework.orchestrations``, in lower case.
_ORCHESTRATIONS = ("sequentialbuilder", "concurrentbuilder", "handoffbuilder",
                   "groupchatbuilder", "magenticbuilder")


def _imported_modules(doc):
    return list(doc.imports.values()) + [v.rsplit(".", 1)[0] for v in doc.from_imports.values()]


def _imports_agent_framework(doc, scan_ctx):
    """Whether the file imports Microsoft's ``agent_framework`` package.

    The name is generic, so a module of that name in the scanned project is
    the project's own and does not count.
    """
    if not any(module == _PACKAGE or module.startswith(f"{_PACKAGE}.")
               for module in _imported_modules(doc)):
        return False
    own_modules = (scan_ctx or {}).get("module_by_file", {}).values()
    return not any(_PACKAGE in module.split(".") for module in own_modules)


@register_parser
class MicrosoftAgentFrameworkParser:
    name = "microsoft_agent_framework"
    # Shell, file and HTTP calls in registered tool functions are reported
    # as that tool's authority (safeai.analysis.tool_bodies).
    attributes_tool_bodies = True

    def detect(self, path, content, scan_ctx=None):
        deps = set()
        module_name = ""
        if scan_ctx:
            deps = scan_ctx.get("dependencies", set())
            module_name = scan_ctx.get("module_by_file", {}).get(path, "")
        if "azure-ai-agents" in deps or "azure-ai-projects" in deps:
            low = content.lower()
            if path.endswith(".py") and ("azure" in low or "agentclient" in low or "microsoft.agent" in low):
                return True
            if path.endswith((".yaml", ".yml", ".json")) and ("azure" in low or "agent" in low):
                return True

        if path.endswith(".py"):
            doc = build_semantic_document(path, content, module_name=module_name)
            if any(module.startswith(_OLDER_PACKAGES) for module in _imported_modules(doc)):
                return True
            if _imports_agent_framework(doc, scan_ctx):
                return True

        return "azure.ai.agents" in content or "agentclient" in content.lower()

    def parse(self, path, content, scan_ctx=None):
        agents = []
        workflows = []
        planners = []
        tools = []
        prompts = []
        memory = []
        models = []
        relationships = []
        capabilities = []
        # Every name from ``agent_framework`` contains "agent", so in these
        # files a call is judged by its own name, without the package.
        by_own_name = False

        if path.endswith(".py"):
            module_name = ""
            import_graph = None
            if scan_ctx:
                module_name = scan_ctx.get("module_by_file", {}).get(path, "")
                import_graph = scan_ctx.get("import_graph")
            doc = build_semantic_document(path, content, module_name=module_name)
            tool_calls = ToolCalls(doc, content, scan_ctx)
            by_own_name = _imports_agent_framework(doc, scan_ctx) and not any(
                module.startswith(_OLDER_PACKAGES) for module in _imported_modules(doc))
            for call in doc.calls:
                resolved = resolve_symbol(doc, call["name"])
                origin = resolve_symbol_origin(doc, call["name"], import_graph=import_graph)
                lname = (resolved or call["name"]).lower()
                agent_name = declared_name(call, resolved, packages=(_PACKAGE,), methods=("as_agent", "create_agent"))
                is_agent = "agent" in lname
                is_workflow = "run" in lname or "workflow" in lname
                if by_own_name:
                    from_package = lname.startswith(f"{_PACKAGE}.")
                    lname = lname.rsplit(".", 1)[-1]
                    # Without a name status, build_agent() is a possible agent.
                    is_agent = bool(agent_name) or lname.endswith("agent")
                    is_workflow = from_package and lname.endswith(("workflow", "workflowbuilder", *_ORCHESTRATIONS))
                if is_agent:
                    agents.append({"name": call["name"], "line": call.get("line"), "kwargs": call.get("kwargs", {}), "evidence": call["name"], **agent_name})
                if is_workflow:
                    workflows.append({"name": call["name"], "line": call.get("line"), "kwargs": call.get("kwargs", {}), "evidence": call["name"]})
                    planners.append({"name": call["name"], "line": call.get("line"), "evidence": call["name"]})
                if "function" in lname or tool_calls.is_tool(call):
                    tools.append({"name": call["name"], "line": call.get("line"), "kwargs": call.get("kwargs", {}), "evidence": call["name"]})
                if "prompt" in lname:
                    prompts.append({"name": call["name"], "line": call.get("line"), "evidence": call["name"]})
                if "memory" in lname:
                    memory.append({"name": call["name"], "line": call.get("line"), "evidence": call["name"]})
                    capabilities.append(make_capability("memory", "Memory", self.name, call["name"], confidence=0.8, resolved_definition=f"{origin.get('qualified_name')}@{origin.get('file') or 'unknown'}"))
                if "azure" in lname or "openai" in lname or "gpt" in lname:
                    models.append({"name": call["name"], "line": call.get("line"), "evidence": call["name"]})
                    capabilities.append(make_capability("cloud_model", "Cloud", self.name, call["name"], confidence=0.85, resolved_definition=f"{origin.get('qualified_name')}@{origin.get('file') or 'unknown'}"))
        else:
            for line in content.splitlines():
                low = line.lower()
                if "agent" in low:
                    agents.append({"name": line.strip(), "evidence": line.strip()})
                if "tool" in low:
                    tools.append({"name": line.strip(), "evidence": line.strip()})
                if "model" in low:
                    models.append({"name": line.strip(), "evidence": line.strip()})

        if not agents and not by_own_name:
            agents = [{"name": x, "evidence": x} for x in re.findall(r"Agent\(|agent", content)]

        for workflow in workflows:
            w_kwargs = workflow.get("kwargs", {})
            for rel_key in ["tool", "tools", "memory", "instructions", "model", "approval"]:
                if rel_key not in w_kwargs:
                    continue
                relationships.append({
                    "from": workflow.get("name"),
                    "to": str(w_kwargs.get(rel_key)),
                    "type": rel_key,
                    "framework": self.name,
                    "evidence": workflow.get("name"),
                })

        return {
            "framework": self.name,
            "agents": agents,
            "workflows": workflows,
            "planners": planners,
            "tools": tools,
            "prompts": prompts,
            "memory": memory,
            "models": models,
            "relationships": relationships,
            "capabilities": dedupe_capabilities(capabilities),
            "discovery_method": "ast+configuration+metadata+regex_fallback",
            "parser_confidence": 0.85,
            "detection_evidence": ["imports:agent_framework" if by_own_name else "imports:azure.ai.agents", "ast:calls", "dependencies"],
        }
