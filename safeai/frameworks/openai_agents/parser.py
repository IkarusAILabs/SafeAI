"""OpenAI Agents SDK framework adapter.

Detects OpenAI Agents SDK via dependency metadata, AST import analysis
(``import agents``, ``import openai``), and regex fallback. Extracts
agents, tools, handoffs/workflows, prompts, memory, MCP references,
model references, and infers multi-agent, delegation, memory, and MCP
capabilities.
"""

import ast
import re

from safeai.analysis.agent_names import declared_name
from safeai.analysis.api_dict_tools import extract_api_dict_tools
from safeai.analysis.capabilities import dedupe_capabilities, make_capability
from safeai.analysis.semantic import (
    build_semantic_document,
    resolve_symbol,
    resolve_symbol_origin,
)
from safeai.analysis.tool_calls import ToolCalls
from safeai.analysis.tool_identity import make_tool_identity
from safeai.frameworks import register_parser

#: OpenAI Agents SDK built-in tool classes mapped to
#: (capability_name, category, access_mode, risk_weight).
#: Reference: https://openai.github.io/openai-agents-python/tools/
_BUILTIN_TOOL_CAPABILITIES = {
    "LocalShellTool": ("shell_execution", "Shell", "execute", 1.6),
    "ShellTool": ("shell_execution", "Shell", "execute", 1.6),
    "ApplyPatchTool": ("filesystem_access", "Filesystem", "write", 1.2),
    "CodeInterpreterTool": ("code_exec", "Shell", "execute", 1.6),
    "ComputerTool": ("browser", "Browser", "execute", 1.5),
    "WebSearchTool": ("external_apis", "External APIs", "read", 1.0),
    "FileSearchTool": ("rag", "RAG", "read", 0.9),
    "HostedMCPTool": ("mcp_integration", "MCP", "execute", 1.2),
}

_LOOPS = (ast.For, ast.AsyncFor, ast.ListComp, ast.SetComp, ast.DictComp,
          ast.GeneratorExp)
_FACTORY_RE = re.compile(r"(?:^|\.)_?(?:build|create|get|init|make|new|setup)_\w*agent$")


def _called_name(call):
    """Dotted name of a call; ``Agent[Context](...)`` counts as ``Agent``."""
    func = call.func.value if isinstance(call.func, ast.Subscript) else call.func
    parts = []
    while isinstance(func, ast.Attribute):
        parts.append(func.attr)
        func = func.value
    parts.append(func.id if isinstance(func, ast.Name) else "")
    return ".".join(reversed(parts))


def _is_empty(node):
    return (isinstance(node, (ast.List, ast.Tuple)) and not node.elts
            or isinstance(node, ast.Constant) and node.value is None)


def _has_several_agents(content, doc):
    """Whether a file shows more than one agent, or one agent using another.

    Evidence is a second agent constructor or factory call, an agent built in
    a loop, a copy (``agent.clone``), a handoff, ``agent.as_tool``, or a class
    named for it (``HostedMultiAgentModel``). One ``Agent(...)`` alone is a
    single agent, and so is the same factory call repeated.
    """
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError, RecursionError):
        return False

    def builds_agent(node):
        if not isinstance(node, ast.Call):
            return False
        name = _called_name(node)
        last = (resolve_symbol(doc, name) or name).rsplit(".", 1)[-1]
        return last.endswith("Agent")

    nodes = list(ast.walk(tree))
    # Functions of this file that return a new agent.
    makers = {f.name for f in nodes
              if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))
              and any(isinstance(n, ast.Return) and builds_agent(n.value)
                      for n in ast.walk(f))}
    agent_names = {target.id for n in nodes
                   if isinstance(n, (ast.Assign, ast.AnnAssign)) and builds_agent(n.value)
                   for target in (n.targets if isinstance(n, ast.Assign) else [n.target])
                   if isinstance(target, ast.Name)}
    built = 0
    made = set()
    for node in nodes:
        if isinstance(node, _LOOPS) and any(builds_agent(n) for n in ast.walk(node)):
            return True
        if isinstance(node, ast.Attribute) and node.attr == "handoffs":
            return True
        if not isinstance(node, ast.Call):
            continue
        name = _called_name(node)
        last = name.rsplit(".", 1)[-1]
        if (resolve_symbol(doc, name) or name).rsplit(".", 1)[-1] == "handoff":
            return True
        if "MultiAgent" in last or "." in name and last == "as_tool":
            return True
        if last == "clone" and name.split(".", 1)[0] in agent_names:
            return True
        if any(k.arg == "handoffs" and not _is_empty(k.value) for k in node.keywords):
            return True
        if builds_agent(node):
            built += 1
        elif name in makers or _FACTORY_RE.search(name):
            made.add(ast.dump(node))
    # A maker called once is the agent it builds, not another one.
    return built > 1 or len(made) > 1


@register_parser
class OpenAIAgentsParser:
    name = "openai_agents"
    # Shell, file and HTTP calls in registered tool functions are reported
    # as that tool's authority (safeai.analysis.tool_bodies).
    attributes_tool_bodies = True

    def detect(self, path, content, scan_ctx=None):
        if not path.endswith(".py"):
            return False
        module_name = ""
        import_graph = None
        deps = set()
        if scan_ctx:
            module_name = scan_ctx.get("module_by_file", {}).get(path, "")
            import_graph = scan_ctx.get("import_graph")
            deps = scan_ctx.get("dependencies", set())
        if ("openai-agents" in deps or "openai" in deps) and ("Agent(" in content or "agents" in content.lower()):
            return True
        doc = build_semantic_document(path, content, module_name=module_name)
        for imported in list(doc.imports.values()) + [v.rsplit(".", 1)[0] for v in doc.from_imports.values()]:
            if imported.startswith(("agents", "openai")) and "agent" in content.lower():
                return True
        low = content.lower()
        if "openai.agents" in low or "from agents import" in low or "import agents" in low:
            return True
        dict_tools, _, _ = extract_api_dict_tools("openai", path, content, doc, import_graph)
        return bool(dict_tools)

    def parse(self, path, content, scan_ctx=None):
        module_name = ""
        import_graph = None
        if scan_ctx:
            module_name = scan_ctx.get("module_by_file", {}).get(path, "")
            import_graph = scan_ctx.get("import_graph")
        doc = build_semantic_document(path, content, module_name=module_name)

        agents = []
        tools = []
        workflows = []
        planners = []
        prompts = []
        memory = []
        mcp_assets = []
        models = []
        relationships = []
        capabilities = []

        tool_calls = ToolCalls(doc, content, scan_ctx)
        several_agents = _has_several_agents(content, doc)
        dict_tools, dict_caps, dict_evidence = extract_api_dict_tools(
            "openai", path, content, doc, import_graph
        )
        tools.extend(dict_tools)
        capabilities.extend(dict_caps)
        detection_evidence = ["imports:openai/agents", "ast:calls", *dict_evidence]
        for call in doc.calls:
            resolved = resolve_symbol(doc, call["name"])
            origin = resolve_symbol_origin(doc, call["name"], import_graph=import_graph)
            lname = (resolved or call["name"]).lower()
            if lname.endswith("agent"):
                agents.append({"name": call["name"], "line": call.get("line"), "kwargs": call.get("kwargs", {}), "evidence": call["name"], **declared_name(call, resolved, packages=("agents.", "openai."), positional=True)})
                if several_agents:
                    capabilities.append(make_capability("multi_agent", "Multi-Agent", self.name, call["name"], confidence=0.75, resolved_definition=f"{origin.get('qualified_name')}@{origin.get('file') or 'unknown'}"))
            if tool_calls.is_tool(call):
                tools.append({"name": call["name"], "line": call.get("line"), "kwargs": call.get("kwargs", {}), "evidence": call["name"]})
            # A definition found in the scanned files belongs to the project's own
            # ``agents`` package, not to the SDK.
            if resolved and resolved.startswith("agents.") and not origin.get("file"):
                class_name = resolved.rsplit(".", 1)[-1]
                builtin = _BUILTIN_TOOL_CAPABILITIES.get(class_name)
                if builtin is not None:
                    cap_name, category, access_mode, risk_weight = builtin
                    tools.append({
                        "name": class_name,
                        "line": call.get("line"),
                        "kwargs": call.get("kwargs", {}),
                        "evidence": call["name"],
                    })
                    capabilities.append(make_capability(
                        cap_name, category, self.name, call["name"],
                        confidence=0.95, risk_weight=risk_weight,
                        access_mode=access_mode,
                        tool_identity=make_tool_identity(
                            "tool", class_name, self.name, source_path=path),
                        line=call.get("line"),
                        resolved_definition=f"{origin.get('qualified_name')}@{origin.get('file') or 'unknown'}",
                    ))
            if "handoff" in lname or "workflow" in lname:
                workflows.append({"name": call["name"], "line": call.get("line"), "kwargs": call.get("kwargs", {}), "evidence": call["name"]})
                planners.append({"name": call["name"], "line": call.get("line"), "evidence": call["name"]})
                capabilities.append(make_capability("delegation", "Delegation", self.name, call["name"], confidence=0.8, resolved_definition=f"{origin.get('qualified_name')}@{origin.get('file') or 'unknown'}"))
            if "prompt" in lname:
                prompts.append({"name": call["name"], "line": call.get("line"), "evidence": call["name"]})
            if "memory" in lname:
                memory.append({"name": call["name"], "line": call.get("line"), "evidence": call["name"]})
                capabilities.append(make_capability("memory", "Memory", self.name, call["name"], confidence=0.85, resolved_definition=f"{origin.get('qualified_name')}@{origin.get('file') or 'unknown'}"))
            if "mcp" in lname:
                mcp_assets.append({"name": call["name"], "line": call.get("line"), "evidence": call["name"]})
                capabilities.append(make_capability("mcp_integration", "MCP", self.name, call["name"], confidence=0.9, resolved_definition=f"{origin.get('qualified_name')}@{origin.get('file') or 'unknown'}"))
            if any(m in lname for m in ["gpt", "responses", "chat.completions"]):
                models.append({"name": call["name"], "line": call.get("line"), "evidence": call["name"]})
                capabilities.append(make_capability("external_model_api", "External APIs", self.name, call["name"], confidence=0.85, resolved_definition=f"{origin.get('qualified_name')}@{origin.get('file') or 'unknown'}"))

        for workflow in workflows:
            w_kwargs = workflow.get("kwargs", {})
            for rel_key in ["tools", "tool", "memory", "planner", "handoffs", "model"]:
                if rel_key not in w_kwargs:
                    continue
                relationships.append({
                    "from": workflow.get("name"),
                    "to": str(w_kwargs.get(rel_key)),
                    "type": rel_key,
                    "framework": self.name,
                    "evidence": workflow.get("name"),
                })

        if not agents:
            agents = [{"name": x, "evidence": x} for x in re.findall(r"\bAgent\(", content)]

        return {
            "framework": "openai_agents",
            "agents": agents,
            "workflows": workflows,
            "planners": planners,
            "tools": tools,
            "prompts": prompts,
            "memory": memory,
            "mcp_assets": mcp_assets,
            "models": models,
            "relationships": relationships,
            "capabilities": dedupe_capabilities(capabilities),
            "discovery_method": "ast+metadata+regex_fallback",
            "parser_confidence": 0.87,
            "detection_evidence": detection_evidence,
        }
